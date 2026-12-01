"""pqc_envelope: ML-KEM-768 + AES-256-GCM hybrid envelope with RSA-OAEP legacy read fallback.

Injected into target repositories by pqc-sweep.

Wire format (ASCII, colon-separated, urlsafe base64 fields):
    pqc:v1:mlkem768:<kem_ciphertext>:<gcm_nonce>:<gcm_ciphertext+tag>

The header "pqc:v1:mlkem768" is bound into AES-GCM as associated data.
Values without the "pqc:v1:" prefix are treated as legacy RSA-OAEP ciphertext.
"""
from __future__ import annotations

import base64
import functools
import os
from collections.abc import Mapping

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

try:
    from cryptography.hazmat.primitives.asymmetric import mlkem
    _MLKEM_IMPORT_ERROR = None
except ImportError as _exc:  # older cryptography builds
    mlkem = None
    _MLKEM_IMPORT_ERROR = _exc

PREFIX = "pqc:v1:"
SCHEME = "mlkem768"
HEADER = PREFIX + SCHEME
_HKDF_INFO = b"pqc-sweep/v1/mlkem768/aes-256-gcm"
_NONCE_LEN = 12
_MLKEM768_PUBLIC_KEY_LEN = 1184
_MLKEM768_SEED_LEN = 64

PUBLIC_KEY_ENV = "PQC_MLKEM768_PUBLIC_KEY"
PRIVATE_KEY_ENV = "PQC_MLKEM768_PRIVATE_KEY"


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text.encode("ascii"))


def _require_mlkem() -> None:
    # Fail closed: never emit a pqc:v1 value that is not real ML-KEM output.
    if mlkem is None:
        raise RuntimeError(
            "ML-KEM-768 unavailable: install a cryptography release that provides "
            "cryptography.hazmat.primitives.asymmetric.mlkem"
        ) from _MLKEM_IMPORT_ERROR


def _derive_key(shared_secret: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_HKDF_INFO).derive(shared_secret)


def _select_key(private_key, kind: str):
    """Accept a single key, a (mlkem, rsa) tuple/list, or a mapping {"mlkem": ..., "rsa": ...}."""
    if isinstance(private_key, Mapping):
        return private_key.get(kind)
    candidates = private_key if isinstance(private_key, (tuple, list)) else (private_key,)
    for key in candidates:
        if kind == "mlkem" and mlkem is not None and isinstance(key, mlkem.MLKEM768PrivateKey):
            return key
        if kind == "rsa" and isinstance(key, rsa.RSAPrivateKey):
            return key
    return None


class QuantumSafeHybridEnvelope:
    """Encrypt with ML-KEM-768 + AES-256-GCM; decrypt pqc:v1 values or fall back to RSA-OAEP."""

    def __init__(self, legacy_oaep_hash: hashes.HashAlgorithm | None = None):
        self._legacy_hash = legacy_oaep_hash or hashes.SHA256()

    def encrypt(self, data, public_key) -> str:
        _require_mlkem()
        if isinstance(public_key, (bytes, bytearray)):
            public_key = mlkem.MLKEM768PublicKey.from_public_bytes(bytes(public_key))
        if not isinstance(public_key, mlkem.MLKEM768PublicKey):
            raise TypeError("public_key must be an ML-KEM-768 public key")
        plaintext = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        shared_secret, kem_ciphertext = public_key.encapsulate()
        nonce = os.urandom(_NONCE_LEN)
        sealed = AESGCM(_derive_key(shared_secret)).encrypt(nonce, plaintext, HEADER.encode("ascii"))
        return ":".join((HEADER, _b64e(kem_ciphertext), _b64e(nonce), _b64e(sealed)))

    def decrypt(self, ciphertext, private_key) -> bytes:
        if isinstance(ciphertext, (bytes, bytearray)) and bytes(ciphertext).startswith(PREFIX.encode("ascii")):
            ciphertext = bytes(ciphertext).decode("ascii")
        if isinstance(ciphertext, str) and ciphertext.startswith(PREFIX):
            return self._decrypt_pqc(ciphertext, private_key)
        return self._decrypt_legacy_rsa(ciphertext, private_key)

    def _decrypt_pqc(self, text: str, private_key) -> bytes:
        _require_mlkem()
        parts = text.split(":")
        if len(parts) != 6 or ":".join(parts[:3]) != HEADER:
            raise ValueError("unsupported or malformed pqc:v1 envelope")
        key = _select_key(private_key, "mlkem")
        if key is None:
            raise TypeError("pqc:v1 value requires an ML-KEM-768 private key")
        kem_ciphertext, nonce, sealed = (_b64d(p) for p in parts[3:])
        shared_secret = key.decapsulate(kem_ciphertext)
        return AESGCM(_derive_key(shared_secret)).decrypt(nonce, sealed, HEADER.encode("ascii"))

    def _decrypt_legacy_rsa(self, ciphertext, private_key) -> bytes:
        key = _select_key(private_key, "rsa")
        if key is None:
            raise TypeError("legacy (non pqc:v1) value requires an RSA private key")
        raw = base64.b64decode(ciphertext) if isinstance(ciphertext, str) else bytes(ciphertext)
        return key.decrypt(
            raw,
            padding.OAEP(mgf=padding.MGF1(algorithm=self._legacy_hash), algorithm=self._legacy_hash, label=None),
        )


@functools.lru_cache(maxsize=None)
def load_mlkem_public_key(path: str | None = None):
    """Load the ML-KEM-768 public key from `path` or $PQC_MLKEM768_PUBLIC_KEY (raw 1184 bytes or PEM)."""
    _require_mlkem()
    path = path or os.environ.get(PUBLIC_KEY_ENV)
    if not path:
        raise RuntimeError(f"set {PUBLIC_KEY_ENV} to the ML-KEM-768 public key file")
    with open(path, "rb") as fh:
        blob = fh.read()
    if len(blob) == _MLKEM768_PUBLIC_KEY_LEN:
        return mlkem.MLKEM768PublicKey.from_public_bytes(blob)
    return serialization.load_pem_public_key(blob)


def load_mlkem_private_key(path: str | None = None):
    """Load the ML-KEM-768 private key (64-byte seed) from `path` or $PQC_MLKEM768_PRIVATE_KEY."""
    _require_mlkem()
    path = path or os.environ.get(PRIVATE_KEY_ENV)
    if not path:
        raise RuntimeError(f"set {PRIVATE_KEY_ENV} to the ML-KEM-768 private key file")
    with open(path, "rb") as fh:
        blob = fh.read()
    if len(blob) != _MLKEM768_SEED_LEN:
        raise ValueError("expected a 64-byte ML-KEM-768 seed")
    return mlkem.MLKEM768PrivateKey.from_seed_bytes(blob)


def generate_keypair(out_dir: str) -> tuple[str, str]:
    """Write a fresh ML-KEM-768 key pair (raw public key, 0600 seed file) for testing."""
    _require_mlkem()
    os.makedirs(out_dir, exist_ok=True)
    key = mlkem.MLKEM768PrivateKey.generate()
    pub_path = os.path.join(out_dir, "mlkem768_public.key")
    priv_path = os.path.join(out_dir, "mlkem768_private.seed")
    with open(pub_path, "wb") as fh:
        fh.write(key.public_key().public_bytes_raw())
    fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(key.private_bytes_raw())
    return pub_path, priv_path


def envelope_length(max_plaintext_bytes: int) -> int:
    """Exact encoded length of a pqc:v1:mlkem768 envelope for a plaintext of the given size."""

    def b64len(n: int) -> int:
        return 4 * ((n + 2) // 3)

    kem_ct_len = 1088
    return len(HEADER) + 3 + b64len(kem_ct_len) + b64len(_NONCE_LEN) + b64len(max_plaintext_bytes + 16)
