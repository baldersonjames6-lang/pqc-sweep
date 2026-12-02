"""pqc_envelope: hybrid post-quantum envelope (X-Wing = X25519 + ML-KEM-768) with an RSA legacy-read fallback.

Injected into target repositories by pqc-sweep.

Key encapsulation is X-Wing as specified in draft-connolly-cfrg-xwing-kem-11: a hybrid KEM that combines
ML-KEM-768 (FIPS 203) and X25519, so a value stays confidential unless *both* are broken. The 32-byte shared
secret goes through HKDF-SHA256 to an AES-256-GCM key. The X-Wing layer is checked against the draft's test
vectors in pqc-sweep's test suite.

Two wire formats carry the same construction:

* Binary, from ``encrypt_bytes`` (what rewritten ``<rsa_key>.encrypt(...)`` call sites return, so the call
  keeps returning ``bytes``)::

      b"PQC\\x02" || xwing_ciphertext (1120) || gcm_nonce (12) || gcm_ciphertext+tag

* Text, from ``encrypt``::

      pqc:v2:xwing:<xwing_ciphertext>:<gcm_nonce>:<gcm_ciphertext+tag>   (urlsafe base64 fields)

The format header is bound into AES-GCM as associated data. ``decrypt`` reads v2 (X-Wing), v1 (ML-KEM-768
only, written by pqc-sweep 0.2.x) and legacy RSA ciphertext, which is decrypted with the caller's original
padding.

Keys: an X-Wing private key is a 32-byte seed; the public key is 1216 bytes (ML-KEM-768 1184 || X25519 32).
"""
from __future__ import annotations

import base64
import functools
import hashlib
import os
import warnings
from collections.abc import Mapping

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

try:
    from cryptography.hazmat.primitives.asymmetric import mlkem
    _MLKEM_IMPORT_ERROR = None
except ImportError as _exc:  # older cryptography builds
    mlkem = None
    _MLKEM_IMPORT_ERROR = _exc

# --- current format (v2, X-Wing) -------------------------------------------------------------------------
PREFIX = "pqc:v2:"
SCHEME = "xwing"
HEADER = PREFIX + SCHEME
BINARY_MAGIC = b"PQC\x02"
_HKDF_INFO = b"pqc-sweep/v2/xwing/aes-256-gcm"

# --- legacy PQC format (v1, ML-KEM-768 only; pqc-sweep 0.2.x) --------------------------------------------
V1_PREFIX = "pqc:v1:"
V1_HEADER = V1_PREFIX + "mlkem768"
V1_BINARY_MAGIC = b"PQC\x01"
_V1_HKDF_INFO = b"pqc-sweep/v1/mlkem768/aes-256-gcm"

_NONCE_LEN = 12
_TAG_LEN = 16
_MLKEM_CT_LEN = 1088
_MLKEM_PK_LEN = 1184
_MLKEM_SEED_LEN = 64
_X25519_LEN = 32
XWING_CT_LEN = _MLKEM_CT_LEN + _X25519_LEN  # 1120
XWING_PK_LEN = _MLKEM_PK_LEN + _X25519_LEN  # 1216
XWING_SK_LEN = 32
_XWING_LABEL = bytes.fromhex("5c2e2f2f5e5c")  # the 6-byte X-Wing label

# Shortest possible binary envelopes. RSA ciphertexts up to 8192-bit keys (1024 bytes) are always shorter,
# so a legacy RSA value can never be mistaken for a binary envelope.
_BINARY_MIN_LEN = len(BINARY_MAGIC) + XWING_CT_LEN + _NONCE_LEN + _TAG_LEN
_V1_BINARY_MIN_LEN = len(V1_BINARY_MAGIC) + _MLKEM_CT_LEN + _NONCE_LEN + _TAG_LEN

PUBLIC_KEY_ENV = "PQC_XWING_PUBLIC_KEY"
PRIVATE_KEY_ENV = "PQC_XWING_PRIVATE_KEY"
V1_PUBLIC_KEY_ENV = "PQC_MLKEM768_PUBLIC_KEY"
V1_PRIVATE_KEY_ENV = "PQC_MLKEM768_PRIVATE_KEY"


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text.encode("ascii"))


def _require_mlkem() -> None:
    # Fail closed: never emit a PQC-marked value that is not real ML-KEM output.
    if mlkem is None:
        raise RuntimeError(
            "ML-KEM-768 unavailable: install a cryptography release that provides "
            "cryptography.hazmat.primitives.asymmetric.mlkem"
        ) from _MLKEM_IMPORT_ERROR


# --- X-Wing (draft-connolly-cfrg-xwing-kem-11) ------------------------------------------------------------

def _xwing_combiner(ss_m: bytes, ss_x: bytes, ct_x: bytes, pk_x: bytes) -> bytes:
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + _XWING_LABEL).digest()


class XWingPublicKey:
    """X-Wing encapsulation key: ML-KEM-768 public key (1184 bytes) || X25519 public key (32 bytes)."""

    def __init__(self, raw: bytes):
        _require_mlkem()
        raw = bytes(raw)
        if len(raw) != XWING_PK_LEN:
            raise ValueError(f"X-Wing public key must be {XWING_PK_LEN} bytes")
        self._raw = raw
        self._pk_m = mlkem.MLKEM768PublicKey.from_public_bytes(raw[:_MLKEM_PK_LEN])
        self._pk_x = x25519.X25519PublicKey.from_public_bytes(raw[_MLKEM_PK_LEN:])

    def public_bytes_raw(self) -> bytes:
        return self._raw

    def encapsulate(self) -> tuple[bytes, bytes]:
        """Return (shared_secret 32 bytes, ciphertext 1120 bytes)."""
        ek_x = x25519.X25519PrivateKey.generate()
        ct_x = ek_x.public_key().public_bytes_raw()
        ss_x = ek_x.exchange(self._pk_x)
        ss_m, ct_m = self._pk_m.encapsulate()
        return _xwing_combiner(ss_m, ss_x, ct_x, self._raw[_MLKEM_PK_LEN:]), ct_m + ct_x


class XWingPrivateKey:
    """X-Wing decapsulation key: a 32-byte seed expanded with SHAKE-256 into ML-KEM-768 and X25519 keys."""

    def __init__(self, seed: bytes):
        _require_mlkem()
        seed = bytes(seed)
        if len(seed) != XWING_SK_LEN:
            raise ValueError(f"X-Wing private key must be a {XWING_SK_LEN}-byte seed")
        self._seed = seed
        expanded = hashlib.shake_256(seed).digest(96)
        self._sk_m = mlkem.MLKEM768PrivateKey.from_seed_bytes(expanded[:64])
        self._sk_x = x25519.X25519PrivateKey.from_private_bytes(expanded[64:96])
        self._pk_x = self._sk_x.public_key().public_bytes_raw()

    @classmethod
    def generate(cls) -> XWingPrivateKey:
        return cls(os.urandom(XWING_SK_LEN))

    def private_bytes_raw(self) -> bytes:
        return self._seed

    def public_key(self) -> XWingPublicKey:
        return XWingPublicKey(self._sk_m.public_key().public_bytes_raw() + self._pk_x)

    def decapsulate(self, ciphertext: bytes) -> bytes:
        if len(ciphertext) != XWING_CT_LEN:
            raise ValueError(f"X-Wing ciphertext must be {XWING_CT_LEN} bytes")
        ct_m, ct_x = ciphertext[:_MLKEM_CT_LEN], ciphertext[_MLKEM_CT_LEN:]
        ss_m = self._sk_m.decapsulate(ct_m)
        ss_x = self._sk_x.exchange(x25519.X25519PublicKey.from_public_bytes(ct_x))
        return _xwing_combiner(ss_m, ss_x, ct_x, self._pk_x)


# --- envelope ----------------------------------------------------------------------------------------------

def _derive_key(shared_secret: bytes, info: bytes = _HKDF_INFO) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(shared_secret)


def _lookup(private_key, *names):
    """Pick a key out of a mapping; values may be zero-argument loaders, called only when needed."""
    for name in names:
        key = private_key.get(name)
        if key is not None:
            return key() if callable(key) else key
    return None


def _select_key(private_key, kind: str):
    """Accept a single key, a tuple/list of keys, or a mapping {"pqc": ..., "mlkem": ..., "rsa": ...}.

    ``kind`` is "xwing", "mlkem" (v1 values) or "rsa". Mapping values may be zero-argument callables (e.g.
    ``load_pqc_private_key``); they are only called when that key is actually needed, so legacy reads work
    without a post-quantum key configured.
    """
    if isinstance(private_key, Mapping):
        if kind == "rsa":
            return _lookup(private_key, "rsa")
        if kind == "xwing":
            return _lookup(private_key, "pqc", "xwing")
        return _lookup(private_key, "mlkem")
    candidates = private_key if isinstance(private_key, (tuple, list)) else (private_key,)
    for key in candidates:
        if kind == "xwing" and isinstance(key, XWingPrivateKey):
            return key
        if kind == "mlkem" and mlkem is not None and isinstance(key, mlkem.MLKEM768PrivateKey):
            return key
        if kind == "rsa" and isinstance(key, rsa.RSAPrivateKey):
            return key
    return None


def _encapsulate(public_key) -> tuple[bytes, bytes, str, bytes, bytes]:
    """Return (shared_secret, kem_ciphertext, text_header, binary_magic, hkdf_info) for the given public key."""
    _require_mlkem()
    if isinstance(public_key, (bytes, bytearray)):
        public_key = XWingPublicKey(bytes(public_key))
    if isinstance(public_key, XWingPublicKey):
        ss, ct = public_key.encapsulate()
        return ss, ct, HEADER, BINARY_MAGIC, _HKDF_INFO
    if isinstance(public_key, mlkem.MLKEM768PublicKey):
        # Call sites rewritten by pqc-sweep 0.2.x pass an ML-KEM-only key. Keep them working, but say so.
        warnings.warn(
            "ML-KEM-768-only public key: writing a v1 (non-hybrid) envelope. Re-run pqc-sweep and configure an "
            "X-Wing key to write hybrid v2 envelopes.",
            DeprecationWarning,
            stacklevel=3,
        )
        ss, ct = public_key.encapsulate()
        return ss, ct, V1_HEADER, V1_BINARY_MAGIC, _V1_HKDF_INFO
    raise TypeError("public_key must be an X-Wing public key (XWingPublicKey or 1216 raw bytes)")


def _plaintext(data) -> bytes:
    return data.encode("utf-8") if isinstance(data, str) else bytes(data)


class QuantumSafeHybridEnvelope:
    """Encrypt with X-Wing (X25519 + ML-KEM-768) + AES-256-GCM; decrypt PQC envelopes or fall back to RSA."""

    def __init__(self, legacy_oaep_hash: hashes.HashAlgorithm | None = None):
        self._legacy_hash = legacy_oaep_hash or hashes.SHA256()

    def encrypt(self, data, public_key) -> str:
        """Text envelope: ``pqc:v2:xwing:...``."""
        ss, kem_ct, header, _, info = _encapsulate(public_key)
        nonce = os.urandom(_NONCE_LEN)
        sealed = AESGCM(_derive_key(ss, info)).encrypt(nonce, _plaintext(data), header.encode("ascii"))
        return ":".join((header, _b64e(kem_ct), _b64e(nonce), _b64e(sealed)))

    def encrypt_bytes(self, data, public_key) -> bytes:
        """Binary envelope; a drop-in for ``rsa_public_key.encrypt(data, padding)``, which also returns bytes."""
        ss, kem_ct, _, magic, info = _encapsulate(public_key)
        nonce = os.urandom(_NONCE_LEN)
        sealed = AESGCM(_derive_key(ss, info)).encrypt(nonce, _plaintext(data), magic)
        return magic + kem_ct + nonce + sealed

    def decrypt(self, ciphertext, private_key, legacy_padding=None) -> bytes:
        """Decrypt a v2 or v1 PQC envelope (binary or text), or legacy RSA ciphertext.

        ``legacy_padding`` is the padding the RSA data was written with (rewritten call sites pass their
        original padding); it defaults to OAEP with this envelope's ``legacy_oaep_hash`` (SHA-256).
        """
        if isinstance(ciphertext, (bytes, bytearray, memoryview)):
            raw = bytes(ciphertext)
            if raw.startswith(BINARY_MAGIC) and len(raw) >= _BINARY_MIN_LEN:
                return self._decrypt_binary(raw, private_key, v2=True)
            if raw.startswith(V1_BINARY_MAGIC) and len(raw) >= _V1_BINARY_MIN_LEN:
                return self._decrypt_binary(raw, private_key, v2=False)
            if raw.startswith(PREFIX.encode("ascii")) or raw.startswith(V1_PREFIX.encode("ascii")):
                return self._decrypt_text(raw.decode("ascii"), private_key)
            return self._decrypt_legacy_rsa(raw, private_key, legacy_padding)
        if isinstance(ciphertext, str) and (ciphertext.startswith(PREFIX) or ciphertext.startswith(V1_PREFIX)):
            return self._decrypt_text(ciphertext, private_key)
        return self._decrypt_legacy_rsa(ciphertext, private_key, legacy_padding)

    @staticmethod
    def _pqc_key(private_key, v2: bool):
        _require_mlkem()
        if v2:
            key = _select_key(private_key, "xwing")
            if not isinstance(key, XWingPrivateKey):
                raise TypeError("v2 envelope requires an X-Wing private key")
            return key
        key = _select_key(private_key, "mlkem")
        if not isinstance(key, mlkem.MLKEM768PrivateKey):
            raise TypeError(f"v1 envelope requires the ML-KEM-768 private key it was written with (${V1_PRIVATE_KEY_ENV})")
        return key

    def _decrypt_binary(self, raw: bytes, private_key, v2: bool) -> bytes:
        magic, ct_len, info = (BINARY_MAGIC, XWING_CT_LEN, _HKDF_INFO) if v2 else (V1_BINARY_MAGIC, _MLKEM_CT_LEN, _V1_HKDF_INFO)
        key = self._pqc_key(private_key, v2)
        body = raw[len(magic):]
        kem_ct, nonce, sealed = body[:ct_len], body[ct_len:ct_len + _NONCE_LEN], body[ct_len + _NONCE_LEN:]
        return AESGCM(_derive_key(key.decapsulate(kem_ct), info)).decrypt(nonce, sealed, magic)

    def _decrypt_text(self, text: str, private_key) -> bytes:
        parts = text.split(":")
        header = ":".join(parts[:3])
        if len(parts) != 6 or header not in (HEADER, V1_HEADER):
            raise ValueError("unsupported or malformed pqc envelope")
        v2 = header == HEADER
        key = self._pqc_key(private_key, v2)
        kem_ct, nonce, sealed = (_b64d(p) for p in parts[3:])
        info = _HKDF_INFO if v2 else _V1_HKDF_INFO
        return AESGCM(_derive_key(key.decapsulate(kem_ct), info)).decrypt(nonce, sealed, header.encode("ascii"))

    def _decrypt_legacy_rsa(self, ciphertext, private_key, legacy_padding) -> bytes:
        key = _select_key(private_key, "rsa")
        if not isinstance(key, rsa.RSAPrivateKey):
            raise TypeError("legacy (non-PQC) value requires an RSA private key")
        raw = base64.b64decode(ciphertext) if isinstance(ciphertext, str) else bytes(ciphertext)
        if legacy_padding is None:
            legacy_padding = padding.OAEP(mgf=padding.MGF1(algorithm=self._legacy_hash), algorithm=self._legacy_hash, label=None)
        return key.decrypt(raw, legacy_padding)


# --- key loading -------------------------------------------------------------------------------------------

def _read(path: str | None, env: str, what: str) -> bytes:
    path = path or os.environ.get(env)
    if not path:
        raise RuntimeError(f"set {env} to the {what} file")
    with open(path, "rb") as fh:
        return fh.read()


@functools.cache
def load_pqc_public_key(path: str | None = None) -> XWingPublicKey:
    """Load the X-Wing public key (1216 raw bytes) from `path` or $PQC_XWING_PUBLIC_KEY."""
    return XWingPublicKey(_read(path, PUBLIC_KEY_ENV, "X-Wing public key"))


@functools.cache
def load_pqc_private_key(path: str | None = None) -> XWingPrivateKey:
    """Load the X-Wing private key (32-byte seed) from `path` or $PQC_XWING_PRIVATE_KEY."""
    return XWingPrivateKey(_read(path, PRIVATE_KEY_ENV, "X-Wing private key"))


@functools.cache
def load_mlkem_public_key(path: str | None = None):
    """v1 (pqc-sweep 0.2.x) loader: ML-KEM-768 public key (raw 1184 bytes or PEM) from $PQC_MLKEM768_PUBLIC_KEY."""
    _require_mlkem()
    blob = _read(path, V1_PUBLIC_KEY_ENV, "ML-KEM-768 public key")
    if len(blob) == _MLKEM_PK_LEN:
        return mlkem.MLKEM768PublicKey.from_public_bytes(blob)
    return serialization.load_pem_public_key(blob)


@functools.cache
def load_mlkem_private_key(path: str | None = None):
    """v1 (pqc-sweep 0.2.x) loader: ML-KEM-768 private key (64-byte seed) from $PQC_MLKEM768_PRIVATE_KEY."""
    _require_mlkem()
    blob = _read(path, V1_PRIVATE_KEY_ENV, "ML-KEM-768 private key")
    if len(blob) != _MLKEM_SEED_LEN:
        raise ValueError("expected a 64-byte ML-KEM-768 seed")
    return mlkem.MLKEM768PrivateKey.from_seed_bytes(blob)


def generate_keypair(out_dir: str) -> tuple[str, str]:
    """Write a fresh X-Wing key pair (raw 1216-byte public key, 0600 32-byte seed) for testing."""
    _require_mlkem()
    os.makedirs(out_dir, exist_ok=True)
    key = XWingPrivateKey.generate()
    pub_path = os.path.join(out_dir, "xwing_public.key")
    priv_path = os.path.join(out_dir, "xwing_private.key")
    with open(pub_path, "wb") as fh:
        fh.write(key.public_key().public_bytes_raw())
    fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(key.private_bytes_raw())
    return pub_path, priv_path


def envelope_length(max_plaintext_bytes: int) -> int:
    """Exact length of a text (pqc:v2:xwing) envelope for a plaintext of the given size."""

    def b64len(n: int) -> int:
        return 4 * ((n + 2) // 3)

    return len(HEADER) + 3 + b64len(XWING_CT_LEN) + b64len(_NONCE_LEN) + b64len(max_plaintext_bytes + _TAG_LEN)


def binary_envelope_length(max_plaintext_bytes: int) -> int:
    """Exact length in bytes of a binary envelope (encrypt_bytes) for a plaintext of the given size."""
    return _BINARY_MIN_LEN + max_plaintext_bytes
