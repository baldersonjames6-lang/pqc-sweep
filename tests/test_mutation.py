"""Rewriting: call-site rules, comment preservation, fallback warning, safety (never touch key generation), idempotency."""
from __future__ import annotations

import subprocess
import sys

import pytest

import pqc_engine
from pqc_engine import TaintTracker, mutate_repo, mutate_source
from tests.conftest import ROOT

ENVELOPE_IMPORT = "from pqc_envelope import QuantumSafeHybridEnvelope, load_mlkem_private_key, load_mlkem_public_key"

COMMENTED = '''\
"""Crypto helpers."""
from __future__ import annotations

# Developer note: keep this import block tidy
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives import hashes


def encrypt_pii(data_string):
    # Generate the key pair (legacy)
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)  # TODO rotate
    public_key = private_key.public_key()
    # Encrypt with OAEP
    ciphertext = public_key.encrypt(
        data_string.encode(),
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    return ciphertext  # caller stores this


def untouched():
    # this comment must survive verbatim
    return 42
'''

# Real-world shapes (taken from public repos): keys passed in, keys on self, padding in a variable,
# PKCS1v15, key generation helpers and signatures that must NOT be rewritten.
REALISTIC = '''\
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15

OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def asym_encrypt(public_key, message):
    """Use public_key to encrypt message."""
    return public_key.encrypt(message, OAEP)


def asym_decrypt(private_key, encrypted):
    return private_key.decrypt(encrypted, padding=OAEP)


class Vault:
    def __init__(self, public_key, private_key):
        self.public_key = public_key
        self.private_key = private_key

    def seal(self, data):
        return self.public_key.encrypt(data, PKCS1v15())

    def open(self, blob):
        return self.private_key.decrypt(blob, PKCS1v15())


def generate_keys(key_size=2048):
    """Key generation helper: must be left exactly as is."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    return private_key, private_key.public_key()


def sign(private_key, data):
    return private_key.sign(data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
'''


def _mod(repo, name="crypto_utils"):
    tracker = TaintTracker(repo)
    tracker.scan()
    return tracker, tracker.modules[name]


def test_libcst_preserves_comments(make_repo):
    _, mod = _mod(make_repo({"crypto_utils.py": COMMENTED}))
    new, mutated, skipped, rewriter = mutate_source(mod.source, mod.relpath, mod, prefer_cst=True)
    assert rewriter == "libcst" and mutated == ["encrypt_pii (encrypt x1)"] and skipped == []
    for comment in (
        "# Developer note: keep this import block tidy",
        "# Generate the key pair (legacy)",
        "# TODO rotate",
        "# Encrypt with OAEP",
        "# caller stores this",
        "# this comment must survive verbatim",
    ):
        assert comment in new, comment
    assert '"""Crypto helpers."""' in new
    assert "rsa" not in new and "padding" not in new  # unused rsa/padding imports dropped
    assert "QuantumSafeHybridEnvelope().encrypt_bytes(data_string.encode(), load_mlkem_public_key())" in new
    assert "generate_private_key" not in new and "public_key()" not in new.replace("load_mlkem_public_key()", "")
    lines = new.splitlines()
    assert lines.index("from __future__ import annotations") < lines.index(ENVELOPE_IMPORT)
    compile(new, "crypto_utils.py", "exec")


def test_ast_fallback_drops_comments_but_is_valid(make_repo):
    _, mod = _mod(make_repo({"crypto_utils.py": COMMENTED}))
    new, mutated, _, rewriter = mutate_source(mod.source, mod.relpath, mod, prefer_cst=False)
    assert rewriter == "ast" and mutated == ["encrypt_pii (encrypt x1)"]
    assert "# Generate the key pair" not in new
    assert "QuantumSafeHybridEnvelope().encrypt_bytes(data_string.encode(), load_mlkem_public_key())" in new
    assert "generate_private_key" not in new
    compile(new, "crypto_utils.py", "exec")


@pytest.mark.parametrize("prefer_cst", [True, False])
def test_realistic_call_sites(make_repo, prefer_cst):
    _, mod = _mod(make_repo({"crypto_utils.py": REALISTIC}))
    new, mutated, _, _ = mutate_source(mod.source, mod.relpath, mod, prefer_cst=prefer_cst)
    assert sorted(mutated) == sorted(
        ["asym_encrypt (encrypt x1)", "asym_decrypt (decrypt x1)", "Vault.seal (encrypt x1)", "Vault.open (decrypt x1)"]
    )
    norm = new.replace('"', "'")
    assert "QuantumSafeHybridEnvelope().encrypt_bytes(message, load_mlkem_public_key())" in norm
    assert "QuantumSafeHybridEnvelope().decrypt(encrypted, {'mlkem': load_mlkem_private_key, 'rsa': private_key}, legacy_padding=OAEP)" in norm
    assert "QuantumSafeHybridEnvelope().encrypt_bytes(data, load_mlkem_public_key())" in norm
    assert "QuantumSafeHybridEnvelope().decrypt(blob, {'mlkem': load_mlkem_private_key, 'rsa': self.private_key}, legacy_padding=PKCS1v15())" in norm
    # key generation helper and signatures untouched; padding still imported because OAEP/PSS still use it
    assert "private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)" in new
    assert "private_key.public_key()" in new  # (ast fallback re-renders the tuple with parentheses)
    assert "private_key.sign(data, padding.PSS(" in new
    assert "from cryptography.hazmat.primitives.asymmetric import padding, rsa" in new
    compile(new, "crypto_utils.py", "exec")


@pytest.mark.parametrize("prefer_cst", [True, False])
def test_key_generation_only_is_never_rewritten(make_repo, prefer_cst):
    src = (
        "from cryptography.hazmat.primitives.asymmetric import rsa\n\n"
        "def generate_tls_key(self_signed=True):\n"
        "    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
        "    save(private_key)\n"
        "    return private_key\n"
    )
    _, mod = _mod(make_repo({"crypto_utils.py": src}))
    new, mutated, skipped, _ = mutate_source(mod.source, mod.relpath, mod, prefer_cst=prefer_cst)
    assert new is None and mutated == [] and skipped == []


def test_key_still_used_after_rewrite_is_kept(make_repo):
    src = (
        "from cryptography.hazmat.primitives import hashes\n"
        "from cryptography.hazmat.primitives.asymmetric import padding, rsa\n\n"
        "def roundtrip(data):\n"
        "    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
        "    public_key = private_key.public_key()\n"
        "    oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)\n"
        "    ct = public_key.encrypt(data, oaep)\n"
        "    return private_key.decrypt(ct, oaep)\n"
    )
    _, mod = _mod(make_repo({"crypto_utils.py": src}))
    new, mutated, _, _ = mutate_source(mod.source, mod.relpath, mod, prefer_cst=True)
    assert mutated == ["roundtrip (decrypt x1, encrypt x1)"]
    assert "private_key = rsa.generate_private_key(" in new  # still the RSA fallback key for decrypt
    assert "public_key = private_key.public_key()" not in new  # no longer used
    compile(new, "crypto_utils.py", "exec")


def test_cli_warns_when_libcst_missing(demo_repo):
    out = subprocess.run(
        [sys.executable, "-c", "import sys; sys.modules['libcst'] = None; import pqc_cli; sys.exit(pqc_cli.main(sys.argv[1:]))", "--repo", demo_repo],
        capture_output=True, text=True, cwd=ROOT,
    )
    assert out.returncode == 0, out.stderr
    assert "WARNING: libcst not installed" in out.stdout
    assert "[ast, comments NOT preserved]" in out.stdout


def test_cli_reports_libcst(demo_repo):
    out = subprocess.run([sys.executable, "pqc_cli.py", "--repo", demo_repo], capture_output=True, text=True, cwd=ROOT)
    assert out.returncode == 0, out.stderr
    assert "[libcst, comments preserved]" in out.stdout
    src = open(f"{demo_repo}/crypto_utils.py").read()
    assert "# This is the cryptographic sink our engine needs to find" in src
    assert "# RSA-OAEP encrypt the value and store it as base64 text" in src
    assert "# Downstream readers decrypt with the RSA private key" in src


@pytest.mark.parametrize("prefer_cst", [True, False])
def test_second_run_is_noop(make_repo, prefer_cst):
    repo = make_repo({"crypto_utils.py": COMMENTED})
    tracker, _ = _mod(repo)
    mutate_repo(tracker, prefer_cst=prefer_cst)
    first = open(f"{repo}/crypto_utils.py").read()
    tracker2 = TaintTracker(repo)
    tracker2.scan()
    assert tracker2.sinks == {} and tracker2.assets == []
    assert mutate_repo(tracker2, prefer_cst=prefer_cst) == []
    assert open(f"{repo}/crypto_utils.py").read() == first


def test_same_named_method_not_mutated(make_repo):
    src = COMMENTED + (
        "\n\nclass Other:\n"
        "    def encrypt_pii(self, value):\n"
        "        # unrelated method with the same name\n"
        "        return value.encrypt()\n"
    )
    _, mod = _mod(make_repo({"crypto_utils.py": src}))
    new, mutated, _, _ = mutate_source(mod.source, mod.relpath, mod, prefer_cst=True)
    assert mutated == ["encrypt_pii (encrypt x1)"]
    assert "        return value.encrypt()\n" in new and "# unrelated method with the same name" in new


def test_non_rsa_encrypt_calls_ignored(make_repo):
    src = (
        "from cryptography.fernet import Fernet\n"
        "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n\n"
        "def sym(key, nonce, data):\n"
        "    return Fernet(key).encrypt(data), AESGCM(key).encrypt(nonce, data, None)\n"
    )
    tracker, mod = _mod(make_repo({"crypto_utils.py": src}))
    assert tracker.assets == [] and mutate_repo(tracker) == []


def test_ecc_is_reported_not_mutated(make_repo):
    src = (
        "from cryptography.hazmat.primitives.asymmetric import ec\n\n"
        "def sign(data):\n"
        "    key = ec.generate_private_key(ec.SECP256R1())\n"
        "    return key.sign(data, ec.ECDSA(None))\n"
    )
    tracker, _ = _mod(make_repo({"signer.py": src}), "signer")
    assert tracker.assets[0]["algorithm"] == "ECC" and tracker.assets[0]["curve"] == "SECP256R1"
    assert mutate_repo(tracker) == []


def test_libcst_flag_reflects_import():
    assert pqc_engine.cst_available() is True
