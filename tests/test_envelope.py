"""Runtime envelope: X-Wing round trips (text and binary), RSA fallback, lazy keys, tamper rejection, fail-closed."""
from __future__ import annotations

import base64
import json
import os
import warnings

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mlkem, padding, rsa

import pqc_envelope as pe
from pqc_engine import column_width
from pqc_engine import envelope_length as engine_envelope_length

OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


@pytest.fixture(scope="module")
def keys(tmp_path_factory):
    pub, priv = pe.generate_keypair(str(tmp_path_factory.mktemp("keys")))
    return pe.load_pqc_public_key(pub), pe.load_pqc_private_key(priv)


@pytest.fixture(scope="module")
def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def test_round_trip_and_prefix(keys):
    pub, priv = keys
    token = pe.QuantumSafeHybridEnvelope().encrypt("client@example.com", pub)
    assert token.startswith("pqc:v2:xwing:")
    assert pe.QuantumSafeHybridEnvelope().decrypt(token, priv) == b"client@example.com"


def test_binary_round_trip(keys):
    pub, priv = keys
    blob = pe.QuantumSafeHybridEnvelope().encrypt_bytes(b"client@example.com", pub)
    assert isinstance(blob, bytes) and blob.startswith(pe.BINARY_MAGIC)
    assert pe.QuantumSafeHybridEnvelope().decrypt(blob, priv) == b"client@example.com"
    assert pe.QuantumSafeHybridEnvelope().decrypt(bytearray(blob), priv) == b"client@example.com"


@pytest.mark.parametrize("size", [0, 1, 254, 320, 1000])
def test_length_matches_formula(keys, size):
    env = pe.QuantumSafeHybridEnvelope()
    token = env.encrypt(b"x" * size, keys[0])
    assert len(token) == pe.envelope_length(size) == engine_envelope_length(size)
    blob = env.encrypt_bytes(b"x" * size, keys[0])
    assert len(blob) == pe.binary_envelope_length(size)
    if size <= 320:
        assert len(base64.b64encode(blob)) <= column_width(320) and len(token) <= column_width(320)


def test_rsa_fallback_bytes_and_base64(keys, rsa_key):
    legacy = rsa_key.public_key().encrypt(b"legacy-row", OAEP)
    env = pe.QuantumSafeHybridEnvelope()
    assert env.decrypt(legacy, {"pqc": keys[1], "rsa": rsa_key}) == b"legacy-row"
    assert env.decrypt(base64.b64encode(legacy).decode(), (keys[1], rsa_key)) == b"legacy-row"


def test_legacy_padding_is_respected(rsa_key):
    legacy = rsa_key.public_key().encrypt(b"pkcs1-row", padding.PKCS1v15())
    env = pe.QuantumSafeHybridEnvelope()
    assert env.decrypt(legacy, {"rsa": rsa_key}, legacy_padding=padding.PKCS1v15()) == b"pkcs1-row"
    with pytest.raises(ValueError):
        env.decrypt(legacy, {"rsa": rsa_key})  # default OAEP cannot read PKCS#1 v1.5 data


def test_pqc_key_loaded_lazily(keys, rsa_key):
    calls = []

    def loader():
        calls.append(1)
        return keys[1]

    env = pe.QuantumSafeHybridEnvelope()
    legacy = rsa_key.public_key().encrypt(b"old", OAEP)
    assert env.decrypt(legacy, {"pqc": loader, "rsa": rsa_key}, legacy_padding=OAEP) == b"old"
    assert calls == []  # legacy read never touched the post-quantum key
    blob = env.encrypt_bytes(b"new", keys[0])
    assert env.decrypt(blob, {"pqc": loader, "rsa": rsa_key}, legacy_padding=OAEP) == b"new"
    assert calls == [1]


def test_rsa_ciphertext_starting_with_magic_is_still_legacy(rsa_key):
    # RSA ciphertexts (<= 1024 bytes for <= 8192-bit keys) are shorter than any binary envelope.
    fake = pe.BINARY_MAGIC + b"\x00" * 252
    with pytest.raises(ValueError):
        pe.QuantumSafeHybridEnvelope().decrypt(fake, {"rsa": rsa_key})  # routed to RSA, which rejects it


def test_tamper_rejected(keys):
    pub, priv = keys
    token = pe.QuantumSafeHybridEnvelope().encrypt("x", pub)
    head, tail = token.rsplit(":", 1)
    flipped = ("B" if tail[0] != "B" else "C") + tail[1:]
    with pytest.raises(InvalidTag):
        pe.QuantumSafeHybridEnvelope().decrypt(f"{head}:{flipped}", priv)
    blob = bytearray(pe.QuantumSafeHybridEnvelope().encrypt_bytes(b"x", pub))
    blob[-1] ^= 1
    with pytest.raises(InvalidTag):
        pe.QuantumSafeHybridEnvelope().decrypt(bytes(blob), priv)


def test_wrong_key_type_rejected(keys, rsa_key):
    token = pe.QuantumSafeHybridEnvelope().encrypt("x", keys[0])
    with pytest.raises(TypeError):
        pe.QuantumSafeHybridEnvelope().decrypt(token, rsa_key)


def test_fails_closed_without_mlkem(monkeypatch, keys):
    monkeypatch.setattr(pe, "mlkem", None)
    with pytest.raises(RuntimeError):
        pe.QuantumSafeHybridEnvelope().encrypt("x", b"\x00" * 1216)
    with pytest.raises(RuntimeError):
        pe.QuantumSafeHybridEnvelope().encrypt_bytes(b"x", b"\x00" * 1216)


# --- X-Wing conformance (draft-connolly-cfrg-xwing-kem-11, Appendix C) ------------------------------------

VECTORS = json.load(open(os.path.join(os.path.dirname(__file__), "vectors", "xwing_draft11.json")))["vectors"]


@pytest.mark.parametrize("vec", VECTORS, ids=[v["seed"][:8] for v in VECTORS])
def test_xwing_keygen_matches_draft_vectors(vec):
    sk = pe.XWingPrivateKey(bytes.fromhex(vec["sk"]))
    assert sk.public_key().public_bytes_raw().hex() == vec["pk"]


@pytest.mark.parametrize("vec", VECTORS, ids=[v["seed"][:8] for v in VECTORS])
def test_xwing_decapsulation_matches_draft_vectors(vec):
    # cryptography's ML-KEM encapsulation takes no caller randomness, so the derandomised encapsulation
    # vectors can't be replayed; decapsulating the published ciphertext checks keygen + combiner end to end.
    sk = pe.XWingPrivateKey(bytes.fromhex(vec["sk"]))
    assert sk.decapsulate(bytes.fromhex(vec["ct"])).hex() == vec["ss"]


def test_xwing_encapsulate_decapsulate_agree():
    sk = pe.XWingPrivateKey.generate()
    ss, ct = sk.public_key().encapsulate()
    assert len(ct) == pe.XWING_CT_LEN == 1120 and len(ss) == 32
    assert sk.decapsulate(ct) == ss


def test_hybrid_needs_both_components():
    # Changing either half of the X-Wing ciphertext changes the shared secret.
    sk = pe.XWingPrivateKey.generate()
    ss, ct = sk.public_key().encapsulate()
    x_flipped = ct[:-1] + bytes([ct[-1] ^ 1])
    m_flipped = bytes([ct[0] ^ 1]) + ct[1:]
    assert sk.decapsulate(x_flipped) != ss
    assert sk.decapsulate(m_flipped) != ss  # ML-KEM implicit rejection yields an unrelated secret


def test_reads_v1_mlkem_only_envelopes(rsa_key):
    # Values written by pqc-sweep 0.2.x (ML-KEM-768 only) still decrypt with the ML-KEM key.
    mk = mlkem.MLKEM768PrivateKey.generate()
    env = pe.QuantumSafeHybridEnvelope()
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        v1_text = env.encrypt("old-pqc", mk.public_key())
        v1_blob = env.encrypt_bytes(b"old-pqc", mk.public_key())
    assert any(issubclass(w.category, DeprecationWarning) for w in caught)
    assert v1_text.startswith("pqc:v1:mlkem768:") and v1_blob.startswith(pe.V1_BINARY_MAGIC)
    xk = pe.XWingPrivateKey.generate()
    keys = {"pqc": xk, "mlkem": mk, "rsa": rsa_key}
    assert env.decrypt(v1_text, keys) == b"old-pqc"
    assert env.decrypt(v1_blob, keys) == b"old-pqc"
    v2 = env.encrypt_bytes(b"new", xk.public_key())
    assert env.decrypt(v2, keys) == b"new"
    with pytest.raises(TypeError):
        env.decrypt(v1_blob, {"pqc": xk})  # v1 needs the ML-KEM key it was written with


def test_v1_and_v2_headers_are_not_interchangeable():
    xk = pe.XWingPrivateKey.generate()
    token = pe.QuantumSafeHybridEnvelope().encrypt("x", xk.public_key())
    forged = token.replace("pqc:v2:xwing", "pqc:v1:mlkem768", 1)
    with pytest.raises((TypeError, ValueError)):
        pe.QuantumSafeHybridEnvelope().decrypt(forged, {"pqc": xk})
