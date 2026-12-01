"""Runtime envelope: ML-KEM round trip, RSA-OAEP fallback, tamper rejection, fail-closed."""
from __future__ import annotations

import base64

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

import pqc_envelope as pe
from pqc_engine import envelope_length as engine_envelope_length


@pytest.fixture(scope="module")
def keys(tmp_path_factory):
    pub, priv = pe.generate_keypair(str(tmp_path_factory.mktemp("keys")))
    return pe.load_mlkem_public_key(pub), pe.load_mlkem_private_key(priv)


@pytest.fixture(scope="module")
def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def test_round_trip_and_prefix(keys):
    pub, priv = keys
    token = pe.QuantumSafeHybridEnvelope().encrypt("client@example.com", pub)
    assert token.startswith("pqc:v1:mlkem768:")
    assert pe.QuantumSafeHybridEnvelope().decrypt(token, priv) == b"client@example.com"


@pytest.mark.parametrize("size", [0, 1, 254, 320, 1000])
def test_length_matches_formula(keys, size):
    token = pe.QuantumSafeHybridEnvelope().encrypt(b"x" * size, keys[0])
    assert len(token) == pe.envelope_length(size) == engine_envelope_length(size)


def test_rsa_fallback_bytes_and_base64(keys, rsa_key):
    oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    legacy = rsa_key.public_key().encrypt(b"legacy-row", oaep)
    env = pe.QuantumSafeHybridEnvelope()
    assert env.decrypt(legacy, {"mlkem": keys[1], "rsa": rsa_key}) == b"legacy-row"
    assert env.decrypt(base64.b64encode(legacy).decode(), (keys[1], rsa_key)) == b"legacy-row"


def test_tamper_rejected(keys):
    pub, priv = keys
    token = pe.QuantumSafeHybridEnvelope().encrypt("x", pub)
    head, tail = token.rsplit(":", 1)
    flipped = ("B" if tail[0] != "B" else "C") + tail[1:]
    with pytest.raises(Exception):
        pe.QuantumSafeHybridEnvelope().decrypt(f"{head}:{flipped}", priv)


def test_wrong_key_type_rejected(keys, rsa_key):
    token = pe.QuantumSafeHybridEnvelope().encrypt("x", keys[0])
    with pytest.raises(TypeError):
        pe.QuantumSafeHybridEnvelope().decrypt(token, rsa_key)


def test_fails_closed_without_mlkem(monkeypatch, keys):
    monkeypatch.setattr(pe, "mlkem", None)
    with pytest.raises(RuntimeError):
        pe.QuantumSafeHybridEnvelope().encrypt("x", b"\x00" * 1184)
