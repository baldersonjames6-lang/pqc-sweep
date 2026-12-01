"""CBOM: CycloneDX 1.6 strict schema, PII redaction, determinism, DB sink properties, asset classification."""
from __future__ import annotations

import json

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

from pqc_engine import TaintTracker


def _cbom(repo):
    tracker = TaintTracker(repo)
    tracker.scan()
    return tracker.to_cbom()


def _by_name(cbom):
    return {c["name"]: c for c in cbom["components"]}


def test_strict_schema_valid(demo_repo):
    text = json.dumps(_cbom(demo_repo))
    assert JsonStrictValidator(SchemaVersion.V1_6).validate_str(text) is None


def test_quantum_level_and_db_sink(demo_repo):
    comps = _by_name(_cbom(demo_repo))
    assert set(comps) == {"RSA-2048", "RSA"}  # keygen+encrypt with a known key size; decrypt with a caller-supplied key
    enc = comps["RSA-2048"]
    algo = enc["cryptoProperties"]["algorithmProperties"]
    assert algo["nistQuantumSecurityLevel"] == 0
    assert algo["primitive"] == "pke" and algo["cryptoFunctions"] == ["encrypt", "keygen"]
    props = {p["name"]: p["value"] for p in enc["properties"]}
    assert props["pqc-sweep:db-sink"].startswith("PQC-001 client_secure_vault.secure_email <- main_pipeline.py:")
    assert comps["RSA"]["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"] == ["decrypt"]


def test_no_fixture_pii_in_cbom(demo_repo):
    text = json.dumps(_cbom(demo_repo))
    assert "@" not in text
    assert "<redacted>" in text and "client_email" in text  # column names kept, values removed


def test_serial_number_is_deterministic(demo_repo):
    assert _cbom(demo_repo)["serialNumber"] == _cbom(demo_repo)["serialNumber"]


SIGNING = """\
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def make_cert_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def sign(private_key, data):
    return private_key.sign(data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
"""


def test_signatures_and_keygen_only_are_classified(make_repo):
    repo = make_repo({"signer.py": SIGNING})
    tracker = TaintTracker(repo)
    tracker.scan()
    assert tracker.sinks == {}  # neither function encrypts its input
    cbom = tracker.to_cbom()
    assert JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(cbom)) is None
    comps = _by_name(cbom)
    assert comps["RSA-3072"]["cryptoProperties"]["algorithmProperties"]["primitive"] == "unknown"
    sig = comps["RSA-PSS"]["cryptoProperties"]["algorithmProperties"]
    assert sig["primitive"] == "signature" and sig["cryptoFunctions"] == ["sign"]
    remediation = {p["name"]: p["value"] for p in comps["RSA-PSS"]["properties"]}["pqc-sweep:remediation"]
    assert "ML-DSA" in remediation


PYCRYPTODOME = """\
from Crypto.Cipher import PKCS1_OAEP
from Crypto.PublicKey import ECC, RSA
from Crypto.Signature import pkcs1_15

RSA_KEY = RSA.generate(2048)
RSA_PUBLIC = PKCS1_OAEP.new(RSA_KEY.publickey())


def rsa_encrypt(value):
    return RSA_PUBLIC.encrypt(str(value).encode("utf-8")).hex()


def sign(key, h):
    return pkcs1_15.new(key).sign(h)


def ecc_key():
    return ECC.generate(curve="P-256")
"""


def test_pycryptodome_is_reported_not_rewritten(make_repo):
    from pqc_engine import mutate_repo

    tracker = TaintTracker(make_repo({"legacy.py": PYCRYPTODOME}))
    tracker.scan()
    cbom = tracker.to_cbom()
    assert JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(cbom)) is None
    comps = _by_name(cbom)
    assert {"RSA-2048 (PyCryptodome)", "RSA (PyCryptodome)", "RSA-PKCS1v15 (PyCryptodome)", "ECC-P-256 (PyCryptodome)"} <= set(comps)
    for comp in comps.values():
        remediation = {p["name"]: p["value"] for p in comp["properties"]}["pqc-sweep:remediation"]
        assert remediation.startswith("manual review: PyCryptodome")
    assert mutate_repo(tracker) == []
