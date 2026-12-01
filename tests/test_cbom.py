"""CBOM: CycloneDX 1.6 strict schema, PII redaction, determinism, DB sink properties."""
from __future__ import annotations

import json

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

from pqc_engine import TaintTracker


def _cbom(repo):
    tracker = TaintTracker(repo)
    tracker.scan()
    return tracker.to_cbom()


def test_strict_schema_valid(demo_repo):
    text = json.dumps(_cbom(demo_repo))
    assert JsonStrictValidator(SchemaVersion.V1_6).validate_str(text) is None


def test_quantum_level_and_db_sink(demo_repo):
    cbom = _cbom(demo_repo)
    comp = cbom["components"][0]
    assert comp["name"] == "RSA-2048"
    assert comp["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0
    props = {p["name"]: p["value"] for p in comp["properties"]}
    assert props["pqc-sweep:db-sink"].startswith("PQC-001 client_secure_vault.secure_email <- main_pipeline.py:")


def test_no_fixture_pii_in_cbom(demo_repo):
    text = json.dumps(_cbom(demo_repo))
    assert "@" not in text
    assert "<redacted>" in text and "client_email" in text  # column names kept, values removed


def test_serial_number_is_deterministic(demo_repo):
    assert _cbom(demo_repo)["serialNumber"] == _cbom(demo_repo)["serialNumber"]
