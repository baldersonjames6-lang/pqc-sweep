"""Shared fixtures for the pqc-sweep test suite."""
from __future__ import annotations

import os
import shutil
import sys
import textwrap

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURES = os.path.join(ROOT, "tests", "fixtures")
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

# Standard RSA helper used by most taint/DDL tests: encrypts its input with RSA-OAEP.
CRYPTO_UTILS = """\
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

def encrypt_pii(data_string):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    return public_key.encrypt(data_string.encode(), padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
"""


@pytest.fixture
def make_repo(tmp_path):
    """Write {relpath: source} into a fresh directory and return its path."""

    def _make(files: dict[str, str]) -> str:
        repo = tmp_path / "repo"
        repo.mkdir(exist_ok=True)
        for rel, src in files.items():
            path = repo / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(textwrap.dedent(src))
        return str(repo)

    return _make


@pytest.fixture
def demo_repo(tmp_path):
    """A pristine copy of tests/fixtures/demo_pipeline."""
    dest = tmp_path / "demo_pipeline"
    shutil.copytree(os.path.join(FIXTURES, "demo_pipeline"), dest)
    return str(dest)


@pytest.fixture
def scan(make_repo):
    """Build a repo, run the TaintTracker and return (tracker, findings)."""
    from pqc_engine import TaintTracker

    def _scan(files: dict[str, str]):
        repo = make_repo(files)
        tracker = TaintTracker(repo)
        return tracker, tracker.scan()

    return _scan
