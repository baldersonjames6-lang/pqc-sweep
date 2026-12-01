"""AST/CST mutation: comment preservation, fallback warning, safety reverts, idempotency."""
from __future__ import annotations

import ast
import subprocess
import sys

import pytest

import pqc_engine
from pqc_engine import TaintTracker, mutate_repo, mutate_source
from tests.conftest import ROOT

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


def _sinks(repo):
    tracker = TaintTracker(repo)
    tracker.scan()
    mod = tracker.modules["crypto_utils"]
    return tracker, mod, {q: s for (m, q), s in tracker.sinks.items() if m == "crypto_utils"}


def test_libcst_preserves_comments(make_repo):
    repo = make_repo({"crypto_utils.py": COMMENTED})
    _, mod, sinks = _sinks(repo)
    new, mutated, skipped, rewriter = mutate_source(mod.source, mod.relpath, sinks, mod.crypto_aliases, prefer_cst=True)
    assert rewriter == "libcst" and mutated == ["encrypt_pii"] and skipped == []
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
    assert "rsa." not in new and "import padding\n" in new  # rsa alias dropped, padding kept
    assert "QuantumSafeHybridEnvelope().encrypt(data_string.encode(), load_mlkem_public_key())" in new
    # envelope import lands after the docstring and __future__ import
    lines = new.splitlines()
    assert lines.index("from __future__ import annotations") < lines.index(
        "from pqc_envelope import QuantumSafeHybridEnvelope, load_mlkem_public_key"
    )
    compile(new, "crypto_utils.py", "exec")


def test_ast_fallback_drops_comments_but_is_valid(make_repo):
    repo = make_repo({"crypto_utils.py": COMMENTED})
    _, mod, sinks = _sinks(repo)
    new, mutated, _, rewriter = mutate_source(mod.source, mod.relpath, sinks, mod.crypto_aliases, prefer_cst=False)
    assert rewriter == "ast" and mutated == ["encrypt_pii"]
    assert "# Generate the key pair" not in new
    assert "QuantumSafeHybridEnvelope().encrypt(data_string.encode(), load_mlkem_public_key())" in new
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
    assert "# Mocking the return for the sake of the AST" in src


@pytest.mark.parametrize("prefer_cst", [True, False])
def test_reverts_when_key_still_used(make_repo, prefer_cst):
    src = (
        "from cryptography.hazmat.primitives.asymmetric import rsa\n\n"
        "def encrypt_pii(data):\n"
        "    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
        "    save(private_key)\n"
        "    return data\n"
    )
    repo = make_repo({"crypto_utils.py": src})
    _, mod, sinks = _sinks(repo)
    new, mutated, skipped, _ = mutate_source(mod.source, mod.relpath, sinks, mod.crypto_aliases, prefer_cst=prefer_cst)
    assert new is None and mutated == []
    assert skipped and "still references private_key" in skipped[0]


@pytest.mark.parametrize("prefer_cst", [True, False])
def test_second_run_is_noop(make_repo, prefer_cst):
    repo = make_repo({"crypto_utils.py": COMMENTED})
    tracker, _, _ = _sinks(repo)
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
        "        return value\n"
    )
    repo = make_repo({"crypto_utils.py": src})
    _, mod, sinks = _sinks(repo)
    new, mutated, _, _ = mutate_source(mod.source, mod.relpath, sinks, mod.crypto_aliases, prefer_cst=True)
    assert mutated == ["encrypt_pii"]
    assert "        return value\n" in new and "# unrelated method with the same name" in new


def test_ecc_is_reported_not_mutated(make_repo):
    src = (
        "from cryptography.hazmat.primitives.asymmetric import ec\n\n"
        "def sign(data):\n"
        "    key = ec.generate_private_key(ec.SECP256R1())\n"
        "    return key.sign(data, None)\n"
    )
    repo = make_repo({"signer.py": src})
    tracker = TaintTracker(repo)
    tracker.scan()
    assert tracker.assets[0]["algorithm"] == "ECC" and tracker.assets[0]["curve"] == "SECP256R1"
    assert mutate_repo(tracker) == [{"file": "signer.py", "mutated": [], "skipped": [], "rewriter": "libcst"}]


def test_libcst_flag_reflects_import():
    assert pqc_engine.cst_available() is True
