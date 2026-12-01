"""Safety properties found while testing against real public repositories."""
from __future__ import annotations

import subprocess
import sys

from pqc_engine import TaintTracker, mutate_repo, review_notes
from tests.conftest import ROOT

TRANSPORT = (
    "from cryptography.hazmat.primitives import hashes, serialization\n"
    "from cryptography.hazmat.primitives.asymmetric import padding\n\n"
    "def wrap_for_station(symmetric_key, station_pem):\n"
    "    station_pk = serialization.load_pem_public_key(station_pem)\n"
    "    return station_pk.encrypt(symmetric_key, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))\n"
)


def test_review_note_when_recipient_key_is_external(make_repo):
    tracker = TaintTracker(make_repo({"transport.py": TRANSPORT}))
    tracker.scan()
    notes = review_notes(tracker.modules["transport"])
    assert len(notes) == 1 and "station_pk" in notes[0] and "key transport" in notes[0]


def test_no_review_note_for_locally_generated_key(demo_repo):
    tracker = TaintTracker(demo_repo)
    tracker.scan()
    assert review_notes(tracker.modules["crypto_utils"]) == []


def test_dry_run_lists_planned_rewrites_and_reviews(make_repo):
    repo = make_repo({"transport.py": TRANSPORT})
    out = subprocess.run([sys.executable, "pqc_cli.py", "--repo", repo, "--dry-run"], capture_output=True, text=True, cwd=ROOT)
    assert out.returncode == 0, out.stderr
    assert "WOULD REWRITE transport.py: encrypt x1, decrypt x0" in out.stdout
    assert "REVIEW  transport.py:6 wrap_for_station()" in out.stdout
    assert open(f"{repo}/transport.py").read() == TRANSPORT  # untouched


def test_crlf_line_endings_preserved(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "transport.py").write_bytes(TRANSPORT.replace("\n", "\r\n").encode())
    tracker = TaintTracker(str(repo))
    tracker.scan()
    assert mutate_repo(tracker)[0]["mutated"]
    data = (repo / "transport.py").read_bytes()
    assert b"encrypt_bytes" in data
    assert data.count(b"\r\n") == data.count(b"\n")  # every line still CRLF


def test_unparseable_and_non_utf8_files_are_skipped_not_fatal(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "broken.py").write_text("def f(:\n")
    (repo / "latin1.py").write_bytes("name = 'caf\xe9'\n".encode("latin-1"))
    (repo / "transport.py").write_text(TRANSPORT)
    tracker = TaintTracker(str(repo))
    tracker.scan()
    assert sorted(tracker.skipped_files) == ["broken.py: SyntaxError", "latin1.py: UnicodeDecodeError"]
    assert "transport" in tracker.modules
