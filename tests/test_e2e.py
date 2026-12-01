"""End to end: sweep the demo pipeline, run it against SQLite, read the vault back and decrypt."""
from __future__ import annotations

import base64
import os
import sqlite3
import subprocess
import sys

import pqc_envelope as pe
from pqc_engine import column_width
from tests.conftest import ROOT


def test_sweep_then_pipeline_writes_decryptable_ciphertext(demo_repo, tmp_path):
    sweep = subprocess.run([sys.executable, "pqc_cli.py", "--repo", demo_repo, "--strict"], capture_output=True, text=True, cwd=ROOT)
    assert sweep.returncode == 0, sweep.stdout + sweep.stderr
    sql = open(os.path.join(demo_repo, "migration.sql")).read()
    assert 'ALTER TABLE "client_secure_vault" ALTER COLUMN "secure_email" TYPE VARCHAR(2048);' in sql

    pub, priv = pe.generate_keypair(str(tmp_path / "keys"))
    db = tmp_path / "pipeline.db"
    env = dict(os.environ, PQC_MLKEM768_PUBLIC_KEY=pub, PQC_MLKEM768_PRIVATE_KEY=priv, PIPELINE_DB_URL=f"sqlite:///{db}")
    run = subprocess.run([sys.executable, "main_pipeline.py"], capture_output=True, text=True, cwd=demo_repo, env=env)
    assert run.returncode == 0, run.stderr
    assert "Batch processed." in run.stdout

    rows = sqlite3.connect(db).execute("SELECT client_email, secure_email FROM client_secure_vault").fetchall()
    assert len(rows) == 1
    plaintext, token = rows[0]
    raw = base64.b64decode(token)
    assert raw.startswith(pe.BINARY_MAGIC)
    assert len(raw) == pe.binary_envelope_length(len(plaintext.encode()))
    assert len(token) <= column_width(320)

    # The rewritten decrypt_pii reads the new value (ML-KEM) *and* legacy RSA values with the same call.
    check = (
        "import base64, sys\n"
        "from cryptography.hazmat.primitives import hashes\n"
        "from cryptography.hazmat.primitives.asymmetric import padding, rsa\n"
        "from crypto_utils import decrypt_pii\n"
        "rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
        "oaep = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)\n"
        "legacy = base64.b64encode(rsa_key.public_key().encrypt(b'legacy-row', oaep)).decode()\n"
        "print(decrypt_pii(sys.argv[1], rsa_key)); print(decrypt_pii(legacy, rsa_key))\n"
    )
    out = subprocess.run([sys.executable, "-c", check, token], capture_output=True, text=True, cwd=demo_repo, env=env)
    assert out.returncode == 0, out.stderr
    assert out.stdout.splitlines() == [plaintext, "legacy-row"]


def test_legacy_reads_work_without_mlkem_private_key(demo_repo):
    sweep = subprocess.run([sys.executable, "pqc_cli.py", "--repo", demo_repo], capture_output=True, text=True, cwd=ROOT)
    assert sweep.returncode == 0, sweep.stdout + sweep.stderr
    check = (
        "import base64\n"
        "from cryptography.hazmat.primitives import hashes\n"
        "from cryptography.hazmat.primitives.asymmetric import padding, rsa\n"
        "from crypto_utils import decrypt_pii\n"
        "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
        "oaep = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)\n"
        "print(decrypt_pii(base64.b64encode(k.public_key().encrypt(b'old', oaep)).decode(), k))\n"
    )
    env = {k: v for k, v in os.environ.items() if not k.startswith("PQC_MLKEM768")}
    out = subprocess.run([sys.executable, "-c", check], capture_output=True, text=True, cwd=demo_repo, env=env)
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == "old"


def test_strict_exits_2_on_unresolved(make_repo):
    repo = make_repo(
        {
            "crypto_utils.py": "from cryptography.hazmat.primitives import hashes\n"
            "from cryptography.hazmat.primitives.asymmetric import padding\n\n"
            "def enc(public_key, x):\n"
            "    return public_key.encrypt(x, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))\n",
            "main.py": "import pandas as pd\nfrom crypto_utils import enc\n\ndef run(key):\n"
            "    df = pd.DataFrame({'a': ['x']})\n    df['b'] = enc(key, df['a'])\n    return df\n",
        }
    )
    out = subprocess.run([sys.executable, "pqc_cli.py", "--repo", repo, "--strict", "--dry-run"], capture_output=True, text=True, cwd=ROOT)
    assert out.returncode == 2, out.stdout
    assert "UNRESOLVED" in out.stdout
