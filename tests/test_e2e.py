"""End to end: sweep the demo pipeline, run it against SQLite, read the vault back and decrypt."""
from __future__ import annotations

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
    env = dict(os.environ, PQC_MLKEM768_PUBLIC_KEY=pub, PIPELINE_DB_URL=f"sqlite:///{db}")
    run = subprocess.run([sys.executable, "main_pipeline.py"], capture_output=True, text=True, cwd=demo_repo, env=env)
    assert run.returncode == 0, run.stderr
    assert "Batch processed." in run.stdout

    rows = sqlite3.connect(db).execute("SELECT client_email, secure_email FROM client_secure_vault").fetchall()
    assert len(rows) == 1
    plaintext, token = rows[0]
    assert token.startswith("pqc:v1:mlkem768:")
    assert len(token) <= column_width(320)
    assert pe.QuantumSafeHybridEnvelope().decrypt(token, pe.load_mlkem_private_key(priv)) == plaintext.encode()


def test_strict_exits_2_on_unresolved(make_repo):
    repo = make_repo(
        {
            "crypto_utils.py": "from cryptography.hazmat.primitives.asymmetric import rsa\n\ndef enc(x):\n"
            "    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n    return b''\n",
            "main.py": "import pandas as pd\nfrom crypto_utils import enc\n\ndef run():\n"
            "    df = pd.DataFrame({'a': ['x']})\n    df['b'] = df['a'].apply(enc)\n    return df\n",
        }
    )
    out = subprocess.run([sys.executable, "pqc_cli.py", "--repo", repo, "--strict", "--dry-run"], capture_output=True, text=True, cwd=ROOT)
    assert out.returncode == 2
    assert "UNRESOLVED" in out.stdout
