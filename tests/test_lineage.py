"""Data-flow lineage: taint follows DataFrame reassignment (out = df) to the DB sink."""
from __future__ import annotations

import os

from pqc_engine import TaintTracker, generate_ddl_diff
from tests.conftest import CRYPTO_UTILS

HEAD = (
    "import pandas as pd\n"
    "from crypto_utils import encrypt_pii\n\n"
    "def run(engine):\n"
    "    df = pd.DataFrame({'client_email': ['a@example.com']})\n"
    "    df['secure_email'] = df['client_email'].apply(encrypt_pii)\n"
)


def _writes(scan, body: str, extra: dict | None = None):
    files = {"crypto_utils.py": CRYPTO_UTILS, "main.py": HEAD + "".join(f"    {line}\n" for line in body.strip().splitlines())}
    files.update(extra or {})
    _, findings = scan(files)
    return findings[0]["db_writes"]


def _targets(writes):
    return [(w["table"], w["column"]) for w in writes]


def test_plain_rename(scan):
    writes = _writes(scan, "out = df\nout.to_sql('client_secure_vault', con=engine)")
    assert _targets(writes) == [("client_secure_vault", "secure_email")]
    assert writes[0]["lineage"] == ["df['secure_email']", "out['secure_email']"]


def test_rename_chain(scan):
    writes = _writes(scan, "a = df\nb = a\nfinal = b\nfinal.to_sql('vault', con=engine)")
    assert _targets(writes) == [("vault", "secure_email")]
    assert writes[0]["lineage"] == ["df['secure_email']", "a['secure_email']", "b['secure_email']", "final['secure_email']"]


def test_frame_preserving_methods(scan):
    writes = _writes(scan, "out = df.copy().reset_index(drop=True).dropna()\nout.to_sql('vault', con=engine)")
    assert _targets(writes) == [("vault", "secure_email")]


def test_column_rename_transfers_taint(scan):
    writes = _writes(scan, "out = df.rename(columns={'secure_email': 'email_ct'})\nout.to_sql('vault', con=engine)")
    assert _targets(writes) == [("vault", "email_ct")]


def test_column_subset_keeps_taint(scan):
    writes = _writes(scan, "out = df[['secure_email']]\nout.to_sql('vault', con=engine)")
    assert _targets(writes) == [("vault", "secure_email")]


def test_subset_without_column_drops_taint(scan):
    assert _writes(scan, "out = df[['client_email']]\nout.to_sql('raw', con=engine)") == []


def test_drop_column_drops_taint(scan):
    assert _writes(scan, "out = df.drop(columns=['secure_email'])\nout.to_sql('raw', con=engine)") == []


def test_unknown_transform_does_not_propagate(scan):
    assert _writes(scan, "out = df.pivot_table(index='client_email')\nout.to_sql('agg', con=engine)") == []


def test_alias_made_before_taint_is_not_tainted(scan):
    src = (
        "import pandas as pd\nfrom crypto_utils import encrypt_pii\n\n"
        "def run(engine):\n"
        "    df = pd.DataFrame({'client_email': ['a@example.com']})\n"
        "    early = df[['client_email']]\n"
        "    df['secure_email'] = df['client_email'].apply(encrypt_pii)\n"
        "    early.to_sql('raw', con=engine)\n"
    )
    _, findings = scan({"crypto_utils.py": CRYPTO_UTILS, "main.py": src})
    assert findings[0]["db_writes"] == []


def test_rebinding_original_kills_taint(scan):
    writes = _writes(scan, "out = df\ndf = pd.read_csv('other.csv')\ndf.to_sql('other', con=engine)\nout.to_sql('vault', con=engine)")
    assert _targets(writes) == [("vault", "secure_email")]


def test_unimported_helper_is_not_guessed(scan):
    writes = _writes(
        scan,
        "out = df.copy()\npersist(out, engine)",
        extra={"sinks.py": "def persist(frame, engine):\n    staged = frame\n    staged.to_sql('vault_helper', con=engine)\n"},
    )
    assert writes == []  # `persist` is not imported in main.py, so it must not be resolved by name alone


def test_rename_then_imported_helper(scan, make_repo):
    main = HEAD.replace("from crypto_utils import encrypt_pii\n", "from crypto_utils import encrypt_pii\nfrom sinks import persist\n")
    main += "    out = df.copy()\n    persist(out, engine)\n"
    repo = make_repo(
        {
            "crypto_utils.py": CRYPTO_UTILS,
            "sinks.py": "def persist(frame, engine):\n    staged = frame\n    staged.to_sql('vault_helper', con=engine)\n",
            "main.py": main,
        }
    )
    findings = TaintTracker(repo).scan()
    writes = findings[0]["db_writes"]
    assert _targets(writes) == [("vault_helper", "secure_email")]
    assert writes[0]["lineage"] == ["df['secure_email']", "out['secure_email']", "frame['secure_email']", "staged['secure_email']"]
    result = generate_ddl_diff(findings, os.path.join(repo, "m.sql"))
    assert result["alters"] == ['ALTER TABLE "vault_helper" ALTER COLUMN "secure_email" TYPE VARCHAR(2048);']


def test_lineage_shown_in_cli_text(scan):
    writes = _writes(scan, "out = df\nout.to_sql('vault', con=engine)")
    assert TaintTracker.write_text(writes[0]).endswith("via df['secure_email'] -> out['secure_email']")
