"""DDL generation against mocked pandas.to_sql and SQLAlchemy ORM sinks."""
from __future__ import annotations

import os

import pytest

from pqc_engine import alter_column_sql, column_width, envelope_length, generate_ddl_diff
from tests.conftest import CRYPTO_UTILS


def _pipeline(body: str, header: str = "") -> str:
    return (
        "import pandas as pd\n"
        "from crypto_utils import encrypt_pii\n"
        f"{header}\n"
        "def run(engine):\n"
        "    df = pd.DataFrame({'client_email': ['a@example.com']})\n"
        "    df['secure_email'] = df['client_email'].apply(encrypt_pii)\n"
        + "".join(f"    {line}\n" for line in body.strip().splitlines())
    )


def _ddl(scan, tmp_path, files, **kwargs):
    tracker, findings = scan(files)
    out = tmp_path / "migration.sql"
    result = generate_ddl_diff(findings, str(out), **kwargs)
    return findings, result, out.read_text()


def test_positional_table_name(scan, tmp_path):
    files = {"crypto_utils.py": CRYPTO_UTILS, "main.py": _pipeline("df.to_sql('client_secure_vault', con=engine, if_exists='append')")}
    findings, result, sql = _ddl(scan, tmp_path, files)
    assert result["alters"] == ['ALTER TABLE "client_secure_vault" ALTER COLUMN "secure_email" TYPE VARCHAR(2048);']
    assert result["unresolved"] == []
    assert "BEGIN;" in sql and "COMMIT;" in sql
    assert '"df"' not in sql  # the DataFrame variable is no longer used as a table placeholder


def test_keyword_table_name(scan, tmp_path):
    files = {"crypto_utils.py": CRYPTO_UTILS, "main.py": _pipeline("df.to_sql(name='vault_kw', con=engine)")}
    _, result, _ = _ddl(scan, tmp_path, files)
    assert result["alters"] == ['ALTER TABLE "vault_kw" ALTER COLUMN "secure_email" TYPE VARCHAR(2048);']


def test_schema_qualified_table(scan, tmp_path):
    files = {"crypto_utils.py": CRYPTO_UTILS, "main.py": _pipeline("df.to_sql('vault', engine, schema='pii', if_exists='append')")}
    _, result, _ = _ddl(scan, tmp_path, files)
    assert result["alters"] == ['ALTER TABLE "pii"."vault" ALTER COLUMN "secure_email" TYPE VARCHAR(2048);']


def test_table_name_from_local_variable(scan, tmp_path):
    files = {"crypto_utils.py": CRYPTO_UTILS, "main.py": _pipeline("table = 'vault_local'\ndf.to_sql(table, con=engine)")}
    _, result, _ = _ddl(scan, tmp_path, files)
    assert result["alters"] == ['ALTER TABLE "vault_local" ALTER COLUMN "secure_email" TYPE VARCHAR(2048);']


def test_table_name_from_module_constant(scan, tmp_path):
    files = {"crypto_utils.py": CRYPTO_UTILS, "main.py": _pipeline("df.to_sql(VAULT_TABLE, con=engine)", header="VAULT_TABLE = 'vault_const'")}
    _, result, _ = _ddl(scan, tmp_path, files)
    assert result["alters"] == ['ALTER TABLE "vault_const" ALTER COLUMN "secure_email" TYPE VARCHAR(2048);']


def test_table_name_from_imported_constant(scan, tmp_path):
    files = {
        "crypto_utils.py": CRYPTO_UTILS,
        "settings.py": "VAULT = 'vault_settings'\n",
        "main.py": _pipeline("df.to_sql(VAULT, con=engine)", header="from settings import VAULT"),
    }
    _, result, _ = _ddl(scan, tmp_path, files)
    assert result["alters"] == ['ALTER TABLE "vault_settings" ALTER COLUMN "secure_email" TYPE VARCHAR(2048);']


def test_write_via_helper_in_other_module(scan, tmp_path):
    files = {
        "crypto_utils.py": CRYPTO_UTILS,
        "sinks.py": "def persist(frame, engine):\n    frame.to_sql('vault_helper', con=engine, if_exists='append')\n",
        "main.py": _pipeline("persist(df, engine)", header="from sinks import persist"),
    }
    findings, result, _ = _ddl(scan, tmp_path, files)
    assert result["alters"] == ['ALTER TABLE "vault_helper" ALTER COLUMN "secure_email" TYPE VARCHAR(2048);']
    assert findings[0]["db_writes"][0]["file"] == "sinks.py"


def test_dynamic_table_name_is_unresolved_not_guessed(scan, tmp_path):
    files = {"crypto_utils.py": CRYPTO_UTILS, "main.py": _pipeline("df.to_sql(f'vault_{engine.name}', con=engine)")}
    _, result, sql = _ddl(scan, tmp_path, files)
    assert result["alters"] == []
    assert len(result["unresolved"]) == 1 and "dynamic" in result["unresolved"][0]
    assert "ALTER TABLE" not in "\n".join(ln for ln in sql.splitlines() if not ln.startswith("--"))
    assert "BEGIN;" not in sql


def test_missing_database_write_is_unresolved(scan, tmp_path):
    files = {"crypto_utils.py": CRYPTO_UTILS, "main.py": _pipeline("return df")}
    _, result, sql = _ddl(scan, tmp_path, files)
    assert result["alters"] == []
    assert "no database write found" in result["unresolved"][0]
    assert "UNRESOLVED" in sql


def test_to_sql_on_other_frame_is_ignored(scan, tmp_path):
    files = {"crypto_utils.py": CRYPTO_UTILS, "main.py": _pipeline("other = pd.DataFrame()\nother.to_sql('unrelated', con=engine)")}
    _, result, _ = _ddl(scan, tmp_path, files)
    assert result["alters"] == []
    assert len(result["unresolved"]) == 1


def test_to_sql_before_taint_is_ignored(scan, tmp_path):
    src = (
        "import pandas as pd\nfrom crypto_utils import encrypt_pii\n\n"
        "def run(engine):\n"
        "    df = pd.DataFrame({'client_email': ['a@example.com']})\n"
        "    df.to_sql('raw_landing', con=engine)\n"
        "    df['secure_email'] = df['client_email'].apply(encrypt_pii)\n"
        "    df.to_sql('client_secure_vault', con=engine)\n"
    )
    _, result, _ = _ddl(scan, tmp_path, {"crypto_utils.py": CRYPTO_UTILS, "main.py": src})
    assert result["alters"] == ['ALTER TABLE "client_secure_vault" ALTER COLUMN "secure_email" TYPE VARCHAR(2048);']


def test_duplicate_writes_are_deduplicated(scan, tmp_path):
    files = {"crypto_utils.py": CRYPTO_UTILS, "main.py": _pipeline("df.to_sql('vault', con=engine)\ndf.to_sql('vault', con=engine)\ndf.to_sql('vault_copy', con=engine)")}
    _, result, _ = _ddl(scan, tmp_path, files)
    assert result["alters"] == [
        'ALTER TABLE "vault" ALTER COLUMN "secure_email" TYPE VARCHAR(2048);',
        'ALTER TABLE "vault_copy" ALTER COLUMN "secure_email" TYPE VARCHAR(2048);',
    ]


ORM_MODELS = """\
from sqlalchemy import Column, Integer, String
from sqlalchemy.orm import declarative_base

Base = declarative_base()

class VaultRecord(Base):
    __tablename__ = 'vault_records'
    __table_args__ = {'schema': 'pii'}
    id = Column(Integer, primary_key=True)
    secure_email = Column('email_ciphertext', String(512))
"""


def test_orm_direct_sink_call(scan, tmp_path):
    main = (
        "from crypto_utils import encrypt_pii\nfrom models import VaultRecord\n\n"
        "def store(session, email):\n"
        "    session.add(VaultRecord(secure_email=encrypt_pii(email)))\n"
        "    session.commit()\n"
    )
    findings, result, _ = _ddl(scan, tmp_path, {"crypto_utils.py": CRYPTO_UTILS, "models.py": ORM_MODELS, "main.py": main})
    assert findings[0]["destination"]["kind"] == "orm_column"
    assert findings[0]["db_writes"][0]["committed"] is True
    assert result["alters"] == ['ALTER TABLE "pii"."vault_records" ALTER COLUMN "email_ciphertext" TYPE VARCHAR(2048);']


def test_orm_rows_from_tainted_frame(scan, tmp_path):
    files = {
        "crypto_utils.py": CRYPTO_UTILS,
        "models.py": ORM_MODELS,
        "main.py": _pipeline(
            "for row in df.itertuples():\n    session.add(VaultRecord(secure_email=row.secure_email))\nsession.commit()",
            header="from models import VaultRecord",
        ).replace("def run(engine):", "def run(engine, session):"),
    }
    _, result, _ = _ddl(scan, tmp_path, files)
    assert result["alters"] == ['ALTER TABLE "pii"."vault_records" ALTER COLUMN "email_ciphertext" TYPE VARCHAR(2048);']


def test_orm_without_commit_is_flagged(scan, tmp_path):
    main = (
        "from crypto_utils import encrypt_pii\nfrom models import VaultRecord\n\n"
        "def build(email):\n"
        "    return VaultRecord(secure_email=encrypt_pii(email))\n"
    )
    _, result, sql = _ddl(scan, tmp_path, {"crypto_utils.py": CRYPTO_UTILS, "models.py": ORM_MODELS, "main.py": main})
    assert len(result["alters"]) == 1
    assert "no session.commit()" in sql


@pytest.mark.parametrize(
    "dialect, expected",
    [
        ("postgresql", 'ALTER TABLE "client_secure_vault" ALTER COLUMN "secure_email" TYPE VARCHAR(2048);'),
        ("mysql", "ALTER TABLE `client_secure_vault` MODIFY COLUMN `secure_email` VARCHAR(2048);"),
        ("mssql", "ALTER TABLE [client_secure_vault] ALTER COLUMN [secure_email] VARCHAR(2048);"),
    ],
)
def test_dialects(scan, tmp_path, dialect, expected):
    files = {"crypto_utils.py": CRYPTO_UTILS, "main.py": _pipeline("df.to_sql('client_secure_vault', con=engine)")}
    _, result, _ = _ddl(scan, tmp_path, files, dialect=dialect)
    assert result["alters"] == [expected]


def test_sqlite_needs_no_alter(scan, tmp_path):
    files = {"crypto_utils.py": CRYPTO_UTILS, "main.py": _pipeline("df.to_sql('client_secure_vault', con=engine)")}
    _, result, sql = _ddl(scan, tmp_path, files, dialect="sqlite")
    assert result["alters"] == [] and "needs no change" in sql


def test_unknown_dialect_rejected(tmp_path):
    with pytest.raises(ValueError):
        generate_ddl_diff([], str(tmp_path / "m.sql"), dialect="oracle")


def test_identifier_quoting_escapes():
    assert alter_column_sql('we"ird', "c", 2048) == 'ALTER TABLE "we""ird" ALTER COLUMN "c" TYPE VARCHAR(2048);'
    assert alter_column_sql("t`x", "c", 2048, "mysql").startswith("ALTER TABLE `t``x`")
    assert alter_column_sql("t]x", "c", 2048, "mssql").startswith("ALTER TABLE [t]]x]")


@pytest.mark.parametrize("plaintext, width", [(0, 2048), (320, 2048), (374, 2048), (375, 4096), (400, 4096), (2000, 8192)])
def test_column_width_always_fits_envelope(plaintext, width):
    assert column_width(plaintext) == width
    assert envelope_length(plaintext) <= column_width(plaintext)


def test_width_flows_into_ddl(scan, tmp_path):
    files = {"crypto_utils.py": CRYPTO_UTILS, "main.py": _pipeline("df.to_sql('vault', con=engine)")}
    _, result, _ = _ddl(scan, tmp_path, files, max_plaintext_bytes=1000)
    assert result["width"] == 4096 and "VARCHAR(4096)" in result["alters"][0]


def test_demo_fixture_resolves_client_secure_vault(demo_repo, tmp_path):
    from pqc_engine import TaintTracker

    findings = TaintTracker(demo_repo).scan()
    result = generate_ddl_diff(findings, os.path.join(demo_repo, "migration.sql"))
    assert result["alters"] == ['ALTER TABLE "client_secure_vault" ALTER COLUMN "secure_email" TYPE VARCHAR(2048);']
