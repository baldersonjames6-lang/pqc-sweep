"""Idempotent PostgreSQL migration: structure checks plus execution against a real PostgreSQL server."""
from __future__ import annotations

import os
import shutil
import subprocess

import pytest

from pqc_engine import generate_ddl_diff, postgres_guarded_alter
from tests.conftest import CRYPTO_UTILS

MAIN = (
    "import pandas as pd\nfrom crypto_utils import encrypt_pii\n\n"
    "def run(engine):\n"
    "    df = pd.DataFrame({'client_email': ['a@example.com']})\n"
    "    df['secure_email'] = df['client_email'].apply(encrypt_pii)\n"
    "    out = df\n"
    "    out.to_sql('client_secure_vault', con=engine, if_exists='append')\n"
)


def test_do_block_structure():
    block = postgres_guarded_alter("client_secure_vault", "secure_email", 2048)
    assert block.startswith("DO $pqc$") and block.rstrip().endswith("$pqc$;")
    assert "FROM information_schema.columns" in block
    assert "table_schema = current_schema()" in block
    assert "table_name = 'client_secure_vault'" in block and "column_name = 'secure_email'" in block
    assert "v_type = 'text' OR (v_type = 'character varying' AND (v_len IS NULL OR v_len >= 2048))" in block
    assert 'ALTER TABLE "client_secure_vault" ALTER COLUMN "secure_email" TYPE VARCHAR(2048);' in block
    assert "RAISE EXCEPTION" in block  # unsupported types (e.g. bytea) stop the migration


def test_do_block_schema_and_literal_escaping():
    block = postgres_guarded_alter("o'brien", "c", 4096, schema="pii")
    assert "table_schema = 'pii'" in block
    assert "table_name = 'o''brien'" in block
    assert 'ALTER TABLE "pii"."o\'brien"' in block
    assert "v_len >= 4096" in block


def test_migration_file_uses_do_blocks_for_postgres(scan, tmp_path):
    _, findings = scan({"crypto_utils.py": CRYPTO_UTILS, "main.py": MAIN})
    out = tmp_path / "migration.sql"
    result = generate_ddl_diff(findings, str(out))
    sql = out.read_text()
    assert result["alters"] == ['ALTER TABLE "client_secure_vault" ALTER COLUMN "secure_email" TYPE VARCHAR(2048);']
    assert len(result["statements"]) == 1 and result["statements"][0].startswith("DO $pqc$")
    assert sql.count("DO $pqc$") == 1
    # every executable ALTER sits inside the guard
    executable = [ln for ln in sql.splitlines() if ln.strip().startswith("ALTER TABLE")]
    assert executable and all(ln.startswith("        ") for ln in executable)


def test_other_dialects_unchanged(scan, tmp_path):
    _, findings = scan({"crypto_utils.py": CRYPTO_UTILS, "main.py": MAIN})
    result = generate_ddl_diff(findings, str(tmp_path / "m.sql"), dialect="mysql")
    assert result["statements"] == result["alters"] == ["ALTER TABLE `client_secure_vault` MODIFY COLUMN `secure_email` VARCHAR(2048);"]


# ---------------------------------------------------------------- live PostgreSQL

@pytest.fixture(scope="module")
def pg(tmp_path_factory):
    """Run SQL against PostgreSQL via psql.

    Uses $PQC_TEST_DATABASE_URL (e.g. the CI postgres:16 service) if set, otherwise an embedded server
    from the optional `pgserver` package. With $PQC_REQUIRE_PG=1 a missing database fails instead of skipping.
    """
    url = os.environ.get("PQC_TEST_DATABASE_URL")
    server = None
    if url:
        psql = shutil.which("psql")
        if psql is None:
            pytest.fail("PQC_TEST_DATABASE_URL is set but psql is not on PATH")
    else:
        try:
            import pgserver  # embedded PostgreSQL 16 for local integration tests
        except ImportError:
            if os.environ.get("PQC_REQUIRE_PG") == "1":
                pytest.fail("PQC_REQUIRE_PG=1 but neither PQC_TEST_DATABASE_URL nor pgserver is available")
            pytest.skip("no PostgreSQL available (set PQC_TEST_DATABASE_URL or install .[pg-embedded])")
        server = pgserver.get_server(str(tmp_path_factory.mktemp("pgdata")), cleanup_mode="stop")
        psql = os.path.join(os.path.dirname(pgserver.__file__), "pginstall", "bin", "psql")
        url = server.get_uri()

    def run(sql: str):
        return subprocess.run(
            [psql, "-X", "-v", "ON_ERROR_STOP=1", "-d", url, "-At", "-c", sql],
            capture_output=True, text=True,
        )

    yield run
    if server is not None:
        server.cleanup()


def _column(pg, table):
    out = pg(
        "SELECT data_type || ':' || coalesce(character_maximum_length::text, '') FROM information_schema.columns "
        f"WHERE table_name = '{table}' AND column_name = 'secure_email'"
    )
    return out.stdout.strip()


@pytest.mark.parametrize(
    "ddl, before, after, message",
    [
        ("VARCHAR(255)", "character varying:255", "character varying:2048", "widened to VARCHAR(2048)"),
        ("CHAR(64)", "character:64", "character varying:2048", "widened to VARCHAR(2048)"),
        ("TEXT", "text:", "text:", "skipped"),
        ("VARCHAR(4096)", "character varying:4096", "character varying:4096", "skipped"),
        ("VARCHAR(2048)", "character varying:2048", "character varying:2048", "skipped"),
        ("VARCHAR", "character varying:", "character varying:", "skipped"),
    ],
)
def test_live_postgres_idempotent(pg, ddl, before, after, message):
    table = "vault_" + ddl.lower().replace("(", "_").replace(")", "")
    assert pg(f'DROP TABLE IF EXISTS "{table}"; CREATE TABLE "{table}" (id int, secure_email {ddl});').returncode == 0
    pg(f"INSERT INTO \"{table}\" VALUES (1, 'legacy')")
    assert _column(pg, table) == before
    block = postgres_guarded_alter(table, "secure_email", 2048)
    first = pg(block)
    assert first.returncode == 0, first.stderr
    assert message in first.stderr
    assert _column(pg, table) == after
    second = pg(block)  # running the migration again is a no-op
    assert second.returncode == 0 and "skipped" in second.stderr
    assert _column(pg, table) == after
    assert pg(f'SELECT secure_email FROM "{table}"').stdout.strip().startswith("legacy")


def test_live_postgres_bytea_aborts(pg):
    pg('DROP TABLE IF EXISTS "vault_bytea"; CREATE TABLE "vault_bytea" (secure_email bytea);')
    res = pg(postgres_guarded_alter("vault_bytea", "secure_email", 2048))
    assert res.returncode != 0 and "needs a manual data migration" in res.stderr
    assert _column(pg, "vault_bytea") == "bytea:"


def test_live_postgres_missing_column_warns(pg):
    res = pg(postgres_guarded_alter("does_not_exist", "secure_email", 2048))
    assert res.returncode == 0 and "not found" in res.stderr


def test_live_postgres_full_migration_file_twice(pg, scan, tmp_path):
    pg('DROP TABLE IF EXISTS "client_secure_vault"; CREATE TABLE "client_secure_vault" (secure_email VARCHAR(344));')
    _, findings = scan({"crypto_utils.py": CRYPTO_UTILS, "main.py": MAIN})
    path = tmp_path / "migration.sql"
    generate_ddl_diff(findings, str(path))
    sql = path.read_text()
    assert pg(sql).returncode == 0
    assert _column(pg, "client_secure_vault") == "character varying:2048"
    again = pg(sql)
    assert again.returncode == 0 and "skipped" in again.stderr
