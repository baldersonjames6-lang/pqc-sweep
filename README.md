# **PQC-Sweep: Config-Time Cryptographic Agility for Data Pipelines**

[![CI](https://github.com/baldersonjames6-lang/pqc-sweep/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/baldersonjames6-lang/pqc-sweep/actions/workflows/ci.yml)

**Find every RSA/ECC call in your Python ETL, trace the data it protects to the exact database column, and rewrite it to ML-KEM-768 with a CycloneDX 1.6 CBOM and a migration you can safely run twice, all without a model ever seeing your code.**

PQC-Sweep is a deterministic transpiler. Given the same repository, it produces the same CBOM, the same SQL and the same rewritten code every time, and every change it makes can be reviewed as a normal git diff.

---

## The threat: Harvest Now, Decrypt Later

Encrypted data that leaves your perimeter today can be recorded and stored. An attacker doesn't need to break RSA now. They only need to keep the ciphertext until a cryptographically relevant quantum computer can. This is **Harvest Now, Decrypt Later (HNDL)**. Data with a long confidentiality life is exposed today, even though the decryption happens later. That includes client PII, KYC records, account data and anything regulated for years or decades.

Data pipelines are where this risk concentrates. They encrypt PII column by column, write the ciphertext into warehouses and keep it for years.

**The deadline is now published.** NIST IR 8547, *Transition to Post-Quantum Cryptography Standards* (final, October 2026), sets the schedule for quantum-vulnerable public-key algorithms (RSA, ECDSA, EdDSA, DH, ECDH):

- **Deprecated after 2030.** This covers 112-bit-security parameters such as RSA-2048.
- **Disallowed under NIST standards and guidelines after 2035**, at any key size.

The report supports Executive Order 14412 and OMB Memorandum M-26-15, which direct US federal agencies to prioritise moving their most sensitive systems to post-quantum cryptography. The replacement for RSA key establishment is **ML-KEM** (FIPS 203).
Sources: [NIST IR 8547 (CSRC)](https://csrc.nist.gov/pubs/ir/8547/final) · [full text](https://doi.org/10.6028/NIST.IR.8547)

## The wedge: Semantic Crypto-Refactoring, not generative guesswork

Asking an LLM to "upgrade our crypto" is the wrong tool for this job:

- **Output is probabilistic.** The same prompt can yield different code. A rewrite that looks right can still pick the wrong padding, drop a key path or invent an API, and in cryptography a plausible-looking mistake is a silent vulnerability.
- **There's no audit trail you can defend.** A generated diff can't prove *why* each change was made or that nothing was missed, and auditors will ask.
- **Your code and data leave the building.** Sending proprietary ETL, schemas and sample data to a hosted model widens the very exposure you're trying to close.

PQC-Sweep uses **Semantic Crypto-Refactoring** instead. That means deterministic analysis and rewriting of the program's syntax tree:

- **Taint tracking across files.** It resolves imports, follows `df['col'].apply(encrypt_fn)` into the helper module, and follows the encrypted column through renames (`out = df`, `.copy()`, `.rename(columns=...)`) and helper functions to the real database write (`to_sql`, SQLAlchemy ORM).
- **Rewrites that preserve comments.** With libcst, only the RSA nodes change. Developer comments and formatting stay. Anything it can't prove safe is left untouched and flagged for manual review.
- **Nothing is guessed.** A dynamic table name is reported as `UNRESOLVED`, never invented. `--strict` fails the CI run when that happens.
- **It runs entirely on your machine.** The scanner is standard-library Python. No network calls, no model and no data leave your machine.

## What you get

1. **`cbom.json`**: a CycloneDX 1.6 Cryptographic Bill of Materials. Each RSA/ECC asset is tagged `nistQuantumSecurityLevel: 0`, with the source line, the taint flow and the database table it lands in. It is validated against the official schema in the test suite, and literal values in source are redacted so PII never reaches the report.
2. **`migration.sql`**: DDL that widens every ciphertext column to fit the ML-KEM-768 envelope, which is about 1.9k characters against about 344 for RSA-2048. On PostgreSQL each change is an **idempotent `DO` block**: `TEXT` and wide-enough `VARCHAR` columns are skipped, short `VARCHAR`/`CHAR` columns are widened, and incompatible types such as `BYTEA` stop the migration rather than corrupting data. MySQL, SQL Server and SQLite are also supported.
3. **`pqc_envelope.py`**: the runtime that gets injected. It uses ML-KEM-768 + HKDF-SHA256 + AES-256-GCM through `cryptography`. Values look like `pqc:v1:mlkem768:...`, and it can **still read legacy RSA-OAEP ciphertext**, so pipelines don't break mid-migration. If ML-KEM isn't available it refuses to run rather than falling back to insecure output.
4. **Rewritten source**: RSA key generation and encryption are replaced with the envelope call. Originals are backed up to `.pqc_sweep/backup/`.

## Quickstart

```bash
git clone https://github.com/baldersonjames6-lang/pqc-sweep && cd pqc-sweep
python3 -m venv .venv && .venv/bin/pip install --upgrade pip   # editable installs need pip >= 21.3 (macOS system Python ships 21.2)
.venv/bin/pip install -e '.[dev]'      # add ,pg-embedded to run the live PostgreSQL tests locally

# Report only (CBOM + DDL), fail CI if any database sink can't be resolved
.venv/bin/python pqc_cli.py --repo path/to/your/etl --dry-run --strict

# Full sweep on the bundled demo pipeline
.venv/bin/python pqc_cli.py --repo examples/demo_pipeline
```

```text
🔍 Initializing config-time PQC Sweep...
   scanned 2 module(s); 1 quantum-vulnerable asset(s); 1 taint flow(s)
   PQC-001 main_pipeline.py:14 df['client_email'] -> crypto_utils.encrypt_pii(data_string) -> df['secure_email']
          DB SINK client_secure_vault.secure_email <- main_pipeline.py:18 pandas.to_sql
   CBOM  -> examples/demo_pipeline/cbom.json (CycloneDX 1.6, 1 component(s))
   DDL   -> examples/demo_pipeline/migration.sql (postgresql, 1 ALTER statement(s) guarded by idempotent DO block(s), VARCHAR(2048))
          ALTER TABLE "client_secure_vault" ALTER COLUMN "secure_email" TYPE VARCHAR(2048);
   RUNTIME -> examples/demo_pipeline/pqc_envelope.py
   MUTATED crypto_utils.py: encrypt_pii [libcst, comments preserved]
✅ Transpilation complete. CBOM, SQL DDL, and Quantum-Safe Code generated.
```

The CBOM entry (excerpt from `examples/demo_pipeline/cbom.json`):

```json
{
  "type": "cryptographic-asset",
  "name": "RSA-2048",
  "cryptoProperties": {
    "assetType": "algorithm",
    "algorithmProperties": { "primitive": "pke", "parameterSetIdentifier": "2048",
                             "classicalSecurityLevel": 112, "nistQuantumSecurityLevel": 0 },
    "oid": "1.2.840.113549.1.1.1"
  },
  "properties": [
    { "name": "pqc-sweep:taint-flow", "value": "PQC-001 main_pipeline.py:14 df['client_email'] -> crypto_utils.encrypt_pii(data_string) -> df['secure_email']" },
    { "name": "pqc-sweep:db-sink", "value": "PQC-001 client_secure_vault.secure_email <- main_pipeline.py:18 pandas.to_sql" }
  ]
}
```

The generated PostgreSQL migration (excerpt):

```sql
DO $pqc$
DECLARE
    v_type text;
    v_len integer;
BEGIN
    SELECT data_type, character_maximum_length INTO v_type, v_len
    FROM information_schema.columns
    WHERE table_schema = current_schema()
      AND table_name = 'client_secure_vault'
      AND column_name = 'secure_email';
    IF NOT FOUND THEN
        RAISE WARNING 'pqc-sweep: % not found, nothing altered', 'client_secure_vault.secure_email';
    ELSIF v_type = 'text' OR (v_type = 'character varying' AND (v_len IS NULL OR v_len >= 2048)) THEN
        RAISE NOTICE 'pqc-sweep: % already holds % chars (%), skipped', 'client_secure_vault.secure_email', 2048, v_type;
    ELSIF v_type IN ('character varying', 'character') THEN
        ALTER TABLE "client_secure_vault" ALTER COLUMN "secure_email" TYPE VARCHAR(2048);
        RAISE NOTICE 'pqc-sweep: % widened to VARCHAR(2048)', 'client_secure_vault.secure_email';
    ELSE
        RAISE EXCEPTION 'pqc-sweep: % is %, which needs a manual data migration', 'client_secure_vault.secure_email', v_type;
    END IF;
END
$pqc$;
```

**CLI options:**
- `--dialect postgresql|mysql|mssql|sqlite`
- `--max-plaintext-bytes N` sets column sizing. The default is 320, which gives `VARCHAR(2048)`.
- `--dry-run`
- `--strict` exits with code 2 on unresolved sinks.
- `--no-cst` forces the standard-library rewriter, which drops comments.

## Verified, not claimed

The test suite (`pytest`) runs in CI on every push and PR to `main` (Python 3.10 and 3.13, against a `postgres:16` service container). It covers:
- taint and lineage resolution, including renames, chains, column renames, subsets, drops, rebinding and helpers in other modules;
- DDL for every dialect, including identifier and literal escaping;
- CycloneDX 1.6 strict-schema validation and PII redaction;
- ML-KEM round trips, the RSA-OAEP fallback and tamper rejection;
- comment preservation;
- an end-to-end run where the rewritten pipeline writes to SQLite and the value is decrypted back;
- **the idempotent migration executed twice against a real PostgreSQL 16 server**, on `VARCHAR(255)`, `CHAR`, `TEXT`, `VARCHAR(2048/4096)`, unbounded `VARCHAR`, `BYTEA` and missing columns.

## Scope of v0.1 (honest limits)

- Python only. It detects `cryptography`'s `rsa`/`ec` key generation and `.encrypt`. ECC is reported in the CBOM but never rewritten automatically.
- It traces database writes through `DataFrame.to_sql` and SQLAlchemy ORM models. SQLAlchemy Core `insert()`, `executemany` and raw DB-API cursors aren't traced yet.
- Lineage follows plain reassignment and a fixed set of frame-preserving methods. `merge`/`concat`/`pivot` and other transforms stop the trace rather than guess.
- The DDL changes column types only. Re-encrypting existing rows is a separate step: the envelope still reads them through the RSA fallback until you do.
- The rewrite needs an ML-KEM-768 public key at runtime (`PQC_MLKEM768_PUBLIC_KEY`). Key generation, storage and rotation are your KMS's job.

## License

Apache License 2.0. Copyright 2026 James Balderson. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
