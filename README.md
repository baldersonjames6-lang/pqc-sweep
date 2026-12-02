# **PQC-Sweep: Config-Time Cryptographic Agility for Data Pipelines**

[![CI](https://github.com/baldersonjames6-lang/pqc-sweep/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/baldersonjames6-lang/pqc-sweep/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/pqc-sweep)](https://pypi.org/project/pqc-sweep/)
![status: early preview](https://img.shields.io/badge/status-early%20preview-orange)
![license: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)

**The last mile of post-quantum migration for data engineering.** Finding RSA in your code is the easy part. The hard part is the encrypted column in your warehouse: which table it lands in, whether the bigger post-quantum ciphertext still fits, and how to switch over without breaking every reader of the rows already written.

PQC-Sweep does that part, deterministically, on your machine:

1. **Traces pandas lineage.** It follows `df['email'].apply(encrypt_fn)` across files, through renames and helpers, to the exact `table.column` it's written to (`to_sql`, SQLAlchemy ORM).
2. **Generates idempotent SQL column widenings.** A migration for each affected column, safe to run twice, that skips columns already wide enough and refuses to touch types it can't safely convert.
3. **Injects a dual-read fallback envelope.** RSA encrypt/decrypt calls are rewritten to a **hybrid X25519 + ML-KEM-768** envelope (X-Wing). Rows written before the migration keep decrypting with the original RSA key and padding.

> **Status: early preview (v0.3).** Tested in CI and on 10 public repositories ([validation report](https://github.com/baldersonjames6-lang/pqc-sweep/blob/main/docs/real-world-validation.md)). The envelope uses standard primitives and is checked against the X-Wing draft's test vectors, but it has **not** been independently audited. Read [Scope and limits](#scope-and-limits) before using it on production code.

---

## Where it fits

**While tools like IBM CBOMkit handle broad language detection, pqc-sweep is purpose-built for the last mile of data engineering: tracing pandas lineage, generating idempotent SQL column widenings, and injecting dual-read fallback envelopes.**

| | Broad crypto scanners (e.g. [IBM CBOMkit / sonar-cryptography](https://github.com/cbomkit/sonar-cryptography), [OWASP cdxgen](https://github.com/cdxgen/cdxgen)) | PQC-Sweep |
|---|---|---|
| Languages | Java, Python, Go and more | Python only |
| CycloneDX CBOM | Yes | Yes (1.6, schema-validated) |
| Encrypted value → database column | Not their focus | Yes: pandas lineage to `to_sql` / ORM table and column |
| Schema migration for larger ciphertexts | No | Yes: idempotent PostgreSQL `DO` blocks; MySQL, SQL Server, SQLite |
| Code rewrite | No (inventory) | Yes: RSA encrypt/decrypt → hybrid envelope with RSA dual-read |

Use them together: a broad scanner for the estate-wide inventory, PQC-Sweep for the Python pipelines that write encrypted data into databases. (Comparison based on each project's public documentation as of December 2026.)

## The threat: Harvest Now, Decrypt Later

Encrypted data that leaves your perimeter today can be recorded and stored. An attacker doesn't need to break RSA now. They only need to keep the ciphertext until a cryptographically relevant quantum computer can. This is **Harvest Now, Decrypt Later (HNDL)**. Data with a long confidentiality life is exposed today, even though the decryption happens later. That includes client PII, KYC records, account data and anything regulated for years or decades.

Data pipelines are where this risk concentrates. They encrypt PII column by column, write the ciphertext into warehouses and keep it for years.

**The deadline is now published.** NIST IR 8547, *Transition to Post-Quantum Cryptography Standards* (final, October 2026), sets the schedule for quantum-vulnerable public-key algorithms (RSA, ECDSA, EdDSA, DH, ECDH):

- **Deprecated after 2030.** This covers 112-bit-security parameters such as RSA-2048.
- **Disallowed under NIST standards and guidelines after 2035**, at any key size.

The report supports Executive Order 14412 and OMB Memorandum M-26-15, which direct US federal agencies to prioritise moving their most sensitive systems to post-quantum cryptography. The replacement for RSA key establishment is **ML-KEM** (FIPS 203).
Sources: [NIST IR 8547 (CSRC)](https://csrc.nist.gov/pubs/ir/8547/final) · [full text](https://doi.org/10.6028/NIST.IR.8547)

## Why hybrid

ML-KEM is new. X25519 is well studied but quantum-vulnerable. A **hybrid** KEM combines both, so stored data stays confidential unless *both* are broken. That is the transition pattern most of the industry has adopted.

PQC-Sweep uses **X-Wing** ([draft-connolly-cfrg-xwing-kem-11](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11)), a concrete X25519 + ML-KEM-768 hybrid KEM with a SHA3-256 combiner. The implementation reproduces the draft's published test vectors for key generation and decapsulation. Its shared secret goes through HKDF-SHA256 into AES-256-GCM.

## Why deterministic and not an LLM

Asking an LLM to "upgrade our crypto" is the wrong tool for this job:

- **Output is probabilistic.** The same prompt can yield different code. A rewrite that looks right can still pick the wrong padding, drop a key path or invent an API, and in cryptography a plausible-looking mistake is a silent vulnerability.
- **There's no audit trail you can defend.** A generated diff can't prove *why* each change was made or that nothing was missed.
- **Your code and data leave the building.** Sending proprietary ETL, schemas and sample data to a hosted model widens the very exposure you're trying to close.

PQC-Sweep applies fixed rules to the program's syntax tree:

- **It finds RSA wherever the key comes from.** The `cryptography` RSA API always takes an explicit padding object (`OAEP`, `PKCS1v15`, `PSS`). PQC-Sweep matches on that padding, so it finds RSA encryption, decryption and signing whether the key is generated locally, loaded from PEM, passed in as a parameter or held on `self`.
- **Narrow, reversible rewrites.** Only RSA `encrypt`/`decrypt` call sites change. Key-generation code, signatures and ECC are reported, never rewritten. Developer comments and formatting are kept (libcst).
- **Nothing is guessed.** A dynamic table name is reported as `UNRESOLVED`, never invented, and `--strict` fails the CI run when that happens. Encrypt sites whose recipient key comes from elsewhere are flagged for human review.
- **It runs entirely on your machine.** No network calls, no model, and no data leave your machine.

## What a sweep does

```diff
 def encrypt_pii(data_string):
     # This is the cryptographic sink our engine needs to find
-    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
-    public_key = private_key.public_key()
 
     # RSA-OAEP encrypt the value and store it as base64 text
-    ciphertext = public_key.encrypt(
-        data_string.encode(),
-        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
-    )
+    ciphertext = QuantumSafeHybridEnvelope().encrypt_bytes(data_string.encode(), load_pqc_public_key())
     return base64.b64encode(ciphertext).decode()
 
 
 def decrypt_pii(token, private_key):
     # Downstream readers decrypt with the RSA private key
-    plaintext = private_key.decrypt(
-        base64.b64decode(token),
-        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
-    )
+    plaintext = QuantumSafeHybridEnvelope().decrypt(base64.b64decode(token), {'pqc': load_pqc_private_key, 'rsa': private_key}, legacy_padding=padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
     return plaintext.decode()
```

- **Encrypt** calls become `encrypt_bytes(...)`, which still returns `bytes`, so code that base64-encodes or stores the result keeps working.
- **Decrypt** calls keep the original RSA key and padding as a fallback. Rows written before the migration still decrypt, and the post-quantum private key is only loaded when a post-quantum value is read.
- Key generation that is no longer used is removed. Imports are tidied, and comments stay.

## What you get

1. **`migration.sql`**: DDL that widens every ciphertext column PQC-Sweep traced to fit the hybrid envelope (about 2k characters, against about 344 for RSA-2048 in base64). On PostgreSQL each change is an **idempotent `DO` block**:
   - `TEXT` and wide-enough `VARCHAR` columns are skipped;
   - short `VARCHAR`/`CHAR` columns are widened;
   - incompatible types such as `BYTEA` stop the migration rather than corrupting data.

   MySQL, SQL Server and SQLite are also supported.
2. **`pqc_envelope.py`**: the runtime that gets injected. X-Wing (X25519 + ML-KEM-768) → HKDF-SHA256 → AES-256-GCM via `cryptography`, in a binary format (`encrypt_bytes`) and a text format (`pqc:v2:xwing:...`). It reads legacy RSA ciphertext with the caller's original padding, and ML-KEM-only values written by pqc-sweep 0.2. If ML-KEM is unavailable it refuses to run rather than producing insecure output.
3. **Rewritten source**: originals are backed up to `.pqc_sweep/backup/`. `--dry-run` shows the plan without touching anything.
4. **`cbom.json`**: a CycloneDX 1.6 Cryptographic Bill of Materials. Every RSA/ECC asset (key generation, encryption, decryption, signatures, and PyCryptodome usage) is tagged `nistQuantumSecurityLevel: 0`, with the source location, the taint flow, the database table it lands in and a remediation note. It is validated against the official schema in the test suite, and literal values from source are redacted so PII never reaches the report.

## Quickstart

```bash
pip install pqc-sweep                                   # Python 3.9+; installs the pqc-sweep command
pqc-sweep --repo path/to/your/etl --dry-run --strict    # report and plan only: CBOM + DDL + what would be rewritten
pqc-sweep --repo path/to/your/etl                       # full sweep (originals backed up to .pqc_sweep/backup/)
```

The rewritten code needs `cryptography` (with ML-KEM support) in the target project: `pip install "pqc-sweep[runtime]"` or add `cryptography>=46` to its requirements.

**From source** (to run the tests or the bundled demo):

```bash
git clone https://github.com/baldersonjames6-lang/pqc-sweep && cd pqc-sweep
python3 -m venv .venv && .venv/bin/pip install --upgrade pip   # editable installs need pip >= 21.3 (macOS system Python ships 21.2)
.venv/bin/pip install -e '.[dev]'      # add ,pg-embedded to run the live PostgreSQL tests locally
.venv/bin/pqc-sweep --repo examples/demo_pipeline
```

```text
🔍 Initializing config-time PQC Sweep...
   scanned 2 module(s); 3 quantum-vulnerable asset(s); 1 taint flow(s)
   PQC-001 main_pipeline.py:13 df['client_email'] -> crypto_utils.encrypt_pii(data_string) -> df['secure_email']
          DB SINK client_secure_vault.secure_email <- main_pipeline.py:17 pandas.to_sql
   CBOM  -> examples/demo_pipeline/cbom.json (CycloneDX 1.6, 2 component(s))
   DDL   -> examples/demo_pipeline/migration.sql (postgresql, 1 ALTER statement(s) guarded by idempotent DO block(s), VARCHAR(2048))
          ALTER TABLE "client_secure_vault" ALTER COLUMN "secure_email" TYPE VARCHAR(2048);
   RUNTIME -> examples/demo_pipeline/pqc_envelope.py
   MUTATED crypto_utils.py: encrypt_pii (encrypt x1), decrypt_pii (decrypt x1) [libcst, comments preserved]
✅ Transpilation complete. CBOM, SQL DDL, and Quantum-Safe Code generated.
```

**Running the rewritten code:**
- Set `PQC_XWING_PUBLIC_KEY` to the X-Wing public key file (1216 raw bytes) where data is encrypted, and `PQC_XWING_PRIVATE_KEY` to the 32-byte private seed where post-quantum values are decrypted.
- `pqc_envelope.generate_keypair(dir)` creates a test pair. Keep real keys in your KMS or secret store.
- **Upgrading from 0.2:** values written by 0.2 (`pqc:v1:mlkem768`) still decrypt if you pass the old ML-KEM key as `'mlkem'` (e.g. `{'pqc': load_pqc_private_key, 'mlkem': load_mlkem_private_key, 'rsa': key}`). Call sites rewritten by 0.2 keep working but write non-hybrid values with a `DeprecationWarning`, so re-run the sweep or update them to `load_pqc_public_key()`.

**The generated PostgreSQL migration** (excerpt):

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

**The CBOM entry** (excerpt from `examples/demo_pipeline/cbom.json`):

```json
{
  "type": "cryptographic-asset",
  "name": "RSA-2048",
  "cryptoProperties": {
    "assetType": "algorithm",
    "algorithmProperties": { "primitive": "pke", "parameterSetIdentifier": "2048", "cryptoFunctions": ["encrypt", "keygen"],
                             "classicalSecurityLevel": 112, "nistQuantumSecurityLevel": 0 },
    "oid": "1.2.840.113549.1.1.1"
  },
  "properties": [
    { "name": "pqc-sweep:taint-flow", "value": "PQC-001 main_pipeline.py:13 df['client_email'] -> crypto_utils.encrypt_pii(data_string) -> df['secure_email']" },
    { "name": "pqc-sweep:taint-origin", "value": "PQC-001 pd.DataFrame({'client_email': ['<redacted>']})" },
    { "name": "pqc-sweep:db-sink", "value": "PQC-001 client_secure_vault.secure_email <- main_pipeline.py:17 pandas.to_sql" }
  ]
}
```

**CLI options:**
- `--dialect postgresql|mysql|mssql|sqlite`
- `--max-plaintext-bytes N` sets column sizing. The default is 320 bytes, which gives `VARCHAR(2048)`; above 374 bytes it moves to `VARCHAR(4096)`.
- `--dry-run` reports and plans without changing files.
- `--strict` exits with code 2 on unresolved sinks.
- `--no-cst` forces the standard-library rewriter, which drops comments.

## Verified, not claimed

**Tests.** 108 tests run in CI on every push and PR to `main` (Python 3.10 and 3.13, against a `postgres:16` service container). They cover:
- taint and lineage resolution;
- DDL for every dialect, including escaping;
- **the idempotent migration executed twice against a real PostgreSQL 16**;
- an end-to-end run where the rewritten pipeline writes to SQLite and the same rewritten `decrypt_pii` reads both the new hybrid value and a legacy RSA value;
- X-Wing key generation and decapsulation against the draft's published test vectors;
- envelope round trips in both formats, reading 0.2 ML-KEM-only values, the legacy RSA fallback with its original padding, lazy key loading and tamper rejection;
- comment and line-ending preservation, and a guarantee that key-generation code is never rewritten;
- CycloneDX 1.6 strict-schema validation and PII redaction.

**Real code.** Swept against **10 public GitHub repositories (2,272 Python files)**:
- 61 crypto assets found;
- 20 encrypt and 17 decrypt call sites rewritten;
- every rewritten file still compiles;
- no key-generation helper modified.

The method, pinned commits and the bugs this found are in [docs/real-world-validation.md](https://github.com/baldersonjames6-lang/pqc-sweep/blob/main/docs/real-world-validation.md).

## Scope and limits

- **Python only, one crypto library rewritten.** The `cryptography` package's RSA is rewritten. PyCryptodome and ECC are reported in the CBOM but not rewritten. RSA signatures are reported with an ML-DSA (FIPS 204) note but not rewritten. For other languages, use a broad scanner such as CBOMkit.
- **Database writes.** These are traced through `DataFrame.to_sql` and SQLAlchemy ORM. SQLAlchemy Core `insert()`, `executemany`, raw DB-API cursors and Spark aren't traced yet. `merge`/`concat`/`pivot` stop the lineage rather than guess.
- **Recipient keys.** The rewrite encrypts to the single post-quantum key configured for the deployment. That's right for data at rest. Where code encrypts *to a specific party's* key (key transport, multi-tenant keys), it changes behaviour, so those sites are printed as `REVIEW` lines for a human to decide.
- **Python version.** The scanner can only parse syntax that the Python running it understands, so run it on the newest Python your codebase targets. Files it can't parse are listed, not silently ignored.
- **Existing data.** The DDL changes column types only. Existing rows stay readable through the RSA fallback until you re-encrypt them.
- **Key management.** Generating, storing and rotating the X-Wing keys is your KMS's job.
- **X-Wing is still an Internet-Draft.** The construction may change before it becomes an RFC; the envelope format is versioned (`pqc:v2`) so a later change can be read alongside it.
- **No audit yet.** The envelope uses standard primitives from `cryptography` and matches the X-Wing test vectors, but has not had an independent cryptographic review.

## Contributing and security

Bug reports, especially **missed crypto (false negatives)** and **wrong rewrites**, are the most valuable contribution. See [CONTRIBUTING.md](https://github.com/baldersonjames6-lang/pqc-sweep/blob/main/CONTRIBUTING.md). Please report vulnerabilities privately as described in [SECURITY.md](https://github.com/baldersonjames6-lang/pqc-sweep/blob/main/SECURITY.md).

## License

Apache License 2.0. Copyright 2026 James Balderson. See [LICENSE](https://github.com/baldersonjames6-lang/pqc-sweep/blob/main/LICENSE) and [NOTICE](https://github.com/baldersonjames6-lang/pqc-sweep/blob/main/NOTICE).
