# Real-world validation

The fixtures in `tests/` are synthetic. To see how PQC-Sweep behaves on code it wasn't written against, v0.2 was run on public GitHub repositories that use RSA from the `cryptography` package.

## Method

- **Repository selection:** a GitHub code search for files containing both `rsa.generate_private_key` and `public_key.encrypt` that also mention `pandas`, then the first 10 distinct, cloneable repositories with a mix of sizes and styles. They are student projects, research code, data and ML pipelines, and one 2,000-file monorepo. None was chosen because it was expected to pass.
- **Steps for each repository:**
  - a shallow clone at the commit shown below;
  - a scan (CBOM + DDL) on Python 3.12;
  - a full rewrite of a **throwaway copy**;
  - `compile()` of every rewritten file;
  - a `diff` against the original, to check that no key-generation helper changed.
- **Read-only.** Nothing was executed from these repositories, and nothing was pushed back to them.
- **Reproducing it:** the harness is about 60 lines of Python around `TaintTracker` and `mutate_repo`. Clone the repos at the listed commits and run `pqc-sweep --repo <clone> --dry-run` to see the same plan.

## Results (v0.2.0)

| Repository | Commit | .py files | Crypto assets | Encrypt rewritten | Decrypt rewritten | Compile errors |
|---|---|---:|---:|---:|---:|---:|
| ActiveInferenceInstitute/GEO_INFER | 12bc28c | 2,194 | 5 | 1 | 1 | 0 |
| ahmad-hmza/Fortispark | 6ba95f6 | 2 | 6 | 2 | 2 | 0 |
| PHT-Medic/pp-auc | 27bbd1c | 10 | 14 | 5 | 5 | 0 |
| Nampu2539/LAB12 | 107c6ff | 8 | 12 | 4 | 5 | 0 |
| illidanlab/HyFL | 7a6fb1b | 10 | 3 | 1 | 1 | 0 |
| LaraujoM/ciber-app-poc | ef7bc8c | 16 | 4 | 1 | 0 | 0 |
| 21hamza/secure-hospital-portal | f57325d | 6 | 5 | 1 | 1 | 0 |
| nabilasyalwani/secure-financial-report-system | b462101 | 8 | 5 | 3 | 1 | 0 |
| fsRakib/INS-Lab | d2e86eb | 9 | 5 | 1 | 1 | 0 |
| noatgnu/curtain-utils | 7ef967c | 9 | 2 | 1 | 0 | 0 |
| **Total** | | **2,272** | **61** | **20** | **17** | **0** |

- **Re-run on v0.3.0 (hybrid X-Wing envelope):** identical assets and rewritten call sites for all 10 repositories, 0 compile errors; rewrites now call `load_pqc_public_key()` / `load_pqc_private_key`.
- Scan time was under 0.2 s per repository, except the 2,194-file monorepo at about 8 s.
- Key-generation helpers (TLS certificate generation, `generate_keys()` factories, key-pair writers) were reported in the CBOM and left unchanged.
- The one removed `generate_private_key` line (LaraujoM) was an ephemeral key used only by the encrypt call it fed, which was rewritten.

## What it found in v0.1, and what changed

Running v0.1.0 on the same repositories exposed problems the synthetic tests had missed:

1. **Missed real-world encryption.** v0.1 only recognised `.encrypt()` on a key generated in the *same function*. Real code passes keys in, loads them from PEM or keeps them on `self`, so v0.1 found **none** of the real encrypt calls. v0.2 detects RSA by its padding argument (`OAEP`, `PKCS1v15`, `PSS`), which the `cryptography` API always requires, so key provenance no longer matters.
2. **It would have damaged key-generation code.** v0.1 treated any function that generated an RSA key as an "encryption wrapper", and would have replaced its return value. That included functions such as `generate_keys(cls, key_size)` and `generate_tls_certificate(self)`. v0.2 never rewrites key generation; it is reported only.
3. **Decryption was left behind.** Rewriting encryption without decryption would have broken every reader. v0.2 rewrites `decrypt` call sites to a dual-read call that keeps the original RSA key and padding.
4. **Return types changed.** v0.1's envelope returned `str` where RSA returned `bytes`, which breaks callers that base64-encode the result. v0.2 rewrites to `encrypt_bytes`, which returns `bytes`.
5. **CRLF files were rewritten wholesale.** Reading in text mode normalised Windows line endings, so a 10-line change showed up as a 495-line diff. v0.2 reads and writes bytes and preserves line endings, and a BOM if present.
6. **Newer syntax was skipped without warning.** A file using `match` couldn't be parsed by the Python 3.9 running the scan, and it vanished from the report. v0.2 lists every file it could not parse, and the README says to run on the newest Python your code targets.
7. **Encrypting to a specific recipient.** Several repositories encrypt symmetric keys *to a particular party's* RSA key (key transport). Switching those to the deployment's single post-quantum key changes who can decrypt. v0.2 prints a `REVIEW` line for every encrypt site whose key isn't generated locally, and the README explains why.

## Known gaps seen in the sample

- **PyCryptodome** (`Crypto.PublicKey.RSA`, `PKCS1_OAEP`) appears in the wild. v0.2 reports it in the CBOM but does not rewrite it.
- **Leftover RSA key loading.** Where an RSA public key is loaded only to encrypt, the loading line remains after the rewrite. It still runs but no longer matters, and should be cleaned up by hand.
- **Not all repositories write to a database.** Most of these don't, so the DDL output was mainly exercised by the test suite and the demo, not by this sample.
