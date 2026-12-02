# Changelog

All notable changes to this project are documented here. This project uses [Semantic Versioning](https://semver.org/); while it is 0.x, minor versions may change behaviour.

## [Unreleased]

## [0.3.0] - 2026-12-01

Positioning: the last mile of post-quantum migration for data engineering (pandas lineage → idempotent column widening → dual-read envelope), alongside broad scanners such as IBM CBOMkit.

### Changed
- **Hybrid envelope.** `pqc_envelope.py` now uses **X-Wing** (X25519 + ML-KEM-768, draft-connolly-cfrg-xwing-kem-11) instead of ML-KEM-768 alone. New format `pqc:v2:xwing` / binary magic `PQC\x02`. Keys: 1216-byte public key and 32-byte private seed in `PQC_XWING_PUBLIC_KEY` / `PQC_XWING_PRIVATE_KEY`.
- **Rewrites** now call `load_pqc_public_key()` and pass `{'pqc': load_pqc_private_key, 'rsa': <key>}` on decrypt.
- **Column sizing.** The hybrid ciphertext is 32 bytes longer, so `VARCHAR(2048)` now fits plaintexts up to 374 bytes (default `--max-plaintext-bytes 320` is unchanged).
- **README** repositioned around the data-pipeline wedge, with a comparison to broad CBOM scanners.

### Added
- X-Wing conformance tests against the draft's published key-generation and decapsulation vectors.
- Backward compatibility: v1 (`pqc:v1:mlkem768`) values from 0.2 still decrypt with the ML-KEM key passed as `'mlkem'`; 0.2-rewritten call sites keep working and emit a `DeprecationWarning`.

### Changed
- README: `pip install pqc-sweep` quickstart and PyPI badge (0.2.0 is on PyPI); links are absolute so they work on the PyPI page.

## [0.2.0] - 2026-12-01

Hardening after testing against 10 public repositories (see [docs/real-world-validation.md](docs/real-world-validation.md)).

### Changed
- **RSA detection is padding-based.** `encrypt`/`decrypt`/`sign`/`verify` calls that use a `cryptography` padding object (`OAEP`, `PKCS1v15`, `PSS`) are found wherever the key comes from: parameters, PEM loads, `self`, module globals. v0.1 only saw keys generated in the same function.
- **Key generation is never rewritten.** Functions that only generate keys are reported in the CBOM and left alone. v0.1 could overwrite their return values.
- **Rewritten call sites keep their types.** `<key>.encrypt(data, padding)` becomes `QuantumSafeHybridEnvelope().encrypt_bytes(data, load_mlkem_public_key())`, which returns `bytes` as before.
- **Decryption is rewritten too.** `<key>.decrypt(ct, padding)` becomes a dual-read `QuantumSafeHybridEnvelope().decrypt(...)` that keeps the original RSA key and padding for legacy rows and loads the ML-KEM private key only when needed.
- **Envelope.** Added a binary format (`encrypt_bytes`), lazily loaded keys, a `legacy_padding` argument, and cached `load_mlkem_private_key`.
- **Column sizing** covers both envelope formats. The default is still `VARCHAR(2048)` for plaintexts up to 320 bytes.
- **Envelope import placement.** The import goes after the module's existing import block.

### Added
- **`REVIEW` lines** for encrypt sites whose recipient key isn't generated locally (possible key transport).
- **`--dry-run` plan** lists the files and call sites that would be rewritten.
- **CBOM coverage** now includes RSA signatures (ML-DSA note) and PyCryptodome RSA/ECC usage. Neither is rewritten.
- **`pqc-sweep` console script** and a packaging fix, so `pip install` works.
- **Skipped files are reported:** unparseable or non-UTF-8 files are listed instead of silently ignored.
- **Project documentation:** CI on PostgreSQL 16, ruff lint, a release workflow for PyPI Trusted Publishing, SECURITY.md, CONTRIBUTING.md and issue templates.

### Fixed
- CRLF line endings and UTF-8 BOMs are preserved when files are rewritten.

## [0.1.0] - 2026-12-01

First public release: AST taint tracking, CycloneDX 1.6 CBOM, idempotent PostgreSQL DDL, DataFrame lineage, and the libcst rewrite to an ML-KEM-768 envelope.
