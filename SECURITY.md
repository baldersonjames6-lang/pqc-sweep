# Security policy

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Instead, use GitHub's private reporting: go to the **Security** tab of this repository and choose **Report a vulnerability**. You'll get an acknowledgement within 5 working days.

Please include:
- the PQC-Sweep version (`pqc-sweep --version`);
- a minimal code sample that reproduces the issue;
- the impact you expect, for example a wrong rewrite, missed crypto, or an envelope weakness.

## Scope

In scope:
- **`pqc_envelope.py`:** the injected runtime (X-Wing hybrid X25519 + ML-KEM-768 → HKDF-SHA256 → AES-256-GCM, v1 and legacy RSA read fallbacks);
- **rewrites that weaken security:** for example a rewrite that drops encryption, changes padding on the legacy path, or leaks plaintext;
- **report leaks:** data from scanned code appearing in `cbom.json` or `migration.sql` despite redaction;
- **SQL injection** through identifiers or literals in generated migrations.

Out of scope: vulnerabilities in the `cryptography`, `libcst` or PostgreSQL projects themselves. Please report those upstream.

## Status of the cryptography

The envelope uses standard primitives from the `cryptography` package. It has **not** yet had an independent cryptographic review, so treat it as early-preview software. Reviews and reports are very welcome.
