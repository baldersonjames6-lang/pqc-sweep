# Contributing

Thanks for helping. The most useful contributions, in order:

1. **Missed crypto (false negatives).** An RSA/ECC use that PQC-Sweep didn't report. Open an issue with the "Missed crypto" template and a minimal snippet.
2. **Wrong or unsafe rewrites.** A rewrite that changes behaviour or doesn't compile. Include the before and after, and the `pqc-sweep` output.
3. **New database sinks or lineage patterns**, such as SQLAlchemy Core, raw cursors or `merge`/`concat`.

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install --upgrade pip
.venv/bin/pip install -e '.[dev,pg-embedded]'    # pg-embedded runs the live PostgreSQL tests locally
.venv/bin/pytest
.venv/bin/ruff check .
```

- CI runs the same suite on Python 3.10 and 3.13 against a `postgres:16` service container, and fails if the live PostgreSQL tests can't run.
- To use your own database, set `PQC_TEST_DATABASE_URL=postgresql://...` and make sure `psql` is on `PATH`.

## Ground rules

- **Deterministic only.** No network calls, randomness or models in the scanner or rewriter. Same input, same output.
- **Never guess.** If a value can't be resolved statically, report it as unresolved or for review. Don't invent it.
- **Every rewrite rule needs tests.** That means a positive test, a test proving what must *not* be rewritten, and a check that the output compiles under both the libcst and ast rewriters.
- **No real data in fixtures.** Use `example.com` addresses and synthetic values.
- **Small PRs.** Explain the behaviour change and add a line to `CHANGELOG.md`.

By contributing you agree that your contributions are licensed under the Apache License 2.0.
