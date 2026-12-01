---
name: Wrong or unsafe rewrite
about: A rewrite changed behaviour, broke the code, or weakened security
title: "Rewrite: "
labels: bug
---

> If this weakens security, for example plaintext leaking or encryption being dropped, please report it privately instead (see SECURITY.md).

**Before.** A minimal snippet with synthetic values only.

```python

```

**After** (what PQC-Sweep produced):

```python

```

**Expected behaviour:**

**Output of `pqc-sweep --repo <dir>`:**

```text

```

**Versions:** PQC-Sweep version, Python version, and whether libcst is installed.
