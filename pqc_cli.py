"""pqc_cli: config-time PQC sweep. Scan -> CBOM -> DDL diff -> inject envelope -> mutate."""
from __future__ import annotations

import argparse
import os
import shutil
import sys

from pqc_engine import DIALECTS, TOOL_VERSION, TaintTracker, cst_available, generate_ddl_diff, mutate_repo, plan_rewrites

HERE = os.path.dirname(os.path.abspath(__file__))


def _display(path: str) -> str:
    rel = os.path.relpath(path)
    return path if rel.startswith("..") else rel


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pqc-sweep", description="Config-time PQC sweep for Python data pipelines.")
    parser.add_argument("--repo", required=True, help="target repository directory")
    parser.add_argument("--version", action="version", version=f"pqc-sweep {TOOL_VERSION}")
    parser.add_argument("--dialect", choices=DIALECTS, default="postgresql", help="SQL dialect for migration.sql")
    parser.add_argument("--max-plaintext-bytes", type=int, default=320, help="largest plaintext stored per column (DDL sizing)")
    parser.add_argument("--dry-run", action="store_true", help="write CBOM and DDL only; do not modify source files")
    parser.add_argument("--no-cst", action="store_true", help="force the stdlib ast rewriter (drops comments)")
    parser.add_argument("--strict", action="store_true", help="exit 2 if any database sink could not be resolved")
    args = parser.parse_args(argv)

    repo = os.path.abspath(args.repo)
    if not os.path.isdir(repo):
        parser.error(f"--repo {args.repo!r} is not a directory")
    out_dir = os.path.join(repo, ".pqc_sweep")
    os.makedirs(out_dir, exist_ok=True)

    print("🔍 Initializing config-time PQC Sweep...")

    tracker = TaintTracker(repo)
    findings = tracker.scan()
    cbom_path = os.path.join(repo, "cbom.json")
    cbom = tracker.write_cbom(cbom_path)
    print(f"   scanned {len(tracker.modules)} module(s); {len(tracker.assets)} quantum-vulnerable asset(s); {len(findings)} taint flow(s)")
    if tracker.skipped_files:
        print(f"   ⚠️  {len(tracker.skipped_files)} file(s) could not be parsed and were skipped: {', '.join(tracker.skipped_files[:5])}"
              + (" ..." if len(tracker.skipped_files) > 5 else ""))
    for f in findings:
        print(f"   {f['id']} {TaintTracker.flow_text(f)}")
        for w in f["db_writes"]:
            print(f"          DB SINK {TaintTracker.write_text(w)}")
    print(f"   CBOM  -> {_display(cbom_path)} (CycloneDX {cbom['specVersion']}, {len(cbom['components'])} component(s))")

    ddl_path = os.path.join(repo, "migration.sql")
    ddl = generate_ddl_diff(findings, ddl_path, args.max_plaintext_bytes, args.dialect)
    guarded = " guarded by idempotent DO block(s)" if args.dialect == "postgresql" and ddl["alters"] else ""
    print(f"   DDL   -> {_display(ddl_path)} ({args.dialect}, {len(ddl['alters'])} ALTER statement(s){guarded}, VARCHAR({ddl['width']}))")
    for stmt in ddl["alters"]:
        print(f"          {stmt}")
    for msg in ddl["unresolved"]:
        print(f"   ⚠️  UNRESOLVED {msg}")

    if args.dry_run:
        for item in plan_rewrites(tracker):
            print(f"   WOULD REWRITE {item['file']}: encrypt x{item['encrypt']}, decrypt x{item['decrypt']}")
            for note in item["review"]:
                print(f"   REVIEW  {note}")
        print("   dry run: source files left unchanged")
        return 2 if args.strict and ddl["unresolved"] else 0

    use_cst = cst_available() and not args.no_cst
    if not use_cst:
        reason = "--no-cst given" if args.no_cst else "libcst not installed"
        print(f"   ⚠️  WARNING: {reason}; falling back to ast.unparse, so comments and formatting in rewritten files will be lost")

    envelope_src = os.path.join(HERE, "pqc_envelope.py")
    envelope_dst = os.path.join(repo, "pqc_envelope.py")
    if os.path.abspath(envelope_src) != os.path.abspath(envelope_dst):
        shutil.copy2(envelope_src, envelope_dst)
    print(f"   RUNTIME -> {_display(envelope_dst)}")

    for result in mutate_repo(tracker, backup_dir=os.path.join(out_dir, "backup"), prefer_cst=use_cst):
        if result["mutated"]:
            note = "comments preserved" if result["rewriter"] == "libcst" else "comments NOT preserved"
            print(f"   MUTATED {result['file']}: {', '.join(result['mutated'])} [{result['rewriter']}, {note}]")
        for skipped in result["skipped"]:
            print(f"   SKIPPED {result['file']}: {skipped} (manual review)")
        for note in result.get("review", []):
            print(f"   REVIEW  {note}")

    print("✅ Transpilation complete. CBOM, SQL DDL, and Quantum-Safe Code generated.")
    return 2 if args.strict and ddl["unresolved"] else 0


if __name__ == "__main__":
    sys.exit(main())
