"""pqc_engine: multi-file AST taint tracking, CycloneDX 1.6 CBOM, AST/CST mutation and DDL diff for pqc-sweep.

The scanner itself is stdlib-only. If `libcst` is importable, rewrites go through a concrete syntax tree so
developer comments and formatting survive; otherwise the engine falls back to `ast.unparse` and warns.
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import shutil
import uuid

try:  # optional: comment-preserving rewrites
    import libcst as cst
    from libcst.helpers import get_full_name_for_node
except ImportError:  # pragma: no cover - exercised by monkeypatching in tests
    cst = None
    get_full_name_for_node = None

TOOL_NAME = "pqc-sweep"
TOOL_VERSION = "0.1.0"
TOOL_FILES = {"pqc_envelope.py", "pqc_engine.py", "pqc_cli.py"}
SKIP_DIRS = {".git", ".venv", "venv", "env", "__pycache__", ".pqc_sweep", "node_modules", ".tox", ".mypy_cache"}

ASYMMETRIC_PKG = "cryptography.hazmat.primitives.asymmetric"
APPLY_METHODS = {"apply", "map", "applymap", "transform", "agg", "aggregate"}
PANDAS_SOURCES = {"DataFrame", "read_csv", "read_sql", "read_sql_query", "read_sql_table", "read_parquet", "read_json", "read_excel"}
ORM_COLUMN_FACTORIES = {"Column", "mapped_column"}
MAX_HELPER_DEPTH = 3
# DataFrame methods that return a frame with the same columns (taint carries through `out = df.<method>(...)`).
FRAME_PRESERVING_METHODS = {
    "copy", "reset_index", "set_index", "sort_values", "sort_index", "drop_duplicates", "dropna", "fillna",
    "head", "tail", "sample", "query", "astype", "assign", "drop", "rename", "infer_objects", "convert_dtypes",
    "where", "mask", "replace", "reindex", "loc", "iloc",
}

ENVELOPE_MODULE = "pqc_envelope"
ENVELOPE_CLASS = "QuantumSafeHybridEnvelope"
ENVELOPE_KEY_LOADER = "load_mlkem_public_key"
ENVELOPE_IMPORT = f"from {ENVELOPE_MODULE} import {ENVELOPE_CLASS}, {ENVELOPE_KEY_LOADER}"

# Fixed namespace so the CBOM serial number is a pure function of the scanned sources.
_CBOM_NAMESPACE = uuid.UUID("6f3a1c9e-2b7d-5e40-9a1f-8c2d4e6b0a17")

RSA_OID = "1.2.840.113549.1.1.1"
EC_OID = "1.2.840.10045.2.1"
_RSA_CLASSICAL_BITS = {1024: 80, 2048: 112, 3072: 128, 4096: 152, 7680: 192, 15360: 256}

MLKEM768_CIPHERTEXT_BYTES = 1088
GCM_NONCE_BYTES = 12
GCM_TAG_BYTES = 16
ENVELOPE_HEADER = "pqc:v1:mlkem768"

DIALECTS = ("postgresql", "mysql", "mssql", "sqlite")


def cst_available() -> bool:
    return cst is not None


def envelope_length(max_plaintext_bytes: int) -> int:
    def b64len(n: int) -> int:
        return 4 * ((n + 2) // 3)

    return (
        len(ENVELOPE_HEADER)
        + 3
        + b64len(MLKEM768_CIPHERTEXT_BYTES)
        + b64len(GCM_NONCE_BYTES)
        + b64len(max_plaintext_bytes + GCM_TAG_BYTES)
    )


def column_width(max_plaintext_bytes: int) -> int:
    """Smallest power of two >= the envelope length (never below 2048)."""
    width = envelope_length(max_plaintext_bytes)
    return max(2048, 1 << (width - 1).bit_length())


def iter_python_files(repo: str):
    for root, dirs, files in os.walk(repo):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith("."))
        for name in sorted(files):
            if name.endswith(".py") and name not in TOOL_FILES:
                yield os.path.relpath(os.path.join(root, name), repo)


def module_name(relpath: str) -> str:
    parts = relpath[:-3].split(os.sep)
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def _const_str(node):
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _short(node, limit: int = 160) -> str:
    text = ast.unparse(node)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _params(fn) -> list[str]:
    return [a.arg for a in fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs]


def _own_nodes(fn):
    """All nodes inside `fn`, excluding the bodies of nested functions, classes and lambdas."""
    stack = list(ast.iter_child_nodes(fn))
    while stack:
        node = stack.pop()
        yield node
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        stack.extend(ast.iter_child_nodes(node))


class _LiteralRedactor(ast.NodeTransformer):
    """Strip string/bytes literals so source data values (potential PII) never reach reports.

    Dict keys and subscript keys are kept: they are column names (metadata), not data.
    """

    def visit_Constant(self, node: ast.Constant):
        if isinstance(node.value, (str, bytes)):
            return ast.copy_location(ast.Constant(value="<redacted>"), node)
        return node

    def visit_Dict(self, node: ast.Dict):
        node.values = [self.visit(v) for v in node.values]
        return node

    def visit_Subscript(self, node: ast.Subscript):
        node.value = self.visit(node.value)
        if _const_str(node.slice) is None:
            node.slice = self.visit(node.slice)
        return node


def _redact_literals(node):
    return _LiteralRedactor().visit(ast.parse(ast.unparse(node), mode="eval").body)


def _redact_call_keep_identifiers(call: ast.Call):
    """Redact literals in a to_sql call except table/schema/if_exists (identifiers, not data)."""
    clone = ast.parse(ast.unparse(call), mode="eval").body
    redactor = _LiteralRedactor()
    clone.func = redactor.visit(clone.func)
    clone.args = [a if i in (0, 2) else redactor.visit(a) for i, a in enumerate(clone.args)]
    for k in clone.keywords:
        if k.arg not in ("name", "schema", "if_exists"):
            k.value = redactor.visit(k.value)
    return clone


class _Module:
    def __init__(self, name: str, relpath: str, source: str, tree: ast.Module):
        self.name = name
        self.relpath = relpath
        self.source = source
        self.tree = tree
        self.imports: dict[str, tuple[str, str | None]] = {}  # local alias -> (module, attr or None)
        self.crypto_aliases: dict[str, str] = {}  # local alias -> "rsa" | "ec"
        self.constants: dict[str, str] = {}  # module-level NAME = "literal"
        self.parents: dict[ast.AST, ast.AST] = {}
        for parent in ast.walk(tree):
            for child in ast.iter_child_nodes(parent):
                self.parents[child] = parent
        for stmt in tree.body:
            if isinstance(stmt, ast.Assign) and _const_str(stmt.value) is not None:
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        self.constants[tgt.id] = stmt.value.value


class TaintTracker(ast.NodeVisitor):
    """Pass 1: import maps, RSA/ECC sinks, ORM models. Pass 2: cross-file call sites and database writes."""

    def __init__(self, repo: str):
        self.repo = os.path.abspath(repo)
        self.modules: dict[str, _Module] = {}
        self.sinks: dict[tuple[str, str], dict] = {}
        self.functions: dict[tuple[str, str], tuple[_Module, ast.AST]] = {}
        self.orm_models: dict[tuple[str, str], dict] = {}
        self.assets: list[dict] = []
        self.findings: list[dict] = []
        self._mod: _Module | None = None
        self._scope: list[str] = []
        self._func_depth = 0

    # ---------- pass 1 ----------
    def scan(self) -> list[dict]:
        for rel in iter_python_files(self.repo):
            with open(os.path.join(self.repo, rel), encoding="utf-8") as fh:
                source = fh.read()
            try:
                tree = ast.parse(source, filename=rel)
            except SyntaxError:
                continue
            mod = _Module(module_name(rel), rel, source, tree)
            self.modules[mod.name] = mod
        for mod in self.modules.values():
            self._mod, self._scope, self._func_depth = mod, [], 0
            self.visit(mod.tree)
        for mod in self.modules.values():
            self._link_call_sites(mod)
        self.findings.sort(key=lambda f: (f["call_site"]["file"], f["call_site"]["line"]))
        for i, f in enumerate(self.findings, 1):
            f["id"] = f"PQC-{i:03d}"
        return self.findings

    def visit_Import(self, node: ast.Import):
        for alias in node.names:
            local = alias.asname or alias.name.split(".")[0]
            self._mod.imports[local] = (alias.name if alias.asname else local, None)
            if alias.asname and alias.name in (f"{ASYMMETRIC_PKG}.rsa", f"{ASYMMETRIC_PKG}.ec"):
                self._mod.crypto_aliases[alias.asname] = alias.name.rsplit(".", 1)[1]

    def visit_ImportFrom(self, node: ast.ImportFrom):
        base = node.module or ""
        if node.level:
            pkg = self._mod.name.split(".")[: -node.level]
            base = ".".join(pkg + ([base] if base else []))
        for alias in node.names:
            local = alias.asname or alias.name
            self._mod.imports[local] = (base, alias.name)
            if base == ASYMMETRIC_PKG and alias.name in ("rsa", "ec"):
                self._mod.crypto_aliases[local] = alias.name

    def visit_ClassDef(self, node: ast.ClassDef):
        if not self._scope:
            self._register_orm_model(node)
        self._scope.append(node.name)
        self.generic_visit(node)
        self._scope.pop()

    def visit_FunctionDef(self, node):
        qualname = ".".join(self._scope + [node.name])
        self.functions[(self._mod.name, qualname)] = (self._mod, node)
        self._scope.append(node.name)
        self._func_depth += 1
        self._analyse_function(node, qualname)
        self.generic_visit(node)
        self._func_depth -= 1
        self._scope.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    def _register_orm_model(self, node: ast.ClassDef):
        table, schema, columns = None, None, {}
        for stmt in node.body:
            targets, value = [], None
            if isinstance(stmt, ast.Assign):
                targets, value = stmt.targets, stmt.value
            elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                targets, value = [stmt.target], stmt.value
            for tgt in targets:
                if not isinstance(tgt, ast.Name):
                    continue
                if tgt.id == "__tablename__" and _const_str(value) is not None:
                    table = value.value
                elif tgt.id == "__table_args__" and isinstance(value, ast.Dict):
                    for k, v in zip(value.keys, value.values):
                        if _const_str(k) == "schema" and _const_str(v) is not None:
                            schema = v.value
                elif isinstance(value, ast.Call):
                    fname = value.func.attr if isinstance(value.func, ast.Attribute) else getattr(value.func, "id", None)
                    if fname in ORM_COLUMN_FACTORIES:
                        explicit = _const_str(value.args[0]) if value.args else None
                        columns[tgt.id] = explicit or tgt.id
        if table:
            self.orm_models[(self._mod.name, node.name)] = {
                "model": node.name,
                "table": table,
                "schema": schema,
                "columns": columns,
                "file": self._mod.relpath,
                "line": node.lineno,
            }

    def _keygen_kind(self, call: ast.AST) -> str | None:
        if (
            isinstance(call, ast.Call)
            and isinstance(call.func, ast.Attribute)
            and call.func.attr == "generate_private_key"
            and isinstance(call.func.value, ast.Name)
        ):
            return self._mod.crypto_aliases.get(call.func.value.id)
        return None

    def _asset_from_keygen(self, call: ast.Call, kind: str, function: str | None) -> dict:
        kw = {k.arg: k.value for k in call.keywords if k.arg}
        asset = {"file": self._mod.relpath, "line": call.lineno, "function": function, "code": _short(call), "functions": ["keygen"]}
        if kind == "rsa":
            size_node = kw.get("key_size", call.args[1] if len(call.args) > 1 else None)
            size = size_node.value if isinstance(size_node, ast.Constant) else None
            asset.update(algorithm="RSA", key_size=size, curve=None)
        else:
            curve_node = kw.get("curve", call.args[0] if call.args else None)
            curve = None
            if isinstance(curve_node, ast.Call):
                curve_node = curve_node.func
            if isinstance(curve_node, ast.Attribute):
                curve = curve_node.attr
            asset.update(algorithm="ECC", key_size=None, curve=curve)
        return asset

    def _analyse_function(self, fn, qualname: str):
        params = _params(fn)
        key_vars: set[str] = set()
        pub_vars: set[str] = set()
        keygens: list[dict] = []
        body_nodes = list(_own_nodes(fn))
        for node in body_nodes:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                kind = self._keygen_kind(node.value)
                if kind:
                    key_vars.add(node.targets[0].id)
                    keygens.append(self._asset_from_keygen(node.value, kind, qualname))
        for node in body_nodes:
            if (
                isinstance(node, ast.Assign)
                and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and isinstance(node.value, ast.Call)
                and isinstance(node.value.func, ast.Attribute)
                and node.value.func.attr == "public_key"
                and isinstance(node.value.func.value, ast.Name)
                and node.value.func.value.id in key_vars
            ):
                pub_vars.add(node.targets[0].id)
        if not keygens:
            return
        encrypt_calls = [
            n
            for n in body_nodes
            if isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute)
            and n.func.attr == "encrypt"
            and isinstance(n.func.value, ast.Name)
            and n.func.value.id in key_vars | pub_vars
        ]
        tainted_index, kind = None, "keygen-only"
        if encrypt_calls:
            kind = "encrypt-call"
            for asset in keygens:
                asset["functions"] = ["encrypt", "keygen"]
            arg = encrypt_calls[0].args[0] if encrypt_calls[0].args else None
            root = self._resolve_to_param(arg, fn, params)
            tainted_index = params.index(root) if root in params else None
        elif params:
            # No explicit .encrypt(): the function is an encryption wrapper; its first input is the tainted value.
            tainted_index = 0
        self.sinks[(self._mod.name, qualname)] = {
            "module": self._mod.name,
            "file": self._mod.relpath,
            "function": qualname,
            "line": fn.lineno,
            "params": params,
            "tainted_index": tainted_index,
            "kind": kind,
            "key_vars": sorted(key_vars),
            "pub_vars": sorted(pub_vars),
            "encrypt_lines": [c.lineno for c in encrypt_calls],
            "assets": keygens,
        }
        self.assets.extend(keygens)

    def visit_Call(self, node: ast.Call):
        kind = self._keygen_kind(node)
        if kind and self._func_depth == 0:
            self.assets.append(self._asset_from_keygen(node, kind, None))
        self.generic_visit(node)

    def _resolve_to_param(self, node, fn, params, depth: int = 0):
        if depth > 6 or node is None:
            return None
        if isinstance(node, ast.Name):
            if node.id in params:
                return node.id
            assign = self._last_assignment(node.id, fn.body, node.lineno)
            return self._resolve_to_param(assign, fn, params, depth + 1) if assign is not None else None
        for child in ast.walk(node):
            if isinstance(child, ast.Name) and child is not node:
                hit = self._resolve_to_param(child, fn, params, depth + 1)
                if hit:
                    return hit
        return None

    @staticmethod
    def _last_assignment(name: str, body, before_line: int):
        found = None
        for stmt in body:
            for node in ast.walk(stmt):
                if isinstance(node, ast.Assign) and getattr(node, "lineno", 0) < before_line:
                    for tgt in node.targets:
                        if isinstance(tgt, ast.Name) and tgt.id == name:
                            found = node.value
        return found

    # ---------- symbol resolution ----------
    def _resolve_symbol(self, mod: _Module, expr, table: dict) -> tuple[str, str] | None:
        if isinstance(expr, ast.Name):
            if (mod.name, expr.id) in table:
                return (mod.name, expr.id)
            target = mod.imports.get(expr.id)
            if target and target[1] and (target[0], target[1]) in table:
                return (target[0], target[1])
        if isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name):
            target = mod.imports.get(expr.value.id)
            if target and target[1] is None and (target[0], expr.attr) in table:
                return (target[0], expr.attr)
        return None

    def _qualify(self, mod: _Module, func) -> str:
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            target = mod.imports.get(func.value.id)
            if target and target[1] is None:
                return f"{target[0]}.{func.attr}"
        if isinstance(func, ast.Name):
            target = mod.imports.get(func.id)
            if target and target[1]:
                return f"{target[0]}.{target[1]}"
        return ast.unparse(func)

    def _scope_of(self, mod: _Module, node):
        cur = mod.parents.get(node)
        while cur is not None and not isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Module)):
            cur = mod.parents.get(cur)
        return cur or mod.tree

    def _resolve_string(self, mod: _Module, expr, scope, before_line: int) -> tuple[str | None, str | None]:
        """Resolve an expression to a string: literal, local constant assignment, module constant or imported constant."""
        if expr is None:
            return None, "missing argument"
        literal = _const_str(expr)
        if literal is not None:
            return literal, None
        if isinstance(expr, ast.Name):
            value = self._last_assignment(expr.id, getattr(scope, "body", []), before_line)
            if value is not None:
                if _const_str(value) is not None:
                    return value.value, None
                return None, f"dynamic value `{_short(_redact_literals(value), 80)}`"
            if expr.id in mod.constants:
                return mod.constants[expr.id], None
            target = mod.imports.get(expr.id)
            if target and target[1] and target[0] in self.modules and target[1] in self.modules[target[0]].constants:
                return self.modules[target[0]].constants[target[1]], None
        return None, f"dynamic value `{_short(expr, 80)}`"

    # ---------- pass 2 ----------
    def _trace_origin(self, mod: _Module, expr, scope, depth: int = 0) -> dict:
        if depth > 6:
            return {"kind": "unresolved", "expr": _short(_redact_literals(expr))}
        if isinstance(expr, ast.Subscript) and isinstance(expr.value, ast.Name) and _const_str(expr.slice):
            frame = expr.value.id
            return {
                "kind": "dataframe_column",
                "expr": _short(expr),
                "dataframe": frame,
                "column": _const_str(expr.slice),
                "dataframe_origin": self._frame_origin(mod, frame, scope, expr.lineno),
            }
        if isinstance(expr, ast.Name):
            params = _params(scope) if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)) else []
            if expr.id in params:
                return {"kind": "parameter", "expr": expr.id, "function": scope.name}
            value = self._last_assignment(expr.id, scope.body, expr.lineno)
            if value is not None:
                return self._trace_origin(mod, value, scope, depth + 1)
            return {"kind": "name", "expr": expr.id}
        if isinstance(expr, ast.Constant):
            return {"kind": "literal", "expr": "<redacted>"}
        return {"kind": "expression", "expr": _short(_redact_literals(expr))}

    def _frame_origin(self, mod: _Module, frame: str, scope, line: int) -> dict | None:
        value = self._last_assignment(frame, scope.body, line)
        if value is None:
            return None
        origin = {"expr": _short(_redact_literals(value), 120), "line": getattr(value, "lineno", None)}
        if isinstance(value, ast.Call):
            qualified = self._qualify(mod, value.func)
            origin["callable"] = qualified
            if qualified.startswith("pandas.") and qualified.split(".")[-1] in PANDAS_SOURCES:
                origin["kind"] = "pandas_source"
        return origin

    def _orm_write(self, mod: _Module, ctor: ast.Call, column_attr: str, scope) -> dict | None:
        model_key = self._resolve_symbol(mod, ctor.func, self.orm_models)
        if model_key is None:
            return None
        model = self.orm_models[model_key]
        committed = any(
            isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "commit" for n in ast.walk(scope)
        )
        return {
            "kind": "sqlalchemy.orm",
            "table": model["table"],
            "schema": model["schema"],
            "column": model["columns"].get(column_attr, column_attr),
            "file": mod.relpath,
            "line": ctor.lineno,
            "code": f"{model['model']}({column_attr}=...)",
            "resolved": True,
            "reason": None,
            "committed": committed,
        }

    def _destination(self, mod: _Module, call) -> dict | None:
        parent = mod.parents.get(call)
        if isinstance(parent, ast.Assign) and len(parent.targets) == 1:
            tgt = parent.targets[0]
            if isinstance(tgt, ast.Subscript) and isinstance(tgt.value, ast.Name) and _const_str(tgt.slice):
                return {"kind": "dataframe_column", "dataframe": tgt.value.id, "column": _const_str(tgt.slice), "line": parent.lineno}
            if isinstance(tgt, ast.Name):
                return {"kind": "name", "name": tgt.id, "line": parent.lineno}
        if isinstance(parent, ast.keyword) and parent.arg:
            ctor = mod.parents.get(parent)
            if isinstance(ctor, ast.Call):
                model_key = self._resolve_symbol(mod, ctor.func, self.orm_models)
                if model_key:
                    return {"kind": "orm_column", "model": self.orm_models[model_key]["model"], "column": parent.arg, "line": ctor.lineno}
        return None

    def _to_sql_write(self, mod: _Module, call: ast.Call, column: str, scope) -> dict:
        kw = {k.arg: k.value for k in call.keywords if k.arg}
        name_node = kw.get("name", call.args[0] if call.args else None)
        schema_node = kw.get("schema", call.args[2] if len(call.args) > 2 else None)
        table, reason = self._resolve_string(mod, name_node, scope, call.lineno)
        schema = None
        if schema_node is not None and not (isinstance(schema_node, ast.Constant) and schema_node.value is None):
            schema, schema_reason = self._resolve_string(mod, schema_node, scope, call.lineno)
            if schema is None:
                table, reason = None, f"schema is a {schema_reason}"
        elif table is None:
            reason = f"table name is a {reason}"
        return {
            "kind": "pandas.to_sql",
            "table": table,
            "schema": schema,
            "column": column,
            "file": mod.relpath,
            "line": call.lineno,
            "code": _short(_redact_call_keep_identifiers(call)),
            "resolved": table is not None,
            "reason": reason if table is None else None,
        }

    @staticmethod
    def _derived_frame(value, frame: str, column: str) -> str | None:
        """If `value` is a DataFrame derived from `frame` that still carries `column`, return the column's new name.

        Handles `out = frame`, frame-preserving methods (`out = frame.copy().reset_index()`), column subsets
        (`frame[[..., column]]`) and `frame.rename(columns={column: 'new'})`.
        """
        node, col = value, column
        chain = []
        while True:
            if isinstance(node, ast.Name):
                if node.id != frame:
                    return None
                break
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                chain.append(node)
                node = node.func.value
                continue
            if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name) and node.value.id == frame:
                if isinstance(node.slice, ast.List) and any(_const_str(e) == col for e in node.slice.elts):
                    break
                return None
            return None
        for call in reversed(chain):  # innermost (closest to the frame) first
            method = call.func.attr
            if method == "rename":
                mapping = next((k.value for k in call.keywords if k.arg == "columns"), None)
                if mapping is not None and not isinstance(mapping, ast.Dict):
                    return None  # dynamic rename: cannot tell where the column went
                if isinstance(mapping, ast.Dict):
                    for k, v in zip(mapping.keys, mapping.values):
                        if _const_str(k) == col:
                            if _const_str(v) is None:
                                return None
                            col = v.value
            elif method == "drop":
                dropped = next((k.value for k in call.keywords if k.arg == "columns"), None)
                if dropped is not None and any(_const_str(n) == col for n in ast.walk(dropped)):
                    return None
            elif method not in FRAME_PRESERVING_METHODS:
                return None
        return col

    def _find_frame_writes(
        self, mod: _Module, frame: str, column: str, scope, after_line: int, depth: int = 0, lineage: tuple = ()
    ) -> list[dict]:
        """Database writes of DataFrame `frame` (carrying `column`) in `scope` after `after_line`.

        Taint transfers through reassignment (`out = df`, `out = df.copy()`, renames) and is cut when `frame`
        is rebound to something unrelated.
        """
        lineage = lineage + (f"{frame}['{column}']",)
        writes: list[dict] = []
        assigns = sorted(
            (n for n in ast.walk(scope) if isinstance(n, ast.Assign) and n.lineno > after_line and len(n.targets) == 1),
            key=lambda n: n.lineno,
        )
        # Taint ends where `frame` is rebound to an unrelated value.
        kill_line = None
        for node in assigns:
            tgt = node.targets[0]
            if isinstance(tgt, ast.Name) and tgt.id == frame and self._derived_frame(node.value, frame, column) is None:
                kill_line = node.lineno
                break

        def live(line: int) -> bool:
            return line > after_line and (kill_line is None or line < kill_line)

        # Taint flows into aliases: out = df / df.copy() / df.rename(columns=...) / df[[...]]
        for node in assigns:
            tgt = node.targets[0]
            if not (isinstance(tgt, ast.Name) and tgt.id != frame and live(node.lineno)):
                continue
            new_col = self._derived_frame(node.value, frame, column)
            if new_col is not None and len(lineage) < 8:
                writes.extend(self._find_frame_writes(mod, tgt.id, new_col, scope, node.lineno, depth, lineage))

        loop_vars = set()
        for node in ast.walk(scope):
            if isinstance(node, (ast.For, ast.AsyncFor)) and live(node.lineno) and any(
                isinstance(n, ast.Name) and n.id == frame for n in ast.walk(node.iter)
            ):
                loop_vars.update(n.id for n in ast.walk(node.target) if isinstance(n, ast.Name))
        for node in ast.walk(scope):
            if not isinstance(node, ast.Call) or not live(getattr(node, "lineno", 0)):
                continue
            before = len(writes)
            self._match_write(mod, node, frame, column, scope, loop_vars, depth, lineage, writes)
            for w in writes[before:]:
                w.setdefault("lineage", list(lineage))
        return writes

    def _match_write(self, mod, node, frame, column, scope, loop_vars, depth, lineage, writes) -> None:
        """Append any database write that `node` performs with `frame`/`column` to `writes`."""
        func = node.func
        # 1. pandas: frame.to_sql(...)
        if isinstance(func, ast.Attribute) and func.attr == "to_sql" and isinstance(func.value, ast.Name) and func.value.id == frame:
            writes.append(self._to_sql_write(mod, node, column, scope))
            return
        # 2. SQLAlchemy ORM: Model(attr=row.<column>) or Model(attr=row['<column>']) while iterating the frame
        if self._resolve_symbol(mod, func, self.orm_models):
            for kwd in node.keywords:
                val, base, col = kwd.value, None, None
                if isinstance(val, ast.Attribute) and isinstance(val.value, ast.Name):
                    base, col = val.value.id, val.attr
                elif isinstance(val, ast.Subscript) and isinstance(val.value, ast.Name):
                    base, col = val.value.id, _const_str(val.slice)
                if kwd.arg and col == column and (base in loop_vars or base == frame):
                    write = self._orm_write(mod, node, kwd.arg, scope)
                    if write:
                        writes.append(write)
            return
        # 3. frame handed to a helper (same module or imported): follow it into the helper's parameter
        if depth >= MAX_HELPER_DEPTH:
            return
        fn_key = self._resolve_symbol(mod, func, self.functions)
        if fn_key is None:
            return
        helper_mod, helper_fn = self.functions[fn_key]
        params = _params(helper_fn)
        names = [params[i] for i, a in enumerate(node.args) if isinstance(a, ast.Name) and a.id == frame and i < len(params)]
        names += [k.arg for k in node.keywords if k.arg and isinstance(k.value, ast.Name) and k.value.id == frame]
        for pname in names:
            writes.extend(self._find_frame_writes(helper_mod, pname, column, helper_fn, 0, depth + 1, lineage))

    def _link_call_sites(self, mod: _Module):
        for node in ast.walk(mod.tree):
            if not isinstance(node, ast.Call):
                continue
            sink_key, tainted, via = None, None, None
            callee = self._resolve_symbol(mod, node.func, self.sinks)
            if callee:
                idx = self.sinks[callee]["tainted_index"]
                if idx is not None and idx < len(node.args):
                    sink_key, tainted, via = callee, node.args[idx], "direct_call"
            elif isinstance(node.func, ast.Attribute) and node.func.attr in APPLY_METHODS and node.args:
                callee = self._resolve_symbol(mod, node.args[0], self.sinks)
                if callee:
                    sink_key, tainted, via = callee, node.func.value, f"{node.func.attr}()"
            if sink_key is None:
                continue
            sink = self.sinks[sink_key]
            scope = self._scope_of(mod, node)
            destination = self._destination(mod, node)
            writes: list[dict] = []
            if destination and destination["kind"] == "dataframe_column":
                writes = self._find_frame_writes(mod, destination["dataframe"], destination["column"], scope, destination["line"])
            elif destination and destination["kind"] == "orm_column":
                ctor = mod.parents.get(mod.parents.get(node))
                write = self._orm_write(mod, ctor, destination["column"], scope)
                writes = [write] if write else []
            writes.sort(key=lambda w: (w["file"], w["line"]))
            self.findings.append(
                {
                    "id": None,
                    "source": {"file": mod.relpath, **self._trace_origin(mod, tainted, scope)},
                    "call_site": {"file": mod.relpath, "line": node.lineno, "via": via, "code": _short(_redact_literals(node))},
                    "sink": {
                        "module": sink["module"],
                        "function": sink["function"],
                        "file": sink["file"],
                        "line": sink["line"],
                        "kind": sink["kind"],
                        "tainted_param": sink["params"][sink["tainted_index"]],
                    },
                    "destination": destination,
                    "db_writes": writes,
                    "assets": [{k: a[k] for k in ("algorithm", "key_size", "curve", "file", "line")} for a in sink["assets"]],
                }
            )

    # ---------- reporting ----------
    @staticmethod
    def flow_text(f: dict) -> str:
        dest = f["destination"] or {}
        if dest.get("kind") == "dataframe_column":
            right = f"{dest['dataframe']}['{dest['column']}']"
        elif dest.get("kind") == "orm_column":
            right = f"{dest['model']}.{dest['column']}"
        else:
            right = "(unassigned)"
        return (
            f"{f['call_site']['file']}:{f['call_site']['line']} {f['source'].get('expr', '?')} -> "
            f"{f['sink']['module']}.{f['sink']['function']}({f['sink']['tainted_param']}) -> {right}"
        )

    @staticmethod
    def write_text(w: dict) -> str:
        where = f"{w['file']}:{w['line']} {w['kind']}"
        if not w["resolved"]:
            return f"UNRESOLVED ({w['reason']}) <- {where}"
        table = f"{w['schema']}.{w['table']}" if w["schema"] else w["table"]
        note = "" if w.get("committed", True) else " [no commit() in scope]"
        lineage = w.get("lineage") or []
        via = f" via {' -> '.join(lineage)}" if len(lineage) > 1 else ""
        return f"{table}.{w['column']} <- {where}{via}{note}"

    def to_cbom(self) -> dict:
        def asset_name(a):
            if a["algorithm"] == "RSA":
                return f"RSA-{a['key_size']}" if a["key_size"] else "RSA"
            return f"ECC-{a['curve']}" if a["curve"] else "ECC"

        groups: dict[str, dict] = {}
        for asset in sorted(self.assets, key=lambda a: (a["file"], a["line"])):
            g = groups.setdefault(asset_name(asset), {"asset": asset, "occurrences": [], "functions": set(), "flows": []})
            g["occurrences"].append(asset)
            g["functions"].update(asset["functions"])
        for f in self.findings:
            for a in f["assets"]:
                g = groups.get(asset_name(a))
                if g is not None and f not in g["flows"]:
                    g["flows"].append(f)

        components = []
        for name in sorted(groups):
            g = groups[name]
            asset = g["asset"]
            algo = {
                "executionEnvironment": "software-plain-ram",
                "implementationPlatform": "generic",
                "cryptoFunctions": sorted(g["functions"]),
                "nistQuantumSecurityLevel": 0,
            }
            if asset["algorithm"] == "RSA":
                algo["primitive"] = "pke"
                if asset["key_size"]:
                    algo["parameterSetIdentifier"] = str(asset["key_size"])
                    if asset["key_size"] in _RSA_CLASSICAL_BITS:
                        algo["classicalSecurityLevel"] = _RSA_CLASSICAL_BITS[asset["key_size"]]
                oid = RSA_OID
            else:
                algo["primitive"] = "other"
                if asset["curve"]:
                    algo["curve"] = asset["curve"]
                oid = EC_OID
            properties = [
                {"name": "pqc-sweep:quantum-vulnerable", "value": "true"},
                {
                    "name": "pqc-sweep:remediation",
                    "value": f"{ENVELOPE_MODULE}.{ENVELOPE_CLASS} (ML-KEM-768 + AES-256-GCM, RSA-OAEP legacy read)"
                    if asset["algorithm"] == "RSA"
                    else "manual review: ECC usage is reported but not auto-mutated",
                },
            ]
            for f in g["flows"]:
                properties.append({"name": "pqc-sweep:taint-flow", "value": f"{f['id']} {self.flow_text(f)}"})
                if f["source"].get("dataframe_origin"):
                    properties.append({"name": "pqc-sweep:taint-origin", "value": f"{f['id']} {f['source']['dataframe_origin']['expr']}"})
                for w in f["db_writes"]:
                    properties.append({"name": "pqc-sweep:db-sink", "value": f"{f['id']} {self.write_text(w)}"})
            components.append(
                {
                    "type": "cryptographic-asset",
                    "bom-ref": f"crypto/algorithm/{name.lower()}",
                    "name": name,
                    "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": algo, "oid": oid},
                    "evidence": {
                        "occurrences": [{"location": o["file"], "line": o["line"], "additionalContext": o["code"]} for o in g["occurrences"]]
                    },
                    "properties": properties,
                }
            )

        digest = hashlib.sha256()
        for name in sorted(self.modules):
            digest.update(self.modules[name].relpath.encode())
            digest.update(self.modules[name].source.encode())
        app_name = os.path.basename(self.repo) or "repo"
        app_ref = f"application/{app_name}"
        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "serialNumber": f"urn:uuid:{uuid.uuid5(_CBOM_NAMESPACE, digest.hexdigest())}",
            "version": 1,
            "metadata": {
                "tools": {"components": [{"type": "application", "name": TOOL_NAME, "version": TOOL_VERSION}]},
                "component": {"type": "application", "bom-ref": app_ref, "name": app_name},
            },
            "components": components,
            "dependencies": [{"ref": app_ref, "dependsOn": [c["bom-ref"] for c in components]}],
        }

    def write_cbom(self, path: str) -> dict:
        cbom = self.to_cbom()
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(cbom, fh, indent=2)
            fh.write("\n")
        return cbom


# ====================================================================================
# Mutation
# ====================================================================================


def _removed_vars(sink: dict) -> set[str]:
    return set(sink["key_vars"]) | set(sink["pub_vars"])


def _leftover_refs(source: str, removed: set[str]) -> set[str]:
    return {n.id for n in ast.walk(ast.parse(source)) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and n.id in removed}


def _rsa_sinks(sinks: dict[str, dict]) -> dict[str, dict]:
    return {name: s for name, s in sinks.items() if any(a["algorithm"] == "RSA" for a in s["assets"])}


class ASTMutator(ast.NodeTransformer):
    """Fallback rewriter on the stdlib `ast`. Comments and formatting are NOT preserved."""

    def __init__(self, sinks: dict[str, dict], crypto_aliases: dict[str, str]):
        self.sinks = _rsa_sinks(sinks)
        self.rsa_aliases = {alias for alias, kind in crypto_aliases.items() if kind == "rsa"}
        self.mutated_functions: list[str] = []
        self.skipped: list[str] = []
        self._current: dict | None = None
        self._scope: list[str] = []

    @staticmethod
    def _envelope_call(arg) -> ast.Call:
        return ast.Call(
            func=ast.Attribute(
                value=ast.Call(func=ast.Name(id=ENVELOPE_CLASS, ctx=ast.Load()), args=[], keywords=[]),
                attr="encrypt",
                ctx=ast.Load(),
            ),
            args=[arg, ast.Call(func=ast.Name(id=ENVELOPE_KEY_LOADER, ctx=ast.Load()), args=[], keywords=[])],
            keywords=[],
        )

    def visit_ClassDef(self, node):
        self._scope.append(node.name)
        node = self.generic_visit(node)
        self._scope.pop()
        return node

    def visit_FunctionDef(self, node):
        qualname = ".".join(self._scope + [node.name])
        sink = self.sinks.get(qualname)
        self._scope.append(node.name)
        try:
            if sink is None:
                outer, self._current = self._current, None
                node = self.generic_visit(node)
                self._current = outer
                return node
            removed = _removed_vars(sink)
            original = ast.unparse(node)
            node.body = [
                stmt
                for stmt in node.body
                if not (isinstance(stmt, ast.Assign) and all(isinstance(t, ast.Name) and t.id in removed for t in stmt.targets))
            ]
            outer, self._current = self._current, sink
            node = self.generic_visit(node)
            self._current = outer
            if sink["kind"] == "keygen-only" and sink["tainted_index"] is not None:
                param = sink["params"][sink["tainted_index"]]
                returns = [s for s in _own_nodes(node) if isinstance(s, ast.Return)]
                for ret in returns:
                    ret.value = self._envelope_call(ast.Name(id=param, ctx=ast.Load()))
                if not returns:
                    node.body.append(ast.Return(value=self._envelope_call(ast.Name(id=param, ctx=ast.Load()))))
            if not node.body:
                node.body = [ast.Pass()]
            leftovers = _leftover_refs(ast.unparse(ast.fix_missing_locations(node)), removed)
            if leftovers:
                # Key material is still used elsewhere in the function: leave it untouched for manual review.
                self.skipped.append(f"{qualname} (still references {', '.join(sorted(leftovers))})")
                return ast.parse(original).body[0]
            self.mutated_functions.append(qualname)
            return node
        finally:
            self._scope.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Call(self, node: ast.Call):
        self.generic_visit(node)
        sink = self._current
        if (
            sink
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "encrypt"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in _removed_vars(sink)
            and node.args
        ):
            return self._envelope_call(node.args[0])
        return node

    def visit_Module(self, node: ast.Module):
        self.generic_visit(node)
        if not self.mutated_functions:
            return node
        still_used = {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}
        new_body = []
        for stmt in node.body:
            if isinstance(stmt, ast.ImportFrom) and stmt.module == ASYMMETRIC_PKG and stmt.level == 0:
                stmt.names = [a for a in stmt.names if not ((a.asname or a.name) in self.rsa_aliases and (a.asname or a.name) not in still_used)]
                if not stmt.names:
                    continue
            if isinstance(stmt, ast.Import):
                stmt.names = [a for a in stmt.names if not (a.asname in self.rsa_aliases and a.asname not in still_used)]
                if not stmt.names:
                    continue
            new_body.append(stmt)
        insert_at = 0
        for i, stmt in enumerate(new_body):
            is_docstring = i == 0 and isinstance(stmt, ast.Expr) and _const_str(stmt.value) is not None
            is_future = isinstance(stmt, ast.ImportFrom) and stmt.module == "__future__"
            if is_docstring or is_future:
                insert_at = i + 1
        if not any(isinstance(s, ast.ImportFrom) and s.module == ENVELOPE_MODULE for s in new_body):
            new_body.insert(insert_at, ast.parse(ENVELOPE_IMPORT).body[0])
        node.body = new_body
        return node


if cst is not None:

    def _comment_lines_from(stmt) -> list:
        """Leading comment lines plus any trailing same-line comment of a statement being removed."""
        lines = [ln for ln in getattr(stmt, "leading_lines", ()) if ln.comment is not None]
        trailing = getattr(getattr(stmt, "trailing_whitespace", None), "comment", None)
        if trailing is not None:
            lines.append(cst.EmptyLine(indent=True, whitespace=cst.SimpleWhitespace(""), comment=trailing))
        return lines

    def _splice_body(body, transform) -> list:
        """Apply transform(stmt) -> stmt | None; removed statements hand their comments to the next kept statement."""
        out, carried = [], []
        for stmt in body:
            new = transform(stmt)
            if new is None:
                carried.extend(_comment_lines_from(stmt))
                continue
            if carried:
                new = new.with_changes(leading_lines=carried + list(new.leading_lines))
                carried = []
            out.append(new)
        if carried:
            out.append(cst.SimpleStatementLine(body=[cst.Pass()], leading_lines=carried))
        return out

    def _envelope_call_cst(arg_value):
        return cst.Call(
            func=cst.Attribute(value=cst.Call(func=cst.Name(ENVELOPE_CLASS)), attr=cst.Name("encrypt")),
            args=[
                cst.Arg(value=arg_value, comma=cst.Comma(whitespace_after=cst.SimpleWhitespace(" "))),
                cst.Arg(value=cst.Call(func=cst.Name(ENVELOPE_KEY_LOADER))),
            ],
        )

    class CSTMutator(cst.CSTTransformer):
        """Comment-preserving rewriter on libcst's concrete syntax tree."""

        def __init__(self, sinks: dict[str, dict], crypto_aliases: dict[str, str]):
            super().__init__()
            self.sinks = _rsa_sinks(sinks)
            self.rsa_aliases = {alias for alias, kind in crypto_aliases.items() if kind == "rsa"}
            self.mutated_functions: list[str] = []
            self.skipped: list[str] = []
            self._scope: list[str] = []
            self._sink_stack: list = []

        @property
        def _current(self):
            return self._sink_stack[-1] if self._sink_stack else None

        def visit_ClassDef(self, node):
            self._scope.append(node.name.value)
            self._sink_stack.append(None)

        def leave_ClassDef(self, original, updated):
            self._scope.pop()
            self._sink_stack.pop()
            return updated

        def visit_FunctionDef(self, node):
            self._scope.append(node.name.value)
            self._sink_stack.append(self.sinks.get(".".join(self._scope)))

        def leave_Call(self, original, updated):
            sink = self._current
            func = updated.func
            if (
                sink
                and isinstance(func, cst.Attribute)
                and func.attr.value == "encrypt"
                and isinstance(func.value, cst.Name)
                and func.value.value in _removed_vars(sink)
                and updated.args
            ):
                return _envelope_call_cst(updated.args[0].value)
            return updated

        def leave_Return(self, original, updated):
            sink = self._current
            if sink and sink["kind"] == "keygen-only" and sink["tainted_index"] is not None:
                return updated.with_changes(value=_envelope_call_cst(cst.Name(sink["params"][sink["tainted_index"]])))
            return updated

        def leave_FunctionDef(self, original, updated):
            qualname = ".".join(self._scope)
            sink = self._sink_stack.pop()
            self._scope.pop()
            if sink is None:
                return updated
            if not isinstance(updated.body, cst.IndentedBlock):
                self.skipped.append(f"{qualname} (single-line function body)")
                return original
            removed = _removed_vars(sink)

            def drop_key_assignments(stmt):
                if isinstance(stmt, cst.SimpleStatementLine) and len(stmt.body) == 1 and isinstance(stmt.body[0], cst.Assign):
                    if all(isinstance(t.target, cst.Name) and t.target.value in removed for t in stmt.body[0].targets):
                        return None
                return stmt

            body = _splice_body(updated.body.body, drop_key_assignments)
            if sink["kind"] == "keygen-only" and sink["tainted_index"] is not None:
                probe = ast.parse(cst.Module(body=[updated]).code).body[0]
                if not any(isinstance(n, ast.Return) for n in _own_nodes(probe)):
                    param = sink["params"][sink["tainted_index"]]
                    body.append(cst.SimpleStatementLine(body=[cst.Return(value=_envelope_call_cst(cst.Name(param)))]))
            if not body:
                body = [cst.SimpleStatementLine(body=[cst.Pass()])]
            new_fn = updated.with_changes(body=updated.body.with_changes(body=body))
            leftovers = _leftover_refs(cst.Module(body=[new_fn]).code, removed)
            if leftovers:
                self.skipped.append(f"{qualname} (still references {', '.join(sorted(leftovers))})")
                return original
            self.mutated_functions.append(qualname)
            return new_fn

        def leave_Module(self, original, updated):
            if not self.mutated_functions:
                return updated
            still_used = {n.id for n in ast.walk(ast.parse(updated.code)) if isinstance(n, ast.Name)}
            unused_rsa = {a for a in self.rsa_aliases if a not in still_used}

            def alias_local(alias):
                if alias.asname is not None:
                    return alias.asname.name.value
                return get_full_name_for_node(alias.name)

            def strip_rsa_import(stmt):
                if not (isinstance(stmt, cst.SimpleStatementLine) and len(stmt.body) == 1):
                    return stmt
                imp = stmt.body[0]
                if isinstance(imp, cst.ImportFrom):
                    if imp.relative or isinstance(imp.names, cst.ImportStar) or get_full_name_for_node(imp.module) != ASYMMETRIC_PKG:
                        return stmt
                elif not isinstance(imp, cst.Import):
                    return stmt
                names = [a for a in imp.names if alias_local(a) not in unused_rsa]
                if len(names) == len(imp.names):
                    return stmt
                if not names:
                    return None
                names[-1] = names[-1].with_changes(comma=cst.MaybeSentinel.DEFAULT)
                return stmt.with_changes(body=[imp.with_changes(names=names)])

            body = _splice_body(updated.body, strip_rsa_import)
            already = any(
                isinstance(s, cst.SimpleStatementLine)
                and isinstance(s.body[0], cst.ImportFrom)
                and s.body[0].module is not None
                and get_full_name_for_node(s.body[0].module) == ENVELOPE_MODULE
                for s in body
            )
            if not already:
                insert_at = 0
                for i, s in enumerate(body):
                    if not isinstance(s, cst.SimpleStatementLine) or len(s.body) != 1:
                        break
                    small = s.body[0]
                    is_doc = i == 0 and isinstance(small, cst.Expr) and isinstance(small.value, (cst.SimpleString, cst.ConcatenatedString))
                    is_future = (
                        isinstance(small, cst.ImportFrom) and small.module is not None and get_full_name_for_node(small.module) == "__future__"
                    )
                    if not (is_doc or is_future):
                        break
                    insert_at = i + 1
                body.insert(insert_at, cst.parse_statement(ENVELOPE_IMPORT + "\n"))
            return updated.with_changes(body=body)


def mutate_source(source: str, filename: str, sinks: dict[str, dict], crypto_aliases: dict[str, str], prefer_cst: bool = True):
    """Return (new_source or None, mutated_functions, skipped, rewriter_name)."""
    if prefer_cst and cst is not None:
        mutator = CSTMutator(sinks, crypto_aliases)
        new_source = cst.parse_module(source).visit(mutator).code
        rewriter = "libcst"
    else:
        mutator = ASTMutator(sinks, crypto_aliases)
        tree = mutator.visit(ast.parse(source, filename=filename))
        ast.fix_missing_locations(tree)
        new_source = ast.unparse(tree) + "\n"
        rewriter = "ast"
    if not mutator.mutated_functions:
        return None, [], mutator.skipped, rewriter
    compile(new_source, filename, "exec")
    return new_source, mutator.mutated_functions, mutator.skipped, rewriter


def mutate_repo(tracker: TaintTracker, backup_dir: str | None = None, prefer_cst: bool = True) -> list[dict]:
    results = []
    by_module: dict[str, dict[str, dict]] = {}
    for (mod_name, qualname), sink in sorted(tracker.sinks.items()):
        by_module.setdefault(mod_name, {})[qualname] = sink
    for mod_name, sinks in by_module.items():
        mod = tracker.modules[mod_name]
        new_source, mutated, skipped, rewriter = mutate_source(mod.source, mod.relpath, sinks, mod.crypto_aliases, prefer_cst)
        if new_source is not None:
            path = os.path.join(tracker.repo, mod.relpath)
            if backup_dir:
                dest = os.path.join(backup_dir, mod.relpath)
                os.makedirs(os.path.dirname(dest) or ".", exist_ok=True)
                if not os.path.exists(dest):
                    shutil.copy2(path, dest)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(new_source)
        results.append({"file": mod.relpath, "mutated": mutated, "skipped": skipped, "rewriter": rewriter})
    return results


# ====================================================================================
# DDL
# ====================================================================================


def quote_ident(name: str, dialect: str) -> str:
    if dialect == "mysql":
        return "`" + name.replace("`", "``") + "`"
    if dialect == "mssql":
        return "[" + name.replace("]", "]]") + "]"
    return '"' + name.replace('"', '""') + '"'


def alter_column_sql(table: str, column: str, width: int, dialect: str = "postgresql", schema: str | None = None) -> str:
    qualified = (quote_ident(schema, dialect) + "." if schema else "") + quote_ident(table, dialect)
    col = quote_ident(column, dialect)
    if dialect == "postgresql":
        return f"ALTER TABLE {qualified} ALTER COLUMN {col} TYPE VARCHAR({width});"
    if dialect == "mysql":
        return f"ALTER TABLE {qualified} MODIFY COLUMN {col} VARCHAR({width});"
    if dialect == "mssql":
        return f"ALTER TABLE {qualified} ALTER COLUMN {col} VARCHAR({width});"
    if dialect == "sqlite":
        return f"-- SQLite: {qualified}.{col} needs no change (column lengths are not enforced)."
    raise ValueError(f"unsupported dialect {dialect!r}; choose from {', '.join(DIALECTS)}")


def _sql_literal(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def postgres_guarded_alter(table: str, column: str, width: int, schema: str | None = None) -> str:
    """Idempotent PL/pgSQL block: widen only when the column is a shorter VARCHAR/CHAR.

    Skips TEXT and VARCHAR with no limit or a limit >= width; warns if the column is missing;
    raises (aborting the migration) for any other type, e.g. BYTEA, which needs a data conversion.
    """
    alter = alter_column_sql(table, column, width, "postgresql", schema)
    schema_expr = _sql_literal(schema) if schema else "current_schema()"
    target = f"{schema + '.' if schema else ''}{table}.{column}"
    label = _sql_literal(target)
    return "\n".join(
        [
            "DO $pqc$",
            "DECLARE",
            "    v_type text;",
            "    v_len integer;",
            "BEGIN",
            "    SELECT data_type, character_maximum_length INTO v_type, v_len",
            "    FROM information_schema.columns",
            f"    WHERE table_schema = {schema_expr}",
            f"      AND table_name = {_sql_literal(table)}",
            f"      AND column_name = {_sql_literal(column)};",
            "    IF NOT FOUND THEN",
            f"        RAISE WARNING 'pqc-sweep: % not found, nothing altered', {label};",
            f"    ELSIF v_type = 'text' OR (v_type = 'character varying' AND (v_len IS NULL OR v_len >= {width})) THEN",
            f"        RAISE NOTICE 'pqc-sweep: % already holds % chars (%), skipped', {label}, {width}, v_type;",
            "    ELSIF v_type IN ('character varying', 'character') THEN",
            f"        {alter}",
            f"        RAISE NOTICE 'pqc-sweep: % widened to VARCHAR({width})', {label};",
            "    ELSE",
            f"        RAISE EXCEPTION 'pqc-sweep: % is %, which needs a manual data migration', {label}, v_type;",
            "    END IF;",
            "END",
            "$pqc$;",
        ]
    )


def generate_ddl_diff(findings: list[dict], path: str, max_plaintext_bytes: int = 320, dialect: str = "postgresql") -> dict:
    """Write migration.sql widening every resolved database column that receives envelope ciphertext.

    Returns {"statements": [...emitted SQL units...], "alters": [...bare ALTERs...], "unresolved": [...], "width": int}.
    For PostgreSQL each ALTER is wrapped in an idempotent DO block (see postgres_guarded_alter).
    """
    if dialect not in DIALECTS:
        raise ValueError(f"unsupported dialect {dialect!r}; choose from {', '.join(DIALECTS)}")
    width = column_width(max_plaintext_bytes)
    statements: list[str] = []
    alters: list[str] = []
    unresolved: list[str] = []
    seen: set[tuple] = set()
    body: list[str] = []
    for f in findings:
        dest = f.get("destination") or {}
        if dest.get("kind") not in ("dataframe_column", "orm_column"):
            continue
        body.append(f"-- {f['id']}: {TaintTracker.flow_text(f)}")
        if not f["db_writes"]:
            target = f"{dest['dataframe']}['{dest['column']}']" if dest["kind"] == "dataframe_column" else f"{dest['model']}.{dest['column']}"
            msg = f"{f['id']}: no database write found for {target}"
            unresolved.append(msg)
            body.append(f"-- UNRESOLVED {msg}; widen its table column to VARCHAR({width}) manually.")
            continue
        for w in f["db_writes"]:
            body.append(f"--   sink: {w['file']}:{w['line']} {w['kind']}: {w['code']}")
            if not w["resolved"]:
                msg = f"{f['id']}: {w['file']}:{w['line']} {w['reason']}"
                unresolved.append(msg)
                body.append(f"-- UNRESOLVED {w['reason']}; column \"{w['column']}\" needs VARCHAR({width}).")
                continue
            if w.get("committed") is False:
                body.append("--   note: no session.commit() found in the same scope; confirm this ORM write is persisted.")
            key = (w["schema"], w["table"], w["column"])
            if key in seen:
                body.append("--   (already altered above)")
                continue
            seen.add(key)
            stmt = alter_column_sql(w["table"], w["column"], width, dialect, w["schema"])
            if stmt.startswith("--"):
                body.append(stmt)
                continue
            alters.append(stmt)
            if dialect == "postgresql":
                stmt = postgres_guarded_alter(w["table"], w["column"], width, w["schema"])
            body.append(stmt)
            statements.append(stmt)

    header = [
        "-- pqc-sweep migration: ML-KEM-768 hybrid envelope widens ciphertext columns.",
        f"-- dialect: {dialect}; envelope for a {max_plaintext_bytes}-byte plaintext = "
        f"{envelope_length(max_plaintext_bytes)} chars (RSA-2048 base64 ~344); VARCHAR({width}) chosen.",
    ]
    if dialect == "mysql":
        header.append("-- MySQL: MODIFY COLUMN restates the whole definition; re-add NOT NULL/DEFAULT if the column had them.")
    if unresolved:
        header.append(f"-- WARNING: {len(unresolved)} unresolved sink(s); see UNRESOLVED lines below.")
    begin, commit = {"postgresql": ("BEGIN;", "COMMIT;"), "mssql": ("BEGIN TRANSACTION;", "COMMIT;")}.get(dialect, (None, None))
    lines = header + ([begin] if begin and statements else []) + body + ([commit] if commit and statements else [])
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    return {"statements": statements, "alters": alters, "unresolved": unresolved, "width": width}
