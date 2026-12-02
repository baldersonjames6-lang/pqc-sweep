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
TOOL_VERSION = "0.3.0"
TOOL_FILES = {"pqc_envelope.py", "pqc_engine.py", "pqc_cli.py"}
SKIP_DIRS = {".git", ".venv", "venv", "env", "__pycache__", ".pqc_sweep", "node_modules", ".tox", ".mypy_cache"}

ASYMMETRIC_PKG = "cryptography.hazmat.primitives.asymmetric"
PADDING_MODULE = f"{ASYMMETRIC_PKG}.padding"
ENCRYPTION_PADDINGS = {"OAEP", "PKCS1v15"}
SIGNATURE_PADDINGS = {"PSS", "PKCS1v15"}
PADDING_SCHEMES = {"OAEP", "PKCS1v15", "PSS"}
CRYPTO_FUNCTION = {"encrypt": "encrypt", "decrypt": "decrypt", "sign": "sign", "verify": "verify"}
TAINT_EXCLUDED_PARAMS = {"self", "cls"}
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

# PyCryptodome APIs reported in the CBOM (not rewritten): (submodule, imported name, attribute) -> (algorithm, functions, scheme)
PYCRYPTODOME_APIS = {
    ("PublicKey", "RSA", "generate"): ("RSA", ("keygen",), None),
    ("PublicKey", "RSA", "import_key"): ("RSA", ("unknown",), None),
    ("PublicKey", "RSA", "importKey"): ("RSA", ("unknown",), None),
    ("PublicKey", "ECC", "generate"): ("ECC", ("keygen",), None),
    ("PublicKey", "ECC", "import_key"): ("ECC", ("unknown",), None),
    ("Cipher", "PKCS1_OAEP", "new"): ("RSA", ("encrypt", "decrypt"), "OAEP"),
    ("Cipher", "PKCS1_v1_5", "new"): ("RSA", ("encrypt", "decrypt"), "PKCS1v15"),
    ("Signature", "pkcs1_15", "new"): ("RSA", ("sign", "verify"), "PKCS1v15"),
    ("Signature", "pss", "new"): ("RSA", ("sign", "verify"), "PSS"),
    ("Signature", "DSS", "new"): ("ECC", ("sign", "verify"), "DSS"),
}

ENVELOPE_MODULE = "pqc_envelope"
ENVELOPE_CLASS = "QuantumSafeHybridEnvelope"
ENVELOPE_KEY_LOADER = "load_pqc_public_key"
ENVELOPE_PRIVATE_LOADER = "load_pqc_private_key"
ENVELOPE_IMPORT = f"from {ENVELOPE_MODULE} import {ENVELOPE_CLASS}, {ENVELOPE_PRIVATE_LOADER}, {ENVELOPE_KEY_LOADER}"

# Fixed namespace so the CBOM serial number is a pure function of the scanned sources.
_CBOM_NAMESPACE = uuid.UUID("6f3a1c9e-2b7d-5e40-9a1f-8c2d4e6b0a17")

RSA_OID = "1.2.840.113549.1.1.1"
EC_OID = "1.2.840.10045.2.1"
_RSA_CLASSICAL_BITS = {1024: 80, 2048: 112, 3072: 128, 4096: 152, 7680: 192, 15360: 256}

XWING_CIPHERTEXT_BYTES = 1120  # ML-KEM-768 (1088) + X25519 (32)
GCM_NONCE_BYTES = 12
GCM_TAG_BYTES = 16
ENVELOPE_HEADER = "pqc:v2:xwing"
BINARY_MAGIC = b"PQC\x02"

DIALECTS = ("postgresql", "mysql", "mssql", "sqlite")


def cst_available() -> bool:
    return cst is not None


def envelope_length(max_plaintext_bytes: int) -> int:
    def b64len(n: int) -> int:
        return 4 * ((n + 2) // 3)

    return (
        len(ENVELOPE_HEADER)
        + 3
        + b64len(XWING_CIPHERTEXT_BYTES)
        + b64len(GCM_NONCE_BYTES)
        + b64len(max_plaintext_bytes + GCM_TAG_BYTES)
    )


def column_width(max_plaintext_bytes: int) -> int:
    """Smallest power of two (>= 2048) that fits both stored forms of the envelope.

    Text form: `pqc:v2:xwing:...` from QuantumSafeHybridEnvelope.encrypt.
    Binary form: base64 of the bytes from encrypt_bytes (what rewritten `.encrypt()` call sites return,
    typically base64-encoded by the caller before storage).
    """

    def b64len(n: int) -> int:
        return 4 * ((n + 2) // 3)

    binary = len(BINARY_MAGIC) + XWING_CIPHERTEXT_BYTES + GCM_NONCE_BYTES + max_plaintext_bytes + GCM_TAG_BYTES
    width = max(envelope_length(max_plaintext_bytes), b64len(binary))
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
        self.padding_aliases: set[str] = set()  # local names bound to ...asymmetric.padding
        self.padding_ctors: dict[str, str] = {}  # local name -> "OAEP" | "PKCS1v15" | "PSS" (from ...padding import OAEP)
        self.padding_vars: dict[str, str] = {}  # NAME = padding.OAEP(...) anywhere in the module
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


def padding_kind(expr, mod: _Module) -> str | None:
    """'OAEP' | 'PKCS1v15' | 'PSS' if `expr` is a cryptography padding object (constructor call or a variable bound to one)."""
    if isinstance(expr, ast.Name):
        return mod.padding_vars.get(expr.id)
    if not isinstance(expr, ast.Call):
        return None
    func = expr.func
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id in mod.padding_aliases:
        return func.attr if func.attr in PADDING_SCHEMES else None
    if isinstance(func, ast.Name):
        return mod.padding_ctors.get(func.id)
    return None


def rsa_operation(call, mod: _Module) -> tuple[str, str] | None:
    """(op, scheme) for RSA encrypt/decrypt (OAEP/PKCS1v15) and sign/verify (PSS/PKCS1v15) calls, detected by padding.

    The `cryptography` RSA API always takes an explicit padding object, so this finds RSA operations no matter
    where the key came from (generated locally, loaded from PEM, passed in as a parameter, held on `self`).
    """
    if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)):
        return None
    op = call.func.attr
    if op not in CRYPTO_FUNCTION:
        return None
    allowed = ENCRYPTION_PADDINGS if op in ("encrypt", "decrypt") else SIGNATURE_PADDINGS
    for cand in list(call.args) + [k.value for k in call.keywords if k.arg == "padding"]:
        kind = padding_kind(cand, mod)
        if kind in allowed:
            return op, kind
    return None


def _register_padding_vars(mod: _Module) -> None:
    for node in ast.walk(mod.tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            kind = padding_kind(node.value, mod) if isinstance(node.value, ast.Call) else None
            if kind:
                mod.padding_vars[node.targets[0].id] = kind


def remediation_text(algorithm: str, functions: set, library: str | None = None) -> str:
    if library == "pycryptodome":
        return "manual review: PyCryptodome usage is reported but not auto-rewritten (ML-KEM / ML-DSA migration needed)"
    if algorithm != "RSA":
        return "manual review: ECC usage is reported but not auto-rewritten"
    if functions & {"encrypt", "decrypt"}:
        return (f"auto-rewritable: encrypt/decrypt call sites move to {ENVELOPE_MODULE}.{ENVELOPE_CLASS} "
                "(hybrid X-Wing = X25519 + ML-KEM-768, AES-256-GCM; decrypt keeps an RSA fallback for legacy data)")
    if functions & {"sign", "verify"}:
        return "manual review: migrate signatures to ML-DSA (FIPS 204); not auto-rewritten"
    return "manual review: RSA key generation found; migrate its consumers (not auto-rewritten)"


class TaintTracker(ast.NodeVisitor):
    """Pass 1: import maps, RSA/ECC sinks, ORM models. Pass 2: cross-file call sites and database writes."""

    def __init__(self, repo: str):
        self.repo = os.path.abspath(repo)
        self.modules: dict[str, _Module] = {}
        self.skipped_files: list[str] = []  # unparseable or non-UTF-8 files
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
            with open(os.path.join(self.repo, rel), "rb") as fh:
                raw = fh.read()
            try:
                # Decode bytes directly (not text mode) so CRLF line endings survive a rewrite.
                source = raw.decode("utf-8-sig")
                tree = ast.parse(source, filename=rel)
            except (UnicodeDecodeError, SyntaxError, ValueError) as exc:
                self.skipped_files.append(f"{rel}: {type(exc).__name__}")
                continue
            mod = _Module(module_name(rel), rel, source, tree)
            mod.bom = raw.startswith(b"\xef\xbb\xbf")
            self.modules[mod.name] = mod
        for mod in self.modules.values():
            # imports first so padding aliases are known before padding variables and functions are analysed
            self._mod = mod
            for node in ast.walk(mod.tree):
                if isinstance(node, ast.Import):
                    self.visit_Import(node)
                elif isinstance(node, ast.ImportFrom):
                    self.visit_ImportFrom(node)
            _register_padding_vars(mod)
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
            if alias.asname and alias.name == PADDING_MODULE:
                self._mod.padding_aliases.add(alias.asname)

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
            if base == ASYMMETRIC_PKG and alias.name == "padding":
                self._mod.padding_aliases.add(local)
            if base == PADDING_MODULE and alias.name in PADDING_SCHEMES:
                self._mod.padding_ctors[local] = alias.name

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
        asset = {"file": self._mod.relpath, "line": call.lineno, "function": function, "code": _short(call), "functions": ["keygen"], "scheme": None}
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
        """Record RSA/ECC assets in `fn`; register it as a taint sink if it RSA-encrypts one of its parameters.

        Key generation alone never makes a function a sink: functions that *create* keys (TLS certs,
        `generate_keys()` helpers) are reported in the CBOM but are not rewritten.
        """
        mod = self._mod
        params = _params(fn)
        key_size: dict[str, int | None] = {}
        nodes = list(_own_nodes(fn))
        assets: list[dict] = []
        for node in nodes:
            kind = self._keygen_kind(node)
            if kind:
                asset = self._asset_from_keygen(node, kind, qualname)
                assets.append(asset)
                parent = self._mod.parents.get(node)
                if isinstance(parent, ast.Assign) and len(parent.targets) == 1 and isinstance(parent.targets[0], ast.Name):
                    key_size[parent.targets[0].id] = asset["key_size"]
        for node in nodes:
            if (
                isinstance(node, ast.Assign)
                and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and isinstance(node.value, ast.Call)
                and isinstance(node.value.func, ast.Attribute)
                and node.value.func.attr == "public_key"
                and isinstance(node.value.func.value, ast.Name)
                and node.value.func.value.id in key_size
            ):
                key_size[node.targets[0].id] = key_size[node.value.func.value.id]
        encrypts = []
        for node in nodes:
            found = rsa_operation(node, mod)
            if not found:
                continue
            op, scheme = found
            recv = node.func.value
            assets.append(self._asset_from_operation(node, op, scheme, qualname, key_size.get(recv.id) if isinstance(recv, ast.Name) else None))
            if op == "encrypt":
                encrypts.append(node)
        self.assets.extend(assets)
        if not encrypts:
            return
        taint_params = [p for p in params if p not in TAINT_EXCLUDED_PARAMS]
        root = self._resolve_to_param(encrypts[0].args[0] if encrypts[0].args else None, fn, taint_params)
        if root not in taint_params:
            return  # encrypts something that is not an input of this function: CBOM asset only
        self.sinks[(mod.name, qualname)] = {
            "module": mod.name,
            "file": mod.relpath,
            "function": qualname,
            "line": fn.lineno,
            "params": params,
            "tainted_index": params.index(root),
            "kind": "encrypt-call",
            "encrypt_lines": [c.lineno for c in encrypts],
            "assets": [a for a in assets if "encrypt" in a["functions"]],
        }

    def _asset_from_operation(self, call: ast.Call, op: str, scheme: str, function: str | None, key_size: int | None) -> dict:
        return {
            "file": self._mod.relpath,
            "line": call.lineno,
            "function": function,
            "code": _short(_redact_literals(call)),
            "functions": [CRYPTO_FUNCTION[op]],
            "algorithm": "RSA",
            "key_size": key_size,
            "curve": None,
            "scheme": scheme,
        }

    def visit_Call(self, node: ast.Call):
        if self._func_depth == 0:
            kind = self._keygen_kind(node)
            if kind:
                self.assets.append(self._asset_from_keygen(node, kind, None))
            found = rsa_operation(node, self._mod)
            if found:
                self.assets.append(self._asset_from_operation(node, found[0], found[1], None, None))
        pycrypto = self._pycryptodome_asset(node)
        if pycrypto:
            self.assets.append(pycrypto)
        self.generic_visit(node)

    def _pycryptodome_asset(self, call: ast.Call) -> dict | None:
        """PyCryptodome (Crypto.* / Cryptodome.*) RSA/ECC usage: reported in the CBOM, never rewritten."""
        func = call.func
        if not (isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name)):
            return None
        target = self._mod.imports.get(func.value.id)
        if not target or target[1] is None:
            return None
        module, name = target
        root = module.split(".")[0]
        if root not in ("Crypto", "Cryptodome"):
            return None
        sub = module.split(".", 1)[1] if "." in module else ""
        spec = PYCRYPTODOME_APIS.get((sub, name, func.attr))
        if spec is None:
            return None
        algorithm, functions, scheme = spec
        key_size, curve = None, None
        if (name, func.attr) == ("RSA", "generate") and call.args and isinstance(call.args[0], ast.Constant):
            key_size = call.args[0].value
        if (name, func.attr) == ("ECC", "generate"):
            curve_node = next((k.value for k in call.keywords if k.arg == "curve"), None)
            curve = _const_str(curve_node)
        return {
            "file": self._mod.relpath,
            "line": call.lineno,
            "function": ".".join(self._scope) or None,
            "code": _short(_redact_literals(call)),
            "functions": list(functions),
            "algorithm": algorithm,
            "key_size": key_size,
            "curve": curve,
            "scheme": scheme,
            "library": "pycryptodome",
        }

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
                    "assets": [{k: a[k] for k in ("algorithm", "key_size", "curve", "file", "line", "functions", "scheme")} for a in sink["assets"]],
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
            suffix = " (PyCryptodome)" if a.get("library") == "pycryptodome" else ""
            if a["algorithm"] == "RSA":
                base = f"RSA-{a['key_size']}" if a["key_size"] else "RSA"
                if set(a["functions"]) <= {"sign", "verify"}:
                    return f"{base}-{a.get('scheme') or 'signature'}{suffix}"
                return base + suffix
            return (f"ECC-{a['curve']}" if a["curve"] else "ECC") + suffix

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
                funcs = g["functions"]
                if funcs & {"encrypt", "decrypt"}:
                    algo["primitive"] = "pke"
                elif funcs & {"sign", "verify"}:
                    algo["primitive"] = "signature"
                else:
                    algo["primitive"] = "unknown"  # key generated here; usage not visible in this function
                if asset["key_size"]:
                    algo["parameterSetIdentifier"] = str(asset["key_size"])
                    if asset["key_size"] in _RSA_CLASSICAL_BITS:
                        algo["classicalSecurityLevel"] = _RSA_CLASSICAL_BITS[asset["key_size"]]
                oid = RSA_OID
            else:
                algo["primitive"] = "signature" if g["functions"] & {"sign", "verify"} else "other"
                if asset["curve"]:
                    algo["curve"] = asset["curve"]
                oid = EC_OID
            properties = [
                {"name": "pqc-sweep:quantum-vulnerable", "value": "true"},
                {
                    "name": "pqc-sweep:remediation",
                    "value": remediation_text(asset["algorithm"], g["functions"], asset.get("library")),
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
                    "bom-ref": "crypto/algorithm/" + name.lower().replace(" (pycryptodome)", "/pycryptodome"),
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
#
# Rewrite rules (identical for the libcst and ast rewriters):
#   <key>.encrypt(data, <RSA padding>)  ->  QuantumSafeHybridEnvelope().encrypt_bytes(data, load_pqc_public_key())
#   <key>.decrypt(ct, <RSA padding>)    ->  QuantumSafeHybridEnvelope().decrypt(
#                                              ct, {'pqc': load_pqc_private_key, 'rsa': <key>},
#                                              legacy_padding=<RSA padding>)
# Both keep the call's return type (bytes). Decrypt keeps the original RSA key and padding, so data written
# before the migration still decrypts; the X-Wing private key is only loaded when a PQC value is read.
# In functions that were rewritten, RSA key generation / .public_key() assignments that are no longer
# referenced are removed. Key generation elsewhere, signatures and ECC are never touched.


def module_context(source: str, filename: str) -> _Module:
    """Parse `source` and resolve its crypto import aliases and padding variables."""
    tree = ast.parse(source, filename=filename)
    mod = _Module(module_name(filename) if filename.endswith(".py") else filename, filename, source, tree)
    resolver = TaintTracker(".")
    resolver._mod = mod
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            resolver.visit_Import(node)
        elif isinstance(node, ast.ImportFrom):
            resolver.visit_ImportFrom(node)
    _register_padding_vars(mod)
    return mod


def has_rewritable_calls(mod: _Module) -> bool:
    return any((rsa_operation(n, mod) or ("",))[0] in ("encrypt", "decrypt") for n in ast.walk(mod.tree))


def _padding_arg(call: ast.Call, mod: _Module):
    for cand in list(call.args[1:]) + [k.value for k in call.keywords if k.arg == "padding"]:
        if padding_kind(cand, mod):
            return cand
    return None


def _key_names(fn, mod: _Module) -> set[str]:
    """Names in `fn` bound to an RSA private key from generate_private_key() or to its .public_key()."""
    names: set[str] = set()
    changed = True
    while changed:
        changed = False
        for node in _own_nodes(fn):
            if not (isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)):
                continue
            target, value = node.targets[0].id, node.value
            if target in names or not isinstance(value, ast.Call) or not isinstance(value.func, ast.Attribute):
                continue
            func = value.func
            is_keygen = func.attr == "generate_private_key" and isinstance(func.value, ast.Name) and mod.crypto_aliases.get(func.value.id) == "rsa"
            is_pub = func.attr == "public_key" and isinstance(func.value, ast.Name) and func.value.id in names
            if is_keygen or is_pub:
                names.add(target)
                changed = True
    return names


def _unused_crypto_aliases(mod: _Module, used: set[str]) -> set[str]:
    candidates = {a for a, k in mod.crypto_aliases.items() if k == "rsa"} | set(mod.padding_aliases) | set(mod.padding_ctors)
    return {a for a in candidates if a not in used}


def _is_crypto_import_module(name: str | None) -> bool:
    return name in (ASYMMETRIC_PKG, PADDING_MODULE)


class ASTMutator(ast.NodeTransformer):
    """Fallback rewriter on the stdlib `ast`. Comments and formatting are NOT preserved."""

    def __init__(self, mod: _Module):
        self.mod = mod
        self.rewritten: list[tuple[str, str]] = []  # (qualname or <module>, op)
        self._scope: list[str] = []

    @staticmethod
    def _envelope(method: str, args: list, keywords: list | None = None) -> ast.Call:
        return ast.Call(
            func=ast.Attribute(
                value=ast.Call(func=ast.Name(id=ENVELOPE_CLASS, ctx=ast.Load()), args=[], keywords=[]),
                attr=method,
                ctx=ast.Load(),
            ),
            args=args,
            keywords=keywords or [],
        )

    def visit_ClassDef(self, node):
        self._scope.append(node.name)
        node = self.generic_visit(node)
        self._scope.pop()
        return node

    def visit_FunctionDef(self, node):
        self._scope.append(node.name)
        before = len(self.rewritten)
        node = self.generic_visit(node)
        if len(self.rewritten) > before:
            self._drop_unused_keys(node)
        self._scope.pop()
        return node

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Call(self, node: ast.Call):
        self.generic_visit(node)
        found = rsa_operation(node, self.mod)
        if not found or found[0] not in ("encrypt", "decrypt") or not node.args:
            return node
        op = found[0]
        where = ".".join(self._scope) or "<module>"
        if op == "encrypt":
            loader = ast.Call(func=ast.Name(id=ENVELOPE_KEY_LOADER, ctx=ast.Load()), args=[], keywords=[])
            new = self._envelope("encrypt_bytes", [node.args[0], loader])
        else:
            keys = ast.Dict(
                keys=[ast.Constant(value="pqc"), ast.Constant(value="rsa")],
                values=[ast.Name(id=ENVELOPE_PRIVATE_LOADER, ctx=ast.Load()), node.func.value],
            )
            new = self._envelope("decrypt", [node.args[0], keys], [ast.keyword(arg="legacy_padding", value=_padding_arg(node, self.mod))])
        self.rewritten.append((where, op))
        return ast.copy_location(new, node)

    def _drop_unused_keys(self, fn) -> None:
        keys = _key_names(fn, self.mod)
        while keys:
            loaded = {n.id for n in _own_nodes(fn) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
            removable = keys - loaded
            if not removable:
                return
            removed = False
            for holder in [fn] + [n for n in _own_nodes(fn) if hasattr(n, "body") and isinstance(n.body, list)]:
                for field in ("body", "orelse", "finalbody"):
                    stmts = getattr(holder, field, None)
                    if not isinstance(stmts, list):
                        continue
                    kept = [
                        s for s in stmts
                        if not (isinstance(s, ast.Assign) and len(s.targets) == 1 and isinstance(s.targets[0], ast.Name) and s.targets[0].id in removable)
                    ]
                    if len(kept) != len(stmts):
                        removed = True
                        setattr(holder, field, kept or [ast.Pass()])
            keys -= removable
            if not removed:
                return

    def visit_Module(self, node: ast.Module):
        self.generic_visit(node)
        if not self.rewritten:
            return node
        used = {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}
        unused = _unused_crypto_aliases(self.mod, used)
        new_body = []
        for stmt in node.body:
            if isinstance(stmt, ast.ImportFrom) and stmt.level == 0 and _is_crypto_import_module(stmt.module):
                stmt.names = [a for a in stmt.names if (a.asname or a.name) not in unused]
                if not stmt.names:
                    continue
            if isinstance(stmt, ast.Import):
                stmt.names = [a for a in stmt.names if not (a.asname and a.asname in unused)]
                if not stmt.names:
                    continue
            new_body.append(stmt)
        insert_at = 0  # after the module's leading docstring/import block
        for i, stmt in enumerate(new_body):
            is_docstring = i == 0 and isinstance(stmt, ast.Expr) and _const_str(stmt.value) is not None
            if is_docstring or isinstance(stmt, (ast.Import, ast.ImportFrom)):
                insert_at = i + 1
            else:
                break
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

    def _cst_padding_kind(node, mod: _Module):
        if isinstance(node, cst.Name):
            return mod.padding_vars.get(node.value)
        if isinstance(node, cst.Call):
            func = node.func
            if isinstance(func, cst.Attribute) and isinstance(func.value, cst.Name) and func.value.value in mod.padding_aliases:
                return func.attr.value if func.attr.value in PADDING_SCHEMES else None
            if isinstance(func, cst.Name):
                return mod.padding_ctors.get(func.value)
        return None

    def _cst_rsa_op(call, mod: _Module):
        """(op, padding_node) for RSA encrypt/decrypt calls in the CST, mirroring rsa_operation()."""
        if not isinstance(call.func, cst.Attribute) or call.func.attr.value not in ("encrypt", "decrypt"):
            return None
        if not call.args or call.args[0].star or call.args[0].keyword is not None:
            return None
        for arg in call.args[1:]:
            if arg.star:
                continue
            if arg.keyword is not None and arg.keyword.value != "padding":
                continue
            if _cst_padding_kind(arg.value, mod) in ENCRYPTION_PADDINGS:
                return call.func.attr.value, arg.value
        return None

    class CSTMutator(cst.CSTTransformer):
        """Comment-preserving rewriter on libcst's concrete syntax tree."""

        def __init__(self, mod: _Module, module):
            super().__init__()
            self.mod = mod
            self.module = module
            self.rewritten: list[tuple[str, str]] = []
            self._scope: list[str] = []
            self._counts: list[int] = []

        def _code(self, node) -> str:
            return self.module.code_for_node(node)

        def visit_ClassDef(self, node):
            self._scope.append(node.name.value)

        def leave_ClassDef(self, original, updated):
            self._scope.pop()
            return updated

        def visit_FunctionDef(self, node):
            self._scope.append(node.name.value)
            self._counts.append(len(self.rewritten))

        def leave_Call(self, original, updated):
            found = _cst_rsa_op(updated, self.mod)
            if not found:
                return updated
            op, pad = found
            data = self._code(updated.args[0].value)
            if op == "encrypt":
                code = f"{ENVELOPE_CLASS}().encrypt_bytes({data}, {ENVELOPE_KEY_LOADER}())"
            else:
                receiver = self._code(updated.func.value)
                code = (
                    f"{ENVELOPE_CLASS}().decrypt({data}, {{'pqc': {ENVELOPE_PRIVATE_LOADER}, 'rsa': {receiver}}}, "
                    f"legacy_padding={self._code(pad)})"
                )
            self.rewritten.append((".".join(self._scope) or "<module>", op))
            return cst.parse_expression(code)

        def leave_FunctionDef(self, original, updated):
            before = self._counts.pop()
            self._scope.pop()
            if len(self.rewritten) == before or not isinstance(updated.body, cst.IndentedBlock):
                return updated
            while True:
                probe = ast.parse(cst.Module(body=[updated]).code).body[0]
                keys = _key_names(probe, self.mod)
                loaded = {n.id for n in _own_nodes(probe) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
                removable = keys - loaded
                if not removable:
                    return updated

                def drop(stmt, removable=removable):
                    if isinstance(stmt, cst.SimpleStatementLine) and len(stmt.body) == 1 and isinstance(stmt.body[0], cst.Assign):
                        targets = stmt.body[0].targets
                        if len(targets) == 1 and isinstance(targets[0].target, cst.Name) and targets[0].target.value in removable:
                            return None
                    return stmt

                body = _splice_body(updated.body.body, drop)
                if len(body) == len(updated.body.body):
                    return updated  # remaining key assignments are nested; leave them
                updated = updated.with_changes(body=updated.body.with_changes(body=body or [cst.SimpleStatementLine(body=[cst.Pass()])]))

        def leave_Module(self, original, updated):
            if not self.rewritten:
                return updated
            used = {n.id for n in ast.walk(ast.parse(updated.code)) if isinstance(n, ast.Name)}
            unused = _unused_crypto_aliases(self.mod, used)

            def alias_local(alias):
                if alias.asname is not None:
                    return alias.asname.name.value
                return get_full_name_for_node(alias.name)

            def strip(stmt):
                if not (isinstance(stmt, cst.SimpleStatementLine) and len(stmt.body) == 1):
                    return stmt
                imp = stmt.body[0]
                if isinstance(imp, cst.ImportFrom):
                    if imp.relative or isinstance(imp.names, cst.ImportStar) or imp.module is None:
                        return stmt
                    if not _is_crypto_import_module(get_full_name_for_node(imp.module)):
                        return stmt
                    names = [a for a in imp.names if alias_local(a) not in unused]
                elif isinstance(imp, cst.Import):
                    names = [a for a in imp.names if not (a.asname is not None and alias_local(a) in unused)]
                else:
                    return stmt
                if len(names) == len(imp.names):
                    return stmt
                if not names:
                    return None
                names[-1] = names[-1].with_changes(comma=cst.MaybeSentinel.DEFAULT)
                return stmt.with_changes(body=[imp.with_changes(names=names)])

            body = _splice_body(updated.body, strip)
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
                    if not (is_doc or isinstance(small, (cst.Import, cst.ImportFrom))):
                        break
                    insert_at = i + 1  # after the module's leading docstring/import block
                body.insert(insert_at, cst.parse_statement(ENVELOPE_IMPORT + "\n"))
            return updated.with_changes(body=body)


def _summarise(rewritten: list[tuple[str, str]]) -> list[str]:
    counts: dict[str, dict[str, int]] = {}
    for where, op in rewritten:
        counts.setdefault(where, {}).setdefault(op, 0)
        counts[where][op] += 1
    return [f"{where} ({', '.join(f'{op} x{n}' for op, n in sorted(ops.items()))})" for where, ops in counts.items()]


def mutate_source(source: str, filename: str, mod: _Module | None = None, prefer_cst: bool = True):
    """Return (new_source or None, rewritten_summary, skipped, rewriter_name)."""
    mod = mod or module_context(source, filename)
    if not has_rewritable_calls(mod):
        return None, [], [], "libcst" if (prefer_cst and cst is not None) else "ast"
    if prefer_cst and cst is not None:
        module = cst.parse_module(source)
        mutator = CSTMutator(mod, module)
        new_source = module.visit(mutator).code
        rewriter = "libcst"
    else:
        mutator = ASTMutator(mod)
        tree = mutator.visit(ast.parse(source, filename=filename))
        ast.fix_missing_locations(tree)
        new_source = ast.unparse(tree) + "\n"
        rewriter = "ast"
    if not mutator.rewritten:
        return None, [], [], rewriter
    compile(new_source, filename, "exec")
    return new_source, _summarise(mutator.rewritten), [], rewriter


def review_notes(mod: _Module) -> list[str]:
    """Encrypt sites whose RSA key is chosen by the caller (a parameter or an attribute).

    The rewrite encrypts to the single post-quantum (X-Wing) key configured for the deployment, which is right for
    data-at-rest pipelines but changes behaviour where code encrypts *to a particular recipient's* key
    (key transport between parties). Those sites are listed for human review.
    """
    notes = []
    for node in ast.walk(mod.tree):
        found = rsa_operation(node, mod)
        if not found or found[0] != "encrypt":
            continue
        recv = node.func.value
        root = recv
        while isinstance(root, ast.Attribute):
            root = root.value
        scope = mod.parents.get(node)
        while scope is not None and not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            scope = mod.parents.get(scope)
        params = _params(scope) if scope is not None else []
        local_keys = _key_names(scope, mod) if scope is not None else set()
        if isinstance(recv, ast.Name) and recv.id in local_keys:
            continue  # key generated in the same function: nothing outside depends on the recipient
        fn = scope.name if scope is not None else "<module>"
        origin = "a parameter" if isinstance(root, ast.Name) and root.id in params else (
            "an attribute" if isinstance(recv, ast.Attribute) else "loaded or created outside this call"
        )
        notes.append(
            f"{mod.relpath}:{node.lineno} {fn}(): encrypted to RSA key `{ast.unparse(recv)}` ({origin}); "
            "the rewrite encrypts to the deployment's X-Wing key instead. Confirm this is data-at-rest, not per-recipient key transport."
        )
    return notes


def plan_rewrites(tracker: TaintTracker) -> list[dict]:
    """What a sweep would rewrite, without touching files (for --dry-run)."""
    plan = []
    for name in sorted(tracker.modules):
        mod = tracker.modules[name]
        ops = [rsa_operation(n, mod) for n in ast.walk(mod.tree)]
        counts = {op: sum(1 for o in ops if o and o[0] == op) for op in ("encrypt", "decrypt")}
        if any(counts.values()):
            plan.append({"file": mod.relpath, "encrypt": counts["encrypt"], "decrypt": counts["decrypt"], "review": review_notes(mod)})
    return plan


def mutate_repo(tracker: TaintTracker, backup_dir: str | None = None, prefer_cst: bool = True) -> list[dict]:
    results = []
    for name in sorted(tracker.modules):
        mod = tracker.modules[name]
        if not has_rewritable_calls(mod):
            continue
        notes = review_notes(mod)
        new_source, mutated, skipped, rewriter = mutate_source(mod.source, mod.relpath, mod, prefer_cst)
        if new_source is not None:
            path = os.path.join(tracker.repo, mod.relpath)
            if backup_dir:
                dest = os.path.join(backup_dir, mod.relpath)
                os.makedirs(os.path.dirname(dest) or ".", exist_ok=True)
                if not os.path.exists(dest):
                    shutil.copy2(path, dest)
            with open(path, "wb") as fh:  # binary: keep the file's own line endings (and BOM, if it had one)
                fh.write((b"\xef\xbb\xbf" if getattr(mod, "bom", False) else b"") + new_source.encode("utf-8"))
        results.append({"file": mod.relpath, "mutated": mutated, "skipped": skipped, "rewriter": rewriter, "review": notes if new_source else []})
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
        "-- pqc-sweep migration: X-Wing (X25519 + ML-KEM-768) hybrid envelope widens ciphertext columns.",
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
