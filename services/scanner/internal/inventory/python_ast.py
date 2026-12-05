"""Trusted scanner helper. Input source is decoded and parsed as data."""

import ast
import base64
import json
import re
import resource
import sys
import tomllib

HASHES = {"md5": "md5", "sha1": "sha-1", "sha256": "sha-256", "sha512": "sha-512"}
RSA = "cryptography.hazmat.primitives.asymmetric.rsa"
ED25519 = "cryptography.hazmat.primitives.asymmetric.ed25519"
PYCA_HASHES = "cryptography.hazmat.primitives.hashes"
AES = "Crypto.Cipher.AES"
PYTHON_LIBRARIES = {"bcrypt", "cryptography", "pycryptodome", "pycryptodomex", "pynacl", "pyopenssl"}
REQUIREMENT = re.compile(r"([a-zA-Z0-9]+(?:[-_.]+[a-zA-Z0-9]+)*)\s*(?:\[[a-zA-Z0-9_, .-]+\])?\s*(.*)")
VERSION = re.compile(r"(?:===|==|!=|~=|<=|>=|<|>)\s*[0-9A-Za-z.*+!_-]+(?:\s*,\s*(?:===|==|!=|~=|<=|>=|<|>)\s*[0-9A-Za-z.*+!_-]+)*")

IMPORTS = {f"hashlib.{name}": algorithm for name, algorithm in HASHES.items()}
IMPORTS.update({
    "hmac": "hmac", "hmac.new": "hmac", "hmac.digest": "hmac", AES: "aes",
    f"{AES}.new": "aes", RSA: "rsa", f"{RSA}.generate_private_key": "rsa",
    ED25519: "ed25519", f"{ED25519}.Ed25519PrivateKey": "ed25519",
})
CALLS = {
    f"hashlib.{name}": (algorithm, "hashing", "hash_initialization", None)
    for name, algorithm in HASHES.items()
}
for _name, _algorithm in HASHES.items():
    _qualified = f"{PYCA_HASHES}.{_name.upper()}"
    IMPORTS[_qualified] = _algorithm
    CALLS[_qualified] = (_algorithm, "hashing", "hash_initialization", None)
CALLS.update({
    "hmac.new": ("hmac", "mac", "mac_initialization", None),
    "hmac.digest": ("hmac", "mac", "digest", None),
    f"{RSA}.generate_private_key": ("rsa", "unknown", "key_generation", "rsa_bits"),
    f"{ED25519}.Ed25519PrivateKey.generate": ("ed25519", "signature", "key_generation", None),
    f"{AES}.new": ("aes", "encryption", "cipher_initialization", "aes_bytes"),
})


def import_bindings(statement):
    """Yield the binding, its full import and its local qualifier."""
    if isinstance(statement, ast.Import):
        for item in statement.names:
            root = item.name.split(".", 1)[0]
            yield item.asname or root, item.name, item.name if item.asname else root
    elif isinstance(statement, ast.ImportFrom):
        for item in statement.names:
            full = f"{statement.module}.{item.name}" if not statement.level and statement.module else ""
            yield item.asname or item.name, full, full


def accessed_name(node):
    while isinstance(node, (ast.Attribute, ast.Subscript)):
        node = node.value
    return node.id if isinstance(node, ast.Name) else None


class Bindings(ast.NodeVisitor):
    def __init__(self, scope, externally_assigned):
        self.bindings = {}
        self.opaque = False
        self.direct = set(scope.body)
        for name in externally_assigned:
            self.bindings[name] = None
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            args = scope.args
            for arg in [*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg]:
                if arg is not None:
                    self.bindings[arg.arg] = None
        for node in scope.body:
            self.visit(node)

    def visit_Import(self, node):
        for name, full, qualifier in import_bindings(node):
            if name == "*":
                self.opaque = True
            elif name in self.bindings or node not in self.direct or not full:
                self.bindings[name] = None
            else:
                self.bindings[name] = (full, qualifier, node.end_lineno)

    visit_ImportFrom = visit_Import

    def visit_Name(self, node):
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self.bindings[node.id] = None

    def visit_mutated_access(self, node):
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            name = accessed_name(node)
            if name is not None:
                self.bindings[name] = None
        self.generic_visit(node)

    visit_Attribute = visit_Subscript = visit_mutated_access

    def visit_ExceptHandler(self, node):
        if node.name is not None:
            self.bindings[node.name] = None
        self.generic_visit(node)

    def visit_MatchAs(self, node):
        if node.name is not None:
            self.bindings[node.name] = None
        self.generic_visit(node)

    visit_MatchStar = visit_MatchAs

    def visit_MatchMapping(self, node):
        if node.rest is not None:
            self.bindings[node.rest] = None
        self.generic_visit(node)

    def visit_external_declaration(self, node):
        for name in node.names:
            self.bindings[name] = None

    visit_Global = visit_Nonlocal = visit_external_declaration

    def visit_FunctionDef(self, node):
        self.bindings[node.name] = None
        self.visit(node.args)
        for decorator in node.decorator_list:
            self.visit(decorator)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node):
        self.bindings[node.name] = None
        for expression in [*node.bases, *node.keywords, *node.decorator_list]:
            self.visit(expression)

    def visit_Lambda(self, node):
        self.visit(node.args)

    def visit_comprehension_expression(self, node):
        # Comprehension loop variables are local to the comprehension. A walrus can bind outside it.
        for child in ast.walk(node):
            if isinstance(child, ast.NamedExpr):
                self.visit(child.target)

    visit_ListComp = visit_DictComp = visit_SetComp = visit_GeneratorExp = visit_comprehension_expression


def qualified_call(function, frames):
    suffix = []
    while isinstance(function, ast.Attribute):
        suffix.append(function.attr)
        function = function.value
    if not isinstance(function, ast.Name):
        return ""
    for frame in reversed(frames):
        if frame.opaque:
            return ""
        if function.id not in frame.bindings:
            continue
        binding = frame.bindings[function.id]
        if binding is None:
            return ""
        full, qualifier, line = binding
        resolved = ".".join([qualifier, *reversed(suffix)])
        if function.lineno <= line or (resolved != full and not resolved.startswith(full + ".")):
            return ""
        return resolved
    return ""


def argument(node, keyword, position):
    if any(entry.arg is None for entry in node.keywords) or any(isinstance(entry, ast.Starred) for entry in node.args):
        return None
    matching = [entry.value for entry in node.keywords if entry.arg == keyword]
    if len(matching) == 1 and len(node.args) <= position:
        return matching[0]
    if not matching and len(node.args) > position:
        return node.args[position]
    return None


def key_bits(node, parameter):
    if parameter == "rsa_bits":
        value = argument(node, "key_size", 1)
        if isinstance(value, ast.Constant) and type(value.value) is int and 0 < value.value <= 16384:
            return value.value
    if parameter == "aes_bytes":
        value = argument(node, "key", 0)
        if isinstance(value, ast.Constant) and isinstance(value.value, bytes) and len(value.value) in (16, 24, 32):
            return len(value.value) * 8
    return None


class EvidenceVisitor(ast.NodeVisitor):
    def __init__(self, tree, remaining):
        self.remaining = remaining
        self.rows = []
        self.externally_assigned = {name for node in ast.walk(tree) if isinstance(node, (ast.Global, ast.Nonlocal)) for name in node.names}
        mutated = {
            accessed_name(node) for node in ast.walk(tree)
            if isinstance(node, (ast.Attribute, ast.Subscript)) and isinstance(node.ctx, (ast.Store, ast.Del))
        }
        imports = [binding for node in ast.walk(tree) for binding in import_bindings(node)]
        blocked_modules = {full.split(".", 1)[0] for name, full, _ in imports if name in mutated}
        self.externally_assigned.update(name for name, full, _ in imports if full.split(".", 1)[0] in blocked_modules)
        self.frames = [Bindings(tree, self.externally_assigned)]

    def record(self, node, algorithm, purpose, operation, usage, bits=None):
        if len(self.rows) == self.remaining:
            raise EvidenceLimit
        self.rows.append({
            "algorithm": algorithm, "purpose": purpose, "operation": operation, "usage": usage,
            "key_size_bits": bits, "start": node.lineno, "end": node.end_lineno,
        })

    def visit_Import(self, node):
        for _, full, _ in import_bindings(node):
            if full in IMPORTS:
                self.record(node, IMPORTS[full], "unknown", "unknown", "imported")

    visit_ImportFrom = visit_Import

    def visit_Call(self, node):
        name = qualified_call(node.func, self.frames)
        rule = CALLS.get(name)
        if name == "hashlib.new":
            value = argument(node, "name", 0)
            if isinstance(value, ast.Constant) and isinstance(value.value, str) and value.value in HASHES:
                rule = (HASHES[value.value], "hashing", "hash_initialization", None)
        if rule:
            algorithm, purpose, operation, parameter = rule
            self.record(node, algorithm, purpose, operation, "observed_call", key_bits(node, parameter))
        self.generic_visit(node)

    def visit_FunctionDef(self, node):
        self.frames.append(Bindings(node, self.externally_assigned))
        try:
            for statement in node.body:
                self.visit(statement)
        finally:
            self.frames.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    def skip_dynamic_scope(self, node):
        pass

    visit_ClassDef = visit_Lambda = visit_ListComp = skip_dynamic_scope
    visit_DictComp = visit_SetComp = visit_GeneratorExp = skip_dynamic_scope


class EvidenceLimit(Exception):
    pass


def analyze(source, remaining):
    # Parse UTF-8 text. The source cannot select Python's input codec.
    tree = ast.parse(source.decode("utf-8-sig"), filename="source.py")
    visitor = EvidenceVisitor(tree, remaining)
    try:
        visitor.visit(tree)
    except EvidenceLimit:
        return "ok", visitor.rows, True
    return "ok", visitor.rows, False


def table(parent, name):
    value = parent.get(name, {})
    if not isinstance(value, dict):
        raise TypeError
    return value


def project_keys(source, remaining):
    document = tomllib.loads(source.decode("utf-8-sig"))
    project = table(document, "project")
    requirements = [project.get("dependencies", []), *table(project, "optional-dependencies").values()]
    dynamic = project.get("dynamic", [])
    if not isinstance(dynamic, list) or not all(isinstance(item, str) for item in dynamic):
        raise ValueError
    limited = bool(
        {"dependencies", "optional-dependencies"}.intersection(dynamic)
        or "dependency-groups" in document
        or "poetry" in table(document, "tool")
    )
    names = set()
    for group in requirements:
        if not isinstance(group, list) or not all(isinstance(item, str) for item in group):
            raise ValueError
        for entry in group:
            match = REQUIREMENT.fullmatch(entry.strip())
            if not match:
                limited = True
                continue
            specifier, separator, marker = match[2].partition(";")
            specifier = specifier.strip()
            if (separator and not marker.strip()) or (specifier and not VERSION.fullmatch(specifier)):
                limited = True
                continue
            name = re.sub(r"[-_.]+", "-", match[1].lower())
            if name in PYTHON_LIBRARIES:
                names.add(name)
    rows = [{"library": name, "start": 1, "end": 1} for name in sorted(names)[:remaining]]
    return "ok", rows, len(names) > remaining, limited


def run():
    if sys.version_info[:3] != (3, 12, 16):
        return 1
    # Measure the trusted interpreter and emulator mappings before accepting source.
    with open("/proc/self/statm", encoding="ascii") as memory:
        initial_pages = int(memory.readline().split()[0])
    budget = initial_pages * resource.getpagesize() + (96 << 20)
    inherited = resource.getrlimit(resource.RLIMIT_AS)
    limit = min([budget, *(value for value in inherited if value != resource.RLIM_INFINITY)])
    resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
    for line in sys.stdin.buffer:
        limited = False
        try:
            request = json.loads(line)
            source = base64.b64decode(request["source"], validate=True)
            remaining = request["remaining"]
            if len(source) > 1 << 20 or not 0 <= remaining <= 4096 or request["format"] not in ("py", "pyproj"):
                return 1
            if request["format"] == "pyproj":
                status, rows, truncated, limited = project_keys(source, remaining)
            else:
                status, rows, truncated = analyze(source, remaining)
        except (MemoryError, RecursionError):
            status, rows, truncated = "limit", [], False
        except (SyntaxError, UnicodeError, ValueError, TypeError):
            status, rows, truncated = "syntax", [], False
        print(json.dumps({"status": status, "rows": rows, "truncated": truncated, "limited": limited}, separators=(",", ":")), flush=True)
    return 0


raise SystemExit(run())
