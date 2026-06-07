"""
core/parser.py

Walks a Python Abstract Syntax Tree to detect security anti-patterns.
Uses structural node analysis — no regex — matching the spec's V(n) function:

    V(n) = 1  if n ∈ BinaryExpression ∧ is_query_method(n)
           0  otherwise
"""

import ast
from dataclasses import dataclass, field


@dataclass
class DetectedVulnerability:
    vulnerability_type: str
    severity: str
    line_number: int
    buggy_code_snippet: str


# ── Signatures ────────────────────────────────────────────────────────────────

# Method names that execute SQL — any string concatenation in their args is SQLi
SQL_EXECUTE_METHODS = {"execute", "executemany", "raw", "query"}

# os / subprocess calls that accept raw shell strings
SHELL_METHODS = {"system", "popen"}

# Deserialisation functions that are unsafe on untrusted input
UNSAFE_DESERIALISE = {
    "pickle": {"loads", "load"},
    "marshal": {"loads", "load"},
    "yaml": {"load"},          # yaml.safe_load is fine; yaml.load is not
    "shelve": {"open"},
}

# Variable name fragments that suggest a hardcoded secret
SECRET_NAME_FRAGMENTS = {
    "secret", "password", "passwd", "pwd", "api_key", "apikey",
    "token", "auth", "credential", "private_key", "access_key",
}


def _source_lines(source: str) -> list[str]:
    return source.splitlines()


def _snippet(lines: list[str], lineno: int, context: int = 2) -> str:
    """Return a small slice of source around the offending line (1-indexed)."""
    start = max(0, lineno - 1 - context)
    end   = min(len(lines), lineno + context)
    return "\n".join(lines[start:end])


def _contains_binary_concat(node: ast.expr) -> bool:
    """
    Return True if the expression contains a BinOp with Add (+), which is the
    AST signature of string concatenation — the structural marker for injection.
    """
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return True
    for child in ast.walk(node):
        if isinstance(child, ast.BinOp) and isinstance(child.op, ast.Add):
            return True
    return False


def _is_string_literal(node: ast.expr) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


# ── Visitor ───────────────────────────────────────────────────────────────────

class SecurityVisitor(ast.NodeVisitor):
    def __init__(self, source_lines: list[str]):
        self.lines  = source_lines
        self.findings: list[DetectedVulnerability] = []
        self._imports: dict[str, str] = {}  # alias → module (e.g. "pd" → "pickle")

    def _add(self, vuln_type: str, severity: str, lineno: int):
        self.findings.append(DetectedVulnerability(
            vulnerability_type  = vuln_type,
            severity            = severity,
            line_number         = lineno,
            buggy_code_snippet  = _snippet(self.lines, lineno),
        ))

    # ── Track imports so we can resolve module aliases ────────────
    def visit_Import(self, node: ast.Import):
        for alias in node.names:
            key = alias.asname if alias.asname else alias.name
            self._imports[key] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom):
        module = node.module or ""
        for alias in node.names:
            key = alias.asname if alias.asname else alias.name
            self._imports[key] = module
        self.generic_visit(node)

    # ── SQL Injection ─────────────────────────────────────────────
    def visit_Call(self, node: ast.Call):
        func = node.func

        # Pattern: cursor.execute("SELECT … " + variable)
        if isinstance(func, ast.Attribute) and func.attr in SQL_EXECUTE_METHODS:
            if node.args and _contains_binary_concat(node.args[0]):
                self._add("SQL Injection", "critical", node.lineno)

        # Pattern: os.system("cmd " + var)  /  os.popen(...)
        if isinstance(func, ast.Attribute):
            caller_name = func.value.id if isinstance(func.value, ast.Name) else None
            module = self._imports.get(caller_name, caller_name)
            if module == "os" and func.attr in SHELL_METHODS:
                if node.args and _contains_binary_concat(node.args[0]):
                    self._add("Command Injection", "high", node.lineno)

        # Pattern: subprocess.call / run / Popen with shell=True + string arg
        if isinstance(func, ast.Attribute) and func.attr in {"call", "run", "Popen"}:
            caller_name = func.value.id if isinstance(func.value, ast.Name) else None
            module = self._imports.get(caller_name, caller_name)
            if module == "subprocess":
                keywords = {kw.arg: kw.value for kw in node.keywords}
                shell_val = keywords.get("shell")
                if shell_val and isinstance(shell_val, ast.Constant) and shell_val.value is True:
                    if node.args and isinstance(node.args[0], ast.Constant):
                        self._add("Command Injection", "high", node.lineno)

        # Pattern: pickle.loads(user_input)  / yaml.load(data)
        if isinstance(func, ast.Attribute):
            caller_name = func.value.id if isinstance(func.value, ast.Name) else None
            module = self._imports.get(caller_name, caller_name)
            if module in UNSAFE_DESERIALISE and func.attr in UNSAFE_DESERIALISE[module]:
                # yaml.safe_load is fine — only flag yaml.load
                if not (module == "yaml" and func.attr == "safe_load"):
                    self._add("Insecure Deserialization", "medium", node.lineno)

        self.generic_visit(node)

    # ── Hardcoded Secrets ─────────────────────────────────────────
    def visit_Assign(self, node: ast.Assign):
        if _is_string_literal(node.value) and node.value.value:  # non-empty string
            for target in node.targets:
                name = ""
                if isinstance(target, ast.Name):
                    name = target.id.lower()
                elif isinstance(target, ast.Attribute):
                    name = target.attr.lower()

                if any(frag in name for frag in SECRET_NAME_FRAGMENTS):
                    self._add("Hardcoded Secret", "critical", node.lineno)

        self.generic_visit(node)

    # ── Hardcoded Secrets in keyword args (e.g. connect(password="abc")) ──
    def visit_keyword(self, node: ast.keyword):
        if node.arg and _is_string_literal(node.value):
            name = node.arg.lower()
            if any(frag in name for frag in SECRET_NAME_FRAGMENTS):
                self._add("Hardcoded Secret", "critical", node.col_offset)
        self.generic_visit(node)


# ── Public API ────────────────────────────────────────────────────────────────

def parse_source(source: str) -> list[DetectedVulnerability]:
    """
    Parse Python source code and return a list of detected vulnerabilities.
    Raises SyntaxError if the source cannot be parsed as valid Python.
    """
    tree  = ast.parse(source)
    lines = _source_lines(source)

    visitor = SecurityVisitor(lines)
    visitor.visit(tree)

    # Deduplicate: same type + line can be flagged by multiple visitors
    seen: set[tuple[str, int]] = set()
    unique: list[DetectedVulnerability] = []
    for finding in visitor.findings:
        key = (finding.vulnerability_type, finding.line_number)
        if key not in seen:
            seen.add(key)
            unique.append(finding)

    return unique
