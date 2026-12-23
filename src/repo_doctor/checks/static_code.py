"""Lightweight static analysis: risky patterns in source code, scripts and Compose files.

Nothing is run or imported. Python is only parsed (`ast.parse`), other languages are
read line by line with simple regexes without nested quantifiers (resistant to ReDoS).
There is always one finding per file and rule, with the first line and the number of occurrences.
"""

from __future__ import annotations

import ast
import re
from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any

import yaml

from repo_doctor.checks.base import Check, RepoContext, register
from repo_doctor.checks.ci_platforms import pipe_to_shell
from repo_doctor.checks.docker import looks_secret
from repo_doctor.checks.iac import too_deep
from repo_doctor.checks.quality import _is_test, _is_vendored
from repo_doctor.models import Category, FileChange, Finding, Patch, Severity

MAX_FILES = 3000  # upper limit of files read per check (huge monorepos)
MAX_FINDINGS = 50
MAX_LINE = 1000  # longer lines are minified code; also a cap on regex cost on foreign input

Rule = tuple[Severity, str]
Hits = dict[str, list[int]]


def _files(repo: RepoContext, accept: Callable[[str], bool], *, tests: bool = False) -> list[str]:
    found = [
        f
        for f in repo.tracked_files
        if accept(f) and not _is_vendored(f) and (tests or not _is_test(f))
    ]
    return found[:MAX_FILES]


def _emit(
    check: Check, path: str, hits: Hits, rules: dict[str, Rule], prefix: str
) -> Iterable[Finding]:
    for rule, lines in sorted(hits.items()):
        severity, text = rules[rule]
        yield check.finding(
            text,
            severity=severity,
            path=path,
            line=min(lines),
            key=f"{prefix}:{rule}:{path}",
            kind=rule,
            count=len(lines),
        )


def _run(
    check: Check,
    repo: RepoContext,
    files: list[str],
    scan: Callable[[str, str], Hits],
    rules: dict[str, Rule],
    prefix: str,
) -> list[Finding]:
    findings: list[Finding] = []
    unparsable: list[str] = []
    for path in files:
        text = repo.read_text(path)
        if text is None:
            continue
        try:
            hits = scan(path, text)
        except Unparsable as err:
            hits = err.hits
            if err.report:
                unparsable.append(path)
        findings.extend(_emit(check, path, hits, rules, prefix))
        if len(findings) >= MAX_FINDINGS:
            findings = findings[:MAX_FINDINGS]
            findings.append(
                check.incomplete(
                    f"too many findings, only the first {MAX_FINDINGS} are listed",
                    severity=Severity.LOW,  # the repo already has findings, nothing is hidden
                )
            )
            break
    if unparsable:
        # the line-by-line fallback search covered the worst patterns, the rest of the rules did not
        findings.append(check.unparsable(unparsable))
    return findings


# --------------------------------------------------------------------------- Python

PY_RULES: dict[str, Rule] = {
    "eval": (
        Severity.MEDIUM,
        "eval()/exec() with a non-constant argument (running foreign code).",
    ),
    "shell": (Severity.MEDIUM, "A process is called through shell=True (command injection)."),
    "os-system": (Severity.MEDIUM, "os.system()/os.popen() runs a command through a shell."),
    "pickle": (Severity.MEDIUM, "pickle/marshal.load() on untrusted data runs code."),
    "yaml-load": (
        Severity.MEDIUM,
        "yaml.load() without SafeLoader can construct arbitrary objects.",
    ),
    "tls-off": (Severity.MEDIUM, "verify=False disables TLS certificate verification."),
    "debug-mode": (
        Severity.MEDIUM,
        "The application is started with debug=True (a remote console).",
    ),
    "debug-setting": (Severity.LOW, "DEBUG = True in the settings; it must be off in production."),
    "bare-except": (Severity.LOW, "A bare except: hides KeyboardInterrupt and real errors too."),
    "debugger": (Severity.LOW, "A forgotten debugging call (breakpoint, pdb.set_trace)."),
    "mktemp": (Severity.LOW, "tempfile.mktemp() is prone to races, use mkstemp()."),
    "sql-concat": (
        Severity.MEDIUM,
        "The SQL query for execute() is composed from variables (f-string, %, +) – SQL injection.",
    ),
    "weak-hash": (
        Severity.MEDIUM,
        "A password is hashed with MD5/SHA-1, use bcrypt, scrypt or argon2.",
    ),
    "insecure-random": (
        Severity.MEDIUM,
        "A token or password from the random module is predictable, use the secrets module.",
    ),
    "tar-extract": (
        Severity.MEDIUM,
        "tarfile extractall() without filter= can write files outside the target folder.",
    ),
    "jinja-autoescape": (
        Severity.MEDIUM,
        "Jinja2 with autoescape=False inserts data into HTML without escaping (XSS).",
    ),
    "ssh-autoadd": (
        Severity.MEDIUM,
        "paramiko AutoAddPolicy accepts the key of any server (MITM attack).",
    ),
    "ssl-unverified": (
        Severity.MEDIUM,
        "An SSL context without certificate verification (_create_unverified_context, CERT_NONE).",
    ),
    "secret-key": (
        Severity.MEDIUM,
        "SECRET_KEY is hard-coded, load it from an environment variable.",
    ),
    "bind-all": (
        Severity.LOW,
        "The server listens on 0.0.0.0, that is on all interfaces including public ones.",
    ),
}
_SQL_START = re.compile(
    r"^\s*(?:SELECT|INSERT|UPDATE|DELETE|REPLACE|MERGE|CREATE|DROP|ALTER|TRUNCATE|WITH)\b",
    re.IGNORECASE,
)
_SQL_METHODS = frozenset({"execute", "executemany", "executescript", "raw"})
_RANDOM_FUNCS = frozenset(
    {
        "random.random",
        "random.randint",
        "random.randrange",
        "random.choice",
        "random.choices",
        "random.sample",
        "random.getrandbits",
        "random.randbytes",
    }
)
_SECRET_NAME = re.compile(r"(?i)token|secret|passw|nonce|salt|otp|api_?key|session_?id")
_PASSWORD_NAME = re.compile(r"(?i)passw|pwd")
_SECRET_KEY_NAMES = frozenset({"SECRET_KEY", "JWT_SECRET", "JWT_SECRET_KEY", "SESSION_SECRET"})
_PLACEHOLDER = re.compile(r"(?i)change|example|dummy|placeholder|your|xxx|todo|test")
_ANY_HOST = frozenset({"0.0.0.0", "::"})  # noqa: S104 – the pattern being searched for, not a bind
_PICKLE = frozenset(
    {
        "pickle.load",
        "pickle.loads",
        "cPickle.load",
        "cPickle.loads",
        "marshal.load",
        "marshal.loads",
    }
)
_DEBUGGERS = frozenset({"breakpoint", "pdb.set_trace", "ipdb.set_trace", "pudb.set_trace"})


def _dotted(node: ast.expr) -> str:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


def _is_const(node: ast.expr | None, value: object) -> bool:
    return isinstance(node, ast.Constant) and node.value is value


def _safe_loader(call: ast.Call) -> bool:
    loader = next((k.value for k in call.keywords if k.arg == "Loader"), None)
    if loader is None and len(call.args) > 1:
        loader = call.args[1]
    return loader is not None and _dotted(loader).endswith("SafeLoader")


def _str_const(node: ast.expr | None) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


_PLACEHOLDER_NAME = re.compile(r"(?i)placeholder|marks|^qs$")
_PLACEHOLDER_CHARS = str.maketrans("", "", " ,?()$:")


def _placeholders_only(node: ast.expr) -> bool:
    """Is only a list of placeholders inserted (`IN ({placeholders})`, `",".join("?" * len(x))`)?

    The values then go in the query parameters, not into the SQL text."""
    if isinstance(node, (ast.Name, ast.Attribute)):
        return bool(_PLACEHOLDER_NAME.search(_dotted(node).rsplit(".", 1)[-1]))
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if node.func.attr != "join":
            return False
        texts = [
            sub.value
            for sub in ast.walk(node)
            if isinstance(sub, ast.Constant) and isinstance(sub.value, str)
        ]
        return bool(texts) and all(
            not t.replace("%s", "").translate(_PLACEHOLDER_CHARS) for t in texts
        )
    return False


def _add_operands(node: ast.expr) -> list[ast.expr]:
    """Members of an `a + b + c` chain from left to right (iteratively, a deep chain does not overflow)."""
    out: list[ast.expr] = []
    stack: list[ast.expr] = [node]
    while stack:
        item = stack.pop()
        if isinstance(item, ast.BinOp) and isinstance(item.op, ast.Add):
            stack += [item.right, item.left]
        else:
            out.append(item)
    return out


def _sql_text_call(node: ast.expr) -> ast.expr:
    """`text("…")` / `sqlalchemy.text(…)` wraps the query – its argument is evaluated."""
    if (
        isinstance(node, ast.Call)
        and _dotted(node.func).rsplit(".", 1)[-1] == "text"
        and len(node.args) == 1
    ):
        return node.args[0]
    return node


def _dynamic_sql(node: ast.expr, *, params: bool = False) -> bool:
    """SQL text composed from variables: f-string, `"…" % x`, `"…" + x`, `"…".format(x)`.

    With `params` (the query has parameters), composing from placeholders only is not reported."""
    node = _sql_text_call(node)
    if isinstance(node, ast.JoinedStr):
        texts = [v.value for v in node.values if isinstance(v, ast.Constant)]
        parts = [v.value for v in node.values if isinstance(v, ast.FormattedValue)]
        if params and parts and all(_placeholders_only(p) for p in parts):
            return False
        return bool(parts) and bool(texts) and bool(_SQL_START.match(str(texts[0])))
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        operands = _add_operands(node)
        text = _str_const(operands[0])
        dynamic = [o for o in operands[1:] if not isinstance(o, ast.Constant)]
        if params and dynamic and all(_placeholders_only(o) for o in dynamic):
            return False
        return bool(dynamic) and text is not None and bool(_SQL_START.match(text))
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        left = node.left
        while isinstance(left, ast.BinOp) and isinstance(left.op, ast.Add):
            left = left.left
        text = _str_const(left)
        variable = not isinstance(node.right, ast.Constant)
        return variable and text is not None and bool(_SQL_START.match(text))
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
    ):
        text = _str_const(node.func.value)
        return text is not None and bool(_SQL_START.match(text))
    return False


def _names_in(node: ast.AST) -> Iterable[str]:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name):
            yield sub.id
        elif isinstance(sub, ast.Attribute):
            yield sub.attr
        elif isinstance(sub, ast.arg):
            yield sub.arg


def _target_names(targets: Iterable[ast.expr]) -> list[str]:
    names: list[str] = []
    for target in targets:
        if isinstance(target, ast.Name):
            names.append(target.id)
        elif isinstance(target, ast.Attribute):
            names.append(target.attr)
        elif isinstance(target, ast.Subscript) and (key := _str_const(target.slice)):
            names.append(key)
    return names


def _uses_random(node: ast.AST) -> bool:
    return any(
        isinstance(sub, ast.Call) and _dotted(sub.func) in _RANDOM_FUNCS for sub in ast.walk(node)
    )


def _imports_tarfile(tree: ast.AST) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import) and any(a.name == "tarfile" for a in node.names):
            return True
        if isinstance(node, ast.ImportFrom) and node.module == "tarfile":
            return True
    return False


def _assign_hits(node: ast.Assign | ast.AnnAssign, hits: Hits) -> None:
    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
    names = _target_names(targets)
    value = node.value
    if value is None:
        return
    if any(_SECRET_NAME.search(n) for n in names) and _uses_random(value):
        hits["insecure-random"].append(node.lineno)
    text = _str_const(value)
    if (
        text is not None
        and len(text) >= 8
        and not _PLACEHOLDER.search(text)
        and any(n in _SECRET_KEY_NAMES or n == "secret_key" for n in names)
    ):
        hits["secret-key"].append(node.lineno)
    if _dotted(value).endswith("_create_unverified_context") or _dotted(value) == "ssl.CERT_NONE":
        hits["ssl-unverified"].append(node.lineno)


_ZIP_CLASSES = frozenset({"ZipFile", "PyZipFile"})


def _zip_call(node: ast.expr | None) -> bool:
    return isinstance(node, ast.Call) and _dotted(node.func).rsplit(".", 1)[-1] in _ZIP_CLASSES


def zip_names(tree: ast.AST) -> set[str]:
    """Variables holding an open zip: `zf = zipfile.ZipFile(…)`, `with ZipFile(…) as zf`."""
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and _zip_call(node.value):
            names.update(_target_names(node.targets))
        elif isinstance(node, ast.AnnAssign) and _zip_call(node.value):
            names.update(_target_names([node.target]))
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if _zip_call(item.context_expr) and item.optional_vars is not None:
                    names.update(_target_names([item.optional_vars]))
    return names


def _is_zip(func: ast.expr, zips: frozenset[str] | set[str] = frozenset()) -> bool:
    """`zipfile.ZipFile(x).extractall()` / `zf.extractall()` – zipfile trims paths outside the target itself."""
    receiver = func.value if isinstance(func, ast.Attribute) else func
    if isinstance(receiver, ast.Call):
        receiver = receiver.func
    dotted = _dotted(receiver)
    return "zip" in dotted.lower() or dotted.rsplit(".", 1)[-1] in zips


def _call_hits(
    node: ast.Call, name: str, kw: dict[str, ast.expr], hits: Hits, tar: bool, zips: set[str]
) -> None:
    line = node.lineno
    method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
    params = len(node.args) > 1 or bool({"params", "parameters", "args"} & kw.keys())
    if method in _SQL_METHODS and node.args and _dynamic_sql(node.args[0], params=params):
        hits["sql-concat"].append(line)
    weak = name in ("hashlib.md5", "hashlib.sha1") or (
        name == "hashlib.new" and bool(node.args) and _str_const(node.args[0]) in ("md5", "sha1")
    )
    if weak and any(_PASSWORD_NAME.search(n) for a in node.args for n in _names_in(a)):
        hits["weak-hash"].append(line)
    if tar and method == "extractall" and "filter" not in kw and not _is_zip(node.func, zips):
        hits["tar-extract"].append(line)
    if _is_const(kw.get("autoescape"), False) and (
        name.endswith("Environment") or name.endswith("Template")
    ):
        hits["jinja-autoescape"].append(line)
    if method == "set_missing_host_key_policy" and node.args:
        policy = node.args[0]
        target = policy.func if isinstance(policy, ast.Call) else policy
        if _dotted(target).endswith(("AutoAddPolicy", "WarningPolicy")):
            hits["ssh-autoadd"].append(line)
    cert_reqs = kw.get("cert_reqs")
    if name.endswith("_create_unverified_context") or (
        cert_reqs is not None and _dotted(cert_reqs) == "ssl.CERT_NONE"
    ):
        hits["ssl-unverified"].append(line)
    host = _str_const(kw.get("host"))
    if host in _ANY_HOST and method == "run":
        hits["bind-all"].append(line)
    if method == "bind" and node.args and isinstance(node.args[0], ast.Tuple):
        first = node.args[0].elts[0] if node.args[0].elts else None
        if _str_const(first) in _ANY_HOST:
            hits["bind-all"].append(line)


def python_hits(tree: ast.AST, *, settings: bool) -> Hits:
    hits: Hits = defaultdict(list)
    tar = _imports_tarfile(tree)
    zips = zip_names(tree) if tar else set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            _assign_hits(node, hits)
        if isinstance(node, ast.Call):
            name = _dotted(node.func)
            kw = {k.arg: k.value for k in node.keywords if k.arg}
            line = node.lineno
            if (
                name in ("eval", "exec")
                and node.args
                and not isinstance(node.args[0], ast.Constant)
            ):
                hits["eval"].append(line)
            if _is_const(kw.get("shell"), True):
                hits["shell"].append(line)
            if name in ("os.system", "os.popen"):
                hits["os-system"].append(line)
            if name in _PICKLE:
                hits["pickle"].append(line)
            if name == "yaml.load" and not _safe_loader(node):
                hits["yaml-load"].append(line)
            if _is_const(kw.get("verify"), False):
                hits["tls-off"].append(line)
            if name.endswith(".run") and _is_const(kw.get("debug"), True):
                hits["debug-mode"].append(line)
            if name in _DEBUGGERS:
                hits["debugger"].append(line)
            if name == "tempfile.mktemp":
                hits["mktemp"].append(line)
            _call_hits(node, name, kw, hits, tar, zips)
        elif isinstance(node, ast.ExceptHandler) and node.type is None:
            hits["bare-except"].append(node.lineno)
    if settings and isinstance(tree, ast.Module):
        for stmt in tree.body:
            if (
                isinstance(stmt, ast.Assign)
                and _is_const(stmt.value, True)
                and any(isinstance(t, ast.Name) and t.id == "DEBUG" for t in stmt.targets)
            ):
                hits["debug-setting"].append(stmt.lineno)
    return hits


class Unparsable(Exception):
    """The file cannot be parsed; `hits` are findings of the line-by-line fallback search."""

    def __init__(self, hits: Hits, *, report: bool = True) -> None:
        super().__init__()
        self.hits = hits
        self.report = report  # False: a known reason (Python 2) that should not make noise


# Template (cookiecutter, Jinja, Copier): code is generated from it later, the result is what gets checked.
_TEMPLATE = re.compile(r"\{\{[^}\n]*\}\}|\{%-?[ \t]*\w+")
# Python 2: the print statement and old `except X, e:` (Python 3 does not know them). Only [ \t], not \s:
# the pattern must not skip lines (a file with thousands of empty lines would be searched quadratically).
_PY2 = re.compile(
    r"""^[ \t]*print[ \t]+(?:["'\w>]|$)|^[ \t]*except[ \t]+[\w.]+[ \t]*,[ \t]*\w+[ \t]*:"""
    r"""|^[ \t]*exec[ \t]+["'\w]""",
    re.MULTILINE,
)
# Fallback search for the worst patterns in a file that cannot be parsed
_PY_FALLBACK: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("eval", re.compile(r"(?<![\w.])(?:eval|exec)\s*\(\s*(?![\"'])")),
    ("shell", re.compile(r"\bshell\s*=\s*True\b")),
    ("os-system", re.compile(r"\bos\.(?:system|popen)\s*\(")),
    ("pickle", re.compile(r"\b(?:c?pickle|marshal|dill)\.loads?\s*\(")),
    ("tls-off", re.compile(r"\bverify\s*=\s*False\b")),
)


def is_template(path: str, text: str) -> bool:
    return "{{" in path or "{%" in path or bool(_TEMPLATE.search(text))


def _scan_python(path: str, text: str) -> Hits:
    try:
        tree = ast.parse(text, filename=path)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        if is_template(path, text):
            return {}  # template – the generated code is searched
        hits = _scan_lines(text, _PY_FALLBACK, ("#",))
        raise Unparsable(dict(hits), report=not _PY2.search(text)) from None
    return python_hits(tree, settings="settings" in PurePosixPath(path).stem.lower())


@register
class PythonRisks(Check):
    id = "python-risks"
    title = "Risky patterns in Python"
    severity = Severity.MEDIUM
    category = Category.SECURITY

    def run(self, repo: RepoContext) -> list[Finding]:
        files = _files(repo, lambda f: f.endswith(".py"))
        return _run(self, repo, files, _scan_python, PY_RULES, "py")


# --------------------------------------------------------------------------- JavaScript

JS_RULES: dict[str, Rule] = {
    "eval": (Severity.MEDIUM, "eval() or new Function() runs a string as code."),
    "exec-concat": (
        Severity.MEDIUM,
        "exec()/execSync() with a composed command (command injection).",
    ),
    "xss": (
        Severity.MEDIUM,
        "innerHTML = … or document.write inserts a string as HTML (XSS).",
    ),
    "react-html": (
        Severity.LOW,
        "dangerouslySetInnerHTML: make sure the inserted content never comes from a user.",
    ),
    "tls-off": (
        Severity.MEDIUM,
        "TLS certificate verification is disabled (rejectUnauthorized: false).",
    ),
    "debugger": (Severity.LOW, "A forgotten debugger statement."),
    "jwt-none": (
        Severity.MEDIUM,
        "JWT with the none algorithm: the signature is not verified, anyone can make their own token.",
    ),
    "cors-credentials": (
        Severity.MEDIUM,
        "CORS allows any origin (*) together with credentials (credentials: true).",
    ),
    "child-shell": (
        Severity.MEDIUM,
        "child_process with shell: true runs the command through a shell (command injection).",
    ),
}
# `algorithms: ["HS256", "none"]` – the list (or a single value) is captured whole and `none` is searched
# in it; possessive quantifiers do not backtrack, so even a long line is linear
_JWT_ALGORITHMS = re.compile(
    r"""\balgorithms?\s*+:\s*+(\[[^\]\n]*+|["'][^"'\n]*+["'])""", re.IGNORECASE
)
_JWT_NONE_ITEM = re.compile(r"""["']none["']""", re.IGNORECASE)


def jwt_none(line: str) -> bool:
    """`algorithms: "none"` or `none` anywhere in the list of algorithms."""
    return any(_JWT_NONE_ITEM.search(m.group(1)) for m in _JWT_ALGORITHMS.finditer(line))


_CORS_ANY = re.compile(
    r"""\borigin\s*:\s*(?:["']\*["']|true\b)|Access-Control-Allow-Origin["']\s*,\s*["']\*["']""",
    re.IGNORECASE,
)
_CORS_CREDENTIALS = re.compile(
    r"""\bcredentials\s*:\s*true\b|Access-Control-Allow-Credentials["']\s*,\s*["']?true""",
    re.IGNORECASE,
)
_SHELL_TRUE = re.compile(r"\bshell\s*:\s*true\b")
_JS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("eval", re.compile(r"(?<![\w.$])eval\s*\(|\bnew\s+Function\s*\(")),
    (
        "exec-concat",
        # exec(`…${x}`), exec("ls " + x), exec(cmd + x), exec("ls ".concat(x)) – #197
        re.compile(
            r"\b(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{"
            r"|(?:\"[^\"\n]*\"|'[^'\n]*'|[\w.$]+)\s*(?:\+|\.concat\s*\())"
        ),
    ),
    ("xss", re.compile(r"\.innerHTML\s*\+?=(?!=)|\bdocument\.write(?:ln)?\s*\(")),
    ("react-html", re.compile(r"dangerouslySetInnerHTML")),
    (
        "tls-off",
        re.compile(r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0"),
    ),
    ("debugger", re.compile(r"^\s*debugger\s*;?\s*$")),
)
_JS_EXT = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")


def _scan_lines(
    text: str, patterns: tuple[tuple[str, re.Pattern[str]], ...], comment: tuple[str, ...]
) -> Hits:
    hits: Hits = defaultdict(list)
    for number, line in enumerate(text.splitlines(), start=1):
        if len(line) > MAX_LINE or line.lstrip().startswith(comment):
            continue
        for rule, pattern in patterns:
            if pattern.search(line):
                hits[rule].append(number)
    return hits


def _scan_js(path: str, text: str) -> Hits:
    comment = ("//", "*", "/*")
    hits = _scan_lines(text, _JS_PATTERNS, comment)
    extra = _scan_lines(
        text,
        (("cors-any", _CORS_ANY), ("shell", _SHELL_TRUE)),
        comment,
    )
    lines = text.splitlines()
    code = [
        (n, ln)
        for n, ln in enumerate(lines, start=1)
        if len(ln) <= MAX_LINE and not ln.lstrip().startswith(comment)
    ]
    if jwt := [n for n, ln in code if jwt_none(ln)]:
        hits["jwt-none"] = jwt
    # rules that only apply in combination: credentials in the same object / block as origin
    origins = extra.get("cors-any", [])[:MAX_FINDINGS]  # work cap per file
    if cors := [n for n in origins if _cors_credentials_near(lines, n)]:
        hits["cors-credentials"] = cors
    if "shell" in extra and any(_CHILD_PROCESS.search(ln) for _n, ln in code):
        hits["child-shell"] = extra["shell"]
    return hits


# module import (`require("child_process")`, `from "node:child_process"`), not a mention in a comment
_CHILD_PROCESS = re.compile(r"""["'](?:node:)?child_process["']""")
MAX_BLOCK = 4000  # characters searched in each direction from the line with origin


def _cors_credentials_near(lines: list[str], number: int) -> bool:
    """`credentials: true` in the nearest `{…}` block around the line with `origin: "*"`.

    Braces are counted regardless of strings (roughly) and only up to `MAX_BLOCK` characters in each
    direction – an unrelated `fetch(url, { credentials: true })` elsewhere in the file does not count."""
    line = lines[number - 1]
    match = _CORS_ANY.search(line)
    if match is None:
        return False
    before = ("\n".join(lines[max(0, number - 200) : number - 1]) + "\n" + line[: match.start()])[
        -MAX_BLOCK:
    ]
    after = (line[match.start() :] + "\n" + "\n".join(lines[number : number + 200]))[:MAX_BLOCK]
    start, depth = 0, 0
    for i in range(len(before) - 1, -1, -1):
        ch = before[i]
        if ch == "}":
            depth += 1
        elif ch == "{":
            if depth == 0:
                start = i
                break
            depth -= 1
    end, depth = len(after), 0
    for i, ch in enumerate(after):
        if ch == "{":
            depth += 1
        elif ch == "}":
            if depth == 0:
                end = i
                break
            depth -= 1
    return bool(_CORS_CREDENTIALS.search(before[start:] + after[:end]))


@register
class JsRisks(Check):
    id = "js-risks"
    title = "Risky patterns in JavaScript and TypeScript"
    severity = Severity.MEDIUM
    category = Category.SECURITY

    def run(self, repo: RepoContext) -> list[Finding]:
        files = _files(
            repo, lambda f: f.endswith(_JS_EXT) and not f.endswith((".min.js", ".d.ts", ".min.mjs"))
        )
        return _run(self, repo, files, _scan_js, JS_RULES, "js")


# --------------------------------------------------------------------------- shell

SH_RULES: dict[str, Rule] = {
    "pipe-to-shell": (
        Severity.MEDIUM,
        "A downloaded script is piped straight into a shell (… | sh) without inspecting it.",
    ),
    "chmod-777": (Severity.MEDIUM, "chmod 777 gives everyone write access."),
    "rm-var": (
        Severity.MEDIUM,
        "rm -rf with a path starting with a variable: when it is empty, deletion starts at the root.",
    ),
    "eval": (Severity.MEDIUM, "eval with a variable runs its content as code."),
    "no-strict-mode": (
        Severity.LOW,
        "The script has no set -e/-u (or pipefail), so a mid-script error passes silently.",
    ),
}
_SH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("chmod-777", re.compile(r"\bchmod\s+(?:-\w+\s+)*0?777\b")),
    (
        "rm-var",
        re.compile(
            r"\brm\s+(?:-\w+\s+)*-\w*[rR]\w*\s+(?:-\S+\s+)*[\"']?\$(?:\{[A-Za-z_]\w*\}|[A-Za-z_]\w*)[\"']?/"
        ),
    ),
    ("eval", re.compile(r"(?:^|[;&|]\s*)eval\s+[\"']?\$")),
)
_SHELL_NAMES = frozenset({"sh", "bash", "zsh", "dash", "ksh"})


def shell_shebang(line: str) -> bool:
    """`#!/bin/sh`, `#!/usr/bin/env bash`, `#!/usr/bin/env -S bash -e` – word by word, without a regex."""
    if not line.startswith("#!"):
        return False
    words = line[2:MAX_LINE].split()
    if words and PurePosixPath(words[0]).name == "env":
        # env options (`-S`, `-i`, `-u NAME`) and assignments `X=1` before the program
        words = words[1:]
        while words and (words[0].startswith("-") or "=" in words[0]):
            words = words[2:] if words[0] in ("-u", "--unset", "-C", "--chdir") else words[1:]
    return bool(words) and PurePosixPath(words[0]).name in _SHELL_NAMES


_STRICT = re.compile(
    r"^\s*set\s+(?:-[a-zA-Z]*[eu]|-o\s+(?:errexit|nounset|pipefail))", re.MULTILINE
)
STRICT_MIN_LINES = 15  # short scripts do not need the protection


def _shell_file(path: str) -> bool:
    """`*.sh`/`*.bash`, or a file without an extension (the content is then recognised by the shebang)."""
    name = PurePosixPath(path).name
    return path.endswith((".sh", ".bash")) or ("." not in name and name not in _NOT_SCRIPTS)


_NOT_SCRIPTS = frozenset(
    {"LICENSE", "LICENCE", "COPYING", "NOTICE", "AUTHORS", "Makefile", "Dockerfile", "Gemfile"}
)


# Generated Gradle and Maven wrapper launchers: the project does not write them, it only copies them from the tool
# (`gradle wrapper`, `mvn wrapper:wrapper`). Recognised by the name and the generator header.
_WRAPPER_MARKERS = {
    # Gradle 8.x and older write "Gradle start up script", newer ones "gradlew start up script"
    "gradlew": re.compile(
        r"(?:Gradle|gradlew) start up script for (?:POSIX|UN\*X)|GradleWrapperMain"
    ),
    "mvnw": re.compile(r"Maven\d?\s+(?:Wrapper\s+)?Start\s*Up\s+(?:Batch\s+)?script", re.I),
}


def generated_wrapper(path: str, text: str) -> bool:
    """`gradlew`/`mvnw` with the generator marker – only the missing `set -e` is not evaluated for it."""
    marker = _WRAPPER_MARKERS.get(PurePosixPath(path).name)
    return marker is not None and bool(marker.search(text[:20000]))


def _scan_shell(path: str, text: str) -> Hits:
    lines = text.splitlines()
    if not path.endswith((".sh", ".bash")) and not (lines and shell_shebang(lines[0])):
        return {}
    hits = _scan_lines(text, _SH_PATTERNS, ("#",))
    # download and run, same as in CI (`| sh`, `| python3 -`, `bash <(curl …)`, `\\` at the end)
    start, logical = 0, ""
    for number, line in enumerate(lines, start=1):
        if not logical:
            if line.lstrip().startswith("#") or len(line) > MAX_LINE:
                continue
            start = number
        logical += line + "\n"
        if line.endswith("\\") and len(logical) < 4 * MAX_LINE:
            continue
        if pipe_to_shell(logical):
            hits["pipe-to-shell"].append(start)
        logical = ""
    code = [ln for ln in lines if ln.strip() and not ln.lstrip().startswith("#")]
    # the generator marker only turns off the style rule: anyone can add a comment with it, so
    # risky patterns (`curl | sh`, `eval`…) are still searched in `gradlew`/`mvnw`
    if (
        lines
        and not generated_wrapper(path, text)
        and shell_shebang(lines[0])
        and len(code) >= STRICT_MIN_LINES
        and not _STRICT.search(text)
    ):
        hits["no-strict-mode"].append(1)
    return hits


@register
class ShellRisks(Check):
    id = "shell-risks"
    title = "Risky patterns in shell scripts"
    severity = Severity.MEDIUM
    category = Category.SECURITY

    def run(self, repo: RepoContext) -> list[Finding]:
        files = _files(repo, _shell_file, tests=True)
        return _run(self, repo, files, _scan_shell, SH_RULES, "sh")


# --------------------------------------------------------------------------- Trojan Source

UNICODE_RULES: dict[str, Rule] = {
    "bidi": (
        Severity.MEDIUM,
        "Text direction control characters (bidi, U+202A–U+202E, U+2066–U+2069; direction marks U+200E, U+200F, U+061C on a line without right-to-left script): the code is displayed differently from how it runs (Trojan Source).",
    ),
    "invisible": (
        Severity.LOW,
        "Invisible character (U+200B, U+2060, U+FEFF in the middle of a file, Hangul filler; joiners U+200C and U+200D next to ASCII letters): identifiers or strings that look the same differ.",
    ),
}
_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")
_INVISIBLE = re.compile("[\u200b\u2060\ufeff\u115f\u1160\u3164\uffa0]")
# Direction marks (LRM, RLM, ALM) and joiners (ZWNJ, ZWJ) also belong in ordinary text: marks in
# lines with Hebrew or Arabic, joiners in emoji and Persian. They are reported only where there
# is no such need – a mark on a line without right-to-left script, a joiner next to an ASCII character.
_BIDI_MARKS = re.compile("[\u200e\u200f\u061c]")
_RTL_LETTERS = re.compile("[\u0590-\u061b\u061d-\u08ff\ufb1d-\ufdff\ufe70-\ufefc]")
_JOINERS = re.compile("[\u200c\u200d]")


def _ascii_word(ch: str) -> bool:
    return ch.isascii() and (ch.isalnum() or ch == "_")


def _bidi(line: str) -> bool:
    return bool(_BIDI.search(line)) or (
        bool(_BIDI_MARKS.search(line)) and not _RTL_LETTERS.search(line)
    )


def _invisible(line: str) -> bool:
    if _INVISIBLE.search(line):
        return True
    for m in _JOINERS.finditer(line):
        before = line[m.start() - 1] if m.start() else ""
        after = line[m.end()] if m.end() < len(line) else ""
        if _ascii_word(before) or _ascii_word(after):
            return True
    return False


_CODE_EXT = frozenset(
    {
        ".py",
        ".pyi",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".go",
        ".rs",
        ".c",
        ".h",
        ".cc",
        ".cpp",
        ".hpp",
        ".java",
        ".kt",
        ".kts",
        ".rb",
        ".php",
        ".cs",
        ".swift",
        ".scala",
        ".dart",
        ".lua",
        ".pl",
        ".sh",
        ".bash",
        ".zsh",
        ".ps1",
    }
)


def _scan_unicode(path: str, text: str) -> Hits:
    """Also searches comments and long lines – a Trojan Source attack hides exactly there;
    the character class is linear, no line length limit is needed here."""
    hits: Hits = defaultdict(list)
    for number, line in enumerate(text.splitlines(), start=1):
        if line.isascii():
            continue
        if _bidi(line):
            hits["bidi"].append(number)
        body = line[1:] if number == 1 and line.startswith("\ufeff") else line
        if _invisible(body):
            hits["invisible"].append(number)
    return hits


@register
class TrojanSource(Check):
    id = "trojan-source"
    title = "Hidden Unicode characters in source code"
    severity = Severity.MEDIUM
    category = Category.SECURITY

    def run(self, repo: RepoContext) -> list[Finding]:
        files = _files(repo, lambda f: PurePosixPath(f).suffix.lower() in _CODE_EXT, tests=True)
        return _run(self, repo, files, _scan_unicode, UNICODE_RULES, "uni")


# --------------------------------------------------------------------------- other languages

CODE_RULES: dict[str, Rule] = {
    "php-eval": (Severity.MEDIUM, "PHP: eval() runs a string as code."),
    "php-exec": (
        Severity.MEDIUM,
        "PHP: system()/exec()/shell_exec() with a variable in the command (command injection).",
    ),
    "php-unserialize": (
        Severity.MEDIUM,
        "PHP: unserialize() of user data can create arbitrary objects.",
    ),
    "php-tls-off": (
        Severity.MEDIUM,
        "PHP: CURLOPT_SSL_VERIFYPEER/HOST disables TLS certificate verification.",
    ),
    "go-tls-off": (
        Severity.MEDIUM,
        "Go: InsecureSkipVerify: true disables TLS certificate verification.",
    ),
    "go-shell": (
        Severity.MEDIUM,
        "Go: exec.Command through sh -c runs the command in a shell (command injection).",
    ),
    "java-exec": (
        Severity.MEDIUM,
        "Java/Kotlin: a command through sh -c or a composed string in Runtime.exec().",
    ),
    "java-tls-off": (
        Severity.MEDIUM,
        "Java/Kotlin: server name or certificate verification is disabled.",
    ),
    "rb-exec": (
        Severity.MEDIUM,
        "Ruby: a command in system/exec/`…` with #{} interpolation (command injection).",
    ),
    "rb-eval": (Severity.MEDIUM, "Ruby: eval with request data (params, request)."),
    "rb-tls-off": (
        Severity.MEDIUM,
        "Ruby: OpenSSL::SSL::VERIFY_NONE disables TLS certificate verification.",
    ),
    "cs-exec": (
        Severity.MEDIUM,
        "C#: Process.Start through a shell with a composed command (command injection).",
    ),
    "cs-tls-off": (
        Severity.MEDIUM,
        "C#: server certificate validation always returns true.",
    ),
}
_SHELLS = r"(?:/bin/)?(?:ba)?sh"
_LANG_PATTERNS: dict[str, tuple[tuple[str, re.Pattern[str]], ...]] = {
    "php": (
        ("php-eval", re.compile(r"(?<![\w>$:])eval\s*\(")),
        (
            "php-exec",
            re.compile(
                r"(?<![\w>$:])(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\(\s*\$"
                r"|(?<![\w>$:])(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\(\s*[\"'][^\"']*[\"']\s*\.\s*\$"
            ),
        ),
        ("php-unserialize", re.compile(r"\bunserialize\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)\b")),
        (
            "php-tls-off",
            re.compile(r"CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*(?:false|0)\b", re.IGNORECASE),
        ),
    ),
    "go": (
        ("go-tls-off", re.compile(r"\bInsecureSkipVerify\s*:\s*true\b")),
        (
            "go-shell",
            re.compile(
                r"\bexec\.Command(?:Context)?\s*\((?:\s*\w+\s*,)?\s*\""
                + _SHELLS
                + r"\"\s*,\s*\"-c\""
            ),
        ),
    ),
    "java": (
        (
            "java-exec",
            re.compile(
                r"\bRuntime\.getRuntime\(\)\.exec\s*\(\s*\"[^\"]*\"\s*\+"
                r"|\"" + _SHELLS + r"\"\s*,\s*\"-c\""
            ),
        ),
        (
            "java-tls-off",
            re.compile(
                r"\b(?:NoopHostnameVerifier|AllowAllHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER"
                r"|InsecureTrustManagerFactory)\b"
                r"|\bhostnameVerifier\s*\{\s*_\s*,\s*_\s*->\s*true\s*\}"
                r"|\bsetHostnameVerifier\s*\(\s*\(\s*\w+\s*,\s*\w+\s*\)\s*->\s*true\b"
            ),
        ),
    ),
    "rb": (
        (
            "rb-exec",
            re.compile(
                r"(?<![\w.])(?:system|exec|spawn)\s*\(?\s*\"[^\"]*#\{"
                r"|\b(?:IO\.popen|Open3\.\w+)\s*\(\s*\"[^\"]*#\{"
                r"|(?:^|[=(,])\s*`[^`]*#\{"
            ),
        ),
        (
            "rb-eval",
            re.compile(
                r"(?<![\w.])(?:eval|instance_eval|class_eval)\s*\(?\s*(?:params|request|cookies)\b"
            ),
        ),
        ("rb-tls-off", re.compile(r"OpenSSL::SSL::VERIFY_NONE\b")),
    ),
    "cs": (
        (
            "cs-exec",
            re.compile(
                r"\bProcess\.Start\s*\(\s*\"(?:cmd(?:\.exe)?|powershell(?:\.exe)?|"
                + _SHELLS
                + r")\"\s*,\s*(?:\"[^\"]*\"\s*\+|\$\")"
            ),
        ),
        (
            "cs-tls-off",
            re.compile(
                r"\bServerCertificate(?:Custom)?ValidationCallback\s*\+?=\s*(?:\([^)]*\)|\w+)\s*=>\s*true\b"
                r"|\bDangerousAcceptAnyServerCertificateValidator\b"
            ),
        ),
    ),
}
_LANG_EXT = {
    ".php": "php",
    ".phtml": "php",
    ".go": "go",
    ".java": "java",
    ".kt": "java",
    ".kts": "java",
    ".rb": "rb",
    ".rake": "rb",
    ".cs": "cs",
}
_LANG_COMMENTS = {
    "php": ("//", "#", "*", "/*"),
    "go": ("//", "*", "/*"),
    "java": ("//", "*", "/*"),
    "rb": ("#",),
    "cs": ("//", "*", "/*"),
}


def _scan_code(path: str, text: str) -> Hits:
    lang = _LANG_EXT.get(PurePosixPath(path).suffix.lower())
    if lang is None:
        return {}
    hits = _scan_lines(text, _LANG_PATTERNS[lang], _LANG_COMMENTS[lang])
    if lang == "php" and "php-exec" in hits:
        lines = text.splitlines()
        kept = [n for n in hits["php-exec"] if "escapeshellarg" not in lines[n - 1]]
        if kept:
            hits["php-exec"] = kept
        else:
            del hits["php-exec"]
    return hits


@register
class CodeRisks(Check):
    id = "code-risks"
    title = "Risky patterns in PHP, Go, Java, Kotlin, Ruby and C#"
    severity = Severity.MEDIUM
    category = Category.SECURITY

    def run(self, repo: RepoContext) -> list[Finding]:
        files = _files(repo, lambda f: PurePosixPath(f).suffix.lower() in _LANG_EXT)
        return _run(self, repo, files, _scan_code, CODE_RULES, "code")


# --------------------------------------------------------------------------- Compose

COMPOSE_RULES: dict[str, Rule] = {
    "privileged": (
        Severity.MEDIUM,
        "The container runs with privileged: true (almost root on the host).",
    ),
    "docker-sock": (
        Severity.MEDIUM,
        "The container has docker.sock mounted; whoever controls it controls the host.",
    ),
    "host-network": (
        Severity.MEDIUM,
        "network_mode: host bypasses the container network isolation.",
    ),
    "cap-add": (
        Severity.MEDIUM,
        "cap_add: ALL or SYS_ADMIN gives the container almost root privileges.",
    ),
    "db-exposed": (
        Severity.MEDIUM,
        "A database or cache port is open on all interfaces (127.0.0.1: is missing).",
    ),
    "env-secret": (
        Severity.HIGH,
        "A password or token is hard-coded in environment: (it belongs in .env or secrets:).",
    ),
    "pid-host": (
        Severity.MEDIUM,
        "pid: host – the container sees and controls the host's processes.",
    ),
    "seccomp-unconfined": (
        Severity.MEDIUM,
        "security_opt: …unconfined turns off seccomp or AppArmor, the protection of the host kernel.",
    ),
    "host-root": (
        Severity.MEDIUM,
        "The container has the host root (/) mounted, i.e. its whole disk.",
    ),
    "image-unpinned": (
        Severity.LOW,
        "Image without a tag or with :latest – neither the build nor the deployment is reproducible.",
    ),
}
_DB_PORTS = frozenset({3306, 5432, 6379, 9200, 11211, 27017, 5984, 1433, 9042})
_COMPOSE_NAME = re.compile(r"^(docker-)?compose(\..+)?\.ya?ml$", re.IGNORECASE)


def _text(value: Any) -> str:
    """A scalar (text, integer) as text, anything else as an empty string. Composite nodes are
    never converted via `str()`: YAML aliases can share them and the output would grow exponentially."""
    if isinstance(value, str):
        return value
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    return ""


def _items(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _port_number(value: Any) -> int | None:
    text = _text(value)
    return int(text) if text.isascii() and text.isdecimal() and len(text) <= 5 else None


def _published(port: Any) -> tuple[int | None, bool]:
    """(published port, is it only on loopback) from the short or long syntax."""
    if isinstance(port, dict):
        local = _text(port.get("host_ip")) in ("127.0.0.1", "::1", "localhost")
        return _port_number(port.get("published")), local
    parts = _text(port).split("/")[0].split(":")
    if len(parts) == 1:
        return None, False  # a bare container port is not published
    local = parts[0] in ("127.0.0.1", "::1", "[::1]", "localhost") and len(parts) == 3
    return _port_number(parts[-2]), local


def _env_secret(env: Any) -> bool:
    if isinstance(env, dict):
        pairs = [(_text(k), _text(v)) for k, v in env.items()]
    else:
        pairs = [
            (name, value)
            for name, _sep, value in (_text(item).partition("=") for item in _items(env))
        ]
    return any(looks_secret(name, value.strip("\"'")) for name, value in pairs)


def _image_unpinned(image: str) -> bool:
    if "$" in image or "@" in image:
        return False
    last = image.rsplit("/", 1)[-1]
    return ":" not in last or last.rsplit(":", 1)[1] == "latest"


def compose_hits(doc: Any) -> dict[str, dict[str, list[int]]]:
    """{service: {rule: [1]}} (YAML carries no line numbers, `line` is not reported)."""
    result: dict[str, dict[str, list[int]]] = {}
    services = doc.get("services") if isinstance(doc, dict) else None
    if not isinstance(services, dict):
        return result
    for key, svc in services.items():
        name = _text(key)
        if not name or not isinstance(svc, dict):
            continue
        hits: dict[str, list[int]] = defaultdict(list)
        if svc.get("privileged") is True:
            hits["privileged"].append(1)
        if _text(svc.get("network_mode")) == "host":
            hits["host-network"].append(1)
        if {c.upper() for c in _items(svc.get("cap_add")) if isinstance(c, str)} & {
            "ALL",
            "SYS_ADMIN",
        }:
            hits["cap-add"].append(1)
        for volume in _items(svc.get("volumes")):
            source = _text(volume.get("source") if isinstance(volume, dict) else volume)
            if "docker.sock" in source:
                hits["docker-sock"].append(1)
            if source == "/" or (not isinstance(volume, dict) and source.startswith("/:")):
                hits["host-root"].append(1)
        if _text(svc.get("pid")) == "host":
            hits["pid-host"].append(1)
        if any("unconfined" in _text(opt) for opt in _items(svc.get("security_opt"))):
            hits["seccomp-unconfined"].append(1)
        if _env_secret(svc.get("environment")):
            hits["env-secret"].append(1)
        image = _text(svc.get("image"))
        if image and "build" not in svc and _image_unpinned(image):
            hits["image-unpinned"].append(1)
        for port in _items(svc.get("ports")):
            host, local = _published(port)
            if host in _DB_PORTS and not local:
                hits["db-exposed"].append(1)
        if hits:
            result[name] = dict(hits)
    return result


# short port syntax on its own line: `- "5432:5432"`, `- 0.0.0.0:6379:6379/tcp  # x`
_PORT_LINE = re.compile(
    r"""^(?P<lead>\s*-\s*)(?P<q>["']?)(?:0\.0\.0\.0:)?(?P<host>\d{1,5}):(?P<ctr>\d{1,5}(?:/(?:tcp|udp))?)(?P=q)(?P<tail>\s*(?:\#.*)?)$"""
)


def bind_db_ports(text: str) -> str:
    """Published database ports only on 127.0.0.1 (short syntax); other lines unchanged."""
    out = []
    for line in text.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        m = _PORT_LINE.match(body)
        if m and int(m["host"]) in _DB_PORTS:
            body = f'{m["lead"]}"127.0.0.1:{m["host"]}:{m["ctr"]}"{m["tail"]}'
            line = body + line[len(line.rstrip("\r\n")) :]
        out.append(line)
    return "".join(out)


@dataclass
class DbPortFix:
    text: str  # new file content
    fixed: set[str] = field(
        default_factory=set
    )  # services that no longer publish the database after the fix
    manual: list[str] = field(default_factory=list)  # reasons for the services that remain manual


def _without_ports(doc: dict[Any, Any]) -> dict[Any, Any]:
    out = dict(doc)
    services = out.get("services")
    if isinstance(services, dict):
        out["services"] = {
            k: {kk: vv for kk, vv in v.items() if kk != "ports"} if isinstance(v, dict) else v
            for k, v in services.items()
        }
    return out


def _manual_reason(service: str, svc: Any) -> str:
    for port in _items(svc.get("ports") if isinstance(svc, dict) else None):
        host, local = _published(port)
        if host not in _DB_PORTS or local:
            continue
        if isinstance(port, dict):
            return (
                f"service {service}: port {host} in the long form – add host_ip: 127.0.0.1 by hand."
            )
        return f'service {service}: port {host} is written in a form the treatment cannot rewrite (e.g. a list in square brackets on one line) – change it by hand to "127.0.0.1:{host}:…".'
    return f"service {service}: bind the database port to 127.0.0.1 by hand."


def db_port_fix(text: str) -> DbPortFix:
    """What the database port fix does in a Compose file: new text, fixed services and reasons
    for the rest. Without fixed services (or when anything other than `ports` would change)
    `fixed` is empty and the file stays as it is."""
    new = bind_db_ports(text)
    try:
        before, after = yaml.safe_load(text), yaml.safe_load(new)
    except yaml.YAMLError:  # pragma: no cover - the file passed the check
        return DbPortFix(text=text)
    if not isinstance(before, dict) or not isinstance(after, dict):
        return DbPortFix(text=text)
    exposed = {s for s, rules in compose_hits(before).items() if "db-exposed" in rules}
    still = {s for s, rules in compose_hits(after).items() if "db-exposed" in rules}
    raw = before.get("services")
    services: dict[Any, Any] = raw if isinstance(raw, dict) else {}
    manual = [_manual_reason(s, services.get(s)) for s in sorted(still) if s in exposed]
    # rewriting lines must not change anything other than ports (another list, another key)
    if new == text or _without_ports(before) != _without_ports(after):
        return DbPortFix(
            text=text,
            manual=manual or [_manual_reason(s, services.get(s)) for s in sorted(exposed)],
        )
    return DbPortFix(text=new, fixed=exposed - still, manual=manual)


@register
class ComposeRisks(Check):
    id = "compose-risks"
    title = "Risky Docker Compose settings"
    severity = Severity.MEDIUM
    category = Category.SECURITY
    fixable = True

    def fix(self, repo: RepoContext, findings: list[Finding]) -> Patch | None:
        """Database port only on loopback (#196). The fix applies only to services that after it
        no longer publish the database according to the YAML; the other services in the file do not change and each
        unfixable one gets its own reason (#259)."""
        paths = sorted(
            {f.location.path for f in findings if ":db-exposed:" in f.key and f.location.path}
        )
        changes: list[FileChange] = []
        notes: list[str] = []
        for path in paths:
            old = repo.read_text(path)
            if old is None:
                continue
            plan = db_port_fix(old)
            notes.extend(f"{path}: {r}" for r in plan.manual)
            if plan.fixed:
                changes.append(FileChange(path=path, action="replace", content=plan.text, old=old))
        if not changes:
            return Patch(check_id=self.id, title="", summary="", notes=notes) if notes else None
        return Patch(
            check_id=self.id,
            title="Database port on 127.0.0.1 only",
            summary=", ".join(c.path for c in changes),
            changes=changes,
            notes=[
                *notes,
                "The database will be reachable only from this computer; other containers in the same Compose network still see it.",
            ],
        )

    def run(self, repo: RepoContext) -> list[Finding]:
        findings: list[Finding] = []
        unparsable: list[str] = []
        for path in _files(
            repo, lambda f: bool(_COMPOSE_NAME.match(PurePosixPath(f).name)), tests=True
        ):
            text = repo.read_text(path)
            if text is None or too_deep(text):
                continue
            try:
                doc = yaml.safe_load(text)
            except (
                yaml.YAMLError,
                RecursionError,
                ValueError,
                TypeError,
                MemoryError,
                OverflowError,
            ):
                if not is_template(path, text):
                    unparsable.append(path)
                continue
            hits = compose_hits(doc)
            # only services where the fix can really be done are fixable (#259)
            fixable = (
                db_port_fix(text).fixed
                if any("db-exposed" in rules for rules in hits.values())
                else set()
            )
            for service, rules in hits.items():
                for rule in rules:
                    severity, message = COMPOSE_RULES[rule]
                    findings.append(
                        self.finding(
                            f"Service {service}: " + message,
                            severity=severity,
                            path=path,
                            key=f"compose:{rule}:{path}:{service}",
                            kind=rule,
                            fixable=rule == "db-exposed" and service in fixable,
                        )
                    )
        findings = findings[:MAX_FINDINGS]
        if unparsable:
            findings.append(self.unparsable(unparsable))
        return findings
