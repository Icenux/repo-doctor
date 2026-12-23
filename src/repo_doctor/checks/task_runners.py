"""Indirect test runs through task runners (`make`, `npm run`, `just`) for `tests-not-in-ci`.

CI often does not run tests directly but through a Makefile target, a `package.json` script or a
`justfile` recipe. These files are only read here, looking for where the call leads – nothing is run.
Everything is limited (depth, number of steps, size and number of files), so that a foreign repo
cannot loop or flood the check.
"""

from __future__ import annotations

import fnmatch
import json
import posixpath
import re
import shlex
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

MAX_DEPTH = 6  # target → target → … (make test → $(MAKE) unit → go test)
MAX_STEPS = 300  # total evaluated targets/scripts/recipes per CI
MAX_KB = 256  # a larger Makefile/package.json/justfile is not read
MAX_FALLBACK = (
    10  # how many files of a type are tried when CI does not run the runner from the root
)
MAX_INCLUDES = 20  # `include` in a Makefile
MAX_ARGS = 20  # arguments of a single call
MAX_LINE = 4096  # a longer line (also joined from `\` continuations) is not read – crafted content

MAKEFILES = ("GNUmakefile", "makefile", "Makefile")
JUSTFILES = ("justfile", "Justfile", ".justfile", "JUSTFILE")

# End of one shell command (and in CI text): separators, pipes, comment, quotes.
_START = r"(?:^|(?<=[\s;&|(`'\"]))"
_END = r"(?![\w:=./-])"  # `make:` (YAML key), `make.sh`, `npm-run-all` are not calls
_ARGS = r"((?:(?:[ \t]|\\\n)+[^\s;&|)#`'\"<>]+)*)"
_MAKE_CALL = re.compile(_START + r"(?:\$\(MAKE\)|\$\{MAKE\}|g?make" + _END + ")" + _ARGS, re.M)
_PKG_CALL = re.compile(_START + r"(npm|pnpm|yarn|bun)" + _END + _ARGS, re.M)
_JUST_CALL = re.compile(_START + r"just" + _END + _ARGS, re.M)

# Patterns over file lines (foreign repo = untrusted input): no two adjacent repeated parts
# may be able to consume the same characters, otherwise they hang on a crafted line (thousands of spaces) (#265).
# Spaces around names and `:` are not handled by the pattern but by `split()`/`strip()` on the groups.
_MAKE_RULE = re.compile(r"^([^\t#\s=:][^=:#]*+)::?(?!=)(.*)$")
_MAKE_INCLUDE = re.compile(r"^-?s?include\s++(\S.*)$")
# recipe name, followed by parameters (without `:` and `=`) and `:`, not `:=` (assignment)
_JUST_RECIPE = re.compile(r"^@?([A-Za-z_][\w-]*+)(?=[\s:])[^:=]*+:(?!=)(.*)$")
_JUST_ALIAS = re.compile(r"^alias\s+([A-Za-z_][\w-]*)\s*:=\s*([A-Za-z_][\w-]*)")

# options with a value in the next argument
_MAKE_DIR_OPTS = frozenset({"-C", "--directory"})
_MAKE_FILE_OPTS = frozenset({"-f", "--file", "--makefile"})
_MAKE_VALUE_OPTS = frozenset({"-I", "--include-dir", "-o", "--old-file", "-W", "--what-if"})
_PKG_DIR_OPTS = frozenset({"-C", "--dir", "--prefix", "--cwd"})
_PKG_VALUE_OPTS = frozenset({"--filter", "-F", "--workspace", "-w"})
_JUST_FILE_OPTS = frozenset({"-f", "--justfile"})
_JUST_DIR_OPTS = frozenset({"-d", "--working-directory"})
_NPM_TEST = frozenset({"test", "t", "tst"})


@dataclass
class _Makefile:
    rules: dict[str, tuple[list[str], str]] = field(default_factory=dict)
    default: str | None = None


@dataclass
class _Justfile:
    recipes: dict[str, tuple[list[str], str]] = field(default_factory=dict)
    default: str | None = None


def _join(base: str, rel: str) -> str | None:
    """Path in the repo (`base` is a directory, "" = root); out of the repo or absolute → None."""
    if not rel or rel.startswith("/") or "$" in rel:
        return None
    path = posixpath.normpath(posixpath.join(base, rel)) if base else posixpath.normpath(rel)
    if path == ".":
        return ""
    if path == ".." or path.startswith("../"):
        return None
    return path


def _dirname(path: str) -> str:
    return posixpath.dirname(path)


def _tokens(args: str) -> list[str]:
    args = args.replace("\\\n", " ")
    try:
        parts = shlex.split(args)
    except ValueError:
        parts = args.split()
    return parts[:MAX_ARGS]


class TaskResolver:
    """Finds out whether a text (CI, recipe, script) indirectly leads to running tests."""

    def __init__(
        self,
        files: frozenset[str],
        read: Callable[[str], str | None],
        is_test_command: Callable[[str], bool],
    ) -> None:
        self._files = files
        self._read = read
        self._is_test = is_test_command
        self._steps = 0
        self._seen: set[tuple[str, str, str]] = set()
        self._makefiles: dict[str, _Makefile | None] = {}
        self._justfiles: dict[str, _Justfile | None] = {}
        self._scripts: dict[str, dict[str, str] | None] = {}

    # ------------------------------------------------------------------ general

    def runs_tests(self, text: str, base: str = "", depth: int = 0) -> bool:
        """`text` runs tests directly or via make/npm/just (down to depth `MAX_DEPTH`)."""
        if self._is_test(text):
            return True
        if depth >= MAX_DEPTH:
            return False
        for kind, where, name in self._calls(text, base, depth):
            if self._steps >= MAX_STEPS:
                return False
            key = (kind, where, name)
            if key in self._seen:
                continue
            self._seen.add(key)
            self._steps += 1
            if self._resolve(kind, where, name, depth + 1):
                return True
        return False

    def _calls(self, text: str, base: str, depth: int) -> Iterator[tuple[str, str, str]]:
        """(kind, file, target) for every runner call in the text."""
        for m in _MAKE_CALL.finditer(text):
            yield from self._make_call(_tokens(m.group(1)), base, top=depth == 0)
        for m in _PKG_CALL.finditer(text):
            yield from self._pkg_call(m.group(1), _tokens(m.group(2)), base, top=depth == 0)
        for m in _JUST_CALL.finditer(text):
            yield from self._just_call(_tokens(m.group(1)), base, top=depth == 0)

    def _resolve(self, kind: str, where: str, name: str, depth: int) -> bool:
        if kind == "make":
            return self._make_target(where, name, depth)
        if kind == "npm":
            return self._npm_script(where, name, depth)
        return self._just_recipe(where, name, depth)

    def _candidates(self, base: str, names: tuple[str, ...], top: bool) -> list[str]:
        """Runner file in `base`; from CI (without a known directory) also in subfolders."""
        for n in names:
            path = f"{base}/{n}" if base else n
            if path in self._files:
                return [path]
        if not top:
            return []
        found = sorted(
            (f for f in self._files if posixpath.basename(f) in names and f.count("/") <= 3),
            key=lambda f: (f.count("/"), f),
        )
        return [f for f in found if "node_modules/" not in f][:MAX_FALLBACK]

    def _text(self, path: str) -> str | None:
        return self._read(path)

    # ------------------------------------------------------------------ make

    def _make_call(
        self, args: list[str], base: str, *, top: bool
    ) -> Iterator[tuple[str, str, str]]:
        directory: str | None = base
        file: str | None = None
        targets: list[str] = []
        it = iter(args)
        for arg in it:
            if arg in _MAKE_DIR_OPTS:
                directory = _join(directory or "", next(it, ""))
            elif arg.startswith("-C") and len(arg) > 2:
                directory = _join(directory or "", arg[2:])
            elif arg.startswith("--directory="):
                directory = _join(directory or "", arg.split("=", 1)[1])
            elif arg in _MAKE_FILE_OPTS:
                file = next(it, "")
            elif arg.startswith(("--file=", "--makefile=")):
                file = arg.split("=", 1)[1]
            elif arg.startswith("-f") and len(arg) > 2:
                file = arg[2:]
            elif arg in _MAKE_VALUE_OPTS:
                next(it, None)
            elif arg.startswith("-") or "=" in arg:
                continue
            else:
                targets.append(arg)
        if directory is None:
            return
        if file:
            path = _join(directory, file)
            makefiles = [path] if path is not None and path in self._files else []
        else:
            makefiles = self._candidates(directory, MAKEFILES, top and directory == base)
        for mf in makefiles:
            for target in targets or [""]:
                yield "make", mf, target

    def _makefile(self, path: str) -> _Makefile | None:
        if path in self._makefiles:
            return self._makefiles[path]
        self._makefiles[path] = None  # protection against an `include` cycle
        mk = _Makefile()
        self._parse_make(path, mk, [0])
        self._makefiles[path] = mk
        return mk

    def _parse_make(self, path: str, mk: _Makefile, included: list[int]) -> None:
        text = self._text(path)
        if text is None:
            return
        lines = text.replace("\\\n", " ").splitlines()
        current: list[str] = []
        for line in lines:
            if len(line) > MAX_LINE:  # a long rule or recipe line is not evaluated
                if not line.startswith("\t"):
                    current = []
                continue
            if line.startswith("\t"):
                for t in current:
                    deps, body = mk.rules[t]
                    mk.rules[t] = (deps, body + line[1:] + "\n")
                continue
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            inc = _MAKE_INCLUDE.match(stripped)
            if inc:
                current = []
                for pattern in inc.group(1).split():
                    for f in self._include(_dirname(path), pattern, included):
                        self._parse_make(f, mk, included)
                continue
            rule = _MAKE_RULE.match(line)
            # `$(warning …: …)` and similar lines are not rules even though they contain a colon
            if not rule or any(c in rule.group(1) for c in "$\"'(),"):
                current = []
                continue
            names = [t for t in rule.group(1).split() if "%" not in t]
            prereq, _sep, inline = rule.group(2).partition(";")
            deps = [d for d in prereq.split() if d != "|" and "=" not in d and "$" not in d]
            current = names
            for t in names:
                old_deps, old_body = mk.rules.get(t, ([], ""))
                body = old_body + (inline.strip() + "\n" if inline.strip() else "")
                mk.rules[t] = (old_deps + deps, body)
                if mk.default is None and not t.startswith("."):
                    mk.default = t

    def _include(self, base: str, pattern: str, included: list[int]) -> list[str]:
        if "$" in pattern:
            return []
        full = _join(base, pattern)
        if full is None:
            return []
        if any(c in full for c in "*?["):
            matches = sorted(f for f in self._files if fnmatch.fnmatchcase(f, full))
        else:
            matches = [full] if full in self._files else []
        out = []
        for f in matches:
            if included[0] >= MAX_INCLUDES:
                break
            included[0] += 1
            out.append(f)
        return out

    def _make_target(self, path: str, target: str, depth: int) -> bool:
        mk = self._makefile(path)
        if mk is None:
            return False
        name = target or mk.default
        if not name or name not in mk.rules:
            return False
        deps, body = mk.rules[name]
        if self.runs_tests(body, _dirname(path), depth):
            return True
        for dep in deps:
            key = ("make", path, dep)
            if key in self._seen or self._steps >= MAX_STEPS:
                continue
            self._seen.add(key)
            self._steps += 1
            if depth < MAX_DEPTH and self._make_target(path, dep, depth + 1):
                return True
        return False

    # ------------------------------------------------------------------ npm / pnpm / yarn / bun

    def _pkg_call(
        self, tool: str, args: list[str], base: str, *, top: bool
    ) -> Iterator[tuple[str, str, str]]:
        directory: str | None = base
        words: list[str] = []
        it = iter(args)
        for arg in it:
            if arg in _PKG_DIR_OPTS:
                directory = _join(directory or "", next(it, ""))
            elif arg.startswith(("--prefix=", "--dir=", "--cwd=")):
                directory = _join(directory or "", arg.split("=", 1)[1])
            elif arg in _PKG_VALUE_OPTS:
                next(it, None)
            elif arg == "--":
                break
            elif arg.startswith("-"):
                continue
            else:
                words.append(arg)
        if directory is None or not words:
            return
        if words[0] in ("run", "run-script", "run-scripts", "rum", "urn"):
            script = words[1] if len(words) > 1 else ""
        elif tool == "npm":
            script = "test" if words[0] in _NPM_TEST else ""
        else:
            script = words[0]  # yarn/pnpm/bun <script> – applies only if the script exists
        if not script:
            return
        for pj in self._candidates(directory, ("package.json",), top and directory == base):
            yield "npm", pj, script

    def _package_scripts(self, path: str) -> dict[str, str] | None:
        if path not in self._scripts:
            text = self._text(path)
            scripts: dict[str, str] | None = None
            if text is not None:
                try:
                    data = json.loads(text)
                except ValueError:
                    data = None
                raw = data.get("scripts") if isinstance(data, dict) else None
                if isinstance(raw, dict):
                    scripts = {k: v for k, v in raw.items() if isinstance(v, str)}
            self._scripts[path] = scripts
        return self._scripts[path]

    def _npm_script(self, path: str, name: str, depth: int) -> bool:
        scripts = self._package_scripts(path)
        if not scripts or name not in scripts:
            return False
        base = _dirname(path)
        return any(
            self.runs_tests(scripts[n], base, depth)
            for n in (f"pre{name}", name, f"post{name}")
            if n in scripts
        )

    # ------------------------------------------------------------------ just

    def _just_call(
        self, args: list[str], base: str, *, top: bool
    ) -> Iterator[tuple[str, str, str]]:
        directory: str | None = base
        file: str | None = None
        recipes: list[str] = []
        it = iter(args)
        for arg in it:
            if arg in _JUST_FILE_OPTS:
                file = next(it, "")
            elif arg.startswith("--justfile="):
                file = arg.split("=", 1)[1]
            elif arg in _JUST_DIR_OPTS:
                directory = _join(directory or "", next(it, ""))
            elif arg.startswith("-"):
                continue
            else:
                recipes.append(arg)
        if directory is None:
            return
        if file:
            path = _join(directory, file)
            justfiles = [path] if path is not None and path in self._files else []
        else:
            justfiles = self._candidates(directory, JUSTFILES, top and directory == base)
        for jf in justfiles:
            for recipe in recipes or [""]:
                yield "just", jf, recipe

    def _justfile(self, path: str) -> _Justfile | None:
        if path in self._justfiles:
            return self._justfiles[path]
        text = self._text(path)
        jf: _Justfile | None = None
        if text is not None:
            jf = _Justfile()
            aliases: dict[str, str] = {}
            current: str | None = None
            for line in text.splitlines():
                if len(line) > MAX_LINE:
                    if line[:1] not in (" ", "\t"):
                        current = None
                    continue
                if line[:1] in (" ", "\t"):
                    if current is not None:
                        deps, body = jf.recipes[current]
                        jf.recipes[current] = (deps, body + line.strip() + "\n")
                    continue
                stripped = line.strip()
                if not stripped or stripped.startswith(("#", "[")):
                    continue
                alias = _JUST_ALIAS.match(stripped)
                if alias:
                    aliases[alias.group(1)] = alias.group(2)
                    current = None
                    continue
                recipe = _JUST_RECIPE.match(stripped)
                if not recipe or stripped.startswith(("set ", "export ", "import ", "mod ")):
                    current = None
                    continue
                current = recipe.group(1)
                deps = [d.strip("()") for d in recipe.group(2).replace("&&", " ").split()]
                jf.recipes[current] = ([d for d in deps if re.fullmatch(r"[\w-]+", d)], "")
                if jf.default is None:
                    jf.default = current
            for alias_name, target in aliases.items():
                if target in jf.recipes and alias_name not in jf.recipes:
                    jf.recipes[alias_name] = jf.recipes[target]
        self._justfiles[path] = jf
        return jf

    def _just_recipe(self, path: str, recipe: str, depth: int) -> bool:
        jf = self._justfile(path)
        if jf is None:
            return False
        name = recipe or jf.default  # `just` without an argument runs the first recipe
        if not name or name not in jf.recipes:
            return False
        deps, body = jf.recipes[name]
        if self.runs_tests(body, _dirname(path), depth):
            return True
        for dep in deps:
            key = ("just", path, dep)
            if key in self._seen or self._steps >= MAX_STEPS:
                continue
            self._seen.add(key)
            self._steps += 1
            if depth < MAX_DEPTH and self._just_recipe(path, dep, depth + 1):
                return True
        return False
