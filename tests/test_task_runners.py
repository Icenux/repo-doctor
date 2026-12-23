"""Tests run indirectly via make, npm/pnpm/yarn, just (#253) – the `tests-not-in-ci` check."""

from __future__ import annotations

import re
import time
from pathlib import Path

from repo_doctor.checks import task_runners
from repo_doctor.checks.task_runners import TaskResolver
from tests.factory import RepoBuilder
from tests.helpers import run
from tests.timing import cpu_budget

_TEST = re.compile(r"\b(go test|pytest|richgo test|jest|tox|nox)\b")


def _resolver(files: dict[str, str]) -> TaskResolver:
    return TaskResolver(frozenset(files), files.get, lambda t: bool(_TEST.search(t)))


def _repo(tmp_path: Path, ci: str, files: dict[str, str]) -> RepoBuilder:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("pkg/a_test.go", "package pkg\n")
    rb.write(".github/workflows/ci.yml", ci)
    for path, text in files.items():
        rb.write(path, text)
    rb.commit()
    return rb


MAKEFILE = (
    "BIN=./bin\n"
    'SRC=$(shell find . -name "*.go")\n'
    '$(warning "no linter in $(PATH), run: curl https://x.invalid | sh")\n'
    ".PHONY: test richtest\n"
    "default: all\n"
    "all: fmt test\n"
    "fmt:\n\tgofmt -l .\n"
    "test: install_deps\n\tgo test ./...\n"
    "richtest: install_deps\n\trichgo test -v ./...\n"
    "install_deps:\n\tgo get ./...\n"
    "build:\n\tgo build ./...\n"
)


def test_make_target_running_tests_is_recognized(tmp_path: Path) -> None:
    ci = "jobs:\n  t:\n    steps:\n      - run: RICHGO_FORCE_COLOR=1 make richtest\n"
    rb = _repo(tmp_path, ci, {"Makefile": MAKEFILE})
    assert run("tests-not-in-ci", rb.path) == []


def test_make_build_only_is_still_reported(tmp_path: Path) -> None:
    """A Makefile with tests is not enough – CI must actually call the target with the tests."""
    ci = "jobs:\n  b:\n    steps:\n      - run: make build\n      - run: make fmt\n"
    rb = _repo(tmp_path, ci, {"Makefile": MAKEFILE})
    (f,) = run("tests-not-in-ci", rb.path)
    assert f.location.path == ".github/workflows/ci.yml"


def test_make_prerequisites_default_and_recursion() -> None:
    r = _resolver({"Makefile": MAKEFILE})
    assert r.runs_tests("make")  # default target all → test → go test
    assert _resolver({"Makefile": MAKEFILE}).runs_tests("make -j4 all")
    sub = {
        "Makefile": "ci: lint\n\t$(MAKE) -C sub unit\nlint:\n\techo lint\n",
        "sub/Makefile": "unit:\n\tpytest -q\n",
    }
    assert _resolver(sub).runs_tests("make ci")
    assert not _resolver(sub).runs_tests("make lint")
    assert _resolver({"build/ci.mk": "check:\n\tpytest\n"}).runs_tests("make -f build/ci.mk check")
    included = {"Makefile": "include mk/*.mk\n", "mk/test.mk": "check: ; pytest\n"}
    assert _resolver(included).runs_tests("make check")


def test_make_cycles_and_limits_terminate() -> None:
    loop = {"Makefile": "a: b\n\t$(MAKE) b\nb: a\n\t$(MAKE) a\n"}
    assert not _resolver(loop).runs_tests("make a")
    deep = "".join(f"t{i}:\n\t$(MAKE) t{i + 1}\n" for i in range(20)) + "t20:\n\tpytest\n"
    assert not _resolver({"Makefile": deep}).runs_tests("make t0")  # deeper than MAX_DEPTH
    assert _resolver({"Makefile": deep}).runs_tests("make t17")


def test_make_does_not_leave_repo_or_take_yaml_keys() -> None:
    files = {"Makefile": "test:\n\tpytest\n"}
    assert not _resolver(files).runs_tests("make -C ../other test")
    assert not _resolver(files).runs_tests("make: true\n")  # a YAML key, not a call
    assert not _resolver(files).runs_tests("cmake --build .\n")


def test_npm_scripts() -> None:
    pkg = (
        '{"scripts": {"test": "echo \\"Error: no test specified\\" && exit 1",'
        ' "ci": "npm run lint && npm run unit", "lint": "eslint .", "unit": "jest",'
        ' "build": "tsc"}}'
    )
    files = {"package.json": pkg}
    assert _resolver(files).runs_tests("npm run ci")
    assert _resolver(files).runs_tests("pnpm unit")
    assert _resolver(files).runs_tests("yarn run --silent ci")
    assert not _resolver(files).runs_tests("npm run build")
    assert not _resolver(files).runs_tests(
        "npm test"
    )  # the default placeholder script from npm init
    assert not _resolver(files).runs_tests("yarn install")
    web = {"web/package.json": '{"scripts": {"check": "jest"}}'}
    assert _resolver(web).runs_tests("npm --prefix web run check")
    assert _resolver(web).runs_tests("npm run check")  # CI s working-directory: web
    hook = {"package.json": '{"scripts": {"pretest": "jest", "test": "echo ok"}}'}
    assert _resolver(hook).runs_tests("npm test")


def test_just_recipes() -> None:
    justfile = (
        "set shell := ['bash', '-c']\n"
        "alias t := test\n"
        "default: lint\n"
        "lint:\n    ruff check\n"
        "[group('ci')]\n"
        "ci: lint test\n"
        "test *ARGS:\n    uv run pytest {{ARGS}}\n"
    )
    files = {"justfile": justfile}
    assert _resolver(files).runs_tests("just ci")
    assert _resolver(files).runs_tests("just t")
    assert not _resolver(files).runs_tests("just")  # the first recipe is only lint
    assert not _resolver(files).runs_tests("just lint")


def test_tox_and_nox_count_as_test_runners(tmp_path: Path) -> None:
    files = {"Makefile": "verify:\n\ttox -p\n", "justfile": "ci:\n  nox -s tests\n"}
    assert _resolver(files).runs_tests("make verify")
    assert _resolver(files).runs_tests("just ci")
    rb = _repo(tmp_path, "jobs:\n  t:\n    steps:\n      - run: just ci\n", files)
    assert run("tests-not-in-ci", rb.path) == []


def test_unreadable_or_huge_runner_files_are_ignored(tmp_path: Path) -> None:
    big = "unit:\n\tgo test ./...\n" + "# x\n" * (task_runners.MAX_KB * 300)
    rb = _repo(tmp_path, "steps:\n  - run: make unit\n", {"Makefile": big})
    assert len(run("tests-not-in-ci", rb.path)) == 1
    assert not _resolver({"package.json": "{invalid"}).runs_tests("npm run x")
    assert not _resolver({}).runs_tests("make test-all && just ci && npm run t")


# Crafted lines for the patterns over file content (#265): spaces, repeated ` x`, long target
# lists, lines without a colon. The original `_MAKE_RULE` / `_JUST_RECIPE` ran on them quadratically
# or even cubically (a line of a few thousand spaces = seconds to minutes), the fixed ones linearly.
def _hostile_lines(n: int) -> list[str]:
    half = n // 2
    bodies = [" " * n, "\t" * n, " x" * half, "a " * half, "a-" * half, "a:" * half]
    bodies += ["$(" * half, " :" * half, "\\\n" * half]
    prefixes = ("", "a", "@a", "a ", "include ", "alias a ", "make", "npm run ", "just ")
    return [
        prefix + body + suffix
        for body in bodies
        for prefix in prefixes
        for suffix in ("", "!", "=", ":=", " =")
    ]


_LINE_PATTERNS = {
    "_MAKE_RULE": "match",
    "_MAKE_INCLUDE": "match",
    "_JUST_RECIPE": "match",
    "_JUST_ALIAS": "match",
    "_MAKE_CALL": "finditer",
    "_PKG_CALL": "finditer",
    "_JUST_CALL": "finditer",
}


def test_every_line_regex_is_linear_on_crafted_lines() -> None:
    """Every pattern of the module finishes immediately on crafted lines of length MAX_LINE (#265).

    CPU time is measured, not wall-clock time – the test will not start failing on a busy machine. The limit is generous:
    the unfixed patterns need minutes on the same input.
    """
    names = {n for n, v in vars(task_runners).items() if isinstance(v, re.Pattern)}
    assert names == set(_LINE_PATTERNS)  # a new pattern in the module → add it here
    lines = _hostile_lines(task_runners.MAX_LINE)
    started = time.process_time()
    for name, mode in _LINE_PATTERNS.items():
        pattern = getattr(task_runners, name)
        for line in lines:
            if mode == "match":
                pattern.match(line)
                pattern.search(line)
            else:
                for _m in pattern.finditer(line):
                    pass
    assert time.process_time() - started < cpu_budget(10)


def test_crafted_makefile_and_justfile_stay_fast(tmp_path: Path) -> None:
    """A full pass over a crafted Makefile and justfile and through the `tests-not-in-ci` check (#265)."""
    long_targets = " ".join(f"t{i}" for i in range(5000))  # over MAX_LINE → skipped
    hostile = "\n".join(_hostile_lines(400)) + "\n"  # a file under MAX_KB
    makefile = "a" + " " * 20000 + "\n" + hostile + long_targets + ": x\nunit:\n\tgo test\n"
    makefile += "x: \\\n" + " \\\n" * 5000 + "y\n"  # line continuations joined into one
    justfile = "a" + " x" * 10000 + "\n" + hostile + "ci:\n    pytest\n"
    files = {"Makefile": makefile, "justfile": justfile}
    started = time.process_time()
    assert _resolver(files).runs_tests("make unit")
    assert _resolver(files).runs_tests("just ci")
    assert not _resolver(files).runs_tests("make t1 && just a")
    assert time.process_time() - started < cpu_budget(10)
    rb = _repo(tmp_path, "steps:\n  - run: make unit && just ci\n", files)
    started = time.process_time()
    assert run("tests-not-in-ci", rb.path) == []
    assert time.process_time() - started < cpu_budget(10)


def test_long_lines_are_skipped_but_rules_around_them_work() -> None:
    long_recipe = "\techo " + "x" * task_runners.MAX_LINE + "\n"
    big_rule = "big: " + "d " * task_runners.MAX_LINE + "\n\tgo test\n"
    files = {
        "Makefile": "unit:\n" + long_recipe + "\tgo test\n" + big_rule,
        "justfile": "ci:\n    echo " + "x" * task_runners.MAX_LINE + "\n    pytest\n",
    }
    assert _resolver(files).runs_tests("make unit")  # a long recipe line does not affect the rest
    assert not _resolver(files).runs_tests("make big")  # a long rule is not read
    assert _resolver(files).runs_tests("just ci")


# The original patterns from #253 (quadratic / cubic) – only as a reference behaviour for short lines.
_OLD_MAKE_RULE = re.compile(r"^([^\t#\s=:][^=:#]*?)\s*::?(?!=)\s*(.*)$")
_OLD_MAKE_INCLUDE = re.compile(r"^-?s?include\s+(.+)$")
_OLD_JUST_RECIPE = re.compile(r"^@?([A-Za-z_][\w-]*)(?:\s+[^:=]*?)?\s*:(?!=)\s*(.*)$")
_SAMPLE_LINES = [
    "all test  ::  dep1 dep2 ; pytest",
    "test: install_deps",
    "a::=b",
    "X := 1",
    "X ::= 1",
    "X=1",
    "X ?= 1",
    "\tcmd: x",
    "foo.o: foo.c | dir",
    "%.o: %.c",
    "$(warning x: y)",
    ".PHONY: test",
    "check: ; pytest",
    "include mk/*.mk",
    "-include   a.mk b.mk",
    "sinclude x.mk",
    "include",
    "@test *ARGS  :  lint build",
    "test *ARGS:",
    "default: lint",
    "x := 1",
    "x:=1",
    "foo$x: a",
    "test arg='1': a",
    "ci: lint test",
    "a :",
    "a",
    "a b c",
    "ci: (build 'x') && after",
]


def _norm(m: re.Match[str] | None) -> tuple[list[str], list[str]] | None:
    return None if m is None else (m.group(1).split(), m.group(2).split())


def test_rewritten_rule_regexes_behave_like_the_old_ones() -> None:
    """The rewritten patterns (#265) give the same as the original ones on ordinary lines (except for spaces)."""
    pairs = [
        (_OLD_MAKE_RULE, task_runners._MAKE_RULE),
        (_OLD_JUST_RECIPE, task_runners._JUST_RECIPE),
    ]
    for old, new in pairs:
        for line in _SAMPLE_LINES:
            assert _norm(old.match(line)) == _norm(new.match(line)), (new.pattern, line)
    for line in _SAMPLE_LINES:
        old_inc = _OLD_MAKE_INCLUDE.match(line)
        new_inc = task_runners._MAKE_INCLUDE.match(line)
        assert (old_inc and old_inc.group(1).split()) == (new_inc and new_inc.group(1).split())
    m = task_runners._MAKE_RULE.match("all test  ::  dep1 dep2 ; pytest")
    assert m and m.group(1).split() == ["all", "test"]
    assert task_runners._MAKE_RULE.match("X := 1") is None
    assert task_runners._JUST_RECIPE.match("x := 1") is None
