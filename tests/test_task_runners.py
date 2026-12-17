"""Testy spouštěné nepřímo přes make, npm/pnpm/yarn, just (#253) – kontrola `tests-not-in-ci`."""

from __future__ import annotations

import re
from pathlib import Path

from repo_doctor.checks import task_runners
from repo_doctor.checks.task_runners import TaskResolver
from tests.factory import RepoBuilder
from tests.helpers import run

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
    """Makefile s testy nestačí – CI musí cíl s testy opravdu volat."""
    ci = "jobs:\n  b:\n    steps:\n      - run: make build\n      - run: make fmt\n"
    rb = _repo(tmp_path, ci, {"Makefile": MAKEFILE})
    (f,) = run("tests-not-in-ci", rb.path)
    assert f.location.path == ".github/workflows/ci.yml"


def test_make_prerequisites_default_and_recursion() -> None:
    r = _resolver({"Makefile": MAKEFILE})
    assert r.runs_tests("make")  # výchozí cíl all → test → go test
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
    assert not _resolver({"Makefile": deep}).runs_tests("make t0")  # hlouběji než MAX_DEPTH
    assert _resolver({"Makefile": deep}).runs_tests("make t17")


def test_make_does_not_leave_repo_or_take_yaml_keys() -> None:
    files = {"Makefile": "test:\n\tpytest\n"}
    assert not _resolver(files).runs_tests("make -C ../other test")
    assert not _resolver(files).runs_tests("make: true\n")  # klíč v YAML, ne volání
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
    assert not _resolver(files).runs_tests("npm test")  # výchozí zástupný skript npm init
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
    assert not _resolver(files).runs_tests("just")  # první recept je jen lint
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
    assert not _resolver({"package.json": "{nejde"}).runs_tests("npm run x")
    assert not _resolver({}).runs_tests("make test-all && just ci && npm run t")
