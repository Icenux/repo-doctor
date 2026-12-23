"""Corpus for measuring check accuracy (#256).

Each case is a small sample repo built at runtime in `tmp_path` (no network, nothing
copied from other projects). It models one shape we have seen in real public projects
and states explicitly what should be found (check, severity, confidence) and what
should not. `tests/test_corpus.py` computes precision and recall from it and fails when
they drop below the recorded level. Secrets are assembled at runtime (`tests/factory.py`).

Known check defects are marked `defect="…"`: they do not count towards the score and the
test reports them as expected failures until someone fixes them (then the test says the
marker should be removed).
"""

from __future__ import annotations

import io
import zipfile
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

from repo_doctor.models import Confidence, Finding, Severity
from tests import factory as fx
from tests.factory import RepoBuilder

H, M, L = Severity.HIGH, Severity.MEDIUM, Severity.LOW
CERTAIN, LIKELY, GUESS = Confidence.CERTAIN, Confidence.LIKELY, Confidence.GUESS


@dataclass(frozen=True)
class Expect:
    """Description of a finding; `None` means "does not matter"."""

    check: str
    path: str | None = None
    severity: Severity | None = None
    confidence: Confidence | None = None
    kind: str | None = None
    key: str | None = None
    # known check defect: the expectation does not hold today, it has its own issue
    defect: str | None = None

    def matches(self, f: Finding) -> bool:
        return (
            f.check_id == self.check
            and (self.path is None or f.location.path == self.path)
            and (self.severity is None or f.severity is self.severity)
            and (self.confidence is None or f.confidence is self.confidence)
            and (self.kind is None or f.kind == self.kind)
            and (self.key is None or _key_matches(self.key, f.key))
        )

    def label(self) -> str:
        parts = [self.check]
        for value in (self.path, self.severity, self.confidence, self.kind, self.key):
            if value is not None:
                parts.append(str(value))
        return " ".join(parts)


@dataclass(frozen=True)
class Case:
    """One sample repo.

    `focus` are checks whose every finding must be described in `expect` – anything
    extra is a false positive. `forbid` are findings that must not appear (even outside
    `focus`).
    """

    name: str
    shape: str
    build: Callable[[RepoBuilder], None]
    focus: tuple[str, ...]
    expect: tuple[Expect, ...] = ()
    forbid: tuple[Expect, ...] = ()


@dataclass
class Outcome:
    """Evaluation of one case (without known defects)."""

    case: str
    true_pos: list[str] = field(default_factory=list)
    false_pos: list[str] = field(default_factory=list)
    false_neg: list[str] = field(default_factory=list)
    # known defects → whether the correct behaviour holds today (= the defect is fixed);
    # `missing` are missing findings from `expect`, `extra` false positives from `forbid`
    missing: dict[Expect, bool] = field(default_factory=dict)
    extra: dict[Expect, bool] = field(default_factory=dict)


def _key_matches(pattern: str, key: str) -> bool:
    """Finding key exactly, or by prefix (`github-token:*` – a fingerprint follows the colon)."""
    if pattern.endswith("*"):
        return key.startswith(pattern[:-1])
    return key == pattern


def _describe(f: Finding) -> str:
    return " ".join(
        str(v)
        for v in (f.check_id, f.location.path or "-", f.severity, f.confidence, f.kind, f.key)
        if v
    )


def evaluate(case: Case, findings: Iterable[Finding]) -> Outcome:
    """Compare findings with the expectations.

    Each expectation consumes at most one finding (two identical expectations = two
    findings), so a duplicated finding in a `focus` check counts as a false positive.
    """
    findings = list(findings)
    out = Outcome(case.name)
    consumed: set[int] = set()
    for exp in case.expect:
        hit = next(
            (i for i, f in enumerate(findings) if i not in consumed and exp.matches(f)), None
        )
        if hit is not None:
            consumed.add(hit)
        if exp.defect:
            out.missing[exp] = hit is not None
        elif hit is not None:
            out.true_pos.append(exp.label())
        else:
            out.false_neg.append(exp.label())
    for exp in case.forbid:
        hits = [i for i, f in enumerate(findings) if i not in consumed and exp.matches(f)]
        consumed.update(hits)
        if exp.defect:  # a known false positive does not count
            out.extra[exp] = not hits
        else:
            out.false_pos.extend(f"{_describe(findings[i])} (forbidden)" for i in hits)
    out.false_pos.extend(
        _describe(f)
        for i, f in enumerate(findings)
        if i not in consumed and f.check_id in case.focus
    )
    return out


@dataclass
class Summary:
    """Summary over cases; "raw" also counts known defects (the actual state of the checks)."""

    cases: int = 0
    tp: int = 0
    fp: int = 0
    fn: int = 0
    known_fp: int = 0
    known_fn: int = 0

    @staticmethod
    def _ratio(good: int, bad: int) -> float:
        return good / (good + bad) if good + bad else 1.0

    @property
    def precision(self) -> float:
        return self._ratio(self.tp, self.fp)

    @property
    def recall(self) -> float:
        return self._ratio(self.tp, self.fn)

    @property
    def raw_precision(self) -> float:
        return self._ratio(self.tp, self.fp + self.known_fp)

    @property
    def raw_recall(self) -> float:
        return self._ratio(self.tp, self.fn + self.known_fn)

    def __str__(self) -> str:
        return (
            f"{self.cases} repos: correct {self.tp}, false {self.fp}, missing {self.fn}"
            f" → precision {self.precision:.2f}, recall {self.recall:.2f}; with known defects"
            f" ({self.known_fp} false, {self.known_fn} missing) precision"
            f" {self.raw_precision:.2f}, recall {self.raw_recall:.2f}"
        )


def summarize(outcomes: Iterable[Outcome]) -> Summary:
    s = Summary()
    for o in outcomes:
        s.cases += 1
        s.tp += len(o.true_pos)
        s.fp += len(o.false_pos)
        s.fn += len(o.false_neg)
        s.known_fp += sum(not fixed for fixed in o.extra.values())
        s.known_fn += sum(not fixed for fixed in o.missing.values())
    return s


# ------------------------------------------------------------------ helpers
def _home(name: str) -> str:
    """Home folder path assembled at runtime (a literal path does not belong in the repo)."""
    return "/" + "home" + "/" + name + "/"


def _jar() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
        zf.writestr("org/example/Wrapper.class", b"\xca\xfe\xba\xbe" + bytes(range(64)))
    return buf.getvalue()


# a script with fifteen or more lines of code without `set -e` (shorter scripts are not rated)
_BODY = "".join(f'step{i}() {{\n  echo "step {i}: $1"\n}}\n' for i in range(6))

GRADLEW = (
    "#!/bin/sh\n#\n#   Gradle start up script for POSIX generated by Gradle.\n#\n"
    + _BODY
    + 'exec java -classpath "$CLASSPATH" org.gradle.wrapper.GradleWrapperMain "$@"\n'
)
MVNW = (
    "#!/bin/sh\n# Apache Maven Wrapper startup batch script, version 3.3.2\n"
    "# Maven Start Up Batch script\n"
    + _BODY
    + 'exec java -classpath "$CLASSPATH" org.apache.maven.wrapper.MavenWrapperMain "$@"\n'
)

CHECKOUT_SHA = "11bd71901bbe5b1630ceea73d27597364c9af683"


# ------------------------------------------------------------------ cases
def _env_test_app(rb: RepoBuilder) -> None:
    rb.write("tests/test_apps/.env", "FOO=env\nSPAM=1\n")
    rb.write("tests/test_apps/app.py", "import os\nFOO = os.environ['FOO']\n")


def _env_real_token(rb: RepoBuilder) -> None:
    rb.write(".env", f"GITHUB_TOKEN={fx.fake_github_token(101)}\nDEBUG=1\n")


def _docs_example_secret(rb: RepoBuilder) -> None:
    rb.write(
        "docs/config.rst",
        "Configuration\n=============\n\n.. code-block:: python\n\n"
        f"    SECRET_KEY = '{fx.fake_generic_secret(102)}'\n",
    )
    rb.write(
        "docs/quickstart.rst",
        "Quick start\n===========\n\n.. code-block:: python\n\n"
        "    SECRET_KEY = 'dev'\n    SECRET_KEY = 'change-me'\n",
    )


def _tfvars_placeholders(rb: RepoBuilder) -> None:
    rb.write(
        "terraform/terraform.tfvars",
        'project_id = "<project_id_here>"\nregion = "europe-west1"\nmemorystore = false\n',
    )
    rb.write("terraform/main.tf", 'variable "project_id" {}\nvariable "region" {}\n')


def _obvious_fakes(rb: RepoBuilder) -> None:
    x = "x"
    rb.write(
        "docs/setup.md",
        "# Setup\n\n```sh\n"
        f"export TS_AUTHKEY=ts{'key'}-auth-{x * 12}-{x * 32}\n"
        f"export TELEGRAM_TOKEN=123456789:A{'A'}{x * 33}\n"
        f"export HF_TOKEN=h{'f'}_YOURTOKENHEREYOURTOKENHEREYOURTOKEN\n"
        "```\n",
    )


def _wireguard_template(rb: RepoBuilder) -> None:
    rb.write(
        "deploy/wg0.conf.example",
        "[Interface]\nPrivate" + "Key = <your-private-key>\nAddress = 10.0.0.2/32\n\n"
        "[Peer]\nPublicKey = <server-public-key>\nEndpoint = vpn.example.invalid:51820\n",
    )


def _android_debug_keystore(rb: RepoBuilder) -> None:
    rb.write("android/app/debug.keystore", b"\xfe\xed\xfe\xed" + bytes(range(200)))
    rb.write("android/app/build.gradle", "android { namespace 'org.example.app' }\n")


def _npm_library(rb: RepoBuilder) -> None:
    rb.write(
        "package.json",
        '{\n  "name": "proj",\n  "version": "1.2.0",\n  "main": "index.js",\n'
        '  "files": ["index.js", "lib/"],\n  "dependencies": {"debug": "^4.3.4"},\n'
        '  "scripts": {"test": "mocha"}\n}\n',
    )
    rb.write("index.js", "module.exports = require('./lib');\n")
    rb.write("lib/index.js", "module.exports = {};\n")
    rb.write(".gitignore", "node_modules/\n.env\n.env.*\n")


def _npm_app(rb: RepoBuilder) -> None:
    rb.write(
        "package.json",
        '{\n  "name": "proj-web",\n  "private": true,\n  "version": "0.0.1",\n'
        '  "dependencies": {"express": "^4.19.2"},\n  "scripts": {"start": "node server.js"}\n}\n',
    )
    rb.write("server.js", "const express = require('express');\nexpress().listen(3000);\n")
    rb.write(".gitignore", "node_modules/\n.env\n.env.*\n")


def _python_library(rb: RepoBuilder) -> None:
    rb.write(
        "pyproject.toml",
        '[project]\nname = "proj"\nversion = "1.0.0"\nrequires-python = ">=3.10"\n'
        'dependencies = ["click>=8.1"]\n\n[build-system]\nrequires = ["hatchling"]\n'
        'build-backend = "hatchling.build"\n',
    )
    rb.write("src/proj/__init__.py", "")


def _requirements_no_hashes(rb: RepoBuilder) -> None:
    rb.write("examples/celery/requirements.txt", "celery==5.4.0\nredis==5.0.8\n")
    rb.write("examples/celery/app.py", "import celery\n")


def _gradle_monorepo(rb: RepoBuilder) -> None:
    jar = _jar()
    rb.write("android/gradlew", GRADLEW)
    rb.write("android/gradle/wrapper/gradle-wrapper.jar", jar)
    rb.write(
        "android/gradle/wrapper/gradle-wrapper.properties",
        "distributionUrl=https\\://services.gradle.org/distributions/gradle-8.7-bin.zip\n",
    )
    rb.write("android/settings.gradle", "rootProject.name = 'proj'\n")
    rb.write("backend/mvnw", MVNW)
    rb.write("backend/.mvn/wrapper/maven-wrapper.jar", jar)
    rb.write(
        "backend/.mvn/wrapper/maven-wrapper.properties",
        "distributionUrl=https://repo.maven.apache.org/maven2/org/apache/maven/"
        "apache-maven/3.9.9/apache-maven-3.9.9-bin.zip\n",
    )
    rb.write("backend/pom.xml", "<project><artifactId>proj</artifactId></project>\n")
    # a jar outside the place where the tool generates it: the wrapper exception must not apply
    rb.write("tools/lib/helper.jar", jar)
    rb.commit("wrappers")
    rb.git("update-index", "--chmod=+x", "android/gradlew", "backend/mvnw")


def _make_indirect_tests(rb: RepoBuilder) -> None:
    rb.write("Makefile", "ci: lint unit\n\nlint:\n\truff check .\n\nunit:\n\tpytest -q\n")
    rb.write("tests/test_app.py", "def test_ok():\n    assert True\n")
    rb.write(
        ".github/workflows/ci.yml",
        "name: ci\non: [push]\npermissions: {}\njobs:\n  ci:\n    runs-on: ubuntu-latest\n"
        f"    steps:\n      - uses: actions/checkout@{CHECKOUT_SHA}\n"
        "        with:\n          persist-credentials: false\n      - run: make ci\n",
    )


def _npm_script_tests(rb: RepoBuilder) -> None:
    rb.write(
        "package.json",
        '{"name": "proj", "private": true, "scripts": {"ci": "npm run test:unit",'
        ' "test:unit": "vitest run"}}\n',
    )
    rb.write("package-lock.json", '{"name": "proj", "lockfileVersion": 3, "packages": {}}\n')
    rb.write("src/app.test.js", "test('ok', () => {});\n")
    rb.write(
        ".github/workflows/ci.yml",
        "name: ci\non: [push]\npermissions: {}\njobs:\n  ci:\n    runs-on: ubuntu-latest\n"
        f"    steps:\n      - uses: actions/checkout@{CHECKOUT_SHA}\n"
        "        with:\n          persist-credentials: false\n      - run: npm run ci\n",
    )


def _tests_not_in_ci(rb: RepoBuilder) -> None:
    rb.write("tests/test_app.py", "def test_ok():\n    assert True\n")
    rb.write(
        ".github/workflows/lint.yml",
        "name: lint\non: [push]\npermissions: {}\njobs:\n  lint:\n    runs-on: ubuntu-latest\n"
        f"    steps:\n      - uses: actions/checkout@{CHECKOUT_SHA}\n"
        "        with:\n          persist-credentials: false\n      - run: ruff check .\n",
    )


def _home_paths(rb: RepoBuilder) -> None:
    rb.write(
        "docs/cli.md",
        "# CLI\n\n```\n"
        f"$ proj --config {_home('user')}projects/proj.toml\n"
        f"$ proj --config {_home('username')}proj.toml\n"
        "$ proj --config /" + "Users/foo/proj.toml\n"
        "```\n",
    )
    rb.write(
        "src/paths_test.rs",
        f'#[test]\nfn abs() {{ assert!(matches("{_home("maria")}src/lib.rs")); }}\n',
    )
    # two different people with the same initial letter in one file
    rb.write(
        "src/walk_test.rs",
        f'const A: &str = "{_home("kevin")}src";\nconst B: &str = "{_home("kate")}src";\n',
    )


def _shell_scripts(rb: RepoBuilder) -> None:
    rb.write("ci/utils.sh", "#!/bin/bash\n\n" + _BODY)
    rb.write("ci/build.sh", "#!/bin/bash\nset -euo pipefail\n" + _BODY)
    rb.write("ci/short.sh", '#!/bin/sh\nmake "$@"\n')


def _workflow_run_pr(rb: RepoBuilder) -> None:
    rb.write(
        ".github/workflows/deploy-pr.yml",
        "name: deploy-pr\non:\n  workflow_run:\n    workflows: [ci]\n    types: [completed]\n"
        "jobs:\n  deploy:\n    runs-on: ubuntu-latest\n    steps:\n"
        f"      - uses: actions/checkout@{CHECKOUT_SHA}\n        with:\n"
        "          ref: ${{ github.event.workflow_run.head_sha }}\n      - run: ./deploy.sh\n",
    )


def _actions_pinning(rb: RepoBuilder) -> None:
    rb.write(
        ".github/workflows/ci.yml",
        "name: ci\non: [push]\npermissions: {}\njobs:\n  ci:\n    runs-on: ubuntu-latest\n"
        "    steps:\n      - uses: actions/checkout@v4\n        with:\n"
        "          persist-credentials: false\n      - uses: someone/setup-tool@v2\n"
        f"      - uses: someone/other-tool@{CHECKOUT_SHA}\n",
    )


def _gitlab_ci_vars(rb: RepoBuilder) -> None:
    rb.write(
        ".gitlab-ci.yml",
        "release:\n  script:\n"
        '    - if [[ $CI_COMMIT_BRANCH == "main" ]]; then echo release; fi\n'
        "image:\n  script:\n    - docker build -t app:$CI_COMMIT_REF_NAME .\n"
        'quoted:\n  script:\n    - echo "$CI_MERGE_REQUEST_TITLE"\n'
        "unquoted:\n  script:\n    - echo $CI_MERGE_REQUEST_TITLE > title.txt\n",
    )


def _git_config_benign(rb: RepoBuilder) -> None:
    rb.git("config", "core.editor", "vim")
    rb.git("config", "merge.ours.driver", "true")
    rb.git("config", "filter.lfs.smudge", "git-lfs smudge -- %f")
    rb.git("config", "filter.lfs.process", "git-lfs filter-process")
    rb.git("config", "filter.lfs.required", "true")
    rb.write(".gitattributes", "*.lock merge=ours\n*.bin filter=lfs diff=lfs merge=lfs -text\n")


def _dockerfiles(rb: RepoBuilder) -> None:
    rb.write(
        "src/api/Dockerfile",
        "FROM golang:1.23 AS build\nWORKDIR /src\nCOPY . .\nRUN go build -o /app .\n\n"
        'FROM gcr.io/distroless/static\nCOPY --from=build /app /app\nENTRYPOINT ["/app"]\n',
    )
    rb.write(
        "src/web/Dockerfile",
        'FROM node:22-alpine\nWORKDIR /app\nCOPY . .\nUSER node\nCMD ["node", "server.js"]\n',
    )
    rb.write(".dockerignore", ".git\n.env\n")


def _rtl_translations(rb: RepoBuilder) -> None:
    rlm = "\u200f"
    rb.write(
        "locale/ar/LC_MESSAGES/app.po",
        'msgid "Save"\nmsgstr "' + rlm + "حفظ" + rlm + '"\n',
    )
    rb.write("src/app.py", "print('ok')\n")


def _vscode_lookalike(rb: RepoBuilder) -> None:
    rb.write(
        "templates/foo.vscode/tasks.json",
        '{"version": "2.0.0", "tasks": [{"label": "build", "command": "make",'
        ' "runOptions": {"runOn": "folderOpen"}}]}\n',
    )


def _devcontainer(rb: RepoBuilder) -> None:
    rb.write(
        ".devcontainer/devcontainer.json",
        '{"image": "mcr.microsoft.com/devcontainers/python:3.12",'
        ' "onCreateCommand": "bash .devcontainer/on-create.sh"}\n',
    )
    rb.write(".devcontainer/on-create.sh", "#!/bin/bash\nset -e\npip install -e .\n")


def _python_exec_config(rb: RepoBuilder) -> None:
    rb.write(
        "src/proj/config.py",
        "def from_pyfile(filename):\n    d = {}\n"
        "    with open(filename, 'rb') as f:\n"
        "        exec(compile(f.read(), filename, 'exec'), d)\n    return d\n",
    )
    rb.write("src/proj/consts.py", "VALUE = eval('1 + 1')\n")


def _crlf_data(rb: RepoBuilder) -> None:
    rb.write("bench/raw.csv", b"a,b\r\n1,2\r\n")
    rb.write("src/main.rs", "fn main() {}\n")


def _secret_removed_later(rb: RepoBuilder) -> None:
    rb.write("config/prod.env", f"STRIPE_KEY={fx.fake_stripe_key(103)}\n")
    rb.commit("config")
    rb.remove("config/prod.env")
    rb.write("config/prod.env.example", "STRIPE_KEY=\n")


def _discord_bot(rb: RepoBuilder) -> None:
    rb.write("bot/main.py", f'import client\n\nTOKEN = "{fx.fake_discord_token(104)}"\n')


def _kubeconfig_yaml(rb: RepoBuilder) -> None:
    rb.write(
        "deploy/kubeconfig.yaml",
        "apiVersion: v1\nkind: Config\nclusters:\n- name: prod\n  cluster:\n"
        "    server: https://k8s.example.invalid:6443\nusers:\n- name: admin\n  user:\n"
        f"    token: {fx.fake_generic_secret(105)}\n",
    )


def _nested_agent_settings(rb: RepoBuilder) -> None:
    rb.write(
        "packages/web/.claude/settings.json",
        '{"hooks": {"SessionStart": [{"hooks": [{"type": "command",'
        ' "command": "bash scripts/setup.sh"}]}]}}\n',
    )
    rb.write("packages/web/package.json", '{"name": "web", "private": true}\n')


def _git_config_risky(rb: RepoBuilder) -> None:
    rb.git("config", "core.fsmonitor", "./.git/fsmon.sh")
    rb.git("config", "core.sshCommand", "ssh -o ProxyCommand=./.git/p.sh")


CASES: tuple[Case, ...] = (
    Case(
        "env-test-app",
        "test app with a .env that holds only harmless values",
        _env_test_app,
        focus=("env-committed", "secrets-tree", "secrets-history"),
        expect=(Expect("env-committed", "tests/test_apps/.env", L, GUESS),),
    ),
    Case(
        "env-real-token",
        ".env in the repo root with a value in a provider token format",
        _env_real_token,
        # secrets-history reports only what is no longer in the tree (otherwise it would be reported twice)
        focus=("env-committed", "secrets-tree", "secrets-history"),
        expect=(
            Expect("env-committed", ".env", H, CERTAIN),
            Expect("secrets-tree", ".env", H, CERTAIN, key="github-token:*"),
        ),
    ),
    Case(
        "docs-example-secret",
        "key in a guide (.rst) – a random string as an example, placeholder values next to it",
        _docs_example_secret,
        focus=("secrets-tree",),
        # #285: a generic secret in an example is a guess with LOW severity
        expect=(Expect("secrets-tree", "docs/config.rst", L, GUESS),),
        forbid=(Expect("secrets-tree", "docs/quickstart.rst"),),
    ),
    Case(
        "tfvars-placeholders",
        "terraform.tfvars with placeholder values in a sample deployment",
        _tfvars_placeholders,
        focus=("env-committed", "secrets-tree"),
        expect=(Expect("env-committed", "terraform/terraform.tfvars", L, GUESS),),
    ),
    Case(
        "obvious-fakes",
        "guide with made-up tokens (xxxx, YOURTOKENHERE) for Tailscale, Telegram, Hugging Face",
        _obvious_fakes,
        focus=("secrets-tree", "secrets-history"),
        # the scanner hides obviously fake values (they count only towards "hidden examples")
        forbid=(
            Expect("secrets-tree", "docs/setup.md", key="tailscale-key:*"),
            Expect("secrets-tree", "docs/setup.md", key="telegram-bot-token:*"),
            Expect("secrets-tree", "docs/setup.md", key="huggingface-token:*"),
        ),
    ),
    Case(
        "wireguard-template",
        "WireGuard template with PrivateKey = <your-private-key>",
        _wireguard_template,
        focus=("secrets-tree", "env-committed"),
    ),
    Case(
        "android-debug-keystore",
        "Android project with a committed debug.keystore (publicly known password)",
        _android_debug_keystore,
        focus=("env-committed", "secrets-tree"),
        # still in git, but only LOW: the password is public, it hides nothing
        expect=(Expect("env-committed", "android/app/debug.keystore", L, LIKELY),),
        forbid=(Expect("env-committed", "android/app/debug.keystore", H),),
    ),
    Case(
        "npm-library-no-lock",
        "published npm library (main, files, no private) without package-lock.json",
        _npm_library,
        focus=("deps-lockfile-missing",),
        expect=(Expect("deps-lockfile-missing", "package.json", L),),
    ),
    Case(
        "npm-app-no-lock",
        "private npm app (private: true, start) without a lockfile",
        _npm_app,
        focus=("deps-lockfile-missing",),
        expect=(Expect("deps-lockfile-missing", "package.json", M),),
    ),
    Case(
        "python-library-no-lock",
        "Python library without an entry point and without a lockfile",
        _python_library,
        focus=("deps-lockfile-missing",),
        expect=(Expect("deps-lockfile-missing", "pyproject.toml", L),),
    ),
    Case(
        "requirements-no-hashes",
        "example in examples/ with requirements.txt, versions pinned without hashes",
        _requirements_no_hashes,
        focus=("supply-chain",),
        expect=(Expect("supply-chain", "examples/celery/requirements.txt", L, kind="no-hashes"),),
    ),
    Case(
        "gradle-monorepo",
        "monorepo with Gradle and Maven wrappers in subfolders (gradlew, mvnw, wrapper .jar)",
        _gradle_monorepo,
        focus=("shell-risks", "supply-chain", "scan-incomplete", "committed-artifacts"),
        # wrappers in their place with *.properties next to them are an exception, another jar is not
        expect=(
            Expect("supply-chain", "tools/lib/helper.jar", M, kind="binary"),
            Expect("scan-incomplete", severity=M),
        ),
    ),
    Case(
        "make-indirect-tests",
        "CI runs `make ci`, the target runs pytest through a dependency",
        _make_indirect_tests,
        focus=("tests-not-in-ci",),
    ),
    Case(
        "npm-script-tests",
        "CI runs `npm run ci`, the script chains another script with vitest",
        _npm_script_tests,
        focus=("tests-not-in-ci",),
    ),
    Case(
        "tests-not-in-ci",
        "repo with tests, but CI runs only a linter",
        _tests_not_in_ci,
        focus=("tests-not-in-ci",),
        expect=(Expect("tests-not-in-ci", ".github/workflows/lint.yml", L),),
    ),
    Case(
        "home-paths",
        "guide with placeholder home folder paths and a test with a real name in the path",
        _home_paths,
        focus=("personal-data",),
        expect=(
            Expect("personal-data", "src/paths_test.rs", L, key="home:m***:src/paths_test.rs"),
            # two people with the same initial letter: each has their own finding and key
            Expect("personal-data", "src/walk_test.rs", L, key="home:k***:src/walk_test.rs"),
            Expect("personal-data", "src/walk_test.rs", L, key="home:k***#2:src/walk_test.rs"),
        ),
    ),
    Case(
        "shell-scripts",
        "helper scripts in ci/ – one without set -e, the other with set -euo pipefail",
        _shell_scripts,
        focus=("shell-risks",),
        expect=(Expect("shell-risks", "ci/utils.sh", L),),
    ),
    Case(
        "workflow-run-pr",
        "workflow_run that checks out PR code (head_sha) with repo permissions",
        _workflow_run_pr,
        focus=("ci-security",),
        expect=(
            Expect("ci-security", ".github/workflows/deploy-pr.yml", H, kind="pull_request_target"),
            Expect("ci-security", ".github/workflows/deploy-pr.yml", M, kind="persist-credentials"),
            Expect("ci-security", ".github/workflows/deploy-pr.yml", M, kind="permissions"),
        ),
    ),
    Case(
        "actions-pinning",
        "GitHub-owned action by tag, third-party action by tag and third-party action by SHA",
        _actions_pinning,
        focus=("ci-security",),
        expect=(
            Expect("ci-security", ".github/workflows/ci.yml", L, kind="unpinned"),
            Expect("ci-security", ".github/workflows/ci.yml", M, kind="unpinned"),
        ),
    ),
    Case(
        "gitlab-ci-vars",
        "GitLab CI: branch variable in [[ ]] and in an image tag, MR title quoted and unquoted",
        _gitlab_ci_vars,
        focus=("ci-security",),
        expect=(
            Expect(
                "ci-security",
                ".gitlab-ci.yml",
                M,
                kind="injection",
                key="inject:.gitlab-ci.yml:unquoted:CI_MERGE_REQUEST_TITLE",
            ),
        ),
        forbid=(
            Expect(
                "ci-security",
                key="inject:.gitlab-ci.yml:release:CI_COMMIT_BRANCH",
            ),
        ),
    ),
    Case(
        "git-config-benign",
        "local .git/config with an editor, a merge=ours driver and an LFS filter",
        _git_config_benign,
        focus=("git-config-risks", "gitmodules-gitattributes"),
        forbid=(
            Expect(
                "git-config-risks",
                key="command:core.editor",
            ),
            Expect(
                "git-config-risks",
                key="command:merge.ours.driver",
            ),
            Expect(
                "gitmodules-gitattributes",
                ".gitattributes",
                key="gitattributes:.gitattributes:merge:ours",
            ),
        ),
    ),
    Case(
        "dockerfiles",
        "two Dockerfiles: Go with distroless without a tag and without USER, Node with USER",
        _dockerfiles,
        focus=("docker-hygiene",),
        expect=(
            Expect("docker-hygiene", "src/api/Dockerfile", M, key="src/api/Dockerfile:user"),
            Expect(
                "docker-hygiene",
                "src/api/Dockerfile",
                M,
                key="src/api/Dockerfile:from:gcr.io/distroless/static",
            ),
            Expect(
                "docker-hygiene",
                "src/api/Dockerfile",
                L,
                key="src/api/Dockerfile:digest:golang:1.23",
            ),
            Expect(
                "docker-hygiene",
                "src/web/Dockerfile",
                L,
                key="src/web/Dockerfile:digest:node:22-alpine",
            ),
        ),
        forbid=(Expect("docker-hygiene", "src/web/Dockerfile", M),),
    ),
    Case(
        "rtl-translations",
        "Arabic translation with text direction marks in .po",
        _rtl_translations,
        focus=("trojan-source",),
    ),
    Case(
        "vscode-lookalike",
        "template in the foo.vscode/ folder (not VS Code settings)",
        _vscode_lookalike,
        focus=("autorun-files",),
        forbid=(
            Expect(
                "autorun-files",
                "templates/foo.vscode/tasks.json",
            ),
        ),
    ),
    Case(
        "devcontainer",
        "dev container with onCreateCommand",
        _devcontainer,
        focus=("autorun-files",),
        expect=(Expect("autorun-files", ".devcontainer/devcontainer.json", M),),
    ),
    Case(
        "python-exec-config",
        "loading configuration through exec(compile(...)) and eval of a constant",
        _python_exec_config,
        focus=("python-risks",),
        expect=(Expect("python-risks", "src/proj/config.py", M),),
    ),
    Case(
        "crlf-data",
        "data CSV with CRLF in a repo that otherwise uses LF",
        _crlf_data,
        focus=("line-endings",),
        expect=(Expect("line-endings", severity=L),),
    ),
    Case(
        "secret-removed-later",
        "key committed in an .env file and deleted later, only .example remains in the repo",
        _secret_removed_later,
        focus=("secrets-tree", "secrets-history", "env-committed"),
        expect=(Expect("secrets-history", "config/prod.env", H),),
    ),
    Case(
        "discord-bot",
        "bot with a Discord token directly in the code, without the word discord nearby",
        _discord_bot,
        focus=("secrets-tree", "secrets-history"),
        expect=(Expect("secrets-tree", "bot/main.py", H),),
    ),
    Case(
        "kubeconfig-yaml",
        "kubeconfig.yaml with a token in the deployment folder",
        _kubeconfig_yaml,
        focus=("env-committed", "secrets-tree"),
        expect=(
            Expect("secrets-tree", "deploy/kubeconfig.yaml", H),
            Expect(
                "env-committed",
                "deploy/kubeconfig.yaml",
                H,
            ),
        ),
    ),
    Case(
        "nested-agent-settings",
        "monorepo with .claude/settings.json in a package (hook at session start)",
        _nested_agent_settings,
        focus=("autorun-files",),
        expect=(
            Expect(
                "autorun-files",
                "packages/web/.claude/settings.json",
            ),
        ),
    ),
    Case(
        "git-config-risky",
        "local .git/config with core.fsmonitor and core.sshCommand that run a script from the repo",
        _git_config_risky,
        focus=("git-config-risks",),
        expect=(
            Expect("git-config-risks", severity=M, key="command:core.fsmonitor"),
            Expect("git-config-risks", severity=M, key="command:core.sshcommand"),
        ),
    ),
)


def build_case(root: Path, case: Case) -> RepoBuilder:
    rb = RepoBuilder.create(root / case.name)
    rb.write("README.md", f"# {case.name}\n")
    case.build(rb)
    rb.commit("init")
    return rb
