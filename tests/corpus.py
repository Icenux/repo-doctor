"""Korpus pro měření přesnosti kontrol (#256).

Každý případ je malé ukázkové repo postavené za běhu v `tmp_path` (bez sítě, nic
převzatého z cizích projektů). Modeluje jednu podobu, kterou jsme viděli ve skutečných
veřejných projektech, a výslovně říká, co se má najít (kontrola, závažnost, jistota)
a co ne. `tests/test_corpus.py` z toho počítá přesnost a úplnost a selže, když klesnou
pod zaznamenanou úroveň. Tajemství se skládají až za běhu (`tests/factory.py`).

Známé chyby kontrol jsou označené `defect="…"`: do skóre se nepočítají a test je vede
jako očekávané selhání, dokud je někdo neopraví (pak test řekne, že značku má smazat).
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
    """Popis nálezu; `None` znamená „na tomhle nezáleží“."""

    check: str
    path: str | None = None
    severity: Severity | None = None
    confidence: Confidence | None = None
    kind: str | None = None
    key: str | None = None
    # známá chyba kontroly: očekávání dnes neplatí, má vlastní issue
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
    """Jedno ukázkové repo.

    `focus` jsou kontroly, jejichž každý nález musí být popsaný v `expect` – cokoli
    navíc je planý nález. `forbid` jsou nálezy, které se objevit nesmějí (i mimo `focus`).
    """

    name: str
    shape: str
    build: Callable[[RepoBuilder], None]
    focus: tuple[str, ...]
    expect: tuple[Expect, ...] = ()
    forbid: tuple[Expect, ...] = ()


@dataclass
class Outcome:
    """Vyhodnocení jednoho případu (bez známých chyb)."""

    case: str
    true_pos: list[str] = field(default_factory=list)
    false_pos: list[str] = field(default_factory=list)
    false_neg: list[str] = field(default_factory=list)
    # známé chyby → zda dnes platí správné chování (= chyba je opravená);
    # `missing` jsou chybějící nálezy z `expect`, `extra` plané nálezy z `forbid`
    missing: dict[Expect, bool] = field(default_factory=dict)
    extra: dict[Expect, bool] = field(default_factory=dict)


def _key_matches(pattern: str, key: str) -> bool:
    """Klíč nálezu přesně, nebo podle začátku (`github-token:*` – za dvojtečkou je otisk)."""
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
    """Porovná nálezy s očekáváním.

    Každé očekávání spotřebuje nejvýš jeden nález (dvě stejná očekávání = dva nálezy),
    takže zdvojený nález v kontrole z `focus` se počítá jako planý.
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
        if exp.defect:  # známý planý nález se nepočítá
            out.extra[exp] = not hits
        else:
            out.false_pos.extend(f"{_describe(findings[i])} (zakázáno)" for i in hits)
    out.false_pos.extend(
        _describe(f)
        for i, f in enumerate(findings)
        if i not in consumed and f.check_id in case.focus
    )
    return out


@dataclass
class Summary:
    """Souhrn přes případy; „raw“ počítá i známé chyby (skutečný stav kontrol)."""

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
            f"{self.cases} rep: správně {self.tp}, planých {self.fp}, chybějících {self.fn}"
            f" → přesnost {self.precision:.2f}, úplnost {self.recall:.2f}; se známými chybami"
            f" ({self.known_fp} planých, {self.known_fn} chybějících) přesnost"
            f" {self.raw_precision:.2f}, úplnost {self.raw_recall:.2f}"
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


# ------------------------------------------------------------------ pomocníci
def _home(name: str) -> str:
    """Cesta do domovské složky skládaná za běhu (doslovná cesta do repa nepatří)."""
    return "/" + "home" + "/" + name + "/"


def _jar() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
        zf.writestr("org/example/Wrapper.class", b"\xca\xfe\xba\xbe" + bytes(range(64)))
    return buf.getvalue()


# skript o patnácti a více řádcích kódu bez `set -e` (kratší skripty se nehodnotí)
_BODY = "".join(f'step{i}() {{\n  echo "krok {i}: $1"\n}}\n' for i in range(6))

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


# ------------------------------------------------------------------ případy
def _env_test_app(rb: RepoBuilder) -> None:
    rb.write("tests/test_apps/.env", "FOO=env\nSPAM=1\n")
    rb.write("tests/test_apps/app.py", "import os\nFOO = os.environ['FOO']\n")


def _env_real_token(rb: RepoBuilder) -> None:
    rb.write(".env", f"GITHUB_TOKEN={fx.fake_github_token(101)}\nDEBUG=1\n")


def _docs_example_secret(rb: RepoBuilder) -> None:
    rb.write(
        "docs/config.rst",
        "Nastavení\n=========\n\n.. code-block:: python\n\n"
        f"    SECRET_KEY = '{fx.fake_generic_secret(102)}'\n",
    )
    rb.write(
        "docs/quickstart.rst",
        "Rychlý start\n============\n\n.. code-block:: python\n\n"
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
        "# Nastavení\n\n```sh\n"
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
    # jar mimo místo, kam ho generuje nástroj: výjimka pro wrapper na něj platit nesmí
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
        f"$ proj --config {_home('user')}projekty/proj.toml\n"
        f"$ proj --config {_home('username')}proj.toml\n"
        "$ proj --config /" + "Users/foo/proj.toml\n"
        "```\n",
    )
    rb.write(
        "src/paths_test.rs",
        f'#[test]\nfn abs() {{ assert!(matches("{_home("marta")}src/lib.rs")); }}\n',
    )
    # dva různí lidé se stejným počátečním písmenem v jednom souboru
    rb.write(
        "src/walk_test.rs",
        f'const A: &str = "{_home("karel")}src";\nconst B: &str = "{_home("klara")}src";\n',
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
        "          persist-credentials: false\n      - uses: nekdo/setup-tool@v2\n"
        f"      - uses: nekdo/other-tool@{CHECKOUT_SHA}\n",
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
        "testovací aplikace s .env, ve kterém jsou jen nevinné hodnoty",
        _env_test_app,
        focus=("env-committed", "secrets-tree", "secrets-history"),
        expect=(Expect("env-committed", "tests/test_apps/.env", L, GUESS),),
    ),
    Case(
        "env-real-token",
        ".env v kořeni repa s hodnotou ve formátu tokenu poskytovatele",
        _env_real_token,
        # secrets-history hlásí jen to, co už ve stromu není (jinak by byl nález dvakrát)
        focus=("env-committed", "secrets-tree", "secrets-history"),
        expect=(
            Expect("env-committed", ".env", H, CERTAIN),
            Expect("secrets-tree", ".env", H, CERTAIN, key="github-token:*"),
        ),
    ),
    Case(
        "docs-example-secret",
        "klíč v návodu (.rst) – náhodný řetězec jako ukázka a zástupné hodnoty vedle",
        _docs_example_secret,
        focus=("secrets-tree",),
        expect=(Expect("secrets-tree", "docs/config.rst", H, GUESS),),
        forbid=(Expect("secrets-tree", "docs/quickstart.rst"),),
    ),
    Case(
        "tfvars-placeholders",
        "terraform.tfvars se zástupnými hodnotami v ukázkovém nasazení",
        _tfvars_placeholders,
        focus=("env-committed", "secrets-tree"),
        expect=(Expect("env-committed", "terraform/terraform.tfvars", L, GUESS),),
    ),
    Case(
        "obvious-fakes",
        "návod s vymyšlenými tokeny (xxxx, YOURTOKENHERE) pro Tailscale, Telegram, Hugging Face",
        _obvious_fakes,
        focus=("secrets-tree", "secrets-history"),
        # zjevně falešné hodnoty skener skryje (počítají se jen do „skrytých ukázek“)
        forbid=(
            Expect("secrets-tree", "docs/setup.md", key="tailscale-key:*"),
            Expect("secrets-tree", "docs/setup.md", key="telegram-bot-token:*"),
            Expect("secrets-tree", "docs/setup.md", key="huggingface-token:*"),
        ),
    ),
    Case(
        "wireguard-template",
        "šablona WireGuard s PrivateKey = <your-private-key>",
        _wireguard_template,
        focus=("secrets-tree", "env-committed"),
    ),
    Case(
        "android-debug-keystore",
        "Android projekt s commitnutým debug.keystore (veřejně známé heslo)",
        _android_debug_keystore,
        focus=("env-committed", "secrets-tree"),
        forbid=(
            Expect(
                "env-committed",
                "android/app/debug.keystore",
                H,
                defect="ladicí keystore Androidu (známé heslo „android“) je HIGH jistý"
                " jako skutečný podpisový klíč",
            ),
        ),
    ),
    Case(
        "npm-library-no-lock",
        "publikovaná npm knihovna (main, files, bez private) bez package-lock.json",
        _npm_library,
        focus=("deps-lockfile-missing",),
        expect=(Expect("deps-lockfile-missing", "package.json", L),),
    ),
    Case(
        "npm-app-no-lock",
        "soukromá npm aplikace (private: true, start) bez lockfile",
        _npm_app,
        focus=("deps-lockfile-missing",),
        expect=(Expect("deps-lockfile-missing", "package.json", M),),
    ),
    Case(
        "python-library-no-lock",
        "Python knihovna bez spouštěcího bodu a bez lockfile",
        _python_library,
        focus=("deps-lockfile-missing",),
        expect=(Expect("deps-lockfile-missing", "pyproject.toml", L),),
    ),
    Case(
        "requirements-no-hashes",
        "ukázka v examples/ s requirements.txt, verze připnuté bez hashů",
        _requirements_no_hashes,
        focus=("supply-chain",),
        expect=(Expect("supply-chain", "examples/celery/requirements.txt", L, kind="no-hashes"),),
    ),
    Case(
        "gradle-monorepo",
        "monorepo s Gradle a Maven wrapperem v podsložkách (gradlew, mvnw, wrapper .jar)",
        _gradle_monorepo,
        focus=("shell-risks", "supply-chain", "scan-incomplete", "committed-artifacts"),
        # wrappery na svém místě s *.properties vedle jsou výjimka, jiný jar ne
        expect=(
            Expect("supply-chain", "tools/lib/helper.jar", M, kind="binary"),
            Expect("scan-incomplete", severity=M),
        ),
    ),
    Case(
        "make-indirect-tests",
        "CI spouští `make ci`, cíl přes závislost spouští pytest",
        _make_indirect_tests,
        focus=("tests-not-in-ci",),
    ),
    Case(
        "npm-script-tests",
        "CI spouští `npm run ci`, skript řetězí další skript s vitest",
        _npm_script_tests,
        focus=("tests-not-in-ci",),
    ),
    Case(
        "tests-not-in-ci",
        "repo s testy, CI ale spouští jen linter",
        _tests_not_in_ci,
        focus=("tests-not-in-ci",),
        expect=(Expect("tests-not-in-ci", ".github/workflows/lint.yml", L),),
    ),
    Case(
        "home-paths",
        "návod se zástupnými cestami do domovské složky a test se skutečným jménem v cestě",
        _home_paths,
        focus=("personal-data",),
        expect=(
            Expect("personal-data", "src/paths_test.rs", L, key="home:m***:src/paths_test.rs"),
            # dva lidé se stejným počátečním písmenem: každý má vlastní nález i klíč
            Expect("personal-data", "src/walk_test.rs", L, key="home:k***:src/walk_test.rs"),
            Expect("personal-data", "src/walk_test.rs", L, key="home:k***#2:src/walk_test.rs"),
        ),
    ),
    Case(
        "shell-scripts",
        "pomocné skripty v ci/ – jeden bez set -e, druhý s set -euo pipefail",
        _shell_scripts,
        focus=("shell-risks",),
        expect=(Expect("shell-risks", "ci/utils.sh", L),),
    ),
    Case(
        "workflow-run-pr",
        "workflow_run, který checkoutuje kód PR (head_sha) s právy repa",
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
        "akce vlastní GitHubu podle tagu, cizí akce podle tagu a cizí akce podle SHA",
        _actions_pinning,
        focus=("ci-security",),
        expect=(
            Expect("ci-security", ".github/workflows/ci.yml", L, kind="unpinned"),
            Expect("ci-security", ".github/workflows/ci.yml", M, kind="unpinned"),
        ),
    ),
    Case(
        "gitlab-ci-vars",
        "GitLab CI: proměnná větve v [[ ]] a v tagu obrazu, název MR v uvozovkách i bez nich",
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
                defect="proměnná uvnitř [[ ]] se nedělí na slova ani nerozbaluje,"
                " uvozovky tam nejsou potřeba",
            ),
        ),
    ),
    Case(
        "git-config-benign",
        "lokální .git/config s editorem, ovladačem merge=ours a filtrem LFS",
        _git_config_benign,
        focus=("git-config-risks", "gitmodules-gitattributes"),
        forbid=(
            Expect(
                "git-config-risks",
                key="command:core.editor",
                defect="běžný editor z PATH bez cesty a voleb (core.editor = vim) je MED"
                " jako příkaz podstrčený do konfigurace",
            ),
            Expect(
                "git-config-risks",
                key="command:merge.ours.driver",
                defect="ustálený ovladač merge=ours (driver = true) je MED jako cizí příkaz",
            ),
            Expect(
                "gitmodules-gitattributes",
                ".gitattributes",
                key="gitattributes:.gitattributes:merge:ours",
                defect="merge=ours s ovladačem `true` se hlásí jako vlastní ovladač,"
                " který git spustí",
            ),
        ),
    ),
    Case(
        "dockerfiles",
        "dva Dockerfile: Go s distroless bez tagu a bez USER, Node s USER",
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
        "překlad do arabštiny se značkami směru textu v .po",
        _rtl_translations,
        focus=("trojan-source",),
    ),
    Case(
        "vscode-lookalike",
        "šablona ve složce foo.vscode/ (není to nastavení VS Code)",
        _vscode_lookalike,
        focus=("autorun-files",),
        forbid=(
            Expect(
                "autorun-files",
                "templates/foo.vscode/tasks.json",
                defect="cesta se porovnává přes endswith('.vscode/tasks.json'),"
                " takže sedí i na složku foo.vscode/",
            ),
        ),
    ),
    Case(
        "devcontainer",
        "dev container s onCreateCommand",
        _devcontainer,
        focus=("autorun-files",),
        expect=(Expect("autorun-files", ".devcontainer/devcontainer.json", M),),
    ),
    Case(
        "python-exec-config",
        "načítání konfigurace přes exec(compile(...)) a eval konstanty",
        _python_exec_config,
        focus=("python-risks",),
        expect=(Expect("python-risks", "src/proj/config.py", M),),
    ),
    Case(
        "crlf-data",
        "datové CSV s CRLF ve zbytku repa s LF",
        _crlf_data,
        focus=("line-endings",),
        expect=(Expect("line-endings", severity=L),),
    ),
    Case(
        "secret-removed-later",
        "klíč commitnutý v .env souboru a později smazaný, v repu zůstal jen .example",
        _secret_removed_later,
        focus=("secrets-tree", "secrets-history", "env-committed"),
        expect=(Expect("secrets-history", "config/prod.env", H),),
    ),
    Case(
        "discord-bot",
        "bot s tokenem Discordu přímo v kódu, bez slova discord v okolí",
        _discord_bot,
        focus=("secrets-tree", "secrets-history"),
        expect=(Expect("secrets-tree", "bot/main.py", H),),
    ),
    Case(
        "kubeconfig-yaml",
        "kubeconfig.yaml s tokenem v adresáři nasazení",
        _kubeconfig_yaml,
        focus=("env-committed", "secrets-tree"),
        expect=(
            Expect("secrets-tree", "deploy/kubeconfig.yaml", H),
            Expect(
                "env-committed",
                "deploy/kubeconfig.yaml",
                H,
                defect="citlivé jméno se pozná jen jako `kubeconfig` / `*.kubeconfig`,"
                " ne `kubeconfig.yaml`",
            ),
        ),
    ),
    Case(
        "nested-agent-settings",
        "monorepo s .claude/settings.json v balíčku (hook při startu sezení)",
        _nested_agent_settings,
        focus=("autorun-files",),
        expect=(
            Expect(
                "autorun-files",
                "packages/web/.claude/settings.json",
                defect="nastavení agenta se hledá jen v kořeni repa; spuštěný v podsložce"
                " monorepa ho agent načte taky",
            ),
        ),
    ),
    Case(
        "git-config-risky",
        "lokální .git/config s core.fsmonitor a core.sshCommand, které spouští skript z repa",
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
