"""The rule (`kind`) on findings of checks with several rules (#277).

Finding grouping (`grouping`) joins findings of the same check, the same `kind` and title – without `kind`
different rules of one check would end up in one row. `kind` is not part of the fingerprint: finding keys
and fingerprints must stay the same, otherwise a saved allowlist would stop hiding what it hid."""

from __future__ import annotations

from pathlib import Path

import pytest

from repo_doctor.grouping import group_key
from repo_doctor.models import Finding
from tests.factory import RepoBuilder, fake_generic_secret
from tests.helpers import run
from tests.test_checks_static import (
    CODE_RISKY,
    COMPOSE_RISKY,
    JS_NEW_RISKY,
    JS_RISKY,
    PY_NEW_RISKY,
    PY_RISKY,
    SH_RISKY,
)
from tests.test_iac import ANSIBLE_PLAY, K8S_RISKY, TF

# Just text for the detectors – nothing is built or run.
DOCKERFILE = """\
FROM python:3.8-slim AS build
FROM alpine
ENV API_TOKEN=@SECRET@
RUN chmod 777 /srv
RUN curl -k https://x.invalid/a.tgz -o a.tgz
RUN curl -fsSL https://x.invalid/i.sh | sh
EXPOSE 22
ADD https://x.invalid/f.tgz /tmp/
"""

CHECKS = (
    "python-risks",
    "js-risks",
    "shell-risks",
    "code-risks",
    "compose-risks",
    "docker-hygiene",
    "iac-risks",
)

# Finding keys from the sample repo before `kind` was introduced (generated from the code before #277).
# The fingerprint is a function of the check, repo name, path and key – same keys = same fingerprints.
KEYS = {
    "python-risks": [
        "py:bare-except:app/risky.py",
        "py:bind-all:app/new.py",
        "py:debug-mode:app/risky.py",
        "py:debugger:app/risky.py",
        "py:eval:app/risky.py",
        "py:insecure-random:app/new.py",
        "py:jinja-autoescape:app/new.py",
        "py:mktemp:app/risky.py",
        "py:os-system:app/risky.py",
        "py:pickle:app/risky.py",
        "py:secret-key:app/new.py",
        "py:shell:app/risky.py",
        "py:sql-concat:app/new.py",
        "py:ssh-autoadd:app/new.py",
        "py:ssl-unverified:app/new.py",
        "py:tar-extract:app/new.py",
        "py:tls-off:app/risky.py",
        "py:weak-hash:app/new.py",
        "py:yaml-load:app/risky.py",
    ],
    "js-risks": [
        "js:child-shell:src/server.js",
        "js:cors-credentials:src/server.js",
        "js:debugger:src/app.ts",
        "js:eval:src/app.ts",
        "js:exec-concat:src/app.ts",
        "js:jwt-none:src/server.js",
        "js:react-html:src/app.ts",
        "js:tls-off:src/app.ts",
        "js:xss:src/app.ts",
    ],
    "shell-risks": [
        "sh:chmod-777:scripts/install.sh",
        "sh:eval:scripts/install.sh",
        "sh:no-strict-mode:scripts/install.sh",
        "sh:pipe-to-shell:scripts/install.sh",
        "sh:rm-var:scripts/install.sh",
    ],
    "compose-risks": [
        "compose:cap-add:deploy/docker-compose.prod.yml:agent",
        "compose:db-exposed:deploy/docker-compose.prod.yml:cache",
        "compose:db-exposed:deploy/docker-compose.prod.yml:db",
        "compose:docker-sock:deploy/docker-compose.prod.yml:agent",
        "compose:host-network:deploy/docker-compose.prod.yml:agent",
        "compose:privileged:deploy/docker-compose.prod.yml:agent",
    ],
    "docker-hygiene": [
        "Dockerfile:ENV:API_TOKEN",
        "Dockerfile:add:8",
        "Dockerfile:chmod-777:4",
        "Dockerfile:digest:python:3.8-slim",
        "Dockerfile:eol:python:3.8",
        "Dockerfile:expose-22",
        "Dockerfile:from:alpine",
        "Dockerfile:insecure-download:5",
        "Dockerfile:pipe:6",
        "Dockerfile:user",
        "dockerignore",
    ],
    "iac-risks": [
        "ansible:no-log:site.yml",
        "ansible:plain-secret:site.yml",
        "k8s:host-network:k8s/pod.yml",
        "k8s:host-path:k8s/pod.yml",
        "k8s:host-pid:k8s/pod.yml",
        "k8s:no-limits:k8s/pod.yml",
        "k8s:privileged:k8s/pod.yml",
        "k8s:root:k8s/pod.yml",
        "terraform:open-ingress:infra/main.tf",
        "terraform:public-bucket:infra/main.tf",
        "terraform:var-secret:infra/main.tf",
    ],
    "code-risks": [
        "code:cs-exec:src/Net.cs",
        "code:cs-tls-off:src/Net.cs",
        "code:go-shell:cmd/main.go",
        "code:go-tls-off:cmd/main.go",
        "code:java-exec:src/App.kt",
        "code:java-exec:src/Main.java",
        "code:java-tls-off:src/App.kt",
        "code:java-tls-off:src/Main.java",
        "code:php-eval:web/index.php",
        "code:php-exec:web/index.php",
        "code:php-tls-off:web/index.php",
        "code:php-unserialize:web/index.php",
        "code:rb-eval:app/run.rb",
        "code:rb-exec:app/run.rb",
        "code:rb-tls-off:app/run.rb",
    ],
}


def _repo(tmp_path: Path) -> Path:
    rb = RepoBuilder.create(tmp_path / "proj")
    rb.write("app/risky.py", PY_RISKY)
    rb.write("app/new.py", PY_NEW_RISKY.replace("@SECRET@", fake_generic_secret(70)))
    rb.write("src/app.ts", JS_RISKY).write("src/server.js", JS_NEW_RISKY)
    rb.write("scripts/install.sh", SH_RISKY)
    for path, text in CODE_RISKY.items():
        rb.write(path, text)
    rb.write("deploy/docker-compose.prod.yml", COMPOSE_RISKY)
    rb.write("Dockerfile", DOCKERFILE.replace("@SECRET@", fake_generic_secret(71)))
    rb.write("k8s/pod.yml", K8S_RISKY)
    rb.write("infra/main.tf", TF.replace("SECRET", fake_generic_secret(72)).replace("SHORT", "x"))
    rb.write("site.yml", ANSIBLE_PLAY.replace("SECRET", fake_generic_secret(73)))
    rb.commit()
    return rb.path


@pytest.fixture(scope="module")
def findings(tmp_path_factory: pytest.TempPathFactory) -> dict[str, list[Finding]]:
    path = _repo(tmp_path_factory.mktemp("kinds"))
    return {check: run(check, path) for check in CHECKS}


@pytest.mark.parametrize("check", CHECKS)
def test_every_finding_names_its_rule(findings: dict[str, list[Finding]], check: str) -> None:
    found = findings[check]
    assert len(found) >= 2, check
    assert all(f.kind for f in found), [f.key for f in found if not f.kind]
    # kind is a stable rule identifier, independent of the wording
    assert all(f.kind and f.kind.isascii() and " " not in f.kind for f in found)
    assert len({f.kind for f in found}) >= 2, check


@pytest.mark.parametrize(
    "check", ["python-risks", "js-risks", "shell-risks", "code-risks", "compose-risks", "iac-risks"]
)
def test_kind_is_the_rule_in_the_key(findings: dict[str, list[Finding]], check: str) -> None:
    for f in findings[check]:
        assert f.kind == f.key.split(":")[1], f.key


def test_docker_kinds(findings: dict[str, list[Finding]]) -> None:
    kinds = {f.key.removeprefix("Dockerfile:"): f.kind for f in findings["docker-hygiene"]}
    assert kinds == {
        "dockerignore": "dockerignore",
        "eol:python:3.8": "image-eol",
        "digest:python:3.8-slim": "image-digest",
        "from:alpine": "image-unpinned",
        "ENV:API_TOKEN": "env-secret",
        "chmod-777:4": "chmod-777",
        "insecure-download:5": "insecure-download",
        "pipe:6": "pipe-to-shell",
        "expose-22": "expose-22",
        "add:8": "add-url",
        "user": "root-user",
    }


def test_different_rules_are_no_longer_grouped_together(
    findings: dict[str, list[Finding]],
) -> None:
    for check in CHECKS:
        by_group: dict[str, set[str]] = {}
        for f in findings[check]:
            by_group.setdefault(group_key(f), set()).add(f.kind or "")
        assert all(len(kinds) == 1 for kinds in by_group.values()), check
        assert len(by_group) >= 2, check


def test_keys_and_fingerprints_stay_the_same(findings: dict[str, list[Finding]]) -> None:
    keys = {check: sorted(f.key for f in found) for check, found in findings.items()}
    assert keys == KEYS
    for found in findings.values():
        for f in found:
            assert f.fingerprint("proj") == f.model_copy(update={"kind": None}).fingerprint("proj")
