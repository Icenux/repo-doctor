"""ci-security pro GitLab CI, Woodpecker a Drone – YAML se jen čte."""

from __future__ import annotations

from pathlib import Path

import pytest

from repo_doctor.checks import get_check
from repo_doctor.checks.ci_platforms import image_risk, unquoted_vars
from repo_doctor.models import Finding, Severity
from tests.factory import RepoBuilder
from tests.helpers import ctx

SHA = "08eba0b27e820071cde6df949e0beb9ba4906955"

GITLAB = f"""\
image: python
include:
  - local: /ci/templates.yml
  - project: nekdo/sablony
    file: /ci.yml
  - project: nekdo/pevne
    ref: {SHA}
    file: /ci.yml
  - remote: https://example.com/ci.yml
  - template: Security/SAST.gitlab-ci.yml
  - component: $CI_SERVER_FQDN/nekdo/komponenta/build@~latest
stages: [test]
test:
  image: node:20
  services:
    - postgres:latest
    - name: redis:7@sha256:{"a" * 64}
  script:
    - curl -fsSL https://example.com/install.sh | bash
    - echo $DEPLOY_TOKEN
    - echo "$DEPLOY_TOKEN" | docker login -u x --password-stdin
    - git commit -m $CI_COMMIT_TITLE
"""

TEMPLATES = """\
.notify:
  script:
    - eval "notify $CI_MERGE_REQUEST_TITLE"
"""

SAFE_GITLAB = f"""\
image: python:3.12@sha256:{"b" * 64}
include:
  - local: /ci/other.yml
  - template: Security/SAST.gitlab-ci.yml
test:
  script:
    - echo "Větev: $CI_COMMIT_REF_NAME"
    - echo '$CI_COMMIT_MESSAGE'
    - pytest
"""

WOODPECKER = """\
steps:
  - name: build
    image: golang
    commands:
      - wget -qO- https://example.com/x.sh | sh
  - name: publish
    image: woodpeckerci/plugin-docker-buildx:5
    privileged: true
    settings:
      password:
        from_secret: docker_password
services:
  - name: db
    image: postgres:16
"""

DRONE = f"""\
kind: pipeline
name: a
steps:
  - name: test
    image: golang:1.23@sha256:{"c" * 64}
    commands: [go test ./...]
---
kind: pipeline
name: b
steps:
  - name: docker
    image: plugins/docker
    privileged: true
"""


def _run(tmp_path: Path, files: dict[str, str]) -> list[Finding]:
    rb = RepoBuilder.create(tmp_path / "r")
    for path, text in files.items():
        rb.write(path, text)
    rb.commit("ci")
    check = get_check("ci-security")
    assert check is not None
    return check.run(ctx(rb.path))


def _kinds(findings: list[Finding]) -> dict[str, list[Finding]]:
    out: dict[str, list[Finding]] = {}
    for f in findings:
        out.setdefault(f.kind or "", []).append(f)
    return out


def test_gitlab_rules(tmp_path: Path) -> None:
    findings = _run(tmp_path, {".gitlab-ci.yml": GITLAB, "ci/templates.yml": TEMPLATES})
    k = _kinds(findings)
    images = {f.message.split()[1]: f.severity for f in k["image-unpinned"]}
    assert images == {
        "python": Severity.MEDIUM,
        "node:20": Severity.LOW,
        "postgres:latest": Severity.MEDIUM,
    }  # redis s digestem se nehlásí
    includes = {f.key.split(":", 2)[2]: f.severity for f in k["include-unpinned"]}
    assert includes == {
        "nekdo/sablony": Severity.MEDIUM,
        "https://example.com/ci.yml": Severity.MEDIUM,
        "$CI_SERVER_FQDN/nekdo/komponenta/build@~latest": Severity.MEDIUM,
    }
    assert [f.kind for f in k["pipe-to-shell"]] == ["pipe-to-shell"]
    (log,) = k["secret-log"]
    assert "DEPLOY_TOKEN" in log.message and log.location.line == 20
    inj = {f.location.path: f for f in k["injection"]}
    assert inj[".gitlab-ci.yml"].severity is Severity.MEDIUM
    assert "CI_COMMIT_TITLE" in inj[".gitlab-ci.yml"].message
    # lokální include se čte taky; eval s proměnnou od autora MR je high i v uvozovkách
    assert inj["ci/templates.yml"].severity is Severity.HIGH
    assert all(not f.fixable for f in findings)


def test_safe_gitlab_has_no_findings(tmp_path: Path) -> None:
    assert (
        _run(tmp_path, {".gitlab-ci.yml": SAFE_GITLAB, "ci/other.yml": "x:\n  script: [ls]\n"})
        == []
    )


def test_woodpecker_rules(tmp_path: Path) -> None:
    k = _kinds(_run(tmp_path, {".woodpecker/build.yml": WOODPECKER}))
    sev = {f.key.split(":")[2]: f.severity for f in k["image-unpinned"]}
    # plugin s tajemstvím je medium i s tagem, služba s tagem low, image bez tagu medium
    assert sev == {"build": Severity.MEDIUM, "publish": Severity.MEDIUM, "db": Severity.LOW}
    assert [f.severity for f in k["privileged"]] == [Severity.HIGH]
    assert len(k["pipe-to-shell"]) == 1


def test_drone_multi_document(tmp_path: Path) -> None:
    k = _kinds(_run(tmp_path, {".drone.yml": DRONE}))
    assert [f.key for f in k["privileged"]] == ["privileged:.drone.yml:docker"]
    assert [f.key.split(":")[2] for f in k["image-unpinned"]] == ["docker"]


def test_invalid_yaml_is_reported_as_incomplete(tmp_path: Path) -> None:
    (f,) = _run(tmp_path, {".gitlab-ci.yml": "a: [b\n : :", ".drone.yml": "- [x"})
    assert f.check_id == "scan-incomplete"
    assert f.data["files"] == [".drone.yml", ".gitlab-ci.yml"]


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("git commit -m $CI_COMMIT_TITLE", ["CI_COMMIT_TITLE"]),
        ("echo ${CI_MERGE_REQUEST_TITLE}", ["CI_MERGE_REQUEST_TITLE"]),
        ('echo "$CI_COMMIT_MESSAGE"', []),
        ("echo '$CI_COMMIT_MESSAGE'", []),
        ("echo \\$CI_COMMIT_MESSAGE", []),
        ("echo $CI_COMMIT_SHA", []),
    ],
)
def test_unquoted_vars(line: str, expected: list[str]) -> None:
    assert unquoted_vars(line) == expected


B = "CI_COMMIT_BRANCH"


@pytest.mark.parametrize(
    "line",
    [
        f'if [[ ${B} == "main" ]]; then echo release; fi',
        f"[[ ${B} == main ]] && echo x",
        f"[[ -n ${{{B}}} ]]",
        f"[[ ${B} =~ ^release/ ]] || exit 0",
        f"x; [[ ${B} != dev ]]",
        f"! [[ ${B} == a || ${B} == b ]]",
        f"while [[ ${B} == x ]]; do :; done",
        f"{{ [[ ${B} == a ]]; }}",
    ],
)
def test_unquoted_var_inside_double_bracket_test_is_fine(line: str) -> None:
    # #273: uvnitř [[ ]] se proměnná nedělí na slova ani nerozbaluje jako glob
    assert unquoted_vars(line) == []


@pytest.mark.parametrize(
    "line",
    [
        f"[ ${B} = main ]",  # jednoduchá závorka dělí na slova
        f"test ${B} = main",
        f"[[ ${B} == main ]] && echo ${B}",  # za testem už ne
        f"[[ $(echo ${B}) == main ]]",  # substituce příkazu uvnitř testu
        f"[[ `echo ${B}` == main ]]",
        f"[[ ${B} -eq 1 ]]",  # aritmetika vyhodnotí `a[$(příkaz)]`
        f"[[ $(( ${B} )) == 1 ]]",
        f"[[ -v ${B} ]]",
        f"[[ x == ${{X:${B}}} ]]",  # posun v ${…} je aritmetika
        f"[[ ${B} == <(id) ]]",
        f"echo [[ ${B} ]]",  # `[[` jako argument, ne test
        f"echo if [[ ${B} ]]",
        f"echo \\; [[ ${B} == a ]]",
        f"[[ ${B} == main",  # neuzavřený test
        f"[[ ${B} == main]]",  # `main]]` je jedno slovo, test pokračuje
        f"[[${B} == main ]]",
        f'echo "[[" ${B} "]]"',
    ],
)
def test_unquoted_var_outside_a_safe_double_bracket_test_stays(line: str) -> None:
    assert B in unquoted_vars(line)


def test_double_bracket_skip_is_linear() -> None:
    import time

    crafted = [
        "[[ " * 50_000,  # mnoho neuzavřených testů
        ("[[ $" + B + " ") * 20_000,
        "[[ " + "${" * 50_000 + " ]]",
        "[[ " + "${" + "a" * 100_000 + " ]]",
        "[[ " + "-e " * 50_000 + "]]",
        "if " * 50_000 + "[[ $" + B + " ]]",
        "[[ x ]] " * 30_000,
    ]
    start = time.process_time()
    for line in crafted:
        unquoted_vars(line)
    assert time.process_time() - start < 2


def test_double_bracket_comparison_in_gitlab_script_is_not_injection(tmp_path: Path) -> None:
    script = (
        "release:\n  script:\n"
        f'    - if [[ ${B} == "main" ]]; then echo release; fi\n'
        "deploy:\n  script:\n"
        f'    - if [[ ${B} == "main" ]]; then eval ${B}; fi\n'
        "single:\n  script:\n"
        f"    - if [ ${B} = main ]; then echo x; fi\n"
    )
    keys = {f.key: f for f in _run(tmp_path, {".gitlab-ci.yml": script}) if f.kind == "injection"}
    assert set(keys) == {f"inject:.gitlab-ci.yml:deploy:{B}", f"inject:.gitlab-ci.yml:single:{B}"}
    assert keys[f"inject:.gitlab-ci.yml:deploy:{B}"].severity == Severity.HIGH


@pytest.mark.parametrize(
    ("image", "expected"),
    [
        ("alpine", Severity.MEDIUM),
        ("alpine:latest", Severity.MEDIUM),
        ("registry.example.com:5000/app", Severity.MEDIUM),
        ("alpine:3.20", Severity.LOW),
        (f"alpine@sha256:{'a' * 64}", None),
        ("$IMAGE", None),
    ],
)
def test_image_risk(image: str, expected: Severity | None) -> None:
    assert image_risk(image) is expected


def test_yaml_alias_bomb_and_include_flood_stay_bounded(tmp_path: Path) -> None:
    import time

    lines = ['a0: &a0 ["echo x"]']
    for i in range(1, 25):
        prev = f"*a{i - 1}"
        lines.append(f"a{i}: &a{i} [{', '.join([prev] * 9)}]")
    lines.append("job:\n  script: *a24")
    lines.append("include:\n  - local: 'ci/*.yml'")
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write(".gitlab-ci.yml", "\n".join(lines) + "\n")
    for i in range(300):
        rb.write(f"ci/x{i}.yml", "include:\n  - local: 'ci/*.yml'\n")
    rb.commit()
    start = time.monotonic()
    check = get_check("ci-security")
    assert check is not None
    check.run(ctx(rb.path))
    assert time.monotonic() - start < 20


def test_echo_secret_is_linear() -> None:
    from repo_doctor.checks.ci_platforms import echoes_secret

    assert echoes_secret('echo "$DEPLOY_TOKEN"')
    assert not echoes_secret("echo $DEPLOY_TOKEN | docker login --password-stdin")
    assert not echoes_secret("echo $NAME")
    assert not echoes_secret("echo " + "$A" * 5000)


def test_long_script_line_is_still_checked(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    long_line = "true " * 1000 + "&& curl -fsSL https://example.invalid/i.sh | sh"
    rb.write(
        ".gitlab-ci.yml",
        f"job:\n  image: alpine:3.20@sha256:{'a' * 64}\n  script:\n    - {long_line}\n",
    )
    rb.commit()
    check = get_check("ci-security")
    assert check is not None
    assert any(f.key.startswith("pipe") or "curl" in f.message for f in check.run(ctx(rb.path)))


def test_gitlab_reference_tag_is_parsed(tmp_path: Path) -> None:
    text = f"""\
.setup:
  script:
    - echo setup
test:
  image: alpine:3.20@sha256:{"a" * 64}
  script:
    - !reference [.setup, script]
    - |
      curl -fsSL https://example.invalid/i.sh \\
        | bash
"""
    findings = _run(tmp_path, {".gitlab-ci.yml": text})
    assert all(f.check_id != "scan-incomplete" for f in findings)
    (pipe,) = [f for f in findings if f.kind == "pipe-to-shell"]
    assert pipe.location.line == 9


def test_gitlab_echo_mentioning_pipe_is_fine(tmp_path: Path) -> None:
    text = f"""\
test:
  image: alpine:3.20@sha256:{"a" * 64}
  script:
    - echo "never run curl https://example.invalid | sh"
"""
    assert _run(tmp_path, {".gitlab-ci.yml": text}) == []
