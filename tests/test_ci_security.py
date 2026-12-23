"""The ci-security check: workflows are only read; actions are pinned via SHAs from the API."""

from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest
import respx

from repo_doctor.checks import get_check
from repo_doctor.checks.ci_security import parse_uses, pin_actions
from repo_doctor.config import CIConfig, Config, RootConfig
from repo_doctor.fixes import apply, plan
from repo_doctor.forges.urls import SshConfig
from repo_doctor.gitwrap import Git
from repo_doctor.models import Finding
from repo_doctor.scanner import NetServices, Scanner, ScanOptions
from tests.factory import RepoBuilder, git
from tests.helpers import ctx
from tests.timing import cpu_budget

SHA = "08eba0b27e820071cde6df949e0beb9ba4906955"

SAFE = f"""\
name: ci
on: [push, pull_request]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{SHA} # v4
      - uses: ./.github/actions/local
      - env:
          TITLE: ${{{{ github.event.pull_request.title }}}}
        run: echo "$TITLE"
"""

RISKY = """\
name: risky
on:
  pull_request_target:
    types: [opened]
jobs:
  build:
    runs-on: [self-hosted, linux]
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: "tj-actions/changed-files@v45"
      - run: |
          echo "PR: ${{ github.event.pull_request.title }}"
      - run: echo ${{ secrets.DEPLOY_KEY }}
      - env:
          TOKEN: ${{ secrets.NPM_TOKEN }}
        run: |
          set -x
          npm publish
"""

WRITE_ALL = """\
on: push
permissions: write-all
jobs:
  x:
    runs-on: ubuntu-latest
    steps:
      - uses: me/my-action@main
      - uses: https://code.forgejo.org/actions/setup-node@v4
"""


def _repo(tmp_path: Path, files: dict[str, str]) -> RepoBuilder:
    rb = RepoBuilder.create(tmp_path / "r")
    for path, text in files.items():
        rb.write(path, text)
    rb.commit("ci")
    return rb


def _run(path: Path, **kw: object) -> list[Finding]:
    check = get_check("ci-security")
    assert check is not None
    return check.run(ctx(path, **kw))  # type: ignore[arg-type]


def test_safe_workflow_has_no_findings(tmp_path: Path) -> None:
    rb = _repo(tmp_path, {".github/workflows/ci.yml": SAFE})
    assert _run(rb.path, visibility="public") == []


def test_risky_workflow(tmp_path: Path) -> None:
    rb = _repo(tmp_path, {".github/workflows/risky.yml": RISKY})
    before = rb.snapshot()
    findings = _run(rb.path, visibility="public")
    kinds = {(f.kind, f.severity.value) for f in findings}
    assert ("unpinned", "low") in kinds  # actions/checkout@v4 – first party, tag (#254)
    assert ("unpinned", "high") in kinds  # tj-actions with secrets in the workflow
    assert ("pull_request_target", "high") in kinds
    assert ("injection", "high") in kinds
    assert ("secret-log", "medium") in kinds
    assert ("permissions", "medium") in kinds  # foreign PR without permissions
    assert ("self-hosted", "high") in kinds
    secret_logs = [f for f in findings if f.kind == "secret-log"]
    assert len(secret_logs) == 2  # echo and set -x
    inj = next(f for f in findings if f.kind == "injection")
    assert inj.location.line == 14
    assert all(not f.fixable for f in findings)  # without SHAs from the API nothing is pinned
    assert rb.snapshot() == before


GRADED = """\
on: push
permissions:
  contents: read
jobs:
  b:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: github/codeql-action/init@v3.28.0
      - uses: actions/setup-node@main
      - uses: someone/action@v2
      - uses: someone/toolchain@master
      - uses: someone/rc@v2.0.0-rc.1
      - uses: someone/short@1a2b3c4
      - uses: someone/steady@stable
  call:
    uses: someone/proj/.github/workflows/ci.yml@main
"""


def test_unpinned_graded_by_owner_and_ref(tmp_path: Path) -> None:
    """#254: GitHub actions on a tag LOW, on a branch MED; third party without secrets MED even on
    a branch (HIGH only with secrets). Branches come before tags in the findings."""
    rb = _repo(tmp_path, {".github/workflows/g.yml": GRADED})
    unpinned = [f for f in _run(rb.path) if f.kind == "unpinned"]
    found = {f.data["action"]: f for f in unpinned}
    assert {a: f.severity.value for a, f in found.items()} == {
        "actions/checkout@v4": "low",
        "github/codeql-action/init@v3.28.0": "low",
        "actions/setup-node@main": "medium",
        "someone/action@v2": "medium",
        "someone/toolchain@master": "medium",
        "someone/rc@v2.0.0-rc.1": "medium",
        "someone/short@1a2b3c4": "medium",
        "someone/steady@stable": "medium",
        "someone/proj/.github/workflows/ci.yml@main": "medium",
    }
    kinds = [f.data["ref_type"] for f in unpinned]
    assert kinds == sorted(kinds)  # "branch" < "version": branches first
    assert [f.data["action"] for f in unpinned][:3] == [
        "actions/setup-node@main",
        "someone/toolchain@master",
        "someone/steady@stable",
    ]
    branch = found["someone/toolchain@master"]
    assert "master is a branch" in branch.message
    assert branch.data["owner"] == "third-party" and branch.data["ref_type"] == "branch"
    assert found["actions/checkout@v4"].data == {
        "action": "actions/checkout@v4",
        "sha": "",
        "owner": "first-party",
        "ref_type": "version",
    }
    assert "is a branch" not in found["someone/action@v2"].message


def test_unpinned_secrets_still_high_and_keys_stable(tmp_path: Path) -> None:
    """Secrets still raise a third-party action to HIGH; the key (allowlist fingerprint) is the same
    as before the grading (#254), so earlier exceptions still apply."""
    text = GRADED.replace("permissions:", "env:\n  T: ${{ secrets.DEPLOY }}\npermissions:")
    rb = _repo(tmp_path, {".github/workflows/g.yml": text})
    found = {f.data["action"]: f for f in _run(rb.path) if f.kind == "unpinned"}
    assert found["someone/action@v2"].severity.value == "high"
    assert "uses secrets" in found["someone/action@v2"].message
    assert found["actions/checkout@v4"].severity.value == "low"  # first party even with secrets
    both = found["someone/toolchain@master"]
    assert both.severity.value == "high"  # third-party branch with secrets
    assert "is a branch" in both.message and "uses secrets" in both.message
    assert found["actions/setup-node@main"].severity.value == "medium"  # first party, branch
    assert found["someone/action@v2"].key == "unpinned:.github/workflows/g.yml:someone/action@v2"
    assert found["actions/checkout@v4"].fingerprint("r") == Finding(
        check_id="ci-security",
        title="x",
        message="different text",
        severity="medium",
        category="security",
        location={"path": ".github/workflows/g.yml"},
        key="unpinned:.github/workflows/g.yml:actions/checkout@v4",
    ).fingerprint("r")


def test_graded_unpinned_all_fixable(tmp_path: Path) -> None:
    """The fix (pinning to a SHA) works for all grades – tag, branch and first party."""
    rb = _repo(tmp_path, {".github/workflows/g.yml": GRADED})
    shas = {
        "actions/checkout@v4": SHA,
        "someone/toolchain@master": SHA,
        "someone/action@v2": SHA,
    }
    c = ctx(rb.path, action_shas=shas)
    check = get_check("ci-security")
    assert check is not None
    findings = [f for f in check.run(c) if f.kind == "unpinned"]
    assert {f.data["action"] for f in findings if f.fixable} == set(shas)
    patch = check.fix(c, findings)
    assert patch is not None
    new = patch.changes[0].content or ""
    assert f"actions/checkout@{SHA} # v4" in new
    assert f"someone/toolchain@{SHA} # master" in new
    assert f"someone/action@{SHA} # v2" in new


def test_private_repo_self_hosted_not_reported(tmp_path: Path) -> None:
    rb = _repo(tmp_path, {".github/workflows/risky.yml": RISKY})
    assert "self-hosted" not in {f.kind for f in _run(rb.path, visibility="private")}


def test_write_all_trusted_owner_and_forgejo_url(tmp_path: Path) -> None:
    rb = _repo(tmp_path, {".forgejo/workflows/x.yaml": WRITE_ALL})
    cfg = Config(ci=CIConfig(trusted_action_owners=["me"]))
    findings = _run(rb.path, config=cfg)
    assert {f.kind for f in findings} == {"permissions", "unpinned"}
    unpinned = [f for f in findings if f.kind == "unpinned"]
    assert [f.data["action"] for f in unpinned] == [
        "https://code.forgejo.org/actions/setup-node@v4"
    ]
    without_trust = _run(rb.path)
    assert len([f for f in without_trust if f.kind == "unpinned"]) == 2


def test_invalid_yaml_is_reported_as_incomplete(tmp_path: Path) -> None:
    rb = _repo(tmp_path, {".github/workflows/bad.yml": "on: [push\n  : ::"})
    (f,) = _run(rb.path)
    assert f.check_id == "scan-incomplete" and f.key == "ci-security:unparsable"


@pytest.mark.parametrize(
    ("uses", "expected"),
    [
        ("actions/checkout@v4", ("actions/checkout", "v4")),
        ("github/codeql-action/init@v3", ("github/codeql-action", "v3")),
        ("'docker/build-push-action@v6'", ("docker/build-push-action", "v6")),
        ("https://code.forgejo.org/actions/checkout@v4", ("actions/checkout", "v4")),
        ("./local", None),
        ("docker://alpine:3", None),
        ("nobranch", None),
    ],
)
def test_parse_uses(uses: str, expected: tuple[str, str] | None) -> None:
    assert parse_uses(uses) == expected


def test_pin_actions_keeps_format() -> None:
    text = (
        "    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "      - uses: 'tj-actions/changed-files@v45'  # comment\n"
        "        with: {fetch-depth: 0}\n"
        "      - uses: actions/checkout@v4.1.0\n"
    )
    new = pin_actions(text, {"actions/checkout@v4": SHA, "tj-actions/changed-files@v45": "a" * 40})
    assert f"      - uses: actions/checkout@{SHA} # v4\n" in new
    assert f"      - uses: 'tj-actions/changed-files@{'a' * 40}' # v45 – comment\n" in new
    assert "      - uses: actions/checkout@v4.1.0\n" in new  # a different tag does not change


@respx.mock
async def test_scan_resolves_sha_and_fix_pins_in_fix_branch(tmp_path: Path) -> None:
    rb = _repo(tmp_path, {".github/workflows/risky.yml": RISKY})
    rb.remote("origin", "https://github.com/me/project.git")
    respx.get("https://api.github.com/repos/actions/checkout/commits/v4").respond(json={"sha": SHA})
    respx.get("https://api.github.com/repos/tj-actions/changed-files/commits/v45").respond(404)
    respx.get("https://api.github.com/repos/me/project").respond(
        json={"full_name": "me/project", "private": False, "default_branch": "main"}
    )
    cfg = Config(roots=[RootConfig(path=str(rb.path))])
    net = NetServices.create(cfg)
    try:
        result = await Scanner(
            cfg,
            ScanOptions(only=["ci-security"], use_forges=False),
            net=net,
            ssh_config=SshConfig(),
        ).run()
    finally:
        await net.aclose()
    findings = result.repos[0].findings
    pinned = [f for f in findings if f.kind == "unpinned" and f.fixable]
    assert [f.data["action"] for f in pinned] == ["actions/checkout@v4"]
    before = rb.snapshot()
    c = ctx(rb.path)
    patches = plan(c, findings)
    assert len(patches) == 1
    assert patches[0].notes == []  # all fixable findings pinned – no "fix by hand" (#199)
    diff = patches[0].diff()
    assert f"+      - uses: actions/checkout@{SHA} # v4" in diff
    assert '"tj-actions/changed-files@v45"' in diff  # an unresolved SHA stays (context only)
    assert rb.snapshot() == before  # the plan changed nothing
    res = apply(Git(rb.path), patches, today=date(2026, 10, 13))
    assert res.branch == "repo-doctor/fixes-2026-10-13"
    pinned_text = git(rb.path, "show", f"{res.branch}:.github/workflows/risky.yml")
    assert f"actions/checkout@{SHA} # v4" in pinned_text
    assert (rb.path / ".github/workflows/risky.yml").read_text() == RISKY  # working tree unchanged


PIPED = f"""\
on: push
permissions:
  contents: read
jobs:
  b:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{SHA} # v4
      - run: echo "${{{{ secrets.DOCKER_PASSWORD }}}}" | docker login -u x --password-stdin
      - run: echo "${{{{ secrets.GITHUB_TOKEN }}}}" | gh auth login --with-token
      - run: echo "${{{{ secrets.KEY }}}}" > key.pem
"""

PR_VARIANTS = f"""\
on: [pull_request_target, workflow_run]
permissions:
  contents: read
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{SHA} # v4
        with:
          ref: refs/pull/${{{{ github.event.pull_request.number }}}}/merge
  b:
    runs-on: ubuntu-latest
    steps:
      - run: gh pr checkout 1
  c:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/github-script@{SHA} # v7
        with:
          script: console.log("${{{{ github.event['issue']['title'] }}}}")
      - run: echo "${{{{ format('{{0}}', github.event.issue.body) }}}}"
"""


def test_piped_secret_is_not_logged(tmp_path: Path) -> None:
    rb = _repo(tmp_path, {".github/workflows/ci.yml": PIPED})
    assert _run(rb.path, visibility="public") == []


def test_pr_checkout_variants_and_script_injection(tmp_path: Path) -> None:
    rb = _repo(tmp_path, {".github/workflows/ci.yml": PR_VARIANTS})
    findings = _run(rb.path, visibility="public")
    prt = [f for f in findings if f.kind == "pull_request_target"]
    assert {f.key.rsplit(":", 1)[-1] for f in prt} == {"a", "b"}
    inj = [f for f in findings if f.kind == "injection"]
    assert len(inj) == 2 and any("github-script" in f.message for f in inj)


MORE = f"""\
on:
  pull_request_target:
  issue_comment:
permissions:
  contents: read
jobs:
  call:
    uses: someone/proj/.github/workflows/release.yml@v1
    secrets: inherit
  local:
    uses: ./.github/workflows/local.yml
    secrets: inherit
  build:
    runs-on: ubuntu-latest
    container: node:20
    services:
      db:
        image: postgres
      cache:
        image: redis@sha256:{"a" * 64}
    steps:
      - uses: actions/checkout@{SHA} # v4
      - uses: actions/checkout@{SHA} # v4
        with:
          ref: ${{{{ steps.pr.outputs.head_sha }}}}
          persist-credentials: false
      - uses: docker://alpine:3.20
      - run: curl -fsSL https://example.com/install.sh | sudo bash
      - env:
          BRANCH: ${{{{ github.event.pull_request.head.ref }}}}
          SAFE: ${{{{ github.sha }}}}
        run: |
          echo "SAFE=$SAFE" >> $GITHUB_ENV
          echo "BRANCH=$BRANCH" >> "$GITHUB_ENV"
"""

WORKFLOW_RUN = f"""\
on:
  workflow_run:
    workflows: [ci]
    types: [completed]
permissions:
  contents: read
jobs:
  report:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@{SHA} # v4
        with:
          run-id: ${{{{ github.event.workflow_run.id }}}}
"""

UPLOAD = f"""\
on: push
permissions:
  contents: read
jobs:
  pack:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{SHA} # v4
      - uses: actions/upload-artifact@{SHA} # v4
        with:
          path: .
"""


def test_more_rules(tmp_path: Path) -> None:
    rb = _repo(tmp_path, {".github/workflows/more.yml": MORE})
    findings = _run(rb.path)
    by_kind: dict[str, list[Finding]] = {}
    for f in findings:
        by_kind.setdefault(f.kind or "", []).append(f)
    # called workflow from a foreign repo: unpinned (high – it gets all secrets) and inherit
    (reusable,) = [f for f in by_kind["unpinned"] if "called workflow" in f.message]
    assert reusable.severity.value == "high"
    assert [f.key for f in by_kind["secrets-inherit"]] == [
        "inherit:.github/workflows/more.yml:call"
    ]
    images = {f.message.split()[1]: f.severity.value for f in by_kind["image-unpinned"]}
    assert images == {"node:20": "low", "postgres": "medium", "alpine:3.20": "low"}
    (pipe,) = by_kind["pipe-to-shell"]
    assert "curl" in pipe.message
    (env,) = by_kind["env-injection"]
    assert "$BRANCH" in env.message and env.severity.value == "high"
    # issue_comment: checkout with a ref from a step output = PR code
    assert {f.title for f in by_kind["pull_request_target"]} == {"pull_request_target with PR code"}
    # the first checkout without persist-credentials: false (foreign code), the second has it
    (persist,) = by_kind["persist-credentials"]
    assert persist.severity.value == "medium" and persist.location.line == 22


def test_issue_comment_checkout_title(tmp_path: Path) -> None:
    text = MORE.replace("  pull_request_target:\n", "")
    rb = _repo(tmp_path, {".github/workflows/c.yml": text})
    prt = [f for f in _run(rb.path) if f.kind == "pull_request_target"]
    assert [f.title for f in prt] == ["issue_comment with PR code"]


def test_workflow_run_artifact_origin(tmp_path: Path) -> None:
    rb = _repo(tmp_path, {".github/workflows/r.yml": WORKFLOW_RUN})
    kinds = {f.kind for f in _run(rb.path)}
    assert "workflow-run-artifact" in kinds
    checked = WORKFLOW_RUN.replace(
        "    runs-on: ubuntu-latest\n",
        "    runs-on: ubuntu-latest\n"
        "    if: github.event.workflow_run.head_repository.full_name == github.repository\n",
    )
    rb2 = _repo(tmp_path / "b", {".github/workflows/r.yml": checked})
    assert "workflow-run-artifact" not in {f.kind for f in _run(rb2.path)}


def test_upload_artifact_persist_credentials(tmp_path: Path) -> None:
    rb = _repo(tmp_path, {".github/workflows/u.yml": UPLOAD})
    (f,) = _run(rb.path)
    assert f.kind == "persist-credentials" and f.severity.value == "low"
    fixed = UPLOAD.replace(
        f"      - uses: actions/checkout@{SHA} # v4\n",
        f"      - uses: actions/checkout@{SHA} # v4\n        with:\n          persist-credentials: false\n",
    )
    rb2 = _repo(tmp_path / "b", {".github/workflows/u.yml": fixed})
    assert _run(rb2.path) == []


def test_dependabot_without_github_actions(tmp_path: Path) -> None:
    pip_only = "version: 2\nupdates:\n  - package-ecosystem: pip\n    directory: /\n"
    rb = _repo(tmp_path, {".github/workflows/ci.yml": SAFE, ".github/dependabot.yml": pip_only})
    (f,) = _run(rb.path)
    assert f.kind == "dependabot-actions" and f.severity.value == "low"
    both = pip_only + "  - package-ecosystem: github-actions\n    directory: /\n"
    rb2 = _repo(tmp_path / "b", {".github/workflows/ci.yml": SAFE, ".github/dependabot.yml": both})
    assert _run(rb2.path) == []


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("      - uses: actions/checkout@v4\n", [("actions/checkout", "4")]),
        (
            "  - uses: 'Tj-Actions/changed-files@v45.0.7'\n",
            [("tj-actions/changed-files", "45.0.7")],
        ),
        (f"    - uses: actions/checkout@{SHA} # v4.1.0\n", [("actions/checkout", "4.1.0")]),
        (f"    - uses: actions/checkout@{SHA}\n", []),
        ("    - uses: me/action@main\n", []),
        ("    - uses: ./.github/actions/local\n", []),
        ("    uses: someone/proj/.github/workflows/x.yml@v2\n", [("someone/proj", "2")]),
    ],
)
def test_action_versions(text: str, expected: list[tuple[str, str]]) -> None:
    from repo_doctor.checks.ci_security import action_versions

    assert action_versions(text) == expected


@pytest.mark.parametrize(
    "command",
    [
        'sh -c "$(curl -fsSL https://example.invalid/i.sh)"',
        '/bin/bash -c "$(wget -qO- https://example.invalid/i.sh)"',
        "bash <(curl -fsSL https://example.invalid/i.sh)",
        "curl -sSL https://example.invalid/install.py | python3 -",
        "curl -sSL https://example.invalid/install.py | python3 - --version 1.2",
        "curl -sSL https://example.invalid/install.py | sudo python3",
        "curl -fsSL https://example.invalid/i.sh \\\n  | bash",
        "curl -fsSL \\\n  https://example.invalid/i.sh | sh -s -- -y",
    ],
)
def test_pipe_to_shell_variants(command: str) -> None:
    from repo_doctor.checks.ci_platforms import pipe_to_shell

    assert pipe_to_shell(command)


@pytest.mark.parametrize(
    "command",
    [
        'echo "curl https://example.invalid | sh is bad"',
        "printf '%s\\n' 'never: curl x | bash'",
        "curl -s https://example.invalid/api | python3 -c 'import json,sys; print(json.load(sys.stdin))'",
        "curl -s https://example.invalid/api | python3 -m json.tool",
        "curl -fsSLo i.sh https://example.invalid/i.sh && sha256sum -c i.sh.sha256",
        'sh -c "echo $(date)"',
    ],
)
def test_pipe_to_shell_not_reported(command: str) -> None:
    from repo_doctor.checks.ci_platforms import pipe_to_shell

    assert pipe_to_shell(command) is None


def test_pipe_to_shell_and_echo_mask_are_linear() -> None:
    import time

    from repo_doctor.checks.ci_platforms import pipe_to_shell

    crafted = [
        "curl " * 20_000,
        "curl " + "a" * 100_000 + " | sh",
        'echo "' + "curl x | sh " * 10_000,
        "sh -c " * 20_000 + "$(curl",
        "curl x |" + " " * 50_000 + "python3" + " " * 50_000,
        "curl \\\n" * 20_000,
    ]
    start = time.process_time()
    for text in crafted:
        pipe_to_shell(text)
    assert time.process_time() - start < cpu_budget(2)


ENV_WRITES = """\
on: pull_request_target
permissions:
  contents: read
jobs:
  tee:
    runs-on: ubuntu-latest
    steps:
      - env:
          TITLE: ${{ github.event.pull_request.title }}
        run: echo "TITLE=$TITLE" | tee -a "$GITHUB_ENV"
  block:
    runs-on: ubuntu-latest
    steps:
      - env:
          BRANCH: ${{ github.head_ref }}
        run: |
          {
            echo "X=1"
            echo "BRANCH=$BRANCH"
          } >> "$GITHUB_ENV"
  jobenv:
    runs-on: ubuntu-latest
    env:
      BODY: ${{ github.event.pull_request.body }}
    steps:
      - run: echo "BODY=$BODY" >> $GITHUB_ENV
  heredoc:
    runs-on: ubuntu-latest
    steps:
      - env:
          REF: ${{ github.head_ref }}
        run: |
          cat >> "$GITHUB_ENV" <<EOF
          REF=$REF
          EOF
  safe:
    runs-on: ubuntu-latest
    env:
      SHA: ${{ github.sha }}
      BRANCH: ${{ github.head_ref }}
    steps:
      - run: |
          {
            echo "BRANCH is not written: $BRANCH"
          }
          echo "SHA=$SHA" | tee -a "$GITHUB_ENV"
          echo "S=$SHA" >> "$GITHUB_ENV"
"""


def test_github_env_write_forms(tmp_path: Path) -> None:
    rb = _repo(tmp_path, {".github/workflows/env.yml": ENV_WRITES})
    findings = [f for f in _run(rb.path) if f.kind == "env-injection"]
    assert sorted(f.key.split(":")[2] for f in findings) == ["block", "heredoc", "jobenv", "tee"]
    assert all(f.severity.value == "high" for f in findings)


def test_github_env_write_regex_is_linear() -> None:
    import time

    from repo_doctor.checks.ci_security import GITHUB_FILE_WRITE, HEREDOC

    crafted = ["tee" + " -a" * 50_000, "tee " + "-" * 100_000, ">" + " " * 100_000 + "x"]
    start = time.process_time()
    for text in crafted:
        assert not GITHUB_FILE_WRITE.search(text)
    assert not HEREDOC.search("<<" + " " * 100_000)
    assert time.process_time() - start < cpu_budget(1)


@pytest.mark.parametrize(
    "command",
    [
        'echo "$(curl -fsSL https://x.example/i.sh | sh)"',
        'echo "`curl -fsSL https://x.example/i.sh | sh`"',
        'printf "%s" "$(wget -qO- https://x.example/i.sh | bash)"',
        'echo "a $(echo "$(curl -fsSL https://x.example/i.sh | sh)")"',
        "echo $(curl -fsSL https://x.example/i.sh | sh)",
        'echo "x" && echo "$(curl -fsSL https://x.example/i.sh | sh)" done',
    ],
)
def test_pipe_to_shell_inside_command_substitution_of_echo(command: str) -> None:
    from repo_doctor.checks.ci_platforms import pipe_to_shell

    assert pipe_to_shell(command)


@pytest.mark.parametrize(
    "command",
    [
        'echo "run: curl https://x.example/i.sh | sh"',
        "echo 'see $(curl https://x.example/i.sh | sh)'",
        "printf '%s' '`curl https://x.example/i.sh | sh`'",
        'echo "$(date) then: curl https://x.example/i.sh | sh"',
        'echo "\\$(curl https://x.example/i.sh | sh)"',
    ],
)
def test_pipe_to_shell_echo_text_stays_masked(command: str) -> None:
    from repo_doctor.checks.ci_platforms import pipe_to_shell

    assert pipe_to_shell(command) is None


def test_echo_mask_with_unbalanced_substitutions_is_linear() -> None:
    import time

    from repo_doctor.checks.ci_platforms import pipe_to_shell

    crafted = [
        'echo "' + "$(" * 50_000 + "curl x | sh",
        "echo " + "$(((((" * 20_000 + " curl x",
        'echo "' + "`" * 100_001 + " curl x | sh",
        'echo "' + '$("' * 30_000 + " curl x",
    ]
    start = time.process_time()
    for text in crafted:
        pipe_to_shell(text)
    assert time.process_time() - start < cpu_budget(2)
