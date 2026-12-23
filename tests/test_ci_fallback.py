"""CI status on GitHub with a token that may not read check-runs (#200)."""

from __future__ import annotations

import respx

from repo_doctor import publish
from repo_doctor.config import ForgeConfig
from repo_doctor.forges import build_forge
from repo_doctor.forges.base import Forge, ForgeRepo, PullRequestInfo

API = "https://api.github.com/repos/someone/proj"
TOKEN = "github_pat_" + "x" * 30
FORBIDDEN = {"message": "Resource not accessible by personal access token"}


def _forge() -> Forge:
    return build_forge(ForgeConfig(name="github", type="github"), token=TOKEN)


def _pr() -> PullRequestInfo:
    return PullRequestInfo(
        3, "https://github.com/someone/proj/pull/3", "open", "t", "fix", "main", "abc"
    )


REPO = ForgeRepo("someone/proj", "main", True, html_url="u")


@respx.mock
async def test_ci_state_from_actions_when_check_runs_forbidden() -> None:
    respx.get(f"{API}/commits/abc/check-runs").respond(403, json=FORBIDDEN)
    respx.get(f"{API}/commits/abc/status").respond(403, json=FORBIDDEN)
    respx.get(f"{API}/actions/runs").respond(
        json={
            "workflow_runs": [
                {"id": 7, "name": "CI", "status": "completed", "conclusion": "success",
                 "html_url": "https://github.com/someone/proj/actions/runs/7"},
            ]
        }
    )  # fmt: skip
    respx.get(f"{API}/actions/runs/7/jobs").respond(
        json={"jobs": [{"name": "test", "status": "completed", "conclusion": "success"}]}
    )
    forge = _forge()
    ci = await forge.pr_ci(REPO, _pr())
    assert ci.state == "success"
    assert [c.name for c in ci.checks] == ["CI"]
    assert [j.name for j in ci.jobs] == ["test"]  # progress chart from Actions
    assert "Actions runs" in ci.note
    assert publish._ci_blocker(ci) is None  # merge is offered
    await forge.client.aclose()


@respx.mock
async def test_failed_actions_run_blocks_merge() -> None:
    respx.get(f"{API}/commits/abc/check-runs").respond(403, json=FORBIDDEN)
    respx.get(f"{API}/commits/abc/status").respond(json={"state": "pending", "total_count": 0})
    respx.get(f"{API}/actions/runs").respond(
        json={
            "workflow_runs": [
                {"id": 7, "name": "CI", "status": "completed", "conclusion": "failure"}
            ]
        }
    )
    respx.get(f"{API}/actions/runs/7/jobs").respond(json={"jobs": []})
    forge = _forge()
    ci = await forge.pr_ci(REPO, _pr())
    assert ci.state == "failure"
    await forge.client.aclose()


@respx.mock
async def test_everything_forbidden_means_unknown_and_no_merge() -> None:
    respx.get(f"{API}/commits/abc/check-runs").respond(403, json=FORBIDDEN)
    respx.get(f"{API}/commits/abc/status").respond(403, json=FORBIDDEN)
    respx.get(f"{API}/actions/runs").respond(403, json=FORBIDDEN)
    forge = _forge()
    ci = await forge.pr_ci(REPO, _pr())
    assert ci.state == "unknown" and ci.jobs == []
    assert "Actions" in ci.note and "Commit statuses" in ci.note
    blocker = publish._ci_blocker(ci)
    assert blocker is not None and "Commit statuses" in blocker  # says what is missing
    await forge.client.aclose()


@respx.mock
async def test_forges_test_warns_when_token_cannot_read_ci() -> None:
    gh = "https://api.github.com"
    respx.get(f"{gh}/user").respond(json={"login": "someone"})
    respx.get(f"{gh}/user/repos").respond(
        json=[{"full_name": "someone/proj", "private": True, "default_branch": "main"}]
    )
    respx.get(f"{API}/actions/runs").respond(403, json=FORBIDDEN)
    forge = _forge()
    report = await forge.test_connection()
    assert report.ok
    assert any("Actions runs" in w and "someone/proj" in w for w in report.warnings)
    await forge.client.aclose()


@respx.mock
async def test_forges_test_quiet_when_actions_readable() -> None:
    gh = "https://api.github.com"
    respx.get(f"{gh}/user").respond(json={"login": "someone"})
    respx.get(f"{gh}/user/repos").respond(
        json=[{"full_name": "someone/proj", "private": True, "default_branch": "main"}]
    )
    respx.get(f"{API}/actions/runs").respond(json={"workflow_runs": []})
    forge = _forge()
    report = await forge.test_connection()
    assert not any("Actions" in w for w in report.warnings)
    await forge.client.aclose()
