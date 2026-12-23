"""Hosting security settings (#172): loading from the API (respx) and checks over the snapshot."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import respx

from repo_doctor.checks import SkipCheck
from repo_doctor.config import ForgeConfig
from repo_doctor.forges import build_forge
from repo_doctor.forges.base import (
    PART_FEATURES,
    ActionsSettings,
    BranchRules,
    Collaborator,
    DeployKey,
    ForgeRepo,
    ForgeSnapshot,
    SecurityFeatures,
    SecuritySettings,
    Webhook,
)
from tests.factory import RepoBuilder, with_remote
from tests.helpers import run

TOKEN = "ghp_" + "N0tR34lT0k3n" * 4
GH = "https://api.github.com"
FJ = "https://git.example.ts.net"
GL = "https://gitlab.com/api/v4"


def snap(repo: ForgeRepo | None = None, **kw: Any) -> ForgeSnapshot:
    return ForgeSnapshot(
        forge="github",
        kind="github",
        owner_path="o/r",
        repo=repo or ForgeRepo("o/r", "main", False),
        **kw,
    )


# ----------------------------------------------------------------------------- GitHub API
def _gh_repo(**kw: Any) -> dict[str, Any]:
    return {"full_name": "o/r", "default_branch": "main", "private": False, **kw}


def _gh_base_routes(repo_json: dict[str, Any]) -> None:
    respx.get(f"{GH}/repos/o/r").respond(json=repo_json)
    respx.get(f"{GH}/repos/o/r/branches/main").respond(
        json={"commit": {"sha": "abc"}, "protected": True}
    )
    respx.get(f"{GH}/repos/o/r/actions/runs").respond(json={"workflow_runs": []})
    for path in ("dependabot", "secret-scanning", "code-scanning"):
        respx.get(f"{GH}/repos/o/r/{path}/alerts").respond(404)
    respx.get(f"{GH}/repos/o/r/issues").respond(json=[])


@respx.mock
async def test_github_admin_reads_everything() -> None:
    _gh_base_routes(
        _gh_repo(
            permissions={"admin": True, "push": True},
            security_and_analysis={
                "secret_scanning": {"status": "enabled"},
                "secret_scanning_push_protection": {"status": "disabled"},
            },
        )
    )
    respx.get(f"{GH}/repos/o/r/branches/main/protection").respond(
        json={
            "required_status_checks": {"contexts": ["ci"]},
            "allow_force_pushes": {"enabled": True},
            "allow_deletions": {"enabled": False},
            "enforce_admins": {"enabled": False},
        }
    )
    respx.get(f"{GH}/repos/o/r/rules/branches/main").respond(
        json=[{"type": "pull_request", "parameters": {"required_approving_review_count": 2}}]
    )
    respx.get(f"{GH}/repos/o/r/rulesets").respond(
        json=[{"target": "tag", "enforcement": "evaluate"}, {"target": "branch"}]
    )
    respx.get(f"{GH}/repos/o/r/vulnerability-alerts").respond(404)
    respx.get(f"{GH}/repos/o/r/actions/permissions/workflow").respond(
        json={"default_workflow_permissions": "write", "can_approve_pull_request_reviews": True}
    )
    respx.get(f"{GH}/repos/o/r/actions/permissions/fork-pr-contributor-approval").respond(
        json={"approval_policy": "first_time_contributors_new_to_github"}
    )
    respx.get(f"{GH}/repos/o/r/keys").respond(
        json=[{"title": "ci", "read_only": True}, {"title": "deploy", "read_only": False}]
    )
    respx.get(f"{GH}/repos/o/r/hooks").respond(
        json=[
            {"active": True, "config": {"url": "http://hooks.example.invalid/x?token=t"}},
            {
                "active": True,
                "config": {
                    "url": "https://ci.example.invalid/h",
                    "insecure_ssl": "1",
                    "secret": "********",
                },
            },
        ]
    )
    collab = respx.get(f"{GH}/repos/o/r/collaborators").respond(
        json=[
            {"login": "User", "role_name": "write"},
            {"login": "reader", "role_name": "read"},
            {"login": "old", "permissions": {"admin": True}},
        ]
    )
    forge = build_forge(ForgeConfig(name="github", type="github"), token=TOKEN)
    result = await forge.snapshot("o/r", deep=True)
    await forge.client.aclose()
    sec = result.security
    assert sec is not None and not sec.skipped, sec
    assert sec.rules == BranchRules(2, True, False, True, False, False)
    assert sec.tags_protected is False
    assert sec.features == SecurityFeatures(True, False, False)
    assert sec.actions == ActionsSettings(True, True, "first_time_contributors_new_to_github")
    assert sec.deploy_keys == [DeployKey("ci", True), DeployKey("deploy", False)]
    assert sec.webhooks == [
        Webhook("http", "hooks.example.invalid", True, False),
        Webhook("https", "ci.example.invalid", False, True),
    ]
    assert sec.collaborators == [Collaborator("User", "write"), Collaborator("old", "admin")]
    assert collab.calls[0].request.url.params["affiliation"] == "outside"


@respx.mock
async def test_github_without_admin_skips_admin_only_settings() -> None:
    _gh_base_routes(_gh_repo(permissions={"admin": False, "push": True}))
    respx.get(f"{GH}/repos/o/r/rules/branches/main").respond(
        json=[{"type": "non_fast_forward"}, {"type": "deletion"}]
    )
    respx.get(f"{GH}/repos/o/r/rulesets").respond(403)
    forge = build_forge(ForgeConfig(name="github", type="github"), token=TOKEN)
    result = await forge.snapshot("o/r", deep=True)
    await forge.client.aclose()
    sec = result.security
    assert sec is not None
    # without admin rights the admin-only requests were not sent at all (respx would fail otherwise)
    assert sec.rules == BranchRules(force_push_blocked=True, deletion_blocked=True)
    assert sec.features is None and sec.actions is None and sec.deploy_keys is None
    assert {"features", "actions", "deploy_keys", "webhooks", "collaborators", "tags"} <= set(
        sec.skipped
    )
    assert "admin rights" in sec.skipped[PART_FEATURES]


@respx.mock
async def test_github_without_admin_reads_disabled_features_from_alert_api(
    tmp_path: Path,
) -> None:
    """#285: without admin rights GitHub does not return `security_and_analysis`, but the alert API
    says that Dependabot alerts and secret scanning are disabled – that is a finding, not "all fine"."""
    _gh_base_routes(_gh_repo(permissions={"admin": False, "push": True}))
    # the same path pattern in respx replaces the response from the base routes
    respx.get(f"{GH}/repos/o/r/dependabot/alerts").respond(
        403, json={"message": "Dependabot alerts are disabled for this repository."}
    )
    respx.get(f"{GH}/repos/o/r/secret-scanning/alerts").respond(
        404, json={"message": "Secret scanning is disabled on this repository."}
    )
    respx.get(f"{GH}/repos/o/r/rules/branches/main").respond(json=[])
    respx.get(f"{GH}/repos/o/r/rulesets").respond(403)
    forge = build_forge(ForgeConfig(name="github", type="github"), token=TOKEN)
    result = await forge.snapshot("o/r", deep=True)
    await forge.client.aclose()
    assert result.alerts is None and result.alerts_off == {"dependabot", "secret_scanning"}
    assert result.security is not None
    assert result.security.features == SecurityFeatures(
        secret_scanning=False, push_protection=None, dependabot_alerts=False
    )
    rb, _ = with_remote(tmp_path)
    assert keys("forge-security-features", rb.path, result) == {
        "dependabot-alerts",
        "secret-scanning",
    }
    with pytest.raises(SkipCheck, match="turned off"):
        run("forge-security-alerts", rb.path, forge_snapshot=result)


@respx.mock
async def test_github_snapshot_without_deep_sends_no_extra_requests() -> None:
    _gh_base_routes(_gh_repo(permissions={"admin": True}))
    forge = build_forge(ForgeConfig(name="github", type="github"), token=TOKEN)
    result = await forge.snapshot("o/r")
    await forge.client.aclose()
    assert result.security is None and result.repo is not None and result.repo.admin is True


@respx.mock
async def test_github_unprotected_branch_has_no_rules() -> None:
    _gh_base_routes(_gh_repo(private=True, permissions={"admin": True}))
    respx.get(f"{GH}/repos/o/r/branches/main/protection").respond(404)
    respx.get(f"{GH}/repos/o/r/rules/branches/main").respond(json=[])
    respx.get(f"{GH}/repos/o/r/rulesets").respond(json=[])
    respx.get(f"{GH}/repos/o/r/vulnerability-alerts").respond(204)
    respx.get(f"{GH}/repos/o/r/actions/permissions/workflow").respond(
        json={"default_workflow_permissions": "read"}
    )
    for path in ("keys", "hooks", "collaborators"):
        respx.get(f"{GH}/repos/o/r/{path}").respond(json=[])
    forge = build_forge(ForgeConfig(name="github", type="github"), token=TOKEN)
    result = await forge.snapshot("o/r", deep=True)
    await forge.client.aclose()
    sec = result.security
    assert sec is not None and sec.rules is None
    assert sec.features == SecurityFeatures(dependabot_alerts=True)
    assert sec.actions == ActionsSettings(
        False, False, None
    )  # private: the fork policy is not read


# ----------------------------------------------------------------------------- Gitea / GitLab
@respx.mock
async def test_forgejo_settings() -> None:
    api = f"{FJ}/api/v1"
    respx.get(f"{api}/repos/o/r").respond(
        json={"full_name": "o/r", "default_branch": "main", "permissions": {"admin": True}}
    )
    respx.get(f"{api}/repos/o/r/branches/main").respond(
        json={"commit": {"id": "abc"}, "protected": True}
    )
    respx.get(f"{api}/repos/o/r/commits/abc/status").respond(json={"state": ""})
    respx.get(f"{api}/repos/o/r/issues").respond(json=[])
    respx.get(f"{api}/repos/o/r/pulls").respond(json=[])
    respx.get(f"{api}/repos/o/r/branch_protections").respond(
        json=[
            {"rule_name": "release/*"},
            {"rule_name": "main", "required_approvals": 0, "enable_force_push": True},
        ]
    )
    respx.get(f"{api}/repos/o/r/tag_protections").respond(404)
    respx.get(f"{api}/repos/o/r/keys").respond(json=[{"title": "k", "read_only": False}])
    respx.get(f"{api}/repos/o/r/hooks").respond(
        json=[{"active": True, "config": {"url": "http://h.example.invalid/p"}}]
    )
    forge = build_forge(ForgeConfig(name="fj", type="forgejo", url=FJ), token="t")
    result = await forge.snapshot("o/r", deep=True)
    await forge.client.aclose()
    sec = result.security
    assert sec is not None, result.errors
    assert sec.rules == BranchRules(0, False, False, True, None, False)
    assert sec.tags_protected is None and "tags" in sec.skipped
    assert sec.deploy_keys == [DeployKey("k", False)]
    assert sec.webhooks == [Webhook("http", "h.example.invalid", None, None)]
    assert "does not provide this setting" in sec.skipped["actions"]


@respx.mock
async def test_gitlab_settings_and_non_maintainer() -> None:
    project = {
        "id": 5,
        "path_with_namespace": "o/r",
        "default_branch": "main",
        "visibility": "private",
        "only_allow_merge_if_pipeline_succeeds": False,
        "permissions": {"project_access": {"access_level": 40}, "group_access": None},
    }
    respx.get(f"{GL}/projects/o%2Fr").respond(json=project)
    respx.get(f"{GL}/projects/5/repository/branches/main").respond(
        json={"commit": {"id": "abc"}, "protected": True}
    )
    respx.get(f"{GL}/projects/5/pipelines").respond(json=[])
    respx.get(f"{GL}/projects/5/merge_requests").respond(json=[])
    respx.get(f"{GL}/projects/5/issues").respond(json=[])
    respx.get(f"{GL}/projects/5/protected_branches/main").respond(json={"allow_force_push": True})
    respx.get(f"{GL}/projects/5/protected_tags").respond(json=[{"name": "v*"}])
    respx.get(f"{GL}/projects/5/deploy_keys").respond(json=[{"title": "d", "can_push": True}])
    respx.get(f"{GL}/projects/5/hooks").respond(
        json=[{"url": "https://h.example.invalid/x", "enable_ssl_verification": False}]
    )
    forge = build_forge(ForgeConfig(name="gl", type="gitlab"), token="t")
    result = await forge.snapshot("o/r", deep=True)
    sec = result.security
    assert sec is not None, result.errors
    assert sec.rules == BranchRules(required_checks=False, force_push_blocked=False)
    assert sec.tags_protected is True
    assert sec.deploy_keys == [DeployKey("d", False)]
    assert sec.webhooks == [Webhook("https", "h.example.invalid", False, None)]
    # a developer (30) cannot see project settings – nothing is sent
    respx.get(f"{GL}/projects/o%2Fq").respond(
        json={
            **project,
            "path_with_namespace": "o/q",
            "id": 6,
            "permissions": {"project_access": {"access_level": 30}},
        }
    )
    respx.get(f"{GL}/projects/6/repository/branches/main").respond(json={"protected": True})
    respx.get(f"{GL}/projects/6/pipelines").respond(json=[])
    respx.get(f"{GL}/projects/6/merge_requests").respond(json=[])
    respx.get(f"{GL}/projects/6/issues").respond(json=[])
    other = await forge.snapshot("o/q", deep=True)
    await forge.client.aclose()
    assert other.security is not None and other.security.rules is None
    assert "admin rights" in other.security.skipped["rules"]


# ----------------------------------------------------------------------------- checks
def keys(check_id: str, path: Path, forge_snapshot: ForgeSnapshot) -> set[str]:
    return {f.key for f in run(check_id, path, forge_snapshot=forge_snapshot)}


def test_checks_skip_without_deep_data(tmp_path: Path) -> None:
    rb, _ = with_remote(tmp_path)
    for cid in ("forge-branch-rules", "forge-security-features", "forge-actions-settings"):
        with pytest.raises(SkipCheck, match="were not loaded"):
            run(cid, rb.path, forge_snapshot=snap())
    sec = SecuritySettings(skipped={"deploy_keys": "the token has no repo admin rights"})
    with pytest.raises(SkipCheck, match="admin rights"):
        run("forge-access", rb.path, forge_snapshot=snap(security=sec))
    with pytest.raises(SkipCheck, match="archived"):
        run(
            "forge-branch-rules",
            rb.path,
            forge_snapshot=snap(ForgeRepo("o/r", "main", False, archived=True)),
        )


def test_branch_rules(tmp_path: Path) -> None:
    rb, _ = with_remote(tmp_path)
    weak = SecuritySettings(rules=BranchRules(0, False, False, False, False), tags_protected=False)
    found = {
        f.key: f
        for f in run(
            "forge-branch-rules", rb.path, forge_snapshot=snap(protected=True, security=weak)
        )
    }
    assert set(found) == {"force-push", "deletion", "reviews", "checks", "admins"}  # no tags
    assert found["force-push"].severity.short == "MED"
    assert found["reviews"].severity.short == "LOW"
    rb.git("tag", "v1")
    assert "tags" in keys("forge-branch-rules", rb.path, snap(protected=True, security=weak))
    strong = SecuritySettings(rules=BranchRules(1, True, True, True, True), tags_protected=True)
    assert run("forge-branch-rules", rb.path, forge_snapshot=snap(security=strong)) == []
    # unknown values (None) are not a finding
    unknown = SecuritySettings(rules=BranchRules(force_push_blocked=True))
    assert run("forge-branch-rules", rb.path, forge_snapshot=snap(security=unknown)) == []
    # an unprotected branch is reported by forge-no-branch-protection, not this check
    none = SecuritySettings()
    assert (
        run("forge-branch-rules", rb.path, forge_snapshot=snap(protected=False, security=none))
        == []
    )
    with pytest.raises(SkipCheck):
        run(
            "forge-branch-rules",
            rb.path,
            forge_snapshot=snap(
                protected=True, security=SecuritySettings(skipped={"rules": "no rights"})
            ),
        )


def test_security_features(tmp_path: Path) -> None:
    rb, _ = with_remote(tmp_path)
    off = SecuritySettings(features=SecurityFeatures(False, False, False))
    assert keys("forge-security-features", rb.path, snap(security=off)) == {
        "dependabot-alerts",
        "secret-scanning",
    }
    no_push = SecuritySettings(features=SecurityFeatures(True, False, True))
    (f,) = run("forge-security-features", rb.path, forge_snapshot=snap(security=no_push))
    assert f.key == "push-protection"
    # private repo: secret scanning is paid – only Dependabot is reported
    private = snap(ForgeRepo("o/r", "main", True), security=off)
    assert [f.key for f in run("forge-security-features", rb.path, forge_snapshot=private)] == [
        "dependabot-alerts"
    ]


def test_security_features_unknown_state_is_not_silent(tmp_path: Path) -> None:
    """#285: unknown feature state (no admin rights) = skipped with a reason, not an empty result."""
    rb, _ = with_remote(tmp_path)
    unknown = SecuritySettings(features=SecurityFeatures())
    with pytest.raises(SkipCheck, match="Dependabot alerts, secret scanning, push protection"):
        run("forge-security-features", rb.path, forge_snapshot=snap(security=unknown))
    reason = SecuritySettings(features=SecurityFeatures(), skipped={PART_FEATURES: "no rights"})
    with pytest.raises(SkipCheck, match="no rights"):
        run("forge-security-features", rb.path, forge_snapshot=snap(security=reason))
    # part known and disabled: finding + a note that the rest was not checked
    partial = SecuritySettings(features=SecurityFeatures(dependabot_alerts=False))
    found = run("forge-security-features", rb.path, forge_snapshot=snap(security=partial))
    assert [f.key for f in found] == ["dependabot-alerts", "forge-security-features"]
    assert "secret scanning" in found[1].message and found[1].severity.short == "LOW"
    # private repo: only Dependabot matters
    private = snap(
        ForgeRepo("o/r", "main", True),
        security=SecuritySettings(features=SecurityFeatures(dependabot_alerts=True)),
    )
    assert run("forge-security-features", rb.path, forge_snapshot=private) == []


def test_actions_settings(tmp_path: Path) -> None:
    rb, _ = with_remote(tmp_path)
    risky = SecuritySettings(
        actions=ActionsSettings(True, True, "first_time_contributors_new_to_github")
    )
    assert run("forge-actions-settings", rb.path, forge_snapshot=snap(security=risky)) == []
    rb.write(".github/workflows/ci.yml", "on: push\n").commit()
    assert keys("forge-actions-settings", rb.path, snap(security=risky)) == {
        "token-write",
        "approve-prs",
        "fork-approval",
    }
    safe = SecuritySettings(actions=ActionsSettings(False, False, "all_external_contributors"))
    assert run("forge-actions-settings", rb.path, forge_snapshot=snap(security=safe)) == []


def test_access(tmp_path: Path) -> None:
    rb, _ = with_remote(tmp_path)
    sec = SecuritySettings(
        deploy_keys=[DeployKey("ci", True), DeployKey("deploy", False)],
        webhooks=[
            Webhook("http", "a.example.invalid", True, True),
            Webhook("https", "b.example.invalid", False, False),
            Webhook("https", "c.example.invalid", True, None),
            Webhook("http", "off.example.invalid", active=False),
        ],
        collaborators=[Collaborator("User", "write")],
    )
    findings = {f.key: f for f in run("forge-access", rb.path, forge_snapshot=snap(security=sec))}
    assert set(findings) == {
        "deploy-key:deploy",
        "hook-http:a.example.invalid",
        "hook-ssl:b.example.invalid",
        "hook-secret:b.example.invalid",
        "collaborators",
    }
    assert findings["collaborators"].severity.short == "LOW"
    items = findings["collaborators"].data["items"]
    assert isinstance(items, list) and "User (write)" in items
    clean = SecuritySettings(deploy_keys=[], webhooks=[], collaborators=[])
    assert run("forge-access", rb.path, forge_snapshot=snap(security=clean)) == []


# ----------------------------------------------------------------------------- signatures (local)
SIG = "gpgsig -----BEGIN SSH SIGNATURE-----\n U1NIU0lHAAAAAQ==\n -----END SSH SIGNATURE-----\n"


def test_unsigned_commits(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("a", "1").commit()
    rb.write("b", "2").commit()
    # nobody signs → no finding
    assert run("unsigned-commits", rb.path) == []
    # the hosting requires signatures → a finding even without signed commits
    required = snap(security=SecuritySettings(rules=BranchRules(signatures_required=True)))
    (f,) = run("unsigned-commits", rb.path, forge_snapshot=required)
    assert f.key == "commits" and f.data["count"] == 2 and "requires signatures" in f.message
    # partly signed → the unsigned ones are reported
    sha = _git_input(rb, _signed_raw(rb, "signed"))
    rb.git("update-ref", "refs/heads/main", sha)
    (f,) = run("unsigned-commits", rb.path)
    assert f.data["count"] == 2 and "of the last 3 commits on main" in f.message
    # tags: a signed annotated one + a lightweight one → the lightweight one is reported
    tag = (
        f"object {sha}\ntype commit\ntag v1\n"
        "tagger Test Tester <test@example.invalid> 1750000000 +0000\n\nv1\n"
        "-----BEGIN PGP SIGNATURE-----\n\niQEz\n-----END PGP SIGNATURE-----\n"
    )
    tag_sha = _git_input(rb, tag, "mktag")
    rb.git("update-ref", "refs/tags/v1", tag_sha)
    rb.git("tag", "v2")
    tags = [f for f in run("unsigned-commits", rb.path) if f.key == "tags"]
    assert len(tags) == 1 and tags[0].data["items"] == ["v2"]


def _signed_raw(rb: RepoBuilder, message: str) -> str:
    tree = rb.git("write-tree").strip()
    ident = "Test Tester <test@example.invalid> 1750000000 +0000"
    return f"tree {tree}\nparent {rb.head()}\nauthor {ident}\ncommitter {ident}\n{SIG}\n{message}\n"


def _git_input(rb: RepoBuilder, text: str, cmd: str = "hash-object") -> str:
    import subprocess

    args = ["git", cmd] + (["-t", "commit", "-w", "--stdin"] if cmd == "hash-object" else [])
    proc = subprocess.run(args, cwd=rb.path, input=text, capture_output=True, text=True, check=True)
    return proc.stdout.strip()


def test_unsigned_commits_without_default_branch(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "empty")
    with pytest.raises(SkipCheck):
        run("unsigned-commits", rb.path)
