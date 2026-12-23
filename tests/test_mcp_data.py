"""The MCP server sees the same data as the TUI and the JSON report (#285): finding fields, groups,
score breakdown, hosting data, git and fix branch state, summary with delta, allowlist and setup."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from repo_doctor import history, liveness, scoring
from repo_doctor.config import (
    AllowEntry,
    Config,
    ForgeConfig,
    MCPConfig,
    RootConfig,
)
from repo_doctor.masking import register_secret
from repo_doctor.mcpserver import LIVENESS_KEY, RepoDoctorTools
from repo_doctor.models import (
    AuthorCount,
    Category,
    Confidence,
    Finding,
    Location,
    RemoteInfo,
    RepoDetails,
    RepoResult,
    ScanResult,
    Severity,
)
from tests import factory as fx

EMAIL = "user@user.abc"


def _repo(root: Path, name: str, **kw: object) -> RepoResult:
    path = root / name
    path.mkdir(parents=True, exist_ok=True)
    return RepoResult(path=str(path), name=name, root=str(root), **kw)


def _tools(
    result: ScanResult,
    root: Path,
    *,
    restrict: bool = True,
    allowlist: list[AllowEntry] | None = None,
    forges: list[ForgeConfig] | None = None,
    entries: list[history.HistoryEntry] | None = None,
) -> RepoDoctorTools:
    config = Config(
        roots=[RootConfig(path=str(root))],
        mcp=MCPConfig(restrict_to_roots=restrict),
        allowlist=allowlist or [],
        forges=forges or [],
    )
    return RepoDoctorTools(
        config, load=lambda: result, save=None, scan_history=lambda: list(entries or [])
    )


def _secret_finding(secret: str, line: int, **kw: object) -> Finding:
    return Finding(
        check_id="secrets-tree",
        severity=Severity.HIGH,
        category=Category.SECURITY,
        title="Secret in the working tree",
        message="AWS key",
        confidence=Confidence.LIKELY,
        location=Location(
            path="config/prod.env",
            line=line,
            commit="0123456789abcdef0123456789abcdef01234567",
            commit_date=datetime(2026, 1, 2, tzinfo=UTC),
        ),
        snippet=secret[:4] + "…(20 chars)",
        kind="aws-access-key",
        key=f"k{line}",
        data={"source": "builtin", "author": EMAIL, "leak": secret, "files": [EMAIL, "a.txt"]},
        **kw,
    )


def test_findings_carry_kind_location_data_liveness_and_groups(tmp_path: Path) -> None:
    root = tmp_path / "projects"
    secret = fx.fake_aws_key(41)
    register_secret(secret)
    first = _secret_finding(secret, 3)
    second = _secret_finding(secret, 9)
    second = second.model_copy(update={"data": {**second.data, "liveness": "live"}})
    lone = Finding(
        check_id="readme-missing",
        severity=Severity.LOW,
        category=Category.MAINTENANCE,
        title="README missing",
        message="no README",
    )
    repo = _repo(root, "leak", findings=[first, second, lone])
    tools = _tools(ScanResult(repos=[repo]), root)

    out = tools.repo_findings("leak")
    by_line = {f.line: f for f in out.findings if f.check_id == "secrets-tree"}
    f3, f9 = by_line[3], by_line[9]
    assert f3.kind == "aws-access-key" and f3.confidence == "likely"
    assert f3.path == "config/prod.env" and f3.commit and f3.commit.startswith("0123456")
    assert f3.commit_date == "2026-01-02T00:00:00+00:00"
    assert f3.data["source"] == "builtin"
    assert f3.data["author"] == "u***@user.abc"  # e-mail in the data is masked
    assert f3.data["files"] == ["u***@user.abc", "a.txt"]
    assert f3.liveness is None and f9.liveness == "live"
    assert LIVENESS_KEY == liveness.DATA_KEY  # same key, without the server importing the module
    # group of the same check and rule – with fingerprints, in the same order as the report
    assert len(out.groups) == 1
    group = out.groups[0]
    assert (group.id, group.kind, group.count, group.severity) == (
        "secrets-tree",
        "aws-access-key",
        2,
        "high",
    )
    assert set(group.fingerprints) == {first.fingerprint("leak"), second.fingerprint("leak")}
    # groups are counted across pages: a page with a single finding does not hide the group
    assert tools.repo_findings("leak", limit=1).groups == out.groups
    # the filter applies to groups too
    assert tools.repo_findings("leak", min_severity="high").groups == out.groups
    assert tools.repo_findings("leak", category="maintenance").groups == []
    # search_findings returns no groups (they make no sense across repos)
    assert tools.search_findings(check_id="secrets-tree").groups == []
    dumped = out.model_dump_json()
    assert secret not in dumped and EMAIL not in dumped


def test_repo_card_score_breakdown_hosting_and_details(tmp_path: Path) -> None:
    root = tmp_path / "projects"

    def low(i: int) -> Finding:
        return Finding(
            check_id="stale-branches",
            severity=Severity.LOW,
            category=Category.GIT,
            title="Stale branches",
            message=f"branch {i}",
            key=str(i),
        )

    guess = Finding(
        check_id="secrets-tree",
        severity=Severity.HIGH,
        category=Category.SECURITY,
        title="Secret",
        message="in a tutorial",
        confidence=Confidence.GUESS,
    )
    findings = [low(1), low(2), low(3), guess]
    details = RepoDetails(
        files=12,
        license="MIT",
        top_authors=[AuthorCount(name=f"User <{EMAIL}>", commits=5)],
        forge_description=f"contact {EMAIL}",
        forge_stars=3,
    )
    repo = _repo(
        root,
        "card",
        findings=findings,
        score=scoring.score(findings),
        details=details,
        allowlisted=2,
        hidden_fakes=1,
        forge_info={
            "ci": "failure",
            "ci_number": 41,
            "protected": False,
            "alerts": 2,
            "open_items": 1,
            "default_branch": "main",
        },
    )
    bare = _repo(root, "bare", skipped={"forge-ci-failing": "offline mode"})
    tools = _tools(ScanResult(repos=[repo, bare]), root)

    card = tools.repo_card("card")
    assert card.score == repo.score and card.band == scoring.band(repo).value == "medium"
    assert card.counts == {"high": 1, "medium": 0, "low": 3}
    b = card.score_breakdown
    assert b is not None
    expected = scoring.breakdown(findings)
    assert [(r.severity, r.findings, r.points) for r in b.by_severity] == [
        (sev.value, n, lost) for sev, (n, lost) in expected.items() if n
    ]
    low_row = next(r for r in b.by_severity if r.severity == "low")
    assert low_row.capped and low_row.cap == 6 and low_row.points == 6  # 3 × 3 > cap 6
    assert b.guessed_high is not None and b.guessed_high.findings == 1
    d = scoring.deductions(findings)
    assert (b.high_points, b.minor_raw, b.minor) == (d.high, d.minor_raw, d.minor)
    assert card.hosting is not None
    assert card.hosting.model_dump() == {
        "ci": "failure",
        "ci_number": 41,
        "protected": False,
        "alerts": 2,
        "open_prs": 1,
        "default_branch": "main",
    }
    assert card.details.files == 12 and card.details.forge_stars == 3
    assert card.details.top_authors[0].name == "User <u***@user.abc>"
    assert card.details.forge_description == "contact u***@user.abc"
    assert (card.allowlisted, card.hidden_fakes) == (2, 1)
    assert EMAIL not in card.model_dump_json()

    empty = tools.repo_card("bare")
    assert empty.hosting is None and empty.hosting_note == "offline mode"
    assert empty.score_breakdown is not None and empty.score_breakdown.by_severity == []
    unchecked = _repo(root, "foreign", score=None, untrusted_owner=True)
    assert _tools(ScanResult(repos=[unchecked]), root).repo_card("foreign").score_breakdown is None


def test_summary_counts_delta_and_hosting_issues(tmp_path: Path) -> None:
    root = tmp_path / "projects"
    incomplete = Finding(
        check_id="scan-incomplete",
        severity=Severity.MEDIUM,
        category=Category.MAINTENANCE,
        title="Scan incomplete",
        message="gitleaks timed out",
    )
    repos = [
        _repo(root, "a", findings=[incomplete], allowlisted=2),
        _repo(root, "b", score=None, untrusted_owner=True),
        _repo(tmp_path / "elsewhere", "outside", allowlisted=5),  # outside the watched folders
    ]
    result = ScanResult(
        repos=repos,
        tool_version="0.0.0",
        hosting_issues={"gh": [f"token for {EMAIL} expired"]},
    )
    t1, t2 = datetime(2026, 12, 1, tzinfo=UTC), datetime(2026, 12, 2, tzinfo=UTC)
    entries = [
        history.HistoryEntry(ts=t1, repos=2, by_severity={Severity.HIGH: 1}, health=80, no_pulse=0),
        history.HistoryEntry(
            ts=t2, repos=2, by_severity={Severity.HIGH: 3, Severity.LOW: 1}, health=70, no_pulse=1
        ),
    ]
    out = _tools(result, root, entries=entries).last_scan_summary()
    assert out.repos == 2  # a repo outside the watched folders is not counted
    assert (out.unchecked, out.incomplete, out.allowlisted) == (1, 1, 2)
    assert out.medium == 1 and out.tool_version == "0.0.0" and out.cancelled is False
    assert out.started_at is not None
    assert out.hosting_issues == {"gh": ["token for u***@user.abc expired"]}
    # history only has totals for all repos: with a repo out of scope the delta would reveal its changes
    assert out.delta == {} and (out.delta_from, out.delta_to) == (None, None)
    # the server sees all repos (restricted to folders, nothing outside) → the delta is returned
    inside = ScanResult(repos=repos[:2], tool_version="0.0.0")
    seen = _tools(inside, root, entries=entries).last_scan_summary()
    assert seen.delta == {"high": 2, "low": 1, "no_pulse": 1}
    assert (seen.delta_from, seen.delta_to) == (t1.isoformat(), t2.isoformat())
    # without two recorded scans there is no delta
    single = _tools(inside, root, entries=entries[:1]).last_scan_summary()
    assert single.delta == {} and single.delta_from is None
    # without the folder restriction the outside repo counts too and the delta applies to all
    free = _tools(result, root, restrict=False, entries=entries).last_scan_summary()
    assert free.repos == 3 and free.delta == {"high": 2, "low": 1, "no_pulse": 1}


def test_list_repos_new_flags_and_states(tmp_path: Path) -> None:
    root = tmp_path / "projects"
    incomplete = Finding(
        check_id="scan-incomplete",
        severity=Severity.LOW,
        category=Category.MAINTENANCE,
        title="Scan incomplete",
        message="x",
    )
    remote = RemoteInfo(name="origin", url="https://git.example.ts.net/someone/proj.git")
    repos = [
        _repo(root, "local"),
        _repo(root, "backup", remotes=[remote], findings=[incomplete], archived=True),
        _repo(root, "remote", remotes=[remote], hosting_only=True),
    ]
    tools = _tools(ScanResult(repos=repos), root)

    def names(state: str) -> list[str]:
        return [r.name for r in tools.list_repos(state=state).repos]  # type: ignore[arg-type]

    assert names("no_remote") == ["local"]
    assert names("hosting_only") == ["remote"]
    assert names("incomplete") == ["backup"]
    backup = next(r for r in tools.list_repos().repos if r.name == "backup")
    assert backup.scan_incomplete and backup.archived and not backup.hosting_only


def test_allowlist_entries_kinds_stats_and_scope(tmp_path: Path) -> None:
    root = tmp_path / "projects"
    repos = [_repo(root, "visible"), _repo(tmp_path / "elsewhere", "hidden")]
    allow = [
        AllowEntry(hash="0" * 16, reason="general", check="stashes"),
        AllowEntry(
            hash="1" * 16,
            reason=f"sent by {EMAIL}",
            check="stashes",
            repo="visible",
            kind="false_positive",
        ),
        AllowEntry(
            hash="2" * 16, reason="test", check="large-files", repo="visible", kind="test_data"
        ),
        AllowEntry(
            hash="3" * 16, reason="foreign", check="stashes", repo="hidden", kind="false_positive"
        ),
    ]
    tools = _tools(ScanResult(repos=repos), root, allowlist=allow)

    out = tools.allowlist_entries()
    assert [e.fingerprint for e in out.entries] == ["0" * 16, "1" * 16, "2" * 16]
    assert out.entries[1].reason == "sent by u***@user.abc"
    assert out.entries[0].repo is None and out.entries[0].kind is None
    assert out.stats.total == 3
    assert out.stats.by_kind == {
        "false_positive": 1,
        "accepted_risk": 0,
        "test_data": 1,
        "none": 1,
    }
    assert [(n.check, n.count) for n in out.stats.noisy] == [("stashes", 1)]
    assert [e.fingerprint for e in tools.allowlist_entries(kind="none").entries] == ["0" * 16]
    assert tools.allowlist_entries(check_id="large-files").page.total == 1
    paged = tools.allowlist_entries(limit=2)
    assert paged.page.next_offset == 2 and len(paged.entries) == 2
    # without the folder restriction, the entry for the outside repo too
    everything = _tools(ScanResult(repos=repos), root, restrict=False, allowlist=allow)
    assert everything.allowlist_entries().stats.total == 4


def test_setup_overview_never_shows_tokens(tmp_path: Path) -> None:
    root = tmp_path / "projects"
    token = fx.fake_github_token(43)
    forges = [
        ForgeConfig(
            name="gh",
            type="github",
            user="someone",
            token_env="RD_TEST_TOKEN_VAR",
        ),
        ForgeConfig(
            name="git",
            type="forgejo",
            url="https://git.example.ts.net",
            token_cmd=f"echo {token}",
        ),
    ]
    result = ScanResult(hosting_issues={"git": ["unreachable"]})
    out = _tools(result, root, forges=forges).setup_overview()
    assert [r.path for r in out.roots] == [str(root)]
    gh, fj = out.hostings
    assert (gh.name, gh.type, gh.user, gh.token_source) == ("gh", "github", "someone", "env")
    assert (fj.url, fj.token_source, fj.issues) == (
        "https://git.example.ts.net",
        "cmd",
        ["unreachable"],
    )
    assert {t.id for t in out.tools} >= {"gitleaks"}
    assert all(t.source in ("system", "downloaded", "missing") for t in out.tools)
    assert out.mcp.network is False and out.mcp.restrict_to_roots is True
    dumped = out.model_dump_json()
    assert token not in dumped and "RD_TEST_TOKEN_VAR" not in dumped and "echo" not in dumped


@pytest.mark.usefixtures("allow_file")
def test_repo_status_sync_and_fix_branch_from_local_refs(tmp_path: Path) -> None:
    from repo_doctor.gitwrap import Git

    root = tmp_path / "projects"
    rb, _bare = fx.with_remote(root, "proj", ahead=2)
    rb.branch("repo-doctor/fixes-2026-12-18").checkout("repo-doctor/fixes-2026-12-18")
    rb.write(".gitignore", ".env\n").commit("chore(repo-doctor): gitignore-missing")
    rb.checkout("main")

    def no_fetch(self: Git, timeout: float = 0) -> None:
        raise AssertionError("MCP must not fetch")

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(Git, "fetch", no_fetch)
        repo = RepoResult(path=str(rb.path), name="proj", root=str(root))
        mirror = _repo(root, "copy", hosting_only=True)
        tools = _tools(ScanResult(repos=[repo, mirror]), root)
        status = tools.repo_status("proj")
        assert status.sync is not None
        assert (status.sync.state, status.sync.ahead, status.sync.behind) == ("ahead", 2, 0)
        assert status.sync.upstream == "origin/main" and not status.sync.can_fast_forward
        fix = status.fix_branch
        assert fix is not None
        assert fix.branch == "repo-doctor/fixes-2026-12-18" and fix.remote == "origin"
        assert fix.pushed is False and fix.default_branch == "main"
        assert [c.subject for c in fix.commits] == ["chore(repo-doctor): gitignore-missing"]
        # a hosting copy has no local git state
        copy = tools.repo_status("copy")
        assert copy.sync is None and copy.fix_branch is None
    assert json.loads(status.model_dump_json())["sync"]["state"] == "ahead"
