"""Duplicate clones: the same remote (SSH and HTTPS, alias) or a root commit without a remote."""

from __future__ import annotations

from pathlib import Path

from repo_doctor.checks.duplicates import duplicate_groups, remote_key
from repo_doctor.config import Config, RootConfig
from repo_doctor.forges.urls import SshConfig
from repo_doctor.models import RemoteInfo, RepoResult
from repo_doctor.scanner import Scanner, ScanOptions
from repo_doctor.tui.triage_model import TriageState, build_groups
from tests.factory import RepoBuilder, git
from tests.sample import NOW


def _clone_pair(tmp_path: Path) -> tuple[Path, list[RepoBuilder]]:
    root = tmp_path / "projects"
    a = RepoBuilder.create(root / "work" / "proj")
    a.write("a.txt", "a").commit("init")
    a.remote("origin", "git@github.com:Me/Proj.git")
    b = RepoBuilder.create(root / "old" / "proj")
    git(b.path, "pull", "-q", str(a.path), "main")
    b.remote("origin", "https://github.com/me/proj")
    b.write("in-progress.txt", "x")  # uncommitted changes
    c = RepoBuilder.create(root / "other")
    c.write("x", "x").commit()
    c.remote("origin", "https://github.com/me/other.git")
    # no remote, same root
    d = RepoBuilder.create(root / "local-1")
    d.write("r", "r").commit("root")
    e = RepoBuilder.create(root / "local-2")
    git(e.path, "pull", "-q", str(d.path), "main")
    git(a.path, "worktree", "add", "-q", str(root / "proj-feature"), "-b", "feature")
    return root, [a, b, c, d, e]


async def test_scanner_reports_duplicates(tmp_path: Path) -> None:
    root, builders = _clone_pair(tmp_path)
    before = [b.snapshot() for b in builders]
    cfg = Config(roots=[RootConfig(path=str(root))])
    result = await Scanner(cfg, ScanOptions(offline=True, now=NOW), ssh_config=SshConfig()).run()
    by_name = {r.path.split("projects/")[-1]: r for r in result.repos}
    dup = {
        k: [f for f in r.findings if f.check_id == "duplicate-clone"] for k, r in by_name.items()
    }
    assert len(dup["work/proj"]) == 1 and len(dup["old/proj"]) == 1
    assert dup["other"] == []
    assert len(dup["local-1"]) == 1 and len(dup["local-2"]) == 1
    # a copy without a remote is not offered for deletion (unpushed commits cannot be counted)
    assert {dup[k][0].data["removable"] for k in ("local-1", "local-2")} == {"no"}
    assert dup["proj-feature"] == []  # a git worktree is not a duplicate clone
    old = dup["old/proj"][0]
    assert "github.com/me/proj" in old.message
    assert old.data["removable"] == "no"  # has uncommitted changes
    assert "uncommitted 1" in str(old.data["compare"])
    # the score counts the new finding, repos unchanged
    assert by_name["work/proj"].score is not None and by_name["work/proj"].score < 100
    assert [b.snapshot() for b in builders] == before


async def test_single_repo_scan_does_not_report_duplicates(tmp_path: Path) -> None:
    from repo_doctor.discovery import discover

    root, _ = _clone_pair(tmp_path)
    cfg = Config(roots=[RootConfig(path=str(root))])
    repos = discover(cfg.roots).repos
    result = await Scanner(cfg, ScanOptions(offline=True, now=NOW), ssh_config=SshConfig()).run(
        cfg.roots, repos[:1]
    )
    assert all(f.check_id != "duplicate-clone" for r in result.repos for f in r.findings)


async def test_disabled_check(tmp_path: Path) -> None:
    root, _ = _clone_pair(tmp_path)
    cfg = Config(roots=[RootConfig(path=str(root))])
    cfg.checks.disabled = ["duplicate-clone"]
    result = await Scanner(cfg, ScanOptions(offline=True, now=NOW), ssh_config=SshConfig()).run()
    assert all(f.check_id != "duplicate-clone" for r in result.repos for f in r.findings)


def test_remote_key_normalization() -> None:
    def repo(url_host: str, path: str, name: str = "origin") -> RepoResult:
        return RepoResult(
            path="/x",
            name="x",
            root="~",
            remotes=[RemoteInfo(name=name, url="u", host=url_host, owner_path=path)],
        )

    assert remote_key(repo("GitHub.com.", "Me/Proj.git")) == "github.com/me/proj"
    assert remote_key(repo("github.com", "me/proj")) == "github.com/me/proj"
    assert remote_key(repo("ssh.github.com", "me/proj")) == "github.com/me/proj"
    assert remote_key(RepoResult(path="/y", name="y", root="~")) is None


def test_untrusted_and_triage_grouping() -> None:
    from repo_doctor.models import ScanResult

    def r(path: str, host: str | None, untrusted: bool = False) -> RepoResult:
        remotes = [RemoteInfo(name="origin", url="u", host=host, owner_path="me/p")] if host else []
        return RepoResult(
            path=path, name=path, root="~", remotes=remotes, untrusted_owner=untrusted
        )

    result = ScanResult(repos=[r("/a", "github.com"), r("/b", "github.com", True), r("/c", None)])
    assert duplicate_groups(result) == []  # a foreign owner does not count
    state = TriageState(group_by="remote")
    groups = build_groups(result, state)
    labels = sorted(g.label for g in groups)
    assert labels == ["github.com/me/p", "no remote"]
