"""Hosting-only repos: cached copy, scanned like local clones, no writes."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import respx

from repo_doctor import mirrors
from repo_doctor.config import Config, ForgeConfig, RootConfig
from repo_doctor.forges.base import ForgeRepo
from repo_doctor.forges.urls import SshConfig
from repo_doctor.gitwrap import Git
from repo_doctor.scanner import NetServices, ScanEvent, Scanner, ScanOptions
from tests import factory as fx
from tests.factory import RepoBuilder, git
from tests.helpers import NOW
from tests.tui_helpers import make_app, notes

API = "https://api.github.com"


def upstream(tmp: Path, name: str, secret: bool = False) -> tuple[RepoBuilder, Path]:
    """A bare repo as the "hosting" (file://) and a working repo that pushes to it."""
    seed = RepoBuilder.create(tmp / f"{name}-seed")
    seed.write("README.md", f"# {name}\n").commit("init")
    if secret:
        seed.write("config/prod.env", f"AWS={fx.fake_aws_key()}\n").commit("oops")
        seed.remove("config/prod.env").write("README.md", "x").commit("fix")
    bare = tmp / "hosting" / f"{name}.git"
    bare.parent.mkdir(exist_ok=True)
    git(tmp, "clone", "-q", "--bare", str(seed.path), str(bare))
    git(seed.path, "remote", "add", "origin", str(bare))
    return seed, bare


def listing(*repos: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for r in repos:
        out.append(
            {
                "default_branch": "main",
                "private": True,
                "html_url": f"https://github.com/{r['full_name']}",
                "ssh_url": "",
                "fork": False,
                "size": 10,
                **r,
            }
        )
    return out


def setup(tmp: Path, monkeypatch: pytest.MonkeyPatch, **forge: Any) -> tuple[Config, Path, Path]:
    monkeypatch.setenv("GH_TOKEN_TEST", "ghp_" + "t" * 36)
    root = tmp / "projects"
    local = RepoBuilder.create(root / "local")
    local.write("README.md", "# local\n").commit()
    local.git("remote", "add", "origin", "git@github.com:someone/local.git")
    _, project = upstream(tmp, "project", secret=True)
    _, fork = upstream(tmp, "fork")
    respx.get(f"{API}/user/repos").respond(
        json=listing(
            {"full_name": "someone/local", "clone_url": "https://github.com/someone/local.git"},
            {"full_name": "someone/project", "clone_url": project.as_uri()},
            {"full_name": "someone/fork", "clone_url": fork.as_uri(), "fork": True},
            {"full_name": "someone/huge", "clone_url": fork.as_uri(), "size": 900 * 1024},
        )
    )
    respx.route(host="api.github.com").respond(404)
    cfg = Config(
        roots=[RootConfig(path=str(root))],
        forges=[ForgeConfig(name="githost", type="github", token_env="GH_TOKEN_TEST", **forge)],
    )
    return cfg, root, project


async def scan(cfg: Config, **options: Any) -> tuple[Any, list[ScanEvent]]:
    events: list[ScanEvent] = []
    net = NetServices.create(cfg)
    try:
        result = await Scanner(
            cfg,
            ScanOptions(now=NOW, jobs=2, **options),
            on_event=events.append,
            net=net,
            ssh_config=SshConfig(),
        ).run()
    finally:
        await net.aclose()
    return result, events


@respx.mock
async def test_hosting_only_repo_is_cloned_and_scanned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, allow_file: None
) -> None:
    # built-in scanner (the gitleaks result depends on its installed version)
    monkeypatch.setattr("repo_doctor.checks.secrets.gitleaks_available", lambda: False)
    cfg, _, project = setup(tmp_path, monkeypatch)
    result, events = await scan(cfg)
    repos = {r.name: r for r in result.repos}
    # a local clone is not cloned again, the fork and the huge repo are skipped
    assert set(repos) == {"local", "project"}
    assert not repos["local"].hosting_only
    hosted = repos["project"]
    copy = mirrors.mirror_path("githost", "someone/project")
    assert hosted.hosting_only and hosted.root == "githost:"
    assert Path(hosted.path) == copy.resolve() and (copy / "README.md").is_file()
    ids = {f.check_id for f in hosted.findings}
    assert "secrets-history" in ids  # the whole history, not just the working tree
    # local checks (changes, branches, hooks) do not run on the copy
    assert not ids & {"no-remote", "prepush-guard", "uncommitted", "stale-branches"}
    assert any("someone/huge" in w and "scan_max_mb" in w for w in result.warnings)
    assert any(e.kind == "mirror" and e.repo == "githost:someone/project" for e in events)
    assert next(e for e in events if e.kind == "discovered").total == 2

    # the next scan syncs the copy with the hosting (even after rewritten history)
    seed = RepoBuilder(tmp_path / "project-seed")
    seed.write("NEW.md", "x").commit("news")
    seed.git("push", "-q", "origin", "HEAD:main")
    await scan(cfg)
    assert (
        Git(copy).head_sha()
        == git(tmp_path, "--git-dir", str(project), "rev-parse", "main").strip()
    )


@respx.mock
async def test_copies_of_repos_gone_from_hosting_are_removed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, allow_file: None
) -> None:
    cfg, _, _ = setup(tmp_path, monkeypatch)
    await scan(cfg)
    copy = mirrors.mirror_path("githost", "someone/project")
    assert copy.is_dir()
    respx.get(f"{API}/user/repos").respond(json=[])
    result, _ = await scan(cfg)
    assert not copy.exists() and [r.name for r in result.repos] == ["local"]
    # an API outage does not delete copies
    respx.get(f"{API}/user/repos").respond(json=listing({"full_name": "someone/project"}))
    (copy.parent).mkdir(parents=True, exist_ok=True)
    git(tmp_path, "init", "-q", str(copy))
    respx.get(f"{API}/user/repos").respond(500)
    result, _ = await scan(cfg)
    assert copy.is_dir() and any("repository list cannot be loaded" in w for w in result.warnings)


@respx.mock
async def test_hosting_repos_can_be_turned_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, allow_file: None
) -> None:
    cfg, _, _ = setup(tmp_path, monkeypatch, scan_remote=False)
    result, _ = await scan(cfg)
    assert [r.name for r in result.repos] == ["local"]
    cfg.forges[0].scan_remote = True
    result, _ = await scan(cfg, hosting_repos=False)  # CLI --local-only / an explicit path
    assert [r.name for r in result.repos] == ["local"]
    result, _ = await scan(cfg, offline=True)
    assert [r.name for r in result.repos] == ["local"]
    assert not mirrors.mirrors_dir().exists()


@respx.mock
async def test_forks_and_limit_are_configurable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, allow_file: None
) -> None:
    cfg, _, _ = setup(tmp_path, monkeypatch, scan_forks=True, scan_max_mb=1000)
    cfg.ignore_repos = ["someone/project"]
    result, _ = await scan(cfg)
    assert {r.name for r in result.repos} == {"local", "fork", "huge"}


@respx.mock
async def test_clone_failure_is_a_warning(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg, _, _ = setup(tmp_path, monkeypatch)  # without allow_file: git refuses file://
    result, _ = await scan(cfg)
    assert [r.name for r in result.repos] == ["local"]
    assert any(
        "githost:someone/project" in w and "cannot be downloaded" in w for w in result.warnings
    )
    # hosting problems are gathered for the Hostings screen (not just a warning count)
    issues = result.hosting_issues["githost"]
    assert any("cannot be downloaded" in i and "someone/project" in i for i in issues)
    assert any("scan_max_mb" in i and "someone/huge" in i for i in issues)
    assert any("hosting does not know the repo" in i and "someone/local" in i for i in issues)


@respx.mock
async def test_forbidden_reason_reaches_hosting_issues(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, allow_file: None
) -> None:
    respx.get(f"{API}/repos/someone/local").respond(
        403, json={"message": "The 'someone' organization forbids access via a fine-grained token"}
    )
    cfg, _, _ = setup(tmp_path, monkeypatch)
    result, _ = await scan(cfg)
    (issue,) = [i for i in result.hosting_issues["githost"] if "someone/local" in i]
    assert "has no access" in issue and "forbids access" in issue and "1 repo (" in issue


def test_mirror_paths_stay_inside_cache(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        mirrors.mirror_path("githost", "../out")
    assert mirrors.identify(mirrors.mirror_path("githost", "a/b")) == ("githost", "a/b")
    assert mirrors.identify(tmp_path / "x") is None
    outside = tmp_path / "keep"
    outside.mkdir()
    with pytest.raises(ValueError):
        mirrors._remove(outside)
    assert outside.is_dir()
    repo = ForgeRepo("a/b", "main", False, clone_ssh="git@h:a/b.git", clone_https="https://h/a/b")
    assert mirrors.clone_url(ForgeConfig(name="x", type="github"), repo) == "git@h:a/b.git"
    https = ForgeConfig(name="x", type="github", clone_protocol="https")
    assert mirrors.clone_url(https, repo) == "https://h/a/b"


async def test_tui_refuses_writes_to_hosting_only_repo(tmp_path: Path) -> None:
    app = make_app(tmp_path)
    async with app.run_test(size=(100, 31)) as pilot:
        await pilot.pause()
        repo = app.result.repos[0]
        repo.hosting_only = True
        screens = len(app.screen_stack)
        app.open_fix(repo.path)
        app.open_publish(repo.path)
        await pilot.pause()
        assert len(app.screen_stack) == screens
        assert any("exists only on the hosting" in str(n.message) for n in notes(app))


async def test_tui_shows_hosting_issues(tmp_path: Path) -> None:
    from repo_doctor.tui.screens.forges import ForgesScreen
    from tests.tui_helpers import screen_text

    app = make_app(tmp_path)
    app.result.hosting_issues = {
        "github": ["the token has no access to the repo (hosting: X) – 3 repos (a/b)"]
    }
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.pause()
        header = screen_text(app)
        # the bar shows the problem itself, not just the hosting name and the key
        assert "⚠ GitHub:" in header and "the token has no access to the repo" in header
        assert "(Hostings," not in header
        app.push_screen(ForgesScreen())
        await pilot.pause()
        text = screen_text(app)
        assert "1 problem during the scan" in text
        assert "Problems from the last scan" in text and "has no access" in text


@respx.mock
async def test_rewritten_history_on_hosting_drops_old_tags_and_branches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, allow_file: None
) -> None:
    """After a force push the copy matches the hosting: deleted tags and branches and the
    old version of a moved tag are gone, so the old commits are no longer scanned."""
    monkeypatch.setattr("repo_doctor.checks.secrets.gitleaks_available", lambda: False)
    cfg, _, project = setup(tmp_path, monkeypatch)
    seed = RepoBuilder(tmp_path / "project-seed")
    seed.git("tag", "old", "HEAD~1")  # the commit with the secret
    seed.git("tag", "-a", "-m", "release", "moved", "HEAD~1")
    seed.git("branch", "wip", "HEAD~1")
    seed.git("push", "-q", "origin", "old", "moved", "wip")
    leaked = seed.git("rev-parse", "HEAD~1").strip()
    result, _ = await scan(cfg)
    hosted = next(r for r in result.repos if r.name == "project")
    assert "secrets-history" in {f.check_id for f in hosted.findings}

    # the history is rewritten on the hosting: a new root without the secret
    seed.git("checkout", "-q", "--orphan", "clean")
    seed.git("rm", "-rq", "--cached", ".")
    seed.write("README.md", "# clean\n").commit("clean start")
    seed.git("tag", "-f", "-a", "-m", "release", "moved")
    seed.git("push", "-q", "--force", "origin", "clean:main", "+moved")
    seed.git("push", "-q", "origin", "--delete", "old", "wip")

    result, _ = await scan(cfg)
    hosted = next(r for r in result.repos if r.name == "project")
    assert "secrets-history" not in {f.check_id for f in hosted.findings}
    copy = Git(mirrors.mirror_path("githost", "someone/project"))
    refs = set(copy.run("for-each-ref", "--format=%(refname)").split())
    assert refs == {"refs/heads/main", "refs/remotes/origin/main", "refs/tags/moved"} | (
        {"refs/remotes/origin/HEAD"} & refs
    )
    hosting = git(tmp_path, "--git-dir", str(project), "rev-parse", "moved^{commit}").strip()
    assert copy.run("rev-parse", "moved^{commit}").strip() == hosting
    # the old commits are gone from the copy, not only unreachable
    assert not copy.ok("cat-file", "-e", leaked)
    assert not copy.run("reflog", "--all", check=False).strip()


@respx.mock
async def test_ordinary_fetch_keeps_objects(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, allow_file: None
) -> None:
    """New commits on top of the old ones are not a rewrite: no gc on every scan."""
    cfg, _, _ = setup(tmp_path, monkeypatch)
    await scan(cfg)
    called: list[tuple[str, ...]] = []
    orig = Git.run

    def spy(self: Git, *args: str, **kw: Any) -> str:
        called.append(args)
        return orig(self, *args, **kw)

    monkeypatch.setattr(Git, "run", spy)
    seed = RepoBuilder(tmp_path / "project-seed")
    seed.write("NEW.md", "x").commit("news")
    seed.git("push", "-q", "origin", "HEAD:main")
    await scan(cfg)
    assert not [a for a in called if a[:1] == ("gc",)]
