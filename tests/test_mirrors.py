"""Repa jen na hostingu: kopie v mezipaměti, sken jako u lokálních klonů, žádné zápisy."""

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
from tests.tui_helpers import make_app

API = "https://api.github.com"


def upstream(tmp: Path, name: str, secret: bool = False) -> tuple[RepoBuilder, Path]:
    """Bare repo jako „hosting“ (file://) a pracovní repo, ze kterého se do něj pushuje."""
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
    root = tmp / "projekty"
    local = RepoBuilder.create(root / "local")
    local.write("README.md", "# local\n").commit()
    local.git("remote", "add", "origin", "git@github.com:nekdo/local.git")
    _, projekt = upstream(tmp, "projekt", secret=True)
    _, fork = upstream(tmp, "fork")
    respx.get(f"{API}/user/repos").respond(
        json=listing(
            {"full_name": "nekdo/local", "clone_url": "https://github.com/nekdo/local.git"},
            {"full_name": "nekdo/projekt", "clone_url": projekt.as_uri()},
            {"full_name": "nekdo/fork", "clone_url": fork.as_uri(), "fork": True},
            {"full_name": "nekdo/huge", "clone_url": fork.as_uri(), "size": 900 * 1024},
        )
    )
    respx.route(host="api.github.com").respond(404)
    cfg = Config(
        roots=[RootConfig(path=str(root))],
        forges=[ForgeConfig(name="githost", type="github", token_env="GH_TOKEN_TEST", **forge)],
    )
    return cfg, root, projekt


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
    # vestavěný skener (výsledek gitleaksu závisí na jeho verzi v systému)
    monkeypatch.setattr("repo_doctor.checks.secrets.gitleaks_available", lambda: False)
    cfg, _, projekt = setup(tmp_path, monkeypatch)
    result, events = await scan(cfg)
    repos = {r.name: r for r in result.repos}
    # lokální klon se neklonuje znovu, fork a velké repo se přeskočí
    assert set(repos) == {"local", "projekt"}
    assert not repos["local"].hosting_only
    hosted = repos["projekt"]
    copy = mirrors.mirror_path("githost", "nekdo/projekt")
    assert hosted.hosting_only and hosted.root == "githost:"
    assert Path(hosted.path) == copy.resolve() and (copy / "README.md").is_file()
    ids = {f.check_id for f in hosted.findings}
    assert "secrets-history" in ids  # celá historie, ne jen pracovní strom
    # lokální kontroly (změny, větve, hooky) se u kopie nespouští
    assert not ids & {"no-remote", "prepush-guard", "uncommitted", "stale-branches"}
    assert any("nekdo/huge" in w and "scan_max_mb" in w for w in result.warnings)
    assert any(e.kind == "mirror" and e.repo == "githost:nekdo/projekt" for e in events)
    assert next(e for e in events if e.kind == "discovered").total == 2

    # další sken kopii srovná s hostingem (i po přepsané historii)
    seed = RepoBuilder(tmp_path / "projekt-seed")
    seed.write("NEW.md", "x").commit("novinka")
    seed.git("push", "-q", "origin", "HEAD:main")
    await scan(cfg)
    assert (
        Git(copy).head_sha()
        == git(tmp_path, "--git-dir", str(projekt), "rev-parse", "main").strip()
    )


@respx.mock
async def test_copies_of_repos_gone_from_hosting_are_removed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, allow_file: None
) -> None:
    cfg, _, _ = setup(tmp_path, monkeypatch)
    await scan(cfg)
    copy = mirrors.mirror_path("githost", "nekdo/projekt")
    assert copy.is_dir()
    respx.get(f"{API}/user/repos").respond(json=[])
    result, _ = await scan(cfg)
    assert not copy.exists() and [r.name for r in result.repos] == ["local"]
    # výpadek API kopie nemaže
    respx.get(f"{API}/user/repos").respond(json=listing({"full_name": "nekdo/projekt"}))
    (copy.parent).mkdir(parents=True, exist_ok=True)
    git(tmp_path, "init", "-q", str(copy))
    respx.get(f"{API}/user/repos").respond(500)
    result, _ = await scan(cfg)
    assert copy.is_dir() and any("seznam rep" in w for w in result.warnings)


@respx.mock
async def test_hosting_repos_can_be_turned_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, allow_file: None
) -> None:
    cfg, _, _ = setup(tmp_path, monkeypatch, scan_remote=False)
    result, _ = await scan(cfg)
    assert [r.name for r in result.repos] == ["local"]
    cfg.forges[0].scan_remote = True
    result, _ = await scan(cfg, hosting_repos=False)  # CLI --local-only / zadaná cesta
    assert [r.name for r in result.repos] == ["local"]
    result, _ = await scan(cfg, offline=True)
    assert [r.name for r in result.repos] == ["local"]
    assert not mirrors.mirrors_dir().exists()


@respx.mock
async def test_forks_and_limit_are_configurable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, allow_file: None
) -> None:
    cfg, _, _ = setup(tmp_path, monkeypatch, scan_forks=True, scan_max_mb=1000)
    cfg.ignore_repos = ["nekdo/projekt"]
    result, _ = await scan(cfg)
    assert {r.name for r in result.repos} == {"local", "fork", "huge"}


@respx.mock
async def test_clone_failure_is_a_warning(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg, _, _ = setup(tmp_path, monkeypatch)  # bez allow_file: file:// git odmítne
    result, _ = await scan(cfg)
    assert [r.name for r in result.repos] == ["local"]
    assert any("githost:nekdo/projekt" in w and "nejde stáhnout" in w for w in result.warnings)
    # problémy hostingu jsou pohromadě pro obrazovku Hostingy (ne jen počet varování)
    issues = result.hosting_issues["githost"]
    assert any("nejde stáhnout" in i and "nekdo/projekt" in i for i in issues)
    assert any("scan_max_mb" in i and "nekdo/huge" in i for i in issues)
    assert any("hosting repo nezná" in i and "nekdo/local" in i for i in issues)


@respx.mock
async def test_forbidden_reason_reaches_hosting_issues(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, allow_file: None
) -> None:
    respx.get(f"{API}/repos/nekdo/local").respond(
        403, json={"message": "The 'nekdo' organization forbids access via a fine-grained token"}
    )
    cfg, _, _ = setup(tmp_path, monkeypatch)
    result, _ = await scan(cfg)
    (issue,) = [i for i in result.hosting_issues["githost"] if "nekdo/local" in i]
    assert "token přístup" in issue and "forbids access" in issue and "1 rep" in issue


def test_mirror_paths_stay_inside_cache(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        mirrors.mirror_path("githost", "../ven")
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
        assert any("jen na hostingu" in str(n.message) for n in app._notifications)


async def test_tui_shows_hosting_issues(tmp_path: Path) -> None:
    from repo_doctor.tui.screens.forges import ForgesScreen
    from tests.tui_helpers import screen_text

    app = make_app(tmp_path)
    app.result.hosting_issues = {"github": ["k repu nemá token přístup (hosting: X) – 3 rep (a/b)"]}
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.pause()
        header = screen_text(app)
        # lišta ukáže samotný problém, ne jen název hostingu a klávesu
        assert "⚠ GitHub:" in header and "k repu nemá token přístup" in header
        assert "(Hostingy," not in header
        app.push_screen(ForgesScreen())
        await pilot.pause()
        text = screen_text(app)
        assert "1 problém při skenu" in text
        assert "Problémy z posledního skenu" in text and "nemá token přístup" in text
