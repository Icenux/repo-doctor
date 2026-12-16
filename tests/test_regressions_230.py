"""Průchod TUI na repech bez remote v anglickém rozhraní (#230)."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from repo_doctor import history, i18n, publish
from repo_doctor.config import Config, ConfigStore, RootConfig
from repo_doctor.forges.urls import SshConfig
from repo_doctor.gitwrap import Git
from repo_doctor.models import ScanResult, Severity
from repo_doctor.publish import PublishStatus
from repo_doctor.scanner import ScanEvent, Scanner, ScanOptions
from repo_doctor.scoring import deductions, score
from repo_doctor.tui import publish_view as pv
from repo_doctor.tui.app import RepoDoctorApp
from repo_doctor.tui.progress import repo_progress
from repo_doctor.tui.screens.detail import DetailScreen
from repo_doctor.tui.screens.dialogs import ConfirmDialog
from repo_doctor.tui.screens.publish import PublishScreen
from repo_doctor.tui.widgets.chrome import progress_text
from tests import factory as fx
from tests.factory import RepoBuilder
from tests.helpers import NOW
from tests.sample import F, repo, sample_result
from tests.tui_helpers import FakeTools, fake_factory, make_app, notes, screen_text

FIX = "repo-doctor/fixes-2026-12-15"


@pytest.fixture
def english() -> Iterator[None]:
    i18n.set_language("en")
    try:
        yield
    finally:
        i18n.set_language("cs")


def local_repo(tmp: Path, name: str = "proj", *, merged: bool) -> RepoBuilder:
    """Repo bez remote s opravnou větví; `merged` = už je ve výchozí větvi (0 commitů navíc)."""
    rb = RepoBuilder.create(tmp / name)
    rb.write("README.md", "# proj\n").commit("init")
    rb.git("checkout", "-q", "-b", FIX)
    rb.write(".gitignore", ".env\n").commit("chore(repo-doctor): gitignore-env")
    rb.git("checkout", "-q", "main")
    if merged:
        rb.git("merge", "-q", "--ff-only", FIX)
    return rb


def result_for(path: Path, **kw: Any) -> ScanResult:
    result = sample_result()
    result.repos[0].path = str(path)
    result.repos[0].remotes = []
    for k, v in kw.items():
        setattr(result.repos[0], k, v)
    return result


async def settle(app: RepoDoctorApp, pilot: Any) -> None:
    await pilot.pause(0.3)
    await app.workers.wait_for_complete()
    await pilot.pause()


# ----------------------------------------------------------------------------- 1. jazyk nálezů
async def test_scan_started_from_tui_in_english_has_english_findings(
    tmp_path: Path, english: None
) -> None:
    root = tmp_path / "projekty"
    leak = RepoBuilder.create(root / "leak")
    leak.write("config/prod.env", f"AWS={fx.fake_aws_key()}\n").commit()
    leak.remove("config/prod.env").write("README.md", "x").commit()
    app = make_app(tmp_path, config=f'[[roots]]\npath = "{root}"\n', offline=True)
    async with app.run_test(size=(120, 40)) as pilot:
        app.start_scan()
        await settle(app, pilot)
        found = app.result.repos[0]
        assert app.result.language == "en"
        history_msgs = [f.message for f in found.findings if f.check_id == "secrets-history"]
        assert history_msgs and all(" in commit " in m for m in history_msgs)
        assert not any("v commitu" in m for m in history_msgs)
        assert found.skipped["deps-vulnerable"] == "offline mode"
    # uložený sken nese jazyk – TUI v jiném jazyce ho nepoužije
    assert history.load_last_scan(language="en") is not None
    assert history.load_last_scan(language="cs") is None


def test_last_scan_in_other_or_unknown_language_is_stale(tmp_path: Path) -> None:
    f = tmp_path / "last.json"
    history.save_last_scan(ScanResult(language="cs"), f)
    assert history.load_last_scan(f, language="cs") is not None
    assert history.load_last_scan(f, language="en") is None
    assert history.load_last_scan(f) is not None  # bez jazyka (reporty, MCP) jako dřív
    history.save_last_scan(ScanResult(), f)  # starší cache bez jazyka
    assert history.load_last_scan(f, language="cs") is None


async def test_tui_drops_cache_in_other_language_and_scans_again(
    tmp_path: Path, english: None
) -> None:
    cached = sample_result().model_copy(update={"language": "cs"})
    history.save_last_scan(cached)
    fresh = sample_result().repos[:1]
    cfg = tmp_path / "config.toml"
    cfg.write_text('[[roots]]\npath = "~/projekty"\n')

    def make(**kw: Any) -> RepoDoctorApp:
        return RepoDoctorApp(
            store=ConfigStore(cfg),
            clock=lambda: NOW,
            update_checker=lambda: None,
            tools_backend=FakeTools(),
            tools_hint=False,
            history_delta={},
            scanner_factory=fake_factory(fresh, 0.01),
            **kw,
        )

    app = make()
    assert app.stale_cache and app.result.repos == []
    async with app.run_test(size=(120, 40)) as pilot:
        await settle(app, pilot)
        assert [r.name for r in app.result.repos] == [fresh[0].name]  # sken po startu sám
    # cache ve stejném jazyce se ukáže hned a bez skenu (scan_on_start je vypnutý)
    history.save_last_scan(sample_result().model_copy(update={"language": "en"}))
    same = make()
    assert not same.stale_cache and len(same.result.repos) == len(sample_result().repos)


# ----------------------------------------------------------------------------- 2. sloučená větev
def test_merged_fix_branch_is_not_pending(tmp_path: Path) -> None:
    rb = local_repo(tmp_path, merged=True)
    git = Git(rb.path)
    assert publish.fix_branch_state(git, Config()) is None
    assert publish.pending_fix_branches(git) == []
    st = publish.local_status(git, Config())
    assert st.branch is None and "už sloučená do main" in st.local_note
    assert st.no_remote and st.local_only


def test_older_unmerged_branch_wins_over_merged_newer_one(tmp_path: Path) -> None:
    rb = local_repo(tmp_path, merged=False)
    older = FIX
    rb.git("checkout", "-q", "-b", "repo-doctor/fixes-2026-12-16", "main")
    rb.git("commit", "-q", "--allow-empty", "-m", "chore(repo-doctor): x")
    rb.git("checkout", "-q", "main")
    rb.git("merge", "-q", "--ff-only", "repo-doctor/fixes-2026-12-16")
    git = Git(rb.path)
    assert publish.fix_branch_state(git, Config()) == (older, None)
    assert publish.resolve_branch(git, None) == older
    st = publish.local_status(git, Config())
    assert st.branch == older and len(st.commits) == 1


async def test_overview_does_not_count_merged_branch_as_waiting(tmp_path: Path) -> None:
    rb = local_repo(tmp_path, merged=True)
    app = make_app(tmp_path, result=result_for(rb.path))
    async with app.run_test(size=(160, 48)) as pilot:
        app.load_fix_branches()
        await settle(app, pilot)
        assert str(rb.path) not in app.fix_branches
        text = screen_text(app)
        assert "čeká na lokální merge" not in text
        assert "čeká na merge" not in text


# ----------------------------------------------------------------------------- 3. Odeslání bez remote
def test_publish_view_without_remote_is_local_merge_only() -> None:
    st = PublishStatus(branch=FIX, default="main", no_remote=True, can_merge_local=True)
    cards = pv.cards(st)
    assert [c.state for c in cards] == ["off", "off", "off", "current", "off"]
    assert pv.current(cards) == 3 and cards[3].action == "publish_merge_local"
    blocks = dict(pv.next_step(st, lambda a: {"publish_merge_local": "L"}.get(a, "?")))
    assert "(L)" in blocks["DALŠÍ KROK"] and "NECHCEŠ ČEKAT" not in blocks
    assert [s for _w, s, _t in pv.timeline(st)] == ["done", "off", "todo"]
    blocked = PublishStatus(
        branch=FIX, default="main", no_remote=True, merge_local_note="Větev main je jinde."
    )
    assert pv.cards(blocked)[3].state == "fail"
    assert "Větev main je jinde." in dict(pv.next_step(blocked, str))["DALŠÍ KROK"]


def test_progress_without_remote_has_no_push_step() -> None:
    labels = [s.label for s in repo_progress(PublishStatus(no_remote=True))]
    assert labels == ["sken", "léčba", "lokální merge"]
    steps = repo_progress(PublishStatus(branch=FIX, no_remote=True))
    assert [s.state for s in steps] == ["done", "done", "current"]
    # repo s remote má dál celou cestu
    assert len(repo_progress(PublishStatus(branch=FIX, remote="origin", pushed=False))) == 6


async def test_publish_page_without_remote_is_consistent(tmp_path: Path) -> None:
    rb = local_repo(tmp_path, merged=False)
    app = make_app(tmp_path, result=result_for(rb.path))
    async with app.run_test(size=(160, 48)) as pilot:
        await pilot.press("enter")
        await pilot.pause()
        await pilot.press("p")
        await settle(app, pilot)
        screen = app.screen
        assert isinstance(screen, PublishScreen)
        keys = [k[0] if isinstance(k, tuple) else k for k in screen._keys()]
        assert "publish_merge_local" in keys
        assert not {"publish_auto", "publish_push", "publish_push_default"} & set(keys)
        crumbs = screen.chrome_right(200)
        assert crumbs is not None and "lokální merge" in crumbs.plain
        assert "push" not in crumbs.plain
        text = screen_text(app)
        assert "NECHCEŠ ČEKAT" not in text and "lokálně (L)" in text
        await pilot.press("D")  # automatické odeslání bez remote nejde – jen upozornění
        await settle(app, pilot)
        assert not isinstance(app.screen, ConfirmDialog)
        assert any("Zbývá lokální merge (L)" in n.message for n in notes(app))


# ----------------------------------------------------------------------------- 4. karta = léčba
async def test_card_follows_rescan_like_treatment(tmp_path: Path) -> None:
    pinned = F("ci-security", "akce není připnutá", path=".github/workflows/ci.yml")
    before = repo("proj", "projekty", [pinned.model_copy(update={"fixable": False})])
    after = before.model_copy(update={"findings": [pinned.model_copy(update={"fixable": True})]})
    result = ScanResult(repos=[before])
    app = make_app(tmp_path, result=result, scanner_factory=fake_factory([after], 0.01))
    async with app.run_test(size=(160, 48)) as pilot:
        await pilot.press("enter")
        await pilot.pause()
        assert isinstance(app.screen, DetailScreen)
        assert "RUČNĚ · 1" in screen_text(app)
        app.start_scan(before.path)  # klávesa r na kartě
        await settle(app, pilot)
        assert isinstance(app.screen, DetailScreen)
        text = screen_text(app)
        assert "OPRAVÍ LÉČBA · 1" in text and "RUČNĚ" not in text


async def test_card_ignores_rescan_of_other_repo(tmp_path: Path) -> None:
    result = sample_result()
    app = make_app(tmp_path, result=result)
    async with app.run_test(size=(160, 48)) as pilot:
        await pilot.press("enter")
        await pilot.pause()
        screen = app.screen
        assert isinstance(screen, DetailScreen)
        calls: list[int] = []
        screen.render_all = lambda: calls.append(1)  # type: ignore[method-assign]
        other = result.repos[1]
        app._on_scan_event(ScanEvent("repo_done", total=1, done=1, repo=other.name, result=other))
        assert calls == []
        app._on_scan_event(
            ScanEvent("repo_done", total=1, done=1, repo="x", result=result.repos[0])
        )
        assert calls == [1]


# ----------------------------------------------------------------------------- 5. rozpad skóre
def test_deductions_add_up_to_the_score() -> None:
    minor = [
        *(F("docker-hygiene", f"d{i}", Severity.MEDIUM) for i in range(3)),
        *(F("deps-unpinned", f"u{i}", Severity.LOW) for i in range(4)),
    ]
    d = deductions(minor)
    assert d.high == 0 and d.minor_raw == 18 + 6  # strop kontroly: ◆ 18, ● 6
    assert score(minor) == 100 - d.minor
    high = [*minor, *(F("secrets-tree", f"s{i}", Severity.HIGH) for i in range(3))]
    assert deductions(high).high == 50 and 1 <= score(high) <= 39


async def test_card_explains_caps_and_band(tmp_path: Path) -> None:
    findings = [
        *(F("secrets-tree", f"s{i}", Severity.HIGH) for i in range(3)),
        *(F("docker-hygiene", f"d{i}", Severity.MEDIUM) for i in range(12)),
    ]
    r = repo("proj", "projekty", findings)
    r.score = score(findings)
    app = make_app(tmp_path, result=ScanResult(repos=[r]))
    async with app.run_test(size=(160, 48)) as pilot:
        await pilot.press("enter")
        await pilot.pause()
        text = screen_text(app).replace("\n", "")  # úseky různých stylů jsou zvlášť
        assert "3 ▲ −50" in text and "12 ◆ −18" in text
        assert "jedna kontrola nejvýš ▲−50 ◆−18" in text
        assert f"◆● dohromady −{deductions(findings).minor} (nejvýš −60)" in text
        assert "s ▲ skóre 1–39" in text


# ----------------------------------------------------------------------------- 6. drobnosti
async def test_offline_scan_of_repo_without_remote_says_no_remote(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "solo")
    rb.write("main.py", "print(1)\n").commit()
    cfg = Config(roots=[RootConfig(path=str(rb.path))])
    res = (
        await Scanner(cfg, ScanOptions(offline=True, now=NOW), ssh_config=SshConfig()).run()
    ).repos[0]
    assert res.skipped["forge-ci-failing"] == "repo nemá remote"
    assert res.skipped["deps-vulnerable"] == "offline režim"


async def test_progress_keeps_labels_when_they_fit(tmp_path: Path, english: None) -> None:
    app = make_app(tmp_path)
    async with app.run_test(size=(120, 40)):
        steps = repo_progress(PublishStatus(branch=FIX, remote="origin", pushed=False))
        full = progress_text(app, steps, 80).plain
        assert full.startswith("✓ scan ── ✓ treatment ── ● push")
        narrower = progress_text(app, steps, 56).plain  # pravý sloupec náhledu
        assert "treatment" in narrower and "merge" in narrower and len(narrower) <= 56
        assert progress_text(app, steps, 20).plain == "✓ ✓ ● ○ ○ ○"


# ----------------------------------------------------------------------------- dozvuky #230
async def test_card_score_rule_wraps_at_100_columns(tmp_path: Path, english: None) -> None:
    """Na 100 sloupcích se vysvětlení skóre neuřízne – pokračuje na dalším řádku."""
    findings = [
        *(F("secrets-tree", f"s{i}", Severity.HIGH) for i in range(3)),
        *(F("docker-hygiene", f"d{i}", Severity.MEDIUM) for i in range(12)),
    ]
    r = repo("proj", "projekty", findings)
    r.score = score(findings)
    app = make_app(tmp_path, result=ScanResult(repos=[r]))
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.press("enter")
        await pilot.pause()
        text = screen_text(app)
        assert "one check at most ▲−50 ◆−18" in text
        assert "(at most −60)" in text
        assert "with ▲ the score is 1–39" in text


async def test_preview_without_fix_branch_says_nothing_to_publish(tmp_path: Path) -> None:
    rb = local_repo(tmp_path, merged=True)
    app = make_app(tmp_path, result=result_for(rb.path))
    async with app.run_test(size=(160, 48)) as pilot:
        await settle(app, pilot)
        text = screen_text(app)
        assert "odeslání: není co odeslat" in text
        assert "zatím žádná větev" not in text


def test_mcp_summary_tells_language_of_finding_texts(tmp_path: Path, english: None) -> None:
    from repo_doctor.mcpserver import RepoDoctorTools

    saved = sample_result()
    saved.language = "cs"
    tools = RepoDoctorTools(Config(), load=lambda: saved, save=None)
    out = tools.last_scan_summary()
    assert out.language == "cs"
    assert "'cs'" in out.warnings[0] and "`scan`" in out.warnings[0]
    saved.language = "en"
    assert not any("Finding texts" in w for w in tools.last_scan_summary().warnings)
    saved.language = ""  # sken uložený starší verzí: jazyk neznámý, bez varování
    out = tools.last_scan_summary()
    assert out.language is None and not any("Finding texts" in w for w in out.warnings)
