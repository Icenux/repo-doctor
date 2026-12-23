"""Dashboard (#285): tab name, filter colours, hiding the preview, guessed HIGH in the list and plural forms."""

from __future__ import annotations

import tomllib
from pathlib import Path

from repo_doctor.models import Confidence, Finding, RepoResult, ScanResult, Severity
from repo_doctor.scoring import Band, band, score
from repo_doctor.tui.next_step import now_label, secrets_text
from repo_doctor.tui.screens.dashboard import DashboardScreen, SideBar, TriageList
from repo_doctor.tui.theme import PALETTE
from repo_doctor.tui.triage_model import Filters, TriageState, build_groups, matches
from repo_doctor.tui.widgets.triage import Columns, only_guessed_high, repo_row
from tests.sample import NOW, F, repo
from tests.tui_helpers import make_app, screen_text


def _guess(f: Finding) -> Finding:
    return f.model_copy(update={"confidence": Confidence.GUESS})


def _guessed_repo() -> RepoResult:
    """Repo whose only HIGH finding is a guess: MED group, but a one in the ▲ column."""
    findings = [
        _guess(F("secrets-tree", "sample key in a guide · docs/setup.md", path="docs/setup.md")),
        F("ci-missing", "repo has no CI"),
    ]
    return repo("guessed", "projects", findings)


def _sure_repo() -> RepoResult:
    findings = [F("secrets-tree", "key in configuration · app.env", path="app.env")]
    return repo("sure", "projects", findings)


def _result(*repos: RepoResult) -> ScanResult:
    return ScanResult(started_at=NOW, finished_at=NOW, repos=list(repos))


# ---------------------------------------------------------------------- guessed HIGH (point 8)
def test_guessed_high_repo_is_med_and_marked_in_list() -> None:
    guessed, sure = _guessed_repo(), _sure_repo()
    assert guessed.counts()[Severity.HIGH] == 1 and band(guessed) is Band.MEDIUM
    assert only_guessed_high(guessed) and not only_guessed_high(sure)
    cols = Columns(width=140, show_activity=False, show_host=True)
    row = repo_row(guessed, cols, PALETTE).plain
    sure_row = repo_row(sure, cols, PALETTE).plain
    assert " 1? " in row  # ▲? as on the repo card
    assert "?" not in sure_row
    # the mark replaces a space, columns stay aligned
    assert len(row) == len(sure_row)


def test_repo_without_high_has_no_mark() -> None:
    clean = repo("no-high", "projects", [F("ci-missing", "repo has no CI")])
    assert not only_guessed_high(clean)
    assert (
        "?"
        not in repo_row(
            clean, Columns(width=140, show_activity=False, show_host=True), PALETTE
        ).plain
    )


def test_high_filter_matches_high_group() -> None:
    """The ▲ HIGH filter shows the same repos as the HIGH group; a guessed HIGH belongs to MED (#252)."""
    result = _result(_guessed_repo(), _sure_repo())
    groups = {g.key: [r.name for r in g.repos] for g in build_groups(result, TriageState())}
    assert groups == {"high": ["sure"], "medium": ["guessed"]}
    high = [r.name for r in result.repos if matches(r, Filters(min_severity=Severity.HIGH))]
    med = [r.name for r in result.repos if matches(r, Filters(min_severity=Severity.MEDIUM))]
    assert high == groups["high"]
    assert sorted(med) == ["guessed", "sure"]  # "MED and above"


async def test_sidebar_high_count_equals_group_and_uses_severity_colours(tmp_path: Path) -> None:
    result = _result(_guessed_repo(), _sure_repo())
    app = make_app(tmp_path, result=result)
    async with app.run_test(size=(150, 40)) as pilot:
        await pilot.pause()
        sb = app.screen.query_one(SideBar)
        rows = {o.id: o.prompt for o in sb.options if o.id and o.id.startswith("f:sev:")}
        high = rows["f:sev:high"].plain  # type: ignore[union-attr]
        med = rows["f:sev:medium"].plain  # type: ignore[union-attr]
        assert "▲ HIGH" in high and high.split()[3] == "1", high  # same as the HIGH · 1 group
        assert "◆ MED" in med and med.split()[3] == "1", med
        for sev in Severity:
            prompt = rows[f"f:sev:{sev.value}"]
            colours = {
                str(span.style.color.name)
                for span in prompt.spans  # type: ignore[union-attr]
                if not isinstance(span.style, str) and span.style.color is not None
            }
            assert PALETTE.severity(sev) in colours, sev
        assert "HIGH · 1" in screen_text(app)


# ---------------------------------------------------------------------- preview (point 6)
async def test_preview_toggle_saves_ui_config_and_gives_rows_to_list(tmp_path: Path) -> None:
    app = make_app(tmp_path)
    async with app.run_test(size=(150, 45)) as pilot:
        await pilot.pause()
        screen = app.screen
        assert isinstance(screen, DashboardScreen)
        preview = screen.query_one("#preview")
        lst = screen.query_one(TriageList)
        assert preview.display and "PREVIEW" in screen_text(app)
        assert "preview" in screen_text(app)  # key in the bottom bar
        rows = lst.size.height
        await pilot.press("v")
        await pilot.pause()
        assert not preview.display and "PREVIEW ·" not in screen_text(app)
        assert lst.size.height > rows  # the list got the preview's rows
        saved = tomllib.loads((tmp_path / "config.toml").read_text("utf-8"))
        assert saved["ui"]["show_preview"] is False
        assert app.config.ui.show_preview is False
        await pilot.press("v")
        await pilot.pause()
        assert preview.display and lst.size.height == rows
        saved = tomllib.loads((tmp_path / "config.toml").read_text("utf-8"))
        assert saved["ui"]["show_preview"] is True


async def test_preview_hidden_from_config_on_start(tmp_path: Path) -> None:
    from tests.tui_helpers import CONFIG

    app = make_app(tmp_path, config=CONFIG + "\n[ui]\nshow_preview = false\n")
    async with app.run_test(size=(150, 45)) as pilot:
        await pilot.pause()
        assert not app.screen.query_one("#preview").display
        assert "PREVIEW ·" not in screen_text(app)


async def test_preview_key_remappable_and_in_help(tmp_path: Path) -> None:
    from tests.tui_helpers import CONFIG

    app = make_app(tmp_path, config=CONFIG + '\n[keys]\ntoggle_preview = "V"\n')
    async with app.run_test(size=(150, 45)) as pilot:
        await pilot.pause()
        await pilot.press("v")
        await pilot.pause()
        assert app.screen.query_one("#preview").display  # v no longer toggles the preview
        await pilot.press("V")
        await pilot.pause()
        assert not app.screen.query_one("#preview").display
        await pilot.press("question_mark")
        await pilot.pause()
        from repo_doctor.tui.screens.help import HelpScreen
        from tests.test_help import body_text

        assert isinstance(app.screen, HelpScreen)
        help_text = " ".join(body_text(app.screen).split())
        assert "V preview below the list: hide / show" in help_text


def test_show_preview_defaults_to_true() -> None:
    from repo_doctor.config import Config

    assert Config().ui.show_preview is True


# ---------------------------------------------------------------------- name (points 1, 2)
async def test_dashboard_name_in_tabs_crumbs_and_palette(tmp_path: Path) -> None:
    from repo_doctor.tui.commands import RepoCommands

    app = make_app(tmp_path)
    async with app.run_test(size=(150, 45)) as pilot:
        await pilot.pause()
        from repo_doctor.tui.widgets.chrome import TopBar

        text = screen_text(app)
        tabs, crumbs = str(app.screen.query_one(TopBar).content).split("\n")
        assert "Dashboard" in text and "Overview" not in text
        assert "repo-doctor" not in tabs  # #285: the app name is not in the bar
        assert tabs.startswith(" 0 Dashboard ") and crumbs.startswith("Dashboard › ")
        names = [name for name, _cb, _help in RepoCommands._commands(_FakeProvider(app))]  # type: ignore[arg-type]
        assert any(n.startswith("Dashboard: ") for n in names)
        assert not any(n.startswith("Overview") for n in names)


class _FakeProvider:
    """Only what `RepoCommands._commands` needs (without the palette screen)."""

    def __init__(self, app: object) -> None:
        self.rd = app

    def _dash(self, action: str) -> None: ...

    def _category(self, cat: object) -> None: ...


def test_keymap_context_renamed() -> None:
    from repo_doctor.keymap import CONTEXTS, grouped

    assert "Dashboard (triage)" in grouped()
    assert CONTEXTS["dashboard"] == "Dashboard (triage)"


# ---------------------------------------------------------------------- plural forms (point 7)
def test_secrets_and_ci_singular_and_plural() -> None:
    assert secrets_text(1) == "1 secret by hand"
    assert secrets_text(2) == "2 secrets by hand"
    assert now_label("ci", 1) == "1 PR waiting for CI"
    assert now_label("ci", 5) == "5 PRs waiting for CI"


def test_next_step_and_preview_use_singular() -> None:
    from repo_doctor.tui.next_step import next_step
    from repo_doctor.tui.widgets.triage import preview_text

    r = _sure_repo()
    step = next_step(r)
    preview = preview_text(r, 120, PALETTE).plain
    assert step.text == "card · 1 secret by hand"
    assert "1 secret by hand" in preview and "secrets by hand" not in preview


# ---------------------------------------------------------------------- summary (point 5)
async def test_summary_box_has_no_pulse_term(tmp_path: Path) -> None:
    app = make_app(tmp_path)
    async with app.run_test(size=(150, 45)) as pilot:
        await pilot.pause()
        text = screen_text(app)
        assert "active" in text and "no pulse" not in text


def test_guessed_repo_score_stays_out_of_high_band() -> None:
    """Test data check: a guess does not drop the score into the HIGH band (1–39)."""
    r = _guessed_repo()
    assert r.score == score(r.findings) and r.score is not None and r.score >= 40
