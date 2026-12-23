"""Dashboard: platform name instead of an abbreviation, visibility column, the specific hosting problem in the bar."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from textual.widgets import Static

from repo_doctor.config import Config, ForgeConfig
from repo_doctor.models import RepoResult, ScanResult
from repo_doctor.tui.theme import PALETTE
from repo_doctor.tui.triage_model import TriageState, build_groups
from repo_doctor.tui.widgets.triage import Columns, header_text, repo_row
from repo_doctor.tui.widgets.vitals import hosting_issue_text
from tests.tui_helpers import make_app, screen_text


def _config(*forges: tuple[str, str]) -> Config:
    return Config(forges=[ForgeConfig(name=n, type=t) for n, t in forges])


def test_forge_label_is_platform_name() -> None:
    cfg = _config(("GH", "github"), ("lab", "gitlab"))
    assert cfg.forge_labels() == {"GH": "GitHub", "lab": "GitLab"}


def test_same_platform_twice_keeps_configured_names() -> None:
    cfg = _config(("work", "github"), ("home", "github"), ("lab", "gitlab"))
    assert cfg.forge_labels() == {"work": "work", "home": "home", "lab": "GitLab"}


def _repo(name: str, forge: str | None, visibility: str) -> RepoResult:
    return RepoResult(
        path=f"/r/{name}",
        name=name,
        root="/r",
        forge=forge,
        visibility=visibility,
    )


def test_visibility_has_own_column_after_hosting() -> None:
    cols = Columns(width=160, show_activity=True, show_host=True, show_visibility=True)
    head = header_text(cols, PALETTE).plain
    # #285: visibility is its own column with a heading right after HOSTING, next step is last
    assert (
        head.index("HOSTING")
        < head.index("VISIBILITY")
        < head.index("ACTIVITY")
        < head.index("NEXT STEP")
    )
    labels = {"GH": "GitHub"}
    rows = {
        vis: repo_row(_repo("proj", "GH", vis), cols, PALETTE, labels).plain
        for vis in ("public", "private", "unknown")
    }
    assert "public" in rows["public"] and "private" in rows["private"]
    assert "unknown" in rows["unknown"]
    assert all("GitHub" in r and " · " not in r and " GH " not in r for r in rows.values())
    local = repo_row(_repo("local", None, "unknown"), cols, PALETTE, labels).plain
    assert "no remote" in local
    # a repo without hosting has no visibility, even with the model's default "private"
    no_forge = repo_row(_repo("local", None, "private"), cols, PALETTE, labels).plain
    assert "private" not in no_forge and no_forge[head.index("VISIBILITY")] == "—"
    # both columns are aligned under their headings
    for r, w in zip(rows.values(), ("public", "private", "unknown"), strict=True):
        assert r.index(w) == head.index("VISIBILITY"), w
        assert r.index("GitHub") == head.index("HOSTING")
    assert local.rindex("no remote") == head.index("HOSTING")  # the first one is the repo state


def test_visibility_aligned_without_activity_column() -> None:
    cols = Columns(width=160, show_activity=False, show_host=True, show_visibility=True)
    head = header_text(cols, PALETTE).plain
    row = repo_row(_repo("proj", "GH", "public"), cols, PALETTE, {"GH": "GitHub"}).plain
    assert "HOSTING" in head and "VISIBILITY" in head
    assert row.index("public") == head.index("VISIBILITY")


def test_visibility_hidden_with_hosting_on_narrow_screen() -> None:
    cols = Columns(width=70, show_activity=False, show_host=False)
    assert "VISIBILITY" not in header_text(cols, PALETTE).plain
    # visibility can stay even without the HOSTING column (narrower terminal, #285)
    only_vis = Columns(width=100, show_activity=False, show_host=False, show_visibility=True)
    head = header_text(only_vis, PALETTE).plain
    assert "VISIBILITY" in head and "HOSTING" not in head


async def test_dashboard_hides_hosting_before_visibility(tmp_path: Path) -> None:
    """On a narrower terminal HOSTING disappears first, VISIBILITY stays longer (#285)."""
    app = make_app(tmp_path)
    async with app.run_test(size=(150, 40)) as pilot:
        await pilot.pause()

        def head() -> str:
            return str(app.screen.query_one("#triage-header", Static).content)

        assert "HOSTING" in head() and "VISIBILITY" in head()
        await pilot.resize_terminal(120, 40)
        await pilot.pause()
        assert "HOSTING" not in head() and "VISIBILITY" in head()
        await pilot.resize_terminal(105, 40)
        await pilot.pause()
        assert "HOSTING" not in head() and "VISIBILITY" not in head()
        assert "REPOSITORY" in head() and "NEXT STEP" in head()


def test_group_by_forge_uses_platform_name() -> None:
    result = ScanResult(started_at=datetime.now(UTC), repos=[_repo("a", "GH", "public")])
    state = TriageState(group_by="forge")
    (group,) = build_groups(result, state, {"GH": "GitHub"})
    assert group.label == "GITHUB"  # groups by hosting are in capitals


def test_hosting_issue_text_shows_problem_and_count() -> None:
    result = ScanResult(
        started_at=datetime.now(UTC),
        hosting_issues={
            "forgejo": ["hosting is unreachable", "second problem"],
            "github": ["hosting does not know the repo – 1 repo (someone/proj)"],
        },
    )
    text = hosting_issue_text(
        result, PALETTE, 200, {"github": "GitHub", "forgejo": "Forgejo"}
    ).plain
    assert text.startswith(" · ⚠ Forgejo: hosting is unreachable")
    assert text.endswith("(+2 more)")
    assert "Hostings" not in text
    short = hosting_issue_text(result, PALETTE, 40, {"forgejo": "Forgejo"}).plain
    assert "…" in short and short.endswith("(+2 more)")


async def test_dashboard_shows_platform_and_visibility(tmp_path: Path) -> None:
    app = make_app(tmp_path)
    app.result.repos = [_repo("public-proj", "github", "public")]
    app.result.finished_at = datetime.now(UTC)
    async with app.run_test(size=(160, 40)) as pilot:
        await pilot.pause()
        text = screen_text(app)
        # own column (#285); "public" alone would also match the repo name
        assert "public " in text.replace("public-proj", "") and "VISIBILITY" in text
        assert "GitHub" in text
