"""Přehled: název platformy místo zkratky, sloupec viditelnosti, konkrétní problém hostingu v liště."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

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
    cfg = _config(("prace", "github"), ("doma", "github"), ("lab", "gitlab"))
    assert cfg.forge_labels() == {"prace": "prace", "doma": "doma", "lab": "GitLab"}


def _repo(name: str, forge: str | None, visibility: str) -> RepoResult:
    return RepoResult(
        path=f"/r/{name}",
        name=name,
        root="/r",
        forge=forge,
        visibility=visibility,
    )


def test_visibility_in_hosting_column_before_activity() -> None:
    cols = Columns(width=140, show_activity=True, show_host=True)
    head = header_text(cols, PALETTE).plain
    # #215: viditelnost je v jednom sloupci s hostingem („GitHub · veřejné“), další krok je poslední
    assert head.index("HOSTING") < head.index("AKTIVITA") < head.index("DALŠÍ KROK")
    assert "VIDITELNOST" not in head
    labels = {"GH": "GitHub"}
    rows = {
        vis: repo_row(_repo("proj", "GH", vis), cols, PALETTE, labels).plain
        for vis in ("public", "private", "unknown")
    }
    assert "veřejné" in rows["public"] and "soukromé" in rows["private"]
    assert "neznámá" in rows["unknown"]
    assert all("GitHub · " in r and " GH " not in r for r in rows.values())
    local = repo_row(_repo("lokalni", None, "unknown"), cols, PALETTE, labels).plain
    assert "bez remote" in local
    # sloupce jsou zarovnané: viditelnost začíná všude na stejném místě
    starts = {
        r.index(w) for r, w in zip(rows.values(), ("veřejné", "soukromé", "neznámá"), strict=True)
    }
    assert len(starts) == 1


def test_visibility_hidden_with_hosting_on_narrow_screen() -> None:
    cols = Columns(width=70, show_activity=False, show_host=False)
    assert "VIDITELNOST" not in header_text(cols, PALETTE).plain


def test_group_by_forge_uses_platform_name() -> None:
    result = ScanResult(started_at=datetime.now(UTC), repos=[_repo("a", "GH", "public")])
    state = TriageState(group_by="forge")
    (group,) = build_groups(result, state, {"GH": "GitHub"})
    assert group.label == "GITHUB"  # skupiny podle hostingu jsou velkými písmeny


def test_hosting_issue_text_shows_problem_and_count() -> None:
    result = ScanResult(
        started_at=datetime.now(UTC),
        hosting_issues={
            "forgejo": ["hosting je nedostupný", "druhý problém"],
            "github": ["hosting nezná repo – 1 rep (nekdo/proj)"],
        },
    )
    text = hosting_issue_text(
        result, PALETTE, 200, {"github": "GitHub", "forgejo": "Forgejo"}
    ).plain
    assert text.startswith(" · ⚠ Forgejo: hosting je nedostupný")
    assert text.endswith("(+2 další)")
    assert "Hostingy" not in text
    short = hosting_issue_text(result, PALETTE, 40, {"forgejo": "Forgejo"}).plain
    assert "…" in short and short.endswith("(+2 další)")


async def test_dashboard_shows_platform_and_visibility(tmp_path: Path) -> None:
    app = make_app(tmp_path)
    app.result.repos = [_repo("verejny-proj", "github", "public")]
    app.result.finished_at = datetime.now(UTC)
    async with app.run_test(size=(160, 40)) as pilot:
        await pilot.pause()
        text = screen_text(app)
        assert "veřejné" in text and "VIDITELNOST" not in text
        assert "GitHub" in text
