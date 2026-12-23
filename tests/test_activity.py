"""Activity instead of a pulse chart: age of the last commit and the number of commits in 30 days."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from repo_doctor.models import RepoResult, RepoState, ScanResult
from repo_doctor.tui.theme import PALETTE
from repo_doctor.tui.triage_model import sort_key
from repo_doctor.tui.util import short_age
from repo_doctor.tui.widgets.triage import Columns, activity_text, header_text, repo_row
from repo_doctor.tui.widgets.vitals import activity_summary

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)


def _repo(
    name: str, days_ago: float | None, month: int = 0, *, hosting_only: bool = False
) -> RepoResult:
    last = None if days_ago is None else NOW - timedelta(days=days_ago)
    pulse = [0] * 30
    if month:
        pulse[-1] = month
    return RepoResult(
        path=f"/r/{name}",
        name=name,
        root="/r",
        hosting_only=hosting_only,
        state=RepoState(last_commit=last, pulse=pulse),
    )


def test_short_age() -> None:
    assert short_age(None, NOW) == "no commit"
    assert short_age(NOW - timedelta(hours=3), NOW) == "today"
    assert short_age(NOW - timedelta(days=1, hours=2), NOW) == "yesterday"
    assert short_age(NOW - timedelta(days=6), NOW) == "6d ago"
    assert short_age(NOW - timedelta(days=21), NOW) == "3w ago"
    assert short_age(NOW - timedelta(days=150), NOW) == "5mo ago"
    assert short_age(NOW - timedelta(days=800), NOW) == "2y ago"


def test_activity_shows_age_and_absolute_count() -> None:
    assert activity_text(_repo("a", 0.1, 14), PALETTE, NOW, 90).plain.split() == ["today", "14"]
    # age without commits in 30 days: the count is not shown
    assert activity_text(_repo("b", 150), PALETTE, NOW, 90).plain.split() == ["5mo", "ago"]
    assert activity_text(_repo("c", None, hosting_only=True), PALETTE, NOW, 90).plain.strip() == "—"


def test_activity_colour_by_age() -> None:
    def color(days: float) -> str:
        t = activity_text(_repo("x", days), PALETTE, NOW, 90)
        return str(t.style.color.name)  # type: ignore[union-attr]

    assert color(3) == PALETTE.text
    assert color(45) == PALETTE.muted
    assert color(120) == PALETTE.med


def test_activity_column_aligned_and_in_header() -> None:
    cols = Columns(width=140, show_activity=True, show_host=True)
    head = header_text(cols, PALETTE).plain
    assert "ACTIVITY" in head and "LAST MONTH" in head and "PULSE" not in head
    rows = [
        repo_row(r, cols, PALETTE, now=NOW).plain
        for r in (_repo("a", 0.1, 14), _repo("b", 6, 3), _repo("c", 150))
    ]
    assert len({len(r) for r in rows}) == 1
    assert rows[0].rstrip().endswith("14") and rows[1].rstrip().endswith("3")


def test_sort_by_activity_newest_first_without_commit_last() -> None:
    repos = [_repo("old", 150), _repo("none", None), _repo("new", 1)]
    repos.sort(key=lambda r: sort_key(r, "pulse"))
    assert [r.name for r in repos] == ["new", "old", "none"]


def test_activity_summary_in_top_bar() -> None:
    result = ScanResult(started_at=NOW, repos=[_repo("a", 1, 3), _repo("b", 150), _repo("c", 2, 1)])
    text = activity_summary(result, PALETTE, 80, wide=True).plain
    assert "active 2/3" in text
    # #285: the unclear "no pulse" count is gone from the summary
    assert "pulse" not in text
    assert activity_summary(result, PALETTE, 10, wide=True).plain == ""


def test_vitals_without_no_pulse() -> None:
    from repo_doctor.tui.widgets.vitals import vitals_text

    result = ScanResult(started_at=NOW, repos=[_repo("a", 1, 3), _repo("b", 150)])
    text = vitals_text(
        result, PALETTE, 140, no_pulse_days=90, scanning=False, done=0, total=0, current=""
    ).plain
    assert "no pulse" not in text
    assert "active 1/2" in text
