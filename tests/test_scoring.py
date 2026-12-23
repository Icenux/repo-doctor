from __future__ import annotations

import itertools

import pytest

from repo_doctor.forges.urls import host_label
from repo_doctor.models import Category, Finding, Severity
from repo_doctor.scoring import Band, band, penalty, score
from repo_doctor.tui.triage_model import sort_key
from tests.sample import repo


def _f(check_id: str, sev: Severity, n: int = 1) -> list[Finding]:
    return [
        Finding(
            check_id=check_id,
            severity=sev,
            category=Category.MAINTENANCE,
            title=check_id,
            message=f"{check_id} {i}",
        )
        for i in range(n)
    ]


H, M, L = Severity.HIGH, Severity.MEDIUM, Severity.LOW


@pytest.mark.parametrize(
    ("findings", "expected"),
    [
        ([], 100),
        (_f("a", L), 97),
        (_f("a", L, 5), 94),  # check cap 6
        (_f("a", M) + _f("b", M), 84),  # minor issues add up with diminishing weight
        (_f("a", H), 39),  # HIGH = band 1–39 (#197)
        (_f("a", H, 3), 26),  # check cap 50
        (_f("a", H) + _f("b", M) + _f("c", M, 2), 28),
        (_f("a", H, 2) + _f("b", M, 2) + _f("c", L), 17),
    ],
)
def test_score_values(findings: list[Finding], expected: int) -> None:
    assert score(findings) == expected


def test_without_high_score_stays_at_least_forty() -> None:
    many = [x for i in range(60) for x in _f(f"m{i}", M, 2) + _f(f"l{i}", L, 2)]
    assert score(many) == 40
    assert score(_f("a", H)) < score(many)


def test_score_never_reaches_zero_and_keeps_order() -> None:
    """Previously HIGH findings of two checks were enough to make the score 0 (#37)."""
    two_high = _f("a", H, 2) + _f("b", H, 2)
    assert penalty(two_high) == 100
    assert score(two_high) == 8
    worse = [*two_high, *_f("c", H, 2)]
    worst = [*worse, *_f("d", H, 2), *_f("e", M, 2), *_f("f", M, 2)]
    assert score(two_high) > score(worse) > score(worst) >= 1
    huge = [x for i in range(40) for x in _f(f"k{i}", H, 2)]
    assert score(huge) == 1


def test_same_score_sorted_by_severity() -> None:
    a = repo("a", "/r", _f("x", H, 2) + _f("y", H, 2))
    b = repo("b", "/r", _f("x", H, 2) + _f("y", H, 2) + _f("z", M))
    a.score, b.score = 15, 15
    assert sorted([a, b], key=lambda r: sort_key(r, "score"))[0].name == "b"


@pytest.mark.parametrize(
    ("host", "label"),
    [
        ("github.com", "GitHub"),
        ("gitlab.com", "GitLab"),
        ("codeberg.org", "Codeberg"),
        ("git.example.org", "git"),
        ("100.121.109.115", "100.121.109.115"),
        ("[fd7a:115c::1]", "[fd7a:115c::1]"),
        ("localhost", "localhost"),
    ],
)
def test_host_label(host: str, label: str) -> None:
    assert host_label(host) == label


def test_band_follows_worst_finding_not_score_or_activity() -> None:
    """The triage group is given by the most severe finding; repo age and score do not change it (#73)."""
    many_low = _f("a", Severity.LOW) + _f("b", Severity.LOW) + _f("c", Severity.LOW)
    cases = [
        (_f("x", Severity.HIGH) + many_low, Band.HIGH),
        (_f("x", Severity.MEDIUM) + many_low, Band.MEDIUM),
        (many_low, Band.LOW),
        ([], Band.NONE),
    ]
    for findings, expected in cases:
        assert band(repo("r", "p", findings)) is expected
        assert (
            band(repo("r", "p", findings, last_days=400)) is expected
        )  # an old commit does not matter


# ----------------------------------------------------------------------------- jeden strop (#255)
def test_one_cap_per_check_across_severities() -> None:
    """Splitting one check's findings between MED and LOW does not lower the score (#255).

    Previously each severity had its own cap: 31 MED findings cost 18 points, but 2 MED and
    29 LOW of the same check cost 18 + 6 – lowering the severity of some findings lowered
    the score."""
    all_med = _f("a", M, 31)
    split = _f("a", M, 2) + _f("a", L, 29)
    assert penalty(all_med) == penalty(split) == 18
    assert score(split) == score(all_med)
    # a check's cap is the cap of its most severe finding; LOW fills it up, never exceeds it
    assert penalty(_f("a", M) + _f("a", L, 5)) == 18
    assert penalty(_f("a", L, 5)) == 6


def test_cap_stays_separate_for_different_checks() -> None:
    assert penalty(_f("a", M, 2) + _f("b", L, 2)) == 18 + 6
    assert penalty(_f("a", H) + _f("b", M, 3)) == 25 + 18


def test_high_and_minor_findings_of_one_check_share_its_cap() -> None:
    assert penalty(_f("a", H) + _f("a", M, 10)) == 50  # HIGH cap, not 25 + 18 extra
    assert penalty(_f("a", H) + _f("a", M)) == 25 + 9


@pytest.mark.parametrize("combo", list(itertools.product((H, M, L), repeat=4)))
def test_lowering_a_findings_severity_never_lowers_the_score(combo: tuple[Severity, ...]) -> None:
    """Lowering the severity of one finding of a check never lowers the score."""
    findings = [
        _f("a", sev)[0].model_copy(update={"message": f"a {i}"}) for i, sev in enumerate(combo)
    ]
    for i, sev in enumerate(combo):
        if sev is L:
            continue
        lower = L if sev is M else M
        changed = [
            f.model_copy(update={"severity": lower}) if j == i else f
            for j, f in enumerate(findings)
        ]
        assert score(changed) >= score(findings)
