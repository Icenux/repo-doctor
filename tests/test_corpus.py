"""Check accuracy on a corpus of sample repos (#256).

The corpus (`tests/corpus.py`) is built once and scanned in one scanner run (offline,
no network). Each case has its own test, a summary test guards precision and recall
against the recorded level, and known check defects are expected failures with a reason.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from repo_doctor.config import Config, RootConfig
from repo_doctor.forges.urls import SshConfig
from repo_doctor.models import Category, Finding, Location, Severity
from repo_doctor.scanner import Scanner, ScanOptions
from tests.corpus import CASES, Case, Expect, build_case, evaluate, summarize
from tests.helpers import NOW

# Recorded level. Without known defects the corpus must come out perfect. "Raw" (with known
# defects) is the actual state of the checks: it may only rise – after fixing a defect remove
# its `defect` marker in tests/corpus.py and raise the value here.
PRECISION_FLOOR = 1.0
RECALL_FLOOR = 1.0
RAW_PRECISION_FLOOR = 1.0
RAW_RECALL_FLOOR = 1.0

_SCAN: dict[str, list[Finding]] = {}


@pytest.fixture
def corpus(tmp_path_factory: pytest.TempPathFactory) -> dict[str, list[Finding]]:
    """The whole corpus in one scan; other tests only read the result."""
    if not _SCAN:
        root = tmp_path_factory.mktemp("corpus") / "projects"
        for case in CASES:
            build_case(root, case)
        cfg = Config(roots=[RootConfig(path=str(root))])
        scanner = Scanner(cfg, ScanOptions(offline=True, now=NOW, jobs=4), ssh_config=SshConfig())
        result = asyncio.run(scanner.run())
        _SCAN.update({Path(r.path).name: r.findings for r in result.repos})
    assert set(_SCAN) == {c.name for c in CASES}
    return _SCAN


# ------------------------------------------------------------------ the corpus itself
def test_corpus_is_well_formed() -> None:
    names = [c.name for c in CASES]
    assert len(names) == len(set(names))
    for case in CASES:
        assert case.shape and case.focus, case.name
        # an expected finding belongs to a `focus` check, otherwise a false one next to it would not count
        assert all(e.check in case.focus for e in case.expect), case.name
        assert all(e.defect is None or e.defect.strip() for e in (*case.expect, *case.forbid))
    # both positive and negative cases
    assert any(c.expect for c in CASES) and any(not c.expect for c in CASES)


def _finding(path: str, sev: Severity = Severity.LOW) -> Finding:
    return Finding(
        check_id="x",
        severity=sev,
        category=Category.SECURITY,
        title="t",
        message="m",
        location=Location(path=path),
        key=f"rule:{path}",
    )


def test_evaluate_counts_extra_and_missing_findings() -> None:
    case = Case(
        "c",
        "shape",
        lambda rb: None,
        focus=("x",),
        expect=(
            Expect("x", "a", key="rule:*"),
            Expect("x", "b", Severity.HIGH),
            Expect("x", "z", defect="d"),
        ),
        forbid=(Expect("x", "c"), Expect("x", "k", defect="d2"), Expect("other")),
    )
    found = [_finding(p) for p in ("a", "a", "b", "c", "k", "y")]
    out = evaluate(case, found)
    assert out.true_pos == ["x a rule:*"]
    assert out.false_neg == ["x b high"]
    # duplicated "a", "b" with the wrong severity, forbidden "c" and unexpected "y"
    assert len(out.false_pos) == 4
    assert sum("(forbidden)" in p for p in out.false_pos) == 1
    assert list(out.missing.values()) == [False] and list(out.extra.values()) == [False]
    s = summarize([out])
    assert (s.tp, s.fp, s.fn, s.known_fp, s.known_fn) == (1, 4, 1, 1, 1)
    assert (s.precision, s.recall) == (0.2, 0.5)
    assert (round(s.raw_precision, 3), round(s.raw_recall, 3)) == (0.167, 0.333)
    assert "precision 0.20" in str(s)
    # fixed defects: the missing one appeared, the false one disappeared
    fixed = evaluate(case, [_finding("a"), _finding("z")])
    assert all(fixed.missing.values()) and all(fixed.extra.values())
    assert summarize([]).precision == 1.0


# ------------------------------------------------------------------ results
@pytest.mark.parametrize("case", CASES, ids=lambda c: c.name)
def test_case(case: Case, corpus: dict[str, list[Finding]]) -> None:
    out = evaluate(case, corpus[case.name])
    assert not out.false_pos and not out.false_neg, (
        f"{case.name} ({case.shape})\nfalse: {out.false_pos}\nmissing: {out.false_neg}"
    )


def test_precision_and_recall(corpus: dict[str, list[Finding]]) -> None:
    s = summarize(evaluate(c, corpus[c.name]) for c in CASES)
    print("corpus:", s)
    assert s.precision >= PRECISION_FLOOR, s
    assert s.recall >= RECALL_FLOOR, s
    assert s.raw_precision >= RAW_PRECISION_FLOOR, s
    assert s.raw_recall >= RAW_RECALL_FLOOR, s


_DEFECTS = [(case, exp) for case in CASES for exp in (*case.expect, *case.forbid) if exp.defect]


@pytest.mark.parametrize(
    ("case", "exp"), _DEFECTS, ids=[f"{c.name}:{e.check}:{e.key or e.path}" for c, e in _DEFECTS]
)
def test_known_defect(case: Case, exp: Expect, corpus: dict[str, list[Finding]]) -> None:
    """Known check defect: while it lasts, it is an expected failure with a reason."""
    out = evaluate(case, corpus[case.name])
    fixed = {**out.missing, **out.extra}[exp]
    assert not fixed, f"defect is fixed, remove the defect marker in tests/corpus.py: {exp.label()}"
    pytest.xfail(f"{exp.label()}: {exp.defect}")
