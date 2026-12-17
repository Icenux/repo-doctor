"""Přesnost kontrol na korpusu ukázkových rep (#256).

Korpus (`tests/corpus.py`) se postaví jednou a naskenuje jedním během skeneru (offline,
bez sítě). Každý případ má vlastní test, souhrnný test hlídá přesnost a úplnost proti
zaznamenané úrovni a známé chyby kontrol jsou očekávaná selhání s důvodem.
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

# Zaznamenaná úroveň. Bez známých chyb musí korpus vyjít beze zbytku. „Raw“ (se známými
# chybami) je skutečný stav kontrol: smí jen stoupat – po opravě chyby smaž její značku
# `defect` v tests/corpus.py a hodnotu tady zvedni.
PRECISION_FLOOR = 1.0
RECALL_FLOOR = 1.0
RAW_PRECISION_FLOOR = 0.85
RAW_RECALL_FLOOR = 0.94

_SCAN: dict[str, list[Finding]] = {}


@pytest.fixture
def corpus(tmp_path_factory: pytest.TempPathFactory) -> dict[str, list[Finding]]:
    """Celý korpus jedním skenem; další testy už jen čtou výsledek."""
    if not _SCAN:
        root = tmp_path_factory.mktemp("korpus") / "projekty"
        for case in CASES:
            build_case(root, case)
        cfg = Config(roots=[RootConfig(path=str(root))])
        scanner = Scanner(cfg, ScanOptions(offline=True, now=NOW, jobs=4), ssh_config=SshConfig())
        result = asyncio.run(scanner.run())
        _SCAN.update({Path(r.path).name: r.findings for r in result.repos})
    assert set(_SCAN) == {c.name for c in CASES}
    return _SCAN


# ------------------------------------------------------------------ korpus sám
def test_corpus_is_well_formed() -> None:
    names = [c.name for c in CASES]
    assert len(names) == len(set(names))
    for case in CASES:
        assert case.shape and case.focus, case.name
        # očekávaný nález patří do kontroly z `focus`, jinak by se planý vedle nepočítal
        assert all(e.check in case.focus for e in case.expect), case.name
        assert all(e.defect is None or e.defect.strip() for e in (*case.expect, *case.forbid))
    # kladné i záporné případy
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
        "tvar",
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
    # zdvojené „a“, „b“ se špatnou závažností, zakázané „c“ a nečekané „y“
    assert len(out.false_pos) == 4
    assert sum("(zakázáno)" in p for p in out.false_pos) == 1
    assert list(out.missing.values()) == [False] and list(out.extra.values()) == [False]
    s = summarize([out])
    assert (s.tp, s.fp, s.fn, s.known_fp, s.known_fn) == (1, 4, 1, 1, 1)
    assert (s.precision, s.recall) == (0.2, 0.5)
    assert (round(s.raw_precision, 3), round(s.raw_recall, 3)) == (0.167, 0.333)
    assert "přesnost 0.20" in str(s)
    # opravené chyby: chybějící se objevil, planý zmizel
    fixed = evaluate(case, [_finding("a"), _finding("z")])
    assert all(fixed.missing.values()) and all(fixed.extra.values())
    assert summarize([]).precision == 1.0


# ------------------------------------------------------------------ výsledky
@pytest.mark.parametrize("case", CASES, ids=lambda c: c.name)
def test_case(case: Case, corpus: dict[str, list[Finding]]) -> None:
    out = evaluate(case, corpus[case.name])
    assert not out.false_pos and not out.false_neg, (
        f"{case.name} ({case.shape})\nplané: {out.false_pos}\nchybějící: {out.false_neg}"
    )


def test_precision_and_recall(corpus: dict[str, list[Finding]]) -> None:
    s = summarize(evaluate(c, corpus[c.name]) for c in CASES)
    print("korpus:", s)
    assert s.precision >= PRECISION_FLOOR, s
    assert s.recall >= RECALL_FLOOR, s
    assert s.raw_precision >= RAW_PRECISION_FLOOR, s
    assert s.raw_recall >= RAW_RECALL_FLOOR, s


_DEFECTS = [(case, exp) for case in CASES for exp in (*case.expect, *case.forbid) if exp.defect]


@pytest.mark.parametrize(
    ("case", "exp"), _DEFECTS, ids=[f"{c.name}:{e.check}:{e.key or e.path}" for c, e in _DEFECTS]
)
def test_known_defect(case: Case, exp: Expect, corpus: dict[str, list[Finding]]) -> None:
    """Známá chyba kontroly: dokud trvá, je to očekávané selhání s důvodem."""
    out = evaluate(case, corpus[case.name])
    fixed = {**out.missing, **out.extra}[exp]
    assert not fixed, f"chyba je opravená, smaž značku defect v tests/corpus.py: {exp.label()}"
    pytest.xfail(f"{exp.label()}: {exp.defect}")
