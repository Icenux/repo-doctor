"""Grouping identical findings into one row (#255)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from textual.widgets import Tree

from repo_doctor.config import AllowEntry, Config, RootConfig
from repo_doctor.forges.urls import SshConfig
from repo_doctor.grouping import FindingGroup, group, groups
from repo_doctor.models import Finding, ScanResult, Severity
from repo_doctor.reports import render
from repo_doctor.scanner import Scanner, ScanOptions
from repo_doctor.scoring import score
from repo_doctor.tui.screens.detail import DetailScreen
from tests.factory import RepoBuilder
from tests.sample import NOW, F, grouped_result, sample_result, unpinned
from tests.tui_helpers import make_app, screen_text

M, L = Severity.MEDIUM, Severity.LOW
MESSAGES = [
    "action someone/deploy@v2 is not pinned to a commit SHA",
    "action someone/toolchain@master is not pinned to a commit SHA",
    "action actions/checkout@v4 is not pinned to a commit SHA",
    "action actions/setup-python@v5 is not pinned to a commit SHA",
]


def _infra(result: ScanResult) -> Any:
    return next(r for r in result.repos if r.name == "infra-notes")


# ----------------------------------------------------------------------------- core
def test_same_check_and_rule_become_one_group() -> None:
    findings = [unpinned("a/b@v1", 1, M), F("license-missing", "x"), unpinned("c/d@v2", 2, L)]
    items = group(findings)
    assert len(items) == 2
    g = items[0]
    assert isinstance(g, FindingGroup)
    assert g.count == 2 and g.check_id == "ci-security" and g.kind == "unpinned"
    assert g.severity is M and g.mixed_severity  # the most severe finding of the group
    assert items[1] is findings[1]


def test_other_rule_check_or_single_finding_stays_alone() -> None:
    other_kind = F("ci-security", "y", path="a.yml", kind="permissions")
    other_title = unpinned("e/f@v1", 3, M).model_copy(update={"title": "Called workflow"})
    findings = [unpinned("a/b@v1", 1, M), other_kind, other_title, F("license-missing", "x")]
    assert group(findings) == findings
    assert groups(findings) == []


def test_findings_without_kind_group_by_check_and_title() -> None:
    a = F("docker-hygiene", "root", path="Dockerfile")
    b = F("docker-hygiene", "latest", path="Dockerfile")
    (g,) = group([a, b])
    assert isinstance(g, FindingGroup) and g.findings == (a, b)


# ----------------------------------------------------------------------------- reports
def test_markdown_shows_group_as_one_row_with_places() -> None:
    md = render(grouped_result(), "md", now=NOW)
    section = md.split("## infra-notes")[1].split("\n## ")[0]
    rows = [line for line in section.splitlines() if "`ci-security`" in line]
    assert len(rows) == 1
    row = rows[0]
    assert row.startswith("| ◆ MED |")
    assert "Action not pinned to a commit · 5 places" in row
    assert "<details><summary>5 places</summary>" in row
    for msg in MESSAGES:
        assert msg in row
    assert ".github/workflows/release.yml:7" in row
    assert row.count("action actions/checkout@v4") == 2  # two places, each separately


def test_markdown_without_groups_keeps_rows() -> None:
    md = render(sample_result(), "md", now=NOW)
    assert "<details>" not in md and " places" not in md


def test_html_shows_group_as_one_row_with_places() -> None:
    page = render(grouped_result(), "html", now=NOW)
    infra = page.split('data-repo="infra-notes"')[1].split("</details>\n<details")[0]
    rows = [r for r in infra.split("<tr class=") if "<code>ci-security</code>" in r]
    assert len(rows) == 1
    assert rows[0].startswith('"f group"') and 'data-sev="medium"' in rows[0]
    assert "<summary>5 places</summary>" in rows[0]
    for msg in MESSAGES:
        assert msg in rows[0]
    assert "class=places" not in render(sample_result(), "html", now=NOW)


def test_json_keeps_single_findings_and_adds_groups() -> None:
    result = grouped_result()
    data = json.loads(render(result, "json", now=NOW))
    infra = next(r for r in data["repos"] if r["name"] == "infra-notes")
    single = [f for f in infra["findings"] if f["id"] == "ci-security"]
    assert len(single) == 5  # the individual findings stay (fingerprints, allowlist)
    (g,) = infra["groups"]
    assert (g["id"], g["kind"], g["count"], g["severity"]) == (
        "ci-security",
        "unpinned",
        5,
        "medium",
    )
    assert g["title"] == "Action not pinned to a commit"
    assert g["fingerprints"] == [f["fingerprint"] for f in single]
    expected = {
        f.fingerprint("infra-notes") for f in _infra(result).findings if f.check_id == "ci-security"
    }
    assert set(g["fingerprints"]) == expected
    others = [r for r in data["repos"] if r["name"] != "infra-notes"]
    assert all(r["groups"] == [] for r in others)


def test_group_does_not_change_score() -> None:
    """Grouping does not change the score; not even splitting a group between MED and LOW lowers it."""
    result = grouped_result()
    infra = _infra(result)
    data = json.loads(render(result, "json", now=NOW))
    assert next(r for r in data["repos"] if r["name"] == "infra-notes")["score"] == score(
        infra.findings
    )
    all_med = [
        f.model_copy(update={"severity": M}) if f.check_id == "ci-security" else f
        for f in infra.findings
    ]
    assert score(infra.findings) == score(all_med)


# ----------------------------------------------------------------------------- allowlist
WORKFLOW = """\
name: ci
on: [push]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: someone/first@v1
      - uses: someone/second@v2
      - uses: someone/third@v3
"""


async def test_allowlist_hides_one_member_and_keeps_the_rest_grouped(tmp_path: Path) -> None:
    """Fingerprints of findings in a group do not change: a hidden finding stays hidden, the others stay in the group."""
    rb = RepoBuilder.create(tmp_path / "proj")
    rb.write(".github/workflows/ci.yml", WORKFLOW).commit()
    opts = ScanOptions(offline=True, now=NOW, only=["ci-security"])
    cfg = Config(roots=[RootConfig(path=str(tmp_path))])
    first = (await Scanner(cfg, opts, ssh_config=SshConfig()).run()).repos[0]
    (g,) = groups(first.findings)
    assert g.count == 3
    prints = [f.fingerprint(first.name) for f in g.findings]
    hidden = prints[1]
    cfg2 = Config(roots=cfg.roots, allowlist=[AllowEntry(hash=hidden, reason="test")])
    second = (await Scanner(cfg2, opts, ssh_config=SshConfig()).run()).repos[0]
    assert second.allowlisted == 1
    (g2,) = groups(second.findings)
    assert [f.fingerprint(second.name) for f in g2.findings] == [prints[0], prints[2]]
    assert hidden not in {f.fingerprint(second.name) for f in second.findings}


# ----------------------------------------------------------------------------- repo card
def _nodes(screen: DetailScreen) -> list[Any]:
    tree: Tree[Any] = screen.query_one(Tree)
    out: list[Any] = []
    stack = list(tree.root.children)
    while stack:
        node = stack.pop(0)
        out.append(node)
        stack[:0] = list(node.children)
    return out


def _group_node(screen: DetailScreen) -> Any:
    return next(n for n in _nodes(screen) if isinstance(n.data, FindingGroup))


async def test_card_shows_group_as_one_row_with_expandable_places(tmp_path: Path) -> None:
    app = make_app(tmp_path, result=grouped_result())
    async with app.run_test(size=(160, 48)) as pilot:
        await pilot.press("enter")
        await pilot.pause()
        screen = app.screen
        assert isinstance(screen, DetailScreen) and screen.repo is not None
        assert screen.repo.name == "infra-notes"
        node = _group_node(screen)
        assert node.data.count == 5
        assert "ci-security" in node.label.plain and "5 places" in node.label.plain
        assert not node.is_expanded  # the list of places expands only on request
        assert [c.data for c in node.children] == list(node.data.findings)
        first_place = node.data.findings[0]
        tree: Tree[Any] = screen.query_one(Tree)
        tree.move_cursor(node)
        await pilot.pause()
        assert screen.current is None and screen.current_group is node.data
        text = screen_text(app)
        assert "5 places" in text and "WHY IT MATTERS" in text
        assert "someone/toolchain@master" in text  # the places are visible in the diagnosis too
        await pilot.press("enter")  # expands the group
        await pilot.pause()
        assert node.is_expanded
        await pilot.press("j")
        await pilot.pause()
        assert screen.current is first_place


async def test_card_without_duplicates_has_no_group(tmp_path: Path) -> None:
    app = make_app(tmp_path)
    async with app.run_test(size=(160, 48)) as pilot:
        await pilot.press("enter")
        await pilot.pause()
        screen = app.screen
        assert isinstance(screen, DetailScreen)
        assert not any(isinstance(n.data, FindingGroup) for n in _nodes(screen))


async def test_allowlist_on_group_row_hides_nothing(tmp_path: Path) -> None:
    app = make_app(tmp_path, result=grouped_result())
    async with app.run_test(size=(160, 48)) as pilot:
        await pilot.press("enter")
        await pilot.pause()
        screen = app.screen
        assert isinstance(screen, DetailScreen) and screen.repo is not None
        before = len(screen.repo.findings)
        screen.query_one(Tree).move_cursor(_group_node(screen))
        await pilot.pause()
        await pilot.press("a")
        await pilot.pause()
        assert app.screen is screen  # no dialog – only the single place is hidden
        assert len(screen.repo.findings) == before and app.config.allowlist == []


async def test_allowlist_inside_group_hides_one_place(tmp_path: Path) -> None:
    app = make_app(tmp_path, result=grouped_result())
    async with app.run_test(size=(160, 48)) as pilot:
        await pilot.press("enter")
        await pilot.pause()
        screen = app.screen
        assert isinstance(screen, DetailScreen) and screen.repo is not None
        node = _group_node(screen)
        target: Finding = node.data.findings[1]
        node.expand()
        await pilot.pause()
        screen.query_one(Tree).move_cursor(node.children[1])
        await pilot.pause()
        assert screen.current is target
        await pilot.press("a")
        await pilot.pause()
        for ch in "fixture":
            await pilot.press(ch)
        await pilot.press("enter")
        await pilot.pause()
        assert app.config.allowlist[0].hash == target.fingerprint("infra-notes")
        node = _group_node(screen)
        assert node.data.count == 4 and target not in node.data.findings
