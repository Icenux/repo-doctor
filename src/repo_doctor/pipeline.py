"""CI run as a job graph: dependencies (`needs`) from the workflow and layout into columns.

Pure logic without UI or network. The hosting provides jobs (`CIJob`); GitHub does not return
dependencies, so they are read from the workflow file at the PR commit (`attach_needs`, only
`yaml.safe_load`, nothing is executed). `layout` splits jobs by workflow/pipeline and each group
into columns:

- with dependencies: column = longest path, sources move as close to their successors as
  possible (shorter connectors) and redundant edges (a direct one when a path through other jobs
  also exists) are left out;
- otherwise by stage (GitLab), and without either there is a single column.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

import yaml

from repo_doctor.forges.base import CIJob

MAX_WORKFLOW_BYTES = 256 * 1024


@dataclass
class Graph:
    """One group of jobs (workflow / pipeline) ready to be drawn."""

    title: str
    jobs: list[CIJob]
    columns: list[list[int]] = field(default_factory=list)  # indices into `jobs`
    column_titles: list[str] = field(default_factory=list)  # e.g. stage names; otherwise empty
    edges: list[tuple[int, int]] = field(default_factory=list)  # source → target, adjacent columns
    long_edges: list[tuple[int, int]] = field(
        default_factory=list
    )  # across several columns, not drawn

    def column_of(self, index: int) -> int:
        for i, col in enumerate(self.columns):
            if index in col:
                return i
        raise ValueError(index)


# ------------------------------------------------------------------------ dependencies from YAML


def parse_needs(text: str) -> dict[str, tuple[str, list[str]]]:
    """`{job id: (display name, [ids of jobs it depends on])}` from workflow YAML."""
    try:
        data = yaml.safe_load(text)
    except (yaml.YAMLError, RecursionError, ValueError, TypeError, MemoryError):
        return {}
    jobs = data.get("jobs") if isinstance(data, dict) else None
    if not isinstance(jobs, dict):
        return {}
    out: dict[str, tuple[str, list[str]]] = {}
    for job_id, body in jobs.items():
        if not isinstance(body, dict):
            continue
        key = str(job_id)
        name = body.get("name")
        needs = body.get("needs") or []
        needs = [needs] if isinstance(needs, str) else needs
        out[key] = (
            name if isinstance(name, str) else key,
            [str(n) for n in needs if isinstance(n, str)] if isinstance(needs, list) else [],
        )
    return out


def _belongs(api_name: str, label: str) -> bool:
    """Does a job from the API (`test (3.12)`, `caller / inner`) belong to job `label` from YAML?"""
    return api_name == label or api_name.startswith((f"{label} (", f"{label} / "))


def attach_needs(jobs: list[CIJob], read: Callable[[str], str | None]) -> None:
    """Fill in `needs` of jobs from their workflow file (`read(path)` returns text or None)."""
    for path in dict.fromkeys(j.workflow_path for j in jobs if j.workflow_path):
        text = read(path)
        if not text or len(text) > MAX_WORKFLOW_BYTES:
            continue
        spec = parse_needs(text)
        mine = [j for j in jobs if j.workflow_path == path]
        owner: dict[str, str] = {}  # job name from API → id in YAML (longest match wins)
        for job in mine:
            best = ""
            for job_id, (name, _needs) in spec.items():
                for label in (name, job_id):
                    if _belongs(job.name, label) and len(label) > len(best):
                        best, owner[job.name] = label, job_id
        for job in mine:
            for need_id in spec.get(owner.get(job.name, ""), ("", []))[1]:
                job.needs += [m.name for m in mine if owner.get(m.name) == need_id]


# ---------------------------------------------------------------------------- layout


def _levels(n: int, preds: list[set[int]]) -> list[int]:
    level = [0] * n
    state = [0] * n  # 0 unvisited, 1 in progress (cycles are ignored), 2 done

    def visit(i: int) -> int:
        if state[i] == 2:
            return level[i]
        if state[i] == 1:
            return 0
        state[i] = 1
        level[i] = 1 + max((visit(p) for p in preds[i]), default=-1)
        state[i] = 2
        return level[i]

    for i in range(n):
        visit(i)
    return level


def _reduce(n: int, preds: list[set[int]]) -> list[set[int]]:
    """Remove edges already implied by a path through other jobs (transitive reduction)."""
    ancestors: list[set[int] | None] = [None] * n

    def anc(i: int, seen: frozenset[int] = frozenset()) -> set[int]:
        cached = ancestors[i]
        if cached is not None:
            return cached
        out: set[int] = set()
        for p in preds[i]:
            if p in seen or p == i:
                continue
            out |= {p} | anc(p, seen | {i})
        ancestors[i] = out
        return out

    return [
        {p for p in preds[i] if not any(p in anc(q) for q in preds[i] if q != p)} for i in range(n)
    ]


def build(jobs: list[CIJob], title: str = "") -> Graph:
    """Columns and edges of one group of jobs."""
    n = len(jobs)
    index = {j.name: i for i, j in enumerate(jobs)}
    preds = [{index[d] for d in j.needs if d in index and d != j.name} for j in jobs]
    graph = Graph(title, jobs)
    if any(preds):
        level = _levels(n, preds)
        succs: list[set[int]] = [set() for _ in range(n)]
        for d, ps in enumerate(preds):
            for p in ps:
                succs[p].add(d)
        for i in sorted(range(n), key=lambda k: -level[k]):  # only to the right, towards successors
            if succs[i]:
                level[i] = max(level[i], min(level[s] for s in succs[i]) - 1)
        used = sorted(set(level))
        col = [used.index(lv) for lv in level]
        reduced = _reduce(n, preds)
        for d in range(n):
            for p in sorted(reduced[d]):
                (graph.edges if col[d] - col[p] == 1 else graph.long_edges).append((p, d))
    elif any(j.stage for j in jobs):
        stages = list(dict.fromkeys(j.stage for j in jobs))
        col = [stages.index(j.stage) for j in jobs]
        graph.column_titles = stages
    else:
        col = [0] * n
    graph.columns = [[i for i in range(n) if col[i] == c] for c in range(max(col, default=-1) + 1)]
    if not graph.column_titles:
        graph.column_titles = [""] * len(graph.columns)
    return graph


def layout(jobs: list[CIJob]) -> list[Graph]:
    """A graph for each workflow / pipeline separately, in order of first appearance."""
    groups: dict[str, list[CIJob]] = {}
    for job in jobs:
        groups.setdefault(job.workflow, []).append(job)
    return [build(group, title) for title, group in groups.items()]
