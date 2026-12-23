"""JSON report with a stable, versioned schema (`schema_version`)."""

from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from repo_doctor import __version__
from repo_doctor.grouping import FindingGroup, groups, ordered
from repo_doctor.models import (
    Confidence,
    Finding,
    RepoDetails,
    RepoResult,
    ScanResult,
    Severity,
)
from repo_doctor.scoring import band

# 2: `repos[].band` follows the most severe finding (#73)
# 3: `findings[].confidence`; a HIGH "guess" finding does not set the HIGH band (#252);
#    `repos[].groups` – groups of identical findings (#255, added in the same unreleased version 3)
SCHEMA_VERSION = 3


class JLocation(BaseModel):
    path: str | None = None
    line: int | None = None
    commit: str | None = None
    commit_date: datetime | None = None


class JFinding(BaseModel):
    id: str = Field(description="Check ID, e.g. secrets-history")
    fingerprint: str = Field(description="Stable finding hash for the allowlist")
    severity: Severity
    confidence: Confidence = Field(
        default=Confidence.CERTAIN,
        description="How sure the check is: certain, likely or guess. A guess is shown and "
        "deducts points, but never puts the repository into the HIGH band (score 1–39).",
    )
    category: str
    title: str
    message: str
    location: JLocation
    snippet: str | None = Field(default=None, description="Always-masked sample (AKIA…(20 chars))")
    kind: str | None = None
    fixable: bool = Field(
        description="An automatic fix is offered. For deps-vulnerable the registry may still "
        "refuse it when the fix is applied (the reason is then shown instead of the fix)."
    )
    data: dict[str, str | int | list[str]] = Field(
        default_factory=dict,
        description="Check details (e.g. missing items, vulnerability IDs)",
    )


class JGroup(BaseModel):
    id: str = Field(description="Check ID shared by all findings of the group")
    kind: str | None = Field(default=None, description="Rule (finding kind) shared by the group")
    title: str
    severity: Severity = Field(description="Most severe finding of the group")
    count: int = Field(description="Number of findings in the group (at least 2)")
    fingerprints: list[str] = Field(
        description="Fingerprints of the grouped findings, in the order of `findings`; "
        "the findings themselves stay in `findings`"
    )


class JState(BaseModel):
    branch: str | None
    detached: bool
    default_branch: str | None
    uncommitted: int
    unpushed: int = Field(description="Unpushed commits in all local branches")
    upstream: str | None = Field(
        description="Upstream of the current branch (null = none or detached HEAD)"
    )
    ahead: int | None = Field(
        description="Commits of the current branch not in its upstream, as of the last fetch "
        "(the same number as in `repo-doctor sync`); null without an upstream"
    )
    behind: int | None = Field(
        description="Commits of the upstream not in the current branch, as of the last fetch; "
        "null without an upstream"
    )
    last_commit: datetime | None
    pulse_30d: list[int]


class JRepo(BaseModel):
    name: str
    path: str
    root: str
    score: int | None  # null = the repo could not be checked
    untrusted_owner: bool
    hosting_only: bool  # repo only on the hosting, `path` is a cached copy
    band: str = Field(
        description="Triage group by the most severe finding; a HIGH guess counts as medium"
    )
    forge: str | None
    visibility: str
    archived: bool
    web_url: str | None
    remotes: list[dict[str, str | None]]
    state: JState
    counts: dict[str, int]
    findings: list[JFinding]
    groups: list[JGroup] = Field(
        default_factory=list,
        description="Findings of the same check and rule, shown as one row in the Markdown "
        "and HTML reports and on the repository card (added in schema 3, #255). Only "
        "presentation: score and allowlist work with the individual findings.",
    )
    allowlisted: int
    hidden_fakes: int = Field(
        default=0,
        description="Obviously made-up secret values reported by gitleaks and hidden (config hide_fake_secrets)",
    )
    skipped: dict[str, str]
    errors: dict[str, str]
    details: RepoDetails = Field(
        default_factory=RepoDetails,
        description="Languages, size, dependencies, history and hosting data (added in 0.4)",
    )


class JSummary(BaseModel):
    repos: int
    findings: dict[str, int]
    health: int
    no_pulse: int


class JReport(BaseModel):
    schema_version: int = SCHEMA_VERSION
    tool: dict[str, str]
    generated_at: datetime | None
    started_at: datetime
    offline: bool
    cancelled: bool
    roots: list[str]
    summary: JSummary
    repos: list[JRepo]
    warnings: list[str]


def _finding(f: Finding, repo: RepoResult) -> JFinding:
    return JFinding(
        id=f.check_id,
        fingerprint=f.fingerprint(repo.name),
        severity=f.severity,
        confidence=f.confidence,
        category=f.category.value,
        title=f.title,
        message=f.message,
        location=JLocation(**f.location.model_dump()),
        snippet=f.snippet,
        kind=f.kind,
        fixable=f.fixable,
        data=dict(f.data),
    )


def _group(g: FindingGroup, repo: RepoResult) -> JGroup:
    return JGroup(
        id=g.check_id,
        kind=g.kind,
        title=g.title,
        severity=g.severity,
        count=g.count,
        fingerprints=[f.fingerprint(repo.name) for f in g.findings],
    )


def build(result: ScanResult, *, no_pulse_days: int = 90, now: datetime | None = None) -> JReport:
    summary = result.summary(no_pulse_days, now)
    repos = []
    for r in result.repos:
        repos.append(
            JRepo(
                name=r.name,
                path=r.path,
                root=r.root,
                score=r.score,
                untrusted_owner=r.untrusted_owner,
                hosting_only=r.hosting_only,
                band=band(r).value,
                forge=r.forge,
                visibility=r.visibility,
                archived=r.archived,
                web_url=r.web_url,
                remotes=[{"name": rm.name, "url": rm.url, "forge": rm.forge} for rm in r.remotes],
                state=JState(
                    branch=r.state.branch,
                    detached=r.state.detached,
                    default_branch=r.state.default_branch,
                    uncommitted=r.state.uncommitted,
                    unpushed=r.state.unpushed,
                    upstream=r.state.upstream,
                    ahead=r.state.ahead,
                    behind=r.state.behind,
                    last_commit=r.state.last_commit,
                    pulse_30d=r.state.pulse,
                ),
                counts={s.value: n for s, n in r.counts().items()},
                findings=[_finding(f, r) for f in ordered(r.findings)],
                groups=[_group(g, r) for g in groups(ordered(r.findings))],
                allowlisted=r.allowlisted,
                hidden_fakes=r.hidden_fakes,
                skipped=r.skipped,
                errors=r.errors,
                details=r.details,
            )
        )
    return JReport(
        tool={"name": "repo-doctor", "version": result.tool_version or __version__},
        generated_at=result.finished_at,
        started_at=result.started_at,
        offline=result.offline,
        cancelled=result.cancelled,
        roots=result.roots,
        summary=JSummary(
            repos=summary.repos,
            findings={s.value: n for s, n in summary.by_severity.items()},
            health=summary.health,
            no_pulse=summary.no_pulse,
        ),
        repos=repos,
        warnings=result.warnings,
    )


def render(result: ScanResult, *, no_pulse_days: int = 90, now: datetime | None = None) -> str:
    text = build(result, no_pulse_days=no_pulse_days, now=now).model_dump_json(indent=2)
    # pulse (30 numbers) on one line – otherwise it would make up most of the file
    text = _PULSE.sub(
        lambda m: m.group(1) + "[" + ", ".join(m.group(2).split()).replace(",,", ",") + "]", text
    )
    return text + "\n"


_PULSE = re.compile(r'("pulse_30d": )\[([\s\d,]*)\]')


def json_schema() -> dict[str, Any]:
    schema = JReport.model_json_schema()
    schema["$id"] = f"urn:repo-doctor:report-schema:v{SCHEMA_VERSION}"
    return schema


def schema_text() -> str:
    return json.dumps(json_schema(), indent=2, ensure_ascii=False) + "\n"


if __name__ == "__main__":  # pragma: no cover
    print(schema_text(), end="")
