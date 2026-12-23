"""Deterministic sample scan data (based on the wireframes) for reports and TUI snapshots."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from repo_doctor.checks import get_check
from repo_doctor.models import (
    AuthorCount,
    EcosystemInfo,
    Finding,
    LanguageShare,
    Location,
    RemoteInfo,
    RepoDetails,
    RepoResult,
    RepoState,
    ScanResult,
    Severity,
)
from repo_doctor.scoring import score

NOW = datetime(2026, 9, 30, 14, 32, tzinfo=UTC)


def F(check_id: str, message: str, sev: Severity | None = None, **kw: object) -> Finding:
    check = get_check(check_id)
    assert check is not None
    loc = Location(
        path=kw.pop("path", None),
        line=kw.pop("line", None),
        commit=kw.pop("commit", None),
        commit_date=kw.pop("commit_date", None),
    )
    return Finding(
        check_id=check_id,
        severity=sev or check.severity,
        category=check.category,
        title=str(kw.pop("title", check.title)),
        message=message,
        location=loc,
        fixable=bool(kw.pop("fixable", check.fixable)),
        key=message,
        **kw,
    )


def _pulse(pattern: str) -> list[int]:
    blocks = "▁▂▃▄▅▆▇█"
    vals = [blocks.index(c) for c in pattern]
    out: list[int] = []
    for v in vals:
        out.extend([v, max(0, v - 1)] if len(out) < 30 else [])
    return (out + [0] * 30)[:30]


def repo(
    name: str,
    root: str,
    findings: list[Finding],
    *,
    forge: str | None = "github",
    visibility: str = "private",
    pulse: str = "▃▅▆▇▅▆▇▇▅▆▇▆",
    last_days: int = 2,
    uncommitted: int = 0,
    unpushed: int = 0,
    detached: bool = False,
    archived: bool = False,
) -> RepoResult:
    remotes = (
        []
        if forge is None
        else [RemoteInfo(name="origin", url=f"git@{forge}.example:someone/{name}.git", forge=forge)]
    )
    r = RepoResult(
        path=f"/home/user/{root}/{name}",
        name=name,
        root=f"~/{root}",
        remotes=remotes,
        forge=forge,
        visibility=visibility,
        web_url=f"https://{forge}.example/someone/{name}" if forge else None,
        archived=archived,
        state=RepoState(
            branch=None if detached else "main",
            detached=detached,
            head="a81f3c2d" * 5,
            default_branch="main",
            uncommitted=uncommitted,
            unpushed=unpushed,
            last_commit=NOW - timedelta(days=last_days),
            pulse=_pulse(pulse) if last_days < 30 else [0] * 30,
            commit_count=120,
        ),
        findings=findings,
    )
    r.score = score(findings)
    return r


def sample_result() -> ScanResult:
    H, M, L = Severity.HIGH, Severity.MEDIUM, Severity.LOW
    repos = [
        repo(
            "infra-notes",
            "projects",
            [
                F(
                    "secrets-history",
                    "AWS access key in commit a81f3c2 · config/prod.env",
                    path="config/prod.env",
                    line=4,
                    commit="a81f3c2d9e",
                    commit_date=datetime(2026, 3, 14, tzinfo=UTC),
                    snippet="AKIA…(20 characters)",
                    kind="AWS access key",
                ),
                F(
                    "public-sensitive",
                    "public repo contains 100.x addresses (Tailscale) · hosts.yml",
                    path="hosts.yml",
                ),
                F(
                    "docker-hygiene",
                    "the container runs as root (USER missing in the final stage)",
                    path="Dockerfile",
                    fixable=False,
                ),
                F("forge-ci-failing", "the last CI run on main failed (#142)"),
                F("forge-stale-prs", "2 open PRs without activity for 30+ days"),
                F(
                    "gitignore-incomplete",
                    "missing .env, .venv/",
                    path=".gitignore",
                    data={"missing": [".env", ".venv/"]},
                ),
                F("license-missing", "There is no LICENSE (or COPYING) in the repository root."),
                F(
                    "precommit-missing",
                    "No .pre-commit-config.yaml (secret and format checks before each commit).",
                ),
                F("uncommitted", "3 changed files", data={"count": 3}),
                F("unpushed", "branch main: 2 commits ahead of origin/main", data={"count": 2}),
            ],
            visibility="public",
            pulse="▁▂▁▅▇▃▁▁▂▅▃▁",
            uncommitted=3,
            unpushed=2,
        ),
        repo(
            "api-gateway",
            "projects",
            [
                F(
                    "deps-vulnerable",
                    "jsonwebtoken 8.5.1 (npm): GHSA-8cf7-32gw-wr33",
                    H,
                    path="package-lock.json",
                    fixable=False,  # without a fixed version in OSV there is nothing to update to
                ),
                F("forge-no-branch-protection", "the default branch main is not protected"),
                F(
                    "docker-hygiene",
                    "FROM node:latest – tag :latest",
                    path="Dockerfile",
                    fixable=False,
                ),
                F(
                    "gitignore-incomplete",
                    "missing .env",
                    path=".gitignore",
                    data={"missing": [".env"]},
                ),
                F("unpushed", "branch main: 5 commits ahead of origin/main", data={"count": 5}),
                F("stale-branches", "feature/old: no commit for 120 days"),
                F("stashes", "stash@{0} (45 days): WIP"),
            ],
            forge="forgejo",
            pulse="▃▅▆▇▅▆▇▇▅▆▇▆",
            unpushed=5,
        ),
        repo(
            "scraper",
            "projects",
            [
                F(
                    "secrets-tree",
                    "OpenAI API key in file scrape.py",
                    path="scrape.py",
                    line=12,
                    snippet="sk-p…(56 characters)",
                ),
                F("large-files", "file 48.2 MB in the current tree", path="data/dump.sqlite"),
                F(
                    "deps-lockfile-missing",
                    "pyproject.toml declares dependencies, but uv.lock is missing",
                    path="pyproject.toml",
                ),
                F("readme-missing", "There is no README in the repository root."),
                F("ci-missing", "No CI configuration found."),
                F("uncommitted", "12 changed files", data={"count": 12}),
                F("deps-outdated", "3× minor: httpx 0.25.0→0.28.1", L),
            ],
            pulse="▁▁▂▁▃▅▂▁▁▁▂▃",
            uncommitted=12,
        ),
        repo(
            "dev-tools",
            "projects",
            [
                F("gitignore-incomplete", "missing __pycache__/", M, path=".gitignore"),
                F("forge-no-branch-protection", "the default branch main is not protected"),
                F("large-files", "binary 3.1 MB in the current tree", path="dist/tool.zip"),
                F("ci-missing", "No CI configuration found."),
                F("precommit-missing", "No .pre-commit-config.yaml."),
            ],
            visibility="public",
            pulse="▂▃▂▅▃▂▁▂▃▅▆▅",
        ),
        repo(
            "dotfiles",
            "projects",
            [
                F("public-sensitive", "private IP addresses · ssh/config", M, path="ssh/config"),
                F("unpushed", "branch main: 1 commit ahead of origin/main", data={"count": 1}),
                F("license-missing", "There is no LICENSE in the root."),
                F("ci-missing", "No CI configuration found."),
            ],
            pulse="▅▂▃▁▂▅▃▂▁▃▂▅",
            unpushed=1,
        ),
        repo(
            "blog",
            "git-archive",
            [
                F("deps-outdated", "2× major: astro 2.0.0→5.1.0", M),
                F("gitignore-incomplete", "missing node_modules/", M, path=".gitignore"),
                F("stale-branches", "draft: merged into main"),
                F("precommit-missing", "No .pre-commit-config.yaml."),
            ],
            forge="forgejo",
            pulse="▁▁▂▁▁▁▃▁▁▂▁▁",
        ),
        repo(
            "game-proto",
            "git-archive",
            [
                F("large-files", "binary 2.5 MB in the current tree", path="assets/music.mp3"),
                F("detached-head", "HEAD points directly at commit 1b2c3d4, not at a branch."),
                F("readme-missing", "There is no README in the repository root."),
            ],
            pulse="▇▆▅▃▂▁▁▁▁▁▁▁",
            detached=True,
        ),
        repo(
            "old-cli",
            "git-archive",
            [
                F(
                    "no-remote",
                    "The repository has no remote – the commits exist only on this disk.",
                ),
                F("ci-missing", "No CI configuration found."),
                F("readme-missing", "There is no README in the repository root."),
            ],
            forge=None,
            last_days=400,
        ),
        repo(
            "thesis-2019",
            "git-archive",
            [
                F("ci-missing", "No CI configuration found."),
                F("precommit-missing", "No .pre-commit-config.yaml."),
                F("license-missing", "There is no LICENSE in the root."),
            ],
            last_days=900,
            archived=True,
        ),
    ]
    extra = {
        "dev-tools": [F("deps-outdated", "1× major: typer 0.9.0→0.15.1", M)],
        "dotfiles": [F("gitignore-incomplete", "missing .env", M, path=".gitignore")],
        "blog": [F("forge-ci-failing", "the last CI run on main failed (#17)")],
        "game-proto": [
            F(
                "deps-lockfile-missing",
                "package.json declares dependencies, but package-lock.json is missing",
                path="package.json",
            ),
            F("gitignore-missing", "The repository has no .gitignore (ecosystem: node)."),
        ],
    }
    repos[0].forge_info = {
        "ci": "failure",
        "ci_number": "142",
        "protected": False,
        "alerts": 1,
        "open_items": 2,
    }
    repos[0].details = RepoDetails(
        languages=[
            LanguageShare(name="HCL", bytes=61_000),
            LanguageShare(name="Python", bytes=24_000),
            LanguageShare(name="Shell", bytes=9_000),
            LanguageShare(name="Dockerfile", bytes=1_200),
        ],
        files=148,
        worktree_bytes=2_400_000,
        git_bytes=5_100_000,
        ecosystems=[EcosystemInfo(name="python", managers=["uv"], direct=6, total=31)],
        first_commit=datetime(2023, 2, 3, tzinfo=UTC),
        commits_30d=14,
        commits_year=210,
        authors=2,
        top_authors=[
            AuthorCount(name="Someone", commits=380),
            AuthorCount(name="renovate[bot]", commits=42),
        ],
        branches=4,
        last_tag="v2.3.0",
        last_tag_date=datetime(2026, 8, 20, tzinfo=UTC),
        forge_description="Home network inventory and configuration",
        forge_topics=["ansible", "terraform", "homelab"],
        forge_stars=3,
        forge_forks=1,
        forge_open_issues=5,
        forge_created=datetime(2023, 2, 3, tzinfo=UTC),
        forge_pushed=NOW - timedelta(days=2),
    )
    for r in repos:
        if r.name in extra:
            r.findings = [*r.findings, *extra[r.name]]
            r.score = score(r.findings)
    for i, name in enumerate(["notes", "website", "homelab", "scripts", "kbd-layout"]):
        repos.append(
            repo(
                name,
                "projects",
                [] if i % 2 else [F("stashes", "stash@{0} (40 days): wip")],
                last_days=1 + i,
            )
        )
    return _result(repos)


def unpinned(
    action: str, line: int, sev: Severity, *, path: str = ".github/workflows/ci.yml"
) -> Finding:
    """Unpinned action (ci-security, rule "unpinned") – identical findings for grouping (#255)."""
    return F(
        "ci-security",
        f"action {action} is not pinned to a commit SHA",
        sev,
        path=path,
        line=line,
        kind="unpinned",
        title="Action not pinned to a commit",
        fixable=True,
        data={"action": action},
    )


def grouped_result() -> ScanResult:
    """Grouping sample (#255): infra-notes also has five unpinned actions (MED and LOW)."""
    M, L = Severity.MEDIUM, Severity.LOW
    result = sample_result()
    r = result.repos[0]
    r.findings = [
        *r.findings,
        unpinned("someone/deploy@v2", 18, M),
        unpinned("someone/toolchain@master", 24, M),
        unpinned("actions/checkout@v4", 9, L),
        unpinned("actions/setup-python@v5", 11, L),
        unpinned("actions/checkout@v4", 7, L, path=".github/workflows/release.yml"),
    ]
    r.score = score(r.findings)
    return result


def _result(repos: list[RepoResult]) -> ScanResult:
    return ScanResult(
        tool_version="0.1.0",
        started_at=NOW - timedelta(seconds=41),
        finished_at=NOW,
        offline=False,
        roots=["~/projects", "~/git-archive"],
        repos=repos,
        warnings=["Folder ~/sandbox does not exist – skipped."],
    )
