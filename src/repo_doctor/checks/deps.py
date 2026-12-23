"""Dependencies: vulnerabilities (OSV.dev), outdated versions (PyPI, npm), missing lockfile."""

from __future__ import annotations

from typing import TYPE_CHECKING

from repo_doctor import lockfiles
from repo_doctor.checks.base import Check, RepoContext, SkipCheck, register
from repo_doctor.deps import ACTIONS_ECOSYSTEM, fixed_in
from repo_doctor.models import Category, FileChange, Finding, Patch, Severity

if TYPE_CHECKING:
    from repo_doctor.deps import Dependency, DepsData, Vuln


RELATION_TEXT = {
    "direct": "direct",
    "transitive": "transitive",
    "unknown": "unknown if direct",
}
SCOPE_TEXT = {
    "runtime": "runtime",
    "dev": "development",
    "unknown": "unknown if development",
}
LOWER = {Severity.HIGH: Severity.MEDIUM, Severity.MEDIUM: Severity.LOW, Severity.LOW: Severity.LOW}


def vuln_severity(dep: Dependency, vulns: list[Vuln], worst: Severity) -> tuple[Severity, bool]:
    """Severity of the finding and whether it was lowered (#254).

    Only a dev dependency is one level lower than in OSV. A transitive runtime one (or one with unknown
    usage) keeps its severity – a hole in a library that runs in production is exploitable,
    whether it came into the project directly or through another package. A malicious package (`MAL-…`) is always HIGH.
    """
    if any(v.id.startswith("MAL-") for v in vulns):
        return Severity.HIGH, False
    if dep.scope != "dev":
        return worst, False
    lower = LOWER[worst]
    return lower, lower is not worst


def _require_network(repo: RepoContext) -> DepsData:
    if repo.offline:
        raise SkipCheck("offline mode")
    if repo.deps is None or not repo.deps.network_done:
        raise SkipCheck(repo.deps_status or "network data is not available")
    return repo.deps


@register
class DepsVulnerable(Check):
    id = "deps-vulnerable"
    title = "Vulnerable dependencies"
    severity = Severity.HIGH
    category = Category.SECURITY
    network = True
    fixable = True  # only findings with a fixed version in a supported lockfile (see `can_fix`)

    def run(self, repo: RepoContext) -> list[Finding]:
        deps = _require_network(repo)
        findings = []
        for dep, vulns in sorted(deps.vulns.items(), key=lambda kv: (kv[0].ecosystem, kv[0].name)):
            worst = max((v.severity for v in vulns), key=lambda s: s.rank)
            ids = ", ".join(v.id for v in vulns[:6]) + (
                f" (+{len(vulns) - 6})" if len(vulns) > 6 else ""
            )
            severity, lowered = vuln_severity(dep, vulns, worst)
            what = (
                dep.ecosystem
                if dep.ecosystem == ACTIONS_ECOSYSTEM
                else ", ".join([dep.ecosystem, RELATION_TEXT[dep.relation], SCOPE_TEXT[dep.scope]])
            )
            note = f" – severity one level lower ({worst.short} in OSV)" if lowered else ""
            fixed = fixed_in(dep, vulns)
            can_fix = (
                fixed is not None
                and lockfiles.valid_target(dep.name, fixed)
                and lockfiles.supported(dep.source)
            )
            findings.append(
                self.finding(
                    f"{dep.name} {dep.version} ({what}): {ids}{note}",
                    severity=severity,
                    path=dep.source,
                    key=f"{dep.ecosystem}:{dep.name}:{dep.version}",
                    fixable=can_fix,
                    vulns=[v.id for v in vulns],
                    package=dep.name,
                    version=dep.version,
                    fixed_in=fixed or "",
                    relation=dep.relation,
                    scope=dep.scope,
                    osv_severity=worst.value,
                )
            )
        return findings

    def fix(self, repo: RepoContext, findings: list[Finding]) -> Patch | None:
        """Rewrite the versions of vulnerable dependencies in lockfiles (pure Python, no other tools)."""
        head = repo.git.head_sha()
        if head is None:
            return None
        grouped: dict[str, list[lockfiles.Target]] = {}
        for f in findings:
            lock, name, version, fixed = (
                f.location.path,
                f.data.get("package"),
                f.data.get("version"),
                f.data.get("fixed_in"),
            )
            if not (
                lock
                and isinstance(name, str)
                and isinstance(version, str)
                and isinstance(fixed, str)
            ):
                continue
            grouped.setdefault(lock, []).append(lockfiles.Target(name, version, fixed))
        changes: list[FileChange] = []
        notes: list[str] = []
        upgraded: list[str] = []
        for lock, targets in sorted(grouped.items()):
            update = lockfiles.update_lock(repo.git, head, lock, targets)
            if update.error:
                notes.append(f"{lock}: the update failed ({update.error})")
                continue
            for name, (old, new) in sorted(update.upgraded.items()):
                upgraded.append(f"{name} {old}→{new}")
            notes.extend(
                f"{lock}: {dep} stays on a vulnerable version ({reason}) – update it manually"
                for dep, reason in update.unresolved
            )
            if update.content is not None:
                changes.append(
                    FileChange(path=lock, action="replace", content=update.content, old=update.old)
                )
        if not changes:
            # with no changes, only a carrier of the reason – the fix shows it with the finding instead of an empty screen (#201)
            return (
                Patch(
                    check_id=self.id,
                    title="Update vulnerable dependencies",
                    summary="",
                    notes=notes,
                )
                if notes
                else None
            )
        notes.append("Run the project's tests after merging – updates can change behaviour.")
        return Patch(
            check_id=self.id,
            title="Update vulnerable dependencies",
            summary=", ".join(upgraded),
            changes=changes,
            notes=notes,
        )


@register
class DepsOutdated(Check):
    id = "deps-outdated"
    title = "Outdated dependencies"
    severity = Severity.LOW
    category = Category.MAINTENANCE
    network = True

    def run(self, repo: RepoContext) -> list[Finding]:
        deps = _require_network(repo)
        findings = []
        for level, sev in (
            ("major", Severity.MEDIUM),
            ("minor", Severity.LOW),
            ("patch", Severity.LOW),
        ):
            items = [o for o in deps.outdated if o.level == level]
            if not items:
                continue
            listing = ", ".join(f"{o.dep.name} {o.dep.version}→{o.latest}" for o in items[:8])
            more = f" and {len(items) - 8} more" if len(items) > 8 else ""
            findings.append(
                self.finding(
                    f"{len(items)}× {level}: {listing}{more}",
                    title=f"Outdated dependencies ({level})",
                    severity=sev,
                    key=level,
                    packages=[f"{o.dep.name}=={o.dep.version}->{o.latest}" for o in items],
                )
            )
        return findings


@register
class DepsLockfileMissing(Check):
    id = "deps-lockfile-missing"
    title = "No lockfile"
    severity = Severity.MEDIUM
    category = Category.SECURITY

    def run(self, repo: RepoContext) -> list[Finding]:
        from repo_doctor.deps import collect

        data = repo.deps or collect(repo.tracked_files, repo.read_text)
        findings = []
        for manifest, lock in data.missing_locks:
            if manifest in data.library_manifests:
                # library: the lockfile does not end up in the package, users resolve versions themselves (#253)
                findings.append(
                    self.finding(
                        f"{manifest} describes a published library without {lock} – a lockfile pins nothing for the library's users, but development and CI cannot be repeated with the same versions without it",
                        severity=Severity.LOW,
                        path=manifest,
                        key=manifest,
                        library=True,
                    )
                )
                continue
            findings.append(
                self.finding(
                    f"{manifest} declares dependencies, but {lock} is missing – versions are not pinned and vulnerabilities cannot be checked",
                    path=manifest,
                    key=manifest,
                )
            )
        return findings
