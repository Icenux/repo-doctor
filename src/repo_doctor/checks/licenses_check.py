"""Licenses of direct dependencies vs. the project license (`license-compat`) – informational."""

from __future__ import annotations

from repo_doctor.checks.base import Check, RepoContext, SkipCheck, register
from repo_doctor.licenses import classify, project_license
from repo_doctor.models import Category, Finding, Severity

DISCLAIMER = "not legal advice"
# Build tools under GPL with an explicit exception for the build output: PyInstaller
# (bootloader exception – the built application may have any license). The registry shows
# only GPL without the exception, so they are recognised by name (#285).
GPL_EXCEPTION_TOOLS = frozenset({("PyPI", "pyinstaller")})


@register
class LicenseCompat(Check):
    id = "license-compat"
    title = "Dependency license may not be compatible"
    severity = Severity.LOW
    category = Category.MAINTENANCE
    network = True  # licenses from registries (PyPI, npm, crates.io), cached

    def run(self, repo: RepoContext) -> list[Finding]:
        data = repo.deps
        if data is None or not data.network_done:
            raise SkipCheck(repo.deps_status or "dependency licenses are not known (offline)")
        project = project_license(repo.tracked_files, repo.read_text)
        kind, shown = classify(project)
        if kind != "permissive":
            return []  # copyleft/unknown project: a GPL dependency is fine, a missing LICENSE is handled by another check
        findings: list[Finding] = []
        for dep, lic in sorted(data.licenses.items(), key=lambda kv: (kv[0].ecosystem, kv[0].name)):
            if (dep.ecosystem, dep.name) in GPL_EXCEPTION_TOOLS:
                continue
            dep_kind, dep_shown = classify(lic)
            where = f"{dep.ecosystem} {dep.name} {dep.version}"
            if dep_kind == "strong":
                findings.append(
                    self.finding(
                        f"{where} has the strong copyleft license {dep_shown} – the project is {shown}; check whether you may use it this way ({DISCLAIMER})",
                        severity=Severity.MEDIUM,
                        path=dep.source,
                        key=f"{dep.ecosystem}:{dep.name}",
                        kind="copyleft",
                        license=dep_shown or "",
                    )
                )
            elif dep_kind == "unknown":
                findings.append(
                    self.finding(
                        "{where}: license {state} – without a license you have no right to use the code ({DISCLAIMER})".format(
                            where=where,
                            state="missing" if not lic else f"is unknown ({lic[:60]})",
                            DISCLAIMER=DISCLAIMER,
                        ),
                        path=dep.source,
                        key=f"{dep.ecosystem}:{dep.name}",
                        kind="unknown",
                        license=lic or "",
                    )
                )
        return findings[:50]
