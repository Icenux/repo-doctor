"""Security settings of the repo on the hosting (branch protection in depth, features, Actions,
access) and commit signatures on the default branch. No network calls – the scanner prepares
the data (`snapshot(deep=True)`).
"""

from __future__ import annotations

from repo_doctor import words
from repo_doctor.checks.base import Check, RepoContext, SkipCheck, register
from repo_doctor.checks.forge import ForgeCheck, _snapshot
from repo_doctor.forges.base import (
    PART_ACTIONS,
    PART_COLLABORATORS,
    PART_FEATURES,
    PART_HOOKS,
    PART_KEYS,
    PART_RULES,
    SecuritySettings,
    no_admin_reason,
)
from repo_doctor.gitwrap import GitError
from repo_doctor.models import Category, Finding, Severity

# checks for which the scanner loads security settings (more API requests)
DEEP_CHECKS = frozenset(
    {"forge-branch-rules", "forge-security-features", "forge-actions-settings", "forge-access"}
)
# the weakest GitHub policy for approving fork runs (only brand-new accounts need approval)
WEAK_FORK_APPROVAL = "first_time_contributors_new_to_github"
SIGNED_SAMPLE = 100  # how many recent commits of the default branch are checked


def _security(repo: RepoContext) -> SecuritySettings:
    snap = _snapshot(repo)
    if snap.security is None:
        if snap.repo is not None and snap.repo.archived:
            raise SkipCheck("archived repo")
        raise SkipCheck("the hosting security settings were not loaded")
    return snap.security


def _skip(sec: SecuritySettings, part: str) -> SkipCheck:
    return SkipCheck(sec.skipped.get(part) or "the hosting did not report the setting")


@register
class ForgeBranchRules(ForgeCheck):
    id = "forge-branch-rules"
    title = "Weak default branch protection"
    severity = Severity.MEDIUM

    def run(self, repo: RepoContext) -> list[Finding]:
        snap = _snapshot(repo)
        sec = _security(repo)
        rules = sec.rules
        branch = (snap.repo.default_branch if snap.repo else None) or "?"
        findings: list[Finding] = []
        if rules is None:
            if snap.protected is False:
                return []  # no protection at all – reported by forge-no-branch-protection
            if snap.protected is None or PART_RULES in sec.skipped:
                raise _skip(sec, PART_RULES)
        else:
            if rules.force_push_blocked is False:
                findings.append(
                    self.finding(
                        f"{branch}: the protection allows force push (rewriting history)",
                        key="force-push",
                    )
                )
            if rules.deletion_blocked is False:
                findings.append(
                    self.finding(
                        f"{branch}: the protection allows deleting the branch",
                        key="deletion",
                    )
                )
            if rules.required_reviews == 0:
                findings.append(
                    self.finding(
                        f"{branch}: changes do not require an approving review",
                        severity=Severity.LOW,
                        key="reviews",
                    )
                )
            if rules.required_checks is False:
                findings.append(
                    self.finding(
                        f"{branch}: merging does not require passing CI",
                        severity=Severity.LOW,
                        key="checks",
                    )
                )
            if rules.admins_enforced is False:
                findings.append(
                    self.finding(
                        f"{branch}: repo admins can bypass the protection",
                        severity=Severity.LOW,
                        key="admins",
                    )
                )
        if sec.tags_protected is False and _has_tags(repo):
            findings.append(
                self.finding(
                    "tags (releases) are not protected – anyone with write access can overwrite them",
                    severity=Severity.LOW,
                    key="tags",
                )
            )
        return findings


def _has_tags(repo: RepoContext) -> bool:
    try:
        return bool(repo.git.run("for-each-ref", "--count=1", "--format=%(refname)", "refs/tags"))
    except GitError:
        return False


@register
class ForgeSecurityFeatures(ForgeCheck):
    id = "forge-security-features"
    title = "Disabled hosting security features"
    severity = Severity.MEDIUM

    def run(self, repo: RepoContext) -> list[Finding]:
        snap = _snapshot(repo)
        sec = _security(repo)
        features = sec.features
        if features is None:
            raise _skip(sec, PART_FEATURES)
        public = snap.repo is not None and not snap.repo.private
        findings: list[Finding] = []
        if features.dependabot_alerts is False:
            findings.append(
                self.finding(
                    "Dependabot alerts are disabled – you will not learn about vulnerable dependencies",
                    key="dependabot-alerts",
                )
            )
        # for private repos secret scanning is paid (GitHub Advanced Security) – not reported
        if public and features.secret_scanning is False:
            findings.append(
                self.finding(
                    "secret scanning is disabled (free for a public repo)",
                    key="secret-scanning",
                )
            )
        if public and features.secret_scanning is not False and features.push_protection is False:
            findings.append(
                self.finding(
                    "push protection is disabled – the hosting will not stop a push with a secret",
                    severity=Severity.LOW,
                    key="push-protection",
                )
            )
        # an unknown state (GitHub does not return it without admin rights) must not look like "all enabled" (#285)
        unknown = [
            label
            for label, value, relevant in (
                ("Dependabot alerts", features.dependabot_alerts, True),
                ("secret scanning", features.secret_scanning, public),
                (
                    "push protection",
                    features.push_protection,
                    public and features.secret_scanning is not False,
                ),
            )
            if relevant and value is None
        ]
        if unknown:
            reason = "the hosting did not reveal the state of {features}: {reason}".format(
                features=", ".join(unknown),
                reason=sec.skipped.get(PART_FEATURES) or no_admin_reason(),
            )
            if not findings:
                raise SkipCheck(reason)
            findings.append(self.incomplete(reason, severity=Severity.LOW))
        return findings


@register
class ForgeActionsSettings(ForgeCheck):
    id = "forge-actions-settings"
    title = "Risky GitHub Actions settings"
    severity = Severity.MEDIUM

    def run(self, repo: RepoContext) -> list[Finding]:
        snap = _snapshot(repo)
        sec = _security(repo)
        actions = sec.actions
        if actions is None:
            raise _skip(sec, PART_ACTIONS)
        if not any(f.startswith(".github/workflows/") for f in repo.tracked_files):
            return []  # without workflows the setting has no effect
        findings: list[Finding] = []
        if actions.default_write:
            findings.append(
                self.finding(
                    "GITHUB_TOKEN has write access by default – every workflow without `permissions:` may change the repo",
                    key="token-write",
                )
            )
        if actions.can_approve_prs:
            findings.append(
                self.finding(
                    "workflows may approve pull requests – that bypasses required review",
                    key="approve-prs",
                )
            )
        public = snap.repo is not None and not snap.repo.private
        if public and actions.fork_approval == WEAK_FORK_APPROVAL:
            findings.append(
                self.finding(
                    "fork runs need approval only for brand new accounts – foreign code from a PR runs workflows without approval",
                    severity=Severity.LOW,
                    key="fork-approval",
                )
            )
        return findings


@register
class ForgeAccess(ForgeCheck):
    id = "forge-access"
    title = "Repo access: deploy keys, webhooks, collaborators"
    severity = Severity.MEDIUM

    def run(self, repo: RepoContext) -> list[Finding]:
        sec = _security(repo)
        parts = {
            PART_KEYS: sec.deploy_keys,
            PART_HOOKS: sec.webhooks,
            PART_COLLABORATORS: sec.collaborators,
        }
        if all(v is None for v in parts.values()):
            raise _skip(sec, PART_KEYS)
        findings: list[Finding] = []
        for key in sec.deploy_keys or []:
            if not key.read_only:
                findings.append(
                    self.finding(
                        f"deploy key “{key.title[:60]}” has write (push) access",
                        key=f"deploy-key:{key.title[:60]}",
                    )
                )
        for hook in sec.webhooks or []:
            if not hook.active:
                continue
            target = f"{hook.scheme}://{hook.host}"
            if hook.scheme == "http":
                findings.append(
                    self.finding(
                        f"webhook to {target} sends data unencrypted (http)",
                        key=f"hook-http:{hook.host}",
                    )
                )
            elif hook.ssl_verify is False:
                findings.append(
                    self.finding(
                        f"webhook to {target} does not verify the certificate",
                        key=f"hook-ssl:{hook.host}",
                    )
                )
            if hook.has_secret is False:
                findings.append(
                    self.finding(
                        f"webhook to {target} has no secret – the receiver cannot tell a forged request",
                        severity=Severity.LOW,
                        key=f"hook-secret:{hook.host}",
                    )
                )
        writers = sorted(sec.collaborators or [], key=lambda c: c.login.lower())
        if writers:
            findings.append(
                self.finding(
                    "{count} with write access – check they still need it".format(
                        count=words.count(
                            len(writers),
                            "outside collaborator",
                            "outside collaborators",
                        )
                    ),
                    severity=Severity.LOW,
                    key="collaborators",
                    count=len(writers),
                    items=[f"{c.login} ({c.permission})" for c in writers[:20]],
                )
            )
        return findings


@register
class UnsignedCommits(Check):
    id = "unsigned-commits"
    title = "Unsigned commits and tags on the default branch"
    severity = Severity.LOW
    category = Category.SECURITY

    def run(self, repo: RepoContext) -> list[Finding]:
        branch = repo.default_branch
        if not branch or not repo.git.ref_exists(f"refs/heads/{branch}"):
            raise SkipCheck("the default branch does not exist locally")
        snap = repo.forge_snapshot
        rules = snap.security.rules if snap and snap.security else None
        required = bool(rules and rules.signatures_required)
        try:
            commits = _signed_commits(repo, branch)
            tags = _signed_tags(repo)
        except GitError as err:
            raise SkipCheck(f"git did not return the history: {err}") from err
        findings: list[Finding] = []
        unsigned = [sha for sha, signed in commits if not signed]
        # Signatures are reported when the repo has adopted them (partly signed) or the hosting requires
        # them; a repo that does not sign at all is not reported (otherwise nearly every project would be).
        if unsigned and (required or len(unsigned) < len(commits)):
            reason = " (the hosting requires signatures)" if required else ""
            findings.append(
                self.finding(
                    "{count} of the last {total} on {branch} are not signed{reason}".format(
                        count=len(unsigned),
                        total=words.count(len(commits), "commit", "commits"),
                        branch=branch,
                        reason=reason,
                    ),
                    key="commits",
                    count=len(unsigned),
                    items=[sha[:12] for sha in unsigned[:10]],
                )
            )
        unsigned_tags = [name for name, signed in tags if not signed]
        if unsigned_tags and len(unsigned_tags) < len(tags):
            findings.append(
                self.finding(
                    f"{len(unsigned_tags)} of {len(tags)} tags are not signed",
                    key="tags",
                    count=len(unsigned_tags),
                    items=unsigned_tags[:10],
                )
            )
        return findings


def _signed_commits(repo: RepoContext, branch: str) -> list[tuple[str, bool]]:
    """Commits with a `gpgsig` header (GPG, SSH and X.509) – signatures are not verified, nothing is run."""
    out = repo.git.run(
        "rev-list",
        f"--max-count={SIGNED_SAMPLE}",
        "--pretty=raw",
        "--end-of-options",
        f"refs/heads/{branch}",
    )
    result: list[tuple[str, bool]] = []
    for line in out.splitlines():
        if line.startswith("commit "):
            result.append((line.split()[1], False))
        elif result and line.startswith(("gpgsig ", "gpgsig-sha256 ")):
            result[-1] = (result[-1][0], True)
        elif result and line.startswith("    "):
            continue  # commit message (indented) – the headers have ended
    return result


def _signed_tags(repo: RepoContext) -> list[tuple[str, bool]]:
    """Tags and whether they are signed (a lightweight tag cannot be signed)."""
    out = repo.git.run(
        "for-each-ref",
        "--format=%(refname:short)%00%(objecttype)%00%(if)%(contents:signature)%(then)1%(end)",
        "refs/tags",
    )
    tags: list[tuple[str, bool]] = []
    for line in out.splitlines():
        name, _sep, rest = line.partition("\0")
        kind, _sep, signed = rest.partition("\0")
        if name:
            tags.append((name, kind == "tag" and signed == "1"))
    return tags
