"""Bezpečnostní nastavení repa na hostingu (ochrana větví do hloubky, funkce, Actions, přístupy)
a podpisy commitů na výchozí větvi. Síť nevolají – data připraví scanner (`snapshot(deep=True)`).
"""

from __future__ import annotations

from repo_doctor import czech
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
from repo_doctor.i18n import N_, _
from repo_doctor.models import Category, Finding, Severity

# kontroly, kvůli kterým scanner načítá bezpečnostní nastavení (víc dotazů na API)
DEEP_CHECKS = frozenset(
    {"forge-branch-rules", "forge-security-features", "forge-actions-settings", "forge-access"}
)
# nejslabší politika schvalování běhů z forků na GitHubu (schvaluje se jen úplně nový účet)
WEAK_FORK_APPROVAL = "first_time_contributors_new_to_github"
SIGNED_SAMPLE = 100  # kolik posledních commitů výchozí větve se prověří


def _security(repo: RepoContext) -> SecuritySettings:
    snap = _snapshot(repo)
    if snap.security is None:
        if snap.repo is not None and snap.repo.archived:
            raise SkipCheck(_("archivované repo"))
        raise SkipCheck(_("bezpečnostní nastavení hostingu se nenačetlo"))
    return snap.security


def _skip(sec: SecuritySettings, part: str) -> SkipCheck:
    return SkipCheck(sec.skipped.get(part) or _("hosting nastavení nezjistil"))


@register
class ForgeBranchRules(ForgeCheck):
    id = "forge-branch-rules"
    title = N_("Slabá ochrana výchozí větve")
    severity = Severity.MEDIUM

    def run(self, repo: RepoContext) -> list[Finding]:
        snap = _snapshot(repo)
        sec = _security(repo)
        rules = sec.rules
        branch = (snap.repo.default_branch if snap.repo else None) or "?"
        findings: list[Finding] = []
        if rules is None:
            if snap.protected is False:
                return []  # bez ochrany vůbec – hlásí forge-no-branch-protection
            if snap.protected is None or PART_RULES in sec.skipped:
                raise _skip(sec, PART_RULES)
        else:
            if rules.force_push_blocked is False:
                findings.append(
                    self.finding(
                        _("{branch}: ochrana povoluje force push (přepsání historie)").format(
                            branch=branch
                        ),
                        key="force-push",
                    )
                )
            if rules.deletion_blocked is False:
                findings.append(
                    self.finding(
                        _("{branch}: ochrana povoluje smazání větve").format(branch=branch),
                        key="deletion",
                    )
                )
            if rules.required_reviews == 0:
                findings.append(
                    self.finding(
                        _("{branch}: změny nevyžadují schválení v review").format(branch=branch),
                        severity=Severity.LOW,
                        key="reviews",
                    )
                )
            if rules.required_checks is False:
                findings.append(
                    self.finding(
                        _("{branch}: merge nevyžaduje úspěšné CI").format(branch=branch),
                        severity=Severity.LOW,
                        key="checks",
                    )
                )
            if rules.admins_enforced is False:
                findings.append(
                    self.finding(
                        _("{branch}: správci repa ochranu obejdou").format(branch=branch),
                        severity=Severity.LOW,
                        key="admins",
                    )
                )
        if sec.tags_protected is False and _has_tags(repo):
            findings.append(
                self.finding(
                    _("tagy (vydání) nejsou chráněné – kdokoli s právem zápisu je přepíše"),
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
    title = N_("Vypnuté bezpečnostní funkce hostingu")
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
                    _("Dependabot alerty jsou vypnuté – o zranitelných závislostech se nedozvíš"),
                    key="dependabot-alerts",
                )
            )
        # u privátních rep je secret scanning placený (GitHub Advanced Security) – nehlásí se
        if public and features.secret_scanning is False:
            findings.append(
                self.finding(
                    _("secret scanning je vypnutý (u veřejného repa zdarma)"),
                    key="secret-scanning",
                )
            )
        if public and features.secret_scanning is not False and features.push_protection is False:
            findings.append(
                self.finding(
                    _("push protection je vypnutá – push s tajemstvím hosting nezastaví"),
                    severity=Severity.LOW,
                    key="push-protection",
                )
            )
        # neznámý stav (GitHub ho bez práv správce nevrátí) nesmí vypadat jako „vše zapnuté“ (#285)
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
            reason = _("stav {features} hosting neprozradil: {reason}").format(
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
    title = N_("Riziková nastavení GitHub Actions")
    severity = Severity.MEDIUM

    def run(self, repo: RepoContext) -> list[Finding]:
        snap = _snapshot(repo)
        sec = _security(repo)
        actions = sec.actions
        if actions is None:
            raise _skip(sec, PART_ACTIONS)
        if not any(f.startswith(".github/workflows/") for f in repo.tracked_files):
            return []  # bez workflow nastavení nic neovlivní
        findings: list[Finding] = []
        if actions.default_write:
            findings.append(
                self.finding(
                    _(
                        "GITHUB_TOKEN má ve výchozím stavu právo zápisu – každý workflow bez "
                        "`permissions:` smí měnit repo"
                    ),
                    key="token-write",
                )
            )
        if actions.can_approve_prs:
            findings.append(
                self.finding(
                    _("workflow smí schvalovat pull requesty – obejde tak povinné review"),
                    key="approve-prs",
                )
            )
        public = snap.repo is not None and not snap.repo.private
        if public and actions.fork_approval == WEAK_FORK_APPROVAL:
            findings.append(
                self.finding(
                    _(
                        "běhy z forků se schvalují jen u úplně nových účtů – cizí kód z PR "
                        "spustí workflow bez schválení"
                    ),
                    severity=Severity.LOW,
                    key="fork-approval",
                )
            )
        return findings


@register
class ForgeAccess(ForgeCheck):
    id = "forge-access"
    title = N_("Přístupy k repu: deploy klíče, webhooky, spolupracovníci")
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
                        _("deploy klíč „{title}“ má právo zápisu (push)").format(
                            title=key.title[:60]
                        ),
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
                        _("webhook na {target} posílá data nešifrovaně (http)").format(
                            target=target
                        ),
                        key=f"hook-http:{hook.host}",
                    )
                )
            elif hook.ssl_verify is False:
                findings.append(
                    self.finding(
                        _("webhook na {target} neověřuje certifikát").format(target=target),
                        key=f"hook-ssl:{hook.host}",
                    )
                )
            if hook.has_secret is False:
                findings.append(
                    self.finding(
                        _(
                            "webhook na {target} nemá secret – příjemce nepozná podvržený požadavek"
                        ).format(target=target),
                        severity=Severity.LOW,
                        key=f"hook-secret:{hook.host}",
                    )
                )
        writers = sorted(sec.collaborators or [], key=lambda c: c.login.lower())
        if writers:
            findings.append(
                self.finding(
                    _("{count} s právem zápisu – ověř, že přístup pořád potřebují").format(
                        count=czech.count(
                            len(writers),
                            _("externí spolupracovník"),
                            _("externí spolupracovníci"),
                            _("externích spolupracovníků"),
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
    title = N_("Nepodepsané commity a tagy na výchozí větvi")
    severity = Severity.LOW
    category = Category.SECURITY

    def run(self, repo: RepoContext) -> list[Finding]:
        branch = repo.default_branch
        if not branch or not repo.git.ref_exists(f"refs/heads/{branch}"):
            raise SkipCheck(_("výchozí větev lokálně neexistuje"))
        snap = repo.forge_snapshot
        rules = snap.security.rules if snap and snap.security else None
        required = bool(rules and rules.signatures_required)
        try:
            commits = _signed_commits(repo, branch)
            tags = _signed_tags(repo)
        except GitError as err:
            raise SkipCheck(_("git nevrátil historii: {error}").format(error=err)) from err
        findings: list[Finding] = []
        unsigned = [sha for sha, signed in commits if not signed]
        # Podpisy se hlásí, když je repo zavedlo (část podepsaná) nebo je hosting vyžaduje;
        # repo, které nepodepisuje vůbec, se nehlásí (jinak by nález měl skoro každý projekt).
        if unsigned and (required or len(unsigned) < len(commits)):
            reason = _(" (hosting podpisy vyžaduje)") if required else ""
            findings.append(
                self.finding(
                    _("{count} z posledních {total} na {branch} není podepsaných{reason}").format(
                        count=len(unsigned),
                        total=czech.count(len(commits), _("commitu"), _("commitů"), _("commitů")),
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
                    _("{count} z {total} tagů není podepsaných").format(
                        count=len(unsigned_tags), total=len(tags)
                    ),
                    key="tags",
                    count=len(unsigned_tags),
                    items=unsigned_tags[:10],
                )
            )
        return findings


def _signed_commits(repo: RepoContext, branch: str) -> list[tuple[str, bool]]:
    """Commity s hlavičkou `gpgsig` (GPG, SSH i X.509) – bez ověření podpisu, nic se nespouští."""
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
            continue  # zpráva commitu (odsazená) – hlavičky už skončily
    return result


def _signed_tags(repo: RepoContext) -> list[tuple[str, bool]]:
    """Tagy a jestli jsou podepsané (odlehčený tag podepsaný být nemůže)."""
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
