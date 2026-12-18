"""Únik osobního e-mailu v historii veřejného repa (`email-exposure`)."""

from __future__ import annotations

from collections import Counter

from repo_doctor import czech
from repo_doctor.checks.base import Check, RepoContext, SkipCheck, register
from repo_doctor.gitwrap import user_identity
from repo_doctor.i18n import N_, _
from repo_doctor.identity import is_bot, is_noreply, noreply_login, norm_name
from repo_doctor.masking import REGISTRY, mask_email
from repo_doctor.models import Category, Confidence, Finding, LocalAction, Patch, Severity
from repo_doctor.secrets_scan import fingerprint

MAX_COMMITS = 20_000

# Domény běžných poskytovatelů osobní pošty (adresa na nich je skoro jistě osobní).
PERSONAL_DOMAINS = frozenset(
    {
        "gmail.com",
        "googlemail.com",
        "outlook.com",
        "hotmail.com",
        "live.com",
        "msn.com",
        "yahoo.com",
        "ymail.com",
        "icloud.com",
        "me.com",
        "mac.com",
        "proton.me",
        "protonmail.com",
        "pm.me",
        "tutanota.com",
        "tuta.io",
        "gmx.com",
        "gmx.net",
        "gmx.de",
        "web.de",
        "mail.ru",
        "yandex.ru",
        "yandex.com",
        "aol.com",
        "zoho.com",
        "fastmail.com",
        "hey.com",
        "seznam.cz",
        "email.cz",
        "post.cz",
        "centrum.cz",
        "atlas.cz",
        "volny.cz",
        "azet.sk",
        "zoznam.sk",
        "wp.pl",
        "o2.pl",
        "posteo.de",
        "mailbox.org",
    }
)


def is_personal_domain(email: str) -> bool:
    return email.casefold().rpartition("@")[2] in PERSONAL_DOMAINS


@register
class EmailExposure(Check):
    id = "email-exposure"
    title = N_("Osobní e-mail v historii veřejného repa")
    severity = Severity.MEDIUM
    category = Category.SECURITY
    network = True  # viditelnost se zjišťuje z hostingu
    fixable = True

    def run(self, repo: RepoContext) -> list[Finding]:
        if repo.visibility == "unknown":
            raise SkipCheck(_("viditelnost repa na hostingu neznámá"))
        if repo.visibility != "public":
            return []
        names, emails = user_identity()
        emails = emails | {e.strip().casefold() for e in repo.config.my_emails if e.strip()}
        if not names and not emails:
            raise SkipCheck(
                _("neznám tvůj e-mail – nastav git config --global user.email nebo my_emails")
            )
        noreply = repo.noreply_email or ""
        login = noreply_login(noreply) if noreply else None
        # veřejná historie = remote-tracking větve a tagy (vydání); bez remote větví aspoň HEAD
        refs = ["--remotes"] if repo.git.run("branch", "-r", check=False).strip() else ["HEAD"]
        out = repo.git.run(
            "log",
            f"--max-count={MAX_COMMITS}",
            "--format=%an%x00%ae%x00%cn%x00%ce",
            *refs,
            "--tags",
            "--",
            check=False,
        )
        lines = out.splitlines()
        commits: list[list[tuple[str, str]]] = []
        for line in lines:
            parts = line.split("\0")
            if len(parts) == 4:
                commits.append(
                    [(parts[0].strip(), parts[1].strip()), (parts[2].strip(), parts[3].strip())]
                )

        def my_noreply(email: str) -> bool:
            return bool(noreply) and (
                email == noreply.casefold() or (login is not None and noreply_login(email) == login)
            )

        # tvoje jména: z konfigurace, login z noreply adresy a jména u commitů s tvou adresou
        my_names = {norm_name(n) for n in names} | ({norm_name(login)} if login else set())
        for pair in commits:
            for name, email in pair:
                key = email.casefold()
                if key in emails or my_noreply(key):
                    my_names.add(norm_name(name))
        my_names.discard("")
        counts: Counter[str] = Counter()
        originals: dict[str, str] = {}
        names_of: dict[str, set[str]] = {}  # adresa → normalizovaná jména, se kterými se objevila
        for pair in commits:
            seen: set[str] = set()
            for name, email in pair:
                key = email.casefold()
                if not key or "@" not in key or is_noreply(key) or is_bot(name, key) or key in seen:
                    continue
                seen.add(key)
                names_of.setdefault(key, set()).add(norm_name(name))
                counts[key] += 1
                originals.setdefault(key, email)
        sure: list[str] = []
        likely: list[str] = []
        for key in counts:
            used_by = names_of[key]
            if key in emails or (used_by & my_names and is_personal_domain(key)):
                sure.append(key)
            elif used_by and used_by <= my_names:
                # jiná doména, ale jen pod tvými jmény – nejspíš tvoje (pracovní, vlastní doména)
                likely.append(key)
        findings: list[Finding] = []
        # noreply už nastavený: oprava by nic nezměnila, zbývá jen ruční přepis historie (#201)
        current = (repo.git.config_get("user.email") or "") if noreply else ""
        can_fix = bool(noreply) and current.casefold() != noreply.casefold()
        order = {key: i for i, (key, _n) in enumerate(counts.most_common())}
        for key in sorted(sure, key=order.__getitem__):
            n = counts[key]
            REGISTRY.add(originals[key])  # obrana do hloubky: nikde jinde se neobjeví celý
            masked = mask_email(originals[key])
            findings.append(
                self.finding(
                    _("veřejná historie obsahuje tvůj e-mail {masked} ({commits})").format(
                        masked=masked, commits=czech.commits(n)
                    ),
                    key=fingerprint(key),
                    fixable=can_fix,
                    email=masked,
                    commits=n,
                    noreply=noreply,
                )
            )
        for key in sorted(likely, key=order.__getitem__):
            n = counts[key]
            REGISTRY.add(originals[key])
            masked = mask_email(originals[key])
            findings.append(
                self.finding(
                    _(
                        "veřejná historie obsahuje další adresu, nejspíš tvoji: {masked} "
                        "({commits} pod tvým jménem) – pokud není tvoje, přidej ji do allowlistu"
                    ).format(masked=masked, commits=czech.commits(n)),
                    title=_("Další osobní adresa v historii veřejného repa"),
                    severity=Severity.LOW,
                    confidence=Confidence.LIKELY,
                    key=fingerprint(key),
                    fixable=can_fix,
                    email=masked,
                    commits=n,
                    noreply=noreply,
                )
            )
        if findings and len(lines) >= MAX_COMMITS:
            findings.append(
                self.incomplete(
                    _("prošlo se jen posledních {MAX_COMMITS} commitů").format(
                        MAX_COMMITS=MAX_COMMITS
                    ),
                    severity=Severity.LOW,  # hlásí se jen spolu s nálezy
                )
            )
        return findings

    def fix(self, repo: RepoContext, findings: list[Finding]) -> Patch | None:
        noreply = next((str(f.data.get("noreply")) for f in findings if f.data.get("noreply")), "")
        if not noreply:
            return None
        current = repo.git.config_get("user.email") or ""
        if current.casefold() == noreply.casefold():
            return Patch(
                check_id=self.id,
                title=_("noreply e-mail pro nové commity"),
                summary="",
                notes=[
                    _(
                        "user.email v tomto repu už je {noreply}, nové commity ho používají. "
                        "Stará historie se mění jen ručně (repo-doctor explain email-exposure)."
                    ).format(noreply=noreply)
                ],
            )
        return Patch(
            check_id=self.id,
            title=_("noreply e-mail pro nové commity"),
            summary=_(
                "user.email v tomto repu → {noreply} (jen .git/config, historie se nemění)"
            ).format(noreply=noreply),
            local=[
                LocalAction(
                    kind="git_config",
                    key="user.email",
                    value=noreply,
                    description=f"git config --local user.email {noreply}",
                    display_old=mask_email(current) if current else None,
                    display_new=noreply,
                )
            ],
            notes=[
                _(
                    "Mění se jen nové commity v tomto repu. Stará historie zůstává – přepis "
                    "(git filter-repo --mailmap) repo-doctor nedělá, viz repo-doctor explain email-exposure."
                ),
                _(
                    "Na hostingu zapni skrývání e-mailu (GitHub: Settings → Emails → Keep my email "
                    "addresses private)."
                ),
            ],
        )
