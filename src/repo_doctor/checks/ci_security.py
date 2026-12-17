"""Bezpečnost CI workflow (GitHub Actions, Forgejo/Gitea Actions) – `ci-security`.

GitLab CI, Woodpecker a Drone kontroluje `ci_platforms`.

Workflow se jen čtou (`yaml.safe_load`), nic z nich se nespouští. Nálezy:
nepřipnuté akce a volané workflow, `pull_request_target` / `issue_comment` s checkoutem kódu z PR,
injekce výrazů do `run:` a do `GITHUB_ENV`, široká oprávnění tokenu, tajemství vypisovaná do logu,
`secrets: inherit`, `curl | sh`, token v `.git/config` po checkoutu, image bez digestu, artefakty
z `workflow_run` bez ověření původu, Dependabot bez `github-actions` a self-hosted runner ve
veřejném repu. Zranitelné verze akcí (OSV) hlásí `deps-vulnerable`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any

import yaml

from repo_doctor import czech
from repo_doctor.checks.base import Check, RepoContext, register
from repo_doctor.checks.ci_platforms import (
    gitlab_findings,
    pipe_to_shell,
    pipeline_findings,
)
from repo_doctor.i18n import N_, _
from repo_doctor.models import Category, FileChange, Finding, Patch, Severity

WORKFLOW_DIRS = (".github/workflows/", ".forgejo/workflows/", ".gitea/workflows/")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
# Akce vlastněné samotným GitHubem – nepřipnutí je méně rizikové (viz `unpinned_severity`).
FIRST_PARTY_OWNERS = frozenset({"actions", "github"})
# Pole událostí, která ovládá autor PR / issue / komentáře (nedůvěryhodný vstup).
UNTRUSTED_EXPR = re.compile(
    r"\$\{\{[^}]*\bgithub\.(?:"
    r"head_ref|"
    r"event\.(?:"
    r"issue\.(?:title|body)|"
    r"pull_request\.(?:title|body|head\.ref|head\.label|head\.repo\.default_branch)|"
    r"comment\.body|review\.body|review_comment\.body|discussion\.(?:title|body)|"
    r"pages\.[^}]*\.page_name|"
    r"commits\.[^}]*\.(?:message|author\.(?:email|name))|"
    r"head_commit\.(?:message|author\.(?:email|name))|"
    r"workflow_run\.(?:head_branch|head_commit\.message|display_title)"
    r"))[^}]*\}\}"
)
# Ref, který vede na kód z cizího PR (checkout `with.ref`).
PR_HEAD_REF = re.compile(
    r"github\.(?:event\.pull_request\.(?:head\.(?:sha|ref)|number|merge_commit_sha)|head_ref|"
    r"event\.workflow_run\.head_(?:sha|branch))|refs/pull/"
)
# Checkout kódu z PR přímo v shellu.
PR_CHECKOUT_RUN = re.compile(r"\bgh\s+pr\s+checkout\b|\bgit\s+fetch\b[^\n]*\bpull/")
SECRET_EXPR = re.compile(r"\$\{\{\s*secrets\.(?!GITHUB_TOKEN\b)[A-Za-z0-9_]+")
ECHO_SECRET = re.compile(
    r"\b(?:echo|printf)\b[^\n|>]*\$\{\{\s*secrets\.(?!GITHUB_TOKEN\b)[^\n|>]*$",
    re.IGNORECASE | re.MULTILINE,
)  # výpis do logu; `echo … | docker login --password-stdin` ani `> soubor` se nepočítá
XTRACE = re.compile(r"(?m)^\s*set\s+-[a-zA-Z]*x|set\s+-o\s+xtrace|\bbash\s+-[a-zA-Z]*x")
FOREIGN_PR_EVENTS = frozenset(
    {"pull_request_target", "workflow_run", "issue_comment", "issues", "discussion"}
)
# Události s právy repa a tajemstvími, které spouští cizí obsah (PR, komentář).
PRIVILEGED_EVENTS = frozenset({"pull_request_target", "workflow_run", "issue_comment"})
# Zápis do souborů, které řídí další kroky jobu (proměnné prostředí, PATH, výstupy):
# `>> "$GITHUB_ENV"`, `| tee -a "$GITHUB_ENV"`, blok `{ …; } >> "$GITHUB_ENV"`.
GITHUB_FILE_WRITE = re.compile(
    r"(?:>>?|\btee(?:[ \t]++-[A-Za-z-]++)*+[ \t])[ \t]*+[\"']?\$\{?"
    r"(GITHUB_ENV|GITHUB_PATH|GITHUB_OUTPUT)\b"
)
ENV_REF = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)")
# `cat >> "$GITHUB_ENV" <<EOF` – obsah až po řádek s oddělovačem jde do souboru
HEREDOC = re.compile(r"<<-?[ \t]*+[\"']?([A-Za-z_][A-Za-z0-9_]*+)")
MAX_HEREDOC_LINES = 200
ARTIFACT_DOWNLOAD = re.compile(
    r"actions/download-artifact|dawidd6/action-download-artifact|\bgh\s+run\s+download\b"
)
# Ověření, odkud artefakt `workflow_run` pochází (repo / fork, ze kterého běh vzešel).
ORIGIN_CHECK = re.compile(r"workflow_run\.head_repository|workflow_run\.repository\.fork")
VERSION_TAG = re.compile(r"^v?(\d+(?:\.\d+){0,2})$")
# Ref, který vypadá jako vydaná verze (`v4`, `v1.0.64`, `2.0.0-rc.1`), nebo zkrácené SHA.
# Cokoli jiného (`master`, `main`, `stable`, `latest`, `release/v1`) se bere jako větev:
# mění se s každým pushem bez vydání.
RELEASE_REF = re.compile(r"^v?\d+(?:\.\d+)*(?:[-+][0-9A-Za-z.+-]*)?$|^[0-9a-f]{7,39}$")


def is_branch_ref(ref: str) -> bool:
    """`@master`, `@main` a jiné refy, které nejsou verzí ani commitem."""
    return not SHA_RE.match(ref) and not RELEASE_REF.match(ref)


def unpinned_severity(first_party: bool, branch: bool, secrets: bool) -> Severity:
    """Závažnost nepřipnuté akce (#254).

    | | tag verze | větev |
    |---|---|---|
    | `actions/*`, `github/*` | LOW | MEDIUM |
    | třetí strana | MEDIUM (HIGH s tajemstvími) | MEDIUM (HIGH s tajemstvími) |

    HIGH zůstává jen pro případ, kdy cizí kód dostane tajemství. Větev třetí strany bez
    tajemství je MEDIUM jako tag; vážnost ukazuje zpráva, `ref_type` a pořadí (větve první).
    """
    if first_party:
        return Severity.MEDIUM if branch else Severity.LOW
    return Severity.HIGH if secrets else Severity.MEDIUM


USES_LINE = re.compile(
    r"^[ \t]*-?[ \t]*uses:[ \t]*['\"]?([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)(?:/[^@'\"\s]*)?@"
    r"([^'\"\s#]+)['\"]?[ \t]*(?:#[ \t]*(\S+))?",
    re.MULTILINE,
)


def normalize_expr(text: str) -> str:
    """`github.event['issue']['title']` → `github.event.issue.title`, `format('{0}', …)` bez `{0}`."""
    text = re.sub(r"\[\s*['\"]([A-Za-z0-9_-]+)['\"]\s*\]", r".\1", text)
    return re.sub(r"\{\d+\}", "", text)


@dataclass(frozen=True)
class ActionRef:
    """`uses: owner/repo[/path]@ref` v souboru workflow."""

    file: str
    line: int
    uses: str  # celý text za `uses:` (bez uvozovek)
    repo: str  # owner/repo (bez cesty uvnitř repa)
    ref: str
    reusable: bool = False  # `jobs.<id>.uses` – volaný (reusable) workflow

    @property
    def owner(self) -> str:
        return self.repo.split("/", 1)[0].lower()

    @property
    def key(self) -> str:
        return f"{self.repo}@{self.ref}"


@dataclass
class Workflow:
    path: str
    text: str
    data: dict[Any, Any]
    events: set[str] = field(default_factory=set)

    @property
    def github(self) -> bool:
        return self.path.startswith(".github/")

    def line_of(self, needle: str, start: int = 0) -> int:
        for i, line in enumerate(self.text.splitlines()[start:], start=start + 1):
            if needle in line:
                return i
        return 0

    def jobs(self) -> list[tuple[str, dict[str, Any]]]:
        jobs = self.data.get("jobs")
        if not isinstance(jobs, dict):
            return []
        return [(str(k), v) for k, v in jobs.items() if isinstance(v, dict)]

    def steps(self) -> list[tuple[str, dict[str, Any]]]:
        out: list[tuple[str, dict[str, Any]]] = []
        for name, job in self.jobs():
            for step in job.get("steps") or []:
                if isinstance(step, dict):
                    out.append((name, step))
        return out


def _env(section: object) -> dict[Any, Any]:
    """`env:` workflow nebo jobu (jen slovník; výraz `${{ fromJSON(…) }}` se nehodnotí)."""
    env = section.get("env") if isinstance(section, dict) else None
    return env if isinstance(env, dict) else {}


def _events(data: dict[Any, Any]) -> set[str]:
    # YAML 1.1 (pyyaml) čte klíč `on` jako True
    on = data.get("on", data.get(True))
    if isinstance(on, str):
        return {on}
    if isinstance(on, list):
        return {str(e) for e in on}
    if isinstance(on, dict):
        return {str(e) for e in on}
    return set()


def _is_workflow(path: str) -> bool:
    return path.startswith(WORKFLOW_DIRS) and PurePosixPath(path).suffix in (".yml", ".yaml")


def load_workflows(
    repo: RepoContext, ref: str | None = None, failed: list[str] | None = None
) -> list[Workflow]:
    """Workflow z pracovního stromu, nebo s `ref` z jiného commitu (bez checkoutu).

    Cesty workflow, které nejdou naparsovat, přidá do `failed`.
    """
    out: list[Workflow] = []
    if ref is None:
        paths = [p for p in repo.tracked_files if _is_workflow(p)]
    else:
        paths = [e.path for e in repo.git.ls_tree_sizes(ref) if _is_workflow(e.path)]
    for path in paths:
        text = (
            repo.read_text(path, limit_kb=512)
            if ref is None
            else repo.read_ref_text(ref, path, limit_kb=512)
        )
        if not text:
            continue
        try:
            data = yaml.safe_load(text)
        except (yaml.YAMLError, RecursionError, MemoryError, ValueError):
            if failed is not None:
                failed.append(path)
            continue
        if isinstance(data, dict):
            out.append(Workflow(path, text, data, _events(data)))
    return out


def parse_uses(uses: str) -> tuple[str, str] | None:
    """`owner/repo/sub@ref` → (owner/repo, ref). Lokální (`./`) a `docker://` akce → None."""
    uses = uses.strip().strip("'\"")
    if uses.startswith(("./", "docker://")) or "@" not in uses:
        return None
    target, _sep, ref = uses.rpartition("@")
    if "://" in target:  # Forgejo: https://code.forgejo.org/actions/checkout@v4
        target = (
            target.split("://", 1)[1].split("/", 1)[1] if "/" in target.split("://", 1)[1] else ""
        )
    parts = [p for p in target.split("/") if p]
    if len(parts) < 2 or not ref:
        return None
    return "/".join(parts[:2]), ref


def action_refs(wf: Workflow) -> list[ActionRef]:
    refs: list[ActionRef] = []
    last = 0
    for _job, step in wf.steps():
        uses = step.get("uses")
        if not isinstance(uses, str):
            continue
        parsed = parse_uses(uses)
        if parsed is None:
            continue
        line = wf.line_of(uses.strip(), last) or wf.line_of(uses.strip())
        last = max(last, line)
        refs.append(ActionRef(wf.path, line, uses.strip(), parsed[0], parsed[1]))
    # akce použité přímo jako job (reusable workflow) – `jobs.<id>.uses`
    for _name, job in wf.jobs():
        uses = job.get("uses")
        if isinstance(uses, str) and (parsed := parse_uses(uses)):
            refs.append(
                ActionRef(wf.path, wf.line_of(uses.strip()), uses.strip(), *parsed, reusable=True)
            )
    return refs


def unpinned_refs(workflows: list[Workflow], trusted: set[str]) -> list[ActionRef]:
    return [
        r
        for wf in workflows
        for r in action_refs(wf)
        if not SHA_RE.match(r.ref) and r.owner not in trusted
    ]


def action_versions(text: str) -> list[tuple[str, str]]:
    """Akce z textu workflow s verzí podle tagu (`@v4.1.0`, nebo `@<sha> # v4.1.0`) pro OSV.

    Vrací (owner/repo malými písmeny, verze bez `v`). Větve (`@main`) a SHA bez tagu se vynechají.
    """
    out: list[tuple[str, str]] = []
    for m in USES_LINE.finditer(text):
        repo, ref, comment = m.group(1), m.group(2), m.group(3) or ""
        tag = VERSION_TAG.match(ref) or (VERSION_TAG.match(comment) if SHA_RE.match(ref) else None)
        if tag and not repo.startswith("."):
            out.append((repo.lower(), tag.group(1)))
    return out


def _image(value: object) -> str:
    if isinstance(value, dict):
        value = value.get("image")
    return value.strip() if isinstance(value, str) else ""


def _image_risk(image: str) -> Severity | None:
    """Image bez digestu: bez tagu / `latest` medium, s tagem low; výraz `${{ }}` se nehodnotí."""
    if not image or "${{" in image or "@sha256:" in image:
        return None
    last = image.rsplit("/", 1)[-1]
    tag = last.split(":", 1)[1] if ":" in last else ""
    return Severity.MEDIUM if tag in ("", "latest") else Severity.LOW


def _job_images(job: dict[str, Any]) -> list[tuple[str, str]]:
    """(kde, image) z `container:`, `services:` a kroků `uses: docker://…`."""
    out: list[tuple[str, str]] = []
    if image := _image(job.get("container")):
        out.append(("container", image))
    services = job.get("services")
    if isinstance(services, dict):
        for name, svc in services.items():
            if image := _image(svc):
                out.append((f"services.{name}", image))
    for step in job.get("steps") or []:
        uses = step.get("uses") if isinstance(step, dict) else None
        if isinstance(uses, str) and uses.strip().startswith("docker://"):
            out.append(("uses", uses.strip().removeprefix("docker://")))
    return out


def _inherits(wf: Workflow, ref: ActionRef) -> bool:
    return any(
        str(job.get("uses", "")).strip() == ref.uses and job.get("secrets") == "inherit"
        for _name, job in wf.jobs()
    )


def _false(value: object) -> bool:
    return value is False or str(value).strip().lower() == "false"


def trusted_owners(repo: RepoContext) -> set[str]:
    return {o.lower() for o in repo.config.ci.trusted_action_owners}


@register
class CISecurity(Check):
    id = "ci-security"
    title = N_("Rizikové nastavení CI workflow")
    severity = Severity.MEDIUM
    category = Category.SECURITY
    fixable = True

    def run(self, repo: RepoContext) -> list[Finding]:
        unparsable: list[str] = []
        workflows = load_workflows(repo, failed=unparsable)
        findings: list[Finding] = []
        trusted = trusted_owners(repo)
        for wf in workflows:
            findings += self._workflow(repo, wf, trusted)
        findings += self._dependabot(repo, workflows)
        try:
            findings += gitlab_findings(self, repo, unparsable)
            findings += pipeline_findings(self, repo, unparsable)
        except (RecursionError, MemoryError):  # patologicky vnořený YAML – raději nic než pád skenu
            pass
        findings += self._default_branch(repo, workflows, trusted)
        findings = findings[:50]
        if unparsable:
            findings.append(self.unparsable(sorted(set(unparsable))))
        return findings

    def _default_branch(
        self, repo: RepoContext, current: list[Workflow], trusted: set[str]
    ) -> list[Finding]:
        """Workflow z výchozí větve, liší-li se od checkoutu (#174).

        Události `pull_request_target`, `workflow_run`, `issue_comment` nebo `schedule`
        spouští workflow v podobě z výchozí větve – riziko tam platí, i když ho aktuální
        větev už opravila. Hlásí se jen soubory, jejichž obsah se liší; oprava se nenabízí
        (léčba mění pracovní strom, ne jinou větev).
        """
        view = repo.default_branch_view
        if view is None:
            return []
        ref, branch = view
        here = {wf.path: wf.text for wf in current}
        out: list[Finding] = []
        for wf in load_workflows(repo, ref):
            if here.get(wf.path) == wf.text:
                continue
            for f in self._workflow(repo, wf, trusted):
                message = _("na výchozí větvi {branch}: {message}").format(
                    branch=branch, message=f.message
                )
                out.append(
                    f.model_copy(
                        update={
                            "message": message,
                            "key": f"{branch}:{f.key}",
                            "fixable": False,
                            "data": {**f.data, "branch": branch},
                        }
                    )
                )
        return out

    def _dependabot(self, repo: RepoContext, workflows: list[Workflow]) -> list[Finding]:
        """Dependabot je nastavený, ale akce ve workflow neaktualizuje (chybí `github-actions`)."""
        if not any(wf.github and action_refs(wf) for wf in workflows):
            return []
        path = next(
            (
                p
                for p in (".github/dependabot.yml", ".github/dependabot.yaml")
                if p in repo.tracked_files
            ),
            None,
        )
        text = repo.read_text(path, limit_kb=256) if path else None
        if not path or text is None:
            return []  # bez Dependabotu hlásí dependency-bot-missing
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError:
            return []
        updates = data.get("updates") if isinstance(data, dict) else None
        if not isinstance(updates, list):
            return []
        if any(
            isinstance(u, dict) and u.get("package-ecosystem") == "github-actions" for u in updates
        ):
            return []
        return [
            self.finding(
                _(
                    "dependabot.yml neaktualizuje akce ve workflow (chybí package-ecosystem: github-actions)"
                ),
                title=_("Dependabot bez github-actions"),
                severity=Severity.LOW,
                path=path,
                line=1,
                key=f"dependabot:{path}",
                kind="dependabot-actions",
                fixable=False,
            )
        ]

    def _workflow(self, repo: RepoContext, wf: Workflow, trusted: set[str]) -> list[Finding]:
        out: list[Finding] = []
        uses_secrets = bool(SECRET_EXPR.search(wf.text))
        # 1) nepřipnuté akce – větve před tagy (vážnější i při stejné závažnosti, #254)
        refs = sorted(unpinned_refs([wf], trusted), key=lambda r: not is_branch_ref(r.ref))
        for ref in refs:
            first_party = ref.owner in FIRST_PARTY_OWNERS
            branch = is_branch_ref(ref.ref)
            secrets = not first_party and (uses_secrets or (ref.reusable and _inherits(wf, ref)))
            sha = repo.action_shas.get(ref.key, "")
            notes = []
            if branch:
                notes.append(
                    _("{ref} je větev, ne verze – mění se s každým pushem").format(ref=ref.ref)
                )
            if secrets:
                notes.append(_("workflow pracuje s tajemstvími"))
            out.append(
                self.finding(
                    (
                        _("volaný workflow {uses} není připnutý na commit SHA")
                        if ref.reusable
                        else _("akce {uses} není připnutá na commit SHA")
                    ).format(uses=ref.uses)
                    + (f" ({'; '.join(notes)})" if notes else ""),
                    title=_("Volaný workflow nepřipnutý na commit")
                    if ref.reusable
                    else _("Akce nepřipnutá na commit"),
                    severity=unpinned_severity(first_party, branch, secrets),
                    path=wf.path,
                    line=ref.line,
                    # klíč (a tím otisk pro allowlist) se nemění se závažností (#254)
                    key=f"unpinned:{wf.path}:{ref.key}",
                    kind="unpinned",
                    fixable=bool(sha),
                    action=ref.uses,
                    sha=sha,
                    owner="first-party" if first_party else "third-party",
                    ref_type="branch" if branch else "version",
                )
            )
        # 2) pull_request_target / workflow_run + checkout kódu z PR
        privileged = wf.events & PRIVILEGED_EVENTS
        if privileged:
            event = sorted(privileged)[0]
            comment_only = privileged == {"issue_comment"}
            for job, step in wf.steps():
                with_ = step.get("with") if isinstance(step.get("with"), dict) else {}
                ref_value = str((with_ or {}).get("ref", ""))
                uses = str(step.get("uses", ""))
                run_text = str(step.get("run", ""))
                # issue_comment nemá hlavu PR v kontextu – ref se zjišťuje v jiném kroku
                # (`steps.<id>.outputs…`), takže u něj stačí jakýkoli výraz v `ref:`
                pr_code = (
                    "checkout" in uses
                    and (
                        PR_HEAD_REF.search(normalize_expr(ref_value))
                        or ("issue_comment" in privileged and "${{" in ref_value)
                    )
                ) or PR_CHECKOUT_RUN.search(run_text)
                if pr_code:
                    what = ref_value.strip() or PR_CHECKOUT_RUN.search(run_text).group(0)  # type: ignore[union-attr]
                    out.append(
                        self.finding(
                            _(
                                "{event} spouští kód z PR (checkout {what}) s právy repa · job {job}"
                            ).format(event=event, what=what, job=job),
                            title=_("issue_comment s kódem z PR")
                            if comment_only
                            else _("pull_request_target s kódem z PR"),
                            severity=Severity.HIGH,
                            path=wf.path,
                            line=wf.line_of("ref:", wf.line_of(uses) - 1 if uses else 0)
                            or wf.line_of(event),
                            key=f"prt:{wf.path}:{job}",
                            kind="pull_request_target",
                            fixable=False,
                        )
                    )
        # 3) injekce výrazů do run: / skriptu github-script, 5) tajemství v logu
        for job, step in wf.steps():
            run = step.get("run")
            with_ = step.get("with") if isinstance(step.get("with"), dict) else {}
            script = (
                (with_ or {}).get("script") if "github-script" in str(step.get("uses")) else None
            )
            if isinstance(script, str) and not isinstance(run, str):
                where, run = _("script: (github-script) vkládá"), script
            elif isinstance(run, str):
                where = _("run: vkládá")
            else:
                continue
            first = run.strip().splitlines()[0] if run.strip() else ""
            line = wf.line_of(first) if first else 0
            m = UNTRUSTED_EXPR.search(normalize_expr(run))
            if m:
                out.append(
                    self.finding(
                        _("{where} nedůvěryhodný vstup {expr} přímo do kódu · job {job}").format(
                            where=where, expr=m.group(0), job=job
                        ),
                        title=_("Injekce výrazu do run:"),
                        severity=Severity.HIGH,
                        path=wf.path,
                        line=line,
                        key=f"inject:{wf.path}:{job}:{m.group(0)}",
                        kind="injection",
                        fixable=False,
                    )
                )
            env = step.get("env") if isinstance(step.get("env"), dict) else {}
            if where.startswith("run"):
                # proměnné z `env:` workflow a jobu platí i v kroku (krok je může přepsat)
                scoped = {**_env(wf.data), **_env(dict(wf.jobs()).get(job)), **(env or {})}
                out += self._run_rules(wf, job, run, scoped, line)
            step_secrets = bool(SECRET_EXPR.search(run)) or any(
                SECRET_EXPR.search(str(v)) for v in (env or {}).values()
            )
            if where.startswith("run") and (
                ECHO_SECRET.search(run) or (step_secrets and XTRACE.search(run))
            ):
                out.append(
                    self.finding(
                        _("krok vypisuje tajemství do logu (echo nebo set -x) · job {job}").format(
                            job=job
                        ),
                        title=_("Tajemství v logu CI"),
                        severity=Severity.MEDIUM,
                        path=wf.path,
                        line=line,
                        key=f"log:{wf.path}:{job}:{line}",
                        kind="secret-log",
                        fixable=False,
                    )
                )
        # 4) oprávnění tokenu
        perms = [wf.data.get("permissions")] + [j.get("permissions") for _name, j in wf.jobs()]
        if any(p == "write-all" for p in perms):
            out.append(
                self.finding(
                    _("permissions: write-all – token workflow smí zapisovat úplně všude"),
                    title=_("Široká oprávnění tokenu"),
                    path=wf.path,
                    line=wf.line_of("write-all"),
                    key=f"perms:{wf.path}:write-all",
                    kind="permissions",
                    fixable=False,
                )
            )
        elif wf.events & FOREIGN_PR_EVENTS and all(p is None for p in perms):
            out.append(
                self.finding(
                    _(
                        "workflow spouštěný cizími PR ({join}) nemá omezená oprávnění tokenu (permissions)"
                    ).format(join=", ".join(sorted(wf.events & FOREIGN_PR_EVENTS))),
                    title=_("Chybí omezení oprávnění tokenu"),
                    path=wf.path,
                    line=1,
                    key=f"perms:{wf.path}:missing",
                    kind="permissions",
                    fixable=False,
                )
            )
        out += self._job_rules(repo, wf)
        # 6) self-hosted runner ve veřejném repu
        if wf.github and repo.visibility == "public":
            for job, data in wf.jobs():
                runs_on = data.get("runs-on")
                labels = (
                    [runs_on]
                    if isinstance(runs_on, str)
                    else runs_on
                    if isinstance(runs_on, list)
                    else (runs_on or {}).get("labels", [])
                    if isinstance(runs_on, dict)
                    else []
                )
                if any(str(lbl) == "self-hosted" for lbl in labels or []):
                    out.append(
                        self.finding(
                            _(
                                "veřejné repo používá self-hosted runner · job {job} – cizí PR může spustit kód na tvém stroji"
                            ).format(job=job),
                            title=_("Self-hosted runner ve veřejném repu"),
                            severity=Severity.HIGH,
                            path=wf.path,
                            line=wf.line_of("self-hosted"),
                            key=f"selfhosted:{wf.path}:{job}",
                            kind="self-hosted",
                            fixable=False,
                        )
                    )
        return out

    def _run_rules(
        self, wf: Workflow, job: str, run: str, env: dict[Any, Any], line: int
    ) -> list[Finding]:
        """`curl | sh` a zápis nedůvěryhodných proměnných do GITHUB_ENV / GITHUB_PATH / GITHUB_OUTPUT."""
        out: list[Finding] = []
        if cmd := pipe_to_shell(run):
            out.append(
                self.finding(
                    _("krok stahuje skript a rovnou ho spouští ({cmd}) · job {job}").format(
                        cmd=cmd[:80], job=job
                    ),
                    title=_("curl | sh v CI"),
                    severity=Severity.MEDIUM,
                    path=wf.path,
                    line=line,
                    key=f"pipe:{wf.path}:{job}:{cmd[:80]}",
                    kind="pipe-to-shell",
                    fixable=False,
                )
            )
        tainted = {str(k) for k, v in env.items() if UNTRUSTED_EXPR.search(normalize_expr(str(v)))}
        lines = run.splitlines()
        block_start: int | None = None
        for i, text_line in enumerate(lines):
            stripped = text_line.strip()
            opened = block_start
            if stripped.startswith("{") and "}" not in stripped:
                block_start = i  # `{` … `} >> "$GITHUB_ENV"` – zapisuje celý blok
            elif stripped.startswith("}"):
                block_start = None
            target = GITHUB_FILE_WRITE.search(text_line)
            if not target:
                continue
            scope = [text_line]
            if stripped.startswith("}") and opened is not None:
                scope = lines[opened : i + 1]
            elif heredoc := HEREDOC.search(text_line):
                end = heredoc.group(1)
                body = lines[i + 1 : i + 1 + MAX_HEREDOC_LINES]
                scope += body[: next((n for n, b in enumerate(body) if b.strip() == end), None)]
            # výraz `${{ … }}` přímo v řádku už hlásí injekce do run:, tady jde o proměnné
            via_env = {n for s in scope for n in ENV_REF.findall(s) if n in tainted}
            if not via_env:
                continue
            name = target.group(1)
            risky = name != "GITHUB_OUTPUT" and bool(wf.events & FOREIGN_PR_EVENTS)
            out.append(
                self.finding(
                    _("krok zapisuje nedůvěryhodný vstup ({value}) do {file} · job {job}").format(
                        value="$" + sorted(via_env)[0],
                        file=name,
                        job=job,
                    ),
                    title=_("Nedůvěryhodný vstup v {file}").format(file=name),
                    severity=Severity.HIGH if risky else Severity.MEDIUM,
                    path=wf.path,
                    line=wf.line_of(text_line.strip()) or line,
                    key=f"envfile:{wf.path}:{job}:{name}",
                    kind="env-injection",
                    fixable=False,
                )
            )
            break
        return out

    def _job_rules(self, repo: RepoContext, wf: Workflow) -> list[Finding]:
        out: list[Finding] = []
        foreign = sorted(wf.events & PRIVILEGED_EVENTS)
        for job, data in wf.jobs():
            uses = data.get("uses")
            # secrets: inherit u volaného workflow z cizího repa
            if (
                isinstance(uses, str)
                and data.get("secrets") == "inherit"
                and not uses.strip().startswith("./")
            ):
                out.append(
                    self.finding(
                        _(
                            "job {job} předává volanému workflow {uses} všechna tajemství repa (secrets: inherit)"
                        ).format(job=job, uses=uses.strip()),
                        title=_("secrets: inherit u cizího workflow"),
                        severity=Severity.MEDIUM,
                        path=wf.path,
                        line=wf.line_of("inherit"),
                        key=f"inherit:{wf.path}:{job}",
                        kind="secrets-inherit",
                        fixable=False,
                    )
                )
            # image v container:, services: a docker:// bez digestu
            for where, image in _job_images(data):
                sev = _image_risk(image)
                if sev is None:
                    continue
                out.append(
                    self.finding(
                        _("image {image} ({where}) není připnutý na digest · job {job}").format(
                            image=image, where=where, job=job
                        ),
                        title=_("Image bez digestu v CI"),
                        severity=sev,
                        path=wf.path,
                        line=wf.line_of(image),
                        key=f"image:{wf.path}:{job}:{image}",
                        kind="image-unpinned",
                        fixable=False,
                    )
                )
            # checkout nechá token v .git/config – vadí u nahrávání artefaktů a cizího kódu
            steps = [s for s in data.get("steps") or [] if isinstance(s, dict)]
            uploads = any("upload-artifact" in str(s.get("uses", "")) for s in steps)
            if uploads or foreign:
                for step in steps:
                    step_uses = str(step.get("uses", ""))
                    if "actions/checkout" not in step_uses:
                        continue
                    with_ = step.get("with") if isinstance(step.get("with"), dict) else {}
                    if _false((with_ or {}).get("persist-credentials")):
                        continue
                    why = foreign[0] if foreign else _("nahrává artefakty")
                    out.append(
                        self.finding(
                            _(
                                "checkout bez persist-credentials: false nechá token v .git/config ({why}) · job {job}"
                            ).format(why=why, job=job),
                            title=_("Token po checkoutu zůstává v .git/config"),
                            severity=Severity.MEDIUM if foreign else Severity.LOW,
                            path=wf.path,
                            line=wf.line_of(step_uses.strip()),
                            key=f"persist:{wf.path}:{job}",
                            kind="persist-credentials",
                            fixable=False,
                        )
                    )
                    break
        # workflow_run: artefakt z cizího běhu bez ověření původu
        if (
            "workflow_run" in wf.events
            and ARTIFACT_DOWNLOAD.search(wf.text)
            and not ORIGIN_CHECK.search(normalize_expr(wf.text))
        ):
            out.append(
                self.finding(
                    _(
                        "workflow_run stahuje artefakty z běhu, který mohl spustit cizí PR, a neověřuje jejich původ"
                    ),
                    title=_("Artefakty z workflow_run bez ověření"),
                    severity=Severity.MEDIUM,
                    path=wf.path,
                    line=wf.line_of("download") or wf.line_of("workflow_run"),
                    key=f"artifact:{wf.path}",
                    kind="workflow-run-artifact",
                    fixable=False,
                )
            )
        return out

    def fix(self, repo: RepoContext, findings: list[Finding]) -> Patch | None:
        """Připne akce na SHA zjištěné přes API: `@v4` → `@<sha> # v4`. Nic jiného nemění."""
        by_file: dict[str, dict[str, str]] = {}
        left = 0  # nálezy, které tahle oprava nepřipne
        for f in findings:
            sha, uses, path = (
                str(f.data.get("sha") or ""),
                str(f.data.get("action") or ""),
                f.location.path,
            )
            if f.data.get("branch"):
                left += 1  # nález z výchozí větve: pracovní strom má jinou podobu souboru
                continue
            if f.kind == "unpinned" and SHA_RE.match(sha) and uses and path:
                by_file.setdefault(path, {})[uses] = sha
            else:
                left += 1
        changes: list[FileChange] = []
        for path, pins in sorted(by_file.items()):
            text = repo.read_text(path, limit_kb=512)
            if text is None:
                continue
            new = pin_actions(text, pins)
            if new != text:
                changes.append(FileChange(path=path, action="replace", content=new, old=text))
        if not changes:
            return None
        n = sum(len(p) for p in by_file.values())
        return Patch(
            check_id=self.id,
            title=_("připnutí akcí na commit SHA"),
            summary=_("připne {count} na SHA (původní tag zůstane v komentáři)").format(
                count=czech.count(n, _("akci"), _("akce"), _("akcí"))
            ),
            changes=changes,
            # poznámka jen tehdy, když opravitelné nálezy opravdu zbyly (#199)
            notes=[
                _("Ostatní nálezy ci-security je potřeba opravit ručně – viz explain ci-security.")
            ]
            if left
            else [],
        )


def pin_actions(text: str, pins: dict[str, str]) -> str:
    """Nahradí `uses: X@ref` za `uses: X@<sha> # ref` jen na řádcích s přesně touto akcí."""
    lines = text.splitlines(keepends=True)
    for i, line in enumerate(lines):
        m = re.match(
            r"^([ \t]*-?[ \t]*uses:[ \t]*)(['\"]?)([^'\"\s#]+)(['\"]?)([ \t]*)(#.*)?(\r?\n)?$", line
        )
        if not m or m.group(3) not in pins:
            continue
        target, _sep, ref = m.group(3).rpartition("@")
        nl = m.group(7) or ""
        note = (m.group(6) or "").lstrip("#").strip()
        comment = f"{ref} – {note}" if note and note != ref else ref
        lines[i] = (
            f"{m.group(1)}{m.group(2)}{target}@{pins[m.group(3)]}{m.group(4)} # {comment}{nl}"
        )
    return "".join(lines)
