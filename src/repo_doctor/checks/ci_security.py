"""CI workflow security (GitHub Actions, Forgejo/Gitea Actions) – `ci-security`.

GitLab CI, Woodpecker and Drone are checked by `ci_platforms`.

Workflows are only read (`yaml.safe_load`), nothing from them is run. Findings:
unpinned actions and called workflows, `pull_request_target` / `issue_comment` with a checkout of PR code,
expression injection into `run:` and `GITHUB_ENV`, broad token permissions, secrets printed to the log,
`secrets: inherit`, `curl | sh`, token in `.git/config` after checkout, images without a digest, artifacts
from `workflow_run` without verifying their origin, Dependabot without `github-actions` and a self-hosted runner in
a public repo. Vulnerable action versions (OSV) are reported by `deps-vulnerable`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any

import yaml

from repo_doctor import words
from repo_doctor.checks.base import Check, RepoContext, register
from repo_doctor.checks.ci_platforms import (
    gitlab_findings,
    pipe_to_shell,
    pipeline_findings,
)
from repo_doctor.models import Category, FileChange, Finding, Patch, Severity

WORKFLOW_DIRS = (".github/workflows/", ".forgejo/workflows/", ".gitea/workflows/")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
# Actions owned by GitHub itself – not pinning them is less risky (see `unpinned_severity`).
FIRST_PARTY_OWNERS = frozenset({"actions", "github"})
# Event fields controlled by the author of the PR / issue / comment (untrusted input).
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
# A ref that leads to code from a foreign PR (checkout `with.ref`).
PR_HEAD_REF = re.compile(
    r"github\.(?:event\.pull_request\.(?:head\.(?:sha|ref)|number|merge_commit_sha)|head_ref|"
    r"event\.workflow_run\.head_(?:sha|branch))|refs/pull/"
)
# Checkout of PR code directly in the shell.
PR_CHECKOUT_RUN = re.compile(r"\bgh\s+pr\s+checkout\b|\bgit\s+fetch\b[^\n]*\bpull/")
SECRET_EXPR = re.compile(r"\$\{\{\s*secrets\.(?!GITHUB_TOKEN\b)[A-Za-z0-9_]+")
ECHO_SECRET = re.compile(
    r"\b(?:echo|printf)\b[^\n|>]*\$\{\{\s*secrets\.(?!GITHUB_TOKEN\b)[^\n|>]*$",
    re.IGNORECASE | re.MULTILINE,
)  # printed to the log; `echo … | docker login --password-stdin` and `> file` do not count
XTRACE = re.compile(r"(?m)^\s*set\s+-[a-zA-Z]*x|set\s+-o\s+xtrace|\bbash\s+-[a-zA-Z]*x")
FOREIGN_PR_EVENTS = frozenset(
    {"pull_request_target", "workflow_run", "issue_comment", "issues", "discussion"}
)
# Events with repo permissions and secrets that run foreign content (PR, comment).
PRIVILEGED_EVENTS = frozenset({"pull_request_target", "workflow_run", "issue_comment"})
# Writes to files that control later steps of the job (environment variables, PATH, outputs):
# `>> "$GITHUB_ENV"`, `| tee -a "$GITHUB_ENV"`, a block `{ …; } >> "$GITHUB_ENV"`.
GITHUB_FILE_WRITE = re.compile(
    r"(?:>>?|\btee(?:[ \t]++-[A-Za-z-]++)*+[ \t])[ \t]*+[\"']?\$\{?"
    r"(GITHUB_ENV|GITHUB_PATH|GITHUB_OUTPUT)\b"
)
ENV_REF = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)")
# `cat >> "$GITHUB_ENV" <<EOF` – the content up to the delimiter line goes into the file
HEREDOC = re.compile(r"<<-?[ \t]*+[\"']?([A-Za-z_][A-Za-z0-9_]*+)")
MAX_HEREDOC_LINES = 200
ARTIFACT_DOWNLOAD = re.compile(
    r"actions/download-artifact|dawidd6/action-download-artifact|\bgh\s+run\s+download\b"
)
# Verifying where a `workflow_run` artifact comes from (the repo / fork the run came from).
ORIGIN_CHECK = re.compile(r"workflow_run\.head_repository|workflow_run\.repository\.fork")
VERSION_TAG = re.compile(r"^v?(\d+(?:\.\d+){0,2})$")
# A ref that looks like a released version (`v4`, `v1.0.64`, `2.0.0-rc.1`), or a short SHA.
# Anything else (`master`, `main`, `stable`, `latest`, `release/v1`) is treated as a branch:
# it changes with every push, without a release.
RELEASE_REF = re.compile(r"^v?\d+(?:\.\d+)*(?:[-+][0-9A-Za-z.+-]*)?$|^[0-9a-f]{7,39}$")


def is_branch_ref(ref: str) -> bool:
    """`@master`, `@main` and other refs that are neither a version nor a commit."""
    return not SHA_RE.match(ref) and not RELEASE_REF.match(ref)


def unpinned_severity(first_party: bool, branch: bool, secrets: bool) -> Severity:
    """Severity of an unpinned action (#254).

    | | version tag | branch |
    |---|---|---|
    | `actions/*`, `github/*` | LOW | MEDIUM |
    | third party | MEDIUM (HIGH with secrets) | MEDIUM (HIGH with secrets) |

    HIGH remains only for the case where foreign code receives secrets. A third-party branch without
    secrets is MEDIUM like a tag; the seriousness is shown by the message, `ref_type` and the order (branches first).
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
    """`github.event['issue']['title']` → `github.event.issue.title`, `format('{0}', …)` without `{0}`."""
    text = re.sub(r"\[\s*['\"]([A-Za-z0-9_-]+)['\"]\s*\]", r".\1", text)
    return re.sub(r"\{\d+\}", "", text)


@dataclass(frozen=True)
class ActionRef:
    """`uses: owner/repo[/path]@ref` in a workflow file."""

    file: str
    line: int
    uses: str  # the whole text after `uses:` (without quotes)
    repo: str  # owner/repo (without the path inside the repo)
    ref: str
    reusable: bool = False  # `jobs.<id>.uses` – a called (reusable) workflow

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
    """`env:` of a workflow or job (dict only; an expression `${{ fromJSON(…) }}` is not evaluated)."""
    env = section.get("env") if isinstance(section, dict) else None
    return env if isinstance(env, dict) else {}


def _events(data: dict[Any, Any]) -> set[str]:
    # YAML 1.1 (pyyaml) reads the key `on` as True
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
    """Workflows from the working tree, or with `ref` from another commit (without a checkout).

    Workflow paths that cannot be parsed are added to `failed`.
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
    """`owner/repo/sub@ref` → (owner/repo, ref). Local (`./`) and `docker://` actions → None."""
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
    # actions used directly as a job (reusable workflow) – `jobs.<id>.uses`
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
    """Actions from workflow text with a version from the tag (`@v4.1.0`, or `@<sha> # v4.1.0`) for OSV.

    Returns (owner/repo in lowercase, version without `v`). Branches (`@main`) and SHAs without a tag are skipped.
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
    """Image without a digest: no tag / `latest` is medium, with a tag low; a `${{ }}` expression is not evaluated."""
    if not image or "${{" in image or "@sha256:" in image:
        return None
    last = image.rsplit("/", 1)[-1]
    tag = last.split(":", 1)[1] if ":" in last else ""
    return Severity.MEDIUM if tag in ("", "latest") else Severity.LOW


def _job_images(job: dict[str, Any]) -> list[tuple[str, str]]:
    """(where, image) from `container:`, `services:` and steps `uses: docker://…`."""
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
    title = "Risky CI workflow settings"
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
        except (
            RecursionError,
            MemoryError,
        ):  # pathologically nested YAML – better nothing than a crashed scan
            pass
        findings += self._default_branch(repo, workflows, trusted)
        findings = findings[:50]
        if unparsable:
            findings.append(self.unparsable(sorted(set(unparsable))))
        return findings

    def _default_branch(
        self, repo: RepoContext, current: list[Workflow], trusted: set[str]
    ) -> list[Finding]:
        """Workflows from the default branch, if they differ from the checkout (#174).

        The events `pull_request_target`, `workflow_run`, `issue_comment` or `schedule`
        run the workflow as it is on the default branch – the risk applies there even if the current
        branch has already fixed it. Only files whose content differs are reported; no fix is offered
        (the fix changes the working tree, not another branch).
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
                message = f"on the default branch {branch}: {f.message}"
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
        """Dependabot is set up but does not update actions in workflows (`github-actions` is missing)."""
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
            return []  # without Dependabot, dependency-bot-missing reports it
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
                "dependabot.yml does not update the actions in workflows (package-ecosystem: github-actions is missing)",
                title="Dependabot without github-actions",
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
        # 1) unpinned actions – branches before tags (more serious even at the same severity, #254)
        refs = sorted(unpinned_refs([wf], trusted), key=lambda r: not is_branch_ref(r.ref))
        for ref in refs:
            first_party = ref.owner in FIRST_PARTY_OWNERS
            branch = is_branch_ref(ref.ref)
            secrets = not first_party and (uses_secrets or (ref.reusable and _inherits(wf, ref)))
            sha = repo.action_shas.get(ref.key, "")
            notes = []
            if branch:
                notes.append(f"{ref.ref} is a branch, not a version – it changes with every push")
            if secrets:
                notes.append("the workflow uses secrets")
            out.append(
                self.finding(
                    (
                        "called workflow {uses} is not pinned to a commit SHA"
                        if ref.reusable
                        else "action {uses} is not pinned to a commit SHA"
                    ).format(uses=ref.uses)
                    + (f" ({'; '.join(notes)})" if notes else ""),
                    title="Called workflow not pinned to a commit"
                    if ref.reusable
                    else "Action not pinned to a commit",
                    severity=unpinned_severity(first_party, branch, secrets),
                    path=wf.path,
                    line=ref.line,
                    # the key (and so the allowlist fingerprint) does not change with the severity (#254)
                    key=f"unpinned:{wf.path}:{ref.key}",
                    kind="unpinned",
                    fixable=bool(sha),
                    action=ref.uses,
                    sha=sha,
                    owner="first-party" if first_party else "third-party",
                    ref_type="branch" if branch else "version",
                )
            )
        # 2) pull_request_target / workflow_run + checkout of PR code
        privileged = wf.events & PRIVILEGED_EVENTS
        if privileged:
            event = sorted(privileged)[0]
            comment_only = privileged == {"issue_comment"}
            for job, step in wf.steps():
                with_ = step.get("with") if isinstance(step.get("with"), dict) else {}
                ref_value = str((with_ or {}).get("ref", ""))
                uses = str(step.get("uses", ""))
                run_text = str(step.get("run", ""))
                # issue_comment has no PR head in its context – the ref is found in another step
                # (`steps.<id>.outputs…`), so any expression in `ref:` is enough there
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
                            f"{event} runs PR code (checkout {what}) with the repo's permissions · job {job}",
                            title="issue_comment with PR code"
                            if comment_only
                            else "pull_request_target with PR code",
                            severity=Severity.HIGH,
                            path=wf.path,
                            line=wf.line_of("ref:", wf.line_of(uses) - 1 if uses else 0)
                            or wf.line_of(event),
                            key=f"prt:{wf.path}:{job}",
                            kind="pull_request_target",
                            fixable=False,
                        )
                    )
        # 3) expression injection into run: / a github-script script, 5) secrets in the log
        for job, step in wf.steps():
            run = step.get("run")
            with_ = step.get("with") if isinstance(step.get("with"), dict) else {}
            script = (
                (with_ or {}).get("script") if "github-script" in str(step.get("uses")) else None
            )
            if isinstance(script, str) and not isinstance(run, str):
                where, run = "script: (github-script) inserts", script
            elif isinstance(run, str):
                where = "run: inserts"
            else:
                continue
            first = run.strip().splitlines()[0] if run.strip() else ""
            line = wf.line_of(first) if first else 0
            m = UNTRUSTED_EXPR.search(normalize_expr(run))
            if m:
                out.append(
                    self.finding(
                        f"{where} untrusted input {m.group(0)} directly into code · job {job}",
                        title="Expression injection into run:",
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
                # variables from the workflow and job `env:` also apply in a step (the step can override them)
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
                        f"a step prints a secret to the log (echo or set -x) · job {job}",
                        title="Secret in the CI log",
                        severity=Severity.MEDIUM,
                        path=wf.path,
                        line=line,
                        key=f"log:{wf.path}:{job}:{line}",
                        kind="secret-log",
                        fixable=False,
                    )
                )
        # 4) token permissions
        perms = [wf.data.get("permissions")] + [j.get("permissions") for _name, j in wf.jobs()]
        if any(p == "write-all" for p in perms):
            out.append(
                self.finding(
                    "permissions: write-all – the workflow token may write absolutely everywhere",
                    title="Broad token permissions",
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
                    "a workflow triggered by foreign PRs ({join}) has unrestricted token permissions (permissions)".format(
                        join=", ".join(sorted(wf.events & FOREIGN_PR_EVENTS))
                    ),
                    title="Token permissions not restricted",
                    path=wf.path,
                    line=1,
                    key=f"perms:{wf.path}:missing",
                    kind="permissions",
                    fixable=False,
                )
            )
        out += self._job_rules(repo, wf)
        # 6) self-hosted runner in a public repo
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
                            f"public repo uses a self-hosted runner · job {job} – a foreign PR can run code on your machine",
                            title="Self-hosted runner in a public repo",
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
        """`curl | sh` and writing untrusted variables to GITHUB_ENV / GITHUB_PATH / GITHUB_OUTPUT."""
        out: list[Finding] = []
        if cmd := pipe_to_shell(run):
            out.append(
                self.finding(
                    f"step downloads a script and runs it right away ({cmd[:80]}) · job {job}",
                    title="curl | sh in CI",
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
                block_start = i  # `{` … `} >> "$GITHUB_ENV"` – writes the whole block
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
            # a `${{ … }}` expression directly in the line is already reported as injection into run:, this is about variables
            via_env = {n for s in scope for n in ENV_REF.findall(s) if n in tainted}
            if not via_env:
                continue
            name = target.group(1)
            risky = name != "GITHUB_OUTPUT" and bool(wf.events & FOREIGN_PR_EVENTS)
            out.append(
                self.finding(
                    "step writes untrusted input ({value}) to {file} · job {job}".format(
                        value="$" + sorted(via_env)[0],
                        file=name,
                        job=job,
                    ),
                    title=f"Untrusted input in {name}",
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
            # secrets: inherit for a called workflow from a foreign repo
            if (
                isinstance(uses, str)
                and data.get("secrets") == "inherit"
                and not uses.strip().startswith("./")
            ):
                out.append(
                    self.finding(
                        f"job {job} passes all repo secrets to the called workflow {uses.strip()} (secrets: inherit)",
                        title="secrets: inherit for a foreign workflow",
                        severity=Severity.MEDIUM,
                        path=wf.path,
                        line=wf.line_of("inherit"),
                        key=f"inherit:{wf.path}:{job}",
                        kind="secrets-inherit",
                        fixable=False,
                    )
                )
            # images in container:, services: and docker:// without a digest
            for where, image in _job_images(data):
                sev = _image_risk(image)
                if sev is None:
                    continue
                out.append(
                    self.finding(
                        f"image {image} ({where}) is not pinned to a digest · job {job}",
                        title="Image without a digest in CI",
                        severity=sev,
                        path=wf.path,
                        line=wf.line_of(image),
                        key=f"image:{wf.path}:{job}:{image}",
                        kind="image-unpinned",
                        fixable=False,
                    )
                )
            # checkout leaves the token in .git/config – a problem with artifact uploads and foreign code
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
                    why = foreign[0] if foreign else "uploads artifacts"
                    out.append(
                        self.finding(
                            f"checkout without persist-credentials: false leaves the token in .git/config ({why}) · job {job}",
                            title="Token stays in .git/config after checkout",
                            severity=Severity.MEDIUM if foreign else Severity.LOW,
                            path=wf.path,
                            line=wf.line_of(step_uses.strip()),
                            key=f"persist:{wf.path}:{job}",
                            kind="persist-credentials",
                            fixable=False,
                        )
                    )
                    break
        # workflow_run: an artifact from a foreign run without verifying its origin
        if (
            "workflow_run" in wf.events
            and ARTIFACT_DOWNLOAD.search(wf.text)
            and not ORIGIN_CHECK.search(normalize_expr(wf.text))
        ):
            out.append(
                self.finding(
                    "workflow_run downloads artifacts from a run a foreign PR may have triggered and does not verify their origin",
                    title="workflow_run artifacts without verification",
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
        """Pin actions to the SHA found via the API: `@v4` → `@<sha> # v4`. Changes nothing else."""
        by_file: dict[str, dict[str, str]] = {}
        left = 0  # findings this fix does not pin
        for f in findings:
            sha, uses, path = (
                str(f.data.get("sha") or ""),
                str(f.data.get("action") or ""),
                f.location.path,
            )
            if f.data.get("branch"):
                left += 1  # a finding from the default branch: the working tree has a different version of the file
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
            title="pin actions to commit SHAs",
            summary="pins {count} to a SHA (the original tag stays in a comment)".format(
                count=words.count(n, "action", "actions")
            ),
            changes=changes,
            # a note only when fixable findings really remain (#199)
            notes=[
                "The other ci-security findings must be fixed by hand – see explain ci-security."
            ]
            if left
            else [],
        )


def pin_actions(text: str, pins: dict[str, str]) -> str:
    """Replace `uses: X@ref` with `uses: X@<sha> # ref` only on lines with exactly this action."""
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
