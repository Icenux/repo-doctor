"""Non-interactive CLI (for CI and scripts) and the `repo-doctor` entry point.

Without arguments (or with paths only) it starts the TUI on a TTY; without a TTY it prints help.
The CLI changes repositories only when explicitly asked (`--apply`, preview is the default):
cleanup, sync and sending fixes (`publish`). Treatment (creating a fix branch) is TUI only.
"""

from __future__ import annotations

import asyncio
import contextlib
import sys
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Annotated

import typer

from repo_doctor import __version__, frozen, netpolicy, paths, publish, words
from repo_doctor.checkdocs import load as load_doc
from repo_doctor.checks import all_checks, check_ids
from repo_doctor.config import Config, ConfigError, ConfigStore, RootConfig
from repo_doctor.gitwrap import Git, GitError, configure_ssh
from repo_doctor.masking import install_log_redaction, redact
from repo_doctor.models import Patch, ScanResult, Severity
from repo_doctor.publish import PublishRefused
from repo_doctor.reports import FORMATS, ReportFormat, render

app = typer.Typer(
    name="repo-doctor",
    help="Audit and maintenance of git repositories. Without a command it starts the TUI (terminal only).",
    no_args_is_help=False,
    add_completion=False,
    pretty_exceptions_enable=False,
    rich_markup_mode=None,
)
forges_app = typer.Typer(help="Connected git hostings.", no_args_is_help=True)
config_app = typer.Typer(help="Configuration.", no_args_is_help=True)
app.add_typer(forges_app, name="forges")
app.add_typer(config_app, name="config")
publish_app = typer.Typer(
    help="Sending fixes: push a branch, PR/MR and merge. Preview is the default, --apply does it for real.",
    no_args_is_help=True,
)
app.add_typer(publish_app, name="publish")
schedule_app = typer.Typer(help="Scheduled scan (user systemd timer).", no_args_is_help=True)
app.add_typer(schedule_app, name="schedule")


def _err(message: str) -> None:
    typer.echo(redact(message), err=True)


def _load_config() -> Config:
    try:
        config = ConfigStore().load()
    except ConfigError as err:
        _err(str(err))
        raise typer.Exit(2) from None
    configure_ssh(batch_mode=config.ssh_batch_mode)
    netpolicy.configure(config.allow_http_hosts)
    return config


def _split(values: list[str] | None) -> list[str] | None:
    if not values:
        return None
    out = [v.strip() for item in values for v in item.split(",") if v.strip()]
    unknown = sorted(set(out) - set(check_ids()))
    if unknown:
        _err("Unknown checks: {join}. List: repo-doctor checks".format(join=", ".join(unknown)))
        raise typer.Exit(2)
    return out


def _variants(values: list[str] | None) -> dict[str, str]:
    """`--variant check:variant` (several separated by commas) → {check: variant}."""
    out: dict[str, str] = {}
    for item in values or []:
        for value in (v.strip() for v in item.split(",")):
            if not value:
                continue
            check, sep, name = value.partition(":")
            if not sep or not check.strip() or not name.strip():
                _err(f"--variant expects check:variant, not {value}.")
                raise typer.Exit(2)
            _split([check.strip()])  # unknown check → exit 2
            out[check.strip()] = name.strip()
    return out


def exit_code(result: ScanResult, fail_on: Severity) -> int:
    return (
        1 if any(f.severity.rank >= fail_on.rank for r in result.repos for f in r.findings) else 0
    )


@app.callback(invoke_without_command=True)
def _root(
    ctx: typer.Context,
    version: Annotated[bool, typer.Option("--version", help="Prints the version.")] = False,
) -> None:
    if version:
        typer.echo(f"repo-doctor {__version__}")
        raise typer.Exit(0)
    if ctx.invoked_subcommand is None:
        typer.echo(ctx.get_help())


@app.command(
    help="Scans repositories and prints a report. Exit: 0 no findings above the threshold, 1 findings, 2 error.\n\nWith --scheduled no report is printed (--report/--output cannot be combined) and the exit code is 0."
)
def scan(
    path: Annotated[
        list[Path] | None,
        typer.Argument(help="Folders to scan (without them, folders from the configuration)."),
    ] = None,
    report: Annotated[str, typer.Option("--report", "-r", help="Format: md | json | html.")] = "md",
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Report file (otherwise stdout).")
    ] = None,
    offline: Annotated[bool, typer.Option("--offline", help="Skips all network checks.")] = False,
    no_forges: Annotated[
        bool, typer.Option("--no-forges", help="Do not connect to hostings.")
    ] = False,
    local_only: Annotated[
        bool,
        typer.Option(
            "--local-only",
            help="Local clones only, without repos that exist only on the hosting (scan_remote).",
        ),
    ] = False,
    only: Annotated[
        list[str] | None, typer.Option("--only", help="Only these checks (comma-separated).")
    ] = None,
    skip: Annotated[
        list[str] | None, typer.Option("--skip", help="Skip checks (comma-separated).")
    ] = None,
    jobs: Annotated[
        int | None, typer.Option("--jobs", "-j", min=1, help="Number of repos scanned in parallel.")
    ] = None,
    fail_on: Annotated[
        str | None, typer.Option("--fail-on", help="Exit code threshold: high | medium | low.")
    ] = None,
    depth: Annotated[
        int, typer.Option("--depth", min=0, max=12, help="Depth for the given paths.")
    ] = 3,
    fetch: Annotated[
        bool,
        typer.Option(
            "--fetch", help="Run `git fetch` before the scan (changes remote-tracking refs only)."
        ),
    ] = False,
    scheduled: Annotated[
        bool,
        typer.Option(
            "--scheduled",
            help="Scheduled run: saves the result, compares it with the previous one and notifies only about changes. Prints no report and exits 0 (except on error).",
        ),
    ] = False,
) -> None:
    from repo_doctor.scanner import ScanEvent, Scanner, ScanOptions

    if scheduled and (output is not None or report != "md"):
        _err("--scheduled cannot be combined with --report or --output.")
        raise typer.Exit(2)
    if report not in FORMATS:
        _err(
            "Unknown report format {report!r} (allowed: {join}).".format(
                report=report, join=", ".join(FORMATS)
            )
        )
        raise typer.Exit(2)
    config = _load_config()
    try:
        threshold = Severity.parse(fail_on) if fail_on else config.checks.fail_on
    except ValueError:
        _err(f"Invalid --fail-on threshold {fail_on!r} (high | medium | low).")
        raise typer.Exit(2) from None
    roots = (
        [RootConfig(path=paths.absolute_root(str(p)), depth=depth) for p in path]
        if path
        else config.roots
    )
    if not roots:
        _err(
            f"No folders are configured. Give a path or start the TUI (wizard). Configuration: {paths.config_file()}"
        )
        raise typer.Exit(2)
    options = ScanOptions(
        offline=offline,
        use_forges=not no_forges,
        only=_split(only),
        skip=_split(skip),
        fetch=fetch or (scheduled and config.schedule.fetch),
        # hosting repositories belong to a scan of the configured folders, not of a given path
        hosting_repos=not local_only and not path,
    )
    if jobs:
        options.jobs = jobs
    interactive = sys.stderr.isatty()

    def progress(e: ScanEvent) -> None:
        if e.kind == "warning" and e.message:
            _err(f"warning: {e.message}")
        elif interactive and e.kind == "mirror":
            line = "downloading from the hosting: {repo}".format(repo=e.repo or "")
            typer.echo(f"\r{line}".ljust(60), err=True, nl=False)
        elif interactive and e.kind == "repo_done":
            typer.echo(f"\r[{e.done}/{e.total}] {e.repo or ''}".ljust(60), err=True, nl=False)

    try:
        result = asyncio.run(Scanner(config, options, on_event=progress).run(roots))
    except KeyboardInterrupt:  # pragma: no cover - interactive
        _err("Interrupted.")
        raise typer.Exit(2) from None
    if interactive:
        typer.echo("", err=True)
    if scheduled:
        _scheduled_finish(result, config)
        return
    for r in result.repos:
        if "fetch" in r.errors:
            _err(f"fetch {r.name}: {r.errors['fetch']}")
    fmt: ReportFormat = report
    text = render(result, fmt, no_pulse_days=config.limits.no_pulse_days)
    if output:
        try:
            output.write_text(text, "utf-8")
        except OSError as err:
            _err(f"Cannot write the report to {output}: {err.strerror}")
            raise typer.Exit(2) from None
        _err(f"Report saved: {output}")
    else:
        typer.echo(text, nl=False)
    raise typer.Exit(exit_code(result, threshold))


def _scheduled_finish(result: ScanResult, config: Config) -> None:
    """Save the result to history, compare it with the previous one and notify only about changes."""
    from repo_doctor import history, notify

    previous = history.load_last_scan()
    if result.cancelled:
        return
    history.save_last_scan(result)
    history.record(
        result, keep=config.limits.history_size, no_pulse_days=config.limits.no_pulse_days
    )
    changes = notify.diff(previous, result)
    deliveries = notify.deliver(config.notify, changes.text()) if changes else []
    notify.save_state(result, changes, deliveries)
    if changes:
        typer.echo(f"Changes: {changes.text()}")
        for d in deliveries:
            typer.echo(f"  {'✓' if d.ok else '✗'} {d.channel} {d.detail}".rstrip())
    else:
        typer.echo("No changes – no notification.")


@app.command(help="Explains a check and prints the manual fix steps.")
def explain(
    check_id: Annotated[str, typer.Argument(help="Check ID, e.g. secrets-history.")],
) -> None:
    doc = load_doc(check_id)
    if doc is None:
        _err(f"Unknown check {check_id!r}. List: repo-doctor checks")
        raise typer.Exit(2)
    typer.echo(doc.text, nl=False)


@app.command(
    "clean",
    help="Disk cleanup: regenerable folders ignored by git (node_modules, .venv, target…).\n\nThe default is a preview. With --apply folders are moved to the trash (freedesktop Trash) – never\npermanently, never anything tracked by git or outside the repo, never a repo of another owner.\n\nExit: 0 = done, 1 = something was skipped, 2 = invalid input.",
)
def clean_cmd(
    path: Annotated[
        list[Path] | None,
        typer.Argument(help="Folders with repos (without them, folders from the configuration)."),
    ] = None,
    dry_run: Annotated[
        bool,
        typer.Option("--dry-run/--apply", help="Preview (default), or really move to trash."),
    ] = True,
    all_repos: Annotated[
        bool,
        typer.Option(
            "--all",
            help="Include active repos too (otherwise only inactive ones per configuration).",
        ),
    ] = False,
    include_dirty: Annotated[
        bool, typer.Option("--include-dirty", help="Include repos with uncommitted changes.")
    ] = False,
    duplicates: Annotated[
        bool,
        typer.Option(
            "--duplicates",
            help="Include whole duplicate clones without changes (from the last scan).",
        ),
    ] = False,
    depth: Annotated[
        int,
        typer.Option("--depth", min=0, max=12, help="Repo search depth in the given folders."),
    ] = 3,
) -> None:
    from repo_doctor import history
    from repo_doctor.cleanup import (
        apply_cleanup,
        duplicate_candidates,
        human,
        inspect_repo,
        is_inactive,
        mark_busy,
    )
    from repo_doctor.discovery import discover

    config = _load_config()
    roots = _cli_roots(path, depth, config)
    chosen = []
    active, active_size = 0, 0
    for repo in discover(roots, config.ignore_repos).repos:
        info = inspect_repo(repo.path, config.cleanup.dirs)
        if info.error or not info.candidates:
            continue
        if not all_repos and not is_inactive(info, config.cleanup.inactive_days):
            active, active_size = active + 1, active_size + info.size
            continue
        mark_busy(info.candidates)
        note = (
            f"  (uncommitted {info.dirty} – skipped, see --include-dirty)"
            if info.dirty and not include_dirty
            else ""
        )
        typer.echo(f"{repo.display}  {human(info.size)}{note}")
        for c in info.candidates:
            flag = "  [process running – skipped]" if c.busy else ""
            typer.echo(f"    {c.rel:<30} {human(c.size):>10}{flag}")
        if not info.dirty or include_dirty:
            chosen += [c for c in info.candidates if not c.busy]
    if duplicates:
        for c in duplicate_candidates(history.load_last_scan()):
            typer.echo(f"{c.path}  {human(c.size)}  (whole duplicate clone)")
            chosen.append(c)
    total = sum(c.size for c in chosen)
    if active:
        typer.echo(
            f"\n{words.repos(active)} with recent activity skipped ({human(active_size)}) – include them with --all."
        )
    if not chosen:
        typer.echo("Nothing to clean up.")
        return
    if dry_run:
        typer.echo(f"\nTotal to free: {human(total)}. Nothing was deleted – use --apply.")
        return
    result = apply_cleanup(chosen)
    for p, reason in result.skipped:
        typer.echo(f"  ! skipped {p}: {reason}")
    typer.echo(f"Moved to trash: {words.items(len(result.removed))}, freed {human(result.freed)}.")
    if result.skipped:
        raise typer.Exit(1)


def _cli_roots(path: list[Path] | None, depth: int, config: Config) -> list[RootConfig]:
    if path:
        missing = [p for p in path if not p.expanduser().is_dir()]
        if missing:
            _err(f"Folder {missing[0]} does not exist.")
            raise typer.Exit(2)
        return [RootConfig(path=paths.absolute_root(str(p)), depth=depth) for p in path]
    if not config.roots:
        _err("No folders are configured. Give a path.")
        raise typer.Exit(2)
    return config.roots


@app.command(
    "sync",
    help="Repo status against the remote and “fast-forward” – only `git merge --ff-only`.\n\nOnly clean repos on a tracked branch that are behind (not diverged). Never a merge commit,\nrebase, reset or push. The default is an offline preview; --fetch fetches news, --apply catches up.\n\nExit: 0 = done, 1 = fetch failed or something was skipped, 2 = invalid input.",
)
def sync_cmd(
    path: Annotated[
        list[Path] | None,
        typer.Argument(help="Folders with repos (without them, folders from the configuration)."),
    ] = None,
    dry_run: Annotated[
        bool,
        typer.Option("--dry-run/--apply", help="Preview (default), or really fast-forward."),
    ] = True,
    fetch: Annotated[
        bool,
        typer.Option(
            "--fetch/--no-fetch",
            help="Run git fetch first (updates remote-tracking refs only; off by default).",
        ),
    ] = False,
    depth: Annotated[
        int,
        typer.Option("--depth", min=0, max=12, help="Repo search depth in the given folders."),
    ] = 3,
) -> None:
    from repo_doctor.discovery import discover
    from repo_doctor.sync import STATE_LABELS, fast_forward, kept_note, restored_note, status

    config = _load_config()
    roots = _cli_roots(path, depth, config)
    ready = []
    fetch_failed = False
    for repo in discover(roots, config.ignore_repos).repos:
        st = status(repo.path, fetch=fetch)
        line = f"{repo.display}  {STATE_LABELS[st.state]}"
        if st.behind or st.ahead:
            line += f" (↓{st.behind} ↑{st.ahead})"
        if st.can_fast_forward:
            line += (
                f" → catches up {words.commits(st.behind)}, changes {words.files(len(st.files))}"
            )
            ready.append(repo.path)
        elif st.reason and st.state not in ("clean",):
            line += f" · {st.reason}"
        if st.fetch_error:
            line += f" · fetch: {st.fetch_error}"
            fetch_failed = True
        typer.echo(line)
        if st.can_fast_forward and st.kept:
            typer.echo(f"    {kept_note(st.kept)}")
    if dry_run:
        typer.echo(
            f"\nCan fast-forward {words.repos(len(ready))}. Nothing was changed"
            + (" – use --apply." if ready else ".")
            + ("" if fetch else " Without --fetch it compares with the last fetched state.")
        )
        if fetch_failed:
            raise typer.Exit(1)
        return
    result = fast_forward(ready)
    for p, reason in result.skipped:
        typer.echo(f"  ! {p}: {reason}")
    for p, files in result.restored:
        typer.echo(f"  {p}: {restored_note(files)}")
    typer.echo(f"Fast-forwarded: {words.repos(len(result.updated))}. Nothing was pushed.")
    if result.skipped or fetch_failed:
        raise typer.Exit(1)


# ----------------------------------------------------------------------------- publish
RepoArg = Annotated[Path, typer.Argument(help="Repo folder (default: current).")]


@app.command(
    "fix",
    help="Treatment from the command line: scans the repo (offline), prints a preview of the fixes and with --apply writes them to a new branch repo-doctor/fixes-<date>. Neither the working tree nor the current branch changes, nothing is pushed.\n\nExit: 0 = done (or preview), 1 = no fix can be made, 2 = invalid input.",
)
def fix_cmd(
    path: Annotated[Path, typer.Argument(help="Repo folder (default: current).")] = Path(),
    only: Annotated[
        list[str] | None,
        typer.Option("--only", help="Only fixes of these checks (comma-separated)."),
    ] = None,
    variant: Annotated[
        list[str] | None,
        typer.Option(
            "--variant",
            help="Another fix variant: check:variant (the first variant is the default).",
        ),
    ] = None,
    dry_run: Annotated[
        bool,
        typer.Option("--dry-run/--apply", help="Preview (default), or actually do it."),
    ] = True,
) -> None:
    from repo_doctor import fixes
    from repo_doctor.checks.base import RepoContext
    from repo_doctor.config import effective_for_repo, load_repo_overrides
    from repo_doctor.scanner import Scanner, ScanOptions

    config = _load_config()
    git = _publish_git(path)
    top = git.path
    wanted = _split(only)
    chosen_variants = _variants(variant)
    result = asyncio.run(
        Scanner(config, ScanOptions(offline=True, use_forges=False, only=wanted)).run(
            [RootConfig(path=str(top), depth=0)]
        )
    )
    repo = next((r for r in result.repos if Path(r.path) == top), None)
    if repo is None:
        _err(f"{path} could not be scanned.")
        raise typer.Exit(2)
    repo_config = config
    with contextlib.suppress(ConfigError):
        repo_config = effective_for_repo(config, load_repo_overrides(top))
    ctx = RepoContext(path=top, name=repo.name, root=repo.root, config=repo_config, git=git)
    planned = fixes.plan_all(ctx, [f for f in repo.findings if f.fixable])
    for check_id, asked in chosen_variants.items():
        offered = [p.variant for p in planned.patches if p.check_id == check_id]
        if offered and asked not in offered:
            _err(
                "{check} has no variant {variant}. Variants: {names}".format(
                    check=check_id, variant=asked, names=", ".join(v or "-" for v in offered)
                )
            )
            raise typer.Exit(2)
    selected: list[Patch] = []
    for patch in planned.patches:
        if wanted and patch.check_id not in wanted:
            continue
        want = chosen_variants.get(patch.check_id)
        if any(p.check_id == patch.check_id for p in selected):
            continue
        if want is not None and patch.variant != want:
            continue
        selected.append(patch)
    for b in planned.blocked:
        if not wanted or b.check_id in wanted:
            typer.echo(
                "✗ {check}: the fix cannot be made – {why}".format(
                    check=b.check_id, why="; ".join(b.reasons)
                )
            )
    if not selected:
        typer.echo("No automatic fix (manual steps: repo-doctor explain <check>).")
        raise typer.Exit(1)
    for patch in selected:
        others = [
            p.variant for p in planned.patches if p.check_id == patch.check_id and p is not patch
        ]
        line = f"✓ {patch.check_id}: {patch.title}"
        if others:
            line += "  " + "(other variants: {names})".format(names=", ".join(others))
        typer.echo(line)
        for note in patch.notes:
            typer.echo(f"  ! {note}")
    typer.echo("")
    # combined result: two fixes of the same file as one diff, just like in the branch (#259)
    typer.echo(fixes.preview(git, selected), nl=False)
    if dry_run:
        typer.echo("\nNothing was changed – use --apply.")
        return
    try:
        applied = fixes.apply(git, selected)
    except fixes.FixRefused as err:
        _err(str(err))
        raise typer.Exit(1) from None
    except GitError as err:
        _err(f"git failed: {err.stderr}")
        raise typer.Exit(2) from None
    if applied.branch:
        typer.echo(
            f"\nCreated branch {applied.branch} ({words.commits(len(applied.commits))}). Nothing was pushed – send it with repo-doctor publish push --apply."
        )
    for desc in applied.local:
        typer.echo(f"✓ {desc}")
    if same := fixes.unchanged_note(applied):
        typer.echo(f"· {same}")
    for note in applied.notes:
        typer.echo(f"! {note}")


BranchOpt = Annotated[
    str | None,
    typer.Option("--branch", help="Fix branch (default: the newest repo-doctor/fixes-*)."),
]
ApplyOpt = Annotated[
    bool,
    typer.Option("--dry-run/--apply", help="Preview (default), or actually do it."),
]


def _publish_git(path: Path) -> Git:
    git = Git(paths.expand_path(str(path)))
    if not git.is_repo():
        _err(f"{path} is not a git repository.")
        raise typer.Exit(2)
    return Git(git.toplevel() or git.path)


def _publish_exit(err: PublishRefused) -> typer.Exit:
    _err(str(err))
    return typer.Exit(1)


def _echo_commits(commits: list[publish.CommitInfo]) -> None:
    for c in commits:
        typer.echo(f"  {c.short} {c.subject}")


@publish_app.command(
    "push",
    help="Pushes the fix branch to the remote (no force, no tags; secrets are checked first).\n\nWith --default it pushes the default branch after a local merge. Exit: 0 = done, 1 = not possible, 2 = input error.",
)
def publish_push(
    path: RepoArg = Path(),
    branch: BranchOpt = None,
    dry_run: ApplyOpt = True,
    default: Annotated[
        bool, typer.Option("--default", help="Push the default branch (after a local merge).")
    ] = False,
) -> None:
    config = _load_config()
    git = _publish_git(path)
    try:
        plan = publish.plan_push(git, config, branch, default=default)
        typer.echo(
            f"Push {plan.branch} → {plan.remote} ({plan.remote_url}), {words.commits(len(plan.commits))}:"
        )
        _echo_commits(plan.commits)
        if dry_run:
            typer.echo("\nNothing was sent – use --apply.")
            return
        publish.apply_push(git, plan, config)
    except PublishRefused as err:
        raise _publish_exit(err) from None
    typer.echo(f"Sent: {plan.branch} → {plan.remote}.")


def _with_hosting(
    path: Path, work: Callable[[Git, publish.Hosting, Config], Awaitable[None]]
) -> None:
    config = _load_config()
    git = _publish_git(path)

    async def run(hosting: publish.Hosting) -> None:
        await work(git, hosting, config)

    try:
        asyncio.run(publish.with_hosting(git, config, run))
    except PublishRefused as err:
        raise _publish_exit(err) from None


@publish_app.command(
    "pr",
    help="Creates a PR/MR from the fix branch (the branch must be on the remote – run `publish push` first).\n\nThe host token needs write permission. Exit: 0 = done, 1 = not possible, 2 = input error.",
)
def publish_pr(path: RepoArg = Path(), branch: BranchOpt = None, dry_run: ApplyOpt = True) -> None:
    async def work(git: Git, hosting: publish.Hosting, config: Config) -> None:
        plan = await publish.plan_pr(git, hosting, config, branch)
        typer.echo(f"PR on {plan.forge} ({plan.owner_path}): {plan.branch} → {plan.base}")
        typer.echo(f"\n{plan.title}\n\n{plan.body}")
        if dry_run:
            typer.echo("\nNothing was created – use --apply.")
            return
        pr = await publish.apply_pr(git, hosting, config, plan)
        typer.echo(f"Created PR #{pr.number}: {pr.url}")

    _with_hosting(path, work)


@publish_app.command(
    "merge",
    help="Merges the PR on the host – only when CI is green (or there is none) and it can be merged.\n\nThe merge method comes from [publish] merge_method and the repo settings. Exit: 0 = done, 1 = not possible, 2 = input error.",
)
def publish_merge(
    path: RepoArg = Path(), branch: BranchOpt = None, dry_run: ApplyOpt = True
) -> None:
    async def work(git: Git, hosting: publish.Hosting, config: Config) -> None:
        plan = await publish.plan_merge(git, hosting, config, branch)
        typer.echo(
            "PR #{number} {title} ({url})\nCI: {ci} · method: {method}".format(
                number=plan.pr.number,
                title=plan.pr.title,
                url=plan.pr.url,
                ci=plan.ci.state,
                method=plan.method or "host default",
            )
        )
        if not plan.ready:
            for blocker in plan.blockers:
                typer.echo(f"  ✗ {blocker}")
            raise typer.Exit(1)
        if dry_run:
            typer.echo("\nNothing was merged – use --apply.")
            return
        done = await publish.apply_merge(git, hosting, config, plan)
        typer.echo(
            f"PR #{done.number} merged. Pull the changes: repo-doctor sync --fetch --apply"
            if done.state == "merged"
            else f"The host accepted the merge, but the PR is not merged yet: {done.url}"
        )

    _with_hosting(path, work)


@publish_app.command(
    "merge-local",
    help="Moves the default branch to the fix branch locally (fast-forward only, no merge commit).\n\nWorks without a remote too; the working tree changes only when the default branch is checked out and the repo is clean. Exit: 0 = done, 1 = not possible, 2 = input error.",
)
def publish_merge_local(
    path: RepoArg = Path(), branch: BranchOpt = None, dry_run: ApplyOpt = True
) -> None:
    from repo_doctor import sync

    config = _load_config()
    git = _publish_git(path)
    try:
        plan = publish.plan_merge_local(git, config, branch)
        typer.echo(
            f"Merge {plan.branch} → {plan.target} (fast-forward), {words.commits(len(plan.commits))}, changes {words.files(len(plan.files))}:"
        )
        _echo_commits(plan.commits)
        if not plan.checked_out:
            typer.echo(
                f"The working tree stays unchanged (branch {plan.target} is not checked out)."
            )
        if plan.kept:
            typer.echo(sync.kept_note(plan.kept))
        if dry_run:
            typer.echo("\nNothing was changed – use --apply.")
            return
        done = publish.apply_merge_local(git, config, plan)
    except PublishRefused as err:
        raise _publish_exit(err) from None
    typer.echo(f"{plan.target} moved to {plan.branch}. Nothing was pushed.")
    if done.restored:
        typer.echo(sync.restored_note(done.restored))


@app.command(
    "guard",
    help="Checks commits about to be pushed for secrets – for the pre-push hook (reads the range from stdin).\n\nExit 0 = OK, 1 = secrets found (the push is stopped). Output is masked.",
)
def guard_cmd(
    remote: Annotated[str | None, typer.Argument(help="Remote name (passed by git).")] = None,
    url: Annotated[str | None, typer.Argument(help="Remote URL (passed by git).")] = None,
) -> None:
    from repo_doctor.guard import render, run_guard

    repo = Path.cwd()
    lines = [] if sys.stdin.isatty() else sys.stdin.read().splitlines()
    try:
        config = _load_config()
    except typer.Exit:
        from repo_doctor.config import Config

        config = Config()
    result = run_guard(repo, lines, config)
    if result.blocked:
        typer.echo(render(result), err=True)
        raise typer.Exit(1)


@app.command(
    "verify-token",
    help="Asks the provider whether the token from one secret finding still works (GitHub, GitLab, npm, Slack, Hugging Face, DigitalOcean, Stripe). Without --finding it only lists the findings with their fingerprints. Before sending it shows where the token will go and waits for confirmation (default no).\n\nExit: 0 = verified (verdict in the output), 1 = cancelled or cannot be verified, 2 = input error.",
)
def verify_token_cmd(
    path: Annotated[Path, typer.Argument(help="Repo folder (default: current).")] = Path(),
    finding: Annotated[
        str | None,
        typer.Option(
            "--finding", help="Finding fingerprint (from the listing or the JSON report)."
        ),
    ] = None,
    offline: Annotated[
        bool, typer.Option("--offline", help="Offline mode – nothing is sent.")
    ] = False,
) -> None:
    from repo_doctor import liveness
    from repo_doctor.scanner import Scanner, ScanOptions

    config = _load_config()
    if offline:
        _err("Offline mode: checking the token needs the network, nothing was sent.")
        raise typer.Exit(1)
    git = _publish_git(path)
    top = git.path
    result = asyncio.run(
        Scanner(
            config, ScanOptions(offline=True, use_forges=False, only=list(liveness.SECRET_CHECKS))
        ).run([RootConfig(path=str(top), depth=0)])
    )
    repo = next((r for r in result.repos if Path(r.path) == top), None)
    if repo is None:
        _err(f"{path} could not be scanned.")
        raise typer.Exit(2)
    secrets = [f for f in repo.findings if liveness.supports(f)]
    if finding is None:
        if not secrets:
            typer.echo("No secret findings.")
            return
        for f in secrets:
            where = f.location.render()
            typer.echo(
                f"{f.fingerprint(repo.name)}  {f.kind or f.check_id} · {where}  {f.snippet or ''}"
            )
        typer.echo(f"\nTo check one: repo-doctor verify-token {path} --finding <fingerprint>")
        return
    chosen = next((f for f in secrets if f.fingerprint(repo.name) == finding.strip()), None)
    if chosen is None:
        _err(f"No finding with fingerprint {finding} in the repo (list them without --finding).")
        raise typer.Exit(2)
    try:
        plan = liveness.prepare(repo, chosen, config, offline=False)
    except liveness.LivenessRefused as err:
        _err(str(err))
        raise typer.Exit(1) from None
    typer.echo(liveness.preview(plan) + "\n")
    if not typer.confirm("Send the token?", default=False):
        typer.echo("Cancelled – nothing was sent.")
        raise typer.Exit(1)
    try:
        verdict = asyncio.run(liveness.verify(plan, config))
    except liveness.LivenessRefused as err:
        _err(str(err))
        raise typer.Exit(1) from None
    typer.echo(f"Token {plan.masked}: {verdict.verdict.label} – {verdict.reason}")
    if verdict.verdict is liveness.Verdict.DEAD:
        typer.echo("The finding stays – rotate the token anyway.")
    elif verdict.verdict is liveness.Verdict.LIVE:
        typer.echo("Rotate it now.")


@app.command(
    "sbom",
    help="Repository SBOM (CycloneDX 1.5) from lockfiles. Offline – licenses only from the cache.",
)
def sbom_cmd(
    repo: Annotated[Path, typer.Argument(help="Path to the repository.")],
    fmt: Annotated[
        str, typer.Option("--format", help="Format (only cyclonedx-json for now).")
    ] = "cyclonedx-json",
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="File (otherwise stdout). Never overwrites."),
    ] = None,
) -> None:
    import json

    from repo_doctor.sbom import FORMATS, sbom_for_repo, write_sbom

    if fmt not in FORMATS:
        _err("Unknown format {fmt!r} (supported: {join}).".format(fmt=fmt, join=", ".join(FORMATS)))
        raise typer.Exit(2)
    path = repo.expanduser()
    if not (path / ".git").exists():
        _err(f"{repo} is not a git repository.")
        raise typer.Exit(2)
    try:
        if output is not None:
            write_sbom(path, output.expanduser())
            _err(f"SBOM saved: {output}")
        else:
            typer.echo(json.dumps(sbom_for_repo(path), indent=2, ensure_ascii=False))
    except FileExistsError:
        _err(f"{output} already exists – repo-doctor will not overwrite it.")
        raise typer.Exit(2) from None
    except (ValueError, OSError) as err:
        _err(f"Cannot create the SBOM: {err}")
        raise typer.Exit(2) from None


@app.command(
    "mcp",
    help="Starts the MCP server (stdio) – for Claude Code, Claude Desktop etc.\n\nBy default it is read-only: it fixes, fetches and clones nothing and scans offline unless `[mcp] network = true`. It only sees repositories in the watched folders. Writes (`[mcp] writes`) are enabled one by one in Settings.",
)
def mcp_server() -> None:
    from repo_doctor.mcpserver import run

    store = ConfigStore()
    try:
        config = store.load()
    except ConfigError as err:
        _err(str(err))
        raise typer.Exit(2) from None
    configure_ssh(batch_mode=config.ssh_batch_mode)
    netpolicy.configure(config.allow_http_hosts)
    run(config, store)


@app.command(
    "update",
    help="Checks for a new version; a tarball installation is also updated (after verifying the signature).\n\n.deb, .rpm and pacman packages are updated by the system package manager – only the command is printed.",
)
def update_cmd(
    check: Annotated[
        bool, typer.Option("--check", help="Only checks whether a new version is out.")
    ] = False,
) -> None:
    from repo_doctor import update

    try:
        release = update.fetch_latest()
    except update.UpdateError as err:
        _err(str(err))
        raise typer.Exit(2) from None
    if release.version <= update.current_version():
        typer.echo(f"✓ You have the latest version {__version__}.")
        return
    kind = update.install_kind()
    typer.echo(f"Version {release.version} is available (you have {__version__}).")
    if check or kind is not update.InstallKind.TARBALL:
        typer.echo(f"Update: {update.instructions(kind)}")
        return
    try:
        update.self_update(release, progress=typer.echo)
    except (update.UpdateError, OSError) as err:
        _err(f"Update failed: {err}")
        raise typer.Exit(1) from None
    typer.echo(f"✓ Updated to {release.version} – takes effect on the next start.")


@app.command(
    "tools", help="Optional tools (gitleaks, wl-clipboard, xdg-utils, libnotify) and the keyring."
)
def tools_cmd(
    install: Annotated[
        bool, typer.Option("--install", help="Installs missing tools (after confirmation).")
    ] = False,
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Do not ask for confirmation.")] = False,
    update: Annotated[
        bool,
        typer.Option(
            "--update", help="Updates downloaded tools to the version pinned in repo-doctor."
        ),
    ] = False,
    remove: Annotated[
        str | None,
        typer.Option(
            "--remove",
            help="Removes a tool downloaded by repo-doctor (e.g. gitleaks).",
            metavar="TOOL",
        ),
    ] = None,
) -> None:
    from repo_doctor import tools

    if remove is not None:
        tool = next((t for t in tools.TOOLS if t.id == remove), None)
        if tool is None:
            _err(
                "Unknown tool {remove!r} (valid: {join}).".format(
                    remove=remove, join=", ".join(t.id for t in tools.TOOLS)
                )
            )
            raise typer.Exit(2)
        try:
            path = tools.remove_download(tool)
        except tools.ToolsError as err:
            _err(str(err))
            raise typer.Exit(1) from None
        typer.echo(f"✓ {tool.id} removed ({path})")
        return
    statuses = tools.status()
    for st in statuses:
        mark = "✗" if not st.installed else "↑" if st.outdated else "✓"
        where = f"  [{st.source}] {st.path}" if st.path else ""
        typer.echo(f"{mark} {st.tool.id:<13} {st.tool.purpose}{where}")
    ok, detail = tools.keyring_status()
    typer.echo(f"{'✓' if ok else '✗'} {'keyring':<13} {detail}")
    if update:
        outdated = [st.tool for st in statuses if st.outdated]
        if not outdated:
            typer.echo("\nDownloaded tools are up to date.")
            return
        p = tools.update_plan(outdated)
    else:
        missing = [st.tool for st in statuses if not st.installed]
        if not missing:
            if any(st.outdated for st in statuses):
                typer.echo(
                    "\nGet newer versions of downloaded tools with: repo-doctor tools --update"
                )
            return
        if not install:
            typer.echo("\nInstall the missing tools with: repo-doctor tools --install")
            return
        p = tools.plan(missing, tools.detect_manager())
    p.assume_yes = yes
    typer.echo("")
    for line in tools.describe(p):
        typer.echo(line)
    if not p.command and not p.downloads:
        return
    if not yes:
        if not sys.stdin.isatty():
            _err("Without a terminal, confirm the installation with --yes.")
            raise typer.Exit(2)
        if not typer.confirm("Continue?", default=False):
            raise typer.Exit(1)
    try:
        for d in p.downloads:
            path = tools.install_download(d)
            typer.echo(f"✓ {d.name} {d.version} → {path}")
        code = tools.run_command(p)
    except tools.ToolsError as err:
        _err(str(err))
        raise typer.Exit(1) from None
    if code != 0:
        _err(f"The package manager exited with code {code}.")
        raise typer.Exit(1)


@app.command("checks", help="Lists all checks (ID, category, severity, automatic fix).")
def list_checks() -> None:
    for c in all_checks():
        fix = "fix" if c.fixable else ""
        typer.echo(f"{c.id:<28} {c.category.label:<11} {c.severity.short:<5} {fix}")


@forges_app.command(
    "test", help="Tests the connection to configured hostings. Never prints the token."
)
def forges_test(
    name: Annotated[str | None, typer.Argument(help="Hosting name (otherwise all).")] = None,
) -> None:
    from repo_doctor.forges import HTTP_NOTE, build_forge, insecure_reason
    from repo_doctor.forges.tokens import TokenError, resolve_token
    from repo_doctor.sshhelp import forge_ssh_warning

    config = _load_config()
    targets = [f for f in config.forges if name is None or f.name == name]
    if not targets:
        _err(f"Hosting {name!r} is not configured." if name else "No hostings are configured.")
        raise typer.Exit(2)

    async def run_all() -> int:
        failures = 0
        for fc in targets:
            if reason := insecure_reason(fc):
                typer.echo(f"✗ {fc.name}: {reason}")
                failures += 1
                continue
            try:
                token = resolve_token(fc)
            except TokenError as err:
                typer.echo(f"✗ {fc.name}: {err}")
                failures += 1
                continue
            try:
                forge = build_forge(fc, token=token.reveal() if token else None, ttl=0)
            except OSError as err:
                typer.echo(f"✗ {fc.name}: TLS – {err}")
                failures += 1
                continue
            try:
                rep = await forge.test_connection()
                if rep.ok and (ssh := await forge_ssh_warning(forge, fc)):
                    rep.warnings.append(ssh)
            finally:
                await forge.client.aclose()
            if rep.ok:
                typer.echo(
                    "✓ {name} ({type}): user {v}, sees {repo_count} repositories".format(
                        name=fc.name, type=fc.type, v=rep.user or "?", repo_count=rep.repo_count
                    )
                )
            else:
                typer.echo(f"✗ {fc.name} ({fc.type}): {rep.error}")
                failures += 1
            for w in rep.warnings:
                typer.echo(f"  ! {w}")
            if not fc.verify_tls and not fc.ca_bundle:
                typer.echo("  ! TLS verification is disabled")
            if fc.base_url.startswith("http://"):
                typer.echo(f"  ! {HTTP_NOTE}")
        return failures

    failures = asyncio.run(run_all())
    raise typer.Exit(1 if failures else 0)


@schedule_app.command(
    "install",
    help="Creates ~/.config/systemd/user/repo-doctor.{service,timer} and enables the timer (nothing as root).",
)
def schedule_install(
    interval: Annotated[str, typer.Option("--interval", help="daily | weekly")] = "weekly",
    time: Annotated[str, typer.Option("--time", help="Start time HH:MM.")] = "08:00",
) -> None:
    from repo_doctor.schedule import ScheduleError, install

    _load_config()
    if interval not in ("daily", "weekly"):
        _err("--interval must be daily or weekly.")
        raise typer.Exit(2)
    try:
        files = install(interval, time)  # type: ignore[arg-type]
    except ScheduleError as err:
        _err(str(err))
        raise typer.Exit(2) from None
    typer.echo("Scheduled scan enabled:\n" + "\n".join(f"  {f}" for f in files))


@schedule_app.command("status", help="Scheduled scan status and the last run.")
def schedule_status() -> None:
    from repo_doctor import notify
    from repo_doctor.schedule import describe, status

    st = status()
    if not st.installed:
        typer.echo("The scheduled scan is not installed (repo-doctor schedule install).")
    else:
        typer.echo(
            "Scheduled scan: {v} · {describe}".format(
                v="active" if st.active else "inactive", describe=describe(st.schedule)
            )
            + (f" · next run {st.next_run}" if st.next_run else "")
        )
    last = notify.load_state()
    if last:
        typer.echo(
            "Last run: {ts} · {repos} · {v}".format(
                ts=last.ts, repos=words.repos(last.repos), v=last.changes or "no changes"
            )
        )


@schedule_app.command("remove", help="Disables the timer and deletes its files.")
def schedule_remove() -> None:
    from repo_doctor.schedule import remove

    typer.echo("Scheduled scan removed." if remove() else "The scheduled scan was not installed.")


@schedule_app.command(
    "test", help="Sends a test notification through all configured channels ([notify])."
)
def schedule_test() -> None:
    from repo_doctor import notify

    config = _load_config()
    results = notify.deliver(config.notify, "Test notification – the scheduled scan works.")
    if not results:
        typer.echo("No channel is configured ([notify] desktop, ntfy_url, email).")
    for d in results:
        typer.echo(f"{'✓' if d.ok else '✗'} {d.channel} {d.detail}".rstrip())
    raise typer.Exit(0 if results and all(d.ok for d in results) else 1)


@config_app.command("path", help="Prints the configuration path.")
def config_path() -> None:
    typer.echo(str(paths.config_file()))


@config_app.command("validate", help="Validates the configuration (including key mapping).")
def config_validate() -> None:
    store = ConfigStore()
    if not store.exists:
        typer.echo(f"Configuration does not exist ({store.path}) – defaults will be used.")
        raise typer.Exit(0)
    config = _load_config()
    from repo_doctor.keymap import KeymapError, build_keymap

    try:
        build_keymap(config.keys)
    except KeymapError as err:
        _err(str(err))
        raise typer.Exit(2) from None
    typer.echo(
        f"✓ {store.path} is valid ({len(config.roots)} folders, {len(config.forges)} hostings)."
    )


@config_app.command(
    "allowlist",
    help="Allowlist statistics: reasons for hiding and the checks most often hidden as false positives (from config.toml only, nothing is sent).",
)
def config_allowlist(
    top: Annotated[
        int, typer.Option("--top", min=1, help="How many of the noisiest checks to list.")
    ] = 10,
) -> None:
    from repo_doctor.allowstats import allow_stats, kind_label

    stats = allow_stats(_load_config().allowlist)
    if not stats.total:
        typer.echo("The allowlist is empty.")
        return
    kinds = ", ".join(
        f"{kind_label(kind) if kind else 'other reason'} {n}" for kind, n in stats.by_kind.items()
    )
    noun = words.plural(stats.total, "exception", "exceptions")
    typer.echo(f"Allowlist: {stats.total} {noun} – {kinds}")
    if stats.noisy:
        typer.echo("Most often hidden as false positives:")
        width = max(len(check) for check, _n in stats.noisy[:top])
        for check, n in stats.noisy[:top]:
            typer.echo(f"  {check:<{width}}  {n}×")
    else:
        typer.echo("No finding is hidden as a false positive.")
    typer.echo("Counted from config.toml on this computer only, nothing is sent anywhere.")


def _print_help() -> None:
    with contextlib.suppress(SystemExit):
        app(["--help"], prog_name="repo-doctor", standalone_mode=True)


def run_tui(roots_override: list[str] | None) -> int:
    from repo_doctor.tui.app import run

    return run(roots_override)


def subcommands() -> set[str]:
    """Names of CLI subcommands (anything else is a folder for the TUI)."""
    names = {
        c.name or (c.callback.__name__.replace("_", "-") if c.callback else "")
        for c in app.registered_commands
    }
    return (names | {g.name for g in app.registered_groups if g.name}) - {""}


def _drop_lang(args: list[str]) -> list[str]:
    """Drop the obsolete `--lang X` / `--lang=X` so old scripts keep working."""
    rest: list[str] = []
    it = iter(args)
    for arg in it:
        if arg == "--lang":
            next(it, None)
        elif not arg.startswith("--lang="):
            rest.append(arg)
    return rest


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    frozen.restore_library_path()
    install_log_redaction()
    args = _drop_lang(args)
    if not args or (args[0] not in subcommands() and not args[0].startswith("-")):
        if not (sys.stdout.isatty() and sys.stdin.isatty()):
            _print_help()
            return 0 if not args else 2
        missing = [a for a in args if not paths.expand_path(a).is_dir()]
        if missing:
            _err("Folder does not exist: {join}".format(join=", ".join(missing)))
            return 2
        return run_tui([paths.absolute_root(a) for a in args] or None)
    try:
        app(args, prog_name="repo-doctor", standalone_mode=True)
    except SystemExit as exc:
        code = exc.code
        if code is None:
            return 0
        return code if isinstance(code, int) else 2
    return 0  # pragma: no cover


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
