"""Running treatment workflows (#70) in the application background and writing their events to notifications.

The workflow runs in the application's worker thread (not the screen's), so it survives switching pages;
closing the application stops it (`stop_all`) and the fix branch and PR stay for finishing by hand.
One repo = at most one running workflow.
"""

from __future__ import annotations

import contextlib
import threading
from collections.abc import Callable
from datetime import date
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING

from repo_doctor import notify, workflow
from repo_doctor.gitwrap import Git, GitError
from repo_doctor.inbox import Entry, Inbox
from repo_doctor.models import Patch

if TYPE_CHECKING:
    from textual.notifications import SeverityLevel

    from repo_doctor.tui.app import RepoDoctorApp


class WorkflowRunner:
    def __init__(self, app: RepoDoctorApp, inbox: Inbox | None = None) -> None:
        self.app = app
        self.inbox = inbox or Inbox.load()
        self.live: dict[str, str] = {}  # repo path → what the workflow is doing right now
        self._cancels: dict[str, threading.Event] = {}
        self.sleep: workflow.Sleep | None = None  # tests inject instant waiting
        self.timings: dict[str, float] = {}  # testy: poll / grace / timeout

    # ------------------------------------------------------------------ dotazy
    def active(self, path: str) -> bool:
        return path in self.live

    def repo_name(self, path: str) -> str:
        repo = self.app.repo(path)
        return repo.name if repo else Path(path).name

    # ------------------------------------------------------------------ start
    def start_heal(self, path: str, patches: list[Patch]) -> bool:
        today = self.app.now().date() if self.app.now() else date.today()
        return self._start(
            path,
            lambda git, ctx: workflow.heal_and_publish(
                git, self.app.config, patches, ctx, today=today
            ),
        )

    def start_publish(self, path: str, branch: str | None = None) -> bool:
        return self._start(
            path, lambda git, ctx: workflow.publish_existing(git, self.app.config, ctx, branch)
        )

    def _start(self, path: str, job: Callable[[Git, workflow.Context], None]) -> bool:
        if self.app.refuse_hosting_only(path):
            return False
        if self.active(path):
            self.app.notify(
                "A workflow for this repo is already running – progress is in Running and waiting on the Dashboard.",
                severity="warning",
            )
            return False
        if self.app.offline:
            self.app.notify(
                "The workflow needs the host – turn off offline mode ({key}).".format(
                    key=self.app.key("toggle_offline")
                ),
                severity="warning",
            )
            return False
        cancel = threading.Event()
        self._cancels[path] = cancel
        self.live[path] = "starting…"
        ctx = workflow.Context(
            emit=partial(self._emit, path),
            transport=self.app.forge_transport,
            cancel=cancel,
            sleep=self.sleep,
            **self.timings,
        )
        self.app.run_worker(
            partial(self._thread, path, job, ctx),
            thread=True,
            group=f"workflow:{path}",
            name=f"workflow:{path}",
        )
        self.app.on_inbox_changed()
        return True

    def stop_all(self) -> None:
        for cancel in self._cancels.values():
            cancel.set()

    # ------------------------------------------------------------------ thread
    def _thread(
        self, path: str, job: Callable[[Git, workflow.Context], None], ctx: workflow.Context
    ) -> None:
        final = False
        inner = ctx.emit

        def emit(event: workflow.Event) -> None:
            nonlocal final
            final = final or event.final
            inner(event)

        ctx.emit = emit  # tracks whether the workflow ended with an event
        try:
            job(Git(Path(path)), ctx)
        except GitError as err:
            ctx.emit(workflow.Event("refused", "error", f"git failed: {err.stderr}"))
        except Exception as err:  # the workflow must not end silently
            ctx.emit(
                workflow.Event(
                    "refused",
                    "error",
                    "The workflow failed with an unexpected error: {err}".format(
                        err=f"{type(err).__name__}: {err}"
                    ),
                )
            )
        else:
            if not final:  # pragma: no cover - every workflow branch ends with an event
                ctx.emit(workflow.Event("refused", "warn", "The workflow ended without a result."))

    def _emit(self, path: str, event: workflow.Event) -> None:
        """Called from the worker thread."""
        name = self.repo_name(path)
        entry: Entry | None = None
        if event.stored:
            entry = self.inbox.add(path, name, event.kind, event.level, event.text, event.url)
        if event.final and event.level in ("error", "warn") and self.app.config.notify.desktop:
            notify.send_desktop("repo-doctor", f"{name}: {event.text}")
        with contextlib.suppress(RuntimeError):  # the application closed in the meantime
            self.app.call_from_thread(self._ui, path, name, event, entry)

    # ------------------------------------------------------------------ main thread
    def _ui(self, path: str, name: str, event: workflow.Event, entry: Entry | None) -> None:
        if event.final:
            self.live.pop(path, None)
            self._cancels.pop(path, None)
            # branch, PR and CI may have changed: the overview reloads them (#215)
            self.app.publish_cache.pop(path, None)
            self.app.load_fix_branches([path])
        else:
            self.live[path] = event.text
        if entry is not None:
            severity: SeverityLevel = (
                "error"
                if event.level == "error"
                else "warning"
                if event.level == "warn"
                else "information"
            )
            self.app.notify(
                event.text,
                title=name,
                severity=severity,
                timeout=20 if event.final else 8,
            )
        self.app.on_inbox_changed()
