"""Common base of screens: j/k/g/G/Ctrl+D/U movement forwarded to the focused widget."""

from __future__ import annotations

from collections.abc import Callable
from functools import partial
from typing import TYPE_CHECKING, Any, cast

from rich.text import Text
from textual.app import App
from textual.binding import Binding
from textual.dom import DOMNode
from textual.screen import ModalScreen, Screen
from textual.types import NoActiveAppError
from textual.widget import Widget
from textual.widgets import DataTable, OptionList, SelectionList, Tree

from repo_doctor.tui.bindings import bindings


def _call(widget: Widget | None, *names: str) -> bool:
    if widget is None:
        return False
    for name in names:
        fn = getattr(widget, name, None)
        if callable(fn):
            fn()
            return True
    return False


def _jump(widget: Widget | None, delta: int | None, *, to_end: bool = False) -> None:
    """Move the cursor by `delta` lines, or to the start (delta=None) / end."""
    if isinstance(widget, OptionList):  # including SelectionList
        count = widget.option_count
        if not count:
            return
        if delta is None:
            widget.action_last() if to_end else widget.action_first()
            return
        idx = (widget.highlighted or 0) + delta
        idx = max(0, min(count - 1, idx))
        step = 1 if delta > 0 else -1
        while 0 <= idx < count and widget.get_option_at_index(idx).disabled:
            idx += step
        if 0 <= idx < count:
            widget.highlighted = idx
    elif isinstance(widget, DataTable):
        if not widget.row_count:
            return
        row = (
            (widget.row_count - 1 if to_end else 0) if delta is None else widget.cursor_row + delta
        )
        widget.move_cursor(row=max(0, min(widget.row_count - 1, row)))
    elif isinstance(widget, Tree):
        if delta is None:
            widget.cursor_line = widget.last_line if to_end else 0
        else:
            widget.cursor_line = max(0, min(widget.last_line, widget.cursor_line + delta))
    elif widget is not None:
        if delta is None:
            _call(widget, "scroll_end" if to_end else "scroll_home")
        else:
            widget.scroll_relative(y=delta)


class ThreadWorkMixin:
    """Screen with work in a thread: it passes results only through `deliver` (#260).

    The worker thread has no application context and `self.app` looks it up through the parents in the DOM – on
    a closed screen that would fail (NoActiveAppError) and the crash would bring down the application. The screen
    therefore remembers the application when starting the work (always in the main thread) and `app`
    returns it when neither the context nor the DOM finds it. Only the public Textual API (#277)."""

    _bound_app: App[Any] | None = None

    if not TYPE_CHECKING:  # for typing `app` stays the one from Textual (a descriptor there)

        @property
        def app(self) -> App[Any]:
            try:
                return super().app
            except NoActiveAppError:
                if self._bound_app is None:
                    raise
                return self._bound_app

    def run_worker(self, work: Any, *args: Any, **kwargs: Any) -> Any:
        self._bound_app = cast(DOMNode, self).app
        return cast(Any, super()).run_worker(work, *args, **kwargs)


def deliver(
    node: DOMNode,
    fn: Callable[..., object],
    *args: object,
    closed: Callable[..., object] | None = None,
    **kwargs: Any,
) -> None:
    """Passes a result from the worker thread to the screen (#260) – the only path for screens.

    Called from the thread. In the main thread it calls `fn(*args, **kwargs)` only when the screen
    (widget) is still in the application. When it closed in the meantime, its widgets are gone: `fn` is
    not called and `closed` is called with the same arguments instead (e.g. just remember the state or
    announce the result), if given. On an open screen an error (even a missing widget)
    passes through as before."""
    later = None if closed is None else partial(closed, *args, **kwargs)
    node.app.call_from_thread(_land, node, partial(fn, *args, **kwargs), later)


def _land(node: DOMNode, call: Callable[[], object], closed: Callable[[], object] | None) -> None:
    if node.is_attached:
        call()
    elif closed is not None:
        closed()


def notify_from_thread(node: Widget, message: str, **kwargs: Any) -> None:
    """Message from the worker thread – arrives even after the screen is closed (`notify` belongs to the application)."""
    node.app.call_from_thread(partial(node.notify, message, **kwargs))


class NavMixin:
    focused: Widget | None

    def action_focus_next(self) -> None:
        self.focus_next()  # type: ignore[attr-defined]

    def action_focus_previous(self) -> None:
        self.focus_previous()  # type: ignore[attr-defined]

    def action_cursor_down(self) -> None:
        if not _call(self.focused, "action_cursor_down"):
            _call(self.focused, "action_scroll_down")

    def action_cursor_up(self) -> None:
        if not _call(self.focused, "action_cursor_up"):
            _call(self.focused, "action_scroll_up")

    def action_cursor_top(self) -> None:
        _jump(self.focused, None)

    def action_cursor_bottom(self) -> None:
        _jump(self.focused, None, to_end=True)

    def _half(self) -> int:
        widget = self.focused
        height = widget.size.height if widget is not None else 10
        return max(1, height // 2)

    def action_half_page_down(self) -> None:
        _jump(self.focused, self._half())

    def action_half_page_up(self) -> None:
        _jump(self.focused, -self._half())

    async def action_legacy_key(self, action_id: str, old: str) -> None:
        """Old key (#219): runs the action and shows the new key.

        The notice goes to the status line; when the action wrote its own message there
        (or opened a dialog), it is shown as a pop-up so they do not overwrite each other."""
        from textual.app import App

        from repo_doctor.keymap import BY_ID

        app = cast(Any, self).app
        before = len(app.status_log)
        await cast(Any, self).run_action(BY_ID[action_id].action)
        text = (
            "{desc}: key {old} is now {new}; the old key stops working in the next release.".format(
                old=old, new=app.key(action_id), desc=BY_ID[action_id].description.split(":")[0]
            )
        )
        if len(app.status_log) > before:
            App.notify(app, text, severity="warning", markup=False)
        else:
            app.notify(text, severity="warning", markup=False)


# screens that have their own tab in the top bar; the others (repo card…) belong under Overview
TAB_SCREENS = {"folders", "forges", "remote", "cleanup", "sync", "export", "settings", "tools"}


class ChromeMixin:
    """What the shared frame shows (#214): the active tab, breadcrumbs and the right part below the bar."""

    help_context: str = "global"

    @property
    def _app(self) -> Any:
        return cast(Any, self).app

    @property
    def tab(self) -> str:
        return self.help_context if self.help_context in TAB_SCREENS else "dashboard"

    def crumbs(self) -> list[str]:
        from repo_doctor.keymap import CONTEXTS
        from repo_doctor.tui.widgets.chrome import tab_label

        if self.tab != "dashboard":
            return [tab_label(self.tab)]
        return [tab_label("dashboard"), CONTEXTS.get(self.help_context, "")]

    def chrome_right(self, width: int) -> Text | None:
        return None

    def on_screen_resume(self) -> None:
        refresh = getattr(self._app, "refresh_chrome", None)
        if callable(refresh):
            refresh()


class RepoChromeMixin(ChromeMixin):
    """Screen of a single repo: breadcrumbs `Dashboard › repo › …` and the repo progress on the right."""

    path: str
    crumb_label: str = ""  # last breadcrumb (Treatment, Publishing fixes); the repo card has none
    progress_status: Any = None  # PublishStatus once loaded
    progress_loaded: bool = False

    def crumbs(self) -> list[str]:
        from repo_doctor.tui.widgets.chrome import tab_label

        repo = self._app.repo(self.path)
        name = repo.name if repo is not None else self.path.rstrip("/").rsplit("/", 1)[-1]
        return [tab_label("dashboard"), name, *([self.crumb_label] if self.crumb_label else [])]

    def chrome_right(self, width: int) -> Text | None:
        from repo_doctor.tui.progress import repo_progress
        from repo_doctor.tui.widgets.chrome import progress_text

        if not self.progress_loaded:
            return None
        repo = self._app.repo(self.path)
        steps = repo_progress(
            self.progress_status,
            scanned=repo is not None,
            hosting_only=repo is not None and repo.hosting_only,
        )
        return progress_text(self._app, steps, width)

    def set_progress(self, status: Any) -> None:
        self.progress_status, self.progress_loaded = status, True
        self._app.refresh_chrome()

    def load_progress(self) -> None:
        """Local state of the fix branch (without hosting) for the progress in the breadcrumb line."""
        from pathlib import Path

        from repo_doctor import publish
        from repo_doctor.gitwrap import Git, GitError

        app = self._app

        def work() -> None:
            try:
                status = publish.local_status(Git(Path(self.path)), app.config)
            except (GitError, OSError):
                status = None
            deliver(cast(DOMNode, self), self.set_progress, status)

        cast(Any, self).run_worker(work, thread=True, group="chrome-progress", exit_on_error=False)


class BaseScreen(ChromeMixin, NavMixin, ThreadWorkMixin, Screen[Any]):
    """A screen that can be closed with Esc (and globally `q`)."""

    BINDINGS = [
        *bindings("nav"),
        Binding("escape", "close", "back", key_display="esc"),
    ]

    def action_close(self) -> None:
        self.app.pop_screen()


class BaseModal(NavMixin, ThreadWorkMixin, ModalScreen[Any]):
    BINDINGS = [*bindings("nav"), Binding("escape", "cancel", "cancel", key_display="esc")]

    def action_cancel(self) -> None:
        self.dismiss(None)


__all__ = [
    "BaseModal",
    "BaseScreen",
    "ChromeMixin",
    "NavMixin",
    "RepoChromeMixin",
    "SelectionList",
    "ThreadWorkMixin",
    "deliver",
    "notify_from_thread",
]
