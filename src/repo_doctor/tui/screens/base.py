"""Společný základ obrazovek: pohyb j/k/g/G/Ctrl+D/U přeposlaný na zaměřený widget."""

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

from repo_doctor.i18n import _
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
    """Posun kurzoru o `delta` řádků, případně na začátek (delta=None) / konec."""
    if isinstance(widget, OptionList):  # včetně SelectionList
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
    """Obrazovka s prací ve vlákně: výsledky předává jen přes `deliver` (#260).

    Vlákno pracovníka nemá kontext aplikace a `self.app` ji hledá přes rodiče v DOM – na
    zavřené obrazovce by tedy selhalo (NoActiveAppError) a pád shodil aplikaci. Obrazovka si
    proto aplikaci zapamatuje při spuštění práce (to je vždy v hlavním vlákně) a `app` ji
    vrátí, když ji kontext ani DOM nenajdou. Jen veřejné API Textualu (#277)."""

    _bound_app: App[Any] | None = None

    if not TYPE_CHECKING:  # pro typy zůstává `app` z Textualu (tam je to deskriptor)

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
    """Předá výsledek z pracovního vlákna obrazovce (#260) – jediná cesta pro obrazovky.

    Volá se z vlákna. V hlavním vlákně zavolá `fn(*args, **kwargs)`, jen když je obrazovka
    (widget) pořád v aplikaci. Když se mezitím zavřela, její widgety už nejsou: `fn` se
    nezavolá a místo ní `closed` se stejnými argumenty (např. jen zapamatovat stav nebo
    oznámit výsledek), pokud je zadaná. Na otevřené obrazovce chyba (i chybějící widget)
    projde dál jako dřív."""
    later = None if closed is None else partial(closed, *args, **kwargs)
    node.app.call_from_thread(_land, node, partial(fn, *args, **kwargs), later)


def _land(node: DOMNode, call: Callable[[], object], closed: Callable[[], object] | None) -> None:
    if node.is_attached:
        call()
    elif closed is not None:
        closed()


def notify_from_thread(node: Widget, message: str, **kwargs: Any) -> None:
    """Hláška z pracovního vlákna – dojde i po zavření obrazovky (`notify` patří aplikaci)."""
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
        """Stará klávesa (#219): akci provede a ukáže novou klávesu.

        Upozornění jde do stavového řádku; když tam akce napsala vlastní hlášku
        (nebo otevřela dialog), ukáže se jako vyskakovací, aby se nepřepsaly."""
        from textual.app import App

        from repo_doctor.keymap import BY_ID

        app = cast(Any, self).app
        before = len(app.status_log)
        await cast(Any, self).run_action(BY_ID[action_id].action)
        text = _(
            "{desc}: klávesa {old} je teď {new}, stará přestane fungovat v příštím vydání."
        ).format(old=old, new=app.key(action_id), desc=BY_ID[action_id].description.split(":")[0])
        if len(app.status_log) > before:
            App.notify(app, text, severity="warning", markup=False)
        else:
            app.notify(text, severity="warning", markup=False)


# obrazovky, které mají vlastní záložku v horní liště; ostatní (karta repa…) patří pod Přehled
TAB_SCREENS = {"folders", "forges", "remote", "cleanup", "sync", "export", "settings", "tools"}


class ChromeMixin:
    """Co ukáže společná kostra (#214): aktivní záložka, drobečky a pravá část pod lištou."""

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
    """Obrazovka jednoho repa: drobečky `Dashboard › repo › …` a vpravo postup repa."""

    path: str
    crumb_label: str = ""  # poslední drobeček (Léčba, Odeslání oprav); karta repa nemá
    progress_status: Any = None  # PublishStatus po načtení
    progress_loaded: bool = False

    def crumbs(self) -> list[str]:
        from repo_doctor.tui.widgets.chrome import tab_label

        repo = self._app.repo(self.path)
        name = repo.name if repo is not None else self.path.rstrip("/").rsplit("/", 1)[-1]
        return [tab_label("dashboard"), name, *([_(self.crumb_label)] if self.crumb_label else [])]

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
        """Místní stav opravné větve (bez hostingu) pro postup v řádku s drobečky."""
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
    """Obrazovka, kterou jde zavřít Esc (a globálně `q`)."""

    BINDINGS = [
        *bindings("nav"),
        Binding("escape", "close", _("zpět"), key_display="esc"),
    ]

    def action_close(self) -> None:
        self.app.pop_screen()


class BaseModal(NavMixin, ThreadWorkMixin, ModalScreen[Any]):
    BINDINGS = [*bindings("nav"), Binding("escape", "cancel", _("zrušit"), key_display="esc")]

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
