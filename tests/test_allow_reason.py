"""Důvod skrytí nálezu a statistika hlučných pravidel (#257)."""

from __future__ import annotations

import socket
import tomllib
from pathlib import Path
from typing import Any

import pytest
import respx

from repo_doctor import cli, paths
from repo_doctor.allowstats import allow_stats, kind_label, noisy_summary
from repo_doctor.config import AllowEntry, ConfigError, ConfigStore, parse_config
from repo_doctor.tui.screens.detail import DetailScreen
from repo_doctor.tui.screens.dialogs import AllowReasonDialog, InputDialog
from repo_doctor.tui.screens.settings import SettingsScreen
from tests.tui_helpers import make_app, screen_text


def entry(i: int, check: str | None, kind: str | None) -> str:
    line = f'[[allowlist]]\nhash = "{i:016x}"\nreason = "x"\n'
    if check:
        line += f'check = "{check}"\n'
    if kind:
        line += f'kind = "{kind}"\n'
    return line


NOISY = "".join(
    [
        entry(1, "secrets-tree", "false_positive"),
        entry(2, "secrets-tree", "false_positive"),
        entry(3, "stashes", "false_positive"),
        entry(4, "stashes", "accepted_risk"),
        entry(5, "large-files", "test_data"),
        entry(6, "large-files", None),  # starší záznam bez druhu důvodu
    ]
)


@pytest.fixture
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Statistika je jen z config.toml: žádné spojení ven (#257 „nic se nikam neodesílá“)."""

    def refuse(*_a: Any, **_k: Any) -> None:
        raise AssertionError("statistika allowlistu nesmí otevírat síťové spojení")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


# ----------------------------------------------------------------- záznam allowlistu
def test_kind_is_stored_and_old_entries_still_load(tmp_path: Path) -> None:
    f = tmp_path / "config.toml"
    f.write_text(entry(1, "stashes", None))  # záznam ze starší verze
    store = ConfigStore(f)
    assert store.load().allowlist[0].kind is None
    store.add_allow(
        AllowEntry(hash="0123456789abcdef", reason="planý", check="x", kind="false_positive")
    )
    text = f.read_text()
    assert 'kind = "false_positive"' in text
    loaded = ConfigStore(f).load().allowlist
    assert [e.kind for e in loaded] == [None, "false_positive"]


def test_entry_without_kind_writes_no_kind_key(tmp_path: Path) -> None:
    f = tmp_path / "config.toml"
    ConfigStore(f).add_allow(AllowEntry(hash="0123456789abcdef", reason="vlastní"))
    assert "kind" not in f.read_text()


def test_unknown_kind_is_a_config_error() -> None:
    with pytest.raises(ConfigError):
        parse_config(
            {"allowlist": [{"hash": "0123456789abcdef", "reason": "x", "kind": "whatever"}]}
        )


def test_old_entries_still_hide_findings() -> None:
    """Starší záznam bez důvodu skrývá dál: skener porovnává jen otisk."""
    cfg = parse_config({"allowlist": [{"hash": "0123456789abcdef", "reason": "x"}]})
    assert {a.hash for a in cfg.allowlist} == {"0123456789abcdef"}


# ----------------------------------------------------------------- statistika
def test_stats_count_kinds_and_rank_noisy_checks() -> None:
    stats = allow_stats(parse_config(_toml(NOISY)).allowlist)
    assert stats.total == 6
    assert stats.by_kind == {
        "false_positive": 3,
        "accepted_risk": 1,
        "test_data": 1,
        None: 1,
    }
    # nejčastěji plané první, při shodě podle názvu; přijaté riziko a data se nepočítají
    assert stats.noisy == [("secrets-tree", 2), ("stashes", 1)]
    assert noisy_summary(stats) == "secrets-tree 2×, stashes 1×"
    assert noisy_summary(stats, limit=1) == "secrets-tree 2×, …"


def test_stats_without_false_positives() -> None:
    stats = allow_stats(parse_config(_toml(entry(1, "stashes", "accepted_risk"))).allowlist)
    assert stats.noisy == [] and noisy_summary(stats) == ""
    assert allow_stats([]).total == 0


def test_kind_labels() -> None:
    assert kind_label("false_positive") == "planý poplach"
    assert kind_label("accepted_risk") == "přijaté riziko"
    assert kind_label("test_data") == "testovací data"
    assert kind_label(None) == "—"


def _toml(text: str) -> dict[str, Any]:
    return tomllib.loads(text)


# ----------------------------------------------------------------- CLI
def _write_config(text: str) -> None:
    paths.config_file().parent.mkdir(parents=True, exist_ok=True)
    paths.config_file().write_text(text)


@pytest.mark.usefixtures("no_network")
def test_cli_allowlist_stats(capsys: pytest.CaptureFixture[str]) -> None:
    _write_config(NOISY)
    with respx.mock(assert_all_mocked=True, assert_all_called=False) as router:
        assert cli.main(["config", "allowlist"]) == 0
    assert not router.calls
    out = capsys.readouterr().out
    assert "6 výjimek" in out
    assert "planý poplach 3" in out and "přijaté riziko 1" in out
    assert "testovací data 1" in out and "jiný důvod 1" in out
    lines = out.splitlines()
    top = lines.index("Nejčastěji skrývané jako plané:")
    assert lines[top + 1].split() == ["secrets-tree", "2×"]
    assert lines[top + 2].split() == ["stashes", "1×"]
    assert "nic se nikam neodesílá" in out


def test_cli_allowlist_top_limits_rows(capsys: pytest.CaptureFixture[str]) -> None:
    _write_config(NOISY)
    assert cli.main(["config", "allowlist", "--top", "1"]) == 0
    out = capsys.readouterr().out
    assert "secrets-tree" in out and "stashes  " not in out.split("plané:")[1]


def test_cli_allowlist_without_false_positives(capsys: pytest.CaptureFixture[str]) -> None:
    _write_config(entry(1, "stashes", "accepted_risk"))
    assert cli.main(["config", "allowlist"]) == 0
    out = capsys.readouterr().out
    assert "1 výjimka" in out
    assert "Nejčastěji" not in out
    assert "Žádný nález není skrytý jako planý." in out


def test_cli_allowlist_empty_and_invalid(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["config", "allowlist"]) == 0
    assert "Allowlist je prázdný." in capsys.readouterr().out
    _write_config(entry(1, "stashes", "bogus"))
    assert cli.main(["config", "allowlist"]) == 2


# ----------------------------------------------------------------- TUI: karta repa
async def _open_card_and_press_a(app: Any, pilot: Any) -> DetailScreen:
    await pilot.pause()
    await pilot.press("enter")
    detail = app.screen
    assert isinstance(detail, DetailScreen)
    await pilot.press("a")
    await pilot.pause()
    assert isinstance(app.screen, AllowReasonDialog)
    return detail


@pytest.mark.parametrize(
    ("key", "kind", "reason"),
    [
        ("p", "false_positive", "planý poplach"),
        ("a", "accepted_risk", "přijaté riziko"),
        ("t", "test_data", "testovací data"),
    ],
)
async def test_one_key_picks_reason(tmp_path: Path, key: str, kind: str, reason: str) -> None:
    app = make_app(tmp_path)
    async with app.run_test(size=(100, 31)) as pilot:
        detail = await _open_card_and_press_a(app, pilot)
        assert detail.repo is not None
        before = len(detail.repo.findings)
        text = screen_text(app)
        assert "planý poplach" in text and "přijaté riziko" in text and "testovací data" in text
        await pilot.press(key)
        await pilot.pause()
        assert app.screen is detail
        assert len(detail.repo.findings) == before - 1
        saved = app.config.allowlist[0]
        assert saved.kind == kind and saved.reason == reason
        assert f'kind = "{kind}"' in app.store.path.read_text()


async def test_custom_reason_has_no_kind(tmp_path: Path) -> None:
    app = make_app(tmp_path)
    async with app.run_test(size=(100, 31)) as pilot:
        await _open_card_and_press_a(app, pilot)
        await pilot.press("v")
        await pilot.pause()
        assert isinstance(app.screen, InputDialog)
        for ch in "fixtura":
            await pilot.press(ch)
        await pilot.press("enter")
        await pilot.pause()
        saved = app.config.allowlist[0]
        assert saved.reason == "fixtura" and saved.kind is None


async def test_enter_and_escape_hide_nothing(tmp_path: Path) -> None:
    app = make_app(tmp_path)
    async with app.run_test(size=(100, 31)) as pilot:
        detail = await _open_card_and_press_a(app, pilot)
        assert detail.repo is not None
        before = len(detail.repo.findings)
        await pilot.press("enter")  # výchozí tlačítko je Zrušit
        await pilot.pause()
        assert app.screen is detail and app.config.allowlist == []
        await pilot.press("a")
        await pilot.pause()
        assert isinstance(app.screen, AllowReasonDialog)
        await pilot.press("escape")
        await pilot.pause()
        assert app.screen is detail
        assert len(detail.repo.findings) == before
        assert app.config.allowlist == []


async def test_reason_buttons_work_with_mouse(tmp_path: Path) -> None:
    app = make_app(tmp_path)
    async with app.run_test(size=(100, 31)) as pilot:
        await _open_card_and_press_a(app, pilot)
        await pilot.click("#kind-test_data")
        await pilot.pause()
        assert app.config.allowlist[0].kind == "test_data"


# ----------------------------------------------------------------- TUI: nastavení
@pytest.mark.usefixtures("no_network")
async def test_settings_show_kind_and_noisy_checks(tmp_path: Path) -> None:
    app = make_app(tmp_path, config=NOISY)
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        await pilot.press("4")
        await pilot.pause()
        screen = app.screen
        assert isinstance(screen, SettingsScreen)
        stats = str(screen.query_one("#allow-stats").render())
        assert "secrets-tree 2×, stashes 1×" in stats
        table = screen.query_one("#allowlist")
        row = table.get_row_at(0)  # type: ignore[attr-defined]
        assert "planý poplach" in [str(c) for c in row]


async def test_settings_without_false_positives(tmp_path: Path) -> None:
    app = make_app(tmp_path, config=entry(1, "stashes", "accepted_risk"))
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        await pilot.press("4")
        await pilot.pause()
        stats = str(app.screen.query_one("#allow-stats").render())
        assert "Žádný nález není skrytý jako planý." in stats
        assert "×" not in stats


async def test_settings_stats_follow_removal(tmp_path: Path) -> None:
    app = make_app(tmp_path, config=entry(1, "stashes", "false_positive"))
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        await pilot.press("4")
        await pilot.pause()
        screen = app.screen
        assert "stashes 1×" in str(screen.query_one("#allow-stats").render())
        screen.query_one("#allowlist").focus()
        await pilot.press("d", "tab", "enter")
        await pilot.pause()
        assert app.config.allowlist == []
        assert "×" not in str(screen.query_one("#allow-stats").render())
