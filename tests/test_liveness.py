"""Checking whether a found token is live (#258): only explicitly, only the official API, nothing stored.

Tests never use the network (respx); tokens are assembled at runtime (`tests/factory.py`).
"""

from __future__ import annotations

import ast
import asyncio
import json
import logging
import os
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import httpx
import pytest
import respx
from typer.testing import CliRunner

from repo_doctor import liveness
from repo_doctor.cli import app as cli_app
from repo_doctor.config import Config, ForgeConfig, RootConfig
from repo_doctor.liveness import PROVIDERS, LivenessRefused, Target, Verdict
from repo_doctor.models import Confidence, RepoResult, Severity
from repo_doctor.scanner import Scanner, ScanOptions
from tests import factory as fx

SRC = Path(__file__).resolve().parents[1] / "src" / "repo_doctor"
# account from the provider's response – must never be shown or stored
ACCOUNT = "secret-account-from-response"

TOKENS: dict[str, Callable[[], str]] = {
    "github": fx.fake_github_token,
    "github-app": fx.fake_github_app_token,
    "gitlab": fx.fake_gitlab_token,
    "npm": fx.fake_npm_token,
    "slack": fx.fake_slack_token,
    "huggingface": fx.fake_hf_token,
    "digitalocean": fx.fake_digitalocean_token,
    "stripe": fx.fake_stripe_key,
}


def _provider(pid: str) -> liveness.Provider:
    return next(p for p in PROVIDERS if p.id == pid)


def _scan(path: Path, config: Config | None = None) -> RepoResult:
    result = asyncio.run(
        Scanner(
            config or Config(),
            ScanOptions(offline=True, use_forges=False, only=list(liveness.SECRET_CHECKS)),
        ).run([RootConfig(path=str(path), depth=0)])
    )
    return next(r for r in result.repos if Path(r.path) == path)


GITLAB_REMOTE = "https://gitlab.com/someone/proj.git"


def _build(
    tmp_path: Path, token: str, *, remove: bool = False, remotes: tuple[str, ...] = (GITLAB_REMOTE,)
) -> Path:
    b = fx.RepoBuilder.create(tmp_path / "proj")
    for i, url in enumerate(remotes):
        b.remote("origin" if i == 0 else f"r{i}", url)
    b.write("deploy.sh", f"export TOKEN={token}\n").commit("token")
    if remove:
        b.remove("deploy.sh").write("README.md", "x\n").commit("gone")
    return b.path


def _repo_with(
    tmp_path: Path,
    token: str,
    *,
    remove: bool = False,
    remotes: tuple[str, ...] = (GITLAB_REMOTE,),
    config: Config | None = None,
) -> RepoResult:
    return _scan(_build(tmp_path, token, remove=remove, remotes=remotes), config)


async def _repo_async(
    tmp_path: Path, token: str, remotes: tuple[str, ...] = (GITLAB_REMOTE,)
) -> RepoResult:
    path = _build(tmp_path, token, remotes=remotes)
    result = await Scanner(
        Config(), ScanOptions(offline=True, use_forges=False, only=list(liveness.SECRET_CHECKS))
    ).run([RootConfig(path=str(path), depth=0)])
    return next(r for r in result.repos if Path(r.path) == path)


def _rate_limit_body(limit: int) -> dict[str, object]:
    core = {"limit": limit, "remaining": limit - 1, "reset": 1, "used": 1}
    return {"resources": {"core": core, "search": core}, "rate": core}


def _ok_body(pid: str) -> dict[str, object]:
    if pid == "github-app":
        return _rate_limit_body(5000)
    return {"ok": True, "user": ACCOUNT} if pid == "slack" else {"login": ACCOUNT}


def test_every_provider_is_https_identity_endpoint() -> None:
    """Fixed table: the provider's https host and a "who am I" request without parameters."""
    assert {p.id for p in PROVIDERS} == set(TOKENS)
    for p in PROVIDERS:
        assert "/" not in p.host and ":" not in p.host
        assert p.path.startswith("/") and "?" not in p.path
        if p.rate_limit:  # GitHub App installation token: only the rate limit status, no data
            assert (p.host, p.path) == ("api.github.com", "/rate_limit")
            continue
        assert any(w in p.path for w in ("user", "whoami", "self", "auth.test", "account"))


@pytest.mark.parametrize("pid", sorted(TOKENS))
def test_identify_each_provider(pid: str) -> None:
    provider = liveness.identify(TOKENS[pid]())
    assert provider is not None and provider.id == pid


@pytest.mark.parametrize(
    "make",
    [fx.fake_aws_key, fx.fake_pypi_token, fx.fake_openai_key, fx.fake_telegram_token],
)
def test_unsupported_formats_are_not_identified(make: Callable[[], str]) -> None:
    assert liveness.identify(make()) is None


def test_refresh_tokens_are_not_verified() -> None:
    # refresh tokens are not used for authentication – 401 would wrongly mean "not live"
    assert liveness.identify("gh" + "r_" + "A" * 20 + "b" * 20) is None
    assert liveness.identify("do" + "r_v1_" + "a" * 64) is None


@pytest.mark.parametrize("pid", sorted(TOKENS))
@pytest.mark.parametrize(
    ("status", "verdict"),
    [(200, Verdict.LIVE), (401, Verdict.DEAD), (403, Verdict.UNKNOWN), (500, Verdict.UNKNOWN)],
)
def test_verify_each_provider(
    tmp_path: Path, pid: str, status: int, verdict: Verdict, caplog: pytest.LogCaptureFixture
) -> None:
    token = TOKENS[pid]()
    repo = _repo_with(tmp_path, token)
    finding = next(f for f in repo.findings if f.check_id == "secrets-tree")
    plan = liveness.prepare(repo, finding, Config(), offline=False)
    provider = _provider(pid)
    assert plan.target.url == f"https://{provider.host}{provider.path}"
    if pid == "slack" and status in (200, 401):
        # Slack answers 200 and carries the verdict in the body
        body: dict[str, object] = (
            _ok_body(pid) if status == 200 else {"ok": False, "error": "invalid_auth"}
        )
        status = 200
    else:
        body = _ok_body(pid)
    caplog.set_level(logging.DEBUG)
    with respx.mock(assert_all_called=False) as mock:
        route = mock.get(plan.target.url).respond(status, json=body)
        result = asyncio.run(liveness.verify(plan, Config()))
    assert result.verdict is verdict
    assert route.call_count == 1  # one request, no retries
    request = route.calls[0].request
    sent = request.headers.get("authorization") or request.headers.get("private-token")
    assert sent is not None and token in sent
    assert request.method == "GET" and not request.content
    for text in (result.reason, repr(plan), str(plan.token), caplog.text, liveness.preview(plan)):
        assert token not in text
        assert ACCOUNT not in text


@pytest.mark.parametrize(
    ("body", "verdict"),
    [
        ({"ok": False, "error": "token_revoked"}, Verdict.DEAD),
        ({"ok": False, "error": "ratelimited"}, Verdict.UNKNOWN),
        ("not json", Verdict.UNKNOWN),
    ],
)
def test_slack_body_decides(tmp_path: Path, body: object, verdict: Verdict) -> None:
    repo = _repo_with(tmp_path, fx.fake_slack_token())
    plan = liveness.prepare(repo, repo.findings[0], Config(), offline=False)
    with respx.mock() as mock:
        if isinstance(body, dict):
            mock.get(plan.target.url).respond(200, json=body)
        else:
            mock.get(plan.target.url).respond(200, text=str(body))
        assert asyncio.run(liveness.verify(plan, Config())).verdict is verdict


def test_redirect_is_not_followed(tmp_path: Path) -> None:
    repo = _repo_with(tmp_path, fx.fake_github_token())
    plan = liveness.prepare(repo, repo.findings[0], Config(), offline=False)
    with respx.mock(assert_all_called=False) as mock:
        first = mock.get(plan.target.url).respond(
            302, headers={"Location": "https://evil.example.invalid/steal"}
        )
        other = mock.get("https://evil.example.invalid/steal").respond(200)
        result = asyncio.run(liveness.verify(plan, Config()))
    assert result.verdict is Verdict.UNKNOWN and "redirects elsewhere" in result.reason
    assert first.call_count == 1 and other.call_count == 0


@pytest.mark.parametrize(
    "error", [httpx.ConnectTimeout("t"), httpx.ReadTimeout("t"), httpx.ConnectError("x")]
)
def test_network_errors_are_unknown(tmp_path: Path, error: Exception) -> None:
    repo = _repo_with(tmp_path, fx.fake_npm_token())
    plan = liveness.prepare(repo, repo.findings[0], Config(), offline=False)
    with respx.mock() as mock:
        route = mock.get(plan.target.url).mock(side_effect=error)
        result = asyncio.run(liveness.verify(plan, Config()))
    assert result.verdict is Verdict.UNKNOWN
    assert route.call_count == 1


def test_wrong_host_and_http_are_refused(tmp_path: Path) -> None:
    repo = _repo_with(tmp_path, fx.fake_github_token())
    plan = liveness.prepare(repo, repo.findings[0], Config(), offline=False)
    github = _provider("github")
    bad = [
        Target(github, "evil.example.invalid", None, "https://evil.example.invalid/user"),
        Target(github, "api.github.com", None, "http://api.github.com/user"),
        Target(github, "api.github.com", None, "https://api.github.com.evil.invalid/user"),
        Target(github, "api.github.com", None, "https://x@api.github.com/user"),
    ]
    with respx.mock(assert_all_called=False) as mock:
        route = mock.route().respond(200)
        for target in bad:
            changed = liveness.Plan(plan.finding_key, plan.kind, plan.masked, target, plan.token)
            with pytest.raises(LivenessRefused):
                asyncio.run(liveness.verify(changed, Config()))
    assert route.call_count == 0


SELF = "git.example.ts.net"
SELF_CONFIG = Config(
    forges=[ForgeConfig(name="own-gitlab", type="gitlab", url=f"https://{SELF}:8443")]
)


def _send(repo: RepoResult, config: Config) -> tuple[liveness.Plan, int]:
    """Prepare and send the check; returns the plan and the request count (respx)."""
    plan = liveness.prepare(repo, repo.findings[0], config, offline=False)
    with respx.mock(assert_all_called=False) as mock:
        route = mock.get(plan.target.url).respond(200, json={})
        assert asyncio.run(liveness.verify(plan, config)).verdict is Verdict.LIVE
    return plan, route.call_count


def _refused(repo: RepoResult, config: Config) -> str:
    """The check is refused and no request is sent."""
    with respx.mock(assert_all_called=False) as mock:
        route = mock.route().respond(200)
        with pytest.raises(LivenessRefused) as err:
            plan = liveness.prepare(repo, repo.findings[0], config, offline=False)
            asyncio.run(liveness.verify(plan, config))
    assert route.call_count == 0
    return str(err.value)


@pytest.mark.parametrize(
    "remote",
    [GITLAB_REMOTE, "git@gitlab.com:someone/proj.git", "ssh://git@GitLab.com/someone/proj"],
)
def test_gitlab_com_remote_is_sent_to_gitlab_com(tmp_path: Path, remote: str) -> None:
    token = fx.fake_gitlab_token()
    repo = _repo_with(tmp_path, token, remotes=(remote,))
    plan, calls = _send(repo, Config())
    assert plan.target.url == "https://gitlab.com" + _provider("gitlab").path and calls == 1


def test_self_hosted_gitlab_configured_and_same_remote(tmp_path: Path) -> None:
    token = fx.fake_gitlab_token()
    repo = _repo_with(tmp_path, token, remotes=(f"https://{SELF}:8443/someone/proj.git",))
    plan, calls = _send(repo, SELF_CONFIG)
    assert plan.target.url == f"https://{SELF}:8443" + _provider("gitlab").path and calls == 1
    assert "own-gitlab" in liveness.preview(plan)
    # the same plan, but the hosting disappeared from the config → the token is not sent there
    with pytest.raises(LivenessRefused):
        asyncio.run(liveness.verify(plan, Config()))


@pytest.mark.parametrize(
    ("remotes", "config"),
    [
        ((f"https://{SELF}/someone/proj.git",), Config()),  # own instance without configuration
        (("https://git.other.example.ts.net/someone/proj.git",), SELF_CONFIG),  # a different host
        (("https://github.com/someone/proj.git",), Config()),  # a different hosting
        ((), Config()),  # no remote
        (("https://gitlab.com.evil.example/someone/proj.git",), Config()),  # a lookalike host
        (("https://notgitlab.com/someone/proj.git",), Config()),
        (("https://evil.example/gitlab.com/proj.git",), Config()),
        (("/srv/git/proj.git",), Config()),  # local path, the host cannot be determined
        # two instances at once: cannot tell which one the token is from
        ((GITLAB_REMOTE, f"https://{SELF}:8443/someone/proj.git"), SELF_CONFIG),
    ],
)
def test_gitlab_unknown_instance_is_refused(
    tmp_path: Path, remotes: tuple[str, ...], config: Config
) -> None:
    repo = _repo_with(tmp_path, fx.fake_gitlab_token(), remotes=remotes)
    assert "nothing was sent" in _refused(repo, config)


def test_http_forge_is_refused_even_with_allow_http_hosts(tmp_path: Path) -> None:
    config = Config(
        forges=[ForgeConfig(name="own-gitlab", type="gitlab", url=f"http://{SELF}")],
        allow_http_hosts=[SELF],
    )
    repo = _repo_with(tmp_path, fx.fake_gitlab_token(), remotes=(f"http://{SELF}/someone/p.git",))
    assert "http" in _refused(repo, config)


GHES = Config(
    forges=[ForgeConfig(name="company", type="github", url="https://ghe.example.ts.net/api/v3")]
)


@pytest.mark.parametrize(
    ("remotes", "config", "sent"),
    [
        (("https://github.com/someone/proj.git",), GHES, True),
        ((GITLAB_REMOTE,), GHES, True),  # a different kind of hosting
        ((), GHES, True),  # no remote
        (("https://ghe.example.ts.net/someone/proj.git",), GHES, False),  # GitHub Enterprise
        (("https://github.com/someone/p.git", "git@ghe.example.ts.net:someone/p.git"), GHES, False),
        (
            ("https://ghe.example.ts.net/someone/proj.git",),
            Config(),
            True,
        ),  # not configured anywhere
    ],
)
def test_github_enterprise_remote_is_refused(
    tmp_path: Path, remotes: tuple[str, ...], config: Config, sent: bool
) -> None:
    repo = _repo_with(tmp_path, fx.fake_github_token(), remotes=remotes)
    if sent:
        plan, calls = _send(repo, config)
        assert plan.target.host == "api.github.com" and calls == 1
    else:
        assert "GitHub Enterprise" in _refused(repo, config)


def test_offline_is_refused(tmp_path: Path) -> None:
    repo = _repo_with(tmp_path, fx.fake_github_token())
    with pytest.raises(LivenessRefused, match="Offline"):
        liveness.prepare(repo, repo.findings[0], Config(), offline=True)


def test_token_from_history_and_unsupported_kind(tmp_path: Path) -> None:
    token = fx.fake_hf_token()
    repo = _repo_with(tmp_path, token, remove=True)
    finding = next(f for f in repo.findings if f.check_id == "secrets-history")
    plan = liveness.prepare(repo, finding, Config(), offline=False)
    assert plan.token.reveal() == token and plan.target.provider.id == "huggingface"
    other = _repo_with(tmp_path / "aws", fx.fake_aws_key())
    with pytest.raises(LivenessRefused, match="PyPI"):
        liveness.prepare(other, other.findings[0], Config(), offline=False)


def test_changed_file_is_refused(tmp_path: Path) -> None:
    repo = _repo_with(tmp_path, fx.fake_github_token())
    (Path(repo.path) / "deploy.sh").write_text("export TOKEN=$TOKEN\n")
    with pytest.raises(LivenessRefused):
        liveness.prepare(repo, repo.findings[0], Config(), offline=False)


def test_verdict_never_lowers_or_hides(tmp_path: Path) -> None:
    repo = _repo_with(tmp_path, fx.fake_github_token())
    f = repo.findings[0]
    guess = f.model_copy(update={"confidence": Confidence.GUESS})
    repo.findings[0] = guess
    for verdict in (Verdict.DEAD, Verdict.UNKNOWN):
        new = liveness.apply(repo, f.key, f.check_id, liveness.Result(verdict, ""))
        assert new is not None and len(repo.findings) == 1
        assert new.severity is Severity.HIGH and new.confidence is Confidence.GUESS
        assert new.data[liveness.DATA_KEY] == verdict.value
    live = liveness.apply(repo, f.key, f.check_id, liveness.Result(Verdict.LIVE, ""))
    assert live is not None and live.confidence is Confidence.CERTAIN
    assert liveness.apply(repo, "other:key", f.check_id, liveness.Result(Verdict.LIVE, "")) is None


def _importers() -> set[str]:
    out: set[str] = set()
    for file in SRC.rglob("*.py"):
        tree = ast.parse(file.read_text("utf-8"))
        for node in ast.walk(tree):
            names: list[str] = []
            if isinstance(node, ast.ImportFrom):
                names = [node.module or ""] + [f"{node.module}.{a.name}" for a in node.names]
            elif isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            if any(n == "repo_doctor.liveness" or n.endswith(".liveness") for n in names):
                out.add(str(file.relative_to(SRC)))
    return out


def test_only_explicit_actions_reach_liveness() -> None:
    """Scan, scheduled scan, guard and the MCP server never call the check (only the CLI and the repo card)."""
    assert _importers() == {
        "cli.py",
        "tui/screens/detail.py",
        "tui/screens/liveness.py",
    }


def test_mcp_and_background_paths_do_not_load_liveness() -> None:
    code = (
        "import sys\n"
        "import repo_doctor.mcpserver, repo_doctor.scanner, repo_doctor.guard\n"
        "import repo_doctor.schedule, repo_doctor.pipeline, repo_doctor.checks\n"
        "from repo_doctor.mcpserver import RepoDoctorTools, build_server\n"
        "from repo_doctor.config import Config\n"
        "build_server(RepoDoctorTools(Config()))\n"
        "print('repo_doctor.liveness' in sys.modules)\n"
    )
    out = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=True, timeout=120
    )
    assert out.stdout.strip() == "False"


async def test_mcp_tools_cannot_verify(monkeypatch: pytest.MonkeyPatch) -> None:
    """Even with all writes and network enabled the MCP server does not offer the check and its tools do not run it."""
    from mcp import Client

    from repo_doctor.config import MCPConfig
    from repo_doctor.mcpserver import RepoDoctorTools, build_server

    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("MCP must not verify tokens")

    monkeypatch.setattr(liveness, "prepare", forbidden)
    monkeypatch.setattr(liveness, "verify", forbidden)
    config = Config(
        mcp=MCPConfig(network=True, writes=["fix_branch", "allowlist", "sync", "publish"])
    )
    async with Client(build_server(RepoDoctorTools(config))) as client:
        listed = await client.list_tools()
    for tool in listed.tools:
        text = f"{tool.name} {tool.description}".lower()
        assert "verify" not in text and "liveness" not in text and "token" not in tool.name


# --------------------------------------------------------------------------- CLI


def _cli(args: list[str], stdin: str = "") -> tuple[int, str]:
    res = CliRunner().invoke(cli_app, args, input=stdin, catch_exceptions=False)
    return res.exit_code, res.output


def test_cli_lists_then_confirms(tmp_path: Path) -> None:
    token = fx.fake_github_token()
    repo = _repo_with(tmp_path, token)
    fp = repo.findings[0].fingerprint(repo.name)
    with respx.mock(assert_all_called=False) as mock:
        route = mock.get("https://api.github.com/user").respond(200, json={"login": ACCOUNT})
        code, out = _cli(["verify-token", repo.path])
        assert code == 0 and fp in out and token not in out
        # the default answer = no: nothing is sent
        code, out = _cli(["verify-token", repo.path, "--finding", fp], "\n")
        assert code == 1 and route.call_count == 0
        assert "api.github.com" in out and "will leave this machine" in out
        code, out = _cli(["verify-token", repo.path, "--finding", fp], "y\n")
        assert code == 0 and route.call_count == 1
        assert ": live –" in out and token not in out and ACCOUNT not in out
        code, out = _cli(["verify-token", repo.path, "--finding", "0" * 16])
        assert code == 2
        code, out = _cli(["verify-token", repo.path, "--finding", fp, "--offline"])
        assert code == 1 and "Offline" in out and route.call_count == 1


# --------------------------------------------------------------------------- TUI


async def test_tui_preview_cancel_then_send(tmp_path: Path) -> None:
    from repo_doctor.models import ScanResult
    from repo_doctor.tui.screens.detail import DetailScreen
    from repo_doctor.tui.screens.dialogs import ConfirmDialog
    from tests.tui_helpers import make_app, notes, screen_text

    token = fx.fake_npm_token()
    repo = await _repo_async(tmp_path, token)
    finding = repo.findings[0]
    app = make_app(tmp_path, result=ScanResult(repos=[repo]))
    with respx.mock(assert_all_called=False) as mock:
        route = mock.get("https://registry.npmjs.org/-/whoami").respond(
            200, json={"username": ACCOUNT}
        )
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.open_detail(repo.path)
            await pilot.pause()
            detail = app.screen
            assert isinstance(detail, DetailScreen)
            detail.current = finding
            await pilot.press("t")
            await pilot.pause()
            dialog = app.screen
            assert isinstance(dialog, ConfirmDialog)
            body = str(dialog.body)
            assert (
                "https://registry.npmjs.org/-/whoami" in body and "will leave this machine" in body
            )
            assert token not in body and token not in screen_text(app)
            await pilot.press("enter")  # default button = Cancel
            await pilot.pause()
            assert route.call_count == 0 and isinstance(app.screen, DetailScreen)
            await pilot.press("t")
            await pilot.pause()
            await pilot.click("#ok")
            await app.workers.wait_for_complete()
            await pilot.pause()
            assert route.call_count == 1
            changed = app.repo(repo.path).findings[0]  # type: ignore[union-attr]
            assert changed.data[liveness.DATA_KEY] == "live"
            assert changed.confidence is Confidence.CERTAIN
            shown = " ".join(
                str(getattr(n, "text", "")) + str(getattr(n, "message", "")) for n in notes(app)
            )
            assert ": live –" in shown and token not in shown and ACCOUNT not in shown
            assert token not in screen_text(app) and ACCOUNT not in screen_text(app)
            saved = json.dumps(app.result.model_dump(mode="json"))
            assert token not in saved and ACCOUNT not in saved
            files = [*tmp_path.rglob("*"), *Path(os.environ["HOME"]).rglob("*")]
            for file in files:
                if file.is_file() and ".git" not in file.parts and file.name != "deploy.sh":
                    data = file.read_bytes()
                    assert token.encode() not in data and ACCOUNT.encode() not in data


async def test_tui_offline_refuses(tmp_path: Path) -> None:
    from repo_doctor.models import ScanResult
    from tests.tui_helpers import make_app, notes

    repo = await _repo_async(tmp_path, fx.fake_github_token())
    app = make_app(tmp_path, result=ScanResult(repos=[repo]), offline=True)
    with respx.mock(assert_all_called=False) as mock:
        route = mock.route().respond(200)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.open_detail(repo.path)
            await pilot.pause()
            app.screen.current = repo.findings[0]  # type: ignore[attr-defined]
            await pilot.press("t")
            await pilot.pause()
            shown = " ".join(
                str(getattr(n, "text", "")) + str(getattr(n, "message", "")) for n in notes(app)
            )
            assert "offline" in shown
    assert route.call_count == 0


async def test_tui_refused_shows_only_explanation(tmp_path: Path) -> None:
    """The token instance cannot be determined: a dialog with only an explanation, without a send button."""
    from textual.widgets import Button

    from repo_doctor.models import ScanResult
    from repo_doctor.tui.screens.liveness import RefusedDialog
    from tests.tui_helpers import make_app

    token = fx.fake_gitlab_token()
    repo = await _repo_async(tmp_path, token, remotes=())
    app = make_app(tmp_path, result=ScanResult(repos=[repo]))
    with respx.mock(assert_all_called=False) as mock:
        route = mock.route().respond(200)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.open_detail(repo.path)
            await pilot.pause()
            app.screen.current = repo.findings[0]  # type: ignore[attr-defined]
            await pilot.press("t")
            await pilot.pause()
            dialog = app.screen
            assert isinstance(dialog, RefusedDialog)
            assert [b.id for b in dialog.query(Button)] == ["close"]
            assert "nothing was sent" in str(dialog.body) and token not in str(dialog.body)
            await pilot.press("enter")
            await pilot.pause()
            assert not isinstance(app.screen, RefusedDialog)
    assert route.call_count == 0


# --- GitHub App installation token (#277) ----------------------------------------------------


def test_github_app_token_goes_to_rate_limit_not_user(tmp_path: Path) -> None:
    # `/user` always returns 403 to an installation token – the result would always be "cannot verify"
    assert liveness.identify(fx.fake_github_app_token()) is _provider("github-app")
    assert liveness.identify(fx.fake_github_token()) is _provider("github")
    repo = _repo_with(tmp_path, fx.fake_github_app_token())
    plan = liveness.prepare(repo, repo.findings[0], Config(), offline=False)
    assert plan.target.url == "https://api.github.com/rate_limit"
    assert "ghs_" in liveness.preview(plan) and "rate limit" in liveness.preview(plan)


@pytest.mark.parametrize(
    ("status", "body", "verdict"),
    [
        (200, _rate_limit_body(5000), Verdict.LIVE),
        (200, _rate_limit_body(1000), Verdict.LIVE),  # GITHUB_TOKEN from Actions
        # GitHub answers 200 even without auth (limit per IP) – that proves nothing
        (200, _rate_limit_body(60), Verdict.UNKNOWN),
        (200, {"resources": {"core": {"limit": "5000"}}}, Verdict.UNKNOWN),
        (200, {"resources": {"core": {"limit": True}}}, Verdict.UNKNOWN),
        (200, {"rate": {"limit": 5000}}, Verdict.UNKNOWN),
        (200, ["x"], Verdict.UNKNOWN),
        (200, "not json", Verdict.UNKNOWN),
        (401, {"message": "Bad credentials"}, Verdict.DEAD),
        (403, {"message": "x"}, Verdict.UNKNOWN),
    ],
)
def test_github_app_rate_limit_verdict(
    tmp_path: Path, status: int, body: object, verdict: Verdict
) -> None:
    token = fx.fake_github_app_token()
    repo = _repo_with(tmp_path, token)
    plan = liveness.prepare(repo, repo.findings[0], Config(), offline=False)
    with respx.mock(assert_all_called=False) as mock:
        user = mock.get("https://api.github.com/user").respond(200, json={"login": ACCOUNT})
        if isinstance(body, str):
            route = mock.get(plan.target.url).respond(status, text=body)
        else:
            route = mock.get(plan.target.url).respond(status, json=body)
        result = asyncio.run(liveness.verify(plan, Config()))
    assert result.verdict is verdict
    assert route.call_count == 1 and user.call_count == 0
    assert route.calls[0].request.headers["authorization"] == f"Bearer {token}"
    assert token not in result.reason


def test_github_app_token_keeps_the_enterprise_refusal(tmp_path: Path) -> None:
    repo = _repo_with(
        tmp_path, fx.fake_github_app_token(), remotes=("https://ghe.example.ts.net/someone/p.git",)
    )
    assert "GitHub Enterprise" in _refused(repo, GHES)
