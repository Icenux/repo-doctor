"""Gaps in secret and personal data detection found by an independent review (#266)."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest

from repo_doctor import secrets_scan
from repo_doctor.checks import personal
from repo_doctor.config import Config, LimitsConfig
from repo_doctor.masking import redact_url_credentials
from repo_doctor.models import Finding
from repo_doctor.secrets_scan import is_obvious_fake, notebook_text, scan_text
from tests import factory as fx
from tests.factory import RepoBuilder
from tests.helpers import run
from tests.timing import cpu_budget

H = "/" + "home"


# ------------------------------------------------------------------ gitleaks
def _gl_item(rule: str, secret: str, file: str, line: int, commit: str = "") -> dict[str, Any]:
    """A report item in the gitleaks 8.30 format (`--report-format json`) as it really
    prints it: no `Line` field; `File` is relative to the repo without `--no-git`, absolute with it."""
    return {
        "RuleID": rule,
        "Description": "x",
        "StartLine": line,
        "EndLine": line,
        "StartColumn": 1,
        "EndColumn": 1 + len(secret),
        "Match": secret,
        "Secret": secret,
        "File": file,
        "SymlinkFile": "",
        "Commit": commit,
        "Entropy": 4.5,
        "Author": "User" if commit else "",
        "Email": "user@user.abc" if commit else "",
        "Date": "2026-01-02T03:04:05Z" if commit else "",
        "Message": "msg" if commit else "",
        "Tags": [],
        "Fingerprint": f"{commit}:{file}:{rule}:{line}" if commit else f"{file}:{rule}:{line}",
    }


def _fake_gitleaks(monkeypatch: pytest.MonkeyPatch, report: list[dict[str, Any]]) -> None:
    monkeypatch.setattr(secrets_scan, "gitleaks_available", lambda: True)
    monkeypatch.setattr("repo_doctor.checks.secrets.gitleaks_available", lambda: True)

    def fake_exec(cmd: list[str], timeout: float, env: dict[str, str] | None = None) -> None:
        Path(cmd[cmd.index("--report-path") + 1]).write_text(json.dumps(report), "utf-8")

    monkeypatch.setattr(secrets_scan, "_exec", fake_exec)


def _shape(findings: list[Finding]) -> set[tuple[Any, ...]]:
    return {
        (f.check_id, f.kind, f.location.path, f.location.line, f.snippet, f.key) for f in findings
    }


def _vendor_repo(tmp_path: Path) -> tuple[RepoBuilder, dict[str, str]]:
    values = {
        "discord": fx.fake_discord_token(),
        "webhook": fx.fake_discord_webhook(),
        "mailgun": fx.fake_mailgun_key(),
        "pypi": fx.fake_pypi_token(),
        "tailscale": fx.fake_tailscale_key(),
        "telegram": fx.fake_telegram_token(),
        "xapp": fx.fake_slack_app_token(),
        "xoxp": fx.fake_slack_user_token(),
        "azure": fx.fake_azure_bare_key(),
        "hf": fx.fake_hf_token(),
    }
    lines = [
        f'discord_token = "{values["discord"]}"',
        f'hook = "{values["webhook"]}"',
        f'mailgun = "{values["mailgun"]}"',
        f'pypi = "{values["pypi"]}"',
        f'ts = "{values["tailscale"]}"',
        f'tg = "{values["telegram"]}"',
        f'slack = "{values["xapp"]}"',
        f'slack2 = "{values["xoxp"]}"',
        f'azure_storage_key = "{values["azure"]}"',
        f'conn = "{fx.fake_azure_storage_key()}"',
        f'hf = "{values["hf"]}"',
    ]
    npmrc = fx._rand(fx.ALNUM, 30, 4)
    docker = fx.fake_docker_auth()
    values["npmrc"] = npmrc
    values["docker"] = json.loads(docker)["auths"]["registry.example.invalid"]["auth"]
    values["conn"] = fx.fake_azure_storage_key().split("Account" + "Key=")[1]
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("app.py", "\n".join(lines) + "\n")
    rb.write("sa.json", fx.fake_gcp_service_account() + "\n")
    rb.write(".npmrc", f"//registry.npmjs.org/:_authToken={npmrc}\n")
    rb.write(".docker/config.json", docker + "\n").commit()
    return rb, values


def _vendor_report(rb: RepoBuilder, v: dict[str, str]) -> list[dict[str, Any]]:
    """What real gitleaks 8.30 finds in such a repo (found by running it): it does not know
    the new vendors and labels `.npmrc`, Docker and Azure with the generic `generic-api-key`."""
    root = str(rb.path) + "/"
    return [
        _gl_item("generic-api-key", v["docker"], root + ".docker/config.json", 1),
        _gl_item("generic-api-key", v["npmrc"], root + ".npmrc", 1),
        _gl_item("mailgun-private-api-token", v["mailgun"], root + "app.py", 3),
        _gl_item("generic-api-key", v["discord"], root + "app.py", 1),
        _gl_item("generic-api-key", v["azure"], root + "app.py", 9),
        _gl_item("generic-api-key", v["conn"], root + "app.py", 10),
        _gl_item("slack-user-token", v["xoxp"], root + "app.py", 8),
        _gl_item("huggingface-access-token", v["hf"], root + "app.py", 11),
    ]


def test_builtin_rules_apply_with_gitleaks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rb, values = _vendor_repo(tmp_path)
    builtin = run("secrets-tree", rb.path)
    kinds = {f.kind for f in builtin}
    assert {
        "Discord bot token",
        "Discord webhook",
        "Mailgun API key",
        "PyPI token",
        "Tailscale key",
        "Telegram bot token",
        "Slack token",
        "Google Cloud service account key",
        "Credential in .npmrc",
        "Docker registry credentials",
        "Azure key (storage / connection string)",
        "Hugging Face token",
    } <= kinds
    assert "Generic secret" not in kinds
    assert len(builtin) == 14
    _fake_gitleaks(monkeypatch, _vendor_report(rb, values))
    with_gitleaks = run("secrets-tree", rb.path)
    assert _shape(with_gitleaks) == _shape(builtin)


def test_gitleaks_adds_its_own_rules(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    token = fx.fake_github_token()
    other = fx._rand(fx.ALNUM, 38, 77)
    rb.write("a.py", f't = "{token}"\nshop = "{other}"\n').commit()
    root = str(rb.path) + "/"
    _fake_gitleaks(
        monkeypatch,
        [
            _gl_item("github-pat", token, root + "a.py", 1),
            _gl_item("shopify-access-token", other, root + "a.py", 2),  # a rule only gitleaks has
            _gl_item(
                "stripe-access-token", other[:30], root + "a.py", 1
            ),  # another format, same line
        ],
    )
    found = run("secrets-tree", rb.path)
    assert sorted(f.data["rule"] for f in found) == [
        "github-token",
        "shopify-access-token",
        "stripe-access-token",
    ]


def test_gitleaks_generic_in_fixtures_like_builtin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    generic, jwt, token = fx.fake_generic_secret(), fx.fake_jwt(), fx.fake_github_token()
    rb.write(
        "tests/fixtures/app.py", f'api_key = "{generic}"\nauth = "{jwt}"\nt = "{token}"\n'
    ).commit()
    builtin = run("secrets-tree", rb.path)
    assert [f.data["rule"] for f in builtin] == ["github-token"]
    root = str(rb.path) + "/tests/fixtures/app.py"
    _fake_gitleaks(
        monkeypatch,
        [
            _gl_item("generic-api-key", generic, root, 1),
            _gl_item("jwt", jwt, root, 2),
            _gl_item("github-pat", token, root, 3),
        ],
    )
    assert _shape(run("secrets-tree", rb.path)) == _shape(builtin)


def test_gitleaks_history_honours_allow_on_committed_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    allowed, leaked = fx.fake_github_token(41), fx.fake_github_token(42)
    rb.write("b.py", f't = "{allowed}"  # repo-doctor:allow\nk = "{leaked}"\n').commit()
    sha = rb.head()
    rb.write("b.py", "x = 1\n").commit()  # the line is no longer in the working tree
    report = [
        _gl_item("github-pat", allowed, "b.py", 1, sha),
        _gl_item("github-pat", leaked, "b.py", 2, sha),
    ]
    _fake_gitleaks(monkeypatch, report)
    found = secrets_scan.run_gitleaks(rb.path, history=True, timeout=10)
    assert [(m.line, m.commit) for m in found] == [(2, sha)]
    history = [f for f in run("secrets-history", rb.path) if f.check_id == "secrets-history"]
    assert [f.location.line for f in history] == [2]


def test_gitleaks_history_keeps_finding_when_line_unreadable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("a.txt", "x\n").commit()
    token = fx.fake_github_token(43)
    _fake_gitleaks(monkeypatch, [_gl_item("github-pat", token, "gone.py", 3, "0" * 40)])
    (m,) = secrets_scan.run_gitleaks(rb.path, history=True, timeout=10)
    assert m.line == 3  # the marker cannot be checked → the finding stays


def test_gitleaks_history_parity_with_builtin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    pypi, npmrc = fx.fake_pypi_token(), fx._rand(fx.ALNUM, 30, 4)
    rb.write("a.py", f'pypi = "{pypi}"\n')
    rb.write(".npmrc", f"//r/:_authToken={npmrc}\n").commit()
    sha = rb.head()
    rb.remove("a.py").remove(".npmrc").commit()

    def history() -> set[tuple[Any, ...]]:
        found = [f for f in run("secrets-history", rb.path) if f.check_id == "secrets-history"]
        return _shape(found)

    builtin = history()
    assert {k[1] for k in builtin} == {"PyPI token", "Credential in .npmrc"}
    _fake_gitleaks(monkeypatch, [_gl_item("generic-api-key", npmrc, ".npmrc", 1, sha)])
    assert history() == builtin


# ------------------------------------------------------------------ obvious fakes
@pytest.mark.parametrize(
    "value",
    [
        "ts" + "key-auth-" + "x" * 12 + "-" + "x" * 32,
        "123456789:A" + "A" + "x" * 33,
        "h" + "f_" + ("YOURTOKENHERE" * 3)[:35],
        "x" + "oxb-" + "x" * 30,
    ],
)
def test_obvious_fakes_of_vendor_rules(value: str) -> None:
    assert is_obvious_fake(value)
    assert scan_text(f'token = "{value}"\n', "src/app.py") == []


@pytest.mark.parametrize(
    "value",
    [
        fx.fake_tailscale_key(),
        fx.fake_telegram_token(),
        fx.fake_hf_token(),
        fx.fake_github_token(),
        "hunter2hunter2hunter2",  # a human password may be periodic
    ],
)
def test_real_looking_values_are_not_fakes(value: str) -> None:
    assert not is_obvious_fake(value)


# ------------------------------------------------------------------ Azure
def test_bare_azure_storage_key_without_gitleaks() -> None:
    key = fx.fake_azure_bare_key()
    (m,) = scan_text(f"azure_storage_key = '{key}'\n", "src/settings.py")
    assert m.rule == "azure-storage-key" and key not in m.masked
    (e,) = scan_text(f"AZURE_STORAGE_KEY={key}\n", "deploy/.env")
    assert e.rule == "azure-storage-key"


def test_long_base64_without_azure_context_is_not_a_key() -> None:
    assert scan_text(f"digest = '{fx.fake_azure_bare_key()}'\n", "src/hashes.py") == []
    assert scan_text(f"azure_key = '{fx.fake_azure_bare_key()[:-3]}'\n", "src/a.py") == []


def test_azure_rule_is_linear() -> None:
    line = "azure storage " + "A" * 3900
    start = time.process_time()
    for _ in range(20):
        scan_text(line + "\n", "x.py")
    assert time.process_time() - start < cpu_budget(2.0)


# ------------------------------------------------------------------ notebooks
def test_notebook_finds_every_secret_in_outputs() -> None:
    tokens = [fx.fake_github_token(50 + i) for i in range(4)]
    nb = {
        "cells": [
            {
                "cell_type": "code",
                "source": [f't0 = "{tokens[0]}"'],  # no `\n` at the end
                "outputs": [
                    {"output_type": "stream", "text": [f"t1 {tokens[1]}"]},
                    {"output_type": "error", "traceback": [f"t2 {tokens[2]}", "more"]},
                    {"output_type": "execute_result", "data": {"text/plain": [f"'{tokens[3]}'"]}},
                ],
            }
        ]
    }
    text = json.dumps(nb)
    assert len(list(notebook_text(text))) == 5
    found = {m.fingerprint for m in secrets_scan.scan_notebook(text, "nb.ipynb")}
    assert found == {secrets_scan.fingerprint(t) for t in tokens}


# ------------------------------------------------------------------ binaries
def test_binary_outside_archives_is_scanned(tmp_path: Path) -> None:
    token = fx.fake_github_token(60)
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("bin/tool.exe", b"MZ\0\0\x90" + b"\0" * 64 + f"auth={token}".encode() + b"\0\x01")
    rb.write("blob.bin", b"\0\x01\x02" * 100).commit()
    (f,) = run("secrets-tree", rb.path)
    assert f.data["rule"] == "github-token" and f.location.path == "bin/tool.exe"
    assert token not in (f.snippet or "") and token not in f.message


def test_large_binary_is_reported_as_unscanned(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("data/blob.bin", b"\0" + b"\x01" * 3000)
    rb.write("img/big.png", b"\x89PNG\0" + b"\x01" * 3000).commit()
    cfg = Config(limits=LimitsConfig(max_file_kb=1))
    (f,) = run("secrets-tree", rb.path, cfg)
    assert f.check_id == "scan-incomplete" and "data/blob.bin" in f.message
    assert "big.png" not in f.message


def test_binary_long_run_split_with_overlap() -> None:
    token = fx.fake_github_token(61)
    for offset in (0, 690, 700, 999, 1500):
        data = b"\0" + b"a " * (offset // 2) + token.encode() + b" b" * 2000 + b"\0"
        assert [m.rule for m in secrets_scan.scan_binary(data, "x.bin")] == ["github-token"], offset


def test_binary_strings_are_linear() -> None:
    data = (b"A" * 5000 + b"\0") * 200
    start = time.process_time()
    secrets_scan.scan_binary(data, "x.bin")
    assert time.process_time() - start < cpu_budget(3.0)


# ------------------------------------------------------------------ stash and unreachable
def _history(rb: RepoBuilder) -> list[Finding]:
    return [f for f in run("secrets-history", rb.path) if f.check_id == "secrets-history"]


def test_stash_with_expired_reflog_is_scanned(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("app.env", "A=1\n").commit()
    rb.write("app.env", f"AWS={fx.fake_aws_key()}\n")
    rb.git("stash", "push", "-q")
    rb.git("reflog", "expire", "--expire=now", "--all")
    assert rb.git("reflog", "show", "refs/stash").strip() == ""
    (f,) = _history(rb)
    assert f.data["source"] == "stash" and f.location.path == "app.env"


def test_dropped_stash_is_scanned_as_unreachable(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("app.env", "A=1\n").commit()
    rb.write("app.env", f"AWS={fx.fake_aws_key()}\n")
    rb.git("stash", "push", "-q")
    rb.git("stash", "drop", "-q")
    (f,) = _history(rb)
    assert f.data["source"] == "unreachable"


def test_message_of_unreachable_commit_is_scanned(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("a.txt", "x").commit()
    rb.write("a.txt", "y").commit(f"oops {fx.fake_github_token(70)}")
    rb.git("reset", "-q", "--hard", "HEAD~1")
    rb.git("reflog", "expire", "--expire=now", "--all")
    (f,) = _history(rb)
    assert f.data["source"] == "message" and f.location.commit


def test_unreachable_message_scanned_with_gitleaks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("a.txt", "x").commit()
    rb.write("a.txt", "y").commit(f"oops {fx.fake_github_token(71)}")
    rb.git("reset", "-q", "--hard", "HEAD~1")
    rb.git("reflog", "expire", "--expire=now", "--all")
    _fake_gitleaks(monkeypatch, [])
    assert [f.data["source"] for f in _history(rb)] == ["message"]


# ------------------------------------------------------------------ URL masking
@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://u:pa/ss@host/x", "https://…@host/x"),
        ("https://u:p@ss@host", "https://…@host"),
        ("https://tok@host/r.git", "https://…@host/r.git"),
        ("push to https://u:pa/ss@host now", "push to https://…@host now"),
        ("https://host/r?next=https://u:pw@h2", "https://host/r?next=https://…@h2"),
        (
            "https://registry.example.invalid/@scope/pkg",
            "https://registry.example.invalid/@scope/pkg",
        ),
        ("https://host/path", "https://host/path"),
    ],
)
def test_url_credentials_with_slash_are_masked(url: str, expected: str) -> None:
    assert redact_url_credentials(url) == expected


@pytest.mark.parametrize(
    "prefix", ["1.", "-", "x=1.", "http.", "url.", "a+", "(", '"', "9", "_"], ids=repr
)
def test_url_credentials_masked_after_any_prefix(prefix: str) -> None:
    password = "pw" + "12"
    out = redact_url_credentials(f"{prefix}https://u:{password}@h/p")
    assert password not in out
    assert out.endswith("@h/p")


def test_url_credentials_masked_with_any_scheme() -> None:
    password = "pw" + "12"
    for scheme in ("x" * 40, "a.b+c-d" * 9, "git+ssh", "9p"):
        out = redact_url_credentials(f"{scheme}://u:{password}@h/p")
        assert password not in out, scheme


def test_url_masking_is_linear() -> None:
    for text in (
        "a://" * 50_000 + "@",
        "https://" + "x/" * 100_000 + "@h",
        "a" * 200_000 + "://",
        "a." * 100_000 + "://",
        "a-1+" * 60_000 + "@",
    ):
        start = time.process_time()
        redact_url_credentials(text)
        assert time.process_time() - start < cpu_budget(1.0)


# ------------------------------------------------------------------ personal data
def _terms(*terms: str) -> Config:
    return Config(my_terms=list(terms))


def test_non_ascii_term_in_other_case_found_in_history(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("a.txt", "Author: ØYSTEIN ÅSEN\n").commit()
    rb.remove("a.txt").commit()
    found = run("personal-data", rb.path, config=_terms("øystein"), visibility="private")
    assert [f.key for f in found] == ["term-history:0:a.txt"]


def test_non_ascii_ere_has_both_cases() -> None:
    assert personal._ere_term("Søå") == "S(Ø|ø)(Å|å)"
    assert personal._ere_term("a.b") == "a\\.b"


def test_home_paths_of_users_with_same_initial_are_separate(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("run.sh", f"cd {H}/sam/app\ncd {H}/sara/app\ncd {H}/sam/x\n").commit()
    found = run("personal-data", rb.path, visibility="private")
    assert sorted(f.key for f in found) == ["home:s***#2:run.sh", "home:s***:run.sh"]
    assert [f.location.line for f in sorted(found, key=lambda f: f.location.line or 0)] == [1, 2]
    for f in found:
        assert "sam" not in f.message and "sara" not in f.message


def test_own_home_in_history_has_clear_message(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOME", f"{H}/sam")
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("run.sh", f"cd {H}/sam/app\n").commit()
    rb.remove("run.sh").commit()
    (f,) = run("personal-data", rb.path, visibility="private")
    assert f.key == "term-history:home:run.sh"
    assert "your home folder" in f.message and "/***" not in f.message
    assert "sam" not in f.message


def test_own_home_in_tree_not_reported_again_from_history(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOME", f"{H}/sam")
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("run.sh", f"cd {H}/sam/app\n").commit()
    assert [f.key for f in run("personal-data", rb.path, visibility="private")] == [
        "home:s***:run.sh"
    ]


def test_unknown_gitleaks_rule_on_builtin_line_is_kept() -> None:
    """An unknown gitleaks rule on a line with a built-in finding may be another secret."""
    from repo_doctor.secrets_scan import SecretMatch, merge_gitleaks

    def match(rule: str, fingerprint: str) -> SecretMatch:
        return SecretMatch(rule, "kind", "x…", fingerprint, "conf.txt", 3)

    builtin = [match("github-token", "fp-1")]
    extra = [
        match("some-vendor-rule-gitleaks-knows", "fp-2"),  # unknown rule: kept
        match("generic-api-key", "fp-3"),  # generic on the same line: dropped
        match("whatever", "fp-1"),  # the same secret: dropped
    ]
    kept = merge_gitleaks(builtin, extra)
    assert [m.fingerprint for m in kept] == ["fp-2"]
