"""Blind spots of the secret scanner (#163): fixtures, notebooks, HAR, messages, tags, reflog, stash."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from repo_doctor import secrets_scan
from repo_doctor.config import Config, LimitsConfig
from repo_doctor.models import Finding
from repo_doctor.secrets_scan import parse_log_patch, scan_text
from tests import factory as fx
from tests.factory import RepoBuilder
from tests.helpers import run


# ------------------------------------------------------------------ fixtures
@pytest.mark.parametrize(
    "path", ["tests/fixtures/data.txt", "pkg/testdata/x.yml", "a/__snapshots__/b.ambr", "a.snap"]
)
def test_fixtures_keep_unambiguous_formats(path: str) -> None:
    (m,) = scan_text(f"token: {fx.fake_github_token()}", path)
    assert m.rule == "github-token"
    (k,) = scan_text(fx.fake_private_key(), path)
    assert k.rule == "private-key"


@pytest.mark.parametrize(
    "line",
    [
        f'api_key = "{fx.fake_generic_secret()}"',
        f"DATABASE_URL={fx.fake_db_url()}",
        f"auth: {fx.fake_jwt()}",
    ],
)
def test_fixtures_skip_generic_rules(line: str) -> None:
    assert scan_text(line, "tests/fixtures/app.env") == []
    assert scan_text(line, "config/app.env")  # reported outside fixtures


def test_lockfiles_stay_skipped() -> None:
    assert scan_text(f"k={fx.fake_github_token()}", "fixtures/package-lock.json") == []


def test_history_fixture_keeps_token() -> None:
    lines = [
        "\0commit abc 1700000000",
        "diff --git a/x b/x",
        "+++ b/tests/fixtures/x.txt",
        "@@ -0,0 +1,2 @@",
        f'+api_key = "{fx.fake_generic_secret()}"',
        f"+t={fx.fake_github_token()}",
    ]
    assert [m.rule for m in parse_log_patch(lines)] == ["github-token"]


# ------------------------------------------------------------------ notebooky
def _notebook() -> str:
    return json.dumps(
        {
            "cells": [
                {
                    "cell_type": "code",
                    "source": ["import os\n", f'api_key = "{fx.fake_generic_secret()}"\n'],
                    "outputs": [
                        {"output_type": "stream", "text": [f"key {fx.fake_aws_key()}\n"]},
                        {
                            "output_type": "display_data",
                            "data": {
                                "image/png": base64.b64encode(b"\x89PNG" * 50).decode(),
                                "text/plain": [f"<{fx.fake_slack_token()}>"],
                            },
                        },
                    ],
                },
                "nonsense",
            ]
        },
        indent=1,
    )


def test_notebook_cells_and_outputs() -> None:
    found = scan_text(_notebook(), "analysis.ipynb")
    assert sorted(m.rule for m in found) == ["aws-access-key", "generic-secret", "slack-token"]
    assert all(m.line == 0 for m in found)


def test_notebook_broken_json() -> None:
    assert scan_text("{not json", "x.ipynb") == []


def test_notebook_history_line_is_unescaped() -> None:
    line = json.dumps(f'api_key = "{fx.fake_generic_secret()}"\n') + ","
    lines = ["\0commit abc 1", "diff --git a/x b/x", "+++ b/nb.ipynb", "@@ -0,0 +1 @@", "+" + line]
    assert [m.rule for m in parse_log_patch(lines)] == ["generic-secret"]


# ------------------------------------------------------------------ HAR
def _har(auth: str, cookie: str) -> str:
    return json.dumps(
        {
            "log": {
                "entries": [
                    {
                        "request": {
                            "headers": [
                                {"name": "Authorization", "value": auth},
                                {"name": "Accept", "value": fx.fake_generic_secret(40)},
                                {"name": "Cookie", "value": f"theme=dark; sid={cookie}"},
                            ],
                            "cookies": [{"name": "sid", "value": cookie}],
                        },
                        "response": {
                            "headers": [{"name": "Set-Cookie", "value": f"sid={cookie}; Path=/"}]
                        },
                    },
                    "bad",
                ]
            }
        },
        indent=2,
    )


def test_har_headers_and_cookies() -> None:
    token, cookie = fx.fake_generic_secret(31), fx.fake_generic_secret(32)
    found = scan_text(_har("Bearer " + token, cookie), "session.har")
    har = [m for m in found if m.rule == "har-credential"]
    assert len(har) == 2  # token and cookie, each once
    assert {m.fingerprint for m in har} == {
        secrets_scan.fingerprint(token),
        secrets_scan.fingerprint(cookie),
    }
    assert all(token not in m.masked and cookie not in m.masked for m in har)


def test_har_placeholders_are_ignored() -> None:
    assert scan_text(_har("Bearer <token>", "abc"), "x.har") == []
    assert scan_text("{broken", "x.har") == []


def test_har_in_history_split_lines() -> None:
    token = fx.fake_generic_secret(33)
    lines = [
        "\0commit abc 1",
        "diff --git a/x b/x",
        "+++ b/rec.har",
        "@@ -0,0 +1,4 @@",
        '+          "name": "Authorization",',
        f'+          "value": "Bearer {token}"',
        '+          "name": "Accept",',
        f'+          "value": "{fx.fake_generic_secret(34)}"',
    ]
    (m,) = list(parse_log_patch(lines))
    assert m.rule == "har-credential" and m.fingerprint == secrets_scan.fingerprint(token)
    one_line = f'+{{"name": "x-api-key", "value": "{token}"}}'
    lines2 = [*lines[:4], one_line]
    assert [m.rule for m in parse_log_patch(lines2)] == ["har-credential"]


# ------------------------------------------------------------------ history outside branches
def _history(rb: RepoBuilder, *, hosting_only: bool = False) -> list[Finding]:
    found = run("secrets-history", rb.path, hosting_only=hosting_only)
    return [f for f in found if f.check_id == "secrets-history"]


def test_commit_message_and_tag(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("a.txt", "x").commit(f"deploy\n\nused {fx.fake_github_token()}")
    rb.git("tag", "-a", "v1", "-m", f"release {fx.fake_gitlab_token()}")
    rb.git("tag", "light")
    found = {f.data.get("source"): f for f in _history(rb)}
    assert set(found) == {"message", "tag"}
    assert "in the message of commit" in found["message"].message
    assert found["message"].location.commit and found["message"].location.path is None
    assert "v1" in found["tag"].message
    assert found["tag"].location.commit is None


def test_amended_and_dropped_commits(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("a.txt", "x").commit()
    rb.write("cfg.env", f"AWS={fx.fake_aws_key()}\n").commit("wip")
    rb.write("cfg.env", "AWS=\n")
    rb.git("commit", "-q", "-a", "--amend", "-m", "cfg")  # the secret stays in the reflog
    rb.branch("tmp").checkout("tmp")
    rb.write("b.env", f"GH={fx.fake_github_token(9)}\n").commit("tmp")
    rb.checkout("main").git("branch", "-D", "tmp")
    rb.git(
        "reflog", "expire", "--expire=now", "--all"
    )  # the dropped branch is not even in the reflog
    found = _history(rb)
    assert sorted(f.location.path or "" for f in found) == ["b.env", "cfg.env"]
    assert all(f.data["source"] == "unreachable" for f in found)
    assert all("outside branches" in f.message for f in found)


def test_branch_history_wins_over_reflog(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("cfg.env", f"AWS={fx.fake_aws_key()}\n").commit("add")
    rb.write("x.txt", "1").commit()
    rb.git("commit", "-q", "--amend", "-m", "x2")
    (f,) = _history(rb)
    assert "source" not in f.data


def test_stashes_with_untracked(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("app.env", "A=1\n").commit()
    rb.write("app.env", f"AWS={fx.fake_aws_key()}\n")
    rb.git("stash", "push", "-q")
    rb.write("new.env", f"GH={fx.fake_github_token(5)}\n")
    rb.git("stash", "push", "-q", "-u")
    found = _history(rb)
    assert {f.data["source"] for f in found} == {"stash"}
    assert sorted(f.location.path or "" for f in found) == ["app.env", "new.env"]
    assert any("stash@{1}" in f.message for f in found)
    assert all(f.location.commit is None for f in found)


def test_hosting_only_skips_local_state(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("app.env", "A=1\n").commit()
    rb.write("app.env", f"AWS={fx.fake_aws_key()}\n")
    rb.git("stash", "push", "-q")
    assert _history(rb, hosting_only=True) == []
    assert _history(rb)


def test_history_timeout_in_extra_step(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("cfg.env", f"AWS={fx.fake_aws_key()}\n").commit("add")
    from repo_doctor.checks import secrets as mod

    calls = {"n": 0}
    orig = mod.SecretsHistory._remaining

    def remaining(deadline: float) -> float:
        calls["n"] += 1
        if calls["n"] > 1:  # the first log passes, the next step hits the limit
            return orig(0.0)
        return orig(deadline)

    monkeypatch.setattr(mod.SecretsHistory, "_remaining", staticmethod(remaining))
    found = run("secrets-history", rb.path)
    assert sorted(f.check_id for f in found) == ["scan-incomplete", "secrets-history"]


# ------------------------------------------------------------------ archives and large files
def test_archives_and_large_files_are_reported(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    for i in range(7):
        rb.write(f"dist/pkg{i}.zip", b"PK\x03\x04\0\0")
    rb.write("big.txt", "x" * 3000)
    rb.write("packaging/kind.deb", "deb\n")  # a text file with a package extension
    rb.write("img.png", b"\x89PNG\0" * 1000)
    rb.commit()
    found = run("secrets-tree", rb.path, Config(limits=LimitsConfig(max_file_kb=1)))
    by_key = {f.key: f for f in found}
    assert set(by_key) == {"secrets-tree:archives", "secrets-tree:too-large"}
    assert "(7)" in by_key["secrets-tree:archives"].message
    assert "and 2 more" in by_key["secrets-tree:archives"].message
    assert "big.txt" in by_key["secrets-tree:too-large"].message
    assert all(f.check_id == "scan-incomplete" for f in found)


def test_wrapper_jars_do_not_make_scan_incomplete(tmp_path: Path) -> None:
    """A Gradle/Maven wrapper jar (even in a subfolder) is not an "unscanned archive" (#253)."""
    rb = RepoBuilder.create(tmp_path / "r")
    for jar in (
        "gradle/wrapper/gradle-wrapper.jar",
        "src/ads/gradle/wrapper/gradle-wrapper.jar",
        "src/ads/.mvn/wrapper/maven-wrapper.jar",
    ):
        rb.write(jar, b"PK\x03\x04\0\0")
        rb.write(jar.removesuffix(".jar") + ".properties", "distributionUrl=x\n")
    rb.commit()
    assert run("secrets-tree", rb.path) == []
    rb.write("lib/gradle-wrapper.jar", b"PK\x03\x04\0\0").commit()  # mimo gradle/wrapper/
    (f,) = run("secrets-tree", rb.path)
    assert f.key == "secrets-tree:archives" and "lib/gradle-wrapper.jar" in f.message
    assert "src/ads" not in f.message


def test_wrapper_jar_without_properties_makes_scan_incomplete(tmp_path: Path) -> None:
    """A jar with only the name and path of a wrapper, without `*-wrapper.properties` next to it, is reported (#265)."""
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("gradle/wrapper/gradle-wrapper.jar", b"PK\x03\x04\0\0")
    rb.write("svc/.mvn/wrapper/maven-wrapper.jar", b"PK\x03\x04\0\0").commit()
    (f,) = run("secrets-tree", rb.path)
    assert f.key == "secrets-tree:archives" and "(2)" in f.message


def test_large_notebook_still_scanned(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("nb.ipynb", _notebook() + " " * 2000).commit()
    found = run("secrets-tree", rb.path, Config(limits=LimitsConfig(max_file_kb=1)))
    assert {f.check_id for f in found} == {"secrets-tree"}


def test_gitleaks_mode_adds_notebooks_and_har(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("nb.ipynb", _notebook()).write(
        "s.har", _har("Bearer " + fx.fake_generic_secret(3), "x")
    )
    rb.write("a.zip", b"PK\0").commit()
    monkeypatch.setattr("repo_doctor.checks.secrets.gitleaks_available", lambda: True)
    monkeypatch.setattr("repo_doctor.checks.secrets.run_gitleaks", lambda *a, **k: [])
    found = run("secrets-tree", rb.path)
    rules = sorted(f.data.get("rule", f.check_id) for f in found)
    assert rules == [
        "aws-access-key",
        "generic-secret",
        "har-credential",
        "scan-incomplete",
        "slack-token",
    ]


def test_gitleaks_mode_history_still_scans_local_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("app.env", "A=1\n").commit(f"msg {fx.fake_github_token()}")
    rb.write("app.env", f"AWS={fx.fake_aws_key()}\n")
    rb.git("stash", "push", "-q")
    monkeypatch.setattr("repo_doctor.checks.secrets.gitleaks_available", lambda: True)
    monkeypatch.setattr("repo_doctor.checks.secrets.run_gitleaks", lambda *a, **k: [])
    found = _history(rb)
    assert sorted(f.data["source"] for f in found) == ["message", "stash"]


def test_broken_notebook_and_har_fall_back_to_raw_lines() -> None:
    from tests.factory import fake_github_token

    token = fake_github_token()
    deep = "[" * 100_000 + "]" * 100_000
    assert secrets_scan.scan_har(deep, "x.har") == []
    assert list(secrets_scan.notebook_text(deep)) == []
    har = json.dumps({"log": {"entries": [{"request": {"headers": "x", "cookies": {"a": 1}}}]}})
    assert secrets_scan.scan_har(har, "x.har") == []
    # invalid notebook JSON – the secret is still found in the raw lines
    broken = '{"cells": [ {"source": ["t = \\"' + token + '\\""]'
    assert any(m.rule == "github-token" for m in secrets_scan.scan_text(broken, "n.ipynb"))


def test_gitleaks_results_respect_repo_doctor_allow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fake_exec(cmd: list[str], timeout: float, env: dict[str, str] | None = None) -> None:
        report = Path(cmd[cmd.index("--report-path") + 1])
        items = [
            {
                "RuleID": "generic-api-key",
                "Secret": "v" * 20,
                "File": "a.py",
                "StartLine": 1,
                "Line": "KEY = 'value'  # repo-doctor:allow",
            },
            {
                "RuleID": "generic-api-key",
                "Secret": "w" * 20,
                "File": "a.py",
                "StartLine": 2,
                "Line": "OTHER = 'value'",
            },
        ]
        report.write_text(json.dumps(items), "utf-8")

    monkeypatch.setattr(secrets_scan, "_exec", fake_exec)
    found = secrets_scan.run_gitleaks(tmp_path, history=False, timeout=5)
    assert [m.line for m in found] == [2]


def test_gitleaks_allow_marker_read_from_file_without_line_field(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "b.py").write_text("KEY = 'value'  # repo-doctor:allow\n", "utf-8")

    def fake_exec(cmd: list[str], timeout: float, env: dict[str, str] | None = None) -> None:
        report = Path(cmd[cmd.index("--report-path") + 1])
        item = {"RuleID": "generic-api-key", "Secret": "v" * 20, "File": "b.py", "StartLine": 1}
        report.write_text(json.dumps([item]), "utf-8")

    monkeypatch.setattr(secrets_scan, "_exec", fake_exec)
    assert secrets_scan.run_gitleaks(tmp_path, history=False, timeout=5) == []
