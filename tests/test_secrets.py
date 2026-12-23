from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from repo_doctor import secrets_scan
from repo_doctor.checks import SkipCheck, get_check
from repo_doctor.checks.secrets import is_sensitive_file
from repo_doctor.config import Config, ConfigError, LimitsConfig, RootConfig, load_repo_overrides
from repo_doctor.forges.urls import SshConfig
from repo_doctor.gitwrap import Git, GitTimeout
from repo_doctor.models import Confidence, Severity
from repo_doctor.reports import html, jsonreport, markdown
from repo_doctor.scanner import Scanner, ScanOptions
from repo_doctor.secrets_scan import entropy, is_excluded_path, parse_log_patch, scan_text
from tests import factory as fx
from tests.factory import RepoBuilder
from tests.helpers import ctx, run
from tests.sample import NOW

ALL_FAKES = {
    "aws-access-key": lambda: f"key = {fx.fake_aws_key()}",
    "github-token": lambda: f"GH={fx.fake_github_token()}",
    "gitlab-token": lambda: f"t: {fx.fake_gitlab_token()}",
    "slack-token": lambda: f"slack {fx.fake_slack_token()}",
    "openai-key": lambda: f"OPENAI_API_KEY={fx.fake_openai_key()}",
    "anthropic-key": lambda: f"ANTHROPIC_API_KEY={fx.fake_anthropic_key()}",
    "private-key": lambda: fx.fake_private_key().splitlines()[0],
    "jwt": lambda: f"auth: {fx.fake_jwt()}",
    "connection-string": lambda: f"DATABASE_URL={fx.fake_db_url()}",
    "generic-secret": lambda: f'api_key = "{fx.fake_generic_secret()}"',
    "stripe-key": lambda: f"STRIPE={fx.fake_stripe_key()}",
    "google-api-key": lambda: f"maps: {fx.fake_google_api_key()}",
    "gcp-service-account": fx.fake_gcp_service_account,
    "azure-storage-key": lambda: f"AZURE={fx.fake_azure_storage_key()}",
    "digitalocean-token": lambda: f"DO={fx.fake_digitalocean_token()}",
    "npm-token": lambda: f"NPM={fx.fake_npm_token()}",
    "pypi-token": lambda: f"password = {fx.fake_pypi_token()}",
    "discord-webhook": lambda: f"hook: {fx.fake_discord_webhook()}",
    "discord-token": lambda: f"DISCORD_BOT={fx.fake_discord_token()}",
    "telegram-bot-token": lambda: f"BOT={fx.fake_telegram_token()}",
    "sendgrid-key": lambda: f"MAIL={fx.fake_sendgrid_key()}",
    "twilio-key": lambda: f"TW={fx.fake_twilio_key()}",
    "mailgun-key": lambda: f"MG={fx.fake_mailgun_key()}",
    "tailscale-key": lambda: f"TS={fx.fake_tailscale_key()}",
    "huggingface-token": lambda: f"HF={fx.fake_hf_token()}",
    "age-secret-key": fx.fake_age_key,
}
# Rules limited to specific files: (line, path)
PATH_FAKES = {
    "npmrc-auth": (
        lambda: "//registry.npmjs.org/:_auth" + "Token=" + fx.fake_generic_secret(),
        ".npmrc",
    ),
    "docker-auth": (fx.fake_docker_auth, ".docker/config.json"),
}


@pytest.mark.parametrize("rule", sorted(ALL_FAKES))
def test_rules_detect_and_mask(rule: str) -> None:
    line = ALL_FAKES[rule]()
    (m,) = scan_text(line, "config/app.env")
    assert m.rule == rule
    assert "…(" in m.masked
    # no part of the secret longer than 4 characters shows up in the masked form
    assert len(m.masked.split("…")[0]) <= 4


def test_slack_app_token_is_slack_rule() -> None:
    (m,) = scan_text(f"SLACK_APP={fx.fake_slack_app_token()}", "app.env")
    assert m.rule == "slack-token"


@pytest.mark.parametrize("rule", sorted(PATH_FAKES))
def test_path_rules_only_in_their_files(rule: str) -> None:
    make, path = PATH_FAKES[rule]
    line = make()
    (m,) = scan_text(line, path)
    assert m.rule == rule
    assert len(m.masked.split("…")[0]) <= 4
    assert [x.rule for x in scan_text(line, "src/app.py")] != [rule]


def test_public_dev_keys_are_not_findings(monkeypatch: pytest.MonkeyPatch) -> None:
    import hashlib

    line = f"AZURE={fx.fake_azure_storage_key()}"
    key = line.split("Key=", 1)[1]
    assert scan_text(line, "app.env")
    digest = hashlib.sha256(key.encode()).hexdigest()
    monkeypatch.setattr(secrets_scan, "PUBLIC_DEV_KEYS", frozenset({digest}))
    assert scan_text(line, "app.env") == []


@pytest.mark.parametrize(
    "line,path",
    [
        # context-only rules report nothing without the keyword on the line
        ("token = " + "M" + "a" * 0 + fx.fake_discord_token()[1:], "app.py"),
        # npmrc with an environment variable
        ("//registry.npmjs.org/:_auth" + "Token=${NPM_TOKEN}", ".npmrc"),
        # auth in JSON that is not base64 of user:password
        ('{"au' + 'th": "' + fx.fake_generic_secret() + '"}', "config.json"),
        # the Azure development emulator has a placeholder value
        ("Account" + "Key=" + "x" * 86 + "==", "app.env"),
        # an obviously made-up value with a new prefix
        ("HF=" + "h" + "f_" + "abcdefghijklmnopqrstuvwxyzABCDEFGH", "app.env"),
        ("DO=" + "do" + "p_v1_" + "0123456789abcdef" * 4, "app.env"),
    ],
)
def test_new_rules_negatives(line: str, path: str) -> None:
    assert scan_text(line, path) == []


@pytest.mark.parametrize(
    "line",
    [
        "key = AKIAIOSFODNN7EXAMPLE",
        'password = "changeme-please-now"',
        'token = "${GITHUB_TOKEN_FROM_ENV}"',
        'password = "aaaaaaaaaaaaaaaa"',
        "postgres://user:${DB_PASS}@host/db",
        'api_key = "short"',
        f"x = {fx.fake_aws_key()}  # gitleaks:allow",
        'secret = "os.environ.get(KEY_NAME)"',
    ],
)
def test_negatives(line: str) -> None:
    assert scan_text(line, "app.py") == []


SEQ_DIGITS = "".join(str(i) for i in range(10))
SEQ_UP = "abcdefghijklmnopqrstuvwxyz"
SEQ_DOWN = SEQ_UP[::-1]
SEQ_MIXED = "".join(c.upper() if i % 2 == 0 else c for i, c in enumerate(SEQ_UP))  # AbCdEf…


@pytest.mark.parametrize(
    "value",
    [
        "sk_" + "live_" + SEQ_MIXED[:18],  # Stripe: the prefix must not dilute the sequence
        "AI" + "zaSyA-" + SEQ_DIGITS + SEQ_UP[:21],
        "gl" + "pat-" + SEQ_MIXED[:20],
        "abcdef123456",
        "9f8e7d6c5b4a",  # two interleaved sequences (9876… and fedc…)
        "0a1b2c3d4e5f",
        "z" * 10,
        "abc...xyz",
    ],
)
def test_is_obvious_fake_recognizes_made_up_values(value: str) -> None:
    assert secrets_scan.is_obvious_fake(value)


@pytest.mark.parametrize(
    "value",
    [
        "Company123456",  # a real weak password with a sequence at the end
        "hunter2secret",
        "wrong-key-that-does-not-match",
        "a3F9kQ2xZ7mP4wL8",
        "sk_" + "live_" + "q8W3e7R2t5Y9u1I4o6P0",
        fx.fake_github_token(),
        fx.fake_generic_secret(),
    ],
)
def test_is_obvious_fake_keeps_real_looking_values(value: str) -> None:
    assert not secrets_scan.is_obvious_fake(value)


@pytest.mark.parametrize(
    "line",
    [
        'api_key = "123..."',
        'api_key = "abc..."',
        'api_key = "zxyx..."',
        "OPENAI_API_KEY=" + "sk-" + "abc...xyz",
        'api_key = "' + SEQ_DIGITS + SEQ_UP[:16] + '"',
        'token: "' + SEQ_UP + '"',
        'secret = "' + SEQ_DOWN + '"',
        'api_key = "' + "sk" + "-" + SEQ_UP + SEQ_DIGITS + '"',
        "key = " + "AK" + "IA" + SEQ_DIGITS + "ABCDEF",
        "GH=" + "gh" + "p_" + SEQ_DIGITS * 4,
        'token = "' + "zxyx" * 6 + '"',
        "export API_KEY=" + SEQ_DIGITS * 2,
        # a fixed prefix (sk-ant-api03-, glpat-, xoxb-…) must not dilute the sequence in the value body (#90)
        "ANTHROPIC_API_KEY=" + "sk-" + "ant-" + "api03-" + SEQ_MIXED + SEQ_DIGITS[:6],
        "OPENAI_API_KEY=" + "sk-" + "proj-" + SEQ_MIXED + "01",
        "t: " + "gl" + "pat-" + SEQ_MIXED[:20],
        "slack " + "xo" + "xb-" + SEQ_DIGITS + "-" + SEQ_UP[:10],
    ],
)
def test_obviously_fake_values_are_not_findings(line: str) -> None:
    assert scan_text(line, "docs/config.yml") == []


def test_fake_filter_keeps_realistic_values() -> None:
    # random values from the factory must not look like sequences
    for rule in ("aws-access-key", "github-token", "openai-key", "generic-secret"):
        assert scan_text(ALL_FAKES[rule](), "config/app.env"), rule


@pytest.mark.parametrize(
    "line",
    [
        'password = "' + "Qwerty" + "123456" + '"',
        'password = "' + "Company" + "123456" + '"',
        'api_key = "' + "Company" + "123456789" + '"',
        "DATABASE_URL=postgres://app:" + "Company" + "123456" + "@db/app",
        "DATABASE_URL=postgres://app:" + "Qwerty" + "123456" + "@db/app",
        'secret_key = "some-long-text-with-' + "abc...xyz" + '-inside"',
        # the prefix is stripped only from keys with a fixed vendor prefix, not from generic passwords (#90)
        'password = "' + "Company" + "_123456" + '"',
        'api_key = "' + "Prod" + "-" + SEQ_UP[:12] + '"',
        "DATABASE_URL=postgres://app:" + "Company" + "_123456" + "@db/app",
    ],
)
def test_partial_sequences_are_still_findings(line: str) -> None:
    assert scan_text(line, "config/app.env"), line


def test_sequence_share_and_periodic() -> None:
    assert secrets_scan._sequence_share(SEQ_DIGITS) == 1.0
    assert secrets_scan._sequence_share("QPONMLk") == 1.0
    assert secrets_scan._sequence_share("9QPONMLK") == pytest.approx(7 / 8)
    assert secrets_scan._sequence_share("12345") == 0.0  # five characters are not a sequence yet
    assert secrets_scan._sequence_share("abc123def456") == 0.0
    assert secrets_scan._sequence_share("Company123456") < secrets_scan.SEQUENCE_SHARE
    assert secrets_scan._sequence_share("9a" * 10) == 0.0
    assert secrets_scan._is_periodic("zxyx" * 3)
    assert secrets_scan._is_periodic("ab" * 5 + "a")
    assert not secrets_scan._is_periodic("abcde")
    assert not secrets_scan._is_periodic("k3Jd9sLq2Xv8")


def test_excluded_paths() -> None:
    assert is_excluded_path("package-lock.json")
    assert is_excluded_path("tests/fixtures/keys.txt")
    assert is_excluded_path("a/__snapshots__/x.ambr") is True
    assert not is_excluded_path("src/config.py")
    assert scan_text(f"k={fx.fake_aws_key()}", "yarn.lock") == []
    assert scan_text("x" * 5000 + fx.fake_aws_key(), "a.js") == []


def test_entropy() -> None:
    assert entropy("") == 0
    assert entropy("aaaa") == 0
    assert entropy(fx.fake_generic_secret()) > 4


def test_parse_log_patch() -> None:
    key = fx.fake_aws_key()
    lines = [
        "\0commit abcdef1234567 1700000000",
        "diff --git a/x b/x",
        "--- /dev/null",
        "+++ b/config/prod.env",
        "@@ -0,0 +1,4 @@",
        "+A=1",
        "+B=2",
        "+C=3",
        f"+AWS={key}",
        "\0commit 999 1600000000",
        "+++ /dev/null",
        f"+AWS={key}",
        "+++ b/package-lock.json",
        f"+{key}",
    ]
    (m,) = list(parse_log_patch(lines))
    assert m.commit == "abcdef1234567"
    assert m.line == 4
    assert m.path == "config/prod.env"
    assert m.commit_ts == 1_700_000_000


def test_secrets_tree_and_history(tmp_path: Path) -> None:
    key = fx.fake_aws_key()
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("config/prod.env", f"A=1\nB=2\nC=3\nAWS_ACCESS_KEY_ID={key}\n").commit("add")
    rb.remove("config/prod.env").write("README.md", "x").commit("rm")
    rb.write("app.py", f'token = "{fx.fake_github_token()}"\n')  # untracked, not ignored
    tree = run("secrets-tree", rb.path)
    assert [f.location.path for f in tree] == ["app.py"]
    hist = run("secrets-history", rb.path)
    assert len(hist) == 1
    f = hist[0]
    assert f.location.path == "config/prod.env"
    assert f.location.line == 4
    assert f.snippet == key[:4] + "…(20 characters)"
    assert key not in f.model_dump_json()
    assert "a" in (f.location.commit or "") or f.location.commit
    assert f.kind == "AWS access key"


def test_secrets_negative_repo(tmp_path: Path) -> None:
    rb = fx.healthy_python_repo(tmp_path / "ok")
    assert run("secrets-tree", rb.path) == []
    assert run("secrets-history", rb.path) == []
    empty = RepoBuilder.create(tmp_path / "empty")
    assert run("secrets-history", empty.path) == []


def test_history_timeout_marks_incomplete(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("a.txt", "x").commit()

    def boom(self: Git, *a: str, timeout: float | None = None) -> Any:
        raise GitTimeout(a, 1)

    monkeypatch.setattr(Git, "stream_lines", boom)
    (f,) = run("secrets-history", rb.path, Config(limits=LimitsConfig(history_timeout_s=1)))
    assert f.check_id == "scan-incomplete"


def _fake_gitleaks(
    monkeypatch: pytest.MonkeyPatch, report: list[dict[str, Any]], *, timeout: bool = False
) -> list[list[str]]:
    calls: list[list[str]] = []
    monkeypatch.setattr(secrets_scan, "gitleaks_available", lambda: True)
    monkeypatch.setattr("repo_doctor.checks.secrets.gitleaks_available", lambda: True)

    def fake_run(cmd: list[str], limit: float, env: dict[str, str] | None = None) -> None:
        calls.append(cmd)
        if timeout:
            raise subprocess.TimeoutExpired(cmd, 1)
        out = Path(cmd[cmd.index("--report-path") + 1])
        out.write_text(json.dumps(report))

    monkeypatch.setattr(secrets_scan, "_exec", fake_run)
    return calls


def test_gitleaks_integration(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("app.env", "x").commit()
    secret = fx.fake_github_token()
    report: list[Any] = [
        {
            "RuleID": "github-pat",
            "Description": "GitHub PAT",
            "File": str(rb.path) + "/app.env",
            "StartLine": 3,
            "Secret": secret,
            "Match": "x",
            "Commit": "abc1234",
            "Date": "2026-03-14T10:00:00Z",
        },
        {"RuleID": "x", "File": "untracked-elsewhere.txt", "Secret": secret, "Date": "garbage"},
    ]
    calls = _fake_gitleaks(monkeypatch, report)
    tree = run("secrets-tree", rb.path)
    assert len(tree) == 1 and tree[0].snippet == secret[:4] + "…(40 characters)"
    assert "--no-git" in calls[0]
    hist = run("secrets-history", rb.path)
    assert len(hist) == 1  # deduplicated by fingerprint
    assert "--no-git" not in calls[1]
    assert secret not in json.dumps([f.model_dump(mode="json") for f in tree + hist])


def _leak(rule: str, secret: str, rb: RepoBuilder, line: int = 3, **extra: Any) -> dict[str, Any]:
    return {
        "RuleID": rule,
        "Description": rule,
        "File": str(rb.path) + "/app.env",
        "StartLine": line,
        "Secret": secret,
        "Commit": "abc1234",
        "Date": "2026-03-14T10:00:00Z",
        **extra,
    }


def _fakes_report(rb: RepoBuilder) -> tuple[list[Any], str]:
    real = fx.fake_github_token()
    report = [
        _leak("stripe-access-token", "sk_" + "live_" + SEQ_MIXED[:18], rb, 1),
        _leak("gcp-api-key", "AI" + "zaSyA-" + SEQ_DIGITS + SEQ_UP[:21], rb, 2),
        _leak("gitlab-pat", "gl" + "pat-" + SEQ_MIXED[:20], rb, 3),
        _leak("generic-api-key", "9f8e7d" + "6c5b4a", rb, 4),
        _leak("generic-api-key", "Company" + "123456", rb, 5),  # a real weak password stays
        _leak("github-pat", real, rb, 6),
    ]
    return report, real


def test_gitleaks_obvious_fakes_are_hidden_and_counted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("app.env", "x").commit()
    report, _real = _fakes_report(rb)
    _fake_gitleaks(monkeypatch, report)
    c = ctx(rb.path)
    tree = get_check("secrets-tree").run(c)  # type: ignore[union-attr]
    hist = get_check("secrets-history").run(c)  # type: ignore[union-attr]
    # the weak password and the random token stay; four made-up values are gone
    assert sorted(f.location.line or 0 for f in tree) == [5, 6]
    assert sorted(f.location.line or 0 for f in hist) == [5, 6]
    # tree and history report the same values – they are counted once
    assert len(c.hidden_fakes) == 4


def test_gitleaks_private_key_is_never_judged_as_fake(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("app.env", "x").commit()
    _fake_gitleaks(monkeypatch, [_leak("private-key", "z" * 40, rb)])
    assert len(run("secrets-tree", rb.path)) == 1


def test_gitleaks_fakes_stay_when_filter_is_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("app.env", "x").commit()
    report, _real = _fakes_report(rb)
    _fake_gitleaks(monkeypatch, report)
    c = ctx(rb.path, Config(hide_fake_secrets=False))
    assert len(get_check("secrets-tree").run(c)) == 6  # type: ignore[union-attr]
    assert c.hidden_fakes == set()


def test_repo_config_cannot_turn_the_filter_on_or_off(tmp_path: Path) -> None:
    (tmp_path / ".repo-doctor.toml").write_text("hide_fake_secrets = false\n")
    with pytest.raises(ConfigError):
        load_repo_overrides(tmp_path)


async def test_scan_reports_hidden_fakes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rb = RepoBuilder.create(tmp_path / "projects" / "r")
    rb.write("app.env", "x").commit()
    report, _real = _fakes_report(rb)
    _fake_gitleaks(monkeypatch, report)
    cfg = Config(roots=[RootConfig(path=str(tmp_path / "projects"))])
    result = await Scanner(cfg, ScanOptions(offline=True, now=NOW), ssh_config=SshConfig()).run()
    (repo,) = result.repos
    assert repo.hidden_fakes == 4
    assert "made-up values: 4" in markdown.render(result)
    assert "made-up values: 4" in html.render(result)
    assert json.loads(jsonreport.render(result))["repos"][0]["hidden_fakes"] == 4


def test_gitleaks_timeout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("a", "x").commit()
    _fake_gitleaks(monkeypatch, report=[], timeout=True)
    assert run("secrets-tree", rb.path)[0].check_id == "scan-incomplete"
    assert run("secrets-history", rb.path)[0].check_id == "scan-incomplete"


def test_gitleaks_bad_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(secrets_scan, "_exec", lambda cmd, limit, env=None: None)
    assert secrets_scan.run_gitleaks(tmp_path, history=False, timeout=1) == []


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        (".env", True),
        ("app/.env.production", True),
        (".env.example", False),
        ("id_rsa", True),
        ("certs/server.key", True),
        ("certs/ca.pem", False),
        ("certs/private.pem", True),
        ("credentials.json", True),
        ("config/prod.env", True),
        ("README.md", False),
        ("docs/.env.sample", False),
        (".pypirc", True),
        (".git-credentials", True),
        (".aws/credentials", True),
        ("deploy/keystore.jks", True),
        ("android/app/release.keystore", True),
        ("certs/client.pfx", True),
        ("vault.kdbx", True),
        (".bash_history", True),
        (".zsh_history", True),
        ("infra/terraform.tfstate", True),
        ("infra/terraform.tfstate.backup", True),
        ("kubeconfig", True),
        ("clusters/prod.kubeconfig", True),
        (".kube/config", True),
        ("deploy/kubeconfig.yaml", True),
        ("kubeconfig.yml", True),
        ("clusters/prod.kubeconfig.yaml", True),
        ("deploy/kubeconfig.yaml.example", False),
        ("deploy/kubeconfig-notes.yaml", False),
        ("config", False),
        (".npmrc", False),  # only with a token, the content decides
        ("infra/terraform.tfstate.example", False),
    ],
)
def test_sensitive_files(path: str, expected: bool) -> None:
    assert is_sensitive_file(path) is expected


def test_env_committed(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write(".env", "A=1").write(".env.example", "A=").write("keys/id_rsa", "x").commit()
    findings = run("env-committed", rb.path)
    assert sorted(f.location.path or "" for f in findings) == [".env", "keys/id_rsa"]
    assert all(f.fixable for f in findings)
    assert run("env-committed", fx.healthy_python_repo(tmp_path / "ok").path) == []


def test_android_debug_keystore_is_low(tmp_path: Path) -> None:
    # #273: only exactly `debug.keystore` next to a module's build.gradle or in `.android/`
    rb = RepoBuilder.create(tmp_path / "r")
    store = b"\xfe\xed\xfe\xed" + bytes(range(64))
    for module in ("android/app", "lib", ""):
        rb.write(f"{module}/debug.keystore".lstrip("/"), store)
    rb.write("android/app/build.gradle", "android {}\n")
    rb.write("lib/build.gradle.kts", "android {}\n").write("build.gradle", "\n")
    rb.write("home/.android/debug.keystore", store)
    # another name, different letter case or a folder without a Gradle module stay HIGH
    rb.write("android/app/release.keystore", store)
    rb.write("android/app/Debug.keystore", store)
    rb.write("android/app/debug.keystore.jks", store)
    rb.write("android/app/my-debug.keystore", store)
    rb.write("keys/debug.keystore", store)
    rb.write("android/debug.keystore", store)  # build.gradle is only in android/app
    rb.write("keys/android/debug.keystore", store)
    rb.commit()
    findings = {f.location.path: f for f in run("env-committed", rb.path)}
    low = {p for p, f in findings.items() if f.severity is Severity.LOW}
    assert low == {
        "android/app/debug.keystore",
        "lib/debug.keystore",
        "debug.keystore",
        "home/.android/debug.keystore",
    }
    assert all(findings[p].confidence is Confidence.LIKELY for p in low)
    assert "android" in findings["lib/debug.keystore"].message
    high = {p for p, f in findings.items() if f.severity is Severity.HIGH}
    assert high == {
        "android/app/release.keystore",
        "android/app/Debug.keystore",
        "android/app/debug.keystore.jks",
        "android/app/my-debug.keystore",
        "keys/debug.keystore",
        "android/debug.keystore",
        "keys/android/debug.keystore",
    }
    assert all(findings[p].confidence is Confidence.CERTAIN for p in high)


def test_kubeconfig_yaml_is_sensitive(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    kube = "apiVersion: v1\nkind: Config\nusers:\n- name: a\n  user:\n    token: x\n"
    rb.write("deploy/kubeconfig.yaml", kube).write("ops/kubeconfig.yml", kube)
    rb.write("deploy/kubeconfig.yaml.example", kube).commit()
    findings = {f.location.path: f for f in run("env-committed", rb.path)}
    assert set(findings) == {"deploy/kubeconfig.yaml", "ops/kubeconfig.yml"}
    assert all(f.severity is Severity.HIGH for f in findings.values())


def test_env_committed_by_content(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    token = fx.fake_generic_secret(41)
    rb.write(".npmrc", f"//registry.npmjs.org/:_authToken={token}\n")
    rb.write("web/.npmrc", "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\nsave-exact=true\n")
    rb.write(".docker/config.json", '{"auths": {"registry.example": {"auth": "' + token + '"}}}')
    rb.write("ci/.docker/config.json", '{"credsStore": "desktop"}')
    rb.write("vpn/wg0.conf", f"[Interface]\nPrivateKey = {token}\nAddress = 10.0.0.2/32\n")
    rb.write("nginx/site.conf", "server {\n  listen 80;\n}\n")
    rb.write("vpn/wg-template.conf.example", f"[Interface]\nPrivateKey = {token}\n")
    rb.commit()
    found = sorted(f.location.path or "" for f in run("env-committed", rb.path))
    assert found == [".docker/config.json", ".npmrc", "vpn/wg0.conf"]


def test_env_committed_private_repo_and_severity(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("infra/terraform.tfstate", "{}").write(".bash_history", "ls\n")
    rb.write("data/app.sqlite", b"SQLite format 3\0" + b"\0" * (70 * 1024))
    rb.write("data/small.db", b"\0" * 1024)
    rb.write("backup/prod.sql", "INSERT INTO users VALUES (1);\n" * 40_000)
    rb.write("migrations/0001_init.sql", "CREATE TABLE t (id int);\n" * 50_000)
    rb.write("schema.sql", "CREATE TABLE t (id int);\n")
    rb.write("Thumbs.db", b"\0" * (70 * 1024)).commit()
    findings = {f.location.path: f for f in run("env-committed", rb.path, visibility="private")}
    assert set(findings) == {
        "infra/terraform.tfstate",
        ".bash_history",
        "data/app.sqlite",
        "backup/prod.sql",
    }
    assert findings["infra/terraform.tfstate"].severity is Severity.HIGH
    assert findings[".bash_history"].severity is Severity.MEDIUM
    assert findings["data/app.sqlite"].severity is Severity.MEDIUM
    assert findings["backup/prod.sql"].severity is Severity.LOW
    assert "database" in findings["backup/prod.sql"].message


def test_env_committed_fix_ignore_patterns(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write(".gitignore", "node_modules/\n")
    rb.write("infra/terraform.tfstate", "{}").write("infra/terraform.tfstate.backup", "{}")
    rb.write(".env", "A=1").write("secrets/.pypirc", "[pypi]\n").commit()
    c = ctx(rb.path)
    check = get_check("env-committed")
    assert check is not None
    patch = check.fix(c, check.run(c))
    assert patch is not None
    gitignore = next(ch for ch in patch.changes if ch.path == ".gitignore")
    assert gitignore.content.splitlines() == [
        "/.env",
        "*.tfstate",
        "*.tfstate.backup",
        ".pypirc",
    ]
    untracked = {ch.path for ch in patch.changes if ch.action == "untrack"}
    assert untracked == {
        ".env",
        "infra/terraform.tfstate",
        "infra/terraform.tfstate.backup",
        "secrets/.pypirc",
    }


def test_public_sensitive(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("hosts.yml", "web:\n  ansible_host: 100.101.102.103\n")
    rb.write("config.yaml", "db: 192.168.1.20\n")
    rb.write("docs.md", "example 10.0.0.1\n")
    rb.write("public.json", '{"dns": "8.8.8.8", "bind": "0.0.0.0", "lo": "127.0.0.1"}')
    rb.write("app.toml", 'url = "https://git.tail1234.ts.net"\n')
    rb.write("infra/terraform.tfstate", "{}").commit()
    with pytest.raises(SkipCheck):
        run("public-sensitive", rb.path)
    assert run("public-sensitive", rb.path, visibility="private") == []
    findings = {f.location.path: f for f in run("public-sensitive", rb.path, visibility="public")}
    assert set(findings) == {"hosts.yml", "config.yaml", "app.toml"}
    assert "Tailscale" in findings["hosts.yml"].message
    assert "ts.net" in findings["app.toml"].message


DOCKERFILE = """\
FROM python AS base
FROM node:latest
FROM base
FROM alpine@sha256:abc
FROM ${IMAGE}
FROM --platform=linux/amd64 debian:12 AS final
ENV API_TOKEN=@TOKEN@
ENV PATH=/usr/bin DEBUG=1
ENV OLD_PASSWORD s3cr3tVALUE991
ARG GITHUB_TOKEN
ADD https://example.com/x.tgz /tmp/
RUN apt-get update && \\
    apt-get install -y curl
# comment
""".replace("@TOKEN@", "Zx81kLmQ" + "20pRtY7w")


def test_docker_hygiene(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("Dockerfile", DOCKERFILE).commit()
    findings = run("docker-hygiene", rb.path)
    msgs = " | ".join(f.message for f in findings)
    assert "FROM python – no tag" in msgs
    assert "FROM node:latest – tag :latest" in msgs
    assert "FROM base" not in msgs and "alpine" not in msgs and "IMAGE" not in msgs
    assert "ENV API_TOKEN" in msgs and "ENV OLD_PASSWORD" in msgs
    assert "GITHUB_TOKEN" not in msgs and "PATH" not in msgs
    assert "ADD from a URL" in msgs
    assert "runs as root" in msgs
    assert any(f.key == "dockerignore" and f.fixable for f in findings)


def test_docker_negative(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    digest = "@sha256:" + "a" * 64
    rb.write("docker/app.Dockerfile", f"FROM python:3.12-slim{digest}\nUSER app\n").write(
        ".dockerignore", ".git\n"
    ).commit()
    assert run("docker-hygiene", rb.path) == []
    rb2 = RepoBuilder.create(tmp_path / "r2")
    rb2.write("a", "a").commit()
    assert run("docker-hygiene", rb2.path) == []


def test_context_read_text(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("bin", b"\0\1\2").write("big", "x" * 3000).write("t", "text").commit()
    c = ctx(rb.path, Config(limits=LimitsConfig(max_file_kb=1)))
    assert c.read_text("bin") is None
    assert c.read_text("big") is None
    assert c.read_text("t") == "text"
    assert c.read_text("missing") is None
    assert c.has_any("T") and not c.has_any("nothing")


def test_fingerprint_is_slow_keyed_and_stable() -> None:
    import hashlib

    from repo_doctor.secrets_scan import fingerprint

    secret = fx.fake_generic_secret(21)
    assert fingerprint(secret) == fingerprint(secret)  # stable (allowlist)
    assert len(fingerprint(secret)) == 16
    assert fingerprint(secret) != hashlib.sha256(secret.encode()).hexdigest()[:16]
    assert fingerprint(secret) != fingerprint(secret + "x")


def test_suite_hides_installed_gitleaks() -> None:
    # the suite result must not depend on whether the developer has gitleaks in PATH (#193)
    import repo_doctor.checks.secrets as check_mod

    assert secrets_scan.gitleaks_available() is False
    assert vars(check_mod)["gitleaks_available"]() is False


def test_gitleaks_mode_reports_files_over_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("big.txt", "x" * (1024 * 1024 + 10))
    rb.write("small.txt", "x")
    rb.write("img.png", b"\x89PNG\0" * (300 * 1024))
    rb.commit()
    calls = _fake_gitleaks(monkeypatch, [])
    (f,) = run("secrets-tree", rb.path, Config(limits=LimitsConfig(max_file_kb=1024)))
    assert f.key == "secrets-tree:too-large" and "big.txt" in f.message
    assert "small.txt" not in f.message and "img.png" not in f.message
    cmd = calls[0]
    assert cmd[cmd.index("--max-target-megabytes") + 1] == "1"


def test_gitleaks_mode_keeps_stash_source(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("app.env", "A=1\n").commit()
    secret = fx.fake_aws_key()
    rb.write("app.env", f"AWS={secret}\n")
    rb.git("stash", "push", "-q")
    stash = rb.git("rev-parse", "refs/stash").strip()
    # gitleaks sees the stash as an ordinary commit in `git log --all`
    _fake_gitleaks(monkeypatch, [_leak("aws-access-token", secret, rb, 1, Commit=stash)])
    (f,) = run("secrets-history", rb.path)
    assert f.data["source"] == "stash" and "stash@{0}" in f.message
    assert f.location.commit is None


def test_builtin_scanner_ignores_fake_filter_option(tmp_path: Path) -> None:
    # the built-in rules never treat made-up values as secrets; the option
    # hide_fake_secrets only changes gitleaks findings (decision in #193)
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("app.env", "STRIPE=sk_" + "live_" + SEQ_MIXED[:24] + "\n").commit()
    assert run("secrets-tree", rb.path, Config(hide_fake_secrets=False)) == []
    assert run("secrets-tree", rb.path) == []
