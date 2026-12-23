"""Finding confidence and judging sensitive files by their content (#252)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from repo_doctor import secrets_scan
from repo_doctor.checks import get_check
from repo_doctor.config import Config, LimitsConfig
from repo_doctor.mcpserver import _finding as mcp_finding
from repo_doctor.models import Confidence, Finding, ScanResult, Severity
from repo_doctor.reports import render
from repo_doctor.scoring import Band, band, deductions, guessed_high, score
from repo_doctor.secrets_scan import is_example_path, match_confidence
from tests import factory as fx
from tests.factory import RepoBuilder
from tests.helpers import ctx, run
from tests.sample import NOW, F, repo
from tests.timing import cpu_budget
from tests.tui_helpers import make_app, screen_text

C, L_, G = Confidence.CERTAIN, Confidence.LIKELY, Confidence.GUESS


def _fake_gitleaks(monkeypatch: pytest.MonkeyPatch, report: list[dict[str, Any]]) -> None:
    monkeypatch.setattr(secrets_scan, "gitleaks_available", lambda: True)
    monkeypatch.setattr("repo_doctor.checks.secrets.gitleaks_available", lambda: True)

    def fake_run(cmd: list[str], limit: float, env: dict[str, str] | None = None) -> None:
        Path(cmd[cmd.index("--report-path") + 1]).write_text(json.dumps(report))

    monkeypatch.setattr(secrets_scan, "_exec", fake_run)


def _by_path(findings: list[Finding]) -> dict[str | None, Finding]:
    return {f.location.path: f for f in findings}


# ------------------------------------------------------------------ the fingerprint does not change
def _sample_repo(tmp_path: Path) -> RepoBuilder:
    rb = RepoBuilder.create(tmp_path / "proj")
    rb.write("tests/apps/.env", "FOO=env\nSPAM=1\n")
    rb.write(".env", f"GITHUB_TOKEN={fx.fake_github_token()}\n")
    rb.write(
        "terraform/terraform.tfvars", 'project_id = "<project_id_here>"\nmemorystore = false\n'
    )
    rb.write("docs/config.rst", f"    SECRET_KEY = '{fx.fake_generic_secret(60)}'\n")
    rb.write("README.md", f"token: {fx.fake_github_token(61)}\n")
    rb.write("app/settings.py", f"SECRET_KEY = '{fx.fake_generic_secret(62)}'\n")
    rb.write("keys/id_rsa", fx.fake_private_key())
    rb.commit()
    return rb


# Fingerprints computed by the code before confidence was introduced (#252): neither the confidence, a lower severity
# nor the "looks like an example" note in the text may change them, otherwise the allowlist would stop working.
GOLDEN = {
    ("env-committed", ".env"): "86cf9110fa7898a7",
    ("env-committed", "keys/id_rsa"): "61891203ac8e9bdb",
    ("env-committed", "terraform/terraform.tfvars"): "dfa79d57dc92a693",
    ("env-committed", "tests/apps/.env"): "bda0d6f59262618e",
    ("secrets-tree", ".env"): "adc47e88235a84db",
    ("secrets-tree", "README.md"): "b15f9ec097ff3880",
    ("secrets-tree", "app/settings.py"): "81dbd28215b94a09",
    ("secrets-tree", "docs/config.rst"): "a5160f7d172abfd7",
    ("secrets-tree", "keys/id_rsa"): "9bc652a1a51063f7",
    ("secrets-history", ".env"): "b15174205ed80c39",
    ("secrets-history", "README.md"): "6b99d8fffc52b2c8",
    ("secrets-history", "app/settings.py"): "d5f4a0557c5c99b8",
    ("secrets-history", "docs/config.rst"): "67daa2f9eea3c9e6",
    ("secrets-history", "keys/id_rsa"): "273b0895ed06e6e5",
}


def test_fingerprints_are_unchanged(tmp_path: Path) -> None:
    rb = _sample_repo(tmp_path)
    got = {
        (cid, f.location.path): f.fingerprint("proj")
        for cid in ("env-committed", "secrets-tree", "secrets-history")
        for f in run(cid, rb.path)
    }
    assert got == GOLDEN
    # and the confidence really differs – the fingerprint does not depend on it
    tree = _by_path(run("secrets-tree", rb.path))
    assert tree["docs/config.rst"].confidence is G
    assert tree[".env"].confidence is C


def test_fingerprint_ignores_confidence() -> None:
    f = F("secrets-tree", "x", path="a.py")
    assert f.model_copy(update={"confidence": G}).fingerprint("r") == f.fingerprint("r")
    assert f.confidence is C  # default: check behaviour unchanged


# ------------------------------------------------------------------ env-committed by content
def test_env_with_innocent_values_is_low_guess(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("tests/test_apps/.env", "FOO=env\nSPAM=1\nEGGS=2\nHAM=火腿\n")
    rb.write(
        "terraform/terraform.tfvars",
        '# comment\ngcp_project_id = "<project_id_here>"\nmemorystore = false\n',
    )
    rb.write(
        "app/.env",
        "export DEBUG=true\nPORT=8080\nAPI_URL=https://api.example.invalid/v1\n"
        "DATABASE_URL=postgres://postgres:postgres@localhost:5432/app\nDB_PASSWORD=\n"
        "API_TOKEN=${API_TOKEN}\nSECRET_KEY=changeme\nGREETING='Hello there world'\n",
    )
    rb.write("empty/.env", "")
    rb.commit()
    found = _by_path(run("env-committed", rb.path))
    assert set(found) == {
        "tests/test_apps/.env",
        "terraform/terraform.tfvars",
        "app/.env",
        "empty/.env",
    }
    for f in found.values():
        assert (f.severity, f.confidence) == (Severity.LOW, G), f.location.path
        assert "placeholder or innocent values" in f.message
        assert f.fixable  # it can still be untracked


@pytest.mark.parametrize(
    ("content", "confidence"),
    [
        (lambda: f"GITHUB_TOKEN={fx.fake_github_token(70)}\n", C),  # scanner: provider format
        (lambda: f"SERVICE_SECRET={fx.fake_generic_secret(71)}\n", L_),  # scanner: generic rule
        (lambda: "DB_PASSWORD=hunter22\n", L_),  # a password-like key, short value
        (lambda: "dbPassword=tomcat\n", L_),
        (lambda: f"WEBHOOK={fx.fake_generic_secret(72)}\n", L_),  # long random value
        (lambda: "BACKUP_URL=https://user:Tr0ub4dor3x@host.invalid/\n", L_),
    ],
)
def test_env_with_secret_value_stays_high(
    tmp_path: Path, content: Any, confidence: Confidence
) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write(".env", content()).commit()
    (f,) = run("env-committed", rb.path)
    assert (f.severity, f.confidence) == (Severity.HIGH, confidence)
    assert "a file with secrets" in f.message
    assert f.snippet is None  # the value does not get into the finding


def test_tfvars_with_secret_stays_high(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write(
        "terraform.tfvars",
        'region = "eu-west-1"\ntags = {\n  owner = "team"\n}\n'
        f'db_password = "{fx.fake_generic_secret(73)}"\n',
    ).commit()
    (f,) = run("env-committed", rb.path)
    assert (f.severity, f.confidence) == (Severity.HIGH, L_)  # generic scanner rule


def test_files_secret_by_nature_keep_behaviour(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("keys/id_rsa", "x").write("infra/terraform.tfstate", "{}")
    rb.write(".kube/config", "apiVersion: v1\n").write(".bash_history", "ls\n").commit()
    found = _by_path(run("env-committed", rb.path))
    assert {p: (f.severity, f.confidence) for p, f in found.items()} == {
        "keys/id_rsa": (Severity.HIGH, C),
        "infra/terraform.tfstate": (Severity.HIGH, C),
        ".kube/config": (Severity.HIGH, C),
        ".bash_history": (Severity.MEDIUM, C),
    }


def test_env_over_size_limit_is_judged_by_name(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write(".env", "A=1\n" * 2000).commit()  # ~8 kB nad limit 4 kB
    (f,) = run("env-committed", rb.path, Config(limits=LimitsConfig(max_file_kb=4)))
    assert (f.severity, f.confidence) == (Severity.HIGH, C)


# ------------------------------------------------------------------ secrets in examples
@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("docs/config.rst", True),
        ("README.md", True),
        ("examples/app/settings.py", True),
        ("tests/test_app.py", True),
        ("src/app_test.go", True),
        ("web/login.spec.ts", True),
        ("src/app/settings.py", False),
        ("deploy/.env", False),
        ("notes.txt", False),
        ("", False),
    ],
)
def test_example_paths(path: str, expected: bool) -> None:
    assert is_example_path(path) is expected


@pytest.mark.parametrize(
    ("rule", "path", "expected"),
    [
        ("github-token", "src/x.py", C),
        ("github-token", "README.md", L_),  # provider format: in a guide at least likely
        ("private-key", "tests/key.pem", L_),
        ("generic-secret", "src/x.py", L_),
        ("generic-secret", "docs/config.rst", G),
        ("connection-string", "examples/db.py", G),
        # gitleaks: the same rule under its RuleID gives the same confidence
        ("github-pat", "src/x.py", C),
        ("generic-api-key", "src/x.py", L_),
        ("generic-api-key", "docs/config.rst", G),
        ("something-new", "src/x.py", L_),  # unknown gitleaks rule = generic
    ],
)
def test_match_confidence(rule: str, path: str, expected: Confidence) -> None:
    assert match_confidence(rule, path) is expected


def _docs_repo(tmp_path: Path) -> tuple[RepoBuilder, str, str, str]:
    key, token, code_key = (
        fx.fake_generic_secret(80),
        fx.fake_github_token(81),
        fx.fake_generic_secret(82),
    )
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("docs/config.rst", f"    SECRET_KEY = '{key}'\n")
    rb.write("README.md", f"Use `{token}` as the token.\n")
    rb.write("app/settings.py", f"SECRET_KEY = '{code_key}'\n")
    rb.commit()
    return rb, key, token, code_key


def _expect_docs(findings: list[Finding]) -> None:
    found = _by_path(findings)
    assert found["docs/config.rst"].confidence is G
    assert found["README.md"].confidence is L_
    assert found["app/settings.py"].confidence is L_
    # not dropped; but a generic secret in an example (guess) is LOW, not HIGH (#285)
    assert found["docs/config.rst"].severity is Severity.LOW
    assert found["README.md"].severity is Severity.HIGH
    assert found["app/settings.py"].severity is Severity.HIGH
    assert "(looks like an example)" in found["docs/config.rst"].message
    assert "(looks like an example)" in found["README.md"].message
    assert "example" not in found["app/settings.py"].message


def test_secrets_in_docs_builtin_scanner(tmp_path: Path) -> None:
    rb, *_ = _docs_repo(tmp_path)
    _expect_docs(run("secrets-tree", rb.path))
    _expect_docs(run("secrets-history", rb.path))


def test_secrets_in_docs_gitleaks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rb, key, token, code_key = _docs_repo(tmp_path)
    report = [
        {"RuleID": rule, "File": f"{rb.path}/{path}", "StartLine": 1, "Secret": secret}
        for rule, path, secret in (
            ("generic-api-key", "docs/config.rst", key),
            ("github-pat", "README.md", token),
            ("generic-api-key", "app/settings.py", code_key),
        )
    ]
    _fake_gitleaks(monkeypatch, report)
    _expect_docs(run("secrets-tree", rb.path))


# Values that are obviously not secrets (#285): rule name mapping and a placeholder value
NOT_SECRETS = (
    'RULES = {\n    "anthropic-api-key": "anthropic-key",\n}\n'
    'OTHER_SECRET_KEY = "change-me-in-production"\n'
)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("anthropic-key", True),
        ("github_token", True),
        ("change-me-in-production", True),
        ("your-api-key-here", True),
        ("xxxxxxxxxxxxxxxx", True),
        ("correct-horse-battery", False),  # words without a keyword
        ("anthropic-key-2026", False),  # digits
        ("Zq8vN3rT1xL5wP0k", False),
    ],
)
def test_not_a_generic_secret(value: str, expected: bool) -> None:
    assert secrets_scan.not_a_generic_secret(value) is expected


def test_placeholders_and_key_names_are_not_secrets_in_tree_and_history(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("README.md", "x\n").commit()
    # a commit outside branches: the branch is deleted, the commit stays only in the reflog
    rb.branch("pokus").checkout("pokus")
    rb.write("src/rules.py", NOT_SECRETS).write("tests/test_app.py", NOT_SECRETS).commit()
    rb.checkout("main")
    rb.git("branch", "-D", "pokus")
    assert run("secrets-history", rb.path) == []
    rb.write("src/rules.py", NOT_SECRETS).commit()
    assert run("secrets-tree", rb.path) == []
    # a real-looking value is still reported
    rb.write("src/real.py", f'API_KEY = "{fx.fake_generic_secret(90)}"\n').commit()
    assert [f.location.path for f in run("secrets-tree", rb.path)] == ["src/real.py"]


def test_placeholders_from_gitleaks_are_hidden_fakes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("src/rules.py", NOT_SECRETS).commit()
    report = [
        {"RuleID": "generic-api-key", "File": f"{rb.path}/src/rules.py", "StartLine": n,
         "Secret": secret, "Commit": rb.head()}
        for n, secret in ((2, "anthropic-key"), (4, "change-me-in-production"))
    ]  # fmt: skip
    _fake_gitleaks(monkeypatch, report)
    for check_id in ("secrets-tree", "secrets-history"):
        check = get_check(check_id)
        assert check is not None
        c = ctx(rb.path)
        assert check.run(c) == [], check_id
        assert len(c.hidden_fakes) == 2  # they count as hidden made-up values


# ------------------------------------------------------------------ score and band
def test_high_guess_does_not_set_the_band() -> None:
    guess = [F("secrets-tree", f"d{i}", path="docs/a.rst", confidence=G) for i in range(2)]
    r = repo("proj", "projects", guess)
    r.score = score(guess)
    assert 40 <= r.score < 100  # deducts points (check cap 50 with slowdown), not the band
    assert band(r) is Band.MEDIUM
    assert guessed_high(guess) == (2, 50)
    d = deductions(guess)
    assert (d.high, d.minor_raw, d.guessed) == (0, 50, 50)


@pytest.mark.parametrize("confidence", [C, L_])
def test_certain_and_likely_high_set_the_band(confidence: Confidence) -> None:
    findings = [F("secrets-tree", "s", confidence=confidence)]
    r = repo("proj", "projects", findings)
    r.score = score(findings)
    assert r.score <= 39 and band(r) is Band.HIGH


def test_guess_shares_the_per_check_cap() -> None:
    """A guess of the same check only fills up the cap – the check does not deduct more than before."""
    findings = [
        *(F("secrets-tree", f"s{i}", confidence=L_) for i in range(2)),
        F("secrets-tree", "g", path="docs/a.rst", confidence=G),
    ]
    d = deductions(findings)
    assert (d.high, d.guessed) == (50, 0)
    assert guessed_high(findings) == (1, 0)


# ------------------------------------------------------------------ outputs
def _guess_result() -> ScanResult:
    findings = [
        F(
            "secrets-tree",
            "Generic secret in file docs/a.rst",
            path="docs/a.rst",
            confidence=G,
            kind="Generic secret",
        ),
        F("secrets-tree", "GitHub token in file app.py", path="app.py", kind="GitHub token"),
        F("docker-hygiene", "something", confidence=L_),
    ]
    r = repo("proj", "projects", findings)
    r.score = score(findings)
    return ScanResult(repos=[r])


def test_reports_show_confidence() -> None:
    result = _guess_result()
    data = json.loads(render(result, "json", now=NOW))
    by_msg = {f["message"]: f["confidence"] for f in data["repos"][0]["findings"]}
    assert by_msg["Generic secret in file docs/a.rst"] == "guess"
    assert by_msg["GitHub token in file app.py"] == "certain"
    assert by_msg["something"] == "likely"
    md = render(result, "md", now=NOW)
    assert "| ▲ HIGH · guess | `secrets-tree`" in md
    assert "| ▲ HIGH | `secrets-tree`" in md
    assert "| ◆ MED · likely |" in md
    assert "Confidence: no mark = certain finding" in md
    html = render(result, "html", now=NOW)
    assert 'data-confidence="guess"' in html and "▲ HIGH<span class=muted> · guess</span>" in html


def test_mcp_finding_has_confidence() -> None:
    result = _guess_result()
    r = result.repos[0]
    out = {f.message: mcp_finding(r, f).confidence for f in r.findings}
    assert out["Generic secret in file docs/a.rst"] == "guess"
    assert out["GitHub token in file app.py"] == "certain"


async def test_card_shows_confidence_and_guess_in_score(tmp_path: Path) -> None:
    findings = [
        F("secrets-tree", "Generic secret in file docs/a.rst", path="docs/a.rst", confidence=G),
        F("docker-hygiene", "d", Severity.MEDIUM, fixable=False),
    ]
    r = repo("proj", "projects", findings)
    r.score = score(findings)
    app = make_app(tmp_path, result=ScanResult(repos=[r]))
    async with app.run_test(size=(160, 48)) as pilot:
        await pilot.press("enter")
        await pilot.pause()
        text = screen_text(app).replace("\n", "")
        assert "1 ▲? −25" in text and "1 ◆ −9" in text
        assert "▲? guess – does not pull into 1–39" in text
        assert "with ▲ the score is 1–39" not in text
        assert (
            "confidence" in text
            and "guess · deducts points, does not put the repo into the HIGH band (1–39)" in text
        )


async def test_card_label_column_fits_labels(tmp_path: Path) -> None:
    """The "confidence" label is the longest one in the column – a space still separates the value."""
    findings = [F("secrets-tree", "Generic secret in file docs/a.rst", path="docs/a.rst")]
    r = repo("proj", "projects", findings)
    r.score = score(findings)
    app = make_app(tmp_path, result=ScanResult(repos=[r]))
    async with app.run_test(size=(160, 48)) as pilot:
        await pilot.press("enter")
        await pilot.pause()
        text = screen_text(app).replace("\n", "")
        assert "confidence certain" in text


# ------------------------------------------------------------------ env: no silent failure
def _rnd(seed: int, n: int = 32) -> str:
    return fx.fake_generic_secret(seed)[:n]


def _env_verdict(tmp_path: Path, content: str) -> tuple[Severity, Confidence]:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write(".env", content).commit()
    (f,) = run("env-committed", rb.path)
    return f.severity, f.confidence


@pytest.mark.parametrize(
    "content",
    [
        # a value starting with `$` is not a variable reference
        lambda: "DB_PASSWORD=$" + "up3r" + "S3cret!2024\n",
        # the default value in the reference is a real password
        lambda: "DB_PASSWORD=${DB_PASSWORD:-" + _rnd(100, 16) + "}\n",
        # a token as the user in a URL (without a password)
        lambda: "REPO_URL=https://" + _rnd(101, 40) + "@git.example.ts.net/x.git\n",
        # a placeholder word only inside a longer value
        lambda: "API_TOKEN=change" + "me-" + _rnd(102) + "\n",
        lambda: "WEBHOOK=exam" + "ple-" + _rnd(103) + "\n",
        # concatenated key names
        lambda: "DBPASSWORD=Summer2024!\n",
        lambda: "MYSQLPWD=Summer2024!\n",
        lambda: "DB_PWD=tomcat\n",
        lambda: "APITOKEN=tomcat\n",
        lambda: "GITHUBTOKEN=tomcat\n",
        lambda: "ROOTPASSWD=tomcat\n",
        lambda: "LICENSE_KEY=tomcat\n",  # last word "key"
        # a random part of the path or query in a URL
        lambda: "HOOK_URL=https://hooks.example.invalid/x/" + _rnd(104) + "\n",
        lambda: "API=https://api.example.invalid/v1?key=" + _rnd(105) + "\n",
    ],
    ids=[
        "dollar-prefix", "var-default-secret", "url-token-user", "changeme-prefix",
        "example-prefix", "DBPASSWORD", "MYSQLPWD", "DB_PWD", "APITOKEN", "GITHUBTOKEN", "ROOTPASSWD",
        "LICENSE_KEY", "url-path-token", "url-query-token",
    ],
)  # fmt: skip
def test_env_secret_is_not_judged_innocent(tmp_path: Path, content: Any) -> None:
    severity, confidence = _env_verdict(tmp_path, content())
    assert severity is Severity.HIGH and confidence.rank >= L_.rank


@pytest.mark.parametrize(
    "content",
    [
        "DB_PASSWORD=${DB_PASSWORD}\nAPI_TOKEN=$API_TOKEN\nSECRET=${SECRET:-}\n",
        "PORT=${PORT:-8080}\nDB_PASSWORD=$(cat /run/secrets/db)\n",
        # ordinary words under keys that only resemble secrets
        "COMPASS_MODE=north\nBYPASS_CACHE=true\nAUTHOR=User\nPASSENGER_COUNT=3\n",
        "TOKENIZER=whitespace\nPRIMARY_KEY=id\nSORT_KEY=name\n",
        # the shell working directory, not a password
        "PWD=/app\nOLDPWD=/srv/app/releases/current\n",
        # the whole value is a placeholder
        "API_TOKEN=<your-token>\nSECRET={{ secret }}\nAPI_KEY=your-api-key-here\n"
        "TOKEN=xxxxxxxx\nPASSWORD=change" + "me\n",
        # documented default development passwords stay innocent
        "POSTGRES_PASSWORD=postgres\nMYSQL_ROOT_PASSWORD=root\n",
        "DATABASE_URL=postgres://postgres:postgres@localhost/app\nREPO=https://git.example.ts.net/x\n"
        "AUTH_URL=https://auth.my-service.example.invalid/oauth/authorize?client=web\n",
    ],
    ids=["var-refs", "var-default-command", "lookalike-keys", "tokenizer-data-keys", "shell-pwd",
         "whole-placeholders", "default-db-passwords", "urls-without-secret"],
)  # fmt: skip
def test_env_innocent_values_stay_guess(tmp_path: Path, content: str) -> None:
    assert _env_verdict(tmp_path, content) == (Severity.LOW, G)


# a password in a URL with characters the usual character class leaves out (`/`, `@`, `:`); assembled at runtime
def _url(scheme: str, password: str, user: str = "app") -> str:
    return scheme + "://" + user + ":" + password + "@db.example.invalid/x"


@pytest.mark.parametrize(
    "value",
    [
        lambda: _url("postgres", "pa/ss" + "W0rd"),
        lambda: _url("https", "pa/ss" + "W0rd"),
        lambda: _url("https", "a/b" + "@c" + "d"),  # `@` in the password too: the last `@` decides
        lambda: _url("https", "x:y" + "z1"),  # a colon in the password
        lambda: _url("redis", "tomcat"),
    ],
    ids=["slash-db", "slash-https", "at-in-password", "colon-in-password", "plain"],
)
def test_url_password_with_any_characters_is_secret(value: Any) -> None:
    from repo_doctor.checks.secrets import _innocent

    assert not _innocent("DATABASE_URL", value())
    assert not _innocent("UPSTREAM", value())


@pytest.mark.parametrize(
    "value",
    [
        _url("postgres", "postgres", user="postgres"),
        _url("postgres", "${DB_PASSWORD}"),
        _url("postgres", "<password>"),
        "https://user@git.example.ts.net/a/b",  # a user without a password
        "https://git.example.ts.net/a/b?ref=main",
    ],
    ids=["default-password", "var-ref", "placeholder", "user-only", "no-userinfo"],
)
def test_url_without_real_password_stays_innocent(value: str) -> None:
    from repo_doctor.checks.secrets import _innocent

    assert _innocent("DATABASE_URL", value)


def test_connection_string_rule_takes_password_with_slash(tmp_path: Path) -> None:
    line = "DATABASE_URL=" + _url("postgres", "pa/ss" + "W0rd")
    (hit,) = secrets_scan.scan_text(line + "\n", "app.py")
    assert hit.rule == "connection-string"
    sev, conf = _env_verdict(tmp_path, line + "\n")
    assert sev is Severity.HIGH and conf.rank >= L_.rank


def test_connection_string_rule_is_linear_on_crafted_line() -> None:
    import time

    crafted = [
        "postgres://a:" + "b/" * 1990,
        ("postgres://a:" * 300)[:3990],
        "mysql://u:" + "x" * 3990,
    ]
    started = time.process_time()
    for line in crafted:
        for _ in range(20):
            secrets_scan.scan_text(line + "\n", "app.py")
    assert time.process_time() - started < cpu_budget(2)


@pytest.mark.parametrize(
    "content",
    [
        "DB_PASSWORD=1234\n",
        "PIN=4821\n",
        "DBPASSWORD=1234\n",
        "MYSQLPWD=0\n",
        "API_KEY=123456\n",
        "apiKey=123456\n",
        "SECRET=42\n",
        "TOKEN=987654\n",
        "ADMIN_PASS=2024\n",
        "PASSPHRASE=1111\n",
        "PIN=tomcat\n",
    ],
    ids=["DB_PASSWORD", "PIN", "DBPASSWORD", "MYSQLPWD", "API_KEY", "apiKey", "SECRET", "TOKEN",
         "ADMIN_PASS", "PASSPHRASE", "PIN-word"],
)  # fmt: skip
def test_number_under_password_key_is_secret(tmp_path: Path, content: str) -> None:
    severity, confidence = _env_verdict(tmp_path, content)
    assert severity is Severity.HIGH and confidence.rank >= L_.rank


@pytest.mark.parametrize(
    "content",
    [
        # the secret word only qualifies another field
        "PASSWORD_MIN_LENGTH=8\nTOKEN_TTL=3600\nSECRET_ROTATION_DAYS=30\nAUTH_TIMEOUT=30\n"
        "PIN_LENGTH=4\n",
        # boolean, empty and null values under any key
        "DB_PASSWORD=true\nAPI_TOKEN=\nPIN=none\nSECRET=null\n",
        # `pin` only as a whole word
        "PINNED=tomcat\nPING=tomcat\nSPINNER=tomcat\nPING_INTERVAL=30\n",
        # a board pin is not a PIN
        "GPIO_PIN=18\nLED_PIN=13\nRESET_PIN=4\nbuttonPin=7\n",
    ],
    ids=["qualifier-keys", "boolean-empty-null", "pin-lookalikes", "hardware-pins"],
)
def test_number_under_qualifier_key_stays_guess(tmp_path: Path, content: str) -> None:
    assert _env_verdict(tmp_path, content) == (Severity.LOW, G)


# ------------------------------------------------------------------ card: ▲? and what is left
async def test_card_list_marks_high_guess(tmp_path: Path) -> None:
    findings = [
        F(
            "secrets-tree",
            "Generic secret in file docs/a.rst",
            path="docs/a.rst",
            confidence=G,
            kind="Generic secret",
        ),
        F("secrets-tree", "GitHub token in file app.py", path="app.py", kind="GitHub token"),
    ]
    r = repo("proj", "projects", findings)
    r.score = score(findings)
    app = make_app(tmp_path, result=ScanResult(repos=[r]))
    async with app.run_test(size=(160, 48)) as pilot:
        await pilot.press("enter")
        await pilot.pause()
        text = screen_text(app).replace("\n", "")  # style spans are separate
        assert "▲? secrets-tree" in text  # guess
        assert "▲  secrets-tree" in text  # certain, column aligned


async def test_card_env_guess_has_conditional_rotation_step(tmp_path: Path) -> None:
    msg = "x/.env is in git – so far only with placeholder or innocent values"
    findings = [F("env-committed", msg, Severity.LOW, path="x/.env", confidence=G)]
    r = repo("proj", "projects", findings)
    r.score = score(findings)
    app = make_app(tmp_path, result=ScanResult(repos=[r]))
    async with app.run_test(size=(160, 48)) as pilot:
        await pilot.press("enter")
        await pilot.pause()
        text = screen_text(app).replace("\n", " ")
        assert "WHAT IS LEFT TO YOU" in text
        assert (
            "treat them as leaked" not in text
        )  # the unconditional prompt only for certain and likely findings
        # an earlier version of the file could have held real secrets: a conditional prompt and secrets-history
        assert "if the file ever held real" in text  # the line wraps
        assert "rotate them" in text and "secrets-history" in text
        assert "real secrets" in text


def test_env_fix_notes_follow_confidence(tmp_path: Path) -> None:
    from repo_doctor.checks import get_check
    from tests.helpers import ctx

    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("a/.env", "FOO=1\n").commit()
    check = get_check("env-committed")
    assert check is not None
    c = ctx(rb.path)
    patch = check.fix(c, check.run(c))
    assert patch is not None
    # guess: a conditional prompt (the earlier content stayed in history), not an unconditional one
    assert not any("treat them as leaked" in n for n in patch.notes)
    (cond,) = [n for n in patch.notes if "if the file ever held real values" in n]
    assert "rotate" in cond and "secrets-history" in cond
    rb.write("b/.env", "DB_PASSWORD=tomcat\n").commit()
    c = ctx(rb.path)
    patch = check.fix(c, check.run(c))
    assert patch is not None and any("treat them as leaked and rotate" in n for n in patch.notes)
    assert not any("if the file ever held" in n for n in patch.notes)
