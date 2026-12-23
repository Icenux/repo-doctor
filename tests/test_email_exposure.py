"""The email-exposure check: only public repos, only the user's e-mails, always masked."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path
from typing import Any

import pytest

from repo_doctor.checks import get_check
from repo_doctor.config import Config
from repo_doctor.fixes import apply, plan, render_diff
from repo_doctor.gitwrap import Git, reset_ssh_cache
from repo_doctor.models import Confidence, Finding, RepoResult, ScanResult
from repo_doctor.reports import render
from tests.factory import RepoBuilder, git
from tests.helpers import ctx

MINE = "user@user.abc"
NOREPLY = "1234+me@users.noreply.github.com"


def _commit(rb: RepoBuilder, name: str, email: str, msg: str) -> None:
    rb.write(f"{msg}.txt", msg)
    env = {
        "GIT_AUTHOR_NAME": name,
        "GIT_AUTHOR_EMAIL": email,
        "GIT_COMMITTER_NAME": name,
        "GIT_COMMITTER_EMAIL": email,
    }
    git(rb.path, "add", "-A")
    git(rb.path, "commit", "-q", "-m", msg, env=env)


@pytest.fixture
def repo(tmp_path: Path, home: Path) -> RepoBuilder:
    with (home / ".gitconfig").open("a") as fh:
        fh.write(f"[user]\n\temail = {MINE}\n\tname = User Test\n")
    reset_ssh_cache()
    rb = RepoBuilder.create(tmp_path / "public-repo")
    _commit(rb, "User Test", MINE, "a")
    _commit(rb, "User Test", "user.other@yahoo.com", "b")  # personal domain + my name
    _commit(rb, "User Test", NOREPLY, "c")  # noreply is not reported
    _commit(rb, "Other Contributor", "other@yahoo.com", "d")  # another person is not reported
    _commit(rb, "User Test", "user@company.example", "e")  # a different domain only under my name
    return rb


def _run(path: Path, **kw: Any) -> list[Finding]:
    check = get_check("email-exposure")
    assert check is not None
    return check.run(ctx(path, **kw))


def test_reports_only_my_personal_emails_masked(repo: RepoBuilder) -> None:
    findings = _run(repo.path, visibility="public")
    sure = sorted(str(f.data["email"]) for f in findings if f.confidence is Confidence.CERTAIN)
    assert sure == ["u***@user.abc", "u***@yahoo.com"]
    # an address on a different domain only under my name: separate and with lower confidence (#285)
    (likely,) = [f for f in findings if f.confidence is Confidence.LIKELY]
    assert likely.data["email"] == "u***@company.example" and likely.severity.short == "LOW"
    assert "company.example" in likely.message and "user@company" not in likely.message
    for f in findings:
        assert MINE not in f.message and "user.other" not in f.message
        assert not f.fixable  # without a connected hosting the noreply address is unknown


def test_my_emails_option(repo: RepoBuilder) -> None:
    findings = _run(
        repo.path, visibility="public", config=Config(my_emails=["User@Company.example"])
    )
    assert {f.data["email"]: f.confidence for f in findings}["u***@company.example"] == (
        Confidence.CERTAIN
    )


def test_name_variants_and_hosting_login(repo: RepoBuilder) -> None:
    """A second address of the same person under name variants and the noreply login is reported (#285)."""
    _commit(repo, "me", "me@own.example", "f")  # login from the noreply address
    _commit(repo, "Üser-Test", "me@own.example", "g")  # name variant
    _commit(repo, "Other Contributor", "other@elsewhere.example", "h")  # another person
    _commit(repo, "User Test", "shared@team.example", "i")  # shared team address
    _commit(repo, "Colleague", "shared@team.example", "j")
    _commit(repo, "dependabot[bot]", "bot@elsewhere.example", "k")  # bot
    found = {
        str(f.data["email"]): f for f in _run(repo.path, visibility="public", noreply_email=NOREPLY)
    }
    assert found["m***@own.example"].confidence is Confidence.LIKELY
    assert found["m***@own.example"].data["commits"] == 2
    assert not {"o***@elsewhere.example", "s***@team.example", "b***@elsewhere.example"} & set(
        found
    )
    # without a known login "me" is someone else's name, the address under it is not reported at all
    without_login = {str(f.data["email"]) for f in _run(repo.path, visibility="public")}
    assert "m***@own.example" not in without_login


def test_counts_commits_reachable_only_from_tags(tmp_path: Path, home: Path) -> None:
    with (home / ".gitconfig").open("a") as fh:
        fh.write(f"[user]\n\temail = {MINE}\n\tname = User Test\n")
    reset_ssh_cache()
    bare = tmp_path / "remote.git"
    seed = RepoBuilder.create(tmp_path / "seed")
    _commit(seed, "User Test", MINE, "a")
    seed.branch("release")
    seed.checkout("release")
    _commit(seed, "User Test", MINE, "b")  # only in a tag, not in a branch
    seed.git("tag", "v1")
    seed.checkout("main")
    seed.git("branch", "-D", "release")
    git(tmp_path, "clone", "-q", "--bare", str(seed.path), str(bare))
    work = tmp_path / "work"
    git(tmp_path, "clone", "-q", str(bare), str(work))
    (f,) = _run(work, visibility="public")
    assert f.data["commits"] == 2


def test_private_or_unknown_visibility(repo: RepoBuilder) -> None:
    from repo_doctor.checks.base import SkipCheck

    assert _run(repo.path, visibility="private") == []
    with pytest.raises(SkipCheck):
        _run(repo.path, visibility="unknown")


def test_without_identity_is_skipped(tmp_path: Path) -> None:
    from repo_doctor.checks.base import SkipCheck

    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("a", "a").commit()
    git(tmp_path, "config", "--global", "--unset", "user.email")
    git(tmp_path, "config", "--global", "--unset", "user.name")
    reset_ssh_cache()
    with pytest.raises(SkipCheck):
        _run(rb.path, visibility="public")


def test_masked_in_all_report_formats(repo: RepoBuilder) -> None:
    findings = _run(repo.path, visibility="public")
    result = ScanResult(
        repos=[RepoResult(path=str(repo.path), name="public-repo", root="~", findings=findings)]
    )
    for fmt in ("md", "json", "html"):
        text = render(result, fmt)
        assert MINE not in text and "user.other@yahoo.com" not in text
        assert "u***@user.abc" in text
    data = json.loads(render(result, "json"))
    assert all(MINE not in json.dumps(f) for r in data["repos"] for f in r["findings"])


def test_fix_sets_local_noreply_email_only_after_apply(repo: RepoBuilder) -> None:
    before = repo.snapshot()
    c = ctx(repo.path, visibility="public", noreply_email=NOREPLY)
    check = get_check("email-exposure")
    assert check is not None
    findings = check.run(c)
    assert all(f.fixable for f in findings)
    patches = plan(c, findings)
    assert len(patches) == 1 and patches[0].local_only
    diff = render_diff(patches[0])
    # the factory sets a local user.email – the preview shows it only masked
    assert f"+user.email = {NOREPLY}" in diff and "-user.email = t***@example.invalid" in diff
    assert MINE not in diff and "test@example.invalid" not in diff
    # planning changed nothing
    assert repo.snapshot() == before
    assert git(repo.path, "config", "--local", "--get", "user.email").strip() != NOREPLY
    result = apply(Git(repo.path), patches, today=date(2026, 10, 13))
    assert result.branch is None and result.commits == []
    assert git(repo.path, "config", "--local", "--get", "user.email").strip() == NOREPLY
    after = repo.snapshot()
    assert after["refs"] == before["refs"] and after["head"] == before["head"]
    # the second time there is nothing left to fix
    assert plan(ctx(repo.path, visibility="public", noreply_email=NOREPLY), findings) == []


def test_fix_works_on_dirty_repo(repo: RepoBuilder) -> None:
    repo.write("wip.txt", "x")
    c = ctx(repo.path, visibility="public", noreply_email=NOREPLY)
    check = get_check("email-exposure")
    assert check is not None
    patches = plan(c, check.run(c))
    apply(Git(repo.path), patches, today=date(2026, 10, 13))
    assert (repo.path / "wip.txt").read_text() == "x"


def test_untrusted_owner_repo_is_never_changed(
    repo: RepoBuilder, monkeypatch: pytest.MonkeyPatch
) -> None:
    from repo_doctor.fixes import FixRefused

    c = ctx(repo.path, visibility="public", noreply_email=NOREPLY)
    check = get_check("email-exposure")
    assert check is not None
    patches = plan(c, check.run(c))
    before = git(repo.path, "config", "--local", "--get", "user.email")
    monkeypatch.setenv("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1")
    with pytest.raises(FixRefused):
        apply(Git(repo.path), patches)
    monkeypatch.delenv("GIT_TEST_ASSUME_DIFFERENT_OWNER")
    assert git(repo.path, "config", "--local", "--get", "user.email") == before


@pytest.mark.parametrize(
    ("email", "expected"),
    [
        ("1+me@users.noreply.github.com", True),
        ("me@noreply.git.tailnet.ts.net", True),
        ("123-me@users.noreply.gitlab.com", True),
        ("noreply@github.com", True),
        ("me@localhost", True),
        ("me@yahoo.com", False),
    ],
)
def test_noreply_detection(email: str, expected: bool) -> None:
    from repo_doctor.identity import is_noreply

    assert is_noreply(email) is expected


@pytest.mark.parametrize(
    ("ftype", "url", "api", "body", "expected"),
    [
        (
            "github",
            None,
            "https://api.github.com/user",
            {"id": 7, "login": "me"},
            "7+me@users.noreply.github.com",
        ),
        (
            "github",
            "https://ghe.company.example",
            "https://ghe.company.example/api/v3/user",
            {"id": 7, "login": "me"},
            "7+me@users.noreply.ghe.company.example",
        ),
        (
            "gitlab",
            None,
            "https://gitlab.com/api/v4/user",
            {"private_commit_email": "7-me@users.noreply.gitlab.com"},
            "7-me@users.noreply.gitlab.com",
        ),
        (
            "forgejo",
            "https://git.tailnet.ts.net",
            "https://git.tailnet.ts.net/api/v1/user",
            {"email": "me@noreply.git.tailnet.ts.net"},
            "me@noreply.git.tailnet.ts.net",
        ),
        (
            "forgejo",
            "https://git.tailnet.ts.net",
            "https://git.tailnet.ts.net/api/v1/user",
            {"email": "me@yahoo.com"},
            None,
        ),
    ],
)
async def test_forge_noreply_email(
    ftype: str, url: str | None, api: str, body: dict[str, object], expected: str | None
) -> None:
    import respx

    from repo_doctor.config import ForgeConfig
    from repo_doctor.forges import build_forge

    with respx.mock:
        route = respx.get(api).respond(json=body)
        forge = build_forge(
            ForgeConfig(name="h", type=ftype, url=url, token_env="X"),
            token="tok-" + "z" * 20,
        )
        try:
            assert await forge.noreply_email() == expected
            assert await forge.noreply_email() == expected  # cache – only one request
        finally:
            await forge.client.aclose()
        assert route.call_count == 1
