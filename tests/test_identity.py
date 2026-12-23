"""Merging identities in history (#285): one person under several names and addresses, bots."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from repo_doctor import details
from repo_doctor.gitwrap import Git
from repo_doctor.identity import is_bot, merge_people, noreply_login, norm_name
from tests.factory import RepoBuilder, git
from tests.helpers import run


def _commit(rb: RepoBuilder, name: str, email: str, msg: str) -> None:
    rb.write(f"{msg}.txt", msg)
    git(rb.path, "add", "-A")
    git(
        rb.path,
        "commit",
        "-q",
        "-m",
        msg,
        env={"GIT_AUTHOR_NAME": name, "GIT_AUTHOR_EMAIL": email},
    )


def test_merge_people_by_email_name_and_noreply_login() -> None:
    rows = [
        ("User Test", "user@user.abc"),
        ("User Test", "user@company.example"),  # same name, different address
        ("usér-test", "user@user.abc"),  # name variant, same address
        ("me", "7+me@users.noreply.github.com"),  # login from noreply
        ("me", "me@own.example"),
        ("Me Without Login", "8+me@users.noreply.github.com"),  # different name, same login
        ("dependabot[bot]", "49699333+dependabot[bot]@users.noreply.github.com"),
        ("Renovate Bot", "bot@renovateapp.com"),
        ("Colleague", "colleague@company.example"),
    ]
    people = merge_people(rows)
    assert people == [("me", 3), ("User Test", 3), ("Colleague", 1)]


def test_helpers() -> None:
    assert noreply_login("7+Me@users.noreply.github.com") == "me"
    assert noreply_login("me@users.noreply.github.com") == "me"
    assert noreply_login("7-me@users.noreply.gitlab.com") == "me"
    assert noreply_login("me@noreply.git.example.ts.net") == "me"
    assert noreply_login("me@user.abc") is None
    assert norm_name("Zoë Müller") == norm_name("zoe-muller") == "zoemuller"
    assert is_bot("dependabot[bot]", "x@user.abc")
    assert is_bot("github-actions", "41898282+github-actions[bot]@users.noreply.github.com")
    assert is_bot("Someone", "support@dependabot.com")
    assert not is_bot("User", "user@user.abc")


@pytest.fixture
def one_person(tmp_path: Path) -> RepoBuilder:
    """One person under three variants of name and address + Dependabot (the case from #285)."""
    rb = RepoBuilder.create(tmp_path / "r")
    _commit(rb, "User Test", "user@user.abc", "a")
    _commit(rb, "usertest", "7+usertest@users.noreply.github.com", "b")
    _commit(rb, "User Test", "user@firma.example", "c")
    _commit(rb, "dependabot[bot]", "49699333+dependabot[bot]@users.noreply.github.com", "d")
    return rb


def test_contributing_counts_people_not_name_variants(one_person: RepoBuilder) -> None:
    keys = [f.key for f in run("project-docs-missing", one_person.path)]
    assert "contributing" not in keys
    assert Git(one_person.path).authors() == [("User Test", 3)]
    d = details.collect(
        Git(one_person.path), files=[], deps=None, license=None, now=datetime.now(UTC)
    )
    assert d.authors == 1 and [a.name for a in d.top_authors] == ["User Test"]


def test_mailmap_is_respected(one_person: RepoBuilder) -> None:
    _commit(one_person, "Completely Other Name", "other@address.example", "e")
    _commit(one_person, "Colleague", "colleague@company.example", "f")
    assert len(Git(one_person.path).authors()) == 3
    # git reads .mailmap from the working tree, it does not need to be committed
    one_person.write(".mailmap", "User Test <user@user.abc> <other@address.example>\n")
    assert Git(one_person.path).authors() == [("User Test", 4), ("Colleague", 1)]
