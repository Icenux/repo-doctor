"""Sloučení identit v historii (#285): jeden člověk pod víc jmény a adresami, roboti."""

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
        ("User Test", "user@firma.example"),  # stejné jméno, jiná adresa
        ("usér-test", "user@user.abc"),  # varianta jména, stejná adresa
        ("ja", "7+ja@users.noreply.github.com"),  # login z noreply
        ("ja", "ja@vlastni.example"),
        ("Ja Bez Loginu", "8+ja@users.noreply.github.com"),  # jiné jméno, stejný login
        ("dependabot[bot]", "49699333+dependabot[bot]@users.noreply.github.com"),
        ("Renovate Bot", "bot@renovateapp.com"),
        ("Kolega", "kolega@firma.example"),
    ]
    people = merge_people(rows)
    assert people == [("ja", 3), ("User Test", 3), ("Kolega", 1)]


def test_helpers() -> None:
    assert noreply_login("7+Ja@users.noreply.github.com") == "ja"
    assert noreply_login("ja@users.noreply.github.com") == "ja"
    assert noreply_login("7-ja@users.noreply.gitlab.com") == "ja"
    assert noreply_login("ja@noreply.git.example.ts.net") == "ja"
    assert noreply_login("ja@user.abc") is None
    assert norm_name("Jan Novák") == norm_name("jan-novak") == "jannovak"
    assert is_bot("dependabot[bot]", "x@user.abc")
    assert is_bot("github-actions", "41898282+github-actions[bot]@users.noreply.github.com")
    assert is_bot("Someone", "support@dependabot.com")
    assert not is_bot("User", "user@user.abc")


@pytest.fixture
def one_person(tmp_path: Path) -> RepoBuilder:
    """Jeden člověk pod třemi variantami jména a adresy + Dependabot (případ z #285)."""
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
    _commit(one_person, "Úplně Jiné Jméno", "jina@adresa.example", "e")
    _commit(one_person, "Kolega", "kolega@firma.example", "f")
    assert len(Git(one_person.path).authors()) == 3
    # git čte .mailmap z pracovního stromu, commitovat ho není potřeba
    one_person.write(".mailmap", "User Test <user@user.abc> <jina@adresa.example>\n")
    assert Git(one_person.path).authors() == [("User Test", 4), ("Kolega", 1)]
