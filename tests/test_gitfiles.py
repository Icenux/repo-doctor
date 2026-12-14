from __future__ import annotations

from pathlib import Path

from repo_doctor.checks.gitfiles import path_problem
from repo_doctor.models import Severity
from tests.factory import RepoBuilder, fake_generic_secret, healthy_python_repo
from tests.helpers import run

# Obsah .gitmodules a .gitattributes je jen text pro detektor – nic se neklonuje ani nespouští.

CHECK = "gitmodules-gitattributes"


def _gitmodules(entries: list[tuple[str, str, str]]) -> str:
    return "".join(
        f'[submodule "{name}"]\n\tpath = {path}\n\turl = {url}\n' for name, path, url in entries
    )


def test_healthy_repo_has_no_findings(tmp_path: Path) -> None:
    rb = healthy_python_repo(tmp_path / "ok")
    rb.write(
        ".gitmodules",
        _gitmodules(
            [
                ("lib", "vendor/lib", "https://git.example.ts.net/nekdo/lib.git"),
                ("rel", "vendor/rel", "../rel.git"),
                ("ssh", "vendor/ssh", "git@git.example.ts.net:nekdo/ssh.git"),
            ]
        ),
    )
    rb.write(
        ".gitattributes",
        "*.png filter=lfs diff=lfs merge=lfs -text\n*.py diff=python\n"
        "CHANGELOG.md merge=union\n*.bin -diff binary\n# x filter=evil\n",
    )
    rb.commit()
    assert run(CHECK, rb.path) == []


def test_malicious_gitmodules(tmp_path: Path) -> None:
    secret = fake_generic_secret()
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write(
        ".gitmodules",
        _gitmodules(
            [
                ("dash", "a", "--upload-pack=touch /tmp/x"),
                ("ext", "b", "ext::sh -c touch% /tmp/x"),
                ("local", "c", f"file://user:{secret}@host/srv/repo.git"),
                ("abs", "/etc/x", "https://git.example.ts.net/a.git"),
                ("up", "../outside", "https://git.example.ts.net/a.git"),
                ("../../modules/x", "d", "https://git.example.ts.net/a.git"),
                ("dotgit", "sub/.GIT/hooks", "https://git.example.ts.net/a.git"),
            ]
        )
        + '[submodule "cmd"]\n\tpath = e\n\turl = ../e.git\n\tupdate = !sh ./x\n',
    )
    rb.commit()
    findings = {f.key: f for f in run(CHECK, rb.path)}
    assert set(findings) == {
        "gitmodules:url:dash",
        "gitmodules:url:ext",
        "gitmodules:url:local",
        "gitmodules:path:abs",
        "gitmodules:path:up",
        "gitmodules:name:../../modules/x",
        "gitmodules:path:dotgit",
        "gitmodules:update:cmd",
    }
    high = {k for k, f in findings.items() if f.severity == Severity.HIGH}
    assert high == set(findings) - {"gitmodules:url:local", "gitmodules:update:cmd"}
    assert findings["gitmodules:url:local"].severity == Severity.MEDIUM
    assert secret not in " ".join(f.message for f in findings.values())


def test_gitmodules_only_from_index(tmp_path: Path) -> None:
    """Nesledovaný .gitmodules se nehodnotí (jde o to, co dostane klon)."""
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("README.md", "x\n").commit()
    rb.write(".gitmodules", _gitmodules([("x", "../x", "ext::sh")]))
    assert run(CHECK, rb.path) == []


def test_custom_attribute_drivers(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write(
        ".gitattributes",
        "*.c filter=crypt\n*.c filter=crypt\n*.pdf diff=pdftext\n*.lock merge=ours\n"
        "[attr]evil filter=macro\n",
    )
    rb.write("sub/.gitattributes", "* diff=other\n").commit()
    findings = {f.key: f for f in run(CHECK, rb.path)}
    assert set(findings) == {
        "gitattributes:.gitattributes:filter:crypt",
        "gitattributes:.gitattributes:diff:pdftext",
        "gitattributes:.gitattributes:merge:ours",
        "gitattributes:.gitattributes:filter:macro",
        "gitattributes:sub/.gitattributes:diff:other",
    }
    assert all(f.severity == Severity.LOW for f in findings.values())
    assert findings["gitattributes:.gitattributes:diff:pdftext"].location.line == 3


def test_defined_driver_is_medium(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write(".gitattributes", "*.c filter=crypt\n").commit()
    rb.git("config", "filter.crypt.smudge", "./decrypt.sh")
    (finding,) = run(CHECK, rb.path)
    assert finding.severity == Severity.MEDIUM and "local" in finding.message


def test_path_problem() -> None:
    assert path_problem("vendor/lib") is None
    assert path_problem("a/../b")
    assert path_problem("C:\\x")
    assert path_problem("x\\..\\y")
    assert path_problem(".git. ")
    assert path_problem("-x")
