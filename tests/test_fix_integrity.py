"""Léčba nepoškodí soubory a nabízí jen opravy, které jdou udělat (#259)."""

from __future__ import annotations

import re
from datetime import date
from pathlib import Path

import pytest

from repo_doctor import cli, fixes, i18n
from repo_doctor.checks import all_checks
from repo_doctor.checks.base import get_check
from repo_doctor.checks.docker import add_user
from repo_doctor.checks.static_code import db_port_fix
from repo_doctor.gitwrap import Git
from repo_doctor.models import FileChange, Patch
from tests.factory import RepoBuilder, git
from tests.helpers import ctx, run

TODAY = date(2026, 9, 30)


def _patch(check_id: str, path: Path) -> Patch:
    check = get_check(check_id)
    assert check is not None
    findings = [f for f in run(check_id, path) if f.fixable]
    assert findings, check_id
    (patch,) = check.fixes(ctx(path), findings)
    return patch


def _apply(rb: RepoBuilder, *patches: Patch) -> str:
    result = fixes.apply(Git(rb.path), list(patches), today=TODAY)
    assert result.branch is not None
    return result.branch


def _blob(rb: RepoBuilder, ref: str, path: str) -> bytes:
    raw = Git(rb.path).show_file(ref, path)
    assert raw is not None
    return raw


def _mode(rb: RepoBuilder, ref: str, path: str) -> str:
    return rb.git("ls-tree", ref, "--", path).split()[0]


def _merge(rb: RepoBuilder, branch: str) -> None:
    rb.git("merge", "-q", "--ff-only", branch)


def _status(path: Path) -> str:
    return git(path, "status", "--porcelain").strip()


# ------------------------------------------------------------------ --variant


def _repo_with_remote(tmp: Path) -> RepoBuilder:
    rb = RepoBuilder.create(tmp / "r")
    rb.write("app.py", "x = 1\n").commit()
    rb.remote("origin", "https://git.example.ts.net/nekdo/proj.git")
    return rb


def test_cli_fix_variant_is_accepted(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rb = _repo_with_remote(tmp_path)
    args = ["fix", str(rb.path), "--only", "prepush-guard"]
    assert cli.main([*args, "--variant", "prepush-guard:local"]) == 0
    out = capsys.readouterr().out
    assert ".git/hooks/pre-push" in out and ".pre-commit-config.yaml" not in out
    assert cli.main([*args, "--variant", "prepush-guard:precommit"]) == 0
    out = capsys.readouterr().out
    assert "+++ b/.pre-commit-config.yaml" in out and ".git/hooks/pre-push" not in out


@pytest.mark.parametrize(
    ("value", "message"),
    [
        ("prepush-guard:nic", "nemá variantu nic"),
        ("prepush-guard", "kontrola:varianta"),
        ("neexistuje:local", "Neznámé kontroly"),
    ],
)
def test_cli_fix_variant_rejects_bad_values(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], value: str, message: str
) -> None:
    rb = _repo_with_remote(tmp_path)
    assert cli.main(["fix", str(rb.path), "--only", "prepush-guard", "--variant", value]) == 2
    assert message in capsys.readouterr().err


# ------------------------------------------------------------------ režim souboru


def test_fix_keeps_executable_bit(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("tool.sh", b"echo hi\r\necho x\r\n").write("a.txt", "a\n").write("b.txt", "b\n")
    (rb.path / "tool.sh").chmod(0o755)
    rb.commit()
    assert _mode(rb, "HEAD", "tool.sh") == "100755"
    branch = _apply(rb, _patch("line-endings", rb.path))
    assert _blob(rb, branch, "tool.sh") == b"echo hi\necho x\n"
    assert _mode(rb, branch, "tool.sh") == "100755"
    assert _mode(rb, branch, ".gitattributes") == "100644"  # nový soubor


def test_fix_never_rewrites_a_symlink(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("rules.txt", "x\n").write("a.txt", "a\n")
    (rb.path / "link").symlink_to("rules.txt")
    rb.commit()
    patch = Patch(
        check_id="demo",
        title="demo",
        summary="",
        changes=[
            FileChange(path="link", action="append", content="y"),
            FileChange(path="a.txt", action="append", content="b"),
        ],
    )
    result = fixes.apply(Git(rb.path), [patch], today=TODAY)
    assert result.branch is not None
    assert _mode(rb, result.branch, "link") == "120000"
    assert _blob(rb, result.branch, "link") == b"rules.txt"
    assert _blob(rb, result.branch, "a.txt") == b"a\n\nb\n"
    assert any("link" in note for note in result.notes)
    files = fixes.HeadFiles(content={"a.txt": "a\n"}, modes={"link": "120000"})
    assert fixes.would_commit([patch], files.read, files.frozen) == [True]
    preview = fixes.render_composed([patch], files)
    assert "b/link" not in preview and "+b" in preview and "link" in preview


# ------------------------------------------------------------------ bajty a konce řádků


def test_fix_keeps_non_utf8_bytes_and_crlf(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write(".gitignore", b"# caf\xe9\r\nfoo/\r\n").write(".env", "A=1\n")
    rb.write("Dockerfile", b'# caf\xe9 comment\nFROM alpine:3.20\nCMD ["sh"]\n')
    rb.git("add", "-f", ".")
    rb.commit()
    patches = [_patch("gitignore-incomplete", rb.path), _patch("docker-hygiene", rb.path)]
    branch = _apply(rb, *patches)
    ignore = _blob(rb, branch, ".gitignore")
    assert ignore.startswith(b"# caf\xe9\r\nfoo/\r\n") and b"\xef\xbf\xbd" not in ignore
    assert b".env\r\n" in ignore and ignore.count(b"\n") == ignore.count(b"\r\n")
    docker = _blob(rb, branch, "Dockerfile")
    assert docker == b'# caf\xe9 comment\nFROM alpine:3.20\nUSER 65534:65534\nCMD ["sh"]\n'


def test_replace_keeps_bytes_or_leaves_file_alone() -> None:
    current = "# caf\udce9\nFROM a\nCMD x\n"  # bajt 0xE9 jako surrogateescape
    seen = "# caf�\nFROM a\nCMD x\n"  # jak soubor vidí kontrola
    change = FileChange(
        path="Dockerfile", action="replace", content=seen.replace("CMD", "USER u\nCMD"), old=seen
    )
    assert change.result(current) == "# caf\udce9\nFROM a\nUSER u\nCMD x\n"
    # změna by přepsala řádek s bajtem mimo UTF-8 – soubor zůstane
    touching = FileChange(path="f", action="replace", content="# cafe\n", old="# caf�\n")
    assert touching.result("# caf\udce9\n") == "# caf\udce9\n"
    # soubor se od návrhu změnil – nic se nepřepíše
    assert change.result("jiný obsah\n") == "jiný obsah\n"


def test_append_uses_file_line_endings() -> None:
    change = FileChange(path=".gitignore", action="append", content=".env\ndist/", header="# rd")
    assert change.result("a\r\nb\r\n") == "a\r\nb\r\n\r\n# rd\r\n.env\r\ndist/\r\n"
    assert change.result("a\nb\r\n") == "a\nb\r\n\n# rd\n.env\ndist/\n"  # smíšené → LF
    assert change.result("a") == "a\n\n# rd\n.env\ndist/\n"


# ------------------------------------------------------------------ line-endings


def test_line_endings_leaves_clean_tree_with_native_crlf(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("run.bat", b"echo hi\r\n").write("crlf.txt", b"a\r\nb\r\n")
    rb.write("latin.txt", b"caf\xe9\r\n").write("a.txt", "x\n").write("b.txt", "y\n")
    rb.write("bin.dat", b"\x00\xff\r\n").commit()
    patch = _patch("line-endings", rb.path)
    branch = _apply(rb, patch)
    attrs = _blob(rb, branch, ".gitattributes").decode()
    assert "*.bat text eol=crlf" in attrs
    assert _blob(rb, branch, "run.bat") == b"echo hi\n"  # v gitu LF, na disku CRLF
    assert _blob(rb, branch, "latin.txt") == b"caf\xe9\n"  # jiné kódování se převede po bajtech
    assert _blob(rb, branch, "bin.dat") == b"\x00\xff\r\n"  # binární beze změny
    clone = tmp_path / "clone"
    git(tmp_path, "clone", "-q", "-b", branch, str(rb.path), str(clone))
    assert _status(clone) == ""
    assert (clone / "run.bat").read_bytes() == b"echo hi\r\n"
    _merge(rb, branch)
    assert _status(rb.path) == ""
    assert run("line-endings", rb.path) == []


def test_line_endings_keeps_native_rule_off_for_binary(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("odd.bat", b"\x00x\r\n").write("crlf.txt", b"a\r\n").write("a.txt", "x\n").commit()
    patch = _patch("line-endings", rb.path)
    branch = _apply(rb, patch)
    assert "eol=crlf" not in _blob(rb, branch, ".gitattributes").decode()
    _merge(rb, branch)
    assert _status(rb.path) == ""


# ------------------------------------------------------------------ compose-risks

MIXED_COMPOSE = """services:
  mysql:
    image: mysql:8
    ports: ["3306:3306"]
  mongo:
    image: mongo:7
    ports:
      - 27017:27017/tcp
  pg:
    image: postgres:16
    ports:
      - target: 5432
        published: 5432
"""


def test_compose_fixable_only_where_fix_works(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("compose.yaml", MIXED_COMPOSE).commit()
    found = {f.key.rsplit(":", 1)[1]: f.fixable for f in run("compose-risks", rb.path)}
    assert found == {"mysql": False, "mongo": True, "pg": False}
    patch = _patch("compose-risks", rb.path)
    notes = " ".join(patch.notes)
    assert "mysql" in notes and "hranatých závorkách" in notes
    assert "pg" in notes and "host_ip" in notes and "mongo" not in notes
    branch = _apply(rb, patch)
    text = _blob(rb, branch, "compose.yaml").decode()
    assert '- "127.0.0.1:27017:27017/tcp"' in text and 'ports: ["3306:3306"]' in text
    _merge(rb, branch)
    after = {f.key.rsplit(":", 1)[1] for f in run("compose-risks", rb.path)}
    assert after == {"mysql", "pg"}


def test_db_port_fix_refuses_changes_outside_ports() -> None:
    text = 'services:\n  db:\n    image: x\n    command:\n      - "5432:5432"\n'
    plan = db_port_fix(text)
    assert plan.fixed == set() and plan.text == text
    assert db_port_fix("- a\n").fixed == set()  # není mapa


# ------------------------------------------------------------------ docker-hygiene USER


def test_add_user_after_later_user_root() -> None:
    text = 'FROM alpine\nCMD ["sh"]\nUSER root\n'
    assert add_user(text) == 'FROM alpine\nCMD ["sh"]\nUSER root\nUSER 65534:65534\n'
    # USER před CMD (a v dřívější fázi) nevadí – řádek jde před CMD
    staged = "FROM a AS b\nCMD x\nUSER root\nFROM c\nUSER root\nCMD y\n"
    assert add_user(staged).endswith("USER root\nUSER 65534:65534\nCMD y\n")


def test_docker_user_fix_removes_finding(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("Dockerfile", 'FROM alpine:3.20\nCMD ["sh"]\nUSER root\n').write(
        ".dockerignore", ".git\n"
    )
    rb.commit()
    branch = _apply(rb, _patch("docker-hygiene", rb.path))
    _merge(rb, branch)
    assert not [f for f in run("docker-hygiene", rb.path) if f.key.endswith(":user")]


# ------------------------------------------------------------------ složený náhled


def test_cli_preview_composes_patches_of_one_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write(".env", "A=1\n").write("a.txt", "x\n").commit()
    only = "gitignore-missing,env-committed"
    assert cli.main(["fix", str(rb.path), "--only", only]) == 0
    out = capsys.readouterr().out
    assert out.count("+++ b/.gitignore") == 1
    assert "+/.env" not in out  # `.env` z první opravy ho pokrývá, ve větvi také není
    assert cli.main(["fix", str(rb.path), "--only", only, "--apply"]) == 0
    capsys.readouterr()
    (branch,) = rb.git("branch", "--list", "--format=%(refname:short)", "repo-doctor/*").split()
    ignore = _blob(rb, branch, ".gitignore").decode()
    added = [line[1:] for line in out.splitlines() if line.startswith("+") and "++" not in line]
    assert [line for line in ignore.splitlines() if line] == [x for x in added if x]


# ------------------------------------------------------------------ popisy kontrol

HEADER = {"cs": ("**Automatická oprava:**", "ne"), "en": ("**Automatic fix:**", "no")}


@pytest.mark.parametrize("lang", ["cs", "en"])
def test_doc_header_matches_fixable(lang: str) -> None:
    """Hlavička popisu (`Automatická oprava: ne`) odpovídá tomu, jestli kontrola opravu má."""
    label, no = HEADER[lang]
    docs = Path(__file__).resolve().parents[1] / "docs" / "checks"
    base = docs / "en" if lang == "en" else docs
    wrong = []
    for check in all_checks():
        header = (base / f"{check.id}.md").read_text("utf-8").splitlines()[2]
        assert label in header, (check.id, header)
        value = header.split(label, 1)[1].strip()
        if bool(re.match(rf"{no}\b", value)) == bool(check.fixable):
            wrong.append(f"{check.id}: {value}")
    assert not wrong


# ------------------------------------------------------------------ skloňování


@pytest.mark.parametrize(("n", "word"), [(1, "1 soubor)"), (2, "2 soubory)"), (5, "5 souborů)")])
def test_dirty_count_is_declined(tmp_path: Path, n: int, word: str) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    for i in range(n):
        rb.write(f"f{i}.txt", "a\n")
    rb.commit()
    for i in range(n):
        rb.write(f"f{i}.txt", "b\n")
    i18n.set_language("cs")
    with pytest.raises(fixes.FixRefused, match=re.escape(word)):
        fixes.preflight(Git(rb.path))
