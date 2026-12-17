"""Kontrola personal-data: vlastní výrazy, cesty do domovské složky, metadata souborů."""

from __future__ import annotations

import io
import struct
import zipfile
import zlib
from pathlib import Path

import pytest

from repo_doctor import filemeta
from repo_doctor.checks import personal
from repo_doctor.config import Config, ConfigError, load_repo_overrides
from repo_doctor.models import Severity
from tests.factory import RepoBuilder
from tests.helpers import run

TERMS = ["Nekdo Neznamy", "nekdo42", "stroj.example.ts.net"]

# domovská složka skládaná za běhu (v repu nesmí být nic, co vypadá jako skutečná cesta)
H = "/" + "home"


def _cfg() -> Config:
    return Config(my_terms=TERMS)


# ------------------------------------------------------------ syntetické soubory
def _tiff(gps: bool, *, zero: bool = False) -> bytes:
    """Minimální TIFF (little endian): IFD0 s odkazem na GPS IFD se šířkou a délkou."""
    if not gps:
        return b"II*\0" + struct.pack("<I", 8) + struct.pack("<H", 0) + struct.pack("<I", 0)
    ifd0 = 8
    gps_ifd = ifd0 + 2 + 12 + 4
    values = gps_ifd + 2 + 2 * 12 + 4
    out = b"II*\0" + struct.pack("<I", ifd0)
    out += struct.pack("<H", 1) + struct.pack("<HHII", 0x8825, 4, 1, gps_ifd) + struct.pack("<I", 0)
    out += struct.pack("<H", 2)
    out += struct.pack("<HHII", 0x0002, 5, 3, values)
    out += struct.pack("<HHII", 0x0004, 5, 3, values + 24)
    out += struct.pack("<I", 0)
    num = 0 if zero else 50
    rational = struct.pack("<II", num, 1) * 3
    return out + rational + rational


def _jpeg(exif: bytes) -> bytes:
    payload = b"Exif\0\0" + exif
    app1 = b"\xff\xe1" + struct.pack(">H", len(payload) + 2) + payload
    return b"\xff\xd8" + app1 + b"\xff\xda\0\x02" + b"\0" * 16 + b"\xff\xd9"


def _png(exif: bytes) -> bytes:
    def chunk(kind: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
        )

    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"eXIf", exif)
        + chunk(b"IDAT", zlib.compress(b"\0\0\0\0"))
        + chunk(b"IEND", b"")
    )


def _pdf_plain(author: str) -> bytes:
    return (
        b"%PDF-1.4\n1 0 obj\n<< /Title (Navod) /Author ("
        + author.encode("latin-1")
        + b") >>\nendobj\ntrailer\n<< /Info 1 0 R >>\n%%EOF\n"
    )


def _pdf_compressed(author: str) -> bytes:
    body = zlib.compress(
        b"1 0 << /Author <" + (b"\xfe\xff" + author.encode("utf-16-be")).hex().encode() + b"> >>"
    )
    head = b"%PDF-1.5\n2 0 obj\n<< /Type /ObjStm /N 1 /First 4 /Filter /FlateDecode >>\nstream\n"
    return head + body + b"\nendstream\nendobj\n%%EOF\n"


def _docx(creator: str, modified: str) -> bytes:
    core = (
        '<?xml version="1.0"?><cp:coreProperties xmlns:cp="x" xmlns:dc="y">'
        f"<dc:creator>{creator}</dc:creator><cp:lastModifiedBy>{modified}</cp:lastModifiedBy>"
        "</cp:coreProperties>"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("docProps/core.xml", core)
    return buf.getvalue()


# ------------------------------------------------------------ metadata
def test_image_gps(tmp_path: Path) -> None:
    cases = {
        "gps.jpg": (_jpeg(_tiff(True)), True),
        "bez.jpg": (_jpeg(_tiff(False)), False),
        "nuly.jpg": (_jpeg(_tiff(True, zero=True)), False),
        "gps.png": (_png(_tiff(True)), True),
        "gps.tif": (_tiff(True), True),
        "rozbity.jpg": (b"\xff\xd8\xff\xe1\xff\xff" + b"Exif\0\0II*\0\xff\xff\xff\xff", False),
        "prazdny.png": (b"", False),
    }
    for name, (data, expected) in cases.items():
        (tmp_path / name).write_bytes(data)
        assert filemeta.image_has_gps(tmp_path / name) is expected, name


def test_pdf_and_office_authors(tmp_path: Path) -> None:
    (tmp_path / "a.pdf").write_bytes(_pdf_plain("Nekdo Neznamy"))
    (tmp_path / "b.pdf").write_bytes(_pdf_compressed("Někdo Neznámý"))
    (tmp_path / "c.pdf").write_bytes(_pdf_plain("Microsoft Office User"))
    (tmp_path / "d.pdf").write_bytes(b"neni pdf")
    (tmp_path / "e.docx").write_bytes(_docx("Nekdo Neznamy", "Jiny &amp; Clovek"))
    (tmp_path / "f.docx").write_bytes(b"PK rozbity zip")
    assert filemeta.file_authors(tmp_path / "a.pdf") == ["Nekdo Neznamy"]
    assert filemeta.file_authors(tmp_path / "b.pdf") == ["Někdo Neznámý"]
    assert filemeta.file_authors(tmp_path / "c.pdf") == []
    assert filemeta.file_authors(tmp_path / "d.pdf") == []
    assert filemeta.file_authors(tmp_path / "e.docx") == ["Nekdo Neznamy", "Jiny & Clovek"]
    assert filemeta.file_authors(tmp_path / "f.docx") == []


# ------------------------------------------------------------ kontrola
@pytest.fixture
def repo(tmp_path: Path) -> RepoBuilder:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("README.md", f"Autor: nekdo neznamy\nviz {H}/nekdo42/projekty/app\n")
    rb.write("deploy.sh", f"ssh stroj.example.ts.net\ncd {H}/user/app\ncd /Users/$USER/x\n")
    rb.write("docs/navod.pdf", _pdf_plain("Nekdo Neznamy"))
    rb.write("foto/vylet.jpg", _jpeg(_tiff(True)))
    rb.write("foto/logo.png", _png(_tiff(False)))
    rb.write("notes.txt", "nekdo42x se nepočítá, nekdo42 ano\n").commit("první")
    rb.write("old.txt", "server stroj.example.ts.net\n").commit("druhý")
    rb.remove("old.txt").commit("třetí")
    return rb


def test_personal_data_findings_masked(repo: RepoBuilder) -> None:
    findings = run("personal-data", repo.path, config=_cfg(), visibility="private")
    by_key = {f.key.split(":", 1)[0] + ":" + (f.location.path or ""): f for f in findings}
    assert set(by_key) == {
        "term:README.md",
        "home:README.md",
        "term:deploy.sh",
        "term:notes.txt",
        "author:docs/navod.pdf",
        "gps:foto/vylet.jpg",
        "term-history:old.txt",
    }
    assert all(f.severity is Severity.LOW for f in findings)
    history = by_key["term-history:old.txt"]
    assert history.location.commit and history.message.startswith("commit ")
    text = "\n".join(f.message + (f.snippet or "") for f in findings).casefold()
    for term in (*TERMS, "nekdo neznamy"):
        assert term.casefold() not in text
    assert "n***" in text and "s***" in text


def test_personal_data_public_is_medium(repo: RepoBuilder) -> None:
    findings = run("personal-data", repo.path, config=_cfg(), visibility="public")
    assert findings and all(f.severity is Severity.MEDIUM for f in findings)


def test_personal_data_without_terms(repo: RepoBuilder) -> None:
    findings = run("personal-data", repo.path, visibility="private")
    kinds = {f.key.split(":", 1)[0] for f in findings}
    assert kinds == {"home", "author", "gps"}  # bez výrazů jen cesty a metadata


def test_personal_data_clean_repo(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "ok")
    rb.write("README.md", f"cd {H}/user/projekty\nC:\\Users\\username\\app\n").commit()
    assert run("personal-data", rb.path, config=_cfg()) == []


def test_home_users_patterns() -> None:
    text = f'a = "{H}/nekdo/x"\nb = "C:\\\\Users\\\\nekdo\\\\x"\nc = "/Users/runner/x"\nd = "{H}/nekdo"\n'
    assert list(personal.home_users(text)) == [(1, "nekdo"), (2, "nekdo")]


def test_own_home_term(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", f"{H}/nekdo")
    assert personal._own_home_term() == f"{H}/nekdo"
    monkeypatch.setenv("HOME", f"{H}/runner")
    assert personal._own_home_term() is None


def test_my_terms_not_in_repo_overrides(tmp_path: Path) -> None:
    (tmp_path / ".repo-doctor.toml").write_text('my_terms = ["nekdo"]\n')
    with pytest.raises(ConfigError):
        load_repo_overrides(tmp_path)


async def test_settings_saves_my_terms(tmp_path: Path) -> None:
    from textual.widgets import Input

    from repo_doctor.config import ConfigStore
    from tests.tui_helpers import make_app

    app = make_app(tmp_path, config="")
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        await pilot.press("4")
        await pilot.pause()
        app.screen.query_one("#my_terms", Input).value = "nekdo42, stroj.example.ts.net"
        await pilot.pause()
    assert app.config.my_terms == ["nekdo42", "stroj.example.ts.net"]
    assert ConfigStore(tmp_path / "config.toml").load().my_terms == app.config.my_terms


def test_keys_never_carry_personal_values(repo: RepoBuilder) -> None:
    """Klíč jde do reportů a otisku allowlistu: ani hodnota, ani její hash (slovníkový útok)."""
    from repo_doctor.secrets_scan import fingerprint

    findings = run("personal-data", repo.path, config=_cfg(), visibility="private")
    keys = sorted(f.key for f in findings)
    assert keys == [
        "author:0:docs/navod.pdf",
        "gps:foto/vylet.jpg",
        "home:n***:README.md",
        "term-history:2:old.txt",
        "term:0:README.md",
        "term:1:README.md",
        "term:1:notes.txt",
        "term:2:deploy.sh",
    ]
    hashes = {fingerprint(v.casefold()) for v in (*TERMS, "nekdo42")}
    for key in keys:
        assert not any(h in key for h in hashes)
        assert not any(t.casefold() in key.casefold() for t in TERMS)
    # otisk pro allowlist je stabilní mezi běhy
    again = run("personal-data", repo.path, config=_cfg(), visibility="private")
    assert sorted(f.fingerprint("r") for f in findings) == sorted(f.fingerprint("r") for f in again)


def _unsupported_docx() -> bytes:
    """docx, jehož core.xml má nepodporovanou metodu komprese (zipfile → NotImplementedError)."""
    data = bytearray(_docx("Nekdo Neznamy", "Nekdo Neznamy"))
    for sig, offset in ((b"PK\x03\x04", 8), (b"PK\x01\x02", 10)):
        pos = data.find(sig)
        while pos != -1:
            data[pos + offset : pos + offset + 2] = struct.pack("<H", 98)
            pos = data.find(sig, pos + 4)
    return bytes(data)


def _truncated_docx() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("docProps/core.xml", "<dc:creator>Nekdo</dc:creator>" * 200)
    data = bytearray(buf.getvalue())
    start = data.find(b"PK\x03\x04") + 30 + len("docProps/core.xml")
    data[start : start + 40] = b"\xff" * 40  # poškozená deflate data
    return bytes(data)


def test_broken_metadata_files(tmp_path: Path) -> None:
    (tmp_path / "a.docx").write_bytes(_unsupported_docx())
    (tmp_path / "b.docx").write_bytes(_truncated_docx())
    (tmp_path / "c.pdf").write_bytes(
        b"%PDF-1.5\n<< /Type /ObjStm /Filter /FlateDecode >>\nstream\n\x78\x9c\xff\xff"
    )
    (tmp_path / "d.jpg").write_bytes(b"\xff\xd8\xff\xe1\x00")
    assert filemeta.file_authors(tmp_path / "a.docx") == []
    assert filemeta.file_authors(tmp_path / "b.docx") == []
    assert filemeta.file_authors(tmp_path / "c.pdf") == []
    assert filemeta.image_has_gps(tmp_path / "d.jpg") is False


def test_one_broken_file_does_not_stop_check(
    repo: RepoBuilder, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(_path: Path) -> list[str]:
        raise RuntimeError("rozbitý parser")

    monkeypatch.setattr(filemeta, "file_authors", boom)
    monkeypatch.setattr(filemeta, "image_has_gps", boom)
    findings = run("personal-data", repo.path, config=_cfg(), visibility="private")
    kinds = {f.key.split(":", 1)[0] for f in findings}
    assert kinds == {"term", "home", "term-history"}


@pytest.mark.parametrize(
    "name", ["hello", "foobar", "baz", "user1", "Test2", "yourusername", "someone", "demo"]
)
def test_placeholder_home_names_are_skipped(name: str) -> None:
    """Zástupná jména z návodů a testů (#253), např. domovská složka `hello` nebo `foobar`."""
    text = f"sudo {H}/{name}/.venv/bin/app\nconst ROOT = '{H}/{name}/rust/rg';\n"
    assert list(personal.home_users(text)) == []
    assert personal.is_placeholder_user(name)


@pytest.mark.parametrize("name", ["nekdo", "hellokitty", "foobarovic", "user1234", "karel"])
def test_real_looking_home_names_still_reported(name: str) -> None:
    assert list(personal.home_users(f"{H}/{name}/src\n")) == [(1, name)]
    assert not personal.is_placeholder_user(name)


def test_placeholder_and_real_name_in_one_repo(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("docs/deploy.rst", f"{H}/hello/wsgi.py\n{H}/nekdo/projekty/app\n").commit()
    (f,) = run("personal-data", rb.path, config=_cfg(), visibility="private")
    assert f.key == "home:n***:docs/deploy.rst" and f.location.line == 2
