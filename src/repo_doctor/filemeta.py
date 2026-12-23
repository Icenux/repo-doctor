"""Personal data in file metadata: GPS in image EXIF, author in PDF and Office documents.

Read-only and standard library only (no third-party parser). Each format has a size limit;
a damaged or forged file returns "nothing found", never an exception.
"""

from __future__ import annotations

import html
import re
import struct
import zipfile
import zlib
from pathlib import Path

MAX_IMAGE_BYTES = 256 * 1024  # EXIF is at the start of the file (APP1 is at most 64 kB)
MAX_PDF_BYTES = 16 * 1024 * 1024
MAX_PDF_STREAMS = 200
MAX_INFLATED = 1024 * 1024
MAX_ZIP_MEMBER = 1024 * 1024

IMAGE_EXT = frozenset({".jpg", ".jpeg", ".png", ".webp", ".tif", ".tiff"})
OFFICE_EXT = frozenset({".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp"})
PDF_EXT = frozenset({".pdf"})

# Default values set by programs, not a real name.
GENERIC_AUTHORS = frozenset(
    {
        "",
        "unknown",
        "author",
        "owner",
        "user",
        "admin",
        "administrator",
        "microsoft office user",
        "windows user",
        "python-docx",
        "openpyxl",
        "apache poi",
        "libreoffice",
        "anonymous",
    }
)

_GPS_IFD = 0x8825
_GPS_LAT = 0x0002
_GPS_LON = 0x0004
_TYPE_SIZES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8}


def _read_head(path: Path, limit: int) -> bytes:
    try:
        with path.open("rb") as fh:
            return fh.read(limit)
    except OSError:
        return b""


# ---------------------------------------------------------------- EXIF / GPS
def _tiff_has_gps(data: bytes) -> bool:
    """TIFF structure (EXIF content): is there a GPS IFD with non-zero latitude and longitude?"""
    if len(data) < 8 or data[:2] not in (b"II", b"MM"):
        return False
    end = "<" if data[:2] == b"II" else ">"

    def u16(off: int) -> int:
        return int(struct.unpack_from(end + "H", data, off)[0])

    def u32(off: int) -> int:
        return int(struct.unpack_from(end + "I", data, off)[0])

    def entries(off: int) -> dict[int, tuple[int, int, int]]:
        if off <= 0 or off + 2 > len(data):
            return {}
        count = min(u16(off), 512)
        result: dict[int, tuple[int, int, int]] = {}
        for i in range(count):
            pos = off + 2 + 12 * i
            if pos + 12 > len(data):
                break
            result[u16(pos)] = (u16(pos + 2), u32(pos + 4), pos + 8)
        return result

    try:
        ifd0 = entries(u32(4))
        gps = ifd0.get(_GPS_IFD)
        if gps is None:
            return False
        gps_ifd = entries(u32(gps[2]))

        def nonzero(tag: int) -> bool:
            entry = gps_ifd.get(tag)
            if entry is None:
                return False
            typ, count, value_pos = entry
            size = _TYPE_SIZES.get(typ, 1) * count
            if size > 4:
                value_pos = u32(value_pos)
            raw = data[value_pos : value_pos + size]
            if len(raw) != size:
                return False
            if typ in (
                5,
                10,
            ):  # rationals: the numerator decides (denominator is often 1 even for 0)
                return any(raw[i : i + 4] != b"\0\0\0\0" for i in range(0, size, 8))
            return any(raw)

        return nonzero(_GPS_LAT) and nonzero(_GPS_LON)
    except (struct.error, IndexError, ValueError):
        return False


def _jpeg_exif(data: bytes) -> bytes | None:
    if data[:2] != b"\xff\xd8":
        return None
    pos = 2
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            return None
        marker = data[pos + 1]
        if marker in (0xD9, 0xDA):  # end / start of image data
            return None
        length = int.from_bytes(data[pos + 2 : pos + 4], "big")
        segment = data[pos + 4 : pos + 2 + length]
        if marker == 0xE1 and segment.startswith(b"Exif\0\0"):
            return segment[6:]
        pos += 2 + length
    return None


def _png_exif(data: bytes) -> bytes | None:
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        return None
    pos = 8
    while pos + 8 <= len(data):
        length = int.from_bytes(data[pos : pos + 4], "big")
        kind = data[pos + 4 : pos + 8]
        if kind == b"eXIf":
            return data[pos + 8 : pos + 8 + length]
        if kind in (b"IDAT", b"IEND"):
            return None
        pos += 12 + length
    return None


def _webp_exif(data: bytes) -> bytes | None:
    if data[:4] != b"RIFF" or data[8:12] != b"WEBP":
        return None
    pos = 12
    while pos + 8 <= len(data):
        kind = data[pos : pos + 4]
        length = int.from_bytes(data[pos + 4 : pos + 8], "little")
        if kind == b"EXIF":
            chunk = data[pos + 8 : pos + 8 + length]
            return chunk[6:] if chunk.startswith(b"Exif\0\0") else chunk
        pos += 8 + length + (length & 1)
    return None


def image_has_gps(path: Path) -> bool:
    data = _read_head(path, MAX_IMAGE_BYTES)
    if data[:2] in (b"II", b"MM"):
        return _tiff_has_gps(data)
    try:
        exif = _jpeg_exif(data) or _png_exif(data) or _webp_exif(data)
    except (struct.error, IndexError, ValueError):
        return False
    return bool(exif) and _tiff_has_gps(exif or b"")


# ---------------------------------------------------------------- PDF
_PDF_LITERAL = re.compile(rb"/Author\s*\(((?:\\.|[^\\)]){0,512})\)", re.DOTALL)
_PDF_HEX = re.compile(rb"/Author\s*<([0-9A-Fa-f\s]{0,1024})>")
_XMP_CREATOR = re.compile(
    rb"<dc:creator>\s*<rdf:(?:Seq|Bag)>\s*<rdf:li[^>]*>([^<]{0,512})</rdf:li>", re.DOTALL
)
_PDF_ESCAPES = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b", b"f": b"\f"}
_STREAM = re.compile(rb"stream\r?\n")


def _pdf_text(raw: bytes) -> str:
    if raw.startswith(b"\xfe\xff"):
        return raw[2:].decode("utf-16-be", "replace")
    return raw.decode("latin-1")


def _unescape_literal(raw: bytes) -> bytes:
    out = bytearray()
    i = 0
    while i < len(raw):
        ch = raw[i : i + 1]
        if ch == b"\\" and i + 1 < len(raw):
            nxt = raw[i + 1 : i + 2]
            if nxt in _PDF_ESCAPES:
                out += _PDF_ESCAPES[nxt]
                i += 2
                continue
            octal = re.match(rb"[0-7]{1,3}", raw[i + 1 : i + 4])
            if octal:
                out.append(int(octal.group(0), 8) & 0xFF)
                i += 1 + len(octal.group(0))
                continue
            out += nxt
            i += 2
            continue
        out += ch
        i += 1
    return bytes(out)


def _pdf_author_in(data: bytes) -> str | None:
    m = _PDF_LITERAL.search(data)
    if m:
        return _pdf_text(_unescape_literal(m.group(1))).strip()
    m = _PDF_HEX.search(data)
    if m:
        hexed = re.sub(rb"\s", b"", m.group(1))
        if len(hexed) % 2:
            hexed += b"0"
        try:
            return _pdf_text(bytes.fromhex(hexed.decode("ascii"))).strip()
        except ValueError:
            return None
    m = _XMP_CREATOR.search(data)
    if m:
        return html.unescape(m.group(1).decode("utf-8", "replace")).strip()
    return None


def pdf_author(path: Path) -> str | None:
    """Author from /Info or XMP; also walks compressed object streams (PDF 1.5+)."""
    try:
        if path.stat().st_size > MAX_PDF_BYTES:
            return None
    except OSError:
        return None
    data = _read_head(path, MAX_PDF_BYTES)
    if not data.startswith(b"%PDF"):
        return None
    author = _pdf_author_in(data)
    if author:
        return author
    for n, m in enumerate(_STREAM.finditer(data)):
        if n >= MAX_PDF_STREAMS:
            break
        head = data[max(0, m.start() - 256) : m.start()]
        if b"/FlateDecode" not in head or (b"/ObjStm" not in head and b"/Metadata" not in head):
            continue
        try:
            inflated = zlib.decompressobj().decompress(data[m.end() :], MAX_INFLATED)
        except (zlib.error, ValueError, MemoryError):
            continue
        author = _pdf_author_in(inflated)
        if author:
            return author
    return None


# ---------------------------------------------------------------- Office (OOXML, ODF)
_OOXML_FIELDS = re.compile(
    r"<(dc:creator|cp:lastModifiedBy)>([^<]{1,512})</\1>",
)
_ODF_FIELDS = re.compile(r"<(meta:initial-creator|dc:creator)>([^<]{1,512})</\1>")


def office_authors(path: Path) -> list[str]:
    """Authors from `docProps/core.xml` (docx/xlsx/pptx) or `meta.xml` (odt/ods/odp)."""
    try:
        with zipfile.ZipFile(path) as zf:
            names = set(zf.namelist())
            member, pattern = (
                ("docProps/core.xml", _OOXML_FIELDS)
                if "docProps/core.xml" in names
                else ("meta.xml", _ODF_FIELDS)
            )
            if member not in names or zf.getinfo(member).file_size > MAX_ZIP_MEMBER:
                return []
            with zf.open(member) as fh:
                text = fh.read(MAX_ZIP_MEMBER).decode("utf-8", "replace")
    except (
        OSError,
        EOFError,
        zipfile.BadZipFile,
        zipfile.LargeZipFile,
        zlib.error,
        struct.error,
        KeyError,
        IndexError,
        NotImplementedError,  # unsupported compression (e.g. LZMA without the module, Deflate64)
        RuntimeError,  # encrypted member
        ValueError,
    ):
        return []
    found: list[str] = []
    for m in pattern.finditer(text):
        value = html.unescape(m.group(2)).strip()
        if value and value not in found:
            found.append(value)
    return found


def is_generic_author(value: str) -> bool:
    return value.strip().casefold() in GENERIC_AUTHORS


def file_authors(path: Path) -> list[str]:
    """Real author names in PDF or Office document metadata (without default values)."""
    suffix = path.suffix.lower()
    if suffix in PDF_EXT:
        author = pdf_author(path)
        values = [author] if author else []
    elif suffix in OFFICE_EXT:
        values = office_authors(path)
    else:
        return []
    return [v for v in values if not is_generic_author(v)]
