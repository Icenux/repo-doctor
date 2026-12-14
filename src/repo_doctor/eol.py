"""Konec podpory jazyků a základních image podle přibalené tabulky `data/eol.json` (offline)."""

from __future__ import annotations

import json
import re
from datetime import date
from functools import cache
from pathlib import Path
from typing import Any

DATA = Path(__file__).resolve().parent / "data" / "eol.json"


@cache
def _table() -> dict[str, Any]:
    data = json.loads(DATA.read_text("utf-8"))
    return data if isinstance(data, dict) else {}


def _series(kind: str, version: str) -> str | None:
    """`3.8.10` → `3.8` (Python), `16.20.1` / `v16` → `16` (Node)."""
    m = re.match(r"^v?(\d+)(?:\.(\d+))?", version.strip())
    if not m:
        return None
    if kind == "python":
        return f"{m.group(1)}.{m.group(2)}" if m.group(2) is not None else None
    return m.group(1)


def runtime_eol(kind: str, version: str, today: date) -> tuple[str, date] | None:
    """(řada, datum konce podpory), je-li verze jazyka `kind` ke dni `today` bez podpory."""
    series = _series(kind, version)
    raw = (_table().get("runtimes", {}).get(kind) or {}).get(series or "")
    if not series or not isinstance(raw, str):
        return None
    end = date.fromisoformat(raw)
    return (series, end) if end <= today else None


def image_eol(image: str, today: date) -> tuple[str, date] | None:
    """(image:řada, datum) pro základní image bez podpory, např. `python:3.8-slim`, `ubuntu:18.04`."""
    ref = image.split("@", 1)[0]
    name, _, tag = ref.rpartition(":") if ":" in ref.rsplit("/", 1)[-1] else (ref, "", "")
    base = name.rsplit("/", 1)[-1].lower()
    official = "/" not in name or name.startswith(
        ("library/", "docker.io/library/", "index.docker.io/library/")
    )
    if not official or name.count("/") > (2 if name.startswith(("docker.io", "index.")) else 1):
        return None  # jen oficiální image z Docker Hubu
    if not tag:
        return None
    images = _table().get("images", {})
    entry = images.get(base)
    if isinstance(entry, str):  # odkaz na tabulku jazyka (python, node)
        kind = entry.rsplit(".", 1)[-1]
        hit = runtime_eol(kind, tag, today)
        return (f"{base}:{hit[0]}", hit[1]) if hit else None
    if not isinstance(entry, dict):
        return None
    head = tag.split("-", 1)[0].lower()
    keys = [head, ".".join(head.split(".")[:2]), head.split(".")[0]]
    for key in keys:
        raw = entry.get(key)
        if isinstance(raw, str):
            end = date.fromisoformat(raw)
            return (f"{base}:{key}", end) if end <= today else None
    return None
