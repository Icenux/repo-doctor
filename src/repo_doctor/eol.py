"""End of life of language runtimes and base images from the bundled table `data/eol.json` (offline)."""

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
    """(series, end-of-life date) if version of runtime `kind` is unsupported as of `today`."""
    series = _series(kind, version)
    raw = (_table().get("runtimes", {}).get(kind) or {}).get(series or "")
    if not series or not isinstance(raw, str):
        return None
    end = date.fromisoformat(raw)
    return (series, end) if end <= today else None


def image_eol(image: str, today: date) -> tuple[str, date] | None:
    """(image:series, date) for an unsupported base image, e.g. `python:3.8-slim`, `ubuntu:18.04`."""
    ref = image.split("@", 1)[0]
    name, _, tag = ref.rpartition(":") if ":" in ref.rsplit("/", 1)[-1] else (ref, "", "")
    base = name.rsplit("/", 1)[-1].lower()
    official = "/" not in name or name.startswith(
        ("library/", "docker.io/library/", "index.docker.io/library/")
    )
    if not official or name.count("/") > (2 if name.startswith(("docker.io", "index.")) else 1):
        return None  # official Docker Hub images only
    if not tag:
        return None
    images = _table().get("images", {})
    entry = images.get(base)
    if isinstance(entry, str):  # reference to a runtime table (python, node)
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


def suggested_runtime(kind: str, today: date) -> str | None:
    """Runtime series for a new pin (#196): the newest supported one that has been out for at least
    a year (Python, 5 years of support) or half a year and is LTS (even Node series, ~3 years of support)."""
    table = _table().get("runtimes", {}).get(kind) or {}
    best: tuple[tuple[int, ...], str] | None = None
    for series, raw in table.items():
        if not isinstance(raw, str):
            continue
        end = date.fromisoformat(raw)
        nums = tuple(int(x) for x in series.split("."))
        if kind == "python":
            released, wait = end.replace(year=end.year - 5), 365
        else:
            if nums[0] % 2:
                continue
            released, wait = end.replace(year=end.year - 3), 182
        if end > today and (today - released).days >= wait and (best is None or nums > best[0]):
            best = (nums, series)
    return best[1] if best else None
