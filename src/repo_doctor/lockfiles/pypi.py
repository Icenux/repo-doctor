"""`uv.lock`: rewrite one PyPI package version from PyPI JSON API metadata.

For a registry package, `uv.lock` holds the version, URL, hash, size and upload time of its files
(`sdist`, `wheels`). We rewrite exactly these lines. To make the output look like `uv`'s, the **old**
version is rendered first from its metadata and the result must match what is in the lockfile
(order, time format, wheel selection by `requires-python`). If it does not match, nothing is written.
"""

from __future__ import annotations

import re
import tomllib
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.utils import InvalidWheelFilename, canonicalize_name, parse_wheel_filename
from packaging.version import InvalidVersion, Version

from repo_doctor.lockfiles import Refused

if TYPE_CHECKING:
    from repo_doctor.lockfiles import Registry, Target

PYPI_SIMPLE = "https://pypi.org/simple"
# environment markers and forks: the wheel set then differs per environment, we do not rewrite
_ENV_KEYS = (
    "environments",
    "required-environments",
    "supported-markers",
    "required-markers",
    "resolution-markers",
)


def _fmt_time(iso: str) -> str:
    stamp = datetime.fromisoformat(iso.replace("Z", "+00:00")).astimezone(UTC)
    fraction = f"{stamp.microsecond // 1000:03d}".rstrip("0")  # uv truncates to milliseconds
    return stamp.strftime("%Y-%m-%dT%H:%M:%S") + (f".{fraction}" if fraction else "") + "Z"


def _inline(f: dict[str, Any], *, with_time: bool) -> str:
    digest = (f.get("digests") or {}).get("sha256")
    parts = [f'url = "{f["url"]}"', f'hash = "sha256:{digest}"', f"size = {int(f['size'])}"]
    if with_time:
        parts.append(f'upload-time = "{_fmt_time(str(f["upload_time_iso_8601"]))}"')
    return "{ " + ", ".join(parts) + " }"


def _tag_ok(interpreter: str, abi: str, spec: SpecifierSet | None) -> bool:
    m = re.fullmatch(r"([a-z]+)(\d)(\d*)", interpreter)
    if not m or m[2] != "3":
        return False
    if not m[3]:  # py3
        return True
    minor = int(m[3])
    if spec is None:
        return True
    if abi == "abi3" or m[1] == "py":  # works on newer versions too
        return any(spec.contains(f"3.{n}.99") for n in range(minor, 40))
    return spec.contains(f"3.{minor}.99")


def _compatible(filename: str, spec: SpecifierSet | None) -> bool:
    try:
        tags = parse_wheel_filename(filename)[3]
    except InvalidWheelFilename:
        return False
    return any(_tag_ok(tag.interpreter, tag.abi, spec) for tag in tags)


def _files(
    meta: dict[str, Any], spec: SpecifierSet | None
) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    """(sdist, wheels compatible with `requires-python` sorted by file name)."""
    urls = [f for f in meta.get("urls") or [] if isinstance(f, dict)]
    sdists = [f for f in urls if f.get("packagetype") == "sdist"]
    wheels = [
        f
        for f in urls
        if f.get("packagetype") == "bdist_wheel" and _compatible(str(f.get("filename")), spec)
    ]
    return (sdists[0] if sdists else None), sorted(wheels, key=lambda f: str(f["filename"]))


def _render(
    sdist: dict[str, Any] | None, wheels: list[dict[str, Any]], *, with_time: bool
) -> tuple[str, str]:
    sdist_line = f"sdist = {_inline(sdist, with_time=with_time)}" if sdist else ""
    if not wheels:
        return sdist_line, ""
    body = "".join(f"    {_inline(w, with_time=with_time)},\n" for w in wheels)
    return sdist_line, f"wheels = [\n{body}]"


def _requirements(meta: dict[str, Any]) -> list[Requirement]:
    try:
        return [Requirement(r) for r in (meta.get("info") or {}).get("requires_dist") or []]
    except InvalidRequirement as err:
        raise Refused("the package metadata cannot be read") from err


def _signature(reqs: list[Requirement]) -> set[tuple[str, str, tuple[str, ...]]]:
    return {
        (str(canonicalize_name(r.name)), str(r.marker or ""), tuple(sorted(r.extras))) for r in reqs
    }


def _find_block(text: str, name: str, version: str) -> tuple[int, int]:
    heads = list(
        re.finditer(r'^\[\[package\]\]\nname = "([^"\n]*)"\nversion = "([^"\n]*)"\n', text, re.M)
    )
    for i, m in enumerate(heads):
        if canonicalize_name(m[1]) == name and m[2] == version:
            end = heads[i + 1].start() if i + 1 < len(heads) else len(text)
            return m.start(), end
    raise Refused("the package cannot be found in the lockfile")


def update(text: str, t: Target, registry: Registry) -> tuple[str, str]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as err:
        raise Refused("the lockfile is not valid TOML") from err
    if data.get("version") != 1:
        raise Refused("only uv.lock with version = 1 is supported")
    if any(k in data for k in _ENV_KEYS):
        raise Refused(
            "the lockfile restricts environments or has resolution forks – it cannot be rewritten safely"
        )
    if (data.get("options") or {}).get("exclude-newer"):
        raise Refused("the lockfile uses exclude-newer – the new version could violate it")
    try:
        spec = SpecifierSet(data["requires-python"]) if data.get("requires-python") else None
        new, old = Version(t.fixed_in), Version(t.version)
    except (InvalidSpecifier, InvalidVersion) as err:
        raise Refused("the version or requires-python cannot be read") from err
    if new <= old or new.is_prerelease:
        raise Refused(f"the fixed version {t.fixed_in} is not a higher regular version")
    name = str(canonicalize_name(t.name))
    packages = [p for p in data.get("package") or [] if isinstance(p, dict)]
    mine = [p for p in packages if canonicalize_name(str(p.get("name"))) == name]
    if len(mine) != 1 or mine[0].get("version") != t.version:
        raise Refused(
            f"{t.name} {t.version} is not in the lockfile (or it is present in several versions)"
        )
    if (mine[0].get("source") or {}).get("registry") != PYPI_SIMPLE:
        raise Refused("the package is not from PyPI (other index, git, file)")

    old_meta = registry.pypi_version(t.name, t.version)
    new_meta = registry.pypi_version(t.name, t.fixed_in)
    start, end = _find_block(text, name, t.version)
    block = text[start:end]
    sub = re.search(r"^\[package\.", block, re.M)
    main = block[: sub.start()] if sub else block

    # 1. format: rendering the old version must match the lockfile
    with_time = "upload-time" in main
    old_sdist_line, old_wheels = _render(*_files(old_meta, spec), with_time=with_time)
    cur_sdist = re.search(r"^sdist = \{.*\}$", main, re.M)
    cur_wheels = re.search(r"^wheels = \[\n.*?^\]$", main, re.M | re.S)
    if (cur_sdist.group(0) if cur_sdist else "") != old_sdist_line or (
        cur_wheels.group(0) if cur_wheels else ""
    ) != old_wheels:
        raise Refused(
            f"the files of version {t.version} do not match the lockfile – the format cannot be verified"
        )

    # 2. dependencies of the new version must be the same and satisfied by the lockfile
    new_reqs = _requirements(new_meta)
    if _signature(_requirements(old_meta)) != _signature(new_reqs):
        raise Refused(
            "the new version has different dependencies – the tree would have to be resolved again"
        )
    locked: dict[str, list[str]] = {}
    for p in packages:
        locked.setdefault(str(canonicalize_name(str(p.get("name")))), []).append(
            str(p.get("version"))
        )
    for req in new_reqs:
        if req.url:
            raise Refused("the new version depends on a direct URL")
        have = locked.get(str(canonicalize_name(req.name)), [])
        if any(not req.specifier.contains(v, prereleases=True) for v in have):
            raise Refused(f"the new version requires {req}, the lockfile has a different version")

    # 3. other packages must not exclude the new version
    _check_dependents(packages, mine[0], name, t, registry)

    # 4. rewrite
    new_sdist_line, new_wheels = _render(*_files(new_meta, spec), with_time=with_time)
    if bool(new_sdist_line) != bool(old_sdist_line) or bool(new_wheels) != bool(old_wheels):
        raise Refused(
            "the new version has a different set of files (sdist / wheels) – cannot be rewritten"
        )
    new_main = main.replace(f'\nversion = "{t.version}"\n', f'\nversion = "{t.fixed_in}"\n', 1)
    if cur_sdist:
        new_main = new_main.replace(cur_sdist.group(0), new_sdist_line, 1)
    if cur_wheels:
        new_main = new_main.replace(cur_wheels.group(0), new_wheels, 1)
    return text[:start] + new_main + block[len(main) :] + text[end:], t.fixed_in


def _dep_names(p: dict[str, Any]) -> set[str]:
    refs: list[Any] = list(p.get("dependencies") or [])
    for key in ("optional-dependencies", "dev-dependencies"):
        for group in (p.get(key) or {}).values():
            refs.extend(group or [])
    return {str(canonicalize_name(str(r.get("name")))) for r in refs if isinstance(r, dict)}


def _check_dependents(
    packages: list[dict[str, Any]], mine: dict[str, Any], name: str, t: Target, registry: Registry
) -> None:
    for p in packages:
        if p is mine or name not in _dep_names(p):
            continue
        who = str(p.get("name"))
        source = p.get("source") or {}
        specs: list[SpecifierSet] = []
        if source.get("registry") == PYPI_SIMPLE:
            meta = registry.pypi_version(who, str(p.get("version")))
            specs = [r.specifier for r in _requirements(meta) if canonicalize_name(r.name) == name]
        elif any(k in source for k in ("virtual", "editable", "directory")):
            metadata = p.get("metadata") or {}
            items = list(metadata.get("requires-dist") or [])
            for group in (metadata.get("requires-dev") or {}).values():
                items.extend(group or [])
            try:
                specs = [
                    SpecifierSet(str(i["specifier"]))
                    for i in items
                    if isinstance(i, dict)
                    and canonicalize_name(str(i.get("name"))) == name
                    and i.get("specifier")
                ]
            except InvalidSpecifier as err:
                raise Refused(f"the constraint from {who} cannot be read") from err
        else:
            raise Refused(f"cannot verify the constraint from {who} (source is not a registry)")
        for spec in specs:
            if not spec.contains(t.fixed_in, prereleases=True):
                raise Refused(
                    f"{who} requires {t.name}{spec}, the fixed version {t.fixed_in} does not satisfy it"
                )
