"""`package-lock.json` (lockfileVersion 3): rewrite one package version from npm registry metadata."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from repo_doctor.lockfiles import Refused, semver

if TYPE_CHECKING:
    from repo_doctor.lockfiles import Registry, Target

REGISTRY_PREFIX = "https://registry.npmjs.org/"
_DEP_KEYS = ("dependencies", "optionalDependencies", "peerDependencies")


def _dump(data: dict[str, Any]) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def resolve(packages: dict[str, Any], origin: str, name: str) -> str | None:
    """Where Node resolves `name` for the package at path `origin` (nearest `node_modules` going up)."""
    current = origin
    while True:
        candidate = f"{current}/node_modules/{name}" if current else f"node_modules/{name}"
        if candidate in packages:
            return candidate
        if not current:
            return None
        cut = current.rfind("/node_modules/")
        current = current[:cut] if cut >= 0 else ""


def _is_project(path: str) -> bool:
    """Root or workspace (not an installed package) – `devDependencies` count there too."""
    return not path.startswith("node_modules/") and "/node_modules/" not in path


def update(text: str, t: Target, registry: Registry) -> tuple[str, str]:
    try:
        data = json.loads(text)
    except ValueError as err:
        raise Refused("the lockfile is not valid JSON") from err
    if not isinstance(data, dict) or _dump(data) != text:
        raise Refused("the lockfile has unusual formatting – the whole file would be rewritten")
    packages = data.get("packages")
    if data.get("lockfileVersion") != 3 or not isinstance(packages, dict):
        raise Refused("only package-lock.json with lockfileVersion 3 is supported")
    new, old = semver.parse_release(t.fixed_in), semver.parse_release(t.version)
    if new is None or old is None or new <= old:
        raise Refused(f"the fixed version {t.fixed_in} is not a higher regular version")
    suffix = f"node_modules/{t.name}"
    paths = [
        p
        for p, e in packages.items()
        if (p == suffix or p.endswith("/" + suffix))
        and isinstance(e, dict)
        and e.get("version") == t.version
    ]
    if not paths:
        raise Refused(f"{t.name} {t.version} is not in the lockfile")
    meta = registry.npm_version(t.name, t.fixed_in)
    raw_dist = meta.get("dist")
    dist: dict[str, Any] = raw_dist if isinstance(raw_dist, dict) else {}
    tarball, integrity = str(dist.get("tarball", "")), str(dist.get("integrity", ""))
    if meta.get("version") != t.fixed_in or meta.get("name") != t.name:
        raise Refused("the registry returned a different version than the fixed one")
    if meta.get("deprecated"):
        raise Refused("the fixed version is marked as deprecated in the registry")
    if not tarball.startswith(REGISTRY_PREFIX) or not integrity.startswith(("sha512-", "sha384-")):
        raise Refused("the registry did not provide a verifiable link and checksum")
    for p in paths:
        _check_entry(packages[p], meta, t)
    _check_dependents(packages, paths, t)
    for p in paths:
        entry = packages[p]
        entry["version"] = t.fixed_in
        entry["resolved"] = tarball
        entry["integrity"] = integrity
        if isinstance(meta.get("license"), str) and "license" in entry:
            entry["license"] = meta["license"]
    return _dump(data), t.fixed_in


def _check_entry(entry: dict[str, Any], meta: dict[str, Any], t: Target) -> None:
    if "name" in entry or entry.get("link"):
        raise Refused("the package is an alias or a link (workspace)")
    if not str(entry.get("resolved", "")).startswith(REGISTRY_PREFIX):
        raise Refused(
            "the package is not from the npmjs.org registry (git, private registry, file)"
        )
    for key in _DEP_KEYS:
        if (entry.get(key) or {}) != (meta.get(key) or {}):
            raise Refused(
                f"the new version has different dependencies ({key}) – the tree would have to be resolved again"
            )
    if bool(entry.get("hasInstallScript")) != bool(meta.get("hasInstallScript")):
        raise Refused("the new version changes install scripts – check it manually")
    bin_meta = meta.get("bin")
    if isinstance(bin_meta, dict) and (entry.get("bin") or {}) != bin_meta:
        raise Refused("the new version changes executables (bin)")


def _check_dependents(packages: dict[str, Any], paths: list[str], t: Target) -> None:
    for origin, entry in packages.items():
        if not isinstance(entry, dict):
            continue
        keys = (*_DEP_KEYS, "devDependencies") if _is_project(origin) else _DEP_KEYS
        for key in keys:
            spec = (entry.get(key) or {}).get(t.name)
            if spec is None or resolve(packages, origin, t.name) not in paths:
                continue
            who = origin or "package.json"
            try:
                ok = semver.satisfies(t.fixed_in, str(spec))
            except semver.Unsupported:
                raise Refused(f"cannot verify the constraint “{spec}” from {who}") from None
            if not ok:
                raise Refused(
                    f"{who} requires {t.name} {spec}, the fixed version {t.fixed_in} does not satisfy it"
                )
