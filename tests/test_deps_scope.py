"""#254: direct / transitive and runtime / development dependency in deps-vulnerable."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import respx

from repo_doctor import deps as D
from repo_doctor.httpclient import HttpClient
from repo_doctor.models import Severity
from tests.factory import RepoBuilder
from tests.helpers import run


def _collect(files: dict[str, str]) -> dict[str, tuple[str, str]]:
    data = D.collect(list(files), files.get)
    return {d.name: (d.relation, d.scope) for d in data.dependencies}


PACKAGE_JSON = json.dumps(
    {"dependencies": {"express": "^4"}, "devDependencies": {"jest": "^29", "both": "^1"}}
)
PKG_LOCK_V3 = json.dumps(
    {
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "app"},
            "node_modules/express": {"version": "4.18.0"},
            "node_modules/qs": {"version": "6.9.0"},
            "node_modules/jest": {"version": "29.0.0", "dev": True},
            "node_modules/babel": {"version": "7.0.0", "dev": True},
            "node_modules/fsevents": {"version": "2.3.0", "devOptional": True},
            # the same package once dev, once runtime → runtime
            "node_modules/jest/node_modules/ms": {"version": "2.1.0", "dev": True},
            "node_modules/ms": {"version": "2.1.0"},
            "node_modules/both": {"version": "1.0.0"},
        },
    }
)


def test_package_lock_dev_flag_and_direct() -> None:
    got = _collect({"package.json": PACKAGE_JSON, "package-lock.json": PKG_LOCK_V3})
    assert got == {
        "express": ("direct", "runtime"),
        "qs": ("transitive", "runtime"),
        "jest": ("direct", "dev"),
        "babel": ("transitive", "dev"),
        "fsevents": ("transitive", "runtime"),
        "ms": ("transitive", "runtime"),
        "both": (
            "direct",
            "runtime",
        ),  # in devDependencies, but the lockfile installs it in production too
    }


def test_package_lock_v1_tree() -> None:
    lock = json.dumps(
        {
            "lockfileVersion": 1,
            "dependencies": {
                "express": {"version": "4.18.0", "dependencies": {"qs": {"version": "6.9.0"}}},
                "jest": {"version": "29.0.0", "dev": True},
            },
        }
    )
    got = _collect({"package-lock.json": lock})
    # without package.json it is unknown what is direct → "unknown", not a guess; nested is always transitive
    assert got == {
        "express": ("unknown", "runtime"),
        "qs": ("transitive", "runtime"),
        "jest": ("unknown", "dev"),
    }


def test_package_lock_nested_copy_of_direct_name_is_transitive() -> None:
    """A direct `uuid` at the top level; an older `uuid` nested in another package is transitive."""
    lock = json.dumps(
        {
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "app"},
                "node_modules/uuid": {"version": "9.0.1"},
                "node_modules/gaxios/node_modules/uuid": {"version": "8.3.2"},
                "node_modules/a/node_modules/uuid": {
                    "version": "9.0.1"
                },  # also at the top → direct
            },
        }
    )
    data = D.collect(
        ["package.json", "package-lock.json"],
        {
            "package.json": json.dumps({"dependencies": {"uuid": "^9"}}),
            "package-lock.json": lock,
        }.get,
    )
    got = {d.version: (d.relation, d.direct) for d in data.dependencies}
    assert got == {"9.0.1": ("direct", True), "8.3.2": ("transitive", False)}


UV_LOCK = """\
version = 1

[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }
dependencies = [{ name = "requests" }]

[package.optional-dependencies]
fast = [{ name = "orjson" }]

[package.dev-dependencies]
dev = [{ name = "pytest" }, { name = "requests" }]

[[package]]
name = "requests"
version = "2.19.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "urllib3" }]

[[package]]
name = "urllib3"
version = "1.26.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "orjson"
version = "3.0.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "pytest"
version = "8.0.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "Pluggy" }]

[[package]]
name = "pluggy"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "orphan"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }
"""

PYPROJECT = """\
[project]
name = "app"
dependencies = ["requests>=2"]

[project.optional-dependencies]
fast = ["orjson"]

[dependency-groups]
dev = ["pytest"]
"""


def test_uv_lock_graph() -> None:
    got = _collect({"pyproject.toml": PYPROJECT, "uv.lock": UV_LOCK})
    assert got == {
        "requests": ("direct", "runtime"),
        "urllib3": ("transitive", "runtime"),
        "orjson": ("direct", "runtime"),  # project extra = runtime
        "pytest": ("direct", "dev"),
        "pluggy": ("transitive", "dev"),
        "orphan": ("transitive", "unknown"),  # nothing leads to it
    }


def test_poetry_and_pdm_groups() -> None:
    poetry = """\
[[package]]
name = "flask"
version = "2.0.0"
groups = ["main"]

[[package]]
name = "black"
version = "22.0.0"
groups = ["dev", "lint"]

[[package]]
name = "old-dev"
version = "1.0.0"
category = "dev"

[[package]]
name = "old-main"
version = "1.0.0"
category = "main"

[[package]]
name = "lonely"
version = "1.0.0"
"""
    pdm = '[[package]]\nname = "rich"\nversion = "13.0.0"\ngroups = ["default"]\n'
    got = _collect({"poetry.lock": poetry, "sub/pdm.lock": pdm})
    assert {n: s for n, (_r, s) in got.items()} == {
        "flask": "runtime",
        "black": "dev",
        "old-dev": "dev",
        "old-main": "runtime",
        "lonely": "unknown",
        "rich": "runtime",
    }


def test_pipfile_composer_pubspec() -> None:
    pipfile_lock = json.dumps(
        {
            "default": {"django": {"version": "==3.0.0"}, "six": {"version": "==1.16.0"}},
            "develop": {"pytest": {"version": "==7.0.0"}, "six": {"version": "==1.16.0"}},
        }
    )
    pipfile = '[packages]\ndjango = "*"\n[dev-packages]\npytest = "*"\n'
    composer_lock = json.dumps(
        {
            "packages": [{"name": "slim/slim", "version": "4.0.0"}],
            "packages-dev": [{"name": "phpunit/phpunit", "version": "9.0.0"}],
        }
    )
    composer_json = json.dumps({"require": {"slim/slim": "^4"}})
    pubspec_lock = (
        "packages:\n"
        '  http:\n    dependency: "direct main"\n    source: hosted\n    version: "1.0.0"\n'
        '  test:\n    dependency: "direct dev"\n    source: hosted\n    version: "1.2.0"\n'
        '  meta:\n    dependency: transitive\n    source: hosted\n    version: "1.9.0"\n'
    )
    got = _collect(
        {
            "Pipfile": pipfile,
            "Pipfile.lock": pipfile_lock,
            "php/composer.json": composer_json,
            "php/composer.lock": composer_lock,
            "app/pubspec.lock": pubspec_lock,
        }
    )
    assert got == {
        "django": ("direct", "runtime"),
        "pytest": ("direct", "dev"),
        "six": ("transitive", "runtime"),  # in both default and develop → runtime
        "slim/slim": ("direct", "runtime"),
        "phpunit/phpunit": ("transitive", "dev"),
        "http": ("direct", "runtime"),
        "test": ("direct", "dev"),
        "meta": ("transitive", "unknown"),
    }


def test_formats_without_info_stay_unknown() -> None:
    yarn = 'jest@^29:\n  version "29.0.0"\n\nms@^2:\n  version "2.1.0"\n'
    cargo = '[[package]]\nname = "serde"\nversion = "1.0.0"\nsource = "registry+x"\n'
    gradle = "com.google:guava:31.0=runtimeClasspath\n"
    got = _collect(
        {
            "package.json": json.dumps({"devDependencies": {"jest": "^29"}}),
            "yarn.lock": yarn,
            "rust/Cargo.lock": cargo,
            "java/gradle.lockfile": gradle,
        }
    )
    assert got == {
        "jest": ("direct", "dev"),  # from package.json
        "ms": ("transitive", "unknown"),  # yarn.lock does not mark dev packages
        "serde": ("unknown", "unknown"),  # without Cargo.toml we do not know what is direct
        "com.google:guava": ("unknown", "unknown"),  # Maven: we do not read build.gradle
    }


def _dep(relation: D.Relation, scope: D.Scope) -> D.Dependency:
    name = f"p-{relation}-{scope}"
    direct = relation == "direct"
    return D.Dependency(
        "npm", name, "1.0.0", "package-lock.json", direct, relation=relation, scope=scope
    )


@pytest.mark.parametrize(
    ("relation", "scope", "osv", "expected"),
    [
        ("direct", "runtime", Severity.HIGH, Severity.HIGH),
        ("unknown", "unknown", Severity.HIGH, Severity.HIGH),  # unknown → not lowered
        ("transitive", "runtime", Severity.HIGH, Severity.HIGH),  # runs in production → unchanged
        ("transitive", "unknown", Severity.HIGH, Severity.HIGH),  # usage unknown → unchanged
        ("direct", "dev", Severity.MEDIUM, Severity.LOW),
        ("direct", "dev", Severity.HIGH, Severity.MEDIUM),
        ("transitive", "dev", Severity.HIGH, Severity.MEDIUM),  # only by one level
        ("transitive", "dev", Severity.LOW, Severity.LOW),
    ],
)
def test_vulnerable_severity_lowered(
    tmp_path: Path, relation: D.Relation, scope: D.Scope, osv: Severity, expected: Severity
) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("README.md", "x").commit()
    dep = _dep(relation, scope)
    data = D.DepsData(dependencies=[dep], vulns={dep: [D.Vuln("GHSA-1", osv)]}, network_done=True)
    (f,) = run("deps-vulnerable", rb.path, deps=data)
    assert f.severity is expected
    assert f.data["relation"] == relation and f.data["scope"] == scope
    assert f.data["osv_severity"] == osv.value
    assert f.key == f"npm:{dep.name}:1.0.0"  # key unchanged
    assert ("one level lower" in f.message) is (expected is not osv)


def test_vulnerable_message_and_malicious(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("README.md", "x").commit()
    mal = _dep("transitive", "dev")
    tr = _dep("transitive", "runtime")
    unk = _dep("unknown", "unknown")
    action = D.Dependency("GitHub Actions", "tj-actions/changed-files", "45", "ci.yml")
    data = D.DepsData(
        dependencies=[mal, tr, unk],
        vulns={
            mal: [D.Vuln("MAL-2025-1", Severity.LOW)],
            tr: [D.Vuln("GHSA-2", Severity.HIGH)],
            unk: [D.Vuln("GHSA-3", Severity.MEDIUM)],
            action: [D.Vuln("GHSA-4", Severity.HIGH)],
        },
        network_done=True,
    )
    out = {f.data["package"]: f for f in run("deps-vulnerable", rb.path, deps=data)}
    assert out[mal.name].severity is Severity.HIGH  # a malicious package is always HIGH
    assert out[tr.name].severity is Severity.HIGH  # a transitive runtime one keeps its severity
    assert out[tr.name].message == f"{tr.name} 1.0.0 (npm, transitive, runtime): GHSA-2"
    dev = out[mal.name].message  # MAL- on a dev transitive one: no note about lowering
    assert "one level lower" not in dev
    assert "unknown if direct, unknown if development" in out[unk.name].message
    act = out["tj-actions/changed-files"]
    assert act.severity is Severity.HIGH
    assert act.message == "tj-actions/changed-files 45 (GitHub Actions): GHSA-4"


@respx.mock
async def test_scope_survives_enrich(tmp_path: Path) -> None:
    """Parsed lockfile → OSV query (respx) → finding with dependency details."""
    data = D.collect(
        ["package.json", "package-lock.json"],
        {"package.json": PACKAGE_JSON, "package-lock.json": PKG_LOCK_V3}.get,
    )
    order = [d.name for d in data.dependencies]
    respx.post(D.OSV_BATCH_URL).respond(
        json={"results": [{"vulns": [{"id": "GHSA-9"}]} if n == "babel" else {} for n in order]}
    )
    respx.get("https://api.osv.dev/v1/vulns/GHSA-9").respond(
        json={"database_specific": {"severity": "HIGH"}}
    )
    async with HttpClient() as c:
        await D.enrich(c, data, ttl=0, want_outdated=False)
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("README.md", "x").commit()
    (f,) = run("deps-vulnerable", rb.path, deps=data)
    assert f.severity is Severity.MEDIUM
    assert (f.data["relation"], f.data["scope"]) == ("transitive", "dev")
