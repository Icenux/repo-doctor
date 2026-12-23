"""More dependency ecosystems (#166): Composer, Gradle/Maven, Ruby, NuGet, Pipfile, pdm, bun, Pub."""

from __future__ import annotations

from pathlib import Path

import respx

from repo_doctor import deps as D
from repo_doctor.checks.quality import DependencyBotMissing
from repo_doctor.details import ecosystems
from repo_doctor.httpclient import HttpClient
from repo_doctor.models import Severity
from repo_doctor.sbom import purl
from tests.factory import RepoBuilder
from tests.helpers import run
from tests.timing import cpu_budget

COMPOSER_JSON = """{
  "name": "someone/proj",
  "type": "project",
  "require": {"php": ">=8.1", "ext-json": "*", "guzzlehttp/guzzle": "^7.4"},
  "require-dev": {"phpunit/phpunit": "^10"}
}"""
COMPOSER_LOCK = """{
  "packages": [
    {"name": "guzzlehttp/guzzle", "version": "7.4.0"},
    {"name": "someone/local", "version": "dev-main"}
  ],
  "packages-dev": [{"name": "phpunit/phpunit", "version": "v10.5.1"}]
}"""
GEMFILE = 'source "https://rubygems.org"\ngem "rails", "~> 7.1"\ngem "custom", path: "../custom"\n'
GEMFILE_LOCK = """\
PATH
  remote: ../custom
  specs:
    custom (0.1.0)

GEM
  remote: https://rubygems.org/
  specs:
    nokogiri (1.15.4-x86_64-linux)
      racc (~> 1.4)
    racc (1.7.1)
    rails (7.1.2)

PLATFORMS
  x86_64-linux

DEPENDENCIES
  rails (~> 7.1)
  custom!
"""
NUGET_LOCK = """{
  "version": 1,
  "dependencies": {
    "net8.0": {
      "Newtonsoft.Json": {"type": "Direct", "requested": "[12.0.1, )", "resolved": "12.0.1"},
      "System.Memory": {"type": "Transitive", "resolved": "4.5.5"},
      "Moje.Knihovna": {"type": "Project"}
    }
  }
}"""
PIPFILE = '[packages]\nrequests = "*"\ncustom = {git = "https://example.com/x.git"}\n\n[dev-packages]\npytest = "*"\n'
PIPFILE_LOCK = """{
  "_meta": {},
  "default": {
    "requests": {"version": "==2.19.0"},
    "custom": {"git": "https://example.com/x.git", "ref": "abc"}
  },
  "develop": {"pytest": {"version": "==8.0.0"}}
}"""
PDM_LOCK = '[[package]]\nname = "Flask"\nversion = "2.0.0"\n'
BUN_LOCK = """{
  // comment
  "lockfileVersion": 1,
  "workspaces": {"": {"name": "proj", "dependencies": {"lodash": "^4.17.0"}}},
  "packages": {
    "lodash": ["lodash@4.17.20", "", {}, "sha512-x"],
    "@scope/pkg": ["@scope/pkg@1.0.0", "", {}, "sha512-y",],
    "proj-ui": ["proj-ui@workspace:packages/ui"],
  },
}"""
PACKAGE_JSON = '{"name": "proj", "dependencies": {"lodash": "^4.17.0", "missing-pkg": "^1.0.0"}}'
PUBSPEC = "name: app\npublish_to: none\ndependencies:\n  flutter:\n    sdk: flutter\n  http: ^0.13.0\ndev_dependencies:\n  lints: ^3.0.0\n"
PUBSPEC_LOCK = """\
packages:
  http:
    dependency: "direct main"
    description: {name: http, url: "https://pub.dev"}
    source: hosted
    version: "0.12.0"
  lints:
    dependency: "direct dev"
    source: hosted
    version: "3.0.0"
  flutter:
    dependency: "direct main"
    source: sdk
    version: "0.0.0"
  custom:
    dependency: transitive
    source: git
    version: "1.0.0"
sdks:
  dart: ">=3.0.0 <4.0.0"
"""
GRADLE_LOCK = """\
# This is a Gradle generated file for dependency locking.
com.google.guava:guava:31.1-jre=compileClasspath,runtimeClasspath
org.slf4j:slf4j-api:2.0.9=runtimeClasspath
empty=annotationProcessor
"""
CATALOG = """\
[versions]
log4j = "2.14.1"
range = "[1.0,2.0)"

[libraries]
log4j-core = { module = "org.apache.logging.log4j:log4j-core", version.ref = "log4j" }
okhttp = "com.squareup.okhttp3:okhttp:4.9.0"
ranged = { module = "org.example:ranged", version.ref = "range" }
noversion = { group = "org.example", name = "no-version" }
"""
POM = """<project>
  <properties><jackson.version>2.9.8</jackson.version></properties>
  <dependencies>
    <!-- <dependency><groupId>x</groupId><artifactId>commented</artifactId><version>1.0</version></dependency> -->
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>${jackson.version}</version>
    </dependency>
    <dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>[4.0,5.0)</version></dependency>
    <dependency><groupId>org.example</groupId><artifactId>noversion</artifactId></dependency>
  </dependencies>
</project>"""


def _dep_set(data: D.DepsData) -> set[tuple[str, str, str, bool]]:
    return {(d.ecosystem, d.name, d.version, d.direct) for d in data.dependencies}


def test_parsers_and_direct() -> None:
    files = {
        "php/composer.json": COMPOSER_JSON,
        "php/composer.lock": COMPOSER_LOCK,
        "rb/Gemfile": GEMFILE,
        "rb/Gemfile.lock": GEMFILE_LOCK,
        "net/packages.lock.json": NUGET_LOCK,
        "py/Pipfile": PIPFILE,
        "py/Pipfile.lock": PIPFILE_LOCK,
        "pdm/pdm.lock": PDM_LOCK,
        "js/bun.lock": BUN_LOCK,
        "js/package.json": PACKAGE_JSON,
        "dart/pubspec.yaml": PUBSPEC,
        "dart/pubspec.lock": PUBSPEC_LOCK,
        "jvm/gradle.lockfile": GRADLE_LOCK,
        "jvm/gradle/libs.versions.toml": CATALOG,
        "mvn/pom.xml": POM,
        "php/vendor/x/composer.lock": COMPOSER_LOCK.replace("7.4.0", "1.0.0"),
    }
    data = D.collect(list(files), files.get)
    assert _dep_set(data) == {
        ("Packagist", "guzzlehttp/guzzle", "7.4.0", True),
        ("Packagist", "phpunit/phpunit", "10.5.1", True),
        ("RubyGems", "nokogiri", "1.15.4", False),
        ("RubyGems", "racc", "1.7.1", False),
        ("RubyGems", "rails", "7.1.2", True),
        ("NuGet", "Newtonsoft.Json", "12.0.1", True),
        ("NuGet", "System.Memory", "4.5.5", False),
        ("PyPI", "requests", "2.19.0", True),
        ("PyPI", "pytest", "8.0.0", True),
        ("PyPI", "flask", "2.0.0", False),
        ("npm", "lodash", "4.17.20", True),
        ("npm", "@scope/pkg", "1.0.0", False),
        ("Pub", "http", "0.12.0", True),
        ("Pub", "lints", "3.0.0", True),
        ("Maven", "com.google.guava:guava", "31.1-jre", False),
        ("Maven", "org.slf4j:slf4j-api", "2.0.9", False),
        ("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1", True),
        ("Maven", "com.squareup.okhttp3:okhttp", "4.9.0", True),
        ("Maven", "com.fasterxml.jackson.core:jackson-databind", "2.9.8", True),
    }
    assert data.missing_locks == []
    # dev-only: their license is not checked
    assert {("Packagist", "phpunit/phpunit"), ("PyPI", "pytest"), ("Pub", "lints")} <= data.dev_only


def test_missing_locks_only_for_applications() -> None:
    files = {
        "a/composer.json": COMPOSER_JSON,
        "lib/composer.json": COMPOSER_JSON.replace('"type": "project",', ""),
        "b/Gemfile": GEMFILE,
        "gem/Gemfile": GEMFILE,
        "gem/custom.gemspec": "",
        "c/Pipfile": PIPFILE,
        "d/pubspec.yaml": PUBSPEC,
        "pkg/pubspec.yaml": PUBSPEC.replace("publish_to: none\n", ""),
        "e/pom.xml": POM,
    }
    data = D.collect(list(files), files.get)
    assert sorted(data.missing_locks) == [
        ("a/composer.json", "composer.lock"),
        ("b/Gemfile", "Gemfile.lock"),
        ("c/Pipfile", "Pipfile.lock"),
        ("d/pubspec.yaml", "pubspec.lock"),
    ]


def test_invalid_files_are_skipped() -> None:
    files = {
        "composer.lock": "{",
        "packages.lock.json": "[]",
        "Pipfile.lock": "null",
        "bun.lock": "{ nejde",
        "pubspec.lock": "a: [",
        "Pipfile": "[packages",
        "libs.versions.toml": "[[",
        "pubspec.yaml": "- x",
        "composer.json": "[1]",
    }
    data = D.collect(list(files), files.get)
    assert data.dependencies == [] and data.missing_locks == []


def test_jsonc_keeps_strings() -> None:
    assert D.jsonc_loads('{"a": "x // y, ]", /* k */ "b": [1, 2,],}') == {
        "a": "x // y, ]",
        "b": [1, 2],
    }


def test_purl_new_ecosystems() -> None:
    def p(eco: D.OsvEcosystem, name: str, version: str) -> str:
        return purl(D.Dependency(eco, name, version, "x"))

    assert p("Packagist", "guzzlehttp/guzzle", "7.4.0") == "pkg:composer/guzzlehttp/guzzle@7.4.0"
    assert p("Maven", "org.slf4j:slf4j-api", "2.0.9") == "pkg:maven/org.slf4j/slf4j-api@2.0.9"
    assert p("RubyGems", "rails", "7.1.2") == "pkg:gem/rails@7.1.2"
    assert p("NuGet", "Newtonsoft.Json", "12.0.1") == "pkg:nuget/Newtonsoft.Json@12.0.1"
    assert p("Pub", "http", "0.12.0") == "pkg:pub/http@0.12.0"


def test_details_ecosystems() -> None:
    files = {"composer.json": COMPOSER_JSON, "composer.lock": COMPOSER_LOCK, "pom.xml": POM}
    data = D.collect(list(files), files.get)
    infos = {i.name: i for i in ecosystems(list(files), data)}
    assert infos["php"].managers == ["composer"] and infos["php"].total == 2
    assert infos["java"].managers == ["maven"]


@respx.mock
async def test_enrich_new_ecosystems_only_osv() -> None:
    """Registries and licenses don't know the new ecosystems – no query besides OSV, no error."""
    respx.post(D.OSV_BATCH_URL).respond(json={"results": [{"vulns": [{"id": "GHSA-1"}]}, {}]})
    respx.get("https://api.osv.dev/v1/vulns/GHSA-1").respond(json={"summary": "x"})
    data = D.DepsData(
        dependencies=[
            D.Dependency("Packagist", "guzzlehttp/guzzle", "7.4.0", "composer.lock", direct=True),
            D.Dependency("Pub", "http", "0.12.0", "pubspec.lock", direct=True),
        ]
    )
    async with HttpClient() as c:
        await D.enrich(c, data, ttl=0, want_licenses=True, want_registry=True)
    assert [d.name for d in data.vulns] == ["guzzlehttp/guzzle"]
    assert data.errors == [] and data.outdated == [] and data.registry == {}
    assert data.licenses == {}


def _repo(tmp_path: Path, files: dict[str, str]) -> RepoBuilder:
    rb = RepoBuilder.create(tmp_path / "r")
    for path, text in files.items():
        rb.write(path, text)
    rb.commit("deps")
    return rb


def test_lock_drift_new_ecosystems(tmp_path: Path) -> None:
    rb = _repo(
        tmp_path,
        {
            "composer.json": COMPOSER_JSON.replace('"^7.4"', '"^7.4", "monolog/monolog": "^3"'),
            "composer.lock": COMPOSER_LOCK,
            "Gemfile": GEMFILE + 'gem "puma"\n',
            "Gemfile.lock": GEMFILE_LOCK,
            "Pipfile": PIPFILE + "black = '*'\n",
            "Pipfile.lock": PIPFILE_LOCK,
            "pubspec.yaml": PUBSPEC,
            "pubspec.lock": PUBSPEC_LOCK,
            "js/package.json": PACKAGE_JSON,
            "js/bun.lock": BUN_LOCK,
        },
    )
    found = {f.location.path: f.data["missing"] for f in run("deps-lock-drift", rb.path)}
    assert found == {
        "composer.json": ["monolog/monolog"],
        "Gemfile": ["puma"],
        "Pipfile": ["black"],
        "js/package.json": ["missing-pkg"],
    }


def test_lockfile_missing_check(tmp_path: Path) -> None:
    rb = _repo(tmp_path, {"Gemfile": GEMFILE, "composer.json": COMPOSER_JSON})
    paths = sorted(f.location.path or "" for f in run("deps-lockfile-missing", rb.path))
    assert paths == ["Gemfile", "composer.json"]


def test_dependency_bot_new_manifests(tmp_path: Path) -> None:
    for name in ("composer.json", "Gemfile", "pom.xml", "build.gradle.kts", "app/App.csproj"):
        rb = RepoBuilder.create(tmp_path / name.replace("/", "_"))
        rb.write(name, "x").commit("x")
        rb.remote("origin", "https://example.com/someone/proj.git")
        assert run(DependencyBotMissing.id, rb.path), name


def test_jsonc_trailing_comma_is_linear() -> None:
    """Many commas and comments in a row must not slow down reading (no backtracking regex)."""
    import contextlib
    import time

    hostile = "[" + ", /* x */ " * 20000 + "1]"
    start = time.process_time()
    with contextlib.suppress(ValueError):
        D.jsonc_loads(hostile)
    assert time.process_time() - start < cpu_budget(2)
    assert D.jsonc_loads("[1, // k\n /* k */ ]") == [1]


def test_pubspec_yaml_aliases_are_not_expanded() -> None:
    """YAML aliases (billion laughs) are never converted to a string."""
    bomb = "a: &a [x, x, x, x, x, x, x, x, x]\n"
    for i in range(1, 9):
        prev = chr(ord("a") + i - 1)
        cur = chr(ord("a") + i)
        bomb += f"{cur}: &{cur} [*{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}]\n"
    lock = bomb + "packages:\n  http:\n    source: hosted\n    dependency: *i\n    version: *i\n"
    deps, dev = D.parse_pubspec_lock(lock, "pubspec.lock")
    assert deps == [] and dev == set()
    spec = bomb + "publish_to: *i\ndependencies: {http: any}\n"
    assert D.pubspec_info(spec) == ({"http"}, False)
    assert D.pubspec_info("a: [" * 5000) == (set(), False)  # RecursionError / YAMLError


def test_version_catalog_rich_versions_in_versions_table() -> None:
    catalog = """\
[versions]
okhttp = { strictly = "4.12.0" }
retrofit = { require = "2.9.0" }
ranged = { strictly = "[1.0,2.0[" }
[libraries]
okhttp = { module = "com.squareup.okhttp3:okhttp", version.ref = "okhttp" }
retrofit = { module = "com.squareup.retrofit2:retrofit", version.ref = "retrofit" }
ranged = { module = "org.example:ranged", version.ref = "ranged" }
inline = { module = "org.example:inline", version = { prefer = "1.2.3" } }
"""
    deps = D.parse_version_catalog(catalog, "gradle/libs.versions.toml")
    assert {(d.name, d.version) for d in deps} == {
        ("com.squareup.okhttp3:okhttp", "4.12.0"),
        ("com.squareup.retrofit2:retrofit", "2.9.0"),
        ("org.example:inline", "1.2.3"),
    }


def test_fixed_in_for_maven_qualifiers() -> None:
    def maven(version: str, name: str = "com.google.guava:guava") -> D.Dependency:
        return D.Dependency("Maven", name, version, "pom.xml", direct=True)

    def vuln(name: str, *fixed: str) -> D.Vuln:
        return D.Vuln("GHSA-m", Severity.HIGH, fixed={("Maven", name): list(fixed)})

    guava = "com.google.guava:guava"
    spring = "org.springframework:spring-core"
    assert D.fixed_in(maven("31.0-jre"), [vuln(guava, "32.0.0-android")]) == "32.0.0-android"
    assert D.fixed_in(maven("5.3.0.RELEASE", spring), [vuln(spring, "5.2.20", "5.3.18")]) == (
        "5.3.18"
    )
    assert D.fixed_in(maven("2.0-rc1", "x:y"), [vuln("x:y", "2.0")]) == "2.0"
    assert D.fixed_in(maven("2.0", "x:y"), [vuln("x:y", "2.0-rc2")]) is None
    assert D.maven_version_key("1.0-SNAPSHOT") < D.maven_version_key("1.0")  # type: ignore[operator]
    assert D.maven_version_key("1.0") < D.maven_version_key("1.0-sp1")  # type: ignore[operator]
    assert D.maven_version_key("[1,2)") is None
