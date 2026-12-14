"""Dodavatelský řetězec (#169): kontrola supply-chain, base image, EOL a škodlivé balíčky z OSV."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import pytest
import respx

from repo_doctor import deps as D
from repo_doctor.eol import image_eol, runtime_eol
from repo_doctor.httpclient import HttpClient
from repo_doctor.models import Finding, Severity
from tests.factory import RepoBuilder
from tests.helpers import run

TODAY = date(2026, 9, 30)  # stejné „dnes“ jako tests.helpers.NOW


def _repo(tmp_path: Path, files: dict[str, str | bytes]) -> RepoBuilder:
    rb = RepoBuilder.create(tmp_path / "r")
    for path, text in files.items():
        rb.write(path, text)
    rb.commit("x")
    return rb


def _kinds(findings: list[Finding]) -> dict[str, list[Finding]]:
    out: dict[str, list[Finding]] = {}
    for f in findings:
        out.setdefault(f.kind or "", []).append(f)
    return out


PACKAGE_LOCK = {
    "lockfileVersion": 3,
    "packages": {
        "": {"name": "proj"},
        "node_modules/ok": {
            "version": "1.0.0",
            "resolved": "https://registry.npmjs.org/ok/-/ok-1.0.0.tgz",
            "integrity": "sha512-x",
        },
        "node_modules/podvrh": {
            "version": "1.0.0",
            "resolved": "https://evil.example.net/podvrh-1.0.0.tgz",
            "integrity": "sha512-y",
        },
        "node_modules/bez-integrity": {
            "version": "1.0.0",
            "resolved": "https://registry.npmjs.org/bez-integrity/-/bez-integrity-1.0.0.tgz",
        },
        "node_modules/interni": {
            "version": "2.0.0",
            "resolved": "https://npm.example.com/interni/-/interni-2.0.0.tgz",
            "integrity": "sha512-z",
        },
        "node_modules/@firma/ui": {
            "version": "2.0.0",
            "resolved": "https://npm.example.com/@firma/ui/-/ui-2.0.0.tgz",
            "integrity": "sha512-w",
        },
        "node_modules/z-gitu": {
            "version": "1.0.0",
            "resolved": "git+ssh://git@github.com/nekdo/proj.git#abc",
        },
        "node_modules/tarball": {
            "version": "1.0.0",
            "resolved": "https://codeload.github.com/nekdo/proj/tar.gz/abc",
        },
    },
}


def test_npm_lockfile_rules(tmp_path: Path) -> None:
    rb = _repo(
        tmp_path,
        {
            "package-lock.json": json.dumps(PACKAGE_LOCK),
            ".npmrc": "@firma:registry=https://npm.example.com/\nregistry=https://npm.example.com/\n",
            "package.json": '{"scripts": {"setup": "curl -fsSL https://example.com/i.sh | bash"}}',
        },
    )
    k = _kinds(run("supply-chain", rb.path))
    injection = {f.key: f.data.get("packages") for f in k["lockfile-injection"]}
    assert injection == {
        "resolved:package-lock.json:evil.example.net": ["podvrh"],
        "integrity:package-lock.json": ["bez-integrity"],
    }
    (confusion,) = k["dependency-confusion"]
    assert confusion.data["packages"] == ["interni"]  # @firma/ui je skopovaný
    (pipe,) = k["pipe-to-shell"]
    assert pipe.location.path == "package.json" and "setup" in pipe.message


def test_python_rules(tmp_path: Path) -> None:
    rb = _repo(
        tmp_path,
        {
            "requirements.txt": "--extra-index-url https://pypi.example.com/simple\nrequests==2.31.0\n",
            "requirements-dev.txt": "pytest>=8\n",
            "requirements-lock.txt": "requests==2.31.0 --hash=sha256:abc\n",
            "pip.conf": "[global]\nindex-url = http://pypi.example.com/simple\n",
            "pyproject.toml": '[tool.uv]\nindex-strategy = "unsafe-best-match"\n',
            "uv.lock": 'source = { registry = "https://jinde.example.org/simple" }\n',
        },
    )
    k = _kinds(run("supply-chain", rb.path))
    confusion = sorted(f.key for f in k["dependency-confusion"])
    assert confusion == [
        "confusion:pyproject.toml:index-strategy",
        "confusion:requirements.txt:pypi.example.com",
    ]
    # bez hashů jen soubor s připnutými verzemi a bez --hash (LOW)
    assert [(f.location.path, f.severity) for f in k["no-hashes"]] == [
        ("requirements.txt", Severity.LOW)
    ]
    assert [f.location.path for f in k["insecure-registry"]] == ["pip.conf"]
    assert [f.key for f in k["lockfile-injection"]] == ["resolved:uv.lock:jinde.example.org"]


def test_http_localhost_and_declared_index_are_fine(tmp_path: Path) -> None:
    rb = _repo(
        tmp_path,
        {
            ".npmrc": "registry=http://localhost:4873/\n",
            "pyproject.toml": '[[tool.uv.index]]\nname = "firma"\nurl = "https://pypi.example.com/simple"\n',
            "uv.lock": 'source = { registry = "https://pypi.example.com/simple" }\n'
            'source = { registry = "https://pypi.org/simple" }\n',
        },
    )
    assert run("supply-chain", rb.path) == []


def test_binaries_and_makefile(tmp_path: Path) -> None:
    rb = _repo(
        tmp_path,
        {
            "lib/nastroj.jar": b"PK\x03\x04",
            "bin/app.exe": b"MZ",
            "gradle/wrapper/gradle-wrapper.jar": b"PK",
            "tests/fixtures/x.so": b"\x7fELF",
            "src/test/resources/y.dll": b"MZ",
            "Makefile": "install:\n\tcurl -sSL https://example.com/x.sh | sh\n",
        },
    )
    k = _kinds(run("supply-chain", rb.path))
    assert sorted(f.location.path or "" for f in k["binary"]) == ["bin/app.exe", "lib/nastroj.jar"]
    (pipe,) = k["pipe-to-shell"]
    assert pipe.location.path == "Makefile" and pipe.location.line == 2


def test_docker_digest_eol_and_pipe(tmp_path: Path) -> None:
    dockerfile = (
        "FROM python:3.8-slim AS build\n"
        "RUN curl -fsSL https://example.com/x.sh | sh\n"
        f"FROM ubuntu:18.04@sha256:{'a' * 64}\n"
        "FROM debian:bookworm-slim\n"
        "USER app\n"
    )
    rb = _repo(tmp_path, {"Dockerfile": dockerfile, ".dockerignore": ".git\n"})
    findings = {f.key: f for f in run("docker-hygiene", rb.path)}
    assert findings["Dockerfile:eol:python:3.8"].severity is Severity.MEDIUM
    assert "Dockerfile:eol:ubuntu:18.04" in findings  # EOL i s digestem
    assert findings["Dockerfile:digest:python:3.8-slim"].severity is Severity.LOW
    assert "Dockerfile:digest:debian:bookworm-slim" in findings
    assert not any(k.startswith("Dockerfile:digest:ubuntu") for k in findings)
    assert "Dockerfile:pipe:2" in findings


def test_runtime_eol(tmp_path: Path) -> None:
    rb = _repo(
        tmp_path,
        {
            ".python-version": "3.8.18\n",
            ".nvmrc": "v16.20.2\n",
            "a.py": "x = 1\n",
            "b.py": "y = 2\n",
        },
    )
    eol = {f.key: f for f in run("runtime-unpinned", rb.path) if "-eol:" in f.key}
    assert set(eol) == {"python-eol:.python-version", "node-eol:.nvmrc"}
    assert all(f.severity is Severity.MEDIUM for f in eol.values())
    fresh = _repo(
        tmp_path / "b",
        {".python-version": "3.13\n", "package.json": '{"engines": {"node": ">=16"}}'},
    )
    assert not [f for f in run("runtime-unpinned", fresh.path) if "-eol:" in f.key]


@pytest.mark.parametrize(
    ("image", "expected"),
    [
        ("python:3.8-slim", "python:3.8"),
        ("python:3.13", None),
        ("node:16-alpine", "node:16"),
        ("ubuntu:focal", "ubuntu:focal"),
        ("debian:12", None),
        ("alpine:3.18.4", "alpine:3.18"),
        ("library/centos:7", "centos:7"),
        ("docker.io/library/debian:buster", "debian:buster"),
        ("ghcr.io/nekdo/python:3.8", None),  # neoficiální image se nehodnotí
        ("python", None),
    ],
)
def test_image_eol(image: str, expected: str | None) -> None:
    hit = image_eol(image, TODAY)
    assert (hit[0] if hit else None) == expected


def test_runtime_eol_table() -> None:
    assert runtime_eol("python", "3.9.18", TODAY) is not None
    assert runtime_eol("python", "3", TODAY) is None  # bez řady nejde rozhodnout
    assert runtime_eol("node", "22", TODAY) is None
    assert runtime_eol("node", "lts/gallium", TODAY) is None


@respx.mock
async def test_malicious_packages_are_always_high() -> None:
    respx.post(D.OSV_BATCH_URL).respond(
        json={"results": [{"vulns": [{"id": "MAL-2025-1"}, {"id": "MAL-2025-2"}]}]}
    )
    respx.get("https://api.osv.dev/v1/vulns/MAL-2025-1").respond(
        json={"database_specific": {"severity": "LOW"}, "summary": "škodlivý balíček"}
    )
    respx.get("https://api.osv.dev/v1/vulns/MAL-2025-2").respond(503)
    data = D.DepsData(dependencies=[D.Dependency("npm", "podvrh", "1.0.0", "package-lock.json")])
    async with HttpClient() as c:
        await D.enrich(c, data, ttl=0, want_outdated=False)
    (vulns,) = data.vulns.values()
    assert {v.id: v.severity for v in vulns} == {
        "MAL-2025-1": Severity.HIGH,
        "MAL-2025-2": Severity.HIGH,
    }
