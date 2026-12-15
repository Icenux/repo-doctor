"""Šablony pro automatické opravy. Každou jde přepsat souborem se stejným názvem v `templates_dir`."""

from __future__ import annotations

from pathlib import Path
from string import Template

from repo_doctor.ecosystem import Ecosystem
from repo_doctor.i18n import N_, _
from repo_doctor.paths import expand_path

LICENSES: dict[str, str] = {
    "MIT": """\
MIT License

Copyright (c) $year $author

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
""",
    "ISC": """\
ISC License

Copyright (c) $year $author

Permission to use, copy, modify, and/or distribute this software for any
purpose with or without fee is hereby granted, provided that the above
copyright notice and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
""",
    "BSD-2-Clause": """\
BSD 2-Clause License

Copyright (c) $year, $author

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
""",
    "Unlicense": """\
This is free and unencumbered software released into the public domain.

Anyone is free to copy, modify, publish, use, compile, sell, or distribute
this software, either in source code form or as a compiled binary, for any
purpose, commercial or non-commercial, and by any means.

For more information, please refer to <https://unlicense.org>
""",
}

README = N_(
    """\
# $name

Krátký popis projektu.

## Instalace

$install

## Použití

TODO

## Licence

Viz soubor LICENSE.
"""
)

INSTALL = {
    Ecosystem.PYTHON: "```sh\nuv sync\n```",
    Ecosystem.NODE: "```sh\nnpm ci\n```",
    Ecosystem.RUST: "```sh\ncargo build --release\n```",
    Ecosystem.GO: "```sh\ngo build ./...\n```",
}

# příkaz podle souboru, který správce balíčků v repu nechává (první shoda vyhrává, #197)
_INSTALL_BY_FILE: dict[Ecosystem, tuple[tuple[str, str], ...]] = {
    Ecosystem.PYTHON: (
        ("uv.lock", "uv sync"),
        ("poetry.lock", "poetry install"),
        ("pdm.lock", "pdm install"),
        ("Pipfile", "pipenv install"),
        ("requirements.txt", "python -m pip install -r requirements.txt"),
        ("pyproject.toml", "python -m pip install -e ."),
        ("setup.py", "python -m pip install -e ."),
    ),
    Ecosystem.NODE: (
        ("pnpm-lock.yaml", "pnpm install --frozen-lockfile"),
        ("yarn.lock", "yarn install --frozen-lockfile"),
        ("bun.lockb", "bun install"),
        ("package-lock.json", "npm ci"),
        ("package.json", "npm install"),
    ),
}


def install_command(eco: Ecosystem | None, top_level: set[str]) -> str:
    """Instalační blok do README podle souborů v kořeni repa (bez `uv`, když ho repo nepoužívá)."""
    if eco is None:
        return "TODO"
    for name, cmd in _INSTALL_BY_FILE.get(eco, ()):
        if name in top_level:
            return f"```sh\n{cmd}\n```"
    return INSTALL.get(eco, "TODO")


PRECOMMIT_BASE = N_(
    """\
# Vygenerováno repo-doctorem – uprav podle potřeby, pak `pre-commit install`.
repos:
  - repo: https://github.com/pre-commit/pre-commit-hooks
    rev: cef0300fd0fc4d2a87a85fa2093c6b283ea36f4b  # frozen: v5.0.0
    hooks:
      - id: trailing-whitespace
      - id: end-of-file-fixer
      - id: check-added-large-files
        args: ["--maxkb=1024"]
      - id: check-merge-conflict
      - id: detect-private-key
  - repo: https://github.com/gitleaks/gitleaks
    rev: 43fae355e6fe4d99d2a7b240a224b85e2903aeb4  # frozen: v8.21.2
    hooks:
      - id: gitleaks
"""
)
PRECOMMIT_PYTHON = """\
  - repo: https://github.com/astral-sh/ruff-pre-commit
    rev: 0710b94280408eef12748cde4782972942370ad2  # frozen: v0.8.0
    hooks:
      - id: ruff
        args: ["--fix"]
      - id: ruff-format
"""
PRECOMMIT_NODE = """\
  - repo: https://github.com/pre-commit/mirrors-eslint
    rev: 0f0aa560c851e4816dc1fa6c5951aba70bc7b780  # frozen: v9.15.0
    hooks:
      - id: eslint
"""

CI: dict[str, str] = {
    "python": """\
name: CI
on:
  push:
    branches: [main]
  pull_request:
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6
      - uses: actions/setup-python@ece7cb06caefa5fff74198d8649806c4678c61a1 # v6
        with:
          python-version: "3.12"
      - run: |
          python -m pip install --upgrade pip ruff pytest
          if [ -f requirements.txt ]; then python -m pip install -r requirements.txt; fi
          if [ -f pyproject.toml ] || [ -f setup.py ]; then python -m pip install -e .; fi
      - run: ruff check .
      - run: pytest
""",
    "node": """\
name: CI
on:
  push:
    branches: [main]
  pull_request:
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6
      - uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4
        with:
          node-version: 22
          cache: npm
      - run: npm ci
      - run: npm run lint --if-present
      - run: npm test --if-present
""",
    "rust": """\
name: CI
on:
  push:
    branches: [main]
  pull_request:
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6
      - uses: dtolnay/rust-toolchain@e3de266d830a87de7ef0d2a8fd0427848d6e58f1 # stable
        with:
          toolchain: stable
          components: clippy, rustfmt
      - run: cargo fmt --check
      - run: cargo clippy -- -D warnings
      - run: cargo test
""",
    "go": """\
name: CI
on:
  push:
    branches: [main]
  pull_request:
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6
      - uses: actions/setup-go@40f1582b2485089dde7abd97c1529aa768e1baff # v5
        with:
          go-version: stable
      - run: go vet ./...
      - run: go test ./...
""",
    "generic": N_(
        """\
name: CI
on:
  push:
    branches: [main]
  pull_request:
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6
      - run: echo "Doplň lint a testy projektu."
"""
    ),
}

DOCKERIGNORE = N_(
    """\
# Vygenerováno repo-doctorem
.git
.gitignore
.env
.env.*
!.env.example
**/__pycache__
**/.venv
**/node_modules
**/target
dist
build
*.log
.DS_Store
"""
)


def load(name: str, default: str, templates_dir: str | None) -> Template:
    """Vrátí šablonu; uživatelská verze v `templates_dir/<name>` má přednost."""
    if templates_dir:
        custom = expand_path(templates_dir) / name
        try:
            if custom.is_file():
                return Template(custom.read_text("utf-8"))
        except OSError:
            pass
    return Template(_(default))


def render(template: str, default: str, templates_dir: str | None, **values: str) -> str:
    return load(template, default, templates_dir).safe_substitute(**values)


def templates_path(templates_dir: str | None) -> Path | None:
    return expand_path(templates_dir) if templates_dir else None
