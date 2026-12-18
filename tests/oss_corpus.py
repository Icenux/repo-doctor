"""Ruční měření přesnosti na připnutých veřejných projektech (#256) – mimo CI.

    python -m tests.oss_corpus [--workdir SLOŽKA] [--gitleaks]

Stáhne každý projekt přesně na připnutý commit (`git fetch --depth 1`, jen git), naskenuje
ho offline a vypíše rozdíl proti označeným očekáváním: plané nálezy, chybějící nálezy
a souhrn přesnosti a úplnosti. Skončí kódem 1, když se něco liší.

Síť potřebuje jen stažení; testy tenhle modul nevolají (pytest ho nesbírá – nezačíná
`test_`). Domov, konfigurace i cache běží v pracovní složce, nikdy nad skutečnou
konfigurací. Očekávání jsou ručně posouzená: co je skutečný nález podle záměru kontroly,
ne jen opis posledního výsledku. Po vědomé změně kontroly je uprav tady.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from tests.corpus import CERTAIN, GUESS, Case, Expect, H, L, M, evaluate, summarize

# kontroly nad obsahem souborů – nezávisí na hloubce historie ani na hostingu
FOCUS = (
    "autorun-files",
    "ci-security",
    "code-risks",
    "compose-risks",
    "deps-lockfile-missing",
    "docker-hygiene",
    "env-committed",
    "iac-risks",
    "js-risks",
    "line-endings",
    "personal-data",
    "python-risks",
    "scan-incomplete",
    "secrets-history",
    "secrets-tree",
    "shell-risks",
    "supply-chain",
    "tests-not-in-ci",
    "trojan-source",
)
UNPINNED_M = Expect("ci-security", severity=M, confidence=CERTAIN, kind="unpinned")
UNPINNED_L = Expect("ci-security", severity=L, confidence=CERTAIN, kind="unpinned")


@dataclass(frozen=True)
class Project:
    slug: str
    branch: str
    sha: str
    shape: str
    expect: tuple[Expect, ...] = ()
    forbid: tuple[Expect, ...] = ()

    @property
    def name(self) -> str:
        return self.slug.split("/")[-1]

    @property
    def url(self) -> str:
        return f"https://github.com/{self.slug}"

    def case(self) -> Case:
        return Case(self.name, self.shape, lambda rb: None, FOCUS, self.expect, self.forbid)


PROJECTS: tuple[Project, ...] = (
    Project(
        "pallets/flask",
        "main",
        "49943b5a94413a530761350f04e896f76e8d620e",
        "Python knihovna: ukázkové klíče v návodu, testovací .env, exec konfigurace",
        expect=(
            Expect("autorun-files", ".devcontainer/devcontainer.json", M, CERTAIN),
            Expect("env-committed", "tests/test_apps/.env", L, GUESS),
            Expect("personal-data", "docs/cli.rst", L, CERTAIN),
            Expect("python-risks", "src/flask/app.py", L, CERTAIN),
            Expect("python-risks", "src/flask/cli.py", M, CERTAIN),
            Expect("python-risks", "src/flask/config.py", M, CERTAIN),
            *(Expect("secrets-tree", "docs/config.rst", L, GUESS),) * 2,
            Expect("secrets-tree", "docs/tutorial/deploy.rst", L, GUESS),
            Expect(
                "supply-chain", "examples/celery/requirements.txt", L, CERTAIN, kind="no-hashes"
            ),
        ),
    ),
    Project(
        "expressjs/express",
        "master",
        "43fca52d28a422c8be48fd489cbd4f2d6152bab6",
        "npm knihovna bez lockfile",
        expect=(Expect("deps-lockfile-missing", "package.json", L, CERTAIN),),
    ),
    Project(
        "spf13/cobra",
        "main",
        "27be41434d8149d6d08273b751ec070ad9bf6479",
        "Go knihovna, CI s akcemi podle tagu",
        expect=((UNPINNED_M,) * 2 + (UNPINNED_L,) * 8),
    ),
    Project(
        "BurntSushi/ripgrep",
        "master",
        "3e85c6c148fdce38a99ceeb9d2780dc7b03b4a4f",
        "Rust nástroj: testovací data v archivech, cesty v testech, CRLF v datech, skripty v ci/",
        expect=(
            *(UNPINNED_M,) * 10,
            *(UNPINNED_L,) * 10,
            Expect("line-endings", "benchsuite/runs/2016-09-17-ubuntu1604-ec2/raw.csv", L),
            Expect("personal-data", "crates/ignore/src/gitignore.rs", L, CERTAIN),
            Expect("personal-data", "crates/ignore/src/overrides.rs", L, CERTAIN),
            Expect("personal-data", "crates/printer/src/json.rs", L, CERTAIN),
            Expect("personal-data", "crates/printer/src/summary.rs", L, CERTAIN),
            Expect("scan-incomplete", None, M, CERTAIN),
            Expect("shell-risks", "ci/test-complete", L, CERTAIN),
            Expect("shell-risks", "ci/utils.sh", L, CERTAIN),
        ),
    ),
    Project(
        "slimphp/Slim",
        "4.x",
        "7b020de7d22e511414fe69c7c3af913c049f6075",
        "PHP knihovna bez composer.lock",
        expect=((UNPINNED_M,) * 2 + (UNPINNED_L,)),
    ),
    Project(
        "GoogleCloudPlatform/microservices-demo",
        "main",
        "bf5eb8237cf98aa42c3c94fd331c038738843646",
        "monorepo služeb: Dockerfile bez USER, tfvars se zástupnými hodnotami, workflow_run",
        expect=(
            Expect("ci-security", ".github/workflows/ci-pr.yaml", L, kind="persist-credentials"),
            Expect(
                "ci-security", ".github/workflows/deploy-pr.yaml", H, kind="pull_request_target"
            ),
            Expect(
                "ci-security", ".github/workflows/deploy-pr.yaml", M, kind="persist-credentials"
            ),
            *(UNPINNED_M,) * 14,
            *(UNPINNED_L,) * 16,
            Expect("docker-hygiene", ".dockerignore", L),
            *(
                Expect("docker-hygiene", f"src/{svc}/Dockerfile", M)
                for svc in (
                    "adservice",
                    "checkoutservice",
                    "checkoutservice",
                    "currencyservice",
                    "emailservice",
                    "frontend",
                    "frontend",
                    "loadgenerator",
                    "paymentservice",
                    "productcatalogservice",
                    "productcatalogservice",
                    "recommendationservice",
                    "shippingservice",
                    "shippingservice",
                    "shoppingassistantservice",
                )
            ),
            Expect("docker-hygiene", "src/cartservice/src/Dockerfile.debug", M),
            Expect("env-committed", "terraform/terraform.tfvars", L, GUESS),
            Expect(
                "iac-risks", "kustomize/components/google-cloud-operations/otel-collector.yaml", L
            ),
            Expect("python-risks", "src/shoppingassistantservice/shoppingassistantservice.py", L),
            Expect("shell-risks", ".deploystack/test", L),
            *(
                Expect("supply-chain", f"src/{svc}/requirements.txt", L, kind="no-hashes")
                for svc in (
                    "emailservice",
                    "loadgenerator",
                    "recommendationservice",
                    "shoppingassistantservice",
                )
            ),
        ),
    ),
)


def _git(*args: str, cwd: Path) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, timeout=600)


def fetch(project: Project, root: Path) -> Path:
    """Mělký klon přesně na připnutý commit (už stažený se jen přepne zpět)."""
    path = root / project.name
    if not (path / ".git").is_dir():
        path.mkdir(parents=True, exist_ok=True)
        _git("init", "-q", "-b", project.branch, cwd=path)
        _git("remote", "add", "origin", project.url, cwd=path)
    _git("fetch", "-q", "--depth", "1", "origin", project.sha, cwd=path)
    _git("checkout", "-q", "-B", project.branch, project.sha, cwd=path)
    return path


def _isolate(home: Path) -> None:
    """Sken nikdy nad skutečnou konfigurací: vlastní HOME, XDG a globální git config."""
    home.mkdir(parents=True, exist_ok=True)
    gitconfig = home / "gitconfig"
    gitconfig.write_text("[user]\n\tname = User\n\temail = user@user.abc\n")
    os.environ.update(
        HOME=str(home),
        XDG_CONFIG_HOME=str(home / ".config"),
        XDG_CACHE_HOME=str(home / ".cache"),
        XDG_DATA_HOME=str(home / ".local/share"),
        XDG_STATE_HOME=str(home / ".local/state"),
        GIT_CONFIG_GLOBAL=str(gitconfig),
        GIT_CONFIG_NOSYSTEM="1",
        REPO_DOCTOR_LANG="cs",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--workdir", type=Path, help="kam stahovat (výchozí: dočasná složka)")
    parser.add_argument(
        "--gitleaks", action="store_true", help="tajemství hledat gitleaksem, je-li v PATH"
    )
    args = parser.parse_args(argv)
    work = args.workdir or Path(tempfile.mkdtemp(prefix="rd-oss-"))
    _isolate(work / "home")

    import pytest

    from repo_doctor.config import Config, RootConfig
    from repo_doctor.forges.urls import SshConfig
    from repo_doctor.scanner import Scanner, ScanOptions

    patch = pytest.MonkeyPatch()
    if not args.gitleaks:  # stejný skener jako v testech, výsledek nezávisí na stroji
        patch.setattr("repo_doctor.secrets_scan.gitleaks_available", lambda: False)
        patch.setattr("repo_doctor.checks.secrets.gitleaks_available", lambda: False)

    root = work / "projekty"
    for project in PROJECTS:
        print(f"stahuji {project.slug}@{project.sha[:12]}", file=sys.stderr)
        fetch(project, root)
    cfg = Config(roots=[RootConfig(path=str(root))])
    options = ScanOptions(offline=True, use_forges=False, only=list(FOCUS), jobs=2)
    result = asyncio.run(Scanner(cfg, options, ssh_config=SshConfig()).run())
    by_name = {Path(r.path).name: r.findings for r in result.repos}

    outcomes = []
    for project in PROJECTS:
        case = project.case()
        out = evaluate(case, by_name.get(project.name, []))
        outcomes.append(out)
        state = "OK" if not out.false_pos and not out.false_neg else "ROZDÍL"
        print(f"{project.slug}@{project.sha[:12]} – {state}")
        for line in out.false_pos:
            print(f"  + planý / neoznačený: {line}")
        for line in out.false_neg:
            print(f"  - chybí: {line}")
        for exp, fixed in {**out.missing, **out.extra}.items():
            print(f"  ? známá chyba {'opravená' if fixed else 'trvá'}: {exp.label()}")
    summary = summarize(outcomes)
    print(f"souhrn: {summary}")
    return 0 if summary.fp == 0 and summary.fn == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
