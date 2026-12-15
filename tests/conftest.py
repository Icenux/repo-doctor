from __future__ import annotations

import os
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

# testy počítají s českými texty; musí být nastavené dřív, než se importuje repo_doctor
os.environ["REPO_DOCTOR_LANG"] = "cs"

from repo_doctor import i18n, netpolicy
from repo_doctor.gitwrap import (
    _allow_protocols,
    configure_ssh,
    reset_abort,
    reset_ssh_cache,
)
from repo_doctor.masking import REGISTRY

os.environ["TZ"] = "UTC"  # deterministické časy ve snapshotech
time.tzset()


@pytest.fixture(autouse=True)
def _isolated_env(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> Iterator[None]:
    """Každý test má vlastní XDG adresáře a HOME, nikdy nesahá na skutečnou konfiguraci."""
    home = tmp_path_factory.mktemp("home")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(home / ".cache"))
    monkeypatch.setenv("XDG_DATA_HOME", str(home / ".local/share"))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(home / ".gitconfig"))
    (home / ".gitconfig").write_text(
        "[user]\n\tname = Test Tester\n\temail = test@example.invalid\n[init]\n\tdefaultBranch = main\n"
    )
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.setenv("GIT_CONFIG_SYSTEM", "/dev/null")
    monkeypatch.delenv("GIT_SSH_COMMAND", raising=False)
    # editor z prostředí vývojáře by měnil Nastavení i spouštěný příkaz; neexistující
    # editor dá stejný výstup na každém stroji (i bez vi)
    monkeypatch.delenv("VISUAL", raising=False)
    monkeypatch.setenv("EDITOR", "repo-doctor-test-editor")
    configure_ssh(batch_mode=True)
    reset_ssh_cache()
    _allow_protocols()
    netpolicy.configure([])
    # SSH sonda „testu připojení“ by šla do sítě – testy ji nahrazují explicitně
    monkeypatch.setattr("repo_doctor.sshhelp.run_probe", lambda url: None)
    # gitleaks v PATH vývojáře by přepnul sken tajemství na jiný skener a výsledek sady by
    # závisel na stroji; větev s gitleaks testují testy, které ho výslovně podvrhnou
    monkeypatch.setattr("repo_doctor.secrets_scan.gitleaks_available", lambda: False)
    monkeypatch.setattr("repo_doctor.checks.secrets.gitleaks_available", lambda: False)
    yield
    REGISTRY.clear()
    reset_abort()
    i18n.set_language("cs")
    configure_ssh(batch_mode=True)
    _allow_protocols()
    netpolicy.configure([])


@pytest.fixture
def home() -> Path:
    return Path.home()


@pytest.fixture
def allow_file() -> Iterator[None]:
    """Interní přepínač testů: povolí protokol `file` (lokální upstream bez sítě)."""
    _allow_protocols("file")
    yield
    _allow_protocols()
