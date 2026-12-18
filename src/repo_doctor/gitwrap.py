"""Tenký, testovaný wrapper nad příkazem `git`.

Zásady:
- vždy seznam argumentů (žádný shell), vždy timeout,
- `GIT_OPTIONAL_LOCKS=0`, aby čtecí příkazy (např. `status`) nezapisovaly index,
- `core.fsmonitor=false` a vypnuté externí diffy/textconv, aby git v cizím repu nespouštěl
  programy z jeho konfigurace,
- cesty a názvy refů od uživatele jdou vždy za `--` / `--end-of-options`,
- chybové hlášky se před propagací redigují (tokeny v URL remote).
"""

from __future__ import annotations

import contextlib
import os
import re
import signal
import subprocess
import tempfile
import threading
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from repo_doctor.i18n import _
from repo_doctor.identity import merge_people
from repo_doctor.masking import redact, redact_url_credentials

DEFAULT_TIMEOUT = 30.0

_SAFE_CONFIG = (
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.pager=cat",
    "-c",
    "color.ui=false",
    "-c",
    "diff.external=",
    "-c",
    "log.showSignature=false",
    "-c",
    "core.quotePath=false",
    # Žádné hooky – ani z `.git/hooks`, ani z lokálního či globálního `core.hooksPath`
    # (`reference-transaction` jinak běží při fetch i `git branch`). `/dev/null` není adresář,
    # takže git žádný hook nenajde.
    "-c",
    "core.hooksPath=/dev/null",
)

# Síťové protokoly, které git smí použít (GIT_ALLOW_PROTOCOL má přednost i před lokálním
# `protocol.*.allow`). `file`, `ext`, `git` (nešifrovaný, spouští `core.gitProxy`) a `http`
# zakázané. Testy mohou přes `_allow_protocols` dočasně přidat `file`.
ALLOWED_PROTOCOLS = ("https", "ssh")
_extra_protocols: tuple[str, ...] = ()


def _allow_protocols(*extra: str) -> None:
    """Jen pro testy: dočasně povolí další protokoly (např. `file` pro lokální upstream)."""
    global _extra_protocols
    _extra_protocols = tuple(extra)


def allowed_protocols() -> str:
    return ":".join((*ALLOWED_PROTOCOLS, *_extra_protocols))


def network_options(urls: Sequence[str]) -> tuple[list[str], dict[str, str]]:
    """Volby gitu pro síťovou operaci, která se může připojit na `urls`.

    Pokud všechny `http://` URL mají host z `allow_http_hosts`, povolí se pro tento jediný
    příkaz i protokol `http` – a zároveň se vypne následování přesměrování, aby povolený host
    nemohl git poslat na jiný (nepovolený) http host. Jinak zůstává jen https a ssh.
    """
    from repo_doctor import netpolicy

    if not netpolicy.http_allowed_for(urls):
        return [], {}
    return (
        ["-c", "http.followRedirects=false"],
        {"GIT_ALLOW_PROTOCOL": allowed_protocols() + ":http"},
    )


# Výchozí hodnota, kterou fetch/ls-remote/clone předávají explicitně: `remote.*.uploadpack`
# z lokální konfigurace přes `-c` přebít nejde (git bere první hodnotu, ne poslední).
UPLOAD_PACK = "--upload-pack=git-upload-pack"


def _clean(text: str) -> str:
    return redact_url_credentials(redact(text))


DUBIOUS_OWNERSHIP = "detected dubious ownership"

# Klíče lokální konfigurace repa, které by spustily program nebo přesměrovaly síťový provoz.
# Každý nalezený se pro všechna volání přebije bezpečnou hodnotou (`hardening_pairs`).
_HARDEN_REGEX = (
    r"^(filter|diff|merge)\..*\.(clean|smudge|process|textconv|command|driver)$"
    r"|^core\.(sshcommand|editor|pager|askpass|alternaterefscommand)$"
    r"|^remote\..*\.proxy$"
    r"|^http\.(.*\.)?(proxy|sslverify|followredirects)$"
    r"|^credential\.(.*\.)?helper$"
)
# Název klíče, který jde bezpečně předat jako `-c klíč=hodnota` (včetně URL v podsekci).
_SAFE_KEY = re.compile(r"[A-Za-z0-9_.\-]+(\.[^=\s]+)?")


class GitError(RuntimeError):
    """Selhání příkazu git (zpráva je vždy redigovaná)."""

    def __init__(self, args: Sequence[str], returncode: int, stderr: str) -> None:
        self.git_args = [_clean(a) for a in args]
        self.returncode = returncode
        self.stderr = _clean(stderr.strip())
        super().__init__(
            f"git {' '.join(self.git_args[:3])} selhal ({returncode}): {self.stderr[:300]}"
        )


class GitTimeout(GitError):
    def __init__(self, args: Sequence[str], timeout: float) -> None:
        super().__init__(
            args, -1, _("překročen časový limit {timeout:g} s").format(timeout=timeout)
        )
        self.timeout = timeout


class GitNotFound(GitError):
    def __init__(self) -> None:
        super().__init__(["git"], 127, _("příkaz git nebyl nalezen v PATH"))


class GitAborted(GitError):
    def __init__(self, args: Sequence[str]) -> None:
        super().__init__(args, -1, _("přerušeno – aplikace se ukončuje"))


# ---------------------------------------------------------------------- přerušení
# Běžící podprocesy (git, gitleaks). Při zavření TUI je `abort_all()` ukončí a další
# spuštění odmítne, aby vlákna skenu hned doběhla a interpret na ně nečekal.
_LIVE: set[subprocess.Popen[bytes]] = set()
_LIVE_LOCK = threading.Lock()
_ABORTED = threading.Event()
_KILL_GRACE = 2.0


def abort_all() -> None:
    """Ukončí všechny evidované podprocesy (SIGTERM, po chvíli SIGKILL) a další nepustí."""
    with _LIVE_LOCK:
        _ABORTED.set()
        procs = list(_LIVE)
    for proc in procs:
        _signal(proc, kill=False)
    if procs:
        # git po SIGTERM uklidí zámky (index.lock); kdo nereaguje, dostane SIGKILL
        timer = threading.Timer(_KILL_GRACE, _kill_all, (procs,))
        timer.daemon = True
        timer.start()


def reset_abort() -> None:
    """Znovu povolí spouštění podprocesů (nová instance aplikace, testy)."""
    _ABORTED.clear()


def aborted() -> bool:
    return _ABORTED.is_set()


def _kill_all(procs: list[subprocess.Popen[bytes]]) -> None:
    for proc in procs:
        _signal(proc, kill=True)


def _signal(proc: subprocess.Popen[bytes], *, kill: bool) -> None:
    """Signál celé skupině procesu – potomci (ssh, pack-objects) by jinak drželi roury."""
    if proc.poll() is not None:
        return
    with contextlib.suppress(OSError):  # proces mezitím skončil
        os.killpg(proc.pid, signal.SIGKILL if kill else signal.SIGTERM)


def _track(proc: subprocess.Popen[bytes]) -> None:
    with _LIVE_LOCK:
        _LIVE.add(proc)
        if _ABORTED.is_set():  # abort_all() proběhl mezi kontrolou a spuštěním
            _signal(proc, kill=False)


def _untrack(proc: subprocess.Popen[bytes]) -> None:
    with _LIVE_LOCK:
        _LIVE.discard(proc)


def run_process(
    cmd: Sequence[str],
    *,
    timeout: float,
    env: Mapping[str, str] | None = None,
    input: bytes | None = None,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess[bytes]:
    """Jako `subprocess.run(capture_output=True)`, ale proces jde ukončit přes `abort_all()`.

    Po vypršení limitu proces zabije a vyhodí `subprocess.TimeoutExpired`, po přerušení
    `GitAborted`.
    """
    if _ABORTED.is_set():
        raise GitAborted(cmd)
    with subprocess.Popen(
        list(cmd),
        stdin=subprocess.PIPE if input is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        cwd=cwd,
        start_new_session=True,
    ) as proc:
        _track(proc)
        try:
            out, err = proc.communicate(input, timeout=timeout)
        except subprocess.TimeoutExpired:
            _signal(proc, kill=True)
            proc.communicate()
            raise
        finally:
            _untrack(proc)
    if _ABORTED.is_set():
        raise GitAborted(cmd)
    return subprocess.CompletedProcess(list(cmd), proc.returncode, out, err)


_SSH_LOCK = threading.Lock()
_ssh_command: str | None = None
_ssh_batch_mode = True


def configure_ssh(*, batch_mode: bool) -> None:
    """Nastaví, zda se k SSH příkazu připojuje `-o BatchMode=yes` (volba `ssh_batch_mode`)."""
    global _ssh_batch_mode, _ssh_command
    with _SSH_LOCK:
        _ssh_batch_mode = batch_mode
        _ssh_command = None


def reset_ssh_cache() -> None:
    """Vyčistí cache údajů z globální konfigurace (SSH příkaz, credential helpery, identita)."""
    global _ssh_command, _credential_helpers, _identity
    with _SSH_LOCK:
        _ssh_command = None
        _credential_helpers = None
        _identity = None


_identity: tuple[frozenset[str], frozenset[str]] | None = None


def user_identity() -> tuple[frozenset[str], frozenset[str]]:
    """(jména, e-maily) uživatele z globální a systémové konfigurace (`user.name`, `user.email`).

    Nikdy z lokální konfigurace repa – ta může patřit komukoli. Cachuje se na běh.
    """
    global _identity
    with _SSH_LOCK:
        if _identity is None:
            names: set[str] = set()
            emails: set[str] = set()
            for scope in ("--global", "--system"):
                name = _user_config_query(scope, "--get", "user.name").strip()
                email = _user_config_query(scope, "--get", "user.email").strip()
                if name:
                    names.add(name.casefold())
                if email:
                    emails.add(email.casefold())
            _identity = (frozenset(names), frozenset(emails))
        return _identity


_credential_helpers: list[tuple[str, str]] | None = None


def _user_config_query(scope: str, *args: str, timeout: float = 5.0) -> str:
    return _user_config_lookup(scope, *args, timeout=timeout) or ""


def _user_config_lookup(scope: str, *args: str, timeout: float = 5.0) -> str | None:
    """Hodnota z globální/systémové konfigurace; `None`, když se git nepodařilo spustit nebo
    nestihl odpovědět (na rozdíl od prázdného textu, kdy klíč není nastavený)."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_CONFIG_PARAMETERS")}
    env.update({"GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C"})
    try:
        proc = run_process(
            ["git", "config", scope, "--includes", *args],
            timeout=timeout,
            env=env,
            cwd=Path.home() if Path.home().is_dir() else Path("/"),
        )
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError, GitAborted):
        return None
    if proc.returncode not in (0, 1):  # 1 = klíč není nastavený
        return None
    return proc.stdout.decode("utf-8", "replace") if proc.returncode == 0 else ""


def user_credential_helpers() -> list[tuple[str, str]]:
    """`credential.helper` a `credential.<url>.helper` ze systémové a globální konfigurace.

    Pořadí odpovídá gitu (systém, pak uživatel). Slouží k obnovení helperů uživatele po
    resetu, kterým se ruší helpery z lokální konfigurace cizího repa. Cachuje se na běh –
    jen úspěšný dotaz: když git nestihne odpovědět (pod zátěží stroje), fetch tentokrát běží
    bez helperů uživatele a příště se zeptá znovu (#277). Limit je stejný jako u ostatních
    příkazů gitu.
    """
    global _credential_helpers
    with _SSH_LOCK:
        if _credential_helpers is None:
            pairs: list[tuple[str, str]] = []
            complete = True
            for scope in ("--system", "--global"):
                out = _user_config_lookup(
                    scope, "--get-regexp", r"^credential\..*helper$", timeout=DEFAULT_TIMEOUT
                )
                if out is None:
                    complete = False
                    continue
                for line in out.splitlines():
                    key, _, value = line.partition(" ")
                    if key and _SAFE_KEY.fullmatch(key) and "\n" not in value:
                        pairs.append((key, value))
            if not complete:
                return pairs
            _credential_helpers = pairs
        return list(_credential_helpers)


def _user_ssh_command(timeout: float = 5.0) -> str | None:
    """`core.sshCommand` z globální a systémové konfigurace – nikdy z lokální konfigurace repa.

    `--includes` načte i soubory vložené přes `[include]` (konfigurace uživatele je důvěryhodná);
    dotaz běží v domovské složce, mimo zkoumaná repa. Podmíněné `[includeIf "gitdir:…"]` se
    mimo repozitář nevyhodnotí – takové nastavení repo-doctor nepoužije, patří do proměnné
    `GIT_SSH_COMMAND` nebo do `~/.ssh/config`.
    """
    for scope in ("--global", "--system"):
        value = _user_config_query(scope, "--get", "core.sshCommand", timeout=timeout).strip()
        if value:
            return value
    return None


def ssh_command() -> str:
    """SSH příkaz pro git: prostředí → globální/systémový `core.sshCommand` → `ssh`.

    Ke všemu se (nevypne-li to `ssh_batch_mode = false`) připojí `-o BatchMode=yes`, aby se
    git nikdy neptal na heslo nebo potvrzení klíče hostitele a TUI nezamrzlo. Volby za
    názvem příkazu jsou platné i pro `ssh -i … -F …`; wrapper skript musí argumenty předat dál.
    """
    global _ssh_command
    with _SSH_LOCK:
        if _ssh_command is None:
            base = os.environ.get("GIT_SSH_COMMAND", "").strip() or _user_ssh_command() or "ssh"
            _ssh_command = f"{base} -o BatchMode=yes" if _ssh_batch_mode else base
        return _ssh_command


def git_env(extra: Mapping[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    env.update(
        {
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_OPTIONAL_LOCKS": "0",
            "LC_ALL": "C",
            "LANG": "C",
            "GIT_PAGER": "cat",
            "PAGER": "cat",
            "GIT_EDITOR": "true",
            # Proměnná má přednost před core.sshCommand – tím zároveň nikdy neplatí lokální
            # core.sshCommand cizího repa (navíc ho přebíjí hardening).
            "GIT_SSH_COMMAND": ssh_command(),
            # Jen povolené síťové protokoly (blokuje i `ext::`, lokální cesty a `file://`).
            "GIT_ALLOW_PROTOCOL": allowed_protocols(),
            # Prázdná proměnná vypne `core.gitProxy` – ten přes `-c` přebít nejde (git
            # použije první nalezenou hodnotu, tedy i tu z lokální konfigurace repa).
            "GIT_PROXY_COMMAND": "",
        }
    )
    # Proměnné, které by mohly přesměrovat git mimo zkoumané repo.
    for var in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_CEILING_DIRECTORIES"):
        env.pop(var, None)
    if extra:
        env.update(extra)
    return env


@dataclass(frozen=True)
class StatusSummary:
    staged: int = 0
    modified: int = 0
    untracked: int = 0
    conflicted: int = 0
    paths: tuple[str, ...] = ()

    @property
    def dirty(self) -> int:
        return self.staged + self.modified + self.untracked + self.conflicted


@dataclass(frozen=True)
class BranchInfo:
    name: str
    sha: str
    committer_ts: int
    upstream: str | None = None
    ahead: int = 0
    behind: int = 0
    upstream_gone: bool = False


@dataclass(frozen=True)
class StashInfo:
    ref: str
    timestamp: int
    message: str


@dataclass
class TreeEntry:
    path: str
    size: int
    sha: str


@dataclass
class IndexEntry:
    path: str
    mode: str  # „100644“, „120000“ (symlink), „160000“ (submodule)
    sha: str


@dataclass
class EolInfo:
    path: str
    index: str  # „lf“, „crlf“, „mixed“, „none“, „-text“
    attr: str  # např. „text=auto“, prázdný řetězec bez atributu


@dataclass
class CommitRef:
    sha: str
    timestamp: int
    extra: dict[str, str] = field(default_factory=dict)


class Git:
    """Operace nad jedním repozitářem."""

    def __init__(self, path: Path | str, timeout: float = DEFAULT_TIMEOUT) -> None:
        self.path = Path(path)
        self.timeout = timeout
        self._hardening: list[tuple[str, str]] | None = None

    # ------------------------------------------------------------------ nízká úroveň
    def _cmd(self, args: Sequence[str]) -> list[str]:
        return ["git", "--no-pager", *_SAFE_CONFIG, *self.hardening(), "-C", str(self.path), *args]

    def hardening_pairs(self) -> list[tuple[str, str]]:
        """Neutralizace programů, které by spustila konfigurace *repozitáře* (ne uživatele).

        Cizí `.git/config` (např. rozbalený archiv s .git) může definovat `filter.X.clean`,
        `diff.X.textconv/command` apod. – git by je spustil i při čtení (`status`, `log -p`).
        Proto je pro každé volání přebijeme prázdnou hodnotou. Globální konfiguraci uživatele
        (např. git-lfs) necháváme, ta je důvěryhodná.
        """
        if self._hardening is None:
            pairs: list[tuple[str, str]] = []
            try:
                proc = run_process(
                    [
                        "git",
                        "-C",
                        str(self.path),
                        "config",
                        "--local",
                        "--includes",
                        "--name-only",
                        "--get-regexp",
                        _HARDEN_REGEX,
                    ],
                    timeout=self.timeout,
                    env=git_env(),
                )
                names = proc.stdout.decode("utf-8", "replace").split()
            except (subprocess.TimeoutExpired, FileNotFoundError, NotADirectoryError):
                names = []
            safe = {
                "textconv": "cat",
                "command": "true",
                "driver": "false",
                "sshcommand": "ssh",
                "editor": "true",
                "pager": "cat",
                "sslverify": "true",
                "followredirects": "false",
                # proxy a alternaterefscommand → "" (žádná proxy, žádný příkaz)
            }
            helpers = False
            for name in sorted(set(names)):
                low = name.lower()
                if low.startswith("credential."):
                    helpers = True  # řeší se společným resetem níže
                    continue
                if not _SAFE_KEY.fullmatch(name):
                    continue
                pairs.append((name, safe.get(low.rsplit(".", 1)[-1], "")))
                if low.startswith("filter.") and low.endswith((".clean", ".smudge", ".process")):
                    pairs.append((name.rsplit(".", 1)[0] + ".required", "false"))
            if helpers:
                # Prázdná hodnota v gitu vyprázdní seznam helperů (i těch pro konkrétní URL
                # z lokální konfigurace); helpery uživatele pak vrátíme v původním pořadí.
                pairs.append(("credential.helper", ""))
                pairs.extend(user_credential_helpers())
            self._hardening = pairs
        return self._hardening

    def hardening(self) -> list[str]:
        out: list[str] = []
        for key, value in self.hardening_pairs():
            out += ["-c", f"{key}={value}"]
        return out

    def hardening_env(self) -> dict[str, str]:
        """Totéž jako `hardening()`, ale přes GIT_CONFIG_* (pro externí nástroje, např. gitleaks)."""
        pairs = [
            *self.hardening_pairs(),
            ("core.fsmonitor", "false"),
            ("diff.external", ""),
            ("core.pager", "cat"),
            ("core.hooksPath", "/dev/null"),
        ]
        env = {"GIT_CONFIG_COUNT": str(len(pairs))}
        for i, (key, value) in enumerate(pairs):
            env[f"GIT_CONFIG_KEY_{i}"] = key
            env[f"GIT_CONFIG_VALUE_{i}"] = value
        return env

    def run_bytes(
        self,
        *args: str,
        timeout: float | None = None,
        check: bool = True,
        input: bytes | None = None,
        env: Mapping[str, str] | None = None,
    ) -> subprocess.CompletedProcess[bytes]:
        limit = self.timeout if timeout is None else timeout
        try:
            proc = run_process(self._cmd(args), input=input, timeout=limit, env=git_env(env))
        except subprocess.TimeoutExpired as exc:
            raise GitTimeout(args, limit) from exc
        except FileNotFoundError as exc:
            raise GitNotFound() from exc
        if check and proc.returncode != 0:
            raise GitError(args, proc.returncode, proc.stderr.decode("utf-8", "replace"))
        return proc

    def run(
        self,
        *args: str,
        timeout: float | None = None,
        check: bool = True,
        input: str | None = None,
        env: Mapping[str, str] | None = None,
    ) -> str:
        proc = self.run_bytes(
            *args,
            timeout=timeout,
            check=check,
            input=input.encode() if input is not None else None,
            env=env,
        )
        return proc.stdout.decode("utf-8", "replace")

    def ok(self, *args: str, timeout: float | None = None) -> bool:
        try:
            return self.run_bytes(*args, timeout=timeout, check=False).returncode == 0
        except GitTimeout:
            return False

    def stream_lines(self, *args: str, timeout: float | None = None) -> Iterator[str]:
        """Streamuje stdout po řádcích. Po vypršení limitu proces ukončí a vyhodí GitTimeout.

        Volající může zachytit GitTimeout a pracovat s dosud přečtenými řádky.
        """
        limit = self.timeout if timeout is None else timeout
        if _ABORTED.is_set():
            raise GitAborted(args)
        try:
            proc = subprocess.Popen(
                self._cmd(args),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                env=git_env(),
                start_new_session=True,
            )
        except FileNotFoundError as exc:
            raise GitNotFound() from exc
        _track(proc)
        timed_out = threading.Event()

        def _kill() -> None:
            timed_out.set()
            _signal(proc, kill=True)

        timer = threading.Timer(limit, _kill)
        timer.daemon = True
        timer.start()
        if proc.stdout is None or proc.stderr is None:  # pragma: no cover - PIPE je vždy nastavený
            raise GitError(args, -1, _("chybí výstupní roura"))
        try:
            for raw in proc.stdout:
                if timed_out.is_set():
                    break
                yield raw.decode("utf-8", "replace").rstrip("\n")
            stderr = proc.stderr.read().decode("utf-8", "replace")
            proc.wait()
        finally:
            timer.cancel()
            _untrack(proc)
            if proc.poll() is None:
                _signal(proc, kill=True)
                proc.wait()
            proc.stdout.close()
            proc.stderr.close()
        if _ABORTED.is_set():
            raise GitAborted(args)
        if timed_out.is_set():
            raise GitTimeout(args, limit)
        if proc.returncode != 0:
            raise GitError(args, proc.returncode, stderr)

    # ------------------------------------------------------------------ dotazy
    def is_repo(self) -> bool:
        return self.ok("rev-parse", "--git-dir")

    def toplevel(self) -> Path | None:
        out = self.run("rev-parse", "--show-toplevel", check=False).strip()
        return Path(out) if out else None

    def worktree_is_path(self) -> bool:
        """Pracovní strom je opravdu `self.path` (cizí `core.worktree` ho může přesměrovat jinam)."""
        top = self.toplevel()
        return top is not None and top.resolve() == self.path.resolve()

    def git_dir(self) -> Path:
        out = self.run("rev-parse", "--absolute-git-dir").strip()
        return Path(out)

    def common_dir(self) -> Path:
        out = self.run("rev-parse", "--path-format=absolute", "--git-common-dir").strip()
        return Path(out)

    def hooks_dir(self) -> Path:
        """Výchozí složka hooků repa (`.git/hooks`), bez ohledu na `core.hooksPath`."""
        return self.common_dir() / "hooks"

    def user_hooks_path(self) -> str | None:
        """`core.hooksPath`, jak ho uvidí uživatelův vlastní `git push` (globální i lokální).

        Jen čte konfiguraci; repo-doctor sám hooky nikdy nespouští (`core.hooksPath=/dev/null`
        platí jen pro jeho vlastní volání gitu).
        """
        try:
            proc = subprocess.run(
                ["git", "-C", str(self.path), "config", "--get", "core.hooksPath"],
                capture_output=True,
                timeout=self.timeout,
                env=git_env(),
                check=False,
                stdin=subprocess.DEVNULL,
            )
        except (subprocess.TimeoutExpired, OSError):
            return None
        value = proc.stdout.decode("utf-8", "replace").strip()
        return value or None

    def is_bare(self) -> bool:
        return self.run("rev-parse", "--is-bare-repository", check=False).strip() == "true"

    def head_sha(self) -> str | None:
        proc = self.run_bytes("rev-parse", "--verify", "--quiet", "HEAD^{commit}", check=False)
        out = proc.stdout.decode().strip()
        return out or None

    def current_branch(self) -> str | None:
        """Název aktuální branche, `None` při detached HEAD."""
        proc = self.run_bytes("symbolic-ref", "--quiet", "--short", "HEAD", check=False)
        if proc.returncode != 0:
            return None
        return proc.stdout.decode().strip() or None

    def is_detached(self) -> bool:
        return self.current_branch() is None and self.head_sha() is not None

    def dubious_ownership(self) -> bool:
        """Odmítl git repo kvůli `safe.directory` (vlastník je jiný uživatel)?

        repo-doctor `safe.directory` nikdy nenastavuje ani nepřebíjí přes `-c`."""
        # bez hardeningu: ten by si četl lokální konfiguraci dalším voláním gitu a
        # `rev-parse --git-dir` žádný program z konfigurace repa nespouští
        try:
            proc = run_process(
                [
                    "git",
                    "--no-pager",
                    *_SAFE_CONFIG,
                    "-C",
                    str(self.path),
                    "rev-parse",
                    "--git-dir",
                ],
                timeout=self.timeout,
                env=git_env(),
            )
        except subprocess.TimeoutExpired as exc:
            raise GitTimeout(["rev-parse"], self.timeout) from exc
        except FileNotFoundError as exc:
            raise GitNotFound() from exc
        return proc.returncode != 0 and DUBIOUS_OWNERSHIP in proc.stderr.decode("utf-8", "replace")

    def remotes(self) -> dict[str, str]:
        out = self.run("config", "--get-regexp", r"^remote\..*\.url$", check=False)
        result: dict[str, str] = {}
        for line in out.splitlines():
            key, _, url = line.partition(" ")
            name = key[len("remote.") : -len(".url")]
            result.setdefault(name, url.strip())
        return result

    def local_config(self) -> list[tuple[str, str | None]]:
        """Všechny volby z lokální konfigurace repa (`.git/config` včetně `include`).

        Jen čte; hodnoty se nevykonávají. Názvy klíčů jsou v podobě od gitu (sekce malými).
        Volba zapsaná bez `=` (`[http] sslVerify`) má hodnotu `None` – git ji bere jako pravdu,
        kdežto prázdná hodnota (`sslVerify =`) je nepravda."""
        out = self.run("config", "--local", "--includes", "--list", "-z", check=False)
        pairs: list[tuple[str, str | None]] = []
        for entry in out.split("\0"):
            if not entry:
                continue
            key, sep, value = entry.partition("\n")
            pairs.append((key, value if sep else None))
        return pairs

    def config_get(self, key: str) -> str | None:
        out = self.run("config", "--get", "--end-of-options", key, check=False).strip()
        return out or None

    def status(self) -> StatusSummary:
        out = self.run_bytes("status", "--porcelain=v1", "-z", "--untracked-files=normal").stdout
        staged = modified = untracked = conflicted = 0
        paths: list[str] = []
        entries = out.decode("utf-8", "replace").split("\0")
        i = 0
        while i < len(entries):
            entry = entries[i]
            i += 1
            if len(entry) < 4:
                continue
            x, y, path = entry[0], entry[1], entry[3:]
            paths.append(path)
            if x in "RC":  # přejmenování má za sebou původní cestu
                i += 1
            if x == "?" and y == "?":
                untracked += 1
            elif "U" in (x, y) or (x, y) in {("A", "A"), ("D", "D")}:
                conflicted += 1
            else:
                if x not in " ?!":
                    staged += 1
                if y not in " ?!":
                    modified += 1
        return StatusSummary(staged, modified, untracked, conflicted, tuple(paths))

    def branches(self) -> list[BranchInfo]:
        fmt = "%(refname:short)%00%(objectname)%00%(committerdate:unix)%00%(upstream:short)%00%(upstream:track,nobracket)"
        out = self.run("for-each-ref", f"--format={fmt}", "refs/heads", check=False)
        result: list[BranchInfo] = []
        for line in out.splitlines():
            parts = line.split("\0")
            if len(parts) < 5:
                continue
            name, sha, ts, upstream, track = parts[:5]
            ahead = behind = 0
            gone = track.strip() == "gone"
            for piece in track.split(","):
                piece = piece.strip()
                if piece.startswith("ahead "):
                    ahead = int(piece[6:])
                elif piece.startswith("behind "):
                    behind = int(piece[7:])
            result.append(
                BranchInfo(
                    name=name,
                    sha=sha,
                    committer_ts=int(ts or 0),
                    upstream=upstream or None,
                    ahead=ahead,
                    behind=behind,
                    upstream_gone=gone,
                )
            )
        return result

    def ref_exists(self, ref: str) -> bool:
        return self.ok("rev-parse", "--verify", "--quiet", "--end-of-options", f"{ref}^{{commit}}")

    def remote_head(self, remote: str = "origin") -> str | None:
        """Výchozí branche remote podle `refs/remotes/<remote>/HEAD` (bez síťového dotazu)."""
        proc = self.run_bytes(
            "symbolic-ref", "--quiet", "--short", f"refs/remotes/{remote}/HEAD", check=False
        )
        out = proc.stdout.decode().strip()
        if proc.returncode != 0 or not out:
            return None
        return out.split("/", 1)[1] if "/" in out else out

    def default_branch(self) -> str | None:
        """Heuristika: origin/HEAD → main → master → aktuální branche."""
        names = {b.name for b in self.branches()}
        for remote in self.remotes():
            head = self.remote_head(remote)
            if head:
                return head
        for candidate in ("main", "master", "trunk", "develop"):
            if candidate in names:
                return candidate
        return self.current_branch()

    def count_not_on_remotes(self, ref: str) -> int:
        out = self.run(
            "rev-list",
            "--count",
            "--not",
            "--remotes",
            "--not",
            "--end-of-options",
            ref,
            check=False,
        )
        try:
            return int(out.strip() or 0)
        except ValueError:
            return 0

    def ahead_behind(self, left: str, right: str) -> tuple[int, int]:
        """(commity jen v left, commity jen v right)."""
        out = self.run(
            "rev-list",
            "--left-right",
            "--count",
            "--end-of-options",
            f"{left}...{right}",
            check=False,
        ).split()
        if len(out) != 2:
            return (0, 0)
        return int(out[0]), int(out[1])

    def tracking(self) -> tuple[str, int, int] | None:
        """Aktuální větev vůči své sledované větvi (`@{u}`): (upstream, napřed, pozadu).

        Jediný zdroj stavu „napřed / pozadu“ pro sken, Synchronizaci, CLI i reporty (#285).
        Měří se proti remote-tracking refu z posledního fetch (bez sítě) a proti remotu, který
        má větev nastavený (`branch.<jméno>.remote`), ne proti všem remotům. None = detached
        HEAD nebo větev bez existující sledované větve."""
        if self.current_branch() is None:
            return None
        up = self.run("rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}", check=False)
        if not up.strip() or not self.ok("rev-parse", "--verify", "--quiet", "@{u}^{commit}"):
            return None
        counts = self.run("rev-list", "--left-right", "--count", "HEAD...@{u}", check=False)
        parts = counts.split()
        if len(parts) != 2 or not all(p.isdigit() for p in parts):
            return None
        return up.strip(), int(parts[0]), int(parts[1])

    def unpushed_total(self) -> int:
        """Nepushnuté commity ve všech lokálních větvích (hodnota `RepoState.unpushed`).

        Větev se sledovanou větví: commity napřed před ní; bez ní (nebo když na remotu
        zmizela): commity, které nejsou na žádném remotu. Bez remotu 0 (řeší `no-remote`)."""
        if not self.remotes():
            return 0
        return sum(
            b.ahead if b.upstream and not b.upstream_gone else self.count_not_on_remotes(b.name)
            for b in self.branches()
        )

    def merged_branches(self, target: str) -> list[str]:
        out = self.run(
            "for-each-ref",
            "--format=%(refname:short)",
            f"--merged={target}",
            "refs/heads",
            check=False,
        )
        return [line.strip() for line in out.splitlines() if line.strip()]

    def stashes(self) -> list[StashInfo]:
        out = self.run("stash", "list", "--format=%gd%x00%ct%x00%gs", check=False)
        result = []
        for line in out.splitlines():
            parts = line.split("\0")
            if len(parts) == 3:
                result.append(StashInfo(parts[0], int(parts[1] or 0), parts[2]))
        return result

    def root_commit(self) -> str | None:
        out = self.run("rev-list", "--max-parents=0", "HEAD", "--", check=False).split()
        return out[-1] if out else None

    def last_commit_ts(self) -> int | None:
        out = self.run("log", "-1", "--format=%ct", "--branches", check=False).strip()
        return int(out) if out.isdigit() else None

    def commit_timestamps(self, since_ts: int) -> list[int]:
        out = self.run("log", "--branches", f"--since={since_ts}", "--format=%ct", check=False)
        return [int(x) for x in out.split() if x.isdigit()]

    def commit_count(self) -> int:
        out = self.run("rev-list", "--count", "--all", check=False).strip()
        return int(out) if out.isdigit() else 0

    def first_commit_ts(self) -> int | None:
        """Čas nejstaršího kořenového commitu HEAD (stáří repa)."""
        out = self.run("log", "--max-parents=0", "--format=%ct", "HEAD", "--", check=False)
        stamps = [int(x) for x in out.split() if x.isdigit()]
        return min(stamps) if stamps else None

    def commit_count_since(self, since_ts: int) -> int:
        out = self.run(
            "rev-list", "--count", f"--since={since_ts}", "--branches", "--", check=False
        ).strip()
        return int(out) if out.isdigit() else 0

    def authors(self) -> list[tuple[str, int]]:
        """Lidé, kteří psali commity HEAD (bez merge), podle počtu commitů sestupně.

        Jen jména, ne e-maily. Bez robotů a s jedním člověkem pod víc jmény a adresami
        sloučeným do jednoho záznamu (`.mailmap`, stejná adresa, jméno, login z noreply),
        viz `identity.merge_people`."""
        out = self.run("log", "--no-merges", "--format=%aN%x00%aE", "HEAD", "--", check=False)
        rows = []
        for line in out.splitlines():
            name, sep, email = line.partition("\0")
            if sep:
                rows.append((name, email))
        return merge_people(rows)

    def last_tag(self) -> tuple[str, int | None] | None:
        """Nejbližší tag dosažitelný z HEAD a čas jeho commitu."""
        name = self.run("describe", "--tags", "--abbrev=0", "HEAD", check=False).strip()
        if not name or "\n" in name:
            return None
        ts = self.run(
            "log", "-1", "--format=%ct", "--end-of-options", f"refs/tags/{name}", "--", check=False
        ).strip()
        return name, int(ts) if ts.isdigit() else None

    def objects_bytes(self) -> int | None:
        """Velikost objektů v .git (volné + balíčky) podle `git count-objects -v`."""
        out = self.run("count-objects", "-v", check=False)
        values: dict[str, int] = {}
        for line in out.splitlines():
            key, _, value = line.partition(":")
            if value.strip().isdigit():
                values[key.strip()] = int(value.strip())
        if "size" not in values and "size-pack" not in values:
            return None
        return (values.get("size", 0) + values.get("size-pack", 0)) * 1024

    def ls_files(self, *, untracked: bool = False) -> list[str]:
        args = ["ls-files", "-z", "--cached"]
        if untracked:
            args += ["--others", "--exclude-standard"]
        out = self.run_bytes(*args, check=False).stdout.decode("utf-8", "replace")
        return sorted({p for p in out.split("\0") if p})

    def ls_files_stage(self) -> list[IndexEntry]:
        """Sledované položky i s režimem (symlinky a submoduly poznáš podle režimu)."""
        proc = self.run_bytes("ls-files", "-s", "-z", check=False)
        result = []
        for item in proc.stdout.decode("utf-8", "replace").split("\0"):
            meta, _sep, path = item.partition("\t")
            parts = meta.split()
            if len(parts) == 3 and path and parts[2] == "0":
                result.append(IndexEntry(path=path, mode=parts[0], sha=parts[1]))
        return result

    def ls_files_eol(self) -> list[EolInfo]:
        """Konce řádků ve sledovaných souborech podle indexu (`git ls-files --eol`)."""
        proc = self.run_bytes("ls-files", "--eol", "-z", check=False)
        result = []
        for item in proc.stdout.decode("utf-8", "replace").split("\0"):
            meta, _sep, path = item.partition("\t")
            parts = meta.split()
            if len(parts) >= 2 and parts[0].startswith("i/") and path:
                attr = parts[2].removeprefix("attr/") if len(parts) > 2 else ""
                result.append(EolInfo(path=path, index=parts[0][2:], attr=attr))
        return result

    def ls_tree_sizes(self, ref: str = "HEAD") -> list[TreeEntry]:
        proc = self.run_bytes("ls-tree", "-r", "-l", "-z", "--end-of-options", ref, check=False)
        if proc.returncode != 0:
            return []
        result = []
        for item in proc.stdout.decode("utf-8", "replace").split("\0"):
            if not item:
                continue
            meta, _, path = item.partition("\t")
            parts = meta.split()
            if len(parts) != 4 or parts[1] != "blob" or not parts[3].isdigit():
                continue
            result.append(TreeEntry(path=path, size=int(parts[3]), sha=parts[2]))
        return result

    def check_ignore(
        self,
        paths: Sequence[str],
        *,
        repo_rules_only: bool = True,
        extra_excludes: Path | None = None,
    ) -> set[str]:
        """Které z `paths` jsou ignorované (podle pravidel repa, bez ohledu na index).

        `extra_excludes` = soubor s dalšími pravidly (místo core.excludesFile), např. `.gitignore`
        z jiného commitu – pro předpověď, co bude ignorované po fast-forwardu."""
        if not paths:
            return set()
        args = ["check-ignore", "--no-index", "--stdin", "-z"]
        env = {
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "core.excludesFile",
            "GIT_CONFIG_VALUE_0": str(extra_excludes) if extra_excludes else "",
        }
        proc = self.run_bytes(
            *args,
            input="\0".join(paths).encode() + b"\0",
            check=False,
            env=env if repo_rules_only or extra_excludes else None,
        )
        return {p for p in proc.stdout.decode("utf-8", "replace").split("\0") if p}

    def check_attr(self, attr: str, paths: Sequence[str]) -> dict[str, str]:
        if not paths:
            return {}
        proc = self.run_bytes(
            "check-attr",
            "-z",
            "--stdin",
            attr,
            input="\0".join(paths).encode() + b"\0",
            check=False,
        )
        parts = proc.stdout.decode("utf-8", "replace").split("\0")
        result: dict[str, str] = {}
        for i in range(0, len(parts) - 2, 3):
            result[parts[i]] = parts[i + 2]
        return result

    def show_file(self, ref: str, path: str) -> bytes | None:
        proc = self.run_bytes("cat-file", "blob", f"{ref}:{path}", check=False)
        return proc.stdout if proc.returncode == 0 else None

    def tree_modes(self, ref: str, paths: Sequence[str]) -> dict[str, str]:
        """Režim položek `paths` v `ref` (`100644`, `100755`, `120000` symlink, `040000`
        složka, `160000` submodul); cesta, která v `ref` není, ve výsledku chybí."""
        if not paths:
            return {}
        proc = self.run_bytes(
            "ls-tree",
            "-z",
            "--full-tree",
            "--end-of-options",
            ref,
            "--",
            *paths,
            check=False,
            env={"GIT_LITERAL_PATHSPECS": "1"},
        )
        result: dict[str, str] = {}
        for item in proc.stdout.decode("utf-8", "replace").split("\0"):
            meta, _sep, path = item.partition("\t")
            parts = meta.split()
            if len(parts) == 3 and path:
                result[path] = parts[0]
        return result

    # ------------------------------------------------------------------ zápisové operace (jen opravy)
    def check_branch_name(self, name: str) -> bool:
        return self.ok("check-ref-format", "--branch", name) and not name.startswith("-")

    def hash_object(self, content: bytes) -> str:
        return self.run_bytes("hash-object", "-w", "--stdin", input=content).stdout.decode().strip()

    def create_branch(self, name: str, commit: str) -> None:
        if not self.check_branch_name(name):
            raise GitError(["branch", name], 1, _("neplatný název branche"))
        # `git branch` bez --force nikdy existující branch nepřepíše.
        self.run("branch", "--no-track", "--end-of-options", name, commit)

    def temp_index(self) -> TempIndex:
        return TempIndex(self)

    # ------------------------------------------------------------------ odeslání oprav (publish)
    def rev_parse(self, ref: str) -> str | None:
        out = self.run(
            "rev-parse", "--verify", "--quiet", "--end-of-options", f"{ref}^{{commit}}", check=False
        ).strip()
        return out or None

    def is_ancestor(self, ancestor: str, descendant: str) -> bool:
        return self.ok("merge-base", "--is-ancestor", "--end-of-options", ancestor, descendant)

    def log_commits(self, *revs: str) -> list[tuple[str, str, str]]:
        """(sha, předmět, tělo) commitů z rozsahu `revs` (nejstarší první)."""
        out = self.run(
            "log", "--reverse", "--format=%H%x00%s%x00%b%x1e", *revs, "--", check=False
        )  # fmt: skip
        commits = []
        for record in out.split("\x1e"):
            parts = record.strip("\n").split("\0")
            if len(parts) == 3 and parts[0]:
                commits.append((parts[0], parts[1], parts[2].strip()))
        return commits

    def commits_not_on_remotes(self, ref: str) -> list[tuple[str, str, str]]:
        """Commity z `ref`, které nejsou na žádném remote (stejný rozsah jako u pre-push)."""
        return self.log_commits(ref, "--not", "--remotes")

    def worktree_branches(self) -> dict[str, Path]:
        """Větev → pracovní strom, ve kterém je právě checkoutnutá (včetně hlavního)."""
        out = self.run("worktree", "list", "--porcelain", check=False)
        result: dict[str, Path] = {}
        current: Path | None = None
        for line in out.splitlines():
            if line.startswith("worktree "):
                current = Path(line[len("worktree ") :])
            elif line.startswith("branch refs/heads/") and current is not None:
                result[line[len("branch refs/heads/") :]] = current
        return result

    def push_urls(self, remote: str) -> list[str]:
        """Skutečné URL, na která `git push` remote pošle (po `pushurl` a přepisech `insteadOf`)."""
        out = self.run("remote", "get-url", "--push", "--all", "--", remote, check=False)
        return [u.strip() for u in out.splitlines() if u.strip()]

    def push_branch(self, remote: str, branch: str, timeout: float = 120.0) -> None:
        """Pošle jednu lokální větev pod stejným jménem. Nikdy force, tagy ani jiné refy.

        Hooky jsou vypnuté (`core.hooksPath`), kontrolu tajemství dělá repo-doctor sám před
        voláním. Non-fast-forward git odmítne; `--receive-pack` přebíjí `remote.*.receivepack`.
        """
        if remote.startswith("-") or remote not in self.remotes():
            raise GitError(["push", remote], 1, _("neznámý remote"))
        if not self.check_branch_name(branch):
            raise GitError(["push", branch], 1, _("neplatný název branche"))
        opts, env = network_options(self.push_urls(remote))
        ref = f"refs/heads/{branch}"
        self.run(
            *opts,
            "push",
            "--porcelain",
            "--no-verify",
            "--no-follow-tags",
            "--no-recurse-submodules",
            "--receive-pack=git-receive-pack",
            "--",
            remote,
            f"{ref}:{ref}",
            timeout=timeout,
            env=env or None,
        )

    def move_branch(self, branch: str, new: str, old: str) -> None:
        """Posune lokální větev z `old` na `new` jen když stále ukazuje na `old` (bez pracovního stromu)."""
        if not self.check_branch_name(branch):
            raise GitError(["update-ref", branch], 1, _("neplatný název branche"))
        self.run("update-ref", "-m", "repo-doctor: fast-forward", f"refs/heads/{branch}", new, old)

    # ------------------------------------------------------------------ síť (jen na výslovný pokyn)
    def fetch_urls(self) -> list[str]:
        """Skutečné URL, na které se `git fetch` může připojit (po přepisu `insteadOf`).

        Bere všechny remoty i `branch.*.remote` zadané přímo jako URL – fetch bez argumentu
        stahuje z remotu aktuální větve, ale v případě nejistoty raději vyhodnotíme vše.
        """
        targets = set(self.remotes()) | {"origin"}  # fetch bez remotu jde na origin
        # staré definice remotů v .git/remotes/<jméno> a .git/branches/<jméno> (git je pořád čte)
        try:
            common = self.common_dir()
            for legacy in ("remotes", "branches"):
                folder = common / legacy
                if folder.is_dir() and not folder.is_symlink():
                    targets.update(f.name for f in folder.iterdir() if f.is_file())
        except (GitError, OSError):
            pass
        out = self.run("config", "--get-regexp", r"^branch\..*\.remote$", check=False)
        for line in out.splitlines():
            _, _, value = line.partition(" ")
            if value.strip():
                targets.add(value.strip())
        urls: set[str] = set()
        for target in sorted(targets):
            if target.startswith("-"):
                continue
            raw = [target]
            if target in self.remotes():
                raw = [
                    u.strip()
                    for u in self.run(
                        "config",
                        "--get-all",
                        "--end-of-options",
                        f"remote.{target}.url",
                        check=False,
                    ).splitlines()
                    if u.strip()
                ]
            for value in raw:
                # `ls-remote --get-url` uplatní přepisy url.*.insteadOf (i z lokální konfigurace)
                # a pro jméno remotu přečte i .git/remotes a .git/branches
                got = self.run("ls-remote", "--get-url", "--", value, check=False).strip()
                if target == "origin" and target not in self.remotes() and got == "origin":
                    continue  # žádný origin neexistuje
                urls.add(got or value)
        return sorted(urls)

    def fetch(self, timeout: float = 120.0) -> None:
        opts, env = network_options(self.fetch_urls())
        self.run(
            *opts,
            "fetch",
            "--quiet",
            "--no-write-fetch-head",
            "--no-prune",
            "--no-recurse-submodules",  # submoduly mají vlastní (neošetřenou) konfiguraci
            UPLOAD_PACK,
            timeout=timeout,
            env=env or None,
        )

    @staticmethod
    def _run_detached(
        args: list[str],
        label: list[str],
        timeout: float,
        cwd: Path | None = None,
        url: str | None = None,
        env: Mapping[str, str] | None = None,
    ) -> None:
        """Příkaz mimo konkrétní repo (clone, ls-remote) se stejným bezpečným prostředím."""
        opts, extra = network_options([url]) if url else ([], {})
        try:
            proc = run_process(
                ["git", "--no-pager", *_SAFE_CONFIG, *opts, *args],
                timeout=timeout,
                env=git_env({**(env or {}), **extra}),
                cwd=cwd,
            )
        except subprocess.TimeoutExpired as exc:
            raise GitTimeout(label[:1], timeout) from exc
        except FileNotFoundError as exc:
            raise GitNotFound() from exc
        if proc.returncode != 0:
            raise GitError(label, proc.returncode, proc.stderr.decode("utf-8", "replace"))

    @staticmethod
    def clone(
        url: str, dest: Path, timeout: float = 600.0, env: Mapping[str, str] | None = None
    ) -> None:
        """`git clone` do neexistující cesty. Existující cíl nikdy nepřepisuje."""
        if dest.exists():
            raise FileExistsError(_("cíl {dest} už existuje, klon by ho přepsal").format(dest=dest))
        if url.startswith("-"):
            raise GitError(["clone"], 1, _("neplatná URL"))
        dest.parent.mkdir(parents=True, exist_ok=True)
        Git._run_detached(
            ["clone", "--quiet", UPLOAD_PACK, "--", url, str(dest)],
            ["clone", url],
            timeout,
            url=url,
            env=env,
        )

    @staticmethod
    def ls_remote(url: str, timeout: float = 20.0) -> None:
        """`git ls-remote --heads` – jen čte, slouží jako test SSH připojení."""
        if url.startswith("-"):
            raise GitError(["ls-remote"], 1, _("neplatná URL"))
        Git._run_detached(
            ["ls-remote", "--heads", UPLOAD_PACK, "--", url],
            ["ls-remote", url],
            timeout,
            cwd=Path.home(),
            url=url,
        )


class TempIndex:
    """Dočasný index pro stavbu commitů bez dotyku pracovního stromu i aktuální branche."""

    def __init__(self, git: Git) -> None:
        self.git = git
        self._dir = tempfile.TemporaryDirectory(prefix="repo-doctor-idx-")
        self.env = {"GIT_INDEX_FILE": str(Path(self._dir.name) / "index")}

    def __enter__(self) -> TempIndex:
        return self

    def __exit__(self, *exc: object) -> None:
        self._dir.cleanup()

    def _run(self, *args: str, input: bytes | None = None) -> str:
        return self.git.run_bytes(*args, input=input, env=self.env).stdout.decode().strip()

    def read_tree(self, commit: str) -> None:
        self._run("read-tree", "--end-of-options", commit)

    def add_blob(self, path: str, sha: str, mode: str = "100644") -> None:
        self._run("update-index", "--add", "--cacheinfo", f"{mode},{sha},{path}")

    def remove(self, path: str) -> None:
        self._run("update-index", "--force-remove", "--", path)

    def remove_many(self, paths: list[str]) -> None:
        """Odebere víc cest jedním procesem (např. tisíce souborů z `node_modules`)."""
        if paths:
            data = b"".join(p.encode() + b"\0" for p in paths)
            self._run("update-index", "--force-remove", "-z", "--stdin", input=data)

    def write_tree(self) -> str:
        return self._run("write-tree")

    def commit_tree(self, tree: str, parent: str, message: str) -> str:
        return self._run(
            "commit-tree", "--no-gpg-sign", tree, "-p", parent, "-F", "-", input=message.encode()
        )
