"""Configuration: pydantic models + loading/saving via tomlkit (keeps comments)."""

from __future__ import annotations

import os
import re
import tempfile
from datetime import date
from pathlib import Path
from typing import Any, Literal

import tomlkit
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator
from tomlkit.items import AoT, Table
from tomlkit.toml_document import TOMLDocument

from repo_doctor import paths
from repo_doctor.models import Severity

ForgeType = Literal["github", "gitea", "forgejo", "gitlab"]
TokenSource = Literal["keyring", "file", "env", "cmd", "none"]
LicenseId = Literal["MIT", "ISC", "BSD-2-Clause", "Unlicense"]
# Why a finding is hidden (#257); older allowlist entries have no kind (None).
AllowKind = Literal["false_positive", "accepted_risk", "test_data"]
ALLOW_KINDS: tuple[AllowKind, ...] = ("false_positive", "accepted_risk", "test_data")

# Platform name as the user knows it (HOSTING column, left panel).
FORGE_TYPE_LABELS: dict[str, str] = {
    "github": "GitHub",
    "gitea": "Gitea",
    "forgejo": "Forgejo",
    "gitlab": "GitLab",
}

DEFAULT_FORGE_URLS: dict[str, str] = {
    "github": "https://api.github.com",
    "gitlab": "https://gitlab.com",
}


class ConfigError(Exception):
    """Invalid configuration – the message is meant for the user directly."""


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)


class RootConfig(_Model):
    path: str
    depth: int = Field(default=3, ge=0, le=12)
    exclude: list[str] = Field(default_factory=list)
    enabled: bool = True
    follow_symlinks: bool = False

    @field_validator("path")
    @classmethod
    def _path_not_empty(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("the path must not be empty")
        return value.strip()

    @property
    def expanded(self) -> Path:
        return paths.expand_root(self.path)


class ForgeConfig(_Model):
    name: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
    type: ForgeType
    url: str | None = None
    user: str | None = None
    org: str | None = None
    token_source: TokenSource | None = None
    token_env: str | None = None
    token_cmd: str | None = None
    verify_tls: bool = True
    ca_bundle: str | None = None
    clone_protocol: Literal["ssh", "https"] = "ssh"
    enabled: bool = True
    # Also scan repositories that exist only on the hosting (cached copies, see `repo_doctor.mirrors`).
    scan_remote: bool = True
    scan_forks: bool = False
    scan_max_mb: int = Field(default=500, ge=1, le=100_000)

    @model_validator(mode="before")
    @classmethod
    def _no_plaintext_token(cls, data: Any) -> Any:
        if isinstance(data, dict):
            for key in ("token", "password", "api_key", "secret"):
                if key in data:
                    raise ValueError(
                        f'key `{key}` is not allowed: a token does not belong in config.toml as plain text. Use token_env, token_cmd, token_source = "keyring" or "file".'
                    )
        return data

    @field_validator("url")
    @classmethod
    def _url(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        value = value.strip().rstrip("/")
        if not value.startswith(("http://", "https://")):
            raise ValueError("The instance URL must start with http:// or https://")
        if "@" in value.split("//", 1)[1].split("/", 1)[0]:
            raise ValueError("The URL must not contain credentials")
        return value

    @model_validator(mode="after")
    def _source(self) -> ForgeConfig:
        if self.token_source is None:
            if self.token_env:
                self.token_source = "env"
            elif self.token_cmd:
                self.token_source = "cmd"
            else:
                self.token_source = "none"
        if self.token_source == "env" and not self.token_env:
            raise ValueError('token_source = "env" requires token_env (the variable name)')
        if self.token_source == "cmd" and not self.token_cmd:
            raise ValueError('token_source = "cmd" requires token_cmd')
        if self.type in ("gitea", "forgejo") and not self.url:
            raise ValueError(f"a hosting of type {self.type} requires an instance url")
        return self

    @property
    def base_url(self) -> str:
        return self.url or DEFAULT_FORGE_URLS.get(self.type, "")


class ChecksConfig(_Model):
    disabled: list[str] = Field(default_factory=list)
    fail_on: Severity = Severity.HIGH


class LimitsConfig(_Model):
    large_file_mb: float = Field(default=5.0, gt=0, le=10_000)
    binary_file_kb: int = Field(default=1024, gt=0)
    stale_branch_days: int = Field(default=90, ge=1)
    stash_days: int = Field(default=30, ge=1)
    no_pulse_days: int = Field(default=90, ge=1)
    stale_pr_days: int = Field(default=30, ge=1)
    history_timeout_s: float = Field(default=120.0, gt=0)
    git_timeout_s: float = Field(default=30.0, gt=0)
    history_size: int = Field(default=30, ge=1, le=1000)
    http_cache_minutes: int = Field(default=15, ge=0)
    registry_cache_hours: int = Field(default=24, ge=0)
    max_file_kb: int = Field(default=1024, gt=0)  # the secret scanner skips larger files


class AllowEntry(_Model):
    hash: str = Field(pattern=r"^[0-9a-f]{16}$")
    reason: str = Field(min_length=1)
    check: str | None = None
    repo: str | None = None
    kind: AllowKind | None = None
    # when the finding was hidden (shown with the hidden findings); older entries have none
    added: date | None = None


# `[ui]` keys removed in #89 (single theme, left panel without a toggle) and `language`
# (deprecated no-op: the application is English only); old configs may still contain them,
# so they are silently dropped instead of stopping the application.
_REMOVED_UI_KEYS = ("theme", "show_sidebar", "language")


class UIConfig(_Model):
    editor: str | None = None
    group_by: Literal["triage", "root", "forge", "remote"] = "triage"
    # true = the TUI scans right after start (otherwise it shows the last saved result)
    scan_on_start: bool = False
    # preview of the selected repo below the list on the Dashboard (#285); toggled by the v key
    show_preview: bool = True
    # ignored repos (#299, paths as in the scan result): greyed out on the Dashboard in the
    # IGNORED group. Display only – they are still scanned (to skip scanning = `ignore_repos`)
    ignored_repos: list[str] = Field(default_factory=list)

    @model_validator(mode="before")
    @classmethod
    def _drop_removed_keys(cls, data: Any) -> Any:
        if isinstance(data, dict):
            return {k: v for k, v in data.items() if k not in _REMOVED_UI_KEYS}
        return data


class CIConfig(_Model):
    # Owners of actions that the ci-security check does not require pinned to a SHA (e.g. your account).
    trusted_action_owners: list[str] = Field(default_factory=list)


MergeMethod = Literal["auto", "merge", "squash", "rebase"]


class PublishConfig(_Model):
    """Sending fixes: branch push, PR/MR and merge. Global configuration only."""

    # `auto` = the first method the repo allows, in the order merge → squash → rebase
    merge_method: MergeMethod = "auto"
    # remote to push to; empty = remote of the default branch, else `origin`, else the only remote
    remote: str | None = None

    @field_validator("remote")
    @classmethod
    def _remote_name(cls, value: str | None) -> str | None:
        if value is not None and not re.fullmatch(r"[A-Za-z0-9_.][A-Za-z0-9_.\-]*", value):
            raise ValueError("invalid remote name")
        return value


class CleanupConfig(_Model):
    # Regenerable folders (only when ignored by git) offered by cleanup and the disk-usage check.
    dirs: list[str] = Field(
        default_factory=lambda: [
            "node_modules", ".venv", "venv", "target", "dist", "build", ".next", "__pycache__",
            ".pytest_cache", ".mypy_cache", ".ruff_cache", ".gradle", ".terraform",
        ]
    )  # fmt: skip
    inactive_days: int = Field(default=60, ge=1)
    min_mb: int = Field(default=200, ge=1)

    @field_validator("dirs")
    @classmethod
    def _plain_names(cls, value: list[str]) -> list[str]:
        for name in value:
            if not name or "/" in name or name in (".", "..", ".git"):
                raise ValueError(f"{name!r}: a folder name only (no path, not .git)")
        return value


class NotifyConfig(_Model):
    """Notification channels of the scheduled scan. The ntfy token works as for hostings (env, command, keyring)."""

    desktop: bool = True  # notify-send, only when a graphical session is running
    ntfy_url: str | None = None  # https://ntfy.sh/my-topic (http only for allow_http_hosts)
    token_source: TokenSource | None = None
    token_env: str | None = None
    token_cmd: str | None = None
    email: str | None = None  # only via the local sendmail

    @property
    def name(self) -> str:
        return "notify-ntfy"  # key in the keyring

    @field_validator("ntfy_url")
    @classmethod
    def _ntfy(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        value = value.strip()
        if (
            not value.startswith(("https://", "http://"))
            or "@" in value.split("//", 1)[1].split("/", 1)[0]
        ):
            raise ValueError("ntfy_url must be an https:// topic URL without credentials")
        return value

    @field_validator("email")
    @classmethod
    def _email(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        if not re.fullmatch(r"[^@\s,;]+@[^@\s,;]+\.[^@\s,;]+", value.strip()):
            raise ValueError("email must be a single address")
        return value.strip()

    @model_validator(mode="after")
    def _source(self) -> NotifyConfig:
        if self.token_source is None:
            self.token_source = "env" if self.token_env else "cmd" if self.token_cmd else "none"
        return self


class ScheduleConfig(_Model):
    fetch: bool = False  # scheduled scan with `git fetch` (otherwise local state only)


# Writes the MCP server may offer (each is enabled separately; the default is read-only).
MCPWrite = Literal["fix_branch", "allowlist", "sync", "publish"]
MCP_WRITES: tuple[MCPWrite, ...] = ("fix_branch", "allowlist", "sync", "publish")


class MCPConfig(_Model):
    # false (default) = the MCP server scans offline only; true = also network checks (OSV, hostings)
    network: bool = False
    # true (default) = tools see and scan only repos under the watched folders
    restrict_to_roots: bool = True
    # allowed write tools; empty = the server is read-only. Writes always apply only
    # to repos under the watched folders, even when restrict_to_roots is off.
    writes: list[MCPWrite] = Field(default_factory=list)


class UpdatesConfig(_Model):
    # true = once a day the TUI checks GitHub Releases for a new version (not in offline mode)
    check: bool = True


class Config(_Model):
    roots: list[RootConfig] = Field(default_factory=list)
    forges: list[ForgeConfig] = Field(default_factory=list)
    keys: dict[str, str] = Field(default_factory=dict)
    checks: ChecksConfig = Field(default_factory=ChecksConfig)
    limits: LimitsConfig = Field(default_factory=LimitsConfig)
    allowlist: list[AllowEntry] = Field(default_factory=list)
    ignore_paths: list[str] = Field(default_factory=list)
    ignore_repos: list[str] = Field(default_factory=list)
    license: LicenseId = "MIT"
    templates_dir: str | None = None
    # false = do not add `-o BatchMode=yes` (for a wrapper in core.sshCommand that does not pass arguments on)
    ssh_batch_mode: bool = True
    # Gitleaks also reports obviously made-up values (abcdef…/123456… runs, shortened examples). The
    # built-in scanner always drops them (its rules do not treat them as secrets); this option only
    # affects gitleaks findings (the count is in the report).
    # Global only – a foreign repo's `.repo-doctor.toml` cannot hide findings.
    hide_fake_secrets: bool = True
    # Hosts for which unencrypted http is allowed (e.g. Forgejo behind Tailscale). Global
    # configuration only – a foreign repo's `.repo-doctor.toml` cannot allow http.
    allow_http_hosts: list[str] = Field(default_factory=list)
    # Your e-mail addresses in addition to `git config --global user.email` (email-exposure check).
    my_emails: list[str] = Field(default_factory=list)
    # Your terms (name, login, machine and server names…) for the personal-data check. Global
    # configuration only – `.repo-doctor.toml` does not know them (the list would end up in the repo).
    my_terms: list[str] = Field(default_factory=list)
    ui: UIConfig = Field(default_factory=UIConfig)
    mcp: MCPConfig = Field(default_factory=MCPConfig)
    ci: CIConfig = Field(default_factory=CIConfig)
    cleanup: CleanupConfig = Field(default_factory=CleanupConfig)
    publish: PublishConfig = Field(default_factory=PublishConfig)
    notify: NotifyConfig = Field(default_factory=NotifyConfig)
    schedule: ScheduleConfig = Field(default_factory=ScheduleConfig)
    updates: UpdatesConfig = Field(default_factory=UpdatesConfig)

    @field_validator("allow_http_hosts")
    @classmethod
    def _http_hosts(cls, value: list[str]) -> list[str]:
        from repo_doctor.netpolicy import validate_entries

        return validate_entries(value)

    @model_validator(mode="after")
    def _unique_forges(self) -> Config:
        url = self.notify.ntfy_url
        if url and url.startswith("http://"):
            from repo_doctor.netpolicy import HttpHostPolicy

            if not HttpHostPolicy(self.allow_http_hosts).allows_http_url(url):
                raise ValueError(
                    "notify.ntfy_url over http:// is only allowed for a host from allow_http_hosts"
                )
        names = [f.name for f in self.forges]
        dupes = {n for n in names if names.count(n) > 1}
        if dupes:
            raise ValueError(
                "duplicate hosting names: {names}".format(names=", ".join(sorted(dupes)))
            )
        return self

    def forge(self, name: str) -> ForgeConfig | None:
        return next((f for f in self.forges if f.name == name), None)

    def forge_labels(self) -> dict[str, str]:
        """Hosting name from the configuration → label for the user.

        The label is the platform name (GitHub, Forgejo…), so the user does not have to decode
        their own abbreviations. If several hostings of the same type are connected, their
        configured names stay, otherwise they could not be told apart.
        """
        types = [f.type for f in self.forges]
        return {
            f.name: FORGE_TYPE_LABELS[f.type] if types.count(f.type) == 1 else f.name
            for f in self.forges
        }


class RepoOverrides(_Model):
    """`.repo-doctor.toml` in a repository – overrides the global settings for that repo."""

    checks: ChecksConfig | None = None
    limits: dict[str, Any] | None = None
    allowlist: list[AllowEntry] = Field(default_factory=list)
    ignore_paths: list[str] = Field(default_factory=list)
    license: LicenseId | None = None


def format_validation_error(err: ValidationError, source: str) -> str:
    lines = [f"Invalid configuration ({source}):"]
    for e in err.errors():
        loc = ".".join(str(p) for p in e["loc"]) or "(root)"
        msg = str(e["msg"]).removeprefix("Value error, ")
        lines.append(f"  • {loc}: {msg}")
    return "\n".join(lines)


def parse_config(data: dict[str, Any], source: str = "config.toml") -> Config:
    try:
        return Config.model_validate(data)
    except ValidationError as err:
        raise ConfigError(format_validation_error(err, source)) from err


def load_repo_overrides(repo_path: Path) -> RepoOverrides | None:
    file = repo_path / ".repo-doctor.toml"
    if not file.is_file():
        return None
    try:
        data = tomlkit.parse(file.read_text("utf-8")).unwrap()
        return RepoOverrides.model_validate(data)
    except (ValidationError, tomlkit.exceptions.TOMLKitError, OSError) as err:
        raise ConfigError(f"Invalid {file}: {err}") from err


def effective_for_repo(config: Config, overrides: RepoOverrides | None) -> Config:
    if overrides is None:
        return config
    update: dict[str, Any] = {}
    if overrides.checks is not None:
        update["checks"] = overrides.checks
    if overrides.limits:
        merged = config.limits.model_dump() | overrides.limits
        update["limits"] = LimitsConfig.model_validate(merged)
    if overrides.allowlist:
        update["allowlist"] = [*config.allowlist, *overrides.allowlist]
    if overrides.ignore_paths:
        update["ignore_paths"] = [*config.ignore_paths, *overrides.ignore_paths]
    if overrides.license:
        update["license"] = overrides.license
    return config.model_copy(update=update)


DEFAULT_HEADER = '# repo-doctor – configuration\n# Documentation: README.md, Configuration section. Tokens do not belong here (use token_env,\n# token_cmd or token_source = "keyring").\n'


class ConfigStore:
    """Loads and saves config.toml. Edits go through the tomlkit document, so comments are kept."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path or paths.config_file()
        self.doc: TOMLDocument = tomlkit.document()
        self.config = Config()
        # state of the file at the last load / write: the application detects an outside change
        # (editor, MCP server), loads it and does not overwrite it with a stale in-memory copy
        self._stamp: tuple[int, int, int] | None = None

    def _disk_stamp(self) -> tuple[int, int, int] | None:
        try:
            st = self.path.stat()
        except OSError:
            return None
        return (st.st_mtime_ns, st.st_size, st.st_ino)

    @property
    def changed_on_disk(self) -> bool:
        """The file changed since the last load or write (or was created or removed)."""
        return self._disk_stamp() != self._stamp

    def reload_if_changed(self) -> Config | None:
        """Load the file again if someone else changed it meanwhile; otherwise None.

        An invalid file raises ConfigError and the current in-memory configuration stays."""
        if not self.changed_on_disk:
            return None
        return self.load()

    @property
    def exists(self) -> bool:
        return self.path.is_file()

    def load(self) -> Config:
        stamp = self._disk_stamp()
        if not self.exists:
            self.doc = tomlkit.parse(DEFAULT_HEADER)
            self.config = Config()
            self._stamp = stamp
            return self.config
        try:
            text = self.path.read_text("utf-8")
            doc = tomlkit.parse(text)
        except (OSError, tomlkit.exceptions.TOMLKitError) as err:
            raise ConfigError(f"Cannot load {self.path}: {err}") from err
        self.config = parse_config(doc.unwrap(), str(self.path))
        self.doc = doc
        self._stamp = stamp
        return self.config

    # -- writing ----------------------------------------------------------
    def _validate_doc(self) -> Config:
        return parse_config(self.doc.unwrap(), str(self.path))

    def save(self) -> Config:
        """Validate the document and write it atomically. On error nothing is written."""
        config = self._validate_doc()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".config-", suffix=".toml")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(tomlkit.dumps(self.doc))
            Path(tmp).replace(self.path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
        self._stamp = self._disk_stamp()
        self.config = config
        return config

    def _aot(self, key: str) -> AoT:
        if key not in self.doc:
            self.doc[key] = tomlkit.aot()
        item = self.doc[key]
        if not isinstance(item, AoT):
            raise ConfigError(f"`{key}` must be an array of tables ([[{key}]])")
        return item

    def _table(self, key: str) -> Table:
        if key not in self.doc:
            self.doc[key] = tomlkit.table()
        item = self.doc[key]
        if not isinstance(item, Table):
            raise ConfigError(f"`{key}` must be a table ([{key}])")
        return item

    def _transaction(self, mutate: Any) -> Config:
        if self.changed_on_disk:
            # someone else edited the file meanwhile: change their version, not the stale copy
            self.load()
        backup = tomlkit.dumps(self.doc)
        try:
            mutate()
            return self.save()
        except Exception:
            self.doc = tomlkit.parse(backup)
            raise

    @staticmethod
    def _clean(values: dict[str, Any]) -> dict[str, Any]:
        return {k: v for k, v in values.items() if v is not None}

    # roots
    def upsert_root(self, root: RootConfig, index: int | None = None) -> Config:
        def mutate() -> None:
            aot = self._aot("roots")
            data = self._clean(root.model_dump(exclude_defaults=True) | {"path": root.path})
            if index is None:
                aot.append(tomlkit.item(data))
            else:
                table = aot[index]
                for key in list(table.keys()):
                    if key not in data:
                        del table[key]
                for key, value in data.items():
                    table[key] = value

        return self._transaction(mutate)

    def remove_root(self, index: int) -> Config:
        def mutate() -> None:
            aot = self._aot("roots")
            del aot[index]
            if len(aot) == 0:
                del self.doc["roots"]

        return self._transaction(mutate)

    # forges
    def upsert_forge(self, forge: ForgeConfig, index: int | None = None) -> Config:
        def mutate() -> None:
            aot = self._aot("forges")
            data = self._clean(
                forge.model_dump(exclude_defaults=True) | {"name": forge.name, "type": forge.type}
            )
            if index is None:
                aot.append(tomlkit.item(data))
            else:
                table = aot[index]
                for key in list(table.keys()):
                    if key not in data:
                        del table[key]
                for key, value in data.items():
                    table[key] = value

        return self._transaction(mutate)

    def remove_forge(self, index: int) -> Config:
        def mutate() -> None:
            aot = self._aot("forges")
            del aot[index]
            if len(aot) == 0:
                del self.doc["forges"]

        return self._transaction(mutate)

    # general sections
    def set_value(self, section: str, key: str, value: Any) -> Config:
        def mutate() -> None:
            table = self._table(section)
            if value is None:
                if key in table:
                    del table[key]
            else:
                table[key] = value

        return self._transaction(mutate)

    def set_top(self, key: str, value: Any) -> Config:
        def mutate() -> None:
            if value is None:
                if key in self.doc:
                    del self.doc[key]
            else:
                self.doc[key] = value

        return self._transaction(mutate)

    def add_allow(self, entry: AllowEntry) -> Config:
        def mutate() -> None:
            aot = self._aot("allowlist")
            aot.append(tomlkit.item(self._clean(entry.model_dump())))

        return self._transaction(mutate)

    def remove_allow(self, fingerprint: str) -> Config:
        def mutate() -> None:
            aot = self._aot("allowlist")
            for i in reversed(range(len(aot))):
                if aot[i].get("hash") == fingerprint:
                    del aot[i]
            if len(aot) == 0:
                del self.doc["allowlist"]

        return self._transaction(mutate)
