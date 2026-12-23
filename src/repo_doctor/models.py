"""Datové modely jádra (pydantic v2). Nezávislé na UI."""

from __future__ import annotations

import difflib
import fnmatch
import hashlib
from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from repo_doctor.i18n import _


class Severity(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def rank(self) -> int:
        return {"high": 3, "medium": 2, "low": 1}[self.value]

    @property
    def symbol(self) -> str:
        return {"high": "▲", "medium": "◆", "low": "●"}[self.value]

    @property
    def short(self) -> str:
        return {"high": "HIGH", "medium": "MED", "low": "LOW"}[self.value]

    @classmethod
    def parse(cls, value: str) -> Severity:
        aliases = {"med": "medium", "hi": "high", "lo": "low"}
        return cls(aliases.get(value.lower(), value.lower()))


# Jak moc si je kontrola nálezem jistá (#252). Odhad se ukáže, ale pásmo HIGH neurčí.
# (Bez docstringu: ten by se propsal do JSON schématu reportu, které je anglicky.)
class Confidence(StrEnum):
    CERTAIN = "certain"
    LIKELY = "likely"
    GUESS = "guess"

    @property
    def rank(self) -> int:
        return {"certain": 3, "likely": 2, "guess": 1}[self.value]

    @property
    def label(self) -> str:
        return {
            "certain": _("jistý"),
            "likely": _("pravděpodobný"),
            "guess": _("odhad"),
        }[self.value]


class Category(StrEnum):
    SECURITY = "security"
    MAINTENANCE = "maintenance"
    GIT = "git"
    FORGE = "forge"

    @property
    def label(self) -> str:
        return {
            "security": _("Bezpečnost"),
            "maintenance": _("Údržba"),
            "git": _("Stav gitu"),
            "forge": _("Hosting"),
        }[self.value]


class Location(BaseModel):
    model_config = ConfigDict(frozen=True)

    path: str | None = None
    line: int | None = None
    commit: str | None = None
    commit_date: datetime | None = None

    def render(self) -> str:
        parts: list[str] = []
        if self.path:
            parts.append(f"{self.path}:{self.line}" if self.line else self.path)
        if self.commit:
            parts.append(f"commit {self.commit[:7]}")
        if self.commit_date:
            parts.append(self.commit_date.strftime("%-d. %-m. %Y"))
        return " · ".join(parts)


class Finding(BaseModel):
    """Jeden nález. `snippet` je vždy už maskovaný – surové tajemství model nikdy nenese."""

    model_config = ConfigDict(frozen=True)

    check_id: str
    severity: Severity
    category: Category
    title: str
    message: str
    # jistota nálezu (#252); výchozí „jistý“ = chování kontrol před zavedením jistoty.
    # Do otisku nevstupuje – allowlist platí dál, i když se jistota změní.
    confidence: Confidence = Confidence.CERTAIN
    location: Location = Field(default_factory=Location)
    snippet: str | None = None
    kind: str | None = None
    fixable: bool = False
    key: str = ""
    data: dict[str, str | int | list[str]] = Field(default_factory=dict)

    @property
    def sets_band(self) -> bool:
        """Nález smí určit pásmo (skóre 1–39 a skupinu HIGH v triáži): jen jistý a pravděpodobný."""
        return self.confidence is not Confidence.GUESS

    @property
    def band_severity(self) -> Severity:
        """Závažnost pro pásmo: HIGH odhad se počítá jako MED (ukazuje se dál jako HIGH)."""
        if self.severity is Severity.HIGH and not self.sets_band:
            return Severity.MEDIUM
        return self.severity

    def fingerprint(self, repo_name: str) -> str:
        """Stabilní hash nálezu pro allowlist (nezávislý na čísle řádku)."""
        raw = "\0".join(
            [self.check_id, repo_name, self.location.path or "", self.key or self.message]
        )
        return hashlib.sha256(raw.encode()).hexdigest()[:16]


class RemoteInfo(BaseModel):
    name: str
    url: str  # redigovaná (bez přihlašovacích údajů)
    host: str | None = None
    owner_path: str | None = None
    forge: str | None = None  # název připojeného hostingu


class RepoState(BaseModel):
    branch: str | None = None
    detached: bool = False
    head: str | None = None
    default_branch: str | None = None
    uncommitted: int = 0
    unpushed: int = 0  # nepushnuté commity ve všech lokálních větvích (`Git.unpushed_total`)
    # aktuální větev vůči sledované větvi při skenu (`Git.tracking`, stejně jako Synchronizace);
    # None = bez sledované větve, detached HEAD, nebo výsledek ze starší verze
    upstream: str | None = None
    ahead: int | None = None
    behind: int | None = None
    last_commit: datetime | None = None
    pulse: list[int] = Field(default_factory=list)  # commity za den, nejstarší první
    commit_count: int = 0
    root_commit: str | None = None  # nejstarší kořenový commit HEAD (duplicitní klony bez remote)


class LanguageShare(BaseModel):
    name: str
    bytes: int


class EcosystemInfo(BaseModel):
    name: str  # python, node, rust, go
    managers: list[str] = Field(default_factory=list)  # uv, npm, pnpm, cargo…
    direct: int = 0  # přímé závislosti
    total: int = 0  # všechny (z lockfilu)


class AuthorCount(BaseModel):
    name: str
    commits: int


class RepoDetails(BaseModel):
    """Popis repa pro kartu a reporty (offline z gitu; `forge_*` z API hostingu)."""

    languages: list[LanguageShare] = Field(default_factory=list)  # sestupně podle velikosti
    files: int | None = None
    worktree_bytes: int | None = None  # součet velikostí souborů v HEAD
    git_bytes: int | None = None  # objekty v .git
    ecosystems: list[EcosystemInfo] = Field(default_factory=list)
    license: str | None = None
    first_commit: datetime | None = None
    commits_30d: int | None = None
    commits_year: int | None = None
    authors: int | None = None
    top_authors: list[AuthorCount] = Field(default_factory=list)
    branches: int | None = None
    last_tag: str | None = None
    last_tag_date: datetime | None = None
    forge_description: str | None = None
    forge_topics: list[str] = Field(default_factory=list)
    forge_stars: int | None = None
    forge_forks: int | None = None
    forge_open_issues: int | None = None
    forge_created: datetime | None = None
    forge_pushed: datetime | None = None


Visibility = Literal["public", "private", "unknown"]


class RepoResult(BaseModel):
    path: str
    name: str
    root: str
    remotes: list[RemoteInfo] = Field(default_factory=list)
    forge: str | None = None
    visibility: Visibility = "unknown"
    web_url: str | None = None
    archived: bool = False
    state: RepoState = Field(default_factory=RepoState)
    findings: list[Finding] = Field(default_factory=list)
    allowlisted: int = 0
    # nálezy skryté allowlistem (#301): karta repa je ukáže ve sbalené skupině, do skóre nejdou
    hidden: list[Finding] = Field(default_factory=list)
    hidden_fakes: int = 0  # zjevně vymyšlené hodnoty od gitleaksu, které se nehlásí
    skipped: dict[str, str] = Field(default_factory=dict)  # check_id → důvod
    errors: dict[str, str] = Field(default_factory=dict)
    forge_info: dict[str, str | int | bool | None] = Field(default_factory=dict)
    details: RepoDetails = Field(default_factory=RepoDetails)
    score: int | None = 100  # None = repo nešlo zkontrolovat (např. nedůvěryhodný vlastník)
    untrusted_owner: bool = False  # git odmítl repo kvůli safe.directory
    # repo jen na hostingu: `path` je kopie v mezipaměti, léčba ani jiné zápisy se nenabízejí
    hosting_only: bool = False
    # kopii repa z hostingu nešlo před skenem aktualizovat: repo se nekontrolovalo (skóre None),
    # aby výsledek nebyl ze starého commitu; text = proč
    stale_copy: str | None = None
    duration_ms: int = 0

    def counts(self) -> dict[Severity, int]:
        result = dict.fromkeys(Severity, 0)
        for f in self.findings:
            result[f.severity] += 1
        return result

    @property
    def worst(self) -> Severity | None:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=lambda s: s.rank)

    @property
    def worst_band(self) -> Severity | None:
        """Nejzávažnější nález pro pásmo – HIGH odhad repo do skupiny HIGH nedá (#252)."""
        if not self.findings:
            return None
        return max((f.band_severity for f in self.findings), key=lambda s: s.rank)


class ScanSummary(BaseModel):
    repos: int = 0
    by_severity: dict[Severity, int] = Field(default_factory=lambda: dict.fromkeys(Severity, 0))
    health: int = 100
    no_pulse: int = 0


class ScanResult(BaseModel):
    schema_version: int = 1
    tool_version: str = ""
    # jazyk textů nálezů (#230): zprávy se skládají při skenu, uložený sken v jiném jazyce
    # se proto nesmí ukázat (prázdné = neznámý, starší cache)
    language: str = ""
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    finished_at: datetime | None = None
    offline: bool = False
    roots: list[str] = Field(default_factory=list)
    repos: list[RepoResult] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    # problémy podle hostingu (název → zprávy), ukazuje je obrazovka Hostingy
    hosting_issues: dict[str, list[str]] = Field(default_factory=dict)
    cancelled: bool = False

    def summary(self, no_pulse_days: int = 90, now: datetime | None = None) -> ScanSummary:
        from repo_doctor.scoring import is_no_pulse

        by: dict[Severity, int] = dict.fromkeys(Severity, 0)
        for repo in self.repos:
            for sev, n in repo.counts().items():
                by[sev] += n
        scored = [r.score for r in self.repos if r.score is not None]
        health = round(sum(scored) / len(scored)) if scored else 100
        no_pulse = sum(1 for r in self.repos if is_no_pulse(r, no_pulse_days, now))
        return ScanSummary(repos=len(self.repos), by_severity=by, health=health, no_pulse=no_pulse)


class FileChange(BaseModel):
    """Jedna změna souboru. Operace se vyhodnocují až nad aktuálním obsahem (kvůli řetězení)."""

    path: str
    action: Literal["create", "append", "untrack", "replace"]
    content: str = ""
    header: str = ""  # komentář nad doplněným blokem (append)
    old: str | None = None  # obsah v HEAD – pro náhled diffu
    # `create` nad souborem, který založila dřívější oprava ve stejné větvi (#192): připoj
    # `extend`, je-li poslední klíč nejvyšší úrovně `extend_after_key` (YAML seznam)
    extend: str = ""
    extend_after_key: str = ""

    def result(self, current: str | None, *, created_in_batch: bool = False) -> str | None:
        """Nový obsah souboru; `None` = odstranit z indexu (soubor na disku zůstává).

        `created_in_batch`: soubor v HEAD není, založila ho dřívější oprava téže léčby. Pak se
        `create` neztratí, ale složí: ignore soubory dostanou chybějící řádky, ostatní `extend`.
        """
        if self.action == "untrack":
            return None
        if self.action == "replace":
            # celý nový obsah – jen pokud soubor od návrhu nikdo nezměnil
            if current == self.old:
                return self.content
            return _replace_lossless(current, self.old, self.content)
        if self.action == "create":
            if current is None:
                return self.content
            if not created_in_batch:
                return current  # existující soubor nepřepisujeme
            if is_line_list(self.path):
                return _merge_lines(current, self.content, "", ignore=True)
            if self.extend and last_top_level_key(current) == self.extend_after_key:
                eol = line_ending(current)
                extend = self.extend.replace("\n", eol) if eol != "\n" else self.extend
                return current + ("" if current.endswith("\n") else eol) + extend
            return current
        return _merge_lines(current, self.content, self.header, ignore=is_line_list(self.path))


def line_ending(text: str) -> str:
    """Konec řádku souboru: `\\r\\n`, má-li ho každý řádek, jinak `\\n`."""
    crlf = text.count("\r\n")
    return "\r\n" if crlf and crlf == text.count("\n") else "\n"


def decode_blob(blob: bytes | None) -> str | None:
    """Obsah souboru pro léčbu: bajty mimo UTF-8 projdou beze ztráty (`surrogateescape`, #259)."""
    return blob.decode("utf-8", "surrogateescape") if blob is not None else None


def encode_text(text: str) -> bytes:
    return text.encode("utf-8", "surrogateescape")


def lossy(text: str) -> str:
    """Podoba textu, jak ji vidí kontroly (`RepoContext.read_text`): bajty mimo UTF-8 jako U+FFFD.

    Obsah souborů v léčbě nese bajty mimo UTF-8 jako `surrogateescape` (#259)."""
    return text.encode("utf-8", "surrogateescape").decode("utf-8", "replace")


def _replace_lossless(current: str | None, old: str | None, content: str) -> str | None:
    """`replace` nad souborem s bajty mimo UTF-8 (#259): kontrola navrhla změnu nad podobou
    s U+FFFD (`old`), soubor v gitu ale má původní bajty. Nezměněné řádky se převezmou
    z `current` (bajty zůstanou), změněné z `content`. Když by změněný řádek bajty ztratil,
    nebo se soubor od návrhu opravdu změnil, zůstane soubor beze změny."""
    if current is None or old is None or lossy(current) != old:
        return current
    cur_lines = current.splitlines(keepends=True)
    old_lines = old.splitlines(keepends=True)
    if len(cur_lines) != len(old_lines):  # pragma: no cover - U+FFFD řádky nepřidává
        return current
    new_lines = content.splitlines(keepends=True)
    out: list[str] = []
    matcher = difflib.SequenceMatcher(None, old_lines, new_lines, autojunk=False)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            out.extend(cur_lines[i1:i2])
            continue
        if any(line != lossy(line) for line in cur_lines[i1:i2]):
            return current  # změněný řádek nese bajty mimo UTF-8 – nepoškodit
        out.extend(new_lines[j1:j2])
    return "".join(out)


def is_line_list(path: str) -> bool:
    """Soubor je seznam řádků bez pořadí (`.gitignore`, `.dockerignore`…)."""
    return path.rsplit("/", 1)[-1].endswith("ignore")


def last_top_level_key(text: str) -> str:
    """Poslední klíč nejvyšší úrovně YAML (bez komentářů a položek seznamu), jinak ""."""
    top = [
        line.split(":", 1)[0]
        for line in text.splitlines()
        if line and not line[0].isspace() and not line.startswith(("#", "-"))
    ]
    return top[-1] if top else ""


def ignore_covers(have: str, new: str) -> bool:
    """Pravidlo `have` v ignore souboru pokrývá `new` (`.env` pokrývá `/.env` i `.env/`).

    Jen jisté případy: stejný vzor, nebo `have` bez lomítka uvnitř (platí v každé složce),
    jehož jméno nebo jednoduchý vzor s `*` odpovídá poslední části `new`. Pravidlo jen pro
    složky (`x/`) nepokrývá `x`.
    """
    have, new = have.strip(), new.strip()
    if have == new:
        return True
    if not have or not new or have.startswith(("!", "#")) or new.startswith(("!", "#")):
        return False
    if have.endswith("/") and not new.endswith("/"):
        return False
    have_name, new_name = have.rstrip("/"), new.rstrip("/")
    if new_name == have_name:  # `x` pokrývá `x/`
        return True
    if "/" in have_name or any(c in have_name for c in "[?\\") or "**" in have_name:
        return False
    # vzor bez lomítka platí v každé složce: `.env` pokrývá `/config/.env`, `.env.*` i
    # `/.env.production` (`*` uvnitř jedné části cesty znamená totéž co ve fnmatch)
    return fnmatch.fnmatchcase(new_name.rsplit("/", 1)[-1], have_name)


def _merge_lines(current: str | None, content: str, header: str, *, ignore: bool = False) -> str:
    """Doplní řádky z `content`, které v souboru ještě nejsou (pod komentář `header`).

    `ignore`: soubor je seznam vzorů (`.gitignore`); vynechá se i vzor, který už pokrývá
    jiný řádek (#213: `.env` z jedné opravy a `/.env` z druhé)."""
    lines = [line.strip() for line in (current or "").splitlines()]
    existing = set(lines)
    additions: list[str] = []
    for line in content.splitlines():
        key = line.strip()
        if not key or key in existing:
            continue
        if ignore and any(ignore_covers(have, key) for have in existing):
            continue
        existing.add(key)
        additions.append(line)
    if not additions:
        return current if current is not None else ""
    base = current or ""
    eol = line_ending(base)  # připsané řádky mají stejné konce jako soubor (#259)
    if base and not base.endswith("\n"):
        base += eol
    block = ([header] if header else []) + additions
    separator = eol if base.strip() else ""
    return base + separator + eol.join(block) + eol


class LocalAction(BaseModel):
    """Změna jen v `.git/` repa uživatele (nic se necommituje), např. lokální `user.email`.

    `display_old`/`display_new` jsou podoby pro náhled (např. maskovaný e-mail).
    """

    kind: Literal["git_config", "hook"]
    key: str  # klíč konfigurace, nebo název hooku (`pre-push`)
    value: str  # nová hodnota, nebo obsah hooku
    description: str
    display_old: str | None = None
    display_new: str | None = None


class Patch(BaseModel):
    """Navržená oprava. Vygenerování patche nic nemění, aplikace je samostatný krok."""

    check_id: str
    title: str
    summary: str
    changes: list[FileChange] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    local: list[LocalAction] = Field(default_factory=list)
    variant: str = ""  # víc alternativ jedné kontroly (uživatel vybere jednu)
    details: str = ""  # delší vysvětlení do těla commitu (a tím do popisu PR), ne do seznamu

    @property
    def key(self) -> str:
        return f"{self.check_id}:{self.variant}" if self.variant else self.check_id

    @property
    def local_only(self) -> bool:
        return not self.changes and bool(self.local)

    @property
    def commit_message(self) -> str:
        body = f"{self.summary}\n\n{self.details}" if self.details else self.summary
        return f"chore(repo-doctor): {self.check_id}\n\n{body}\n"

    def diff(self) -> str:
        from repo_doctor.fixes import render_diff

        result: str = render_diff(self)
        return result
