"""Volitelné ověření, jestli nalezený token ještě platí (#258).

Nejcitlivější věc, kterou repo-doctor umí: nalezený token se pošle poskytovateli a ten
řekne, jestli platí. Proto:

- Nikdy samo. Žádný sken, plánovaný sken, `guard` ani MCP server tenhle modul nevolá (hlídá
  to test); spouští ho jen výslovná akce na jednom nálezu v TUI nebo příkaz `verify-token`,
  vždy po náhledu a potvrzení (výchozí „Zrušit“).
- Token jde jen na oficiální API hostitele poskytovatele podle jeho formátu (pevná tabulka
  `PROVIDERS`), nikdy na host z repa, nálezu nebo přesměrování. Jen `https`, přesměrování se
  nenásledují, proxy z prostředí ani `allow_http_hosts` se nepoužijí. Vlastní instance
  (GitLab) jen tehdy, když ji má uživatel v konfiguraci jako svůj hosting a repo k ní patří.
- Jen dotaz pro čtení „kdo jsem“ – nic, co mění stav, vypisuje data nebo token ruší
  (instalační token GitHub App, který „kdo jsem“ volat nesmí, jen stav limitu dotazů).
- Hodnota tokenu se čte z pracovního stromu nebo commitu až při akci, je jen v paměti
  v `masking.Token` a nikam se nezapisuje. Z odpovědi zůstane jen verdikt.
- Verdikt je opatrný: „neplatí“ nález neschová ani nesníží (401 může znamenat i omezení IP
  nebo token pro jinou instanci), „platí“ zvýší jistotu na jistou, chyba sítě = nejde ověřit.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

import httpx

from repo_doctor.config import Config
from repo_doctor.forges.urls import forge_web_host
from repo_doctor.gitwrap import Git, GitError
from repo_doctor.httpclient import USER_AGENT
from repo_doctor.i18n import N_, _
from repo_doctor.masking import Token, mask
from repo_doctor.models import Confidence, Finding, RepoResult
from repo_doctor.netpolicy import normalize_host
from repo_doctor.secrets_scan import RULES, fingerprint

TIMEOUT_S = 10.0  # jeden dotaz, bez opakování
MAX_FILE_BYTES = 4 * 1024 * 1024  # větší soubor se kvůli jednomu tokenu nečte
SECRET_CHECKS = ("secrets-tree", "secrets-history")
DATA_KEY = "liveness"  # verdikt v `Finding.data` (jen "live" / "dead" / "unknown")

Auth = Literal["bearer", "private-token"]


class Verdict(StrEnum):
    LIVE = "live"
    DEAD = "dead"
    UNKNOWN = "unknown"

    @property
    def label(self) -> str:
        return {
            "live": _("platí"),
            "dead": _("neplatí"),
            "unknown": _("nejde ověřit"),
        }[self.value]


@dataclass(frozen=True)
class Provider:
    """Poskytovatel tokenu: formát, oficiální API host a neškodný dotaz „kdo jsem“."""

    id: str
    label: str
    pattern: re.Pattern[str]  # celý token (fullmatch)
    host: str
    path: str
    auth: Auth = "bearer"
    # Typ hostingu, který vydává stejný formát i na vlastních instancích. `issuer`:
    # "remote" = instanci určí remote repa (veřejná služba `web_host`, nebo tvůj https
    # hosting z konfigurace), jinak se odmítne; "public" = veřejná služba, pokud repo nemá
    # remote na tvé vlastní instanci (GitHub Enterprise); "" = jen veřejná služba.
    forge_type: str | None = None
    web_host: str | None = None
    issuer: Literal["", "remote", "public"] = ""
    slack: bool = False  # Slack odpovídá vždy 200, verdikt je v těle (`ok`, `error`)
    # `/rate_limit` GitHubu odpoví 200 i bez přihlášení: „platí“ jen s limitem přihlášeného
    rate_limit: bool = False


def _p(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern)


# Pevná tabulka (#258). Obnovovací tokeny (ghr_, xoxr-, dor_v1_) se jako přihlášení
# nepoužívají – dotaz by vždy skončil 401 a mylně „neplatí“, proto chybí.
PROVIDERS: tuple[Provider, ...] = (
    Provider(
        "github",
        "GitHub",
        _p(r"(?:gh[pou]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})"),
        "api.github.com",
        "/user",
        forge_type="github",
        web_host="github.com",
        issuer="public",
    ),
    # Instalační token GitHub App (`ghs_`, i GITHUB_TOKEN z Actions) není uživatel: `/user`
    # vrací 403. `/rate_limit` smí volat (je v seznamu GitHubu pro instalační tokeny), nic
    # nemění, nevrací žádná data repozitářů ani účtu, jen počty dotazů, a do limitu se
    # nepočítá; neplatný token odmítne 401 jako každý dotaz s přihlášením.
    Provider(
        "github-app",
        "GitHub",
        _p(r"ghs_[A-Za-z0-9]{36,255}"),
        "api.github.com",
        "/rate_limit",
        forge_type="github",
        web_host="github.com",
        issuer="public",
        rate_limit=True,
    ),
    Provider(
        "gitlab",
        "GitLab",
        _p(r"glpat-[A-Za-z0-9_\-]{20,}"),
        "gitlab.com",
        "/api/v4/personal_access_tokens/self",
        auth="private-token",
        forge_type="gitlab",
        web_host="gitlab.com",
        issuer="remote",
    ),
    Provider("npm", "npm", _p(r"npm_[A-Za-z0-9]{36}"), "registry.npmjs.org", "/-/whoami"),
    Provider(
        "slack",
        "Slack",
        _p(r"xox[abpos]-[A-Za-z0-9-]{10,}"),
        "slack.com",
        "/api/auth.test",
        slack=True,
    ),
    Provider(
        "huggingface",
        "Hugging Face",
        _p(r"hf_[A-Za-z0-9]{30,40}"),
        "huggingface.co",
        "/api/whoami-v2",
    ),
    Provider(
        "digitalocean",
        "DigitalOcean",
        _p(r"do[po]_v1_[a-f0-9]{64}"),
        "api.digitalocean.com",
        "/v2/account",
    ),
    Provider(
        "stripe",
        "Stripe",
        _p(r"(?:sk|rk)_live_[A-Za-z0-9]{20,99}"),
        "api.stripe.com",
        "/v1/account",
    ),
)
# Limit dotazů GitHubu bez přihlášení (podle IP adresy); přihlášený token má vyšší
ANONYMOUS_RATE_LIMIT = 60
# Slack: chyby, které znamenají neplatný token (ostatní, např. `ratelimited`, = nejde ověřit)
SLACK_DEAD = frozenset(
    {"invalid_auth", "not_authed", "token_revoked", "token_expired", "account_inactive"}
)
UNSUPPORTED_NOTE = N_(
    "Ověřit jde jen tokeny GitHubu, GitLabu, npm, Slacku, Hugging Face, DigitalOcean a Stripe. "
    "PyPI ani AWS dotaz jen pro čtení, který by token ověřil, nenabízejí."
)


class LivenessRefused(Exception):
    """Ověření se neprovede; zpráva je pro uživatele a token nikdy neobsahuje."""


@dataclass(frozen=True)
class Target:
    provider: Provider
    host: str  # hostname bez portu
    port: int | None
    url: str
    forge: str | None = None  # název hostingu z konfigurace, je-li to vlastní instance

    @property
    def netloc(self) -> str:
        return f"{self.host}:{self.port}" if self.port else self.host


@dataclass(frozen=True, repr=False)
class Plan:
    """Připravené ověření jednoho nálezu. Token je jen v paměti a `repr` ho neprozradí."""

    finding_key: str
    kind: str
    masked: str
    target: Target
    token: Token

    def __repr__(self) -> str:
        return f"Plan({self.target.provider.id}, {self.masked})"


@dataclass(frozen=True)
class Result:
    verdict: Verdict
    reason: str
    status: int | None = None


def identify(value: str) -> Provider | None:
    return next((p for p in PROVIDERS if p.pattern.fullmatch(value)), None)


def supports(finding: Finding) -> bool:
    """Nález tajemství, u kterého jde token dohledat (otisk v klíči `pravidlo:otisk`)."""
    return finding.check_id in SECRET_CHECKS and ":" in (finding.key or "")


def _fp(finding: Finding) -> str:
    return (finding.key or "").split(":", 1)[1]


def _find(text: str, fp: str) -> Token | None:
    """Token s otiskem `fp` v textu – jen hodnota, kterou umí ověřit některý poskytovatel."""
    seen: set[str] = set()
    for line in text.splitlines():
        for rule in RULES:
            for m in rule.pattern.finditer(line):
                value = m.group(rule.group)
                if value in seen or identify(value) is None:
                    continue
                seen.add(value)
                if fingerprint(value) == fp:
                    return Token(value)
    return None


def _read_text(repo_path: Path, finding: Finding) -> str:
    where = finding.location
    source = str(finding.data.get("source", ""))
    if finding.check_id == "secrets-tree":
        rel = where.path or ""
        target = repo_path / rel
        try:
            resolved = target.resolve()
            if (
                not rel
                or target.is_symlink()
                or not resolved.is_relative_to(repo_path.resolve())
                or not target.is_file()
                or target.stat().st_size > MAX_FILE_BYTES
            ):
                raise LivenessRefused(
                    _("Soubor {path} v pracovním stromu není nebo je moc velký.").format(path=rel)
                )
            return target.read_bytes().decode("utf-8", "replace")
        except OSError as err:
            raise LivenessRefused(_("Soubor {path} nejde přečíst.").format(path=rel)) from err
    git = Git(repo_path)
    try:
        if source == "message" and where.commit:
            return git.run("log", "-1", "--format=%B", where.commit, "--", check=False)
        if where.commit and where.path and source in ("", "unreachable"):
            data = git.show_file(where.commit, where.path)
            if data is not None and len(data) <= MAX_FILE_BYTES:
                return data.decode("utf-8", "replace")
            raise LivenessRefused(
                _("Soubor {path} v commitu {commit} už v gitu není.").format(
                    path=where.path, commit=where.commit[:7]
                )
            )
    except GitError as err:
        raise LivenessRefused(_("git nedokázal obsah přečíst.")) from err
    raise LivenessRefused(_("Token ve stashi nebo v anotaci tagu se neověřuje."))


def _remote_hosts(repo: RepoResult) -> list[str]:
    """Hosty remote repa (z detekce při skenu), malými písmeny; nečitelné se vynechají."""
    out: list[str] = []
    for remote in repo.remotes:
        host = normalize_host(remote.host or "")
        if isinstance(host, str) and host not in out:
            out.append(host)
    return out


def _unknown_instance(provider: Provider, hosts: list[str]) -> LivenessRefused:
    return LivenessRefused(
        _(
            "Nejde určit, ze které instance {provider} token je (remote repa: {hosts}) – nic se "
            "neodeslalo. Ověř ho ručně na své instanci."
        ).format(provider=provider.label, hosts=", ".join(hosts) or _("žádný"))
    )


def target_for(provider: Provider, config: Config, repo: RepoResult) -> Target:
    """Kam se token pošle – jen k poskytovateli, který ho mohl vydat.

    GitLab: gitlab.com jen s remote na gitlab.com, vlastní instance jen jako hosting typu
    gitlab z konfigurace s adresou přes https a s remote na stejném hostu; jinak (jiný host,
    bez remote, dvě instance) odmítne. GitHub: api.github.com, kromě repa s remote na
    GitHub Enterprise z konfigurace (stejný formát tokenu) – tam odmítne.
    `allow_http_hosts` tu neplatí."""
    official = Target(provider, provider.host, None, f"https://{provider.host}{provider.path}")
    if not provider.issuer:
        return official
    hosts = _remote_hosts(repo)
    own = {
        forge_web_host(f): f
        for f in config.forges
        if f.enabled and f.type == provider.forge_type and forge_web_host(f) != provider.web_host
    }
    if provider.issuer == "public":
        for host in hosts:
            if (forge := own.get(host)) is not None:
                raise LivenessRefused(
                    _(
                        "Repo má remote na {host}, tvém GitHub Enterprise ({name}) – token "
                        "může být odtamtud, na {official} se proto neposílá. Nic se "
                        "neodeslalo, ověř ho ručně na své instanci."
                    ).format(host=host, name=forge.name, official=provider.host)
                )
        return official
    candidates: list[Target] = []
    for host in hosts:
        if host == provider.web_host:
            candidates.append(official)
            continue
        forge = own.get(host)
        if forge is None or not forge.url:
            continue
        parts = urlsplit(forge.url)
        if parts.scheme != "https" or not parts.hostname:
            raise LivenessRefused(
                _(
                    "Hosting {name} má adresu přes http – token se po nešifrovaném spojení "
                    "neposílá, nic se neodeslalo."
                ).format(name=forge.name)
            )
        candidates.append(
            Target(
                provider,
                parts.hostname.lower(),
                parts.port,
                forge.url.rstrip("/") + provider.path,
                forge=forge.name,
            )
        )
    if len({c.url for c in candidates}) != 1:
        raise _unknown_instance(provider, hosts)
    return candidates[0]


def allowed_netlocs(provider: Provider, config: Config) -> set[str]:
    """Hosty, na které smí token tohoto poskytovatele odejít (oficiální a tvé hostingy)."""
    out = {provider.host}
    if provider.issuer == "remote":
        for forge in config.forges:
            if forge.type != provider.forge_type or not forge.url:
                continue
            parts = urlsplit(forge.url)
            if parts.scheme == "https" and parts.hostname:
                host = parts.hostname.lower()
                out.add(f"{host}:{parts.port}" if parts.port else host)
    return out


def prepare(repo: RepoResult, finding: Finding, config: Config, *, offline: bool) -> Plan:
    """Dohledá token nálezu (až teď, z pracovního stromu nebo commitu) a určí, kam půjde."""
    if offline:
        raise LivenessRefused(_("Offline režim: ověření tokenu potřebuje síť, nic se neodeslalo."))
    if not supports(finding):
        raise LivenessRefused(_("Ověřit jde jen token z kontrol secrets-tree a secrets-history."))
    text = _read_text(Path(repo.path), finding)
    token = _find(text, _fp(finding))
    if token is None:
        raise LivenessRefused(
            _("Token k nálezu se nenašel, nebo ho repo-doctor ověřit neumí. {note}").format(
                note=_(UNSUPPORTED_NOTE)
            )
        )
    provider = identify(token.reveal())
    assert provider is not None  # noqa: S101 - `_find` vrací jen rozpoznané tokeny
    return Plan(
        finding_key=finding.key,
        kind=finding.kind or provider.label,
        masked=mask(token.reveal()),
        target=target_for(provider, config, repo),
        token=token,
    )


def preview(plan: Plan) -> str:
    """Náhled pro potvrzení: kam přesně token odejde a co se s odpovědí stane."""
    t = plan.target
    lines = [
        _("Token {masked} ({kind}) opustí tento počítač: odešle se na {url}.").format(
            masked=plan.masked, kind=plan.kind, url=t.url
        ),
        _(
            "Je to jediný dotaz jen pro čtení („kdo jsem“) na oficiální API {provider}; nic "
            "nemění a token neruší. Bez opakování, časový limit {timeout:g} s, přesměrování "
            "se nenásledují."
        ).format(provider=t.provider.label, timeout=TIMEOUT_S),
        _(
            "Hodnota tokenu se nikam neuloží ani nevypíše. Z odpovědi zůstane jen výsledek "
            "platí / neplatí / nejde ověřit."
        ),
    ]
    if t.provider.rate_limit:
        lines.append(
            _(
                "Instalační token GitHub App (ghs_) dotaz „kdo jsem“ volat nesmí, proto se ptá "
                "na stav limitu dotazů: odpověď obsahuje jen počty dotazů, žádná data "
                "repozitářů ani účtu, a do limitu se nepočítá."
            )
        )
    if t.forge:
        lines.append(
            _(
                "{host} je tvůj hosting {name} z konfigurace repo-doctoru a remote repa je na "
                "stejném hostu."
            ).format(host=t.netloc, name=t.forge)
        )
    elif t.provider.issuer == "remote":
        lines.append(_("Remote repa je na {host}.").format(host=t.provider.web_host))
    elif t.provider.issuer == "public":
        lines.append(
            _(
                "Repo nemá remote na GitHub Enterprise z konfigurace. Je-li token z jiné "
                "instance GitHub Enterprise, zruš to – odešel by na {host}."
            ).format(host=t.host)
        )
    lines.append(
        _(
            "„Neplatí“ nález neschová ani nesníží jeho závažnost: odmítnutí může znamenat i "
            "omezení IP adres nebo token pro jinou instanci. Rotuj ho tak jako tak."
        )
    )
    return "\n\n".join(lines)


def _headers(plan: Plan) -> dict[str, str]:
    value = plan.token.reveal()
    if plan.target.provider.auth == "private-token":
        return {"PRIVATE-TOKEN": value}
    return {"Authorization": f"Bearer {value}"}


def _check_target(target: Target, config: Config) -> None:
    parts = urlsplit(target.url)
    netloc = parts.netloc.lower()
    if (
        parts.scheme != "https"
        or netloc != target.netloc
        or netloc not in allowed_netlocs(target.provider, config)
        or parts.username is not None
    ):
        raise LivenessRefused(
            _(
                "Host {host} není oficiální API pro {provider} ani tvůj hosting – nic se "
                "neodeslalo."
            ).format(host=parts.hostname or "?", provider=target.provider.label)
        )


def _authenticated_limit(resp: httpx.Response) -> bool:
    """Odpověď `/rate_limit` patří přihlášenému tokenu: limit `core` nad limitem bez přihlášení."""
    try:
        body = json.loads(resp.content)
    except ValueError:
        return False
    resources = body.get("resources") if isinstance(body, dict) else None
    core = resources.get("core") if isinstance(resources, dict) else None
    limit = core.get("limit") if isinstance(core, dict) else None
    return type(limit) is int and limit > ANONYMOUS_RATE_LIMIT


def _verdict(target: Target, resp: httpx.Response) -> Result:
    status = resp.status_code
    host = target.netloc
    if 300 <= status < 400:
        return Result(
            Verdict.UNKNOWN,
            _("{host} přesměrovává jinam – přesměrování se nenásleduje.").format(host=host),
            status,
        )
    if target.provider.slack and status == 200:
        try:
            body = json.loads(resp.content)
        except ValueError:
            body = None
        ok = body.get("ok") if isinstance(body, dict) else None
        error = body.get("error") if isinstance(body, dict) else None
        if ok is True:
            return Result(Verdict.LIVE, _("{host} token přijal.").format(host=host), status)
        if isinstance(error, str) and error in SLACK_DEAD:
            return Result(
                Verdict.DEAD,
                _("{host} token odmítl ({error}).").format(host=host, error=error),
                status,
            )
        return Result(
            Verdict.UNKNOWN,
            _("{host} odpověděl nečekaně – nejde říct, jestli token platí.").format(host=host),
            status,
        )
    if target.provider.rate_limit and status == 200 and not _authenticated_limit(resp):
        return Result(
            Verdict.UNKNOWN,
            _("{host} odpověděl jako bez přihlášení – nejde říct, jestli token platí.").format(
                host=host
            ),
            status,
        )
    if status == 200:
        return Result(Verdict.LIVE, _("{host} token přijal.").format(host=host), status)
    if status == 401:
        return Result(Verdict.DEAD, _("{host} token odmítl (HTTP 401).").format(host=host), status)
    if status == 403:
        return Result(
            Verdict.UNKNOWN,
            _(
                "{host} vrátil HTTP 403 – token možná platí, jen nemá oprávnění na tento dotaz."
            ).format(host=host),
            status,
        )
    return Result(
        Verdict.UNKNOWN,
        _("{host} vrátil HTTP {status}.").format(host=host, status=status),
        status,
    )


async def verify(
    plan: Plan,
    config: Config,
    *,
    timeout: float = TIMEOUT_S,
    transport: httpx.AsyncBaseTransport | None = None,
) -> Result:
    """Jeden dotaz na cíl z plánu. Chyba sítě, limit i nečekaná odpověď = nejde ověřit."""
    target = plan.target
    _check_target(target, config)

    async def guard(request: httpx.Request) -> None:
        # pojistka i pro případ, že by httpx adresu jakkoli změnil
        if request.url.scheme != "https" or request.url.netloc.decode().lower() != target.netloc:
            raise LivenessRefused(_("Dotaz mimo ověřený host – nic se neodeslalo."))

    headers = {"User-Agent": USER_AGENT, "Accept": "application/json", **_headers(plan)}
    try:
        async with httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=False,
            trust_env=False,  # žádné proxy ani .netrc z prostředí
            verify=True,
            transport=transport,
            event_hooks={"request": [guard]},
        ) as client:
            resp = await client.get(target.url, headers=headers)
            await resp.aclose()
    except httpx.TimeoutException:
        return Result(
            Verdict.UNKNOWN,
            _("{host} neodpověděl do {timeout:g} s.").format(host=target.netloc, timeout=timeout),
        )
    except httpx.HTTPError as err:
        return Result(
            Verdict.UNKNOWN,
            _("{host} není dostupný ({error}).").format(
                host=target.netloc, error=type(err).__name__
            ),
        )
    return _verdict(target, resp)


def apply(repo: RepoResult, finding_key: str, check_id: str, result: Result) -> Finding | None:
    """Verdikt do nálezu v paměti: „platí“ zvýší jistotu na jistou, jinak se nemění nic
    kromě poznámky. Závažnost se nikdy nesníží a nález se neschová."""
    from repo_doctor.scoring import score

    for i, f in enumerate(repo.findings):
        if f.key != finding_key or f.check_id != check_id:
            continue
        update: dict[str, object] = {"data": {**f.data, DATA_KEY: result.verdict.value}}
        if result.verdict is Verdict.LIVE:
            update["confidence"] = Confidence.CERTAIN
        new = f.model_copy(update=update)
        repo.findings[i] = new
        if repo.score is not None:
            repo.score = score(repo.findings)
        return new
    return None
