"""Vestavěný skener tajemství (regexy + entropie) a volitelné napojení na gitleaks.

Surová hodnota tajemství nikdy neopustí tento modul: výsledkem je `SecretMatch` s maskovanou
ukázkou a otiskem (sha256), podle kterého se nálezy deduplikují.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import re
import tempfile
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path, PurePosixPath

from repo_doctor.gitwrap import Git, GitError, git_env, run_process
from repo_doctor.i18n import N_, _
from repo_doctor.masking import mask
from repo_doctor.models import Confidence


@dataclass(frozen=True)
class Rule:
    id: str
    kind: str
    pattern: re.Pattern[str]
    group: int = 0
    min_entropy: float | None = None
    keywords: tuple[str, ...] = ()
    config_only: bool = False  # jen v konfiguračních souborech (.env, yaml, ini…)
    paths: re.Pattern[str] | None = None  # jen v souborech, jejichž cesta odpovídá


def _r(pattern: str, flags: int = 0) -> re.Pattern[str]:
    return re.compile(pattern, flags)


# Obecné tajemství (klíčové slovo + entropie): nejkratší hodnota a nejnižší entropie.
GENERIC_MIN_LEN = 12
GENERIC_MIN_ENTROPY = 3.5

RULES: tuple[Rule, ...] = (
    Rule(
        "aws-access-key",
        "AWS access key",
        _r(r"\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b"),
        1,
        keywords=("AKIA", "ASIA", "ABIA", "ACCA"),
    ),
    Rule(
        "aws-secret-key",
        "AWS secret key",
        _r(
            r"(?i)aws_?secret_?(?:access_?)?key\W{0,5}[:=]\s*[\"']?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])"
        ),
        1,
        3.5,
        ("aws",),
    ),
    Rule(
        "github-token",
        "GitHub token",
        _r(r"\b(gh[pousr]_[A-Za-z0-9]{36,255})\b"),
        1,
        keywords=("ghp_", "gho_", "ghu_", "ghs_", "ghr_"),
    ),
    Rule(
        "github-pat",
        "GitHub fine-grained token",
        _r(r"\b(github_pat_[A-Za-z0-9_]{60,255})\b"),
        1,
        keywords=("github_pat_",),
    ),
    Rule(
        "gitlab-token",
        "GitLab token",
        _r(r"\b(gl(?:pat|dt|rt|ptt|cbt)-[A-Za-z0-9_\-]{20,})"),
        1,
        keywords=("glpat-", "gldt-", "glrt-", "glptt-", "glcbt-"),
    ),
    Rule(
        "slack-token",
        "Slack token",
        _r(r"\b((?:xox[abposr]|xapp)-[A-Za-z0-9-]{10,})"),
        1,
        keywords=("xox", "xapp-"),
    ),
    Rule(
        "slack-webhook",
        "Slack webhook",
        _r(r"(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{16,})"),
        1,
        keywords=("hooks.slack.com",),
    ),
    Rule(
        "anthropic-key",
        N_("Anthropic API klíč"),
        _r(r"\b(sk-ant-[A-Za-z0-9]+-[A-Za-z0-9_\-]{32,})"),
        1,
        keywords=("sk-ant-",),
    ),
    Rule(
        "openai-key",
        N_("OpenAI API klíč"),
        _r(r"\b(sk-(?:proj-|svcacct-|admin-)?(?!ant-)[A-Za-z0-9_\-]{32,})"),
        1,
        3.0,
        ("sk-",),
    ),
    Rule(
        "stripe-key",
        N_("Stripe API klíč"),
        _r(r"\b((?:sk|rk)_live_[A-Za-z0-9]{20,99})(?![A-Za-z0-9])"),
        1,
        keywords=("sk_live_", "rk_live_"),
    ),
    Rule(
        "google-api-key",
        N_("Google API klíč"),
        _r(r"\b(AIza[0-9A-Za-z_\-]{35})(?![0-9A-Za-z_\-])"),
        1,
        keywords=("AIza",),
    ),
    Rule(
        # JSON klíč servisního účtu GCP: otisk z těla klíče, ne z pevné hlavičky
        "gcp-service-account",
        N_("Klíč servisního účtu Google Cloud"),
        _r(
            r'"private_key"\s*:\s*"-----BEGIN (?:RSA )?PRIVATE KEY-----(?:\\n)?([A-Za-z0-9+/=]{40,})'
        ),
        1,
        keywords=('"private_key"',),
    ),
    Rule(
        "azure-storage-key",
        N_("Azure klíč (storage / connection string)"),
        _r(
            r"(?i)\b(?:AccountKey|SharedAccessKey)\s*=\s*([A-Za-z0-9+/]{40,100}={0,2})(?![A-Za-z0-9+/=])"
        ),
        1,
        3.5,
        ("accountkey", "sharedaccesskey"),
    ),
    Rule(
        # samotný klíč účtu Azure Storage (64 bajtů v base64) na řádku se slovem azure/storage
        "azure-storage-key",
        N_("Azure klíč (storage / connection string)"),
        _r(r"(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{86}==)(?![A-Za-z0-9+/=])"),
        1,
        4.0,
        ("azure", "storage", "accountkey"),
    ),
    Rule(
        "digitalocean-token",
        "DigitalOcean token",
        _r(r"\b(do[opr]_v1_[a-f0-9]{64})\b"),
        1,
        keywords=("dop_v1_", "doo_v1_", "dor_v1_"),
    ),
    Rule(
        "npm-token",
        "npm token",
        _r(r"\b(npm_[A-Za-z0-9]{36})(?![A-Za-z0-9])"),
        1,
        keywords=("npm_",),
    ),
    Rule(
        "npmrc-auth",
        N_("Přihlašovací údaj v .npmrc"),
        _r(r"(?i)(?<![A-Za-z0-9])_auth(?:Token)?\s*=\s*[\"']?([^\s\"'$]{12,200})"),
        1,
        keywords=("_auth",),
        paths=_r(r"(^|/)\.npmrc$"),
    ),
    Rule(
        "pypi-token",
        "PyPI token",
        _r(r"\b(pypi-AgE[A-Za-z0-9_\-]{50,})"),
        1,
        keywords=("pypi-",),
    ),
    Rule(
        "discord-webhook",
        "Discord webhook",
        _r(
            r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_\-]{60,})"
        ),
        1,
        keywords=("discord",),
    ),
    Rule(
        # tvar tokenu bota není jednoznačný, proto jen na řádku se slovem discord
        "discord-token",
        N_("Discord token bota"),
        _r(
            r"\b([MNO][A-Za-z0-9_\-]{23,27}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,40})(?![A-Za-z0-9_\-])"
        ),
        1,
        keywords=("discord",),
    ),
    Rule(
        "telegram-bot-token",
        N_("Telegram token bota"),
        _r(r"\b([0-9]{8,10}:AA[A-Za-z0-9_\-]{33})(?![A-Za-z0-9_\-])"),
        1,
        keywords=(":AA",),
    ),
    Rule(
        "sendgrid-key",
        N_("SendGrid API klíč"),
        _r(r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})(?![A-Za-z0-9_\-])"),
        1,
        keywords=("SG.",),
    ),
    Rule(
        "twilio-key",
        N_("Twilio API klíč"),
        _r(r"\b(SK[0-9a-fA-F]{32})\b"),
        1,
        3.0,
        ("SK",),
    ),
    Rule(
        "twilio-key",
        N_("Twilio API klíč"),
        _r(r"(?i)twilio[A-Za-z0-9_]{0,20}token[\"']?\s*[:=]\s*[\"']?([a-f0-9]{32})\b"),
        1,
        3.0,
        ("twilio",),
    ),
    Rule(
        "mailgun-key",
        N_("Mailgun API klíč"),
        _r(r"\b(key-[0-9a-f]{32})\b"),
        1,
        3.0,
        ("key-",),
    ),
    Rule(
        "mailgun-key",
        N_("Mailgun API klíč"),
        _r(
            r"(?i)mailgun[A-Za-z0-9_]{0,20}[\"']?\s*[:=]\s*[\"']?([0-9a-f]{32}-[0-9a-f]{8}-[0-9a-f]{8})\b"
        ),
        1,
        3.0,
        ("mailgun",),
    ),
    Rule(
        "tailscale-key",
        N_("Tailscale klíč"),
        _r(r"\b(tskey-[A-Za-z0-9]+-[A-Za-z0-9\-]{20,})"),
        1,
        keywords=("tskey-",),
    ),
    Rule(
        "huggingface-token",
        "Hugging Face token",
        _r(r"\b(hf_[A-Za-z0-9]{30,40})(?![A-Za-z0-9])"),
        1,
        3.0,
        ("hf_",),
    ),
    Rule(
        "age-secret-key",
        N_("Privátní klíč age"),
        _r(r"\b(AGE-SECRET-KEY-1[0-9A-Z]{58})\b"),
        1,
        keywords=("AGE-SECRET-KEY-",),
    ),
    Rule(
        # .docker/config.json: "auth" je base64 z „uživatel:heslo“ (ověří se dekódováním)
        "docker-auth",
        N_("Přihlašovací údaje k Docker registru"),
        _r(r'"auth"\s*:\s*"([A-Za-z0-9+/]{12,}={0,2})"'),
        1,
        keywords=('"auth"',),
        paths=_r(r"(?i)(^|/)(\.dockercfg|[^/]*\.json)$"),
    ),
    Rule(
        "private-key",
        N_("Privátní klíč"),
        _r(r"(-----BEGIN (?:RSA |DSA |EC |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----)"),
        1,
        keywords=("PRIVATE KEY",),
    ),
    Rule(
        "jwt",
        "JWT",
        _r(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"),
        1,
        keywords=("eyJ",),
    ),
    # heslo smí obsahovat `/` (#252); uživatel nesmí `:`, takže hranici určuje první
    # dvojtečka a heslo končí prvním `@` – kvantifikátory se nepřekrývají (lineární)
    Rule(
        "connection-string",
        N_("Connection string s heslem"),
        _r(
            r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|sqlserver)://[^:/\s@\"']+:([^@\s\"']{4,})@"
        ),
        1,
        keywords=("://",),
    ),
    Rule(
        "generic-secret",
        N_("Obecné tajemství"),
        _r(
            r"(?i)(?<![A-Za-z0-9])(?:api[_-]?key|apikey|secret[_-]?key|client[_-]?secret|access[_-]?token|"
            r"auth[_-]?token|private[_-]?token|password|passwd|secret|token)\b[\"']?\s*[:=]\s*[\"']([^\"'\s]{12,200})[\"']"
        ),
        1,
        GENERIC_MIN_ENTROPY,
        ("key", "secret", "token", "pass"),
    ),
    Rule(
        "generic-secret",
        N_("Obecné tajemství"),
        _r(
            r"(?i)^\s*(?:export\s+)?[\"']?[A-Za-z0-9_.-]*(?:api[_-]?key|apikey|secret|token|password|passwd)"
            r"[\"']?\s*[:=]\s*([^\"'\s#]{12,200})\s*(?:#.*)?$"
        ),
        1,
        GENERIC_MIN_ENTROPY,
        ("key", "secret", "token", "pass"),
        config_only=True,
    ),
)

# klíčová slova malými písmeny předem (scan_line běží pro každý řádek každého souboru)
RULE_KEYWORDS: tuple[tuple[Rule, tuple[str, ...]], ...] = tuple(
    (r, tuple(k.lower() for k in r.keywords)) for r in RULES
)
# Rychlé síto: řádek bez jediného klíčového slova nemůže odpovídat žádnému pravidlu
# (platí jen, když mají klíčová slova všechna pravidla).
ANY_KEYWORD: re.Pattern[str] | None = (
    re.compile("|".join(re.escape(k) for _, kws in RULE_KEYWORDS for k in kws))
    if all(kws for _, kws in RULE_KEYWORDS)
    else None
)

LOCKFILES = frozenset(
    {
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "uv.lock",
        "poetry.lock",
        "Pipfile.lock",
        "Cargo.lock",
        "go.sum",
        "composer.lock",
        "Gemfile.lock",
        "flake.lock",
        "bun.lockb",
    }
)
FIXTURE_DIRS = frozenset(
    {"fixtures", "__fixtures__", "testdata", "__snapshots__", "snapshots", "cassettes"}
)
SKIP_EXT = (".min.js", ".map", ".svg", ".lock")
FIXTURE_EXT = (".snap",)  # snímky testů (Jest) se berou jako fixtury
# Ve fixturách se hlásí jen pravidla s jednoznačným formátem (privátní klíč, tokeny s prefixem
# poskytovatele). Obecná pravidla podle entropie či klíčového slova by tam dávala falešné poplachy.
FIXTURE_SKIP_RULES = frozenset({"generic-secret", "connection-string", "aws-secret-key", "jwt"})
PLACEHOLDER = re.compile(
    r"(?i)((?<![a-z])(example|sample|dummy|placeholder|change[_-]?me|redacted|fake|test[_-]?key|todo|"
    r"replace[_-]?me)(?![a-z])|your[_-]|xxxx|\*\*\*\*|<[^>]*>|\$\{|\{\{)"
)
ALLOW_MARKERS = ("gitleaks:allow", "repo-doctor:allow")


@dataclass(frozen=True)
class SecretMatch:
    rule: str
    kind: str
    masked: str
    fingerprint: str
    path: str
    line: int
    commit: str | None = None
    commit_ts: int | None = None
    fake: bool = False  # gitleaks: hodnota je zjevně vymyšlená (řada, perioda, zkrácený příklad)
    # kde se našlo: "" = soubor (strom/historie), "message" = zpráva commitu, "tag" = anotace
    # tagu, "stash" = uložený stash, "unreachable" = commit mimo větve (reflog, zahozené)
    source: str = ""
    ref: str | None = None  # název tagu nebo stashe (stash@{0})


def entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    n = len(value)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def is_skipped_path(path: str) -> bool:
    """Soubory, které skener tajemství neprochází vůbec (lockfily, minifikace, mapy)."""
    name = PurePosixPath(path).name
    return name in LOCKFILES or name.endswith(SKIP_EXT)


def is_fixture_path(path: str) -> bool:
    """Testovací fixtury a snímky: hlásí se jen jednoznačné formáty (viz FIXTURE_SKIP_RULES)."""
    p = PurePosixPath(path)
    return p.name.endswith(FIXTURE_EXT) or any(part in FIXTURE_DIRS for part in p.parts[:-1])


def is_excluded_path(path: str) -> bool:
    """Lockfily a fixtury – pro ostatní moduly (závislosti), které fixtury přeskakují celé."""
    return is_skipped_path(path) or is_fixture_path(path)


SEQUENCE_RUN = 6  # tolik po sobě jdoucích znaků (123456, abcdef, zyxwvu) už není náhoda
SEQUENCE_SHARE = 0.8  # řady musí tvořit aspoň tento podíl hodnoty (Company123456 zůstává nález)
MAX_PERIOD = 4  # opakující se vzor typu zxyxzxyx…
TRUNCATED_EXAMPLE = re.compile(r"[A-Za-z0-9_-]{0,12}(?:\.\.\.|…)[A-Za-z0-9_-]{0,12}")
# Jen známé vendorské prefixy; obecné `Company_` či `Prod-` se neodřezává (skrylo by skutečné heslo).
KEY_PREFIX = re.compile(
    r"sk-ant-api\d+-|sk-(?:proj|svcacct|admin)-|sk-|github_pat_|gh[pousr]_"
    r"|gl(?:pat|dt|rt|ptt|cbt)-|xox[abposr]-|xapp-|(?:sk|pk|rk)_(?:live|test)_|AIza"
    r"|do[opr]_v1_|npm_|pypi-AgE|SG\.|SK|key-|tskey-[A-Za-z0-9]+-|hf_|AGE-SECRET-KEY-1"
    r"|[0-9]{8,10}:AA"
)
# Tělo za vendorským prefixem generuje stroj: pár různých znaků (`xxxx-xxxx`) nebo opakovaný
# úsek (`YOURTOKENHERE` dvakrát a víc) náhodou nevznikne, je to zástupná hodnota.
FAKE_BODY_MIN = 8
FAKE_BODY_CHARS = 3


def _sequence_share(value: str) -> float:
    """Podíl znaků, které leží v souvislé vzestupné či sestupné řadě písmen nebo číslic (≥ SEQUENCE_RUN)."""
    lowered = value.lower()
    n = len(lowered)
    if n < SEQUENCE_RUN:
        return 0.0
    covered = [False] * n
    start = 0
    step = 0
    for i in range(1, n + 1):
        diff = 0
        if i < n:
            prev, cur = lowered[i - 1], lowered[i]
            same_class = prev.isalnum() and cur.isalnum() and prev.isdigit() == cur.isdigit()
            if same_class and ord(cur) - ord(prev) in (1, -1):
                diff = ord(cur) - ord(prev)
        if diff and (step in (0, diff)):
            step = diff
            continue
        if i - start >= SEQUENCE_RUN and step:
            covered[start:i] = [True] * (i - start)
        start = i - 1 if diff else i
        step = diff
    return sum(covered) / n


def _is_interleaved(value: str) -> bool:
    """Dvě řady přes sebe: `9f8e7d6c5b4a` (9876…) a (fedc…) na sudých a lichých místech."""
    if len(value) < 2 * SEQUENCE_RUN:
        return False
    return all(_sequence_share(half) >= SEQUENCE_SHARE for half in (value[0::2], value[1::2]))


def _is_periodic(value: str, max_period: int = MAX_PERIOD) -> bool:
    n = len(value)
    if n < 2 * min(max_period, MAX_PERIOD):
        return False
    for period in range(1, min(max_period, n // 2) + 1):
        if all(value[i] == value[i - period] for i in range(period, n)):
            return True
    return False


def is_obvious_fake(value: str) -> bool:
    """Celá hodnota je zjevně vymyšlená: `sk-abc...xyz`, `1234567890`, `abcdefgh`, `zxyxzxyx`, `9f8e7d6c5b4a`.

    Posuzuje se hodnota jako celek, ne podřetězec: reálné heslo `Company123456` se dál hlásí.
    Řada či perioda se hledá i v těle za známým vendorským prefixem (`sk-ant-api03-AbCdEf…`), jinak
    by prefix podíl řady zředil pod práh a testovací hodnoty by se hlásily jako nález.
    """
    if TRUNCATED_EXAMPLE.fullmatch(value) is not None:
        return True
    prefix = KEY_PREFIX.match(value)
    bodies = (value, value[prefix.end() :]) if prefix else (value,)
    if prefix and _is_fake_body(value[prefix.end() :]):
        return True
    return any(
        _sequence_share(b) >= SEQUENCE_SHARE or _is_periodic(b) or _is_interleaved(b)
        for b in bodies
    )


def _is_fake_body(body: str) -> bool:
    """Tělo tokenu za vendorským prefixem: `xxxxxxxx-xxxx`, `YOURTOKENHERE` opakované (#266).

    Lidské heslo smí být periodické (`hunter2hunter2`), proto jen za prefixem poskytovatele.
    """
    if len(body) < FAKE_BODY_MIN:
        return False
    return len(set(body)) <= FAKE_BODY_CHARS or _is_periodic(body, len(body) // 2)


def _looks_placeholder(value: str) -> bool:
    if PLACEHOLDER.search(value):
        return True
    return len(set(value)) <= 3


# Název klíče místo klíče: jen malá písmena ve slovech oddělených `-`/`_` (bez číslic) a jedno
# ze slov je klíčové – `anthropic-key`, `github_token`, `db-password` (mapování názvů pravidel,
# konfigurace odkazující na jiný klíč). Skutečné tajemství takhle nevypadá (#285).
_KEY_NAME = re.compile(r"[a-z]+(?:[-_][a-z]+){0,3}")
_KEY_WORDS = frozenset(
    {"key", "keys", "secret", "secrets", "token", "tokens", "password", "passwd", "pass",
     "api", "apikey", "auth", "credential", "credentials"}
)  # fmt: skip


def _looks_key_name(value: str) -> bool:
    return bool(_KEY_NAME.fullmatch(value)) and bool(_KEY_WORDS & set(re.split(r"[-_]", value)))


def not_a_generic_secret(value: str) -> bool:
    """Hodnota obecného pravidla, která tajemstvím zjevně není: zástupná (`change-me-…`,
    `your-…-here`, `example`, `xxxx`) nebo název jiného klíče (`anthropic-key`). Platí stejně
    pro vestavěný skener (strom i historie) i pro nálezy gitleaks (#285)."""
    return _looks_placeholder(value) or _looks_key_name(value)


FINGERPRINT_SALT = b"repo-doctor/secret-fingerprint/v2"


@lru_cache(maxsize=2048)
def fingerprint(value: str) -> str:
    """Stabilní otisk tajemství (pro deduplikaci a allowlist).

    Používá scrypt s pevnou solí: otisk je stejný na všech strojích (allowlist
    v `.repo-doctor.toml` se commituje), ale ověřit kandidátní heslo stojí ~40 ms
    místo mikrosekund u holého SHA-256 – slovníkový útok na sdílený report se nevyplatí.
    """
    return hashlib.scrypt(value.encode(), salt=FINGERPRINT_SALT, n=2**14, r=8, p=1, dklen=8).hex()


CONFIG_FILE = re.compile(
    r"(?i)(^|/)(\.env[^/]*|[^/]*\.(env|ya?ml|ini|cfg|conf|properties|toml|tfvars))$"
)
# Placeholder filtr se týká jen pravidel bez pevného prefixu (u ghp_… apod. je shoda dost jistá).
PLACEHOLDER_RULES = {
    "generic-secret",
    "connection-string",
    "aws-access-key",
    "aws-secret-key",
    "openai-key",
    "azure-storage-key",
    "npmrc-auth",
    "docker-auth",
}
# Hlavička privátního klíče je pevný text, ne hodnota k posouzení.
NO_FAKE_FILTER = {"private-key"}
DEFAULT_DB_PASSWORDS = {
    "postgres",
    "password",
    "root",
    "mysql",
    "admin",
    "secret",
    "example",
    "test",
    "guest",
}


# Veřejně známé vývojové klíče (sha256, ne hodnota – ta by sama vypadala jako tajemství):
# klíč účtu `devstoreaccount1` emulátoru Azure Storage (Azurite) veřejně uvedený Microsoftem.
PUBLIC_DEV_KEYS = frozenset({"0011cc25eb4320717494d2703e8cba85743e71b500283c21c8b88147992f9059"})


def _is_public_dev_key(value: str) -> bool:
    return hashlib.sha256(value.encode()).hexdigest() in PUBLIC_DEV_KEYS


def _is_basic_auth(value: str) -> bool:
    """Base64 z `uživatel:heslo` s neprázdným heslem (tvar `auth` v konfiguraci Dockeru)."""
    try:
        decoded = base64.b64decode(value + "=" * (-len(value) % 4), validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return False
    user, sep, password = decoded.partition(":")
    return bool(sep and user and password) and decoded.isprintable()


def _first_match(rule: Rule, line: str) -> str | None:
    for m in rule.pattern.finditer(line):
        value = m.group(rule.group)
        if rule.id in PLACEHOLDER_RULES and _looks_placeholder(value):
            continue
        if rule.id == "generic-secret" and _looks_key_name(value):
            continue
        if rule.id not in NO_FAKE_FILTER and is_obvious_fake(value):
            continue
        if rule.id == "connection-string" and value.lower() in DEFAULT_DB_PASSWORDS:
            continue
        if rule.id == "docker-auth" and not _is_basic_auth(value):
            continue
        if rule.id == "azure-storage-key" and _is_public_dev_key(value):
            continue
        if rule.min_entropy is not None and entropy(value) < rule.min_entropy:
            continue
        if rule.id == "generic-secret" and value.startswith(
            ("$", "%", "os.", "env.", "process.", "/")
        ):
            continue
        return value
    return None


def scan_line(
    line: str,
    path: str,
    lineno: int,
    *,
    fixture: bool = False,
) -> Iterator[SecretMatch]:
    """Nejvýš jeden nález na řádek; specifická pravidla mají přednost před obecným.

    `fixture=True` (testovací data): obecná pravidla se vynechají, jednoznačné formáty platí dál.
    """
    if any(marker in line for marker in ALLOW_MARKERS):
        return
    lowered = line.lower()
    if ANY_KEYWORD is not None and ANY_KEYWORD.search(lowered) is None:
        return
    is_config = bool(CONFIG_FILE.search(path))
    for rule, keywords in RULE_KEYWORDS:
        if rule.config_only and not is_config:
            continue
        if rule.paths is not None and not rule.paths.search(path):
            continue
        if fixture and rule.id in FIXTURE_SKIP_RULES:
            continue
        if keywords and not any(k in lowered for k in keywords):
            continue
        value = _first_match(rule, line)
        if value is not None:
            yield SecretMatch(
                rule=rule.id,
                kind=_(rule.kind),
                masked=mask(value),
                fingerprint=fingerprint(value),
                path=path,
                line=lineno,
            )
            return


def scan_text(text: str, path: str) -> list[SecretMatch]:
    if is_skipped_path(path):
        return []
    lowered = path.lower()
    found: list[SecretMatch] = []
    if lowered.endswith(".ipynb"):
        found.extend(scan_notebook(text, path))
    elif lowered.endswith(".har"):
        found.extend(scan_har(text, path))
    fixture = is_fixture_path(path)
    # surové řádky vždy – i notebook, kdyby se JSON četl jinak než v Jupyteru (nebo vůbec)
    seen = {m.fingerprint for m in found}
    for i, line in enumerate(text.splitlines(), start=1):
        if len(line) > 4000:  # minifikované řádky
            continue
        for m in scan_line(line, path, i, fixture=fixture):
            if m.fingerprint not in seen:
                seen.add(m.fingerprint)
                found.append(m)
    return found


def _strings(value: object) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, str):
                yield item


def notebook_text(text: str) -> Iterator[str]:
    """Řádky zdrojů a textových výstupů buněk Jupyter notebooku (bez obrázků v base64).

    V surovém JSON jsou uvozovky escapované (`\\"`) a výstupy rozsekané do polí, takže
    řádková pravidla by tajemství v buňce nenašla.
    """
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return
    cells = data.get("cells") if isinstance(data, dict) else None
    for cell in cells if isinstance(cells, list) else []:
        if not isinstance(cell, dict):
            continue
        # každé pole zvlášť: zdroj, text výstupu, traceback i každý MIME typ jsou samostatné
        # texty (spojené bez oddělovače by slepily poslední řádek s prvním dalšího, #266);
        # traceback jsou celé řádky bez `\n` na konci
        groups = [list(_strings(cell.get("source")))]
        outputs = cell.get("outputs")
        for out in outputs if isinstance(outputs, list) else []:
            if not isinstance(out, dict):
                continue
            groups.append(list(_strings(out.get("text"))))
            groups.extend([line] for line in _strings(out.get("traceback")))
            bundle = out.get("data")
            for mime, value in bundle.items() if isinstance(bundle, dict) else []:
                if mime.startswith("text/") or mime == "application/json":
                    if isinstance(value, dict):
                        try:
                            value = json.dumps(value)
                        except (ValueError, RecursionError):
                            continue
                    groups.append(list(_strings(value)))
        for group in groups:
            yield from "".join(group).splitlines()


def scan_notebook(text: str, path: str) -> list[SecretMatch]:
    """Notebook se skenuje po buňkách; číslo řádku v JSON nedává smysl, proto 0."""
    fixture = is_fixture_path(path)
    found: list[SecretMatch] = []
    for line in notebook_text(text):
        if len(line) <= 4000:
            found.extend(scan_line(line, path, 0, fixture=fixture))
    return found


# Binární soubor (spustitelný, .pyc, databáze…): tajemství bývá v tisknutelných úsecích ASCII
# jako v `strings`. Jedna třída znaků s jedním kvantifikátorem – lineární; dlouhé úseky se
# krájí na okna s překryvem delším než nejdelší token, aby se tajemství na hranici nerozdělilo.
BINARY_RUN = re.compile(rb"[\t\x20-\x7e]{8,}")
BINARY_WINDOW = 1000
BINARY_OVERLAP = 300


def binary_strings(data: bytes) -> Iterator[str]:
    """Tisknutelné úseky binárního souboru (aspoň 8 znaků), dlouhé po oknech s překryvem."""
    for m in BINARY_RUN.finditer(data):
        run = m.group(0).decode("ascii")
        if len(run) <= BINARY_WINDOW:
            yield run
            continue
        for start in range(0, len(run) - BINARY_OVERLAP, BINARY_WINDOW - BINARY_OVERLAP):
            yield run[start : start + BINARY_WINDOW]


def scan_binary(data: bytes, path: str) -> list[SecretMatch]:
    """Tajemství v tisknutelných úsecích binárního souboru (#266); řádek nedává smysl, proto 0."""
    if is_skipped_path(path):
        return []
    fixture = is_fixture_path(path)
    found: list[SecretMatch] = []
    seen: set[str] = set()
    for chunk in binary_strings(data):
        for m in scan_line(chunk, path, 0, fixture=fixture):
            if m.fingerprint not in seen:
                seen.add(m.fingerprint)
                found.append(m)
    return found


HAR_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "x-csrf-token",
        "private-token",
    }
)
HAR_MIN_LEN = 12
HAR_MIN_ENTROPY = 3.0


def _har_values(name: str, value: str) -> Iterator[str]:
    """Hodnoty k posouzení z hlavičky: bez schématu (`Bearer`), cookies po jednotlivých párech."""
    lowered = name.lower()
    if lowered in ("cookie", "set-cookie"):
        pairs = value.split(";") if lowered == "cookie" else value.split(";")[:1]
        for pair in pairs:
            _, sep, val = pair.strip().partition("=")
            if sep:
                yield val.strip().strip('"')
        return
    scheme, sep, rest = value.strip().partition(" ")
    if sep and scheme.lower() in ("bearer", "basic", "token", "digest", "negotiate"):
        yield rest.strip()
    else:
        yield value.strip()


def _har_entries(data: object) -> Iterator[tuple[str, str]]:
    log = data.get("log") if isinstance(data, dict) else None
    entries = log.get("entries") if isinstance(log, dict) else None
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict):
            continue
        for part in ("request", "response"):
            msg = entry.get(part)
            if not isinstance(msg, dict):
                continue
            headers, cookies = msg.get("headers"), msg.get("cookies")
            for item in headers if isinstance(headers, list) else []:
                if isinstance(item, dict) and str(item.get("name", "")).lower() in HAR_HEADERS:
                    for v in _har_values(str(item["name"]), str(item.get("value") or "")):
                        yield str(item["name"]), v
            for item in cookies if isinstance(cookies, list) else []:
                if isinstance(item, dict) and item.get("value"):
                    yield "cookie", str(item["value"])


def _har_credential(value: str) -> bool:
    return (
        len(value) >= HAR_MIN_LEN
        and entropy(value) >= HAR_MIN_ENTROPY
        and not _looks_placeholder(value)
        and not is_obvious_fake(value)
    )


def scan_har(text: str, path: str) -> list[SecretMatch]:
    """Záznam síťového provozu z prohlížeče (.har): hlavičky Authorization, cookies, API klíče."""
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return []
    found: list[SecretMatch] = []
    seen: set[str] = set()
    for name, value in _har_entries(data):
        if not _har_credential(value):
            continue
        fp = fingerprint(value)
        if fp in seen:
            continue
        seen.add(fp)
        found.append(
            SecretMatch(
                rule="har-credential",
                kind=_("Přihlašovací údaj v záznamu HAR ({header})").format(header=name),
                masked=mask(value),
                fingerprint=fp,
                path=path,
                line=0,
            )
        )
    return found


# V diffu historie je HAR rozsekaný po řádcích: `"name": "Authorization",` a pod ním `"value": …`.
HAR_NAME = re.compile(r'"name"\s*:\s*"([A-Za-z-]+)"')
HAR_VALUE = re.compile(r'"value"\s*:\s*"((?:[^"\\]|\\.){1,4000})"')


def _har_line(
    line: str, path: str, lineno: int, pending: str | None
) -> tuple[str | None, list[SecretMatch]]:
    """Jeden řádek HAR z diffu; vrací hlavičku čekající na hodnotu a nálezy."""
    name_m = HAR_NAME.search(line)
    name = name_m.group(1) if name_m else pending
    if name is None or name.lower() not in HAR_HEADERS:
        return (None, [])
    value_m = HAR_VALUE.search(line)
    if value_m is None:
        return (name if name_m else None, [])
    try:
        raw = json.loads('"' + value_m.group(1) + '"')
    except ValueError:
        return (None, [])
    found = [
        SecretMatch(
            rule="har-credential",
            kind=_("Přihlašovací údaj v záznamu HAR ({header})").format(header=name),
            masked=mask(v),
            fingerprint=fingerprint(v),
            path=path,
            line=lineno,
        )
        for v in _har_values(name, raw)
        if _har_credential(v)
    ]
    return (None, found)


def _notebook_line(line: str) -> str:
    """Řádek notebooku v diffu je JSON řetězec (`"api_key = \\"…\\"\\n",`) – rozbalí ho."""
    stripped = line.strip().rstrip(",")
    if len(stripped) >= 2 and stripped[0] == '"' and stripped[-1] == '"':
        try:
            value = json.loads(stripped)
        except ValueError:
            return line
        if isinstance(value, str):
            return value
    return line


@dataclass
class HistoryScan:
    matches: list[SecretMatch]
    complete: bool


def _header_path(target: str) -> str | None:
    target = target.rstrip("\t")  # git přidá TAB za názvy s mezerami
    if target == "/dev/null":
        return None
    if target.startswith('"') and target.endswith('"'):
        target = target[1:-1]
    return target[2:] if target.startswith("b/") else target


def parse_log_patch(lines: Iterable[str]) -> Iterator[SecretMatch]:
    """Parsuje `git log -p -U0 --format=%x00commit %H %ct` a skenuje přidané řádky.

    Hlavičky `---`/`+++` se berou jen mezi `diff --git` a prvním `@@` – přidaný řádek
    začínající na `++ ` by se jinak spletl s hlavičkou souboru.
    """
    commit: str | None = None
    commit_ts: int | None = None
    path: str | None = None
    fixture = notebook = har = False
    har_pending: str | None = None
    lineno = 0
    in_header = False
    for raw in lines:
        if raw.startswith("\0commit "):
            parts = raw[8:].split()
            commit = parts[0] if parts else None
            commit_ts = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None
            path, in_header = None, False
            continue
        if raw.startswith("diff --git "):
            path, in_header = None, True
            continue
        if in_header:
            if raw.startswith("+++ "):
                path = _header_path(raw[4:])
                if path and is_skipped_path(path):
                    path = None
                if path is not None:
                    lowered = path.lower()
                    fixture = is_fixture_path(path)
                    notebook, har = lowered.endswith(".ipynb"), lowered.endswith(".har")
                    har_pending = None
            elif raw.startswith("@@"):
                in_header = False
            if in_header:
                continue
        if raw.startswith("@@"):
            m = re.search(r"\+(\d+)", raw)
            lineno = int(m.group(1)) if m else 0
            continue
        if raw.startswith("+") and path is not None:
            line = raw[1:]
            found: list[SecretMatch] = []
            if har:
                har_pending, found = _har_line(line, path, lineno, har_pending)
            if notebook:
                line = _notebook_line(line)
            if len(line) <= 4000:
                found.extend(scan_line(line, path, lineno, fixture=fixture))
            for match in found:
                yield SecretMatch(**{**match.__dict__, "commit": commit, "commit_ts": commit_ts})
            lineno += 1


# ---------------------------------------------------------------------- gitleaks
def gitleaks_path() -> str | None:
    from repo_doctor.tools import find

    return find("gitleaks")


def gitleaks_available() -> bool:
    return gitleaks_path() is not None


def _exec(cmd: list[str], timeout: float, env: dict[str, str] | None = None) -> None:
    run_process(cmd, timeout=timeout, env=git_env(env))


# gitleaks pojmenuje pravidla anglicky (aws-access-token, gcp-api-key…); v nálezu chceme
# stejný přeložený název jako u vestavěného skeneru (#199). Výslovná tabulka RuleID → vlastní
# pravidlo: shoda ID nestačí, `github-pat` v gitleaks je klasický `ghp_…`, u nás `github_pat_…`
# (#213).
GITLEAKS_RULES = {
    "github-pat": "github-token",
    "github-oauth": "github-token",
    "github-app-token": "github-token",
    "github-refresh-token": "github-token",
    "github-fine-grained-pat": "github-pat",
    "aws-access-token": "aws-access-key",
    "gcp-api-key": "google-api-key",
    "slack-bot-token": "slack-token",
    "slack-user-token": "slack-token",
    "slack-app-token": "slack-token",
    "slack-config-access-token": "slack-token",
    "slack-config-refresh-token": "slack-token",
    "slack-legacy-token": "slack-token",
    "slack-legacy-bot-token": "slack-token",
    "slack-legacy-workspace-token": "slack-token",
    "slack-webhook-url": "slack-webhook",
    "anthropic-api-key": "anthropic-key",  # repo-doctor:allow (název pravidla)
    "anthropic-admin-api-key": "anthropic-key",  # repo-doctor:allow
    "openai-api-key": "openai-key",
    "stripe-access-token": "stripe-key",
    "npm-access-token": "npm-token",
    "pypi-upload-token": "pypi-token",
    "discord-api-token": "discord-token",
    "discord-client-secret": "discord-token",
    "telegram-bot-api-token": "telegram-bot-token",
    "sendgrid-api-token": "sendgrid-key",
    "twilio-api-key": "twilio-key",
    "age-secret-key": "age-secret-key",
    "private-key": "private-key",
    "jwt": "jwt",
    "jwt-base64": "jwt",
    "generic-api-key": "generic-secret",
    "hashicorp-tf-api-token": "generic-secret",
}
# celé rodiny pravidel gitleaks se stejným významem (gitlab-pat, gitlab-ptt…)
GITLEAKS_FAMILIES = {
    "gitlab-": "gitlab-token",
    "digitalocean-": "digitalocean-token",
    "huggingface-": "huggingface-token",
    "mailgun-": "mailgun-key",
}


def gitleaks_rule(rule_id: str) -> str | None:
    """Vlastní pravidlo odpovídající RuleID z gitleaks, None pro neznámé."""
    if rule_id in GITLEAKS_RULES:
        return GITLEAKS_RULES[rule_id]
    return next((own for pre, own in GITLEAKS_FAMILIES.items() if rule_id.startswith(pre)), None)


OWN_RULE_IDS = frozenset(r.id for r in RULES)
# Obecná pravidla (klíčové slovo + entropie, bez pevného formátu) – stejná, jaká se ve
# fixturách vynechávají. Ostatní pravidla mají jednoznačný formát poskytovatele.
GENERIC_RULES = FIXTURE_SKIP_RULES
# Kde tajemství bývá ukázka (#252): návody, příklady a testy. Nález se nezahazuje, jen má
# nižší jistotu.
EXAMPLE_DIRS = frozenset(
    {
        "doc", "docs", "documentation", "example", "examples", "sample", "samples", "demo",
        "demos", "test", "tests", "__tests__", "testing", "spec", "specs", "e2e",
    }
)  # fmt: skip
EXAMPLE_EXT = (".md", ".markdown", ".mdx", ".rst", ".adoc", ".asciidoc")
TEST_FILE = re.compile(r"(?i)^(?:test_.+|.+_test|.+[._-](?:test|spec))\.[a-z0-9]+$")


def own_rule(rule_id: str) -> str | None:
    """Vestavěné pravidlo k nálezu (vlastní ID, nebo RuleID z gitleaks); None pro neznámé."""
    return rule_id if rule_id in OWN_RULE_IDS else gitleaks_rule(rule_id)


def is_example_path(path: str) -> bool:
    """Soubor v návodu, příkladech nebo testech, nebo text v Markdownu / reStructuredTextu."""
    if not path:
        return False
    p = PurePosixPath(path)
    name = p.name.lower()
    if name.endswith(EXAMPLE_EXT) or TEST_FILE.match(name):
        return True
    return any(part.lower() in EXAMPLE_DIRS for part in p.parts[:-1])


def match_confidence(rule_id: str, path: str) -> Confidence:
    """Jistota nálezu tajemství (#252), stejná pro gitleaks i vestavěný skener.

    Jednoznačný formát poskytovatele (token s prefixem, privátní klíč) je jistý; obecné
    pravidlo podle klíčového slova a entropie pravděpodobné. V návodu, příkladu nebo testu
    o stupeň níž – formát poskytovatele ale zůstává aspoň pravděpodobný: skutečný token
    vložený do README je běžný únik a gitleaks i skener zjevné výmysly už odfiltrovaly.
    Neznámé pravidlo gitleaks se bere jako obecné.
    """
    own = own_rule(rule_id)
    specific = own is not None and own not in GENERIC_RULES
    if is_example_path(path):
        return Confidence.LIKELY if specific else Confidence.GUESS
    return Confidence.CERTAIN if specific else Confidence.LIKELY


def merge_gitleaks(
    builtin: Iterable[SecretMatch], found: Iterable[SecretMatch]
) -> list[SecretMatch]:
    """Nálezy gitleaks, které vestavěný skener nemá (#266).

    Vestavěný skener běží vždy, takže jeho pravidla platí s gitleaksem i bez něj stejně;
    gitleaks přidá jen svá další pravidla. Vynechá se:
    - stejné tajemství (otisk), které už vestavěný skener našel,
    - nález na stejném řádku (soubor, řádek, commit) jako vestavěné pravidlo, pokud je obecný
      nebo stejného druhu (neznámé pravidlo gitleaks zůstává: může jít o jiné tajemství) – jinak by `.npmrc`, `.docker/config.json` či Azure měly
      druhý nález s názvem „Obecné tajemství“; jiný jednoznačný formát na řádku zůstává,
    - obecné pravidlo ve fixturách, kde ho vestavěný skener také vynechává.
    """
    fps: set[str] = set()
    lines: dict[tuple[str, int, str | None], set[str]] = {}
    for m in builtin:
        fps.add(m.fingerprint)
        if m.line:
            lines.setdefault((m.path, m.line, m.commit), set()).add(m.rule)
    out: list[SecretMatch] = []
    for m in found:
        own = own_rule(m.rule)
        if m.fingerprint in fps:
            continue
        if own in FIXTURE_SKIP_RULES and is_fixture_path(m.path):
            continue
        same = lines.get((m.path, m.line, m.commit)) if m.line else None
        if same and own is not None and (own in GENERIC_RULES or own in same):
            continue
        out.append(m)
    return out


def gitleaks_kind(rule_id: str) -> str:
    """Přeložený druh tajemství pro RuleID z gitleaks."""
    target = gitleaks_rule(rule_id)
    if target is not None:
        return _(next(r.kind for r in RULES if r.id == target))
    return _("Tajemství (pravidlo gitleaks {rule})").format(rule=rule_id)


def _report_line(
    repo: Path, item: dict[str, object], blobs: dict[tuple[str, str], list[str]]
) -> str:
    """Řádek nálezu: gitleaks pole `Line` nedává (ověřeno na 8.30), čte se tedy sám.

    Bez commitu z pracovního stromu, s commitem ze souboru v tom commitu (`git cat-file`),
    jinak by `repo-doctor:allow` na commitnutém řádku v historii neplatil (#266). Nejde-li
    řádek přečíst, vrátí "" a nález zůstane (radši nález navíc než schované tajemství).
    """
    try:
        number = int(str(item.get("StartLine") or 0))
    except ValueError:
        return ""
    if number <= 0:
        return ""
    file = str(item.get("File", ""))
    commit = str(item.get("Commit") or "")
    if commit:
        key = (commit, file)
        if key not in blobs:
            try:
                data = Git(repo).show_file(commit, file)
            except GitError:
                data = None
            blobs[key] = data.decode("utf-8", "replace").splitlines() if data else []
        lines = blobs[key]
        return lines[number - 1] if number <= len(lines) else ""
    path = Path(file) if Path(file).is_absolute() else repo / file
    try:
        with path.open(encoding="utf-8", errors="replace") as fh:
            for i, line in enumerate(fh, 1):
                if i == number:
                    return line
    except OSError:
        pass
    return ""


GITLEAKS_CONFIG = ".gitleaks.toml"


def link_farm(repo: Path, farm: Path, files: Iterable[str]) -> list[str]:
    """Složka `farm` se symlinky na běžné soubory `files` z repa (relativní cesty).

    gitleaks bez gitu (`--no-git`) jinak prochází celý pracovní strom včetně ignorovaných
    složek (`node_modules`, `build`, `.gradle`, `.venv`…), u velkých rep i desítky minut
    (#285). Přes symlinky dostane jen soubory, které prochází vestavěný skener. Symlinky
    a submoduly z repa se nepropojí (gitleaks je nesleduje ani bez farmy), cesta mimo repo
    taky ne. Vrací propojené cesty."""
    import os
    import stat

    root = repo.resolve()
    linked: list[str] = []
    wanted = list(files)
    config = root / GITLEAKS_CONFIG
    if GITLEAKS_CONFIG not in wanted and config.is_file() and not config.is_symlink():
        wanted.append(GITLEAKS_CONFIG)  # gitleaks čte konfiguraci z cílové složky
    for rel in wanted:
        parts = PurePosixPath(rel).parts
        if not parts or PurePosixPath(rel).is_absolute() or ".." in parts:
            continue
        target = root.joinpath(*parts)
        try:
            if not stat.S_ISREG(os.lstat(target).st_mode):
                continue
            link = farm.joinpath(*parts)
            link.parent.mkdir(parents=True, exist_ok=True)
            link.symlink_to(target)
        except OSError:
            continue
        linked.append(rel)
    return linked


def run_gitleaks(
    repo: Path,
    *,
    history: bool,
    timeout: float,
    max_mb: int | None = None,
    files: Iterable[str] | None = None,
) -> list[SecretMatch]:
    """Spustí gitleaks a výsledky okamžitě maskuje. Report jde do soukromého dočasného souboru.

    `files` (jen bez historie) omezí sken na tyto soubory repa – sledované a nesledované
    neignorované, stejně jako vestavěný skener; bez nich gitleaks projde celou složku."""
    with tempfile.TemporaryDirectory(prefix="repo-doctor-gl-") as tmp:
        report = Path(tmp) / "report.json"
        source = repo
        farm: Path | None = None
        if not history and files is not None:
            farm = Path(tmp) / "src"
            farm.mkdir()
            link_farm(repo, farm, files)
            source = farm
        cmd = [
            gitleaks_path() or "gitleaks",
            "detect",
            "--source",
            str(source),
            "--report-format",
            "json",
            "--report-path",
            str(report),
            "--no-banner",
            "--exit-code",
            "0",
            "--log-level",
            "error",
        ]
        if not history:
            cmd.append("--no-git")
        if farm is not None:
            cmd.append("--follow-symlinks")  # jen symlinky farmy, ty vedou do repa
        if max_mb is not None:
            cmd += ["--max-target-megabytes", str(max_mb)]
        # gitleaks volá `git log -p` sám – přebijeme filtry/textconv z konfigurace repa
        _exec(cmd, timeout, Git(repo).hardening_env())
        try:
            data = json.loads(report.read_text("utf-8") or "[]")
        except (OSError, json.JSONDecodeError):
            return []
    matches = []
    blobs: dict[tuple[str, str], list[str]] = {}
    for item in data if isinstance(data, list) else []:
        if not isinstance(item, dict):
            continue
        # gitleaks sám zná jen `gitleaks:allow`; `repo-doctor:allow` platí stejně jako bez něj
        line = item.get("Line") or _report_line(repo, item, blobs)
        context = f"{line}\n{item.get('Match') or ''}"
        if any(marker in context for marker in ALLOW_MARKERS):
            continue
        secret = str(item.get("Secret") or item.get("Match") or "")
        rule_id = str(item.get("RuleID", "gitleaks"))
        date = str(item.get("Date") or "")
        ts: int | None = None
        if date:
            from datetime import datetime

            try:
                ts = int(datetime.fromisoformat(date.replace("Z", "+00:00")).timestamp())
            except ValueError:
                ts = None
        file = str(item.get("File", ""))
        link = str(item.get("SymlinkFile") or "")
        if farm is not None and link.startswith(f"{farm}/"):
            file = link[len(str(farm)) + 1 :]  # cesta v repu = cesta symlinku ve farmě
        else:
            for prefix in dict.fromkeys((str(repo), str(repo.resolve()))):
                if file.startswith(f"{prefix}/"):
                    file = file[len(prefix) + 1 :]
                    break
        matches.append(
            SecretMatch(
                rule=rule_id,
                kind=gitleaks_kind(rule_id),
                masked=mask(secret),
                fingerprint=fingerprint(secret),
                path=file,
                line=int(item.get("StartLine") or 0),
                commit=str(item.get("Commit")) if item.get("Commit") else None,
                commit_ts=ts,
                fake=rule_id not in NO_FAKE_FILTER
                and (
                    is_obvious_fake(secret)
                    # obecné a neznámé pravidlo gitleaks (stejně jako `match_confidence`)
                    or (
                        (own_rule(rule_id) or "generic-secret") in GENERIC_RULES
                        and not_a_generic_secret(secret)
                    )
                ),
            )
        )
        del secret
    return matches
