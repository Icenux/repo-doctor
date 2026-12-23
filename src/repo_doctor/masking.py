"""Masking of secrets and tokens.

repo-doctor never prints a secret. Findings carry only the masked form
(`AKIA…(20 characters)`), hosting tokens are wrapped in `Token`, and all registered
values are also removed from logs by the `RedactingFilter`.
"""

from __future__ import annotations

import logging
import re
import threading
from collections.abc import Iterable

from repo_doctor import words

VISIBLE_PREFIX = 4
ELLIPSIS = "…"


def mask(secret: str, *, prefix: int = VISIBLE_PREFIX) -> str:
    """Return the masked form: the first `prefix` characters + `…` + the length.

    Short secrets (up to 8 characters) do not show even the prefix, as it would reveal too much.
    """
    length = len(secret)
    shown = secret[:prefix] if length > 2 * prefix else ""
    return f"{shown}{ELLIPSIS}({words.count(length, 'character', 'characters')})"


def mask_email(email: str) -> str:
    """`user@user.abc` → `u***@user.abc` (the domain stays, the name is never shown whole)."""
    local, sep, domain = email.strip().partition("@")
    if not sep:
        return mask(email)
    return f"{local[:1]}***@{domain.lower()}"


def mask_term(value: str) -> str:
    """Personal term (name, login, hostname) → first character + `***`, never more."""
    value = value.strip()
    return f"{value[:1]}***" if value else "***"


class _Registry:
    """Global registry of values that must never appear anywhere (tokens, found secrets)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._values: set[str] = set()
        self._pattern: re.Pattern[str] | None = None

    def add(self, value: str) -> None:
        if len(value) < 6:  # values this short would mask ordinary text
            return
        with self._lock:
            if value not in self._values:
                self._values.add(value)
                self._pattern = None

    def clear(self) -> None:
        with self._lock:
            self._values.clear()
            self._pattern = None

    def redact(self, text: str) -> str:
        with self._lock:
            if not self._values:
                return text
            if self._pattern is None:
                ordered = sorted(self._values, key=len, reverse=True)
                self._pattern = re.compile("|".join(re.escape(v) for v in ordered))
            pattern = self._pattern
        return pattern.sub(lambda m: mask(m.group(0)), text)


REGISTRY = _Registry()


def register_secret(value: str) -> None:
    REGISTRY.add(value)


def redact(text: str) -> str:
    """Replace all registered values with their masked form."""
    return REGISTRY.redact(text)


# Userinfo starts right after `://`. The form of the scheme does not matter (nor its length or
# what precedes it: `1.https://u:p@h`, `-https://…`) – if the scheme had to be recognised,
# an unrecognised one would leave the credentials visible.
_URL_SCHEME = re.compile(r"://")
_URL_TOKEN = re.compile(r"\S*")
_URL_TOKEN_PARAM = re.compile(
    r"(?P<key>[?&](?:private_token|access_token|token|oauth_token|api_key|apikey|password)=)[^&#\s]+",
    re.IGNORECASE,
)


def redact_url_credentials(url: str) -> str:
    """Remove the whole userinfo part (`https://user:token@host`, `https://<token>@host`)
    and tokens in the query (`?private_token=…`). Works without registering the value."""
    url = _redact_userinfo(url)
    return _URL_TOKEN_PARAM.sub(r"\g<key>…", url)


def _redact_userinfo(text: str) -> str:
    """`scheme://userinfo@` → `scheme://…@`; the password may contain `/` and `@` (#266).

    Userinfo is everything up to the LAST `@` in the URL (same as the `.env` assessment), if there
    is an `@` or `:` before the first `/` – otherwise the `@` is in the path
    (`https://registry/@scope/pkg`) and the URL stays. It rather masks too much
    (`https://host:8080/x@y`) than reveal a password. Linear: each URL is walked once and
    another scheme inside an already processed URL is skipped.
    """
    out: list[str] = []
    pos = 0
    token_end = last_at = -1
    for m in _URL_SCHEME.finditer(text):
        if m.start() < pos:
            continue  # inside an already masked part
        if m.start() >= token_end:  # new word: its end and last `@` are looked up once
            token_end = _URL_TOKEN.match(text, m.start()).end()  # type: ignore[union-attr]
            last_at = text.rfind("@", m.start(), token_end)
        if last_at <= m.end():
            continue
        # search only up to the next `/` – at the latest in the next `://`, so linear overall
        slash = text.find("/", m.end(), token_end)
        head_end = token_end if slash < 0 else slash
        if text.find("@", m.end(), head_end) < 0 and text.find(":", m.end(), head_end) < 0:
            continue  # `@` only in the path (`https://registry/@scope/pkg`); a nested URL is tried next
        out.append(text[pos : m.end()] + "…")
        pos = last_at
    out.append(text[pos:])
    return "".join(out)


class Token:
    """API token wrapper. `str()`/`repr()` never reveal the value."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        self._value = value
        register_secret(value)

    def reveal(self) -> str:
        return self._value

    def __bool__(self) -> bool:
        return bool(self._value)

    def __repr__(self) -> str:
        return f"Token({mask(self._value)})"

    __str__ = __repr__

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Token) and other._value == self._value

    def __hash__(self) -> int:
        return hash(("token", self._value))

    def __reduce__(self) -> tuple[object, ...]:  # pickle would reveal the token
        raise TypeError("Token cannot be serialized")


class RedactingFilter(logging.Filter):
    """Logging filter that removes registered secrets from every message."""

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        cleaned = redact_url_credentials(redact(message))
        if cleaned != message:
            record.msg = cleaned
            record.args = None
        return True


def install_log_redaction(
    loggers: Iterable[str] = ("", "repo_doctor", "httpx", "httpcore"),
) -> None:
    for name in loggers:
        logger = logging.getLogger(name)
        if not any(isinstance(f, RedactingFilter) for f in logger.filters):
            logger.addFilter(RedactingFilter())
        for handler in logger.handlers:
            if not any(isinstance(f, RedactingFilter) for f in handler.filters):
                handler.addFilter(RedactingFilter())
