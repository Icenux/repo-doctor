"""Lidé v historii gitu: roboti, `noreply` adresy, normalizace jmen a sloučení identit.

Jeden člověk často commituje pod několika jmény a adresami (celé jméno, login, pracovní
a osobní e-mail, `noreply` adresa hostingu). Počty přispěvatelů (`project-docs-missing`,
detail repa) i hledání vlastních adres (`email-exposure`) proto používají stejná pravidla.
"""

from __future__ import annotations

import re
import unicodedata
from collections import Counter
from collections.abc import Iterable

# `<id>+<login>@users.noreply.github.com`, `<login>@users.noreply.github.com` (staré účty),
# `<id>-<login>@users.noreply.gitlab.com`, Gitea/Forgejo `<login>@noreply.<host>`
_NOREPLY_LOGIN = re.compile(
    r"^(?:\d+[+-])?(?P<login>[^@+]+)@(?:users\.noreply\.|noreply\.)", re.IGNORECASE
)

# adresy a jména automatů (Dependabot, Renovate, GitHub Actions…) – nejsou to lidé
BOT_EMAILS = frozenset(
    {
        "bot@renovateapp.com",
        "support@dependabot.com",
        "action@github.com",
        "actions@github.com",
        "github-actions@github.com",
        "snyk-bot@snyk.io",
        "support@greenkeeper.io",
        "noreply@github.com",
        "semantic-release-bot@martynus.net",
    }
)
BOT_NAMES = frozenset(
    {
        "dependabot",
        "dependabotpreview",
        "renovate",
        "renovatebot",
        "githubactions",
        "greenkeeper",
        "snykbot",
        "precommitci",
        "allcontributors",
        "semanticreleasebot",
        "imgbot",
        "weblate",
    }
)


def is_noreply(email: str) -> bool:
    """`noreply` adresy hostingů (GitHub, GitLab, Gitea/Forgejo i vlastní instance)."""
    local, _sep, domain = email.casefold().partition("@")
    return (
        "noreply" in domain
        or "no-reply" in domain
        or local in {"noreply", "no-reply"}
        or domain.endswith(".localhost")
        or domain == "localhost"
    )


def noreply_login(email: str) -> str | None:
    """Login účtu z `noreply` adresy hostingu (`7+ja@users.noreply.github.com` → `ja`)."""
    m = _NOREPLY_LOGIN.match(email.strip())
    return m.group("login").casefold() if m else None


def norm_name(name: str) -> str:
    """Jméno pro porovnání: bez diakritiky, malými písmeny, jen písmena a číslice.

    `Jan Novák`, `jan novak` i `jan-novak` dají stejný výsledek."""
    decomposed = unicodedata.normalize("NFKD", name)
    return "".join(c for c in decomposed if c.isalnum()).casefold()


def is_bot(name: str, email: str) -> bool:
    e = email.strip().casefold()
    n = name.strip().casefold()
    return (
        n.endswith("[bot]")
        or "[bot]@" in e
        or e in BOT_EMAILS
        or norm_name(n) in BOT_NAMES
        or e.endswith("@dependabot.com")
    )


def _keys(name: str, email: str) -> list[str]:
    keys = []
    e = email.strip().casefold()
    if e and "@" in e:
        keys.append("e:" + e)
    if login := noreply_login(e):
        keys.append("n:" + norm_name(login))
    if n := norm_name(name):
        keys.append("n:" + n)
    return keys


def merge_people(rows: Iterable[tuple[str, str]]) -> list[tuple[str, int]]:
    """Commity `(jméno, e-mail)` → lidé `(nejčastější jméno, počet commitů)`, sestupně.

    Roboti se vynechají. Za jednoho člověka se berou commity se stejnou adresou, se stejným
    jménem (po `norm_name`) nebo s `noreply` adresou, jejíž login odpovídá jménu jiného
    commitu – a to tranzitivně (jméno A + adresa X, jméno B + adresa X = jeden člověk)."""
    parent: dict[str, str] = {}

    def find(k: str) -> str:
        parent.setdefault(k, k)
        while parent[k] != k:
            parent[k] = parent[parent[k]]
            k = parent[k]
        return k

    counted: list[tuple[str, str]] = []  # (první klíč, jméno) za každý commit
    for name, email in rows:
        if is_bot(name, email):
            continue
        keys = _keys(name, email)
        if not keys:
            continue
        root = find(keys[0])
        for k in keys[1:]:
            parent[find(k)] = root
        counted.append((keys[0], name.strip()))
    commits: Counter[str] = Counter()
    names: dict[str, Counter[str]] = {}
    for key, name in counted:
        root = find(key)
        commits[root] += 1
        names.setdefault(root, Counter())[name] += 1
    people = [(names[root].most_common(1)[0][0] or "?", n) for root, n in commits.items()]
    return sorted(people, key=lambda p: (-p[1], p[0].casefold()))
