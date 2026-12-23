"""People in git history: bots, `noreply` addresses, name normalisation and identity merging.

One person often commits under several names and addresses (full name, login, work and
personal e-mail, the hosting's `noreply` address). Contributor counts (`project-docs-missing`,
repo detail) and the search for the user's own addresses (`email-exposure`) therefore use the
same rules.
"""

from __future__ import annotations

import re
import unicodedata
from collections import Counter
from collections.abc import Iterable

# `<id>+<login>@users.noreply.github.com`, `<login>@users.noreply.github.com` (old accounts),
# `<id>-<login>@users.noreply.gitlab.com`, Gitea/Forgejo `<login>@noreply.<host>`
_NOREPLY_LOGIN = re.compile(
    r"^(?:\d+[+-])?(?P<login>[^@+]+)@(?:users\.noreply\.|noreply\.)", re.IGNORECASE
)

# addresses and names of automation (Dependabot, Renovate, GitHub Actions…) – not people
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
    """`noreply` addresses of hostings (GitHub, GitLab, Gitea/Forgejo and self-hosted instances)."""
    local, _sep, domain = email.casefold().partition("@")
    return (
        "noreply" in domain
        or "no-reply" in domain
        or local in {"noreply", "no-reply"}
        or domain.endswith(".localhost")
        or domain == "localhost"
    )


def noreply_login(email: str) -> str | None:
    """Account login from a hosting `noreply` address (`7+me@users.noreply.github.com` → `me`)."""
    m = _NOREPLY_LOGIN.match(email.strip())
    return m.group("login").casefold() if m else None


def norm_name(name: str) -> str:
    """Name for comparison: without diacritics, lower case, letters and digits only.

    `Zoë Müller`, `zoe muller` and `zoe-muller` give the same result."""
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
    """Commits `(name, e-mail)` → people `(most common name, commit count)`, descending.

    Bots are skipped. Commits count as one person when they share an address, a name
    (after `norm_name`), or have a `noreply` address whose login matches the name of another
    commit – transitively (name A + address X, name B + address X = one person)."""
    parent: dict[str, str] = {}

    def find(k: str) -> str:
        parent.setdefault(k, k)
        while parent[k] != k:
            parent[k] = parent[parent[k]]
            k = parent[k]
        return k

    counted: list[tuple[str, str]] = []  # (first key, name) for each commit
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
