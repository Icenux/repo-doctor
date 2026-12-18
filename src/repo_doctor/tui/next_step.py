"""Co má uživatel s repem udělat dál (#215): sloupec „Další krok“, „Co teď“ a „Běží a čeká“.

Čisté funkce nad tím, co TUI už ví: výsledek skenu, běžící workflow, opravné větve
(`FixBranch`, načtené ve vlákně) a poslední stav ze stránky Odeslání oprav. Nic nevolá git
ani síť, takže se dají počítat při každém překreslení.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

from repo_doctor.czech import plural
from repo_doctor.i18n import N_, _
from repo_doctor.models import RepoResult

if TYPE_CHECKING:
    from repo_doctor.publish import PublishStatus

SECRET_CHECKS = frozenset({"secrets-tree", "secrets-history", "env-committed"})

Level = Literal["high", "med", "ok", "accent", "muted"]


@dataclass(frozen=True)
class FixBranch:
    """Nejnovější opravná větev repa: název a jestli je na remote ve stejné podobě."""

    name: str
    pushed: bool | None  # None = repo nemá remote


@dataclass(frozen=True)
class Step:
    """Další krok: klávesa (id akce z keymapy, nebo žádná) a text."""

    action: str | None
    text: str
    level: Level = "muted"


@dataclass(frozen=True)
class Waiting:
    """Položka bloku „Běží a čeká“: repo, značka, co se děje."""

    path: str
    name: str
    mark: str
    text: str
    level: Level
    kind: Literal["live", "failed", "push", "ci", "merge"]


def is_secret(check_id: str) -> bool:
    return check_id in SECRET_CHECKS


def fix_summary(repo: RepoResult) -> tuple[int, int, int]:
    """(opravitelné automaticky, tajemství ručně, ostatní ručně)."""
    fixable = secrets = manual = 0
    for f in repo.findings:
        if f.fixable:
            fixable += 1
        elif is_secret(f.check_id):
            secrets += 1
        else:
            manual += 1
    return fixable, secrets, manual


def fixes_text(n: int) -> str:
    return plural(n, _("{n} oprava"), _("{n} opravy"), _("{n} oprav")).format(n=n)


def secrets_text(n: int) -> str:
    # česky má „tajemství“ jeden tvar pro všechna čísla; jednotné číslo má vlastní text,
    # aby šlo přeložit jinak (anglicky „1 secret“, #285)
    return plural(
        n, _("1 tajemství ručně"), _("{n} tajemství ručně"), _("{n} tajemství ručně")
    ).format(n=n)


def manual_text(n: int) -> str:
    return plural(n, _("{n} nález ručně"), _("{n} nálezy ručně"), _("{n} nálezů ručně")).format(n=n)


def _failed_checks(status: PublishStatus) -> str:
    assert status.ci is not None  # noqa: S101 - volá se jen se stavem CI
    names = [c.name for c in status.ci.checks if c.state == "failure"]
    return ", ".join(names[:2]) + ("…" if len(names) > 2 else "")


def publish_step(
    status: PublishStatus | None, branch: FixBranch | None
) -> tuple[str, Level, str] | None:
    """Kde je oprava na cestě ven: (text, úroveň, druh), nebo None, když opravná větev není."""
    if status is not None and status.pr is not None and status.pr.state == "open":
        ci = status.ci
        if ci is not None and ci.state == "failure":
            failed = _failed_checks(status)
            text = _("CI selhala ({checks})").format(checks=failed) if failed else _("CI selhala")
            return text, "high", "failed"
        if ci is not None and ci.state == "pending":
            return _("PR #{n} čeká na CI").format(n=status.pr.number), "med", "ci"
        return _("PR #{n} připraven k merge").format(n=status.pr.number), "ok", "merge"
    if branch is None:
        return None
    if branch.pushed is False:
        return _("větev čeká na push"), "med", "push"
    if branch.pushed is None:
        return _("větev čeká na lokální merge"), "med", "merge"
    return _("větev je na remote, založ PR"), "med", "merge"


def next_step(
    repo: RepoResult,
    *,
    live: str | None = None,
    branch: FixBranch | None = None,
    status: PublishStatus | None = None,
    fix_key: str = "f",
) -> Step:
    """Jeden krok, který repo posune nejvíc: běžící oprava → odeslání → léčba → karta."""
    if repo.hosting_only:
        return Step("screen_remote", _("naklonovat (vzdálená repa)"), "muted")
    if live is not None:
        return Step("publish_open", f"⟳ {live}", "accent")
    sent = publish_step(status, branch)
    if sent is not None:
        text, level, _kind = sent
        return Step("publish_open", _("odeslání · {text}").format(text=text), level)
    fixable, secrets, manual = fix_summary(repo)
    if fixable:
        if repo.state.uncommitted:
            return Step(None, _("commitni změny, pak {key} léčba").format(key=fix_key), "med")
        parts = [fixes_text(fixable)]
        if secrets:
            parts.append(secrets_text(secrets))
        tone: Level = "high" if secrets else "accent"
        return Step("open_fix", _("léčba · {what}").format(what=", ".join(parts)), tone)
    if secrets:
        return Step("open_card", _("karta · {what}").format(what=secrets_text(secrets)), "high")
    if manual:
        return Step("open_card", _("karta · {what}").format(what=manual_text(manual)), "muted")
    return Step(None, _("nic k řešení"), "ok")


def waiting(
    repos: list[RepoResult],
    live: Mapping[str, str],
    branches: Mapping[str, FixBranch],
    statuses: Mapping[str, PublishStatus],
) -> list[Waiting]:
    """Co běží a co čeká na uživatele: běžící workflow, selhaná CI, nepushnuté větve, PR."""
    out: list[Waiting] = []
    for r in repos:
        if r.path in live:
            out.append(Waiting(r.path, r.name, "⟳", live[r.path], "accent", "live"))
            continue
        sent = publish_step(statuses.get(r.path), branches.get(r.path))
        if sent is None:
            continue
        text, level, kind = sent
        mark = {"failed": "!", "push": "↑", "ci": "⟳", "merge": "✓"}.get(kind, "·")
        out.append(Waiting(r.path, r.name, mark, text, level, kind))  # type: ignore[arg-type]
    # běžící workflow repa, které ve výsledcích skenu není (mezitím zmizelo z výběru)
    known = {r.path for r in repos}
    for path, text in live.items():
        if path not in known:
            name = path.rstrip("/").rsplit("/", 1)[-1] or path
            out.append(Waiting(path, name, "⟳", text, "accent", "live"))
    order = {"failed": 0, "live": 1, "ci": 2, "push": 3, "merge": 4}
    out.sort(key=lambda w: (order[w.kind], w.name.lower()))
    return out


# štítky souhrnu „Co teď“ (#215): druh položky → tvary podle čísla
NOW_FORMS: dict[str, tuple[str, str, str]] = {
    "secrets": (
        N_("{n} repo s tajemstvím"),
        N_("{n} repa s tajemstvím"),
        N_("{n} rep s tajemstvím"),
    ),
    "live": (N_("{n} oprava běží"), N_("{n} opravy běží"), N_("{n} oprav běží")),
    "failed": (N_("{n} CI selhala"), N_("{n} CI selhaly"), N_("{n} CI selhalo")),
    "push": (
        N_("{n} větev čeká na push"),
        N_("{n} větve čekají na push"),
        N_("{n} větví čeká na push"),
    ),
    # jednotné číslo vlastním textem: „{n} PR čeká“ je česky i tvar pro 5+ (#285)
    "ci": (N_("1 PR čeká na CI"), N_("{n} PR čekají na CI"), N_("{n} PR čeká na CI")),
    "merge": (
        N_("{n} oprava čeká na merge"),
        N_("{n} opravy čekají na merge"),
        N_("{n} oprav čeká na merge"),
    ),
}


def now_counts(repos: list[RepoResult], items: list[Waiting]) -> list[tuple[str, int]]:
    """Souhrn pro „Co teď“: [(druh, počet)] v pořadí naléhavosti, jen nenulové."""
    counts = {
        "secrets": sum(1 for r in repos if any(is_secret(f.check_id) for f in r.findings)),
    }
    for w in items:
        counts[w.kind] = counts.get(w.kind, 0) + 1
    order = ["secrets", "failed", "live", "push", "ci", "merge"]
    return [(k, counts[k]) for k in order if counts.get(k)]


def now_label(kind: str, n: int) -> str:
    one, few, many = NOW_FORMS[kind]
    return plural(n, _(one), _(few), _(many)).format(n=n)
