"""Stránka Odeslání oprav jako cesta větve (#218): karty kroků, tabulka CI, další krok a
časová osa. Čisté funkce nad `PublishStatus` – nic nevolají a nic nemění; kreslí je
`screens/publish.py`.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from repo_doctor import czech
from repo_doctor.forges.base import CIJob, CIState, JobState
from repo_doctor.i18n import N_, _
from repo_doctor.publish import PublishStatus
from repo_doctor.tui.widgets.pipeline import elapsed

State = Literal["done", "current", "todo", "fail", "off"]
MARKS: dict[State, str] = {"done": "✓", "current": "◌", "todo": "○", "fail": "✗", "off": "–"}
STEP_TITLES = (N_("PUSH"), N_("PR"), N_("CI"), N_("MERGE"), N_("SYNC"))

Key = Callable[[str], str]  # id akce → klávesa (podle uživatelské keymapy)


@dataclass(frozen=True)
class Card:
    """Jeden krok cesty větve: stav, dva řádky podrobností a akce s klávesou."""

    title: str
    state: State
    detail: str
    detail2: str = ""
    action: str = ""  # id akce v keymapě
    action_label: str = ""


def _ci_counts(st: PublishStatus) -> tuple[int, int, int, int]:
    """(hotové, běží, selhalo, celkem) – z jobů, a nejsou-li, z kontrol."""
    ci = st.ci
    if ci is None:
        return 0, 0, 0, 0
    if ci.jobs:
        states = [j.state for j in ci.jobs]
        done = sum(1 for s in states if s in ("success", "skipped"))
        bad = sum(1 for s in states if s in ("failure", "cancelled"))
        running = len(states) - done - bad
    else:
        done = sum(1 for c in ci.checks if c.state == "success")
        bad = sum(1 for c in ci.checks if c.state == "failure")
        running = sum(1 for c in ci.checks if c.state == "pending")
    return done, running, bad, done + running + bad


def _local_cards(st: PublishStatus) -> list[Card]:
    """Repo bez remote (#230): push, PR, CI ani sync nejdou, na řadě je jen lokální merge."""
    push_t, pr_t, ci_t, merge_t, sync_t = (_(t) for t in STEP_TITLES)
    default = st.default or "main"
    if st.can_merge_local:
        merge = Card(
            merge_t,
            "current",
            _("lokálně do {default}").format(default=default),
            _("fast-forward, bez hostingu"),
            "publish_merge_local",
            _("lokální merge"),
        )
    else:
        merge = Card(
            merge_t, "fail", _("lokální merge teď nejde"), st.merge_local_note or _("viz vpravo")
        )
    return [
        Card(push_t, "off", _("repo nemá remote – push nejde")),
        Card(pr_t, "off", _("bez remote není PR/MR")),
        Card(ci_t, "off", _("bez PR/MR není co sledovat")),
        merge,
        Card(sync_t, "off", _("bez remote není co stahovat")),
    ]


def cards(st: PublishStatus) -> list[Card]:
    """Pět kroků: Push, PR, CI, Merge, Sync."""
    if st.local_only:
        return _local_cards(st)
    push_t, pr_t, ci_t, merge_t, sync_t = (_(t) for t in STEP_TITLES)
    default = st.default or "main"
    pr, ci = st.pr, st.ci
    merged = pr is not None and pr.state == "merged"

    if st.pushed is None:
        push = Card(push_t, "off", _("repo nemá remote – push nejde"))
    elif st.pushed or merged:
        push = Card(
            push_t, "done", _("poslána na {remote}").format(remote=st.remote), _("bez force")
        )
    else:
        push = Card(
            push_t,
            "current",
            _("na {remote} zatím není").format(remote=st.remote),
            _("s kontrolou tajemství"),
            "publish_push",
            _("push"),
        )

    if pr is None:
        if st.hosting_note and st.pushed:
            pr_card = Card(pr_t, "off", _("stav hostingu není znám"))
        elif not st.pushed:
            pr_card = Card(pr_t, "todo", _("nejdřív pošli větev (push)"))
        else:
            pr_card = Card(
                pr_t, "current", _("žádný PR/MR zatím není"), "", "publish_pr", _("vytvořit")
            )
    else:
        label = {"open": _("otevřený"), "merged": _("mergnutý"), "closed": _("zavřený")}[pr.state]
        pr_card = Card(
            pr_t,
            "fail" if pr.state == "closed" else "done",
            f"#{pr.number} {label}",
            f"{pr.base_branch or default} ← {pr.head_branch or st.branch or ''}",
            "publish_open_web",
            _("web"),
        )

    done, running, bad, total = _ci_counts(st)
    ci_state: CIState | None = ci.state if ci is not None else None
    if ci is None:
        ci_card = Card(ci_t, "todo", _("bez PR/MR není co sledovat"))
    elif ci_state == "success":
        ci_card = Card(
            ci_t,
            "done",
            _("prošla ({n})").format(n=czech.checks(total)) if total else _("prošla"),
            "",
            "publish_view",
            _("graf jobů"),
        )
    elif ci_state == "failure":
        ci_card = Card(
            ci_t,
            "fail",
            _("selhala {bad} z {n} kontrol").format(bad=bad, n=total) if total else _("selhala"),
            "",
            "publish_view",
            _("graf jobů"),
        )
    elif ci_state == "pending":
        ci_card = Card(
            ci_t,
            "current",
            _("běží {running} z {n} kontrol").format(running=running, n=total)
            if total
            else _("běží"),
            _("hotové {done} z {n}").format(done=done, n=total) if total else "",
            "publish_view",
            _("graf jobů"),
        )
    elif ci_state == "none":
        ci_card = Card(ci_t, "off", _("žádná CI se nespustila"))
    else:
        ci_card = Card(
            ci_t,
            "off",
            _("stav nejde zjistit: {why}").format(why=ci.note or _("token nemá právo ho číst")),
        )

    if pr is None:
        merge = Card(merge_t, "todo", _("nejdřív PR/MR a zelená CI"))
    elif merged:
        merge = Card(merge_t, "done", _("hotovo – PR je mergnutý"))
    elif pr.state == "closed":
        merge = Card(merge_t, "fail", _("PR/MR je zavřený"))
    elif st.can_merge:
        merge = Card(
            merge_t,
            "current",
            _("jde mergnout, CI je zelená"),
            _("nikdy force"),
            "publish_merge",
            _("merge"),
        )
    else:
        why = st.blockers[0] if st.blockers else _("čeká na zelenou CI")
        merge = Card(merge_t, "todo", _("zatím nejde mergnout:"), why, "publish_merge", _("merge"))

    sync = Card(
        sync_t,
        "current" if merged else "todo",
        _("stáhnout {default} po merge").format(default=default),
        _("obnoví soubory na disku"),
        "screen_sync",
        _("sync"),
    )
    return [push, pr_card, ci_card, merge, sync]


def current(items: list[Card]) -> int | None:
    """Krok, na kterém se teď stojí: selhaný, jinak první „na řadě“."""
    for state in ("fail", "current"):
        for i, card in enumerate(items):
            if card.state == state:
                return i
    return None


# ---------------------------------------------------------------------------- tabulka CI

JOB_LABELS: dict[JobState, tuple[str, str]] = {
    "success": ("✓", N_("prošlo")),
    "failure": ("✗", N_("selhalo")),
    "running": ("◌", N_("běží")),
    "queued": ("○", N_("čeká")),
    "skipped": ("⊘", N_("přeskočeno")),
    "cancelled": ("⊘", N_("zrušeno")),
}
CHECK_LABELS: dict[CIState, tuple[str, str]] = {
    "success": ("✓", N_("prošlo")),
    "failure": ("✗", N_("selhalo")),
    "pending": ("◌", N_("běží")),
    "none": ("–", N_("nic")),
    "unknown": ("?", N_("neznámo")),
}


def job_note(job: CIJob) -> str:
    """Poznámka k jobu: u běžícího a selhaného aktuální krok („krok 4/6 · pytest“)."""
    if not job.steps:
        return ""
    want: tuple[JobState, ...] = ("failure",) if job.state == "failure" else ("running", "queued")
    for i, step in enumerate(job.steps, 1):
        if step.state in want:
            return _("krok {i}/{n} · {name}").format(i=i, n=len(job.steps), name=step.name)
    return ""


def ci_title(st: PublishStatus) -> str:
    done, running, bad, _total = _ci_counts(st)
    return _("KONTROLY CI · {done} hotové · {running} běží · {bad} selhalo").format(
        done=done, running=running, bad=bad
    )


def job_duration(job: CIJob, now: datetime) -> str:
    return elapsed(job.started, job.completed, now)


# ---------------------------------------------------------------------------- další krok


def next_step(st: PublishStatus, key: Key) -> list[tuple[str, str]]:
    """Blok vpravo: [(nadpis, text)] – co teď, co při selhání CI a jak nečekat."""
    default = st.default or "main"
    if st.branch is None:
        return [
            (_("DALŠÍ KROK"), st.local_note or _("Opravná větev zatím není – vytvoří ji léčba."))
        ]
    pr, ci = st.pr, st.ci
    out: list[tuple[str, str]] = []
    if pr is not None and pr.state == "merged":
        now = _(
            "Stáhni {default} v Synchronizaci ({key}). Soubory, které oprava přestala verzovat, se při tom obnoví."
        ).format(default=default, key=key("screen_sync"))
    elif pr is not None and pr.state == "closed":
        now = _("PR je zavřený – nic se nemergne. Opravná větev zůstává lokálně.")
    elif st.pushed is False:
        now = _(
            "Pošli větev na {remote} ({key}). Před odesláním se nové commity zkontrolují na tajemství."
        ).format(remote=st.remote, key=key("publish_push"))
    elif st.local_only:
        now = (
            _("Repo nemá remote. Opravu můžeš jen mergnout lokálně ({key}).").format(
                key=key("publish_merge_local")
            )
            if st.can_merge_local
            else _("Repo nemá remote a lokální merge teď nejde: {why}").format(
                why=st.merge_local_note or _("důvod není znám")
            )
        )
    elif pr is None:
        now = (
            _("Stav hostingu není znám: {why}").format(why=st.hosting_note)
            if st.hosting_note
            else _("Založ PR/MR ({key}). Popis se vyplní z commitů opravy.").format(
                key=key("publish_pr")
            )
        )
    elif ci is not None and ci.state == "pending":
        now = _(
            "Teď nic – čeká se na CI. Až projde, zmáčkni {key}. Hostingu se pošle SHA větve, takže merge selže, kdyby se větev mezitím změnila."
        ).format(key=key("publish_merge"))
    elif ci is not None and ci.state == "failure":
        now = _(
            "CI selhala. Rozbal kroky jobu (⏎) nebo ho otevři na webu ({key}), oprav chybu v opravné větvi a pošli ji znovu."
        ).format(key=key("publish_open_web"))
    elif st.can_merge:
        now = _(
            "Mergni PR ({key}). Merge změní {default} na hostingu, vrátit jde jen revert commitem."
        ).format(key=key("publish_merge"), default=default)
    else:
        now = _("Merge zatím nejde: {why}").format(
            why="; ".join(st.blockers) or _("čeká na zelenou CI")
        )
    out.append((_("DALŠÍ KROK"), now))
    if pr is not None and pr.state == "open":
        out.append(
            (
                _("KDYŽ CI SELŽE"),
                _(
                    "Uvidíš ji červeně tady i v „Běží a čeká“ na Dashboardu. Větev a PR zůstanou, nic se nemergne."
                ),
            )
        )
    if not st.local_only and (pr is None or pr.state == "open"):
        lines = [
            _("{key} dotáhne push, PR a merge na pozadí po zelené CI").format(
                key=key("publish_auto")
            )
        ]
        if st.can_merge_local:
            lines.append(
                _("{key} lokální merge (fast-forward), bez hostingu").format(
                    key=key("publish_merge_local")
                )
            )
        out.append((_("NECHCEŠ ČEKAT"), "\n".join(lines)))
    if st.default_ahead and st.remote is not None:
        out.append(
            (
                _("VÝCHOZÍ VĚTEV"),
                _("{default} má {commits}, které nejsou na {remote} – pošli ji ({key}).").format(
                    default=default,
                    commits=czech.commits(st.default_ahead),
                    remote=st.remote,
                    key=key("publish_push_default"),
                ),
            )
        )
    return out


def timeline(st: PublishStatus) -> list[tuple[str, State, str]]:
    """Co se už stalo a co přijde: [(čas, stav, text)]; čas jen tam, kde ho známe."""
    if st.branch is None:
        return []
    push, pr, ci, merge, _sync = (c.state for c in cards(st))
    n = len(st.commits)
    out: list[tuple[str, State, str]] = [
        ("", "done", _("léčba: větev s {commits}").format(commits=czech.commits(n)))
    ]
    if st.local_only:
        out.append(("", "off", _("push – repo nemá remote")))
        out.append(
            (
                "",
                "todo" if merge == "current" else merge,
                _("lokální merge do {default}").format(default=st.default or "main"),
            )
        )
        return out
    out.append(
        ("", push if push != "current" else "todo", _("push na {remote}").format(remote=st.remote))
        if st.remote
        else ("", "off", _("push – repo nemá remote"))
    )
    out.append(
        ("", pr, _("PR #{n} založen").format(n=st.pr.number))
        if st.pr is not None
        else ("", "todo", _("PR/MR"))
    )
    started = [j.started for j in (st.ci.jobs if st.ci else []) if j.started]
    when = min(started).astimezone().strftime("%H:%M") if started else ""
    total = _ci_counts(st)[3]
    ci_text = _("CI spuštěna · {n}").format(n=czech.checks(total)) if total else _("CI")
    out.append((when, ci, ci_text))
    out.append(("", merge if merge != "current" else "todo", _("merge na hostingu")))
    out.append(
        (
            "",
            "todo",
            _("sync: {default} stažena, soubory obnovené").format(default=st.default or "main"),
        )
    )
    return out


def status_text(st: PublishStatus, refresh_seconds: int) -> str:
    """Stavový řádek: co se právě děje (jen když se čeká na CI)."""
    if st.pr is None or st.ci is None or st.ci.state != "pending":
        return ""
    return _(
        "Čekám na CI u PR #{n} · obnovuji každých {s} s. Merge se nabídne, až budou všechny kontroly zelené."
    ).format(n=st.pr.number, s=refresh_seconds)
