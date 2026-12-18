"""Postup repa na cestě sken → léčba → push → PR → CI → merge (řádek s drobečky, #214)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from repo_doctor.i18n import N_, _
from repo_doctor.publish import PublishStatus

StepState = Literal["done", "current", "running", "failed", "todo"]
STEP_LABELS = (N_("sken"), N_("léčba"), N_("push"), "PR", "CI", "merge")
MARKS: dict[StepState, str] = {
    "done": "✓",
    "current": "●",
    "running": "◌",
    "failed": "✗",
    "todo": "○",
}


@dataclass(frozen=True)
class Step:
    label: str
    state: StepState

    @property
    def mark(self) -> str:
        return MARKS[self.state]


LOCAL_LABELS = (N_("sken"), N_("léčba"), N_("lokální merge"))


def _local_progress(status: PublishStatus, scanned: bool) -> list[Step]:
    """Repo bez remote (#230): sken → léčba → lokální merge, push ani PR na cestě nejsou."""
    states: list[StepState] = ["done" if scanned else "current", "todo", "todo"]
    if status.branch is not None:
        states[1] = "done"
        states[2] = "current"
    elif scanned:
        states[1] = "current"
    return [Step(_(label), state) for label, state in zip(LOCAL_LABELS, states, strict=True)]


HOSTING_LABELS = (N_("sken"), N_("klon"), N_("léčba"))


def repo_progress(
    status: PublishStatus | None, *, scanned: bool = True, hosting_only: bool = False
) -> list[Step]:
    """Kroky s jejich stavem. Bez `status` (zatím nenačtený) je na řadě léčba.

    Repo jen na hostingu (#285): sken běžel nad kopií v mezipaměti, na řadě je klon
    (Vzdálená repa); léčba přijde až po něm."""
    if hosting_only:
        steps: list[StepState] = (
            ["done", "current", "todo"] if scanned else ["current", "todo", "todo"]
        )
        return [Step(_(label), state) for label, state in zip(HOSTING_LABELS, steps, strict=True)]
    if status is not None and status.local_only:
        return _local_progress(status, scanned)
    first: StepState = "done" if scanned else "current"
    states: list[StepState] = [first, "todo", "todo", "todo", "todo", "todo"]
    if scanned:
        states[1] = "current"
    if status is not None and status.branch is not None:
        states[1] = "done"
        states[2] = "done" if status.pushed else "current"
        if status.pushed:
            pr = status.pr
            states[3] = "done" if pr is not None else "current"
            if pr is not None and pr.state == "merged":
                states[4] = states[5] = "done"
            elif pr is not None:
                ci = status.ci.state if status.ci is not None else "none"
                if ci == "pending":
                    states[4] = "running"
                elif ci == "failure":
                    states[4] = "failed"
                else:  # success, none (bez CI), unknown
                    states[4] = "done" if ci in {"success", "none"} else "current"
                    if states[4] == "done":
                        states[5] = "current"
    return [Step(_(label), state) for label, state in zip(STEP_LABELS, states, strict=True)]
