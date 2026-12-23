"""The branch path on the Publish fixes page (#218): cards, next step, timeline."""

from __future__ import annotations

from repo_doctor.publish import PublishStatus
from repo_doctor.tui import publish_view as pv
from tests.publish_states import state


def key(action: str) -> str:
    return {"publish_push": "P", "publish_merge": "M", "screen_sync": "7"}.get(action, "?")


def states(kind: str) -> list[str]:
    return [c.state for c in pv.cards(state(kind))]


def test_cards_follow_the_branch_path() -> None:
    assert states("before") == ["current", "todo", "todo", "todo", "todo"]
    assert states("pending") == ["done", "done", "current", "todo", "todo"]
    assert states("failure") == ["done", "done", "fail", "todo", "todo"]
    assert states("ready") == ["done", "done", "done", "current", "todo"]
    assert states("merged") == ["done", "done", "done", "done", "current"]
    assert [pv.current(pv.cards(state(k))) for k in ("before", "failure", "merged")] == [0, 2, 4]
    merged = pv.cards(state("merged"))
    assert merged[4].action == "screen_sync" and "main" in merged[4].detail


def test_cards_without_remote_and_with_closed_pr() -> None:
    st = PublishStatus(branch="b", default="main", pushed=None)
    assert pv.cards(st)[0].state == "off"
    closed = state("ready")
    assert closed.pr is not None
    closed.pr.state = "closed"
    assert [c.state for c in pv.cards(closed)][1::2] == ["fail", "fail"]


def test_next_step_says_what_now_and_how_not_to_wait() -> None:
    blocks = dict(pv.next_step(state("pending"), key))
    assert "waiting for CI" in blocks["NEXT STEP"] and "press M" in blocks["NEXT STEP"]
    assert "IF CI FAILS" in blocks and "local merge" in blocks["DON'T WANT TO WAIT"]
    assert "(P)" in dict(pv.next_step(state("before"), key))["NEXT STEP"]
    merged = dict(pv.next_step(state("merged"), key))
    assert "Sync (7)" in merged["NEXT STEP"] and "DON'T WANT TO WAIT" not in merged
    none = pv.next_step(PublishStatus(local_note="no fix branch"), key)
    assert none == [("NEXT STEP", "no fix branch")]


def test_timeline_and_ci_table_helpers() -> None:
    events = pv.timeline(state("failure"))
    assert [s for _w, s, _t in events] == ["done", "done", "done", "fail", "todo", "todo"]
    assert events[3][0]  # the CI start time is known
    assert pv.timeline(PublishStatus()) == []
    assert pv.ci_title(state("pending")) == "CI CHECKS · 2 done · 1 running · 0 failed"
    st = state("failure")
    assert st.ci is not None
    assert pv.job_note(st.ci.jobs[2]) == "step 3/4 · pytest --cov"
    assert pv.job_note(st.ci.jobs[0]) == ""
    assert "PR #41" in pv.status_text(state("pending"), 20)
    assert pv.status_text(state("ready"), 20) == ""
