"""Every claim in force says which further detonations reported after it was written.

The note is made when a detonation reports, on the claims then in force, and goes with a claim
through every merge that carries it; a claim written again has none. A claim whose analyst had
a turn to read the detonation and left it standing is noted as that. Offline, every value
synthetic.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest

from malspark.agents.base_agent import read_claim_blocks
from malspark.pipeline import detonations as dt
from malspark.pipeline.detonation_scope import note_read, note_reported, reported_now, unread
from malspark.pipeline.nodes import RevisionInput, make_revision_node
from malspark.pipeline.state import AgentArgument
from malspark.providers.detonation import DetonationRecord
from malspark.providers.detonation_requests import ACCEPTED
from malspark.schemas.isr_models import AgentISR
from tests.unit.pipeline.test_a_further_turn_merges_into_the_answer_in_force import (
    ADDED,
    HOST,
    KEY,
    _Analyst,
    _block,
)
from tests.unit.pipeline.test_further_detonations_run_between_steps import (
    REPORTS,
    _container,
    _request,
)
from tests.unit.pipeline.test_the_judge_and_the_peers_read_the_answer_in_force import (
    _container as _revision_container,
)

FIRST = _block(KEY, 1) + _block(HOST, 2)


def _isr(name: str, text: str = FIRST) -> AgentISR:
    isr = AgentISR(agent_id=name, domain=name, claims=read_claim_blocks(text).claims)
    isr.note_answer_text(text)
    return isr


def _notes(isr: Any) -> list[tuple[str, list[str], tuple[str, ...]]]:
    return [(c.claim, c.written_before, unread(c)) for c in isr.claims]


async def _nothing(_state: Any) -> dict[str, Any]:
    return {}


def _enter(container: Any, step: str, state: Any, **options: Any) -> dict[str, Any]:
    entered = dt.on_entry(container, step, _nothing, reading_agents=("judge",), **options)
    return asyncio.run(entered(state))


class TestADetonationThatReports:
    # The same on the entry of an analysis step, a mediation, a revision and the judge's.
    @pytest.mark.parametrize("step", ["network_analyst", "negotiation", "revision", "judge"])
    def test_is_noted_on_every_claim_in_force_at_any_step(self, step: str) -> None:
        container = _container()
        _request(container, 1, "dynamic", "-a", "d2", ACCEPTED)
        isrs = {"static": _isr("static"), "triage": _isr("triage")}

        _enter(container, step, {"isr_reports": isrs})

        for isr in isrs.values():
            assert _notes(isr) == [(KEY, ["d2"], ("d2",)), (HOST, ["d2"], ("d2",))]

    def test_one_that_returned_nothing_is_noted_on_none(self) -> None:
        container = _container()
        _request(container, 1, "dynamic", "-unknown", "d2", ACCEPTED)
        _request(container, 2, "dynamic", "-boom", "d3", ACCEPTED)
        isr = _isr("static")

        _enter(container, "negotiation", {"isr_reports": {"static": isr}})

        assert [r.name for r in container.detonations] == ["d1", "d2", "d3"]
        assert _notes(isr) == [(KEY, [], ()), (HOST, [], ())]
        assert "written_before" not in isr.claims[0].model_dump()

    def test_several_are_each_noted_and_a_copy_s_notes_are_its_own(self) -> None:
        isr = _isr("static")
        note_reported({"static": isr}, "d2")
        carried = isr.claims[0].model_copy()
        note_reported({"static": isr}, "d2")
        note_reported({"static": isr}, "d3")

        assert isr.claims[0].written_before == ["d2", "d3"]
        assert carried.written_before == ["d2"]
        note_read(isr, {"d3", "d9"})
        assert unread(isr.claims[0]) == ("d2",) and isr.claims[0].read_since == ["d3"]


class TestTheFurtherTurn:
    def _run(self, analyst: Any) -> tuple[Any, dict[str, AgentISR], dict[str, Any]]:
        container = _container()
        container.get_agent = lambda _name: analyst
        container.detonations_seen["dynamic"] = {"d1"}
        _request(container, 1, "dynamic", "-a", "d2", ACCEPTED)
        isrs = {"dynamic": _isr("dynamic"), "static": _isr("static")}
        state = {"reports": dict.fromkeys(isrs, FIRST), "isr_reports": isrs}
        with (
            patch(
                "malspark.pipeline.nodes._revision_input", lambda *_a: RevisionInput(text="data")
            ),
            patch("malspark.pipeline.nodes.brief_agent", lambda *_a: None),
            patch("malspark.agents.base_agent.validity_check_available", return_value=True),
        ):
            out = _enter(container, "negotiation", state, first_negotiation=True)
        return container, isrs, out

    def test_a_claim_it_leaves_is_older_and_read_and_one_it_writes_has_no_note(self) -> None:
        _c, isrs, out = self._run(_Analyst(_block(ADDED, 3), []))

        assert _notes(out["isr_reports"]["dynamic"]) == [
            (KEY, ["d2"], ()),
            (HOST, ["d2"], ()),
            (ADDED, [], ()),
        ]
        assert [unread(c) for c in isrs["static"].claims] == [("d2",), ("d2",)]

    def test_one_that_decided_nothing_read_it_and_left_every_claim(self) -> None:
        empty = AgentISR(agent_id="dynamic", domain="dynamic")
        empty.note_revision_wrote_no_claim()
        analyst = _Analyst("", [])
        analyst.safe_revise_isr = lambda *_a, **_k: ("I looked at it.", empty)  # type: ignore[method-assign]

        container, isrs, _out = self._run(analyst)

        assert container.further_turns[0]["outcome"].startswith("it decided nothing")
        assert _notes(isrs["dynamic"]) == [(KEY, ["d2"], ()), (HOST, ["d2"], ())]

    def test_one_that_failed_read_nothing(self) -> None:
        def _fails(*_a: Any, **_k: Any) -> Any:
            raise RuntimeError("the model went away")

        container, isrs, _out = self._run(SimpleNamespace(safe_revise_isr=_fails))

        assert container.further_turns[0]["outcome"].startswith("it failed")
        assert [unread(c) for c in isrs["dynamic"].claims] == [("d2",), ("d2",)]


class TestARevision:
    """A round's revision writes one claim again and leaves the other."""

    def _round(
        self, isr: AgentISR, number: int, answer: str, reads: bool, absent: str = ""
    ) -> AgentISR:
        container = _revision_container({"static": _Analyst(answer, [])})  # type: ignore[dict-item]
        container.detonations = [
            DetonationRecord(report={}),
            DetonationRecord(ordinal=2, report=REPORTS["-a"]),
        ]
        assert reported_now(container) == {"d2"}
        state = {
            "iteration_count": number,
            "reports": {"static": FIRST},
            "isr_reports": {"static": isr},
            "discussion_history": [AgentArgument(agent_name="Mediator", finding="revise")],
        }
        given = RevisionInput(absent=absent) if absent else RevisionInput(text="data")
        with (
            patch("malspark.pipeline.nodes._revision_input", lambda *_a: given),
            patch("malspark.pipeline.nodes.brief_agent", lambda *_a: None),
            patch("malspark.pipeline.detonations.reads_the_sandbox", lambda *_a: reads),
            patch("malspark.agents.base_agent.validity_check_available", return_value=True),
        ):
            return asyncio.run(make_revision_node(container)(state))["isr_reports"]["static"]

    def test_the_claim_it_leaves_keeps_its_note_through_every_round(self) -> None:
        isr = _isr("static")
        note_reported({"static": isr}, "d2")
        changed = HOST.replace("8080", "8443")

        once = self._round(isr, 1, _block(changed, 2), reads=False)
        assert _notes(once) == [(KEY, ["d2"], ("d2",)), (changed, [], ())]
        twice = self._round(once, 2, _block(ADDED, 3), reads=False)

        assert _notes(twice) == [(KEY, ["d2"], ("d2",)), (changed, [], ()), (ADDED, [], ())]

    def test_an_analyst_that_reads_the_sandbox_had_a_turn_to_read_it(self) -> None:
        isr = _isr("static")
        note_reported({"static": isr}, "d2")

        after = self._round(isr, 1, _block(ADDED, 3), reads=True)

        assert _notes(after)[0] == (KEY, ["d2"], ())

    def test_one_that_was_not_asked_had_none(self) -> None:
        isr = _isr("static")
        note_reported({"static": isr}, "d2")

        after = self._round(isr, 1, _block(ADDED, 3), reads=True, absent="no data to revise")

        assert _notes(after) == [(KEY, ["d2"], ("d2",)), (HOST, ["d2"], ("d2",))]
