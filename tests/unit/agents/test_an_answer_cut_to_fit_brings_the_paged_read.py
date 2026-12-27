"""A loop handed an answer cut to fit offers ``read_evidence`` from its next request on.

The whole answer is in the job's store then, and only the paged read reaches
the part the cut left out. Without a store, or without a cut, nothing is
offered before the first clearing, as before.
"""

from __future__ import annotations

import logging
from typing import Any

from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from langchain_core.tools import StructuredTool

from malspark.agents import tool_answer_clearing as tac
from malspark.llm import context_window as cw
from malspark.schemas.evidence_spill import EvidenceSpill
from tests.unit.agents.test_old_tool_answers_are_cleared import (
    TASK,
    _Analyst,
    _Container,
    _settings,
    _Thinker,
    _What,
    _window,
)

WHOLE = "".join(f"row {n}\n" for n in range(900))


def _lookup(cut_on: str) -> StructuredTool:
    """A tool whose call ``cut_on`` answers with a cut of what it found."""

    def look(what: str = "") -> str:
        if what != cut_on:
            return f"answer {what}"
        cw.note_answer_whole(WHOLE)
        cw.note_answer_cut(len(WHOLE) - 200)
        return WHOLE[:200]

    return StructuredTool.from_function(
        func=look, name="lookup", description="Look it up.", args_schema=_What
    )


def _offered(cut_on: str, *, stored: bool) -> tuple[list[list[str]], list[Any]]:
    model = _Thinker(seen=[], refused=[], calls=4, reasoning=10)
    agent = _Analyst(llm=model, name="static")
    agent.logger = logging.getLogger("test.cut")
    agent.run_state_block = "sample: c"
    agent._container = _Container(_window(1_000_000))
    if stored:
        agent.evidence_spill = EvidenceSpill(lambda digest, _blob, _type: f"evidence/{digest}")
    agent.tools = [_lookup(cut_on)]
    with _settings():
        agent.execute_tool_loop([("system", "You are a static analyst."), ("human", TASK)])
    return [tools for _sent, tools in model.seen], [sent for sent, _tools in model.seen]


def test_the_request_that_shows_the_cut_answer_offers_the_read() -> None:
    offered, sent = _offered("w1", stored=True)

    assert offered[:2] == [["lookup"], ["lookup"]]
    assert all(tools == ["lookup", tac.READ_EVIDENCE_TOOL] for tools in offered[2:])
    assert len(offered) == 5
    # The turn is sent again, not taken twice: each call stands once.
    calls = [m for m in sent[-1] if isinstance(m, AIMessage) and m.tool_calls]
    assert len(calls) == 4
    assert sum(isinstance(m, ToolMessage) for m in sent[-1]) == 4
    assert isinstance(sent[0][-1], HumanMessage)


def test_without_a_cut_or_a_stored_copy_nothing_is_offered() -> None:
    for cut_on, stored in (("none", True), ("w1", False)):
        offered, _sent = _offered(cut_on, stored=stored)
        assert offered == [["lookup"]] * 5


def test_the_tool_says_how_the_rest_of_a_cut_answer_is_read() -> None:
    for said in (tac.READ_EVIDENCE_DESCRIPTION, tac.READ_OWN_EVIDENCE_DESCRIPTION):
        assert "shortened or cut to fit" in said
        assert "pass offset" in said
