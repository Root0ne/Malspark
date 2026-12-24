"""What leaves a conversation is chosen by its size and age, and stood for by its own reference.

A final answer written from a conversation cut to its room keeps every newer
result that fits, whatever one large result took. A cleared answer is known by
the entry stamped on it, not by a call id a model server may use again. A read
of an entry whose answer was not kept says so instead of answering nothing, and
a question asked after a loop gets the time left when it is sent.
"""

from __future__ import annotations

import time
from typing import Any

import pytest
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage

from malspark.agents import tool_answer_clearing as tac
from malspark.agents.base_agent import (
    BaseAnalyst,
    TurnPace,
    _message_chars,
    _stored_answer_of,
    _trim_for_synthesis,
)
from malspark.agents.evidence_recorder import EvidenceRecorder
from malspark.agents.ledger_reads import LedgerReads
from malspark.core.exceptions import AnalystError
from malspark.schemas.evidence import EvidenceCounter, LedgerEntry


def _turn(entry: int, chars: int, call_id: str) -> list[Any]:
    return [
        AIMessage(content="", tool_calls=[{"name": "look", "args": {"n": entry}, "id": call_id}]),
        ToolMessage(content=f"[ev_{entry:04d}]\n" + "a" * chars, tool_call_id=call_id),
    ]


HEAD = [SystemMessage(content="system prompt"), HumanMessage(content="the sample")]


class TestWhatTheFinalAnswerKeeps:
    def test_one_large_result_costs_itself_and_not_the_ones_before_it(self) -> None:
        messages = [*HEAD, *_turn(1, 400, "c1"), *_turn(2, 50_000, "c2"), *_turn(3, 400, "c3")]

        kept = " ".join(str(m.content) for m in _trim_for_synthesis(messages, 3_000))

        assert "ev_0001" in kept and "ev_0003" in kept
        assert "ev_0002" not in kept

    def test_what_does_not_fit_goes_oldest_first(self) -> None:
        messages = list(HEAD)
        for entry in range(1, 9):
            messages += _turn(entry, 1_000, f"c{entry}")

        kept = " ".join(str(m.content) for m in _trim_for_synthesis(messages, 4_000))

        held = [entry for entry in range(1, 9) if f"ev_{entry:04d}" in kept]
        assert held and held == list(range(held[0], 9)), held


class TestAClearedAnswer:
    def _clear(self, clearing: Any, messages: list[Any], turn: int) -> list[Any]:
        return clearing.fit(
            messages,
            extra_chars=0,
            measure=_message_chars,
            reported=lambda _sent: (0, -1),
            turn=turn,
        ).messages

    def test_a_call_id_used_again_never_shows_another_answer_s_reference(self) -> None:
        messages = [*HEAD, *[m for n in range(1, 5) for m in _turn(n, 4_000, "call_0")]]
        clearing = tac.ToolAnswerClearing(window_chars=1)

        fitted = self._clear(clearing, messages, 1)
        grown = [*messages, *_turn(5, 4_000, "call_0")]
        again = self._clear(clearing, grown, 2)

        for before, after in (*zip(messages, fitted, strict=True), *zip(grown, again, strict=True)):
            if isinstance(before, ToolMessage):
                stamp = str(before.content)[1:8]
                assert stamp in str(after.content)[:20], "each stands for its own entry"
        assert again[-1] is grown[-1], "the newest answer is whole"
        assert str(again[3].content) == str(fitted[3].content), "and a reference stays as it was"


class TestAnAnswerThatWasNotKept:
    def test_a_read_of_it_says_so(self) -> None:
        rows = [LedgerEntry(id="ev_0001", tool="look", output="", truncated=True)]
        recorder = EvidenceRecorder("static", counter=EvidenceCounter())
        recorder.entries.extend(rows)

        assert tac.ANSWER_NOT_KEPT in LedgerReads(rows).read({"evidence_id": "ev_0001"})
        assert _stored_answer_of(recorder)("ev_0001") == tac.ANSWER_NOT_KEPT

    def test_an_answer_that_was_empty_reads_as_empty(self) -> None:
        rows = [LedgerEntry(id="ev_0001", tool="look", output="")]

        assert tac.ANSWER_NOT_KEPT not in LedgerReads(rows).read({"evidence_id": "ev_0001"})


class _Analyst(BaseAnalyst):
    def analyze(self, data: str) -> str:  # pragma: no cover - unused
        return ""

    def revise(self, *args: Any, **kwargs: Any) -> str:  # pragma: no cover - unused
        return ""


class TestAQuestionWithoutTools:
    def _analyst(self, left: float | None) -> tuple[_Analyst, list[float | None]]:
        analyst = _Analyst(llm=object(), name="static")  # type: ignore[arg-type]
        pace = TurnPace()
        pace.current = "m"
        pace.turns["m"] = [10.0]
        analyst._last_pace = pace
        if left is not None:
            analyst._last_loop_deadline = time.monotonic() + left
        given: list[float | None] = []

        def _answer(_messages: list[Any], timeout: float | None, **_: Any) -> str:
            given.append(timeout)
            return "answer"

        analyst._invoke_llm_with_timeout = _answer  # type: ignore[method-assign]
        return analyst, given

    def test_it_gets_what_is_left_when_it_is_sent(self) -> None:
        analyst, given = self._analyst(100.0)

        # The caller read the time before an earlier question spent most of it.
        analyst._answer_after_loop([], 400.0, what="drops question", tools=False)

        (timeout,) = given
        assert timeout is not None and timeout <= 100.0

    def test_one_that_no_longer_fits_is_not_asked(self) -> None:
        analyst, given = self._analyst(1.0)

        with pytest.raises(AnalystError, match="not asked"):
            analyst._answer_after_loop([], 400.0, what="drops question", tools=False)
        assert given == []

    def test_a_loop_with_no_deadline_keeps_the_caller_s(self) -> None:
        analyst, given = self._analyst(None)

        analyst._answer_after_loop([], 400.0, what="drops question", tools=False)

        assert given == [400.0]
