"""A call still running when its loop ends is on the ledger, once, as stopped.

It started, so it is a failed call and not one that was never run; what it
answers afterwards has no conversation to enter and no entry to change.
"""

from __future__ import annotations

import asyncio
import threading
from typing import Any

import pytest
from langchain_core.tools import StructuredTool

from malspark.agents.evidence_recorder import (
    STOPPED_CALL_TEXT,
    EvidenceRecorder,
    RepeatGuard,
    record_tools,
)
from malspark.schemas.evidence import EvidenceCounter


def _recorder(events: list[tuple[str, dict[str, Any]]]) -> EvidenceRecorder:
    return EvidenceRecorder(
        "static", counter=EvidenceCounter(), sink=lambda kind, data: events.append((kind, data))
    )


def _finished(events: list[tuple[str, dict[str, Any]]]) -> list[dict[str, Any]]:
    return [data for kind, data in events if kind == "tool_call_finished"]


def test_a_cancelled_call_is_filed_and_the_cancellation_goes_on() -> None:
    events: list[tuple[str, dict[str, Any]]] = []
    recorder = _recorder(events)

    async def slow(item: str = "") -> str:
        await asyncio.sleep(60)
        return "late"

    tool = StructuredTool.from_function(coroutine=slow, name="slow", description="slow")
    (wrapped,) = record_tools([tool], recorder, RepeatGuard())

    async def main() -> None:
        call = asyncio.create_task(wrapped.ainvoke({"item": "a"}))
        await asyncio.sleep(0.1)
        call.cancel()
        with pytest.raises(asyncio.CancelledError):
            await call

    asyncio.run(main())

    (entry,) = recorder.entries
    assert entry.ok is False and entry.error == STOPPED_CALL_TEXT
    assert entry.args["item"] == "a" and entry.duration_ms >= 50
    assert recorder.stopped_calls == 1
    assert len(_finished(events)) == 1, "the console holds no open call"
    assert recorder.close() == 0, "it is not filed again"


def test_an_answer_that_comes_after_its_loop_closed_changes_nothing() -> None:
    events: list[tuple[str, dict[str, Any]]] = []
    recorder = _recorder(events)
    started, may_answer = threading.Event(), threading.Event()
    answers: list[str] = []

    def slow(item: str = "") -> str:
        started.set()
        may_answer.wait(10)
        return "late"

    tool = StructuredTool.from_function(func=slow, name="slow", description="slow")
    (wrapped,) = record_tools([tool], recorder, RepeatGuard())
    thread = threading.Thread(target=lambda: answers.append(wrapped.invoke({"item": "a"})))
    thread.start()
    assert started.wait(10)

    assert recorder.close() == 1
    held = [entry.model_dump() for entry in recorder.entries]
    may_answer.set()
    thread.join(10)

    assert not thread.is_alive()
    assert [entry.model_dump() for entry in recorder.entries] == held
    assert len(held) == 1 and held[0]["error"] == STOPPED_CALL_TEXT
    assert "late" not in answers[0]
    assert len(_finished(events)) == 1 and recorder.stopped_calls == 1


def test_a_call_that_answered_in_time_is_filed_as_it_answered() -> None:
    recorder = _recorder([])
    tool = StructuredTool.from_function(func=lambda: "here", name="quick", description="q")
    (wrapped,) = record_tools([tool], recorder, RepeatGuard())

    assert "here" in wrapped.invoke({})
    assert recorder.close() == 0
    assert [entry.ok for entry in recorder.entries] == [True]
    assert recorder.stopped_calls == 0
