"""A correction is held to what its round's clock has left, so the answer before it stands.

One wait stands around a section's answer and its correction, and around the
narrative's where one is configured. A correction still being written when the
wait is nearly over is ended first, and the paid answer is written with its
findings. A wait that grows while the correction runs is read as it grew, a
correction with too little time left is not sent, and a cancellation from
outside ends the round as it always did.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

import pytest
from langchain_core.messages import AIMessage, HumanMessage

from malspark.pipeline.validation import UNGROUNDED_CAPABILITY_CODE, Violation
from malspark.reporting.composer import ReportComposer, _HostIdentifiersOut
from malspark.reporting.narrative_agent import NarrativeAgent
from tests.unit.pipeline.test_the_report_node_answers_the_questions_asked import _container, _run
from tests.unit.pipeline.test_what_is_served_is_the_final_report import _state
from tests.unit.reporting.test_a_kept_wrong_citation_is_marked_with_its_holder import _summary
from tests.unit.reporting.test_an_empty_cut_is_not_asked_at_the_same_cap import _WHOLE

FOUND = Violation(code=UNGROUNDED_CAPABILITY_CODE, message="nothing shows it", path="purpose")


class _Slow:
    """Answers its first request after ``first_s`` seconds, its correction after ``then_s``."""

    model_name = "slow"

    def __init__(self, answer: str, *, first_s: float = 0.0, then_s: float = 60.0) -> None:
        self.answer = answer
        self.waits = [first_s, then_s]
        self.asked = 0
        self.correcting = asyncio.Event()

    async def ainvoke(self, _messages: Any, **_kwargs: Any) -> AIMessage:
        self.asked += 1
        if self.asked == 2:
            self.correcting.set()
        await asyncio.sleep(self.waits[self.asked - 1])
        return AIMessage(content=self.answer, response_metadata={"finish_reason": "stop"})


@pytest.fixture(autouse=True)
def _in_text(monkeypatch: pytest.MonkeyPatch) -> None:
    for module in ("composer", "narrative_agent"):
        monkeypatch.setattr(
            f"malspark.reporting.{module}.structured_output_supported_for_llm", lambda _l: False
        )


def _section(
    llm: _Slow, wait: list[float], *, resize: bool, longer: float = 0.0
) -> tuple[ReportComposer, Any]:
    composer = ReportComposer(llm=llm, section_max_tokens=8192)  # type: ignore[arg-type]
    composer._section_timeout = lambda _chars=0: longer  # type: ignore[method-assign]
    call = composer._invoke(
        [HumanMessage(content="x")],
        _HostIdentifiersOut,
        section="host_identifiers",
        validators=[lambda _p: [FOUND]],
    )
    return composer, composer._waited(call, wait, 0, resize=resize)


@pytest.mark.asyncio
@pytest.mark.parametrize("resize", [False, True])
async def test_a_section_keeps_its_answer(resize: bool) -> None:
    llm = _Slow(_WHOLE)
    composer, written = _section(llm, [3.0], resize=resize)

    assert isinstance(await written, _HostIdentifiersOut)

    assert llm.asked == 2
    (said,) = composer.degradations
    assert "is written with its findings; its correction was asked and no answer came" in said
    assert "the model did not answer in time" in said


@pytest.mark.asyncio
@pytest.mark.parametrize(("then_s", "retries"), [(2.0, 1), (60.0, 0)], ids=["answered", "lost"])
async def test_a_wait_that_grew_is_read_as_it_grew(then_s: float, retries: int) -> None:
    wait = [1.5]
    composer, written = _section(_Slow(_WHOLE, then_s=then_s), wait, resize=True, longer=5.0)
    began = time.monotonic()

    assert isinstance(await written, _HostIdentifiersOut)

    assert wait == [5.0]
    assert composer.validation_tally.retries == retries
    assert bool(composer.degradations) is (retries == 0)
    assert time.monotonic() - began >= min(then_s, 4.0)


@pytest.mark.asyncio
async def test_a_correction_with_no_time_left_is_not_sent() -> None:
    llm = _Slow(_WHOLE, first_s=2.6)
    composer, written = _section(llm, [3.0], resize=False)

    assert isinstance(await written, _HostIdentifiersOut)

    assert llm.asked == 1
    (said,) = composer.degradations
    assert "it was not asked again: 0 s were left of the 3 s its round may take" in said
    rows = [row for row in composer.validation_tally.unresolved if row["code"] == FOUND.code]
    assert [row.get("asked") for row in rows] == ["false"]


@pytest.mark.asyncio
@pytest.mark.parametrize("resize", [False, True])
async def test_a_cancellation_during_the_correction_ends_the_round(resize: bool) -> None:
    llm = _Slow(_WHOLE)
    composer, written = _section(llm, [60.0], resize=resize)
    round_ = asyncio.ensure_future(written)
    await llm.correcting.wait()

    round_.cancel()

    with pytest.raises(asyncio.CancelledError):
        await round_
    assert composer.degradations == []


@pytest.mark.asyncio
async def test_the_narrative_keeps_its_answer_where_a_wait_is_configured(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("malspark.pipeline.nodes._narrative_timeout", lambda *_a: 3.0)
    llm = _Slow(_summary("It stops when a debugger is attached [ev_9999]."))
    agent = NarrativeAgent(llm=llm)  # type: ignore[arg-type]

    report = (await _run(_container(agent), _state()))["malware_report"]

    assert llm.asked == 2
    assert "a debugger is attached" in report["executive_summary"]
    (said,) = [r for r in report["degradation_reasons"] if "narrative round" in r]
    assert "stands with its findings, its correction was asked and no answer came" in said
    assert "the model did not answer in time" in said
