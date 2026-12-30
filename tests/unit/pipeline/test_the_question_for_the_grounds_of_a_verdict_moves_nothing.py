"""``reporting.verdict_grounds`` at the judge node: asked after the verdict, changing none of it.

The judge is the platform's own over a scripted model, so what is compared is every request it
sent and everything the node leaves on the state.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from typing import Any
from unittest.mock import Mock, patch

import pytest
from langchain_core.messages import AIMessage
from pydantic import BaseModel

from malspark.agents.judge_agent import JudgeAgent
from malspark.core.spend import SpendCeilingStop
from malspark.pipeline.nodes import grounds_of, make_judge_node
from malspark.reporting.verdict_grounds import GROUNDS_SYSTEM
from malspark.schemas.evidence import EvidenceCounter
from tests.unit.agents.test_the_judges_calls_may_read_the_ledger import _bundle_json
from tests.unit.pipeline.test_degraded_mode_at_the_judge_node import _Container, _state
from tests.unit.pipeline.test_the_report_node_lists_the_claims_its_body_leaves_out import (  # noqa: F401
    container as reporting_container,
)
from tests.unit.pipeline.test_what_is_served_is_the_final_report import _state as _report_state

# The state's second entry is a listing that calls the function the ground names.
HOLDS = {"says": 'Its code calls "WriteProcessMemory".', "entries": ["ev_0002"], "points": "harm"}
AGAINST = {**HOLDS, "says": 'It has a function "FUN_00007777".', "points": "harmless"}
WRONG = {**HOLDS, "says": 'Its code calls "OpenOtherThing".'}
# What the run measures of itself, which differs between any two runs.
MEASURED = ("duration", "seconds", "tokens", "stage", "generated", "time", "created", "modified")


class _Llm:
    """Answers the verdict with prose first, then the bundle; the grounds from a list."""

    def __init__(self, *grounds: Any) -> None:
        self.grounds = list(grounds)
        self.calls: list[list[tuple[str, str]]] = []

    async def ainvoke(self, messages: list[Any], **_kwargs: Any) -> Any:
        said = [(type(one).__name__, str(one.content)) for one in messages]
        self.calls.append(said)
        if said[0][1] == GROUNDS_SYSTEM:
            answer = self.grounds.pop(0)
            if isinstance(answer, BaseException):
                raise answer
            if isinstance(answer, AIMessage):
                return answer
            return AIMessage(content=json.dumps({"answers": answer}))
        verdicts = [one for one in self.calls if one[0][1] == said[0][1]]
        return AIMessage(content="It is harmful." if len(verdicts) == 1 else _bundle_json())

    def asked(self) -> list[list[tuple[str, str]]]:
        return [one for one in self.calls if one[0][1] == GROUNDS_SYSTEM]

    def others(self) -> list[list[tuple[str, str]]]:
        return [one for one in self.calls if one[0][1] != GROUNDS_SYSTEM]


def _judged(on: bool, *grounds: Any) -> tuple[dict[str, Any], _Llm]:
    container = _Container(EvidenceCounter())
    llm = _Llm(*grounds)
    judge = JudgeAgent(llm=llm)  # type: ignore[arg-type]
    judge.evidence_counter = EvidenceCounter()
    container._judge_agent_cache["judge"] = judge
    container.config.reporting.verdict_grounds = on
    # The ids an export mints, the same in every run.
    minted = (uuid.UUID(int=number, version=4) for number in range(1, 10_000))
    with patch("uuid.uuid4", side_effect=lambda: next(minted)):
        return asyncio.run(make_judge_node(container)(_state([]))), llm


def _same(value: Any) -> Any:
    """``value`` without what the run measures of itself and the grounds' own keys."""
    if isinstance(value, dict):
        return {
            key: _same(held)
            for key, held in value.items()
            if key != "verdict_grounds" and not any(word in str(key) for word in MEASURED)
        }
    if isinstance(value, (list, tuple)):
        return [_same(one) for one in value]
    if isinstance(value, BaseModel):
        return _same(value.model_dump(mode="json"))
    if isinstance(value, Mock):
        return "a stand-in"
    return value


ANSWERS: dict[str, tuple[Any, ...]] = {
    "grounds that hold": ([HOLDS],),
    "grounds against it alone": ([AGAINST], []),
    "a ground that fails twice": ([WRONG], [WRONG]),
    "an answer that states another verdict": (
        [{**AGAINST, "verdict": "Benign", "severity": "None", "confidence": 0}],
        [],
    ),
    "no answer": (RuntimeError("the connection was lost"),),
}


class TestTheVerdictCannotMove:
    @pytest.mark.parametrize("grounds", ANSWERS.values(), ids=ANSWERS)
    def test_every_other_request_and_all_the_node_leaves_are_the_same(self, grounds: Any) -> None:
        off, llm_off = _judged(False)
        on, llm_on = _judged(True, *grounds)

        assert llm_on.asked() and not llm_off.asked()
        # The verdict's request, its answer in the correction's turns, and what follows it.
        assert len(llm_off.others()) >= 2
        assert llm_on.others() == llm_off.others()
        # Asked once the last of them is answered.
        assert llm_on.calls[: len(llm_on.others())] == llm_on.others()
        assert on["final_decision"] == off["final_decision"] == "Malware"
        for key in off.keys() | (on.keys() - {"verdict_grounds"}):
            assert _same(on[key]) == _same(off[key]), key

    def test_off_there_is_no_key_of_it(self) -> None:
        off, _llm = _judged(False)
        assert "verdict_grounds" not in off
        assert "verdict_grounds" not in off["run_summary"]


class TestWhatItLeaves:
    def test_the_grounds_reach_the_state_and_the_summary(self) -> None:
        on, _llm = _judged(True, [HOLDS, AGAINST])
        grounds = grounds_of(on)
        assert [one.points_to for one in grounds.standing] == ["harm", "harmless"]
        assert on["run_summary"]["verdict_grounds"]["answered"] is True

    def test_the_question_holds_the_verdict_and_what_it_was_decided_from(self) -> None:
        _on, llm = _judged(True, [HOLDS])
        (request,) = llm.asked()
        assert "it does harm" in request[1][1] and "static findings" in request[1][1]

    def test_a_lost_answer_is_said_and_leaves_no_grounds(self) -> None:
        on, _llm = _judged(True, RuntimeError("127.0.0.1:9"))
        assert "verdict_grounds" not in on
        said = on["run_summary"]["verdict_grounds"]
        assert said["answered"] is False and "RuntimeError" in said["why"]
        assert "127.0.0.1" not in json.dumps(said)

    def test_a_cut_off_answer_is_none(self) -> None:
        cut = AIMessage(
            content=json.dumps({"answers": [HOLDS]}),
            response_metadata={"stop_reason": "max_tokens", "finish_reason": "length"},
        )
        on, _llm = _judged(True, cut)
        assert "verdict_grounds" not in on
        why = on["run_summary"]["verdict_grounds"]["why"]
        assert why == "the answer was cut off at its output limit"

    def test_past_the_spend_ceiling_it_is_not_sent(self, monkeypatch: Any) -> None:
        def admits(_self: Any, kind: str, *_args: Any, **_kwargs: Any) -> None:
            if kind == "verdict grounds":
                raise SpendCeilingStop("the spend ceiling is exhausted")

        monkeypatch.setattr(JudgeAgent, "_spend_admits", admits)
        on, llm = _judged(True, [HOLDS])
        assert not llm.asked() and on["final_decision"] == "Malware"
        why = on["run_summary"]["verdict_grounds"]["why"]
        assert why == "not asked: the spend ceiling is exhausted"

    def test_a_verdict_the_judge_did_not_state_is_not_asked_about(self, monkeypatch: Any) -> None:
        async def lost(*_args: Any, **_kwargs: Any) -> Any:
            raise TimeoutError("waited")

        monkeypatch.setattr(JudgeAgent, "give_verdict", lost)
        on, llm = _judged(True, [HOLDS])
        assert not llm.calls
        said = on["run_summary"]["verdict_grounds"]
        assert (said["requests"], said["answered"]) == (0, False)


def test_the_meter_refuses_the_question_once_the_ceiling_is_reached() -> None:
    from malspark.core.spend import TAIL_KINDS, SpendMeter
    from malspark.reporting.verdict_grounds import GROUNDS_CALL

    assert GROUNDS_CALL not in TAIL_KINDS
    meter = SpendMeter(0.0)
    with pytest.raises(SpendCeilingStop):
        meter.admit(
            kind=GROUNDS_CALL, model="claude-haiku-5-5", prompt_chars=4_000, cap_tokens=1_000
        )


@pytest.mark.parametrize("held", [None, {}, {"standing": 3}, "text"])
def test_an_unreadable_record_is_none(held: Any) -> None:
    assert grounds_of({"verdict_grounds": held}) is None


@pytest.mark.asyncio
async def test_the_report_node_carries_them_to_the_stored_report(
    request: pytest.FixtureRequest,
) -> None:
    from malspark.pipeline.nodes import make_report_node

    container = request.getfixturevalue("reporting_container")
    held = {
        "verdict": "Malware",
        "standing": [{"sentence": "It drops a note.", "evidence_ids": ["ev_0001"]}],
    }
    stage = next(step for step in container.active_profile().stages if step.kind == "report")
    node = make_report_node(container, stage=stage, announces=False)
    plain = await node(_report_state())
    asked = await node({**_report_state(), "verdict_grounds": held})  # type: ignore[arg-type]
    assert "verdict_grounds" not in plain["malware_report"]
    stored = asked["malware_report"]["verdict_grounds"]
    assert stored["standing"][0]["sentence"] == "It drops a note."
