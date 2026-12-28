"""The narrative's questions follow the verdict that stands, and no action is an answer.

A Benign report is asked what the program is, what was examined and what was not
checked; a run without a verdict, or whose word stands in for one, what would settle it.
The answer may hold an empty list of actions under any verdict, under Malware after it was
asked for once more, and each renderer says so in those words.
"""

from __future__ import annotations

import asyncio
import json
import re
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from langchain_core.messages import AIMessage

from malspark.core.cancellation import JobCancelled
from malspark.core.spend import SpendCeilingStop
from malspark.pipeline.outcome import NO_CLAIMS_REASON
from malspark.pipeline.validation import NO_RECOMMENDATION_CODE, schema_violations
from malspark.reporting.builder import MalwareReportBuilder
from malspark.reporting.models import (
    DefensiveRecommendation,
    FileHashes,
    MalwareReport,
    SampleIdentity,
)
from malspark.reporting.narrative_agent import (
    BENIGN_EXAMPLE_OBJECT,
    EXAMPLE_OBJECT,
    NarrativeAgent,
    NarrativeOutput,
    system_prompt,
    system_prompts,
)
from malspark.reporting.renderers.bundle import render_products
from malspark.reporting.renderers.markdown import NO_ACTION_RECOMMENDED

_ASKED_OF_A_THREAT = ("most important risk", "containment call to action", "how it persists")


def _report(**given: Any) -> MalwareReport:
    return MalwareReport(identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64)), **given)


def _printed(report: MalwareReport) -> tuple[str, str]:
    """The analyst's report and the evidence bundle."""
    products = render_products(report)
    return products.report_markdown, products.bundle_markdown


def _answer(**changes: Any) -> dict[str, Any]:
    """The Benign example, citing no entry: these runs have none."""
    uncited = re.sub(r" ?\[ev_[^\]]*\]", "", BENIGN_EXAMPLE_OBJECT)
    return {**json.loads(re.sub(r'"ev_\d+",? ?', "", uncited)), **changes}


@pytest.mark.parametrize("verdict", ["Malware", "Suspicious"])
def test_a_threat_is_asked_for_its_risk_and_containment(verdict: str) -> None:
    prompt = system_prompt(_report(verdict=verdict))
    assert all(words in prompt for words in _ASKED_OF_A_THREAT)
    assert EXAMPLE_OBJECT in prompt


def test_a_benign_program_is_asked_what_was_examined_and_what_was_not() -> None:
    prompt = system_prompt(_report(verdict="Benign"))
    assert not any(words in prompt for words in _ASKED_OF_A_THREAT)
    assert "what this run did not check" in prompt
    assert BENIGN_EXAMPLE_OBJECT in prompt and EXAMPLE_OBJECT not in prompt


@pytest.mark.parametrize(
    "given",
    [
        {"verdict_not_assessed": "the run was stopped"},
        {"verdict": "Suspicious", "degradation_reasons": [NO_CLAIMS_REASON]},
        {"verdict": "Suspicious", "run_summary": {"verdict_reading": "unrecognised"}},
        {"verdict": "Suspicious", "run_summary": {"verdict_reading": "unstated"}},
        {"verdict": "Suspicious", "run_summary": {"verdict_reading": "fallback"}},
    ],
)
def test_a_run_without_a_verdict_is_asked_what_would_settle_it(given: dict[str, Any]) -> None:
    prompt = system_prompt(_report(**given))
    assert "what would settle it" in prompt
    assert not any(words in prompt for words in _ASKED_OF_A_THREAT)


@pytest.mark.parametrize(
    "given",
    [
        # A verdict the judge stated without a number is a stated one.
        {"verdict": "Suspicious", "run_summary": {"verdict_reading": "stated"}},
        # An answer cut after its assessment: a confidence stands only beside a stated verdict.
        {
            "verdict": "Suspicious",
            "overall_confidence": 0.6,
            "run_summary": {"verdict_reading": "unstated"},
        },
        # The objects of the judge's bundle decided this one.
        {"verdict": "Malware", "run_summary": {"verdict_reading": "unstated"}},
        # A run stored before the field existed.
        {"verdict": "Suspicious", "run_summary": {}},
    ],
)
def test_a_verdict_that_is_the_judge_s_is_asked_as_one(given: dict[str, Any]) -> None:
    assert all(words in system_prompt(_report(**given)) for words in _ASKED_OF_A_THREAT)


def test_only_a_verdict_other_than_a_threat_is_offered_the_empty_list() -> None:
    threat, benign, unsettled = system_prompts()
    assert "gives a reason for. Each entry" in threat and "or []" not in threat
    assert "defensive_recommendations: []" in benign
    assert "would settle the verdict" in unsettled and "gives a reason for, or []" in unsettled


def test_no_prompt_demands_a_number_of_actions_and_none_holds_a_marker() -> None:
    prompts = system_prompts()
    assert len(set(prompts)) == 3
    assert not any("three entries" in prompt or "\x00" in prompt for prompt in prompts)


def test_an_empty_list_of_actions_is_an_answer_and_a_missing_one_is_asked_for() -> None:
    assert NarrativeOutput.model_validate(_answer()).defensive_recommendations == []
    assert schema_violations(NarrativeOutput, _answer(), code="narrative.schema") == []
    without = _answer()
    del without["defensive_recommendations"]
    assert [
        v.path for v in schema_violations(NarrativeOutput, without, code="narrative.schema")
    ] == ["defensive_recommendations"]


def test_each_report_says_that_no_action_is_recommended() -> None:
    report = MalwareReportBuilder.apply_narrative(_report(verdict="Benign"), _answer())
    for text in _printed(report):
        assert NO_ACTION_RECOMMENDED in text
        assert "gave no recommendation" not in text


def test_a_summary_that_was_not_written_recommends_nothing_of_its_own() -> None:
    report = MalwareReportBuilder.apply_fallback_narrative(_report(verdict="Benign"))
    for text in _printed(report):
        assert NO_ACTION_RECOMMENDED not in text
        assert "gave no recommendation" in text


def test_an_action_given_is_printed() -> None:
    action = DefensiveRecommendation(
        category="other", action="Renew the certificate.", rationale="It ended.", priority="P2"
    )
    report = _report(executive_summary="x", defensive_recommendations=[action])
    assert NO_ACTION_RECOMMENDED not in _printed(report)[0]


_ACTION = {
    "category": "other",
    "action": "Remove the file.",
    "rationale": "It is malware.",
    "priority": "P1",
}


def _model(*answers: dict[str, Any] | BaseException, structured: bool) -> MagicMock:
    """A model giving ``answers`` in turn, as objects or as text; an error is raised."""
    llm = MagicMock()
    raws = [
        answer if isinstance(answer, BaseException) else AIMessage(content=json.dumps(answer))
        for answer in answers
    ]
    if structured:

        def _parsed(raw: AIMessage) -> NarrativeOutput | None:
            answer = json.loads(str(raw.content))
            return NarrativeOutput.model_validate(answer) if "key_findings" in answer else None

        replies = [
            raw
            if isinstance(raw, BaseException)
            else {"raw": raw, "parsed": _parsed(raw), "parsing_error": None}
            for raw in raws
        ]
        llm.with_structured_output.return_value.ainvoke = AsyncMock(side_effect=replies)
    llm.ainvoke = AsyncMock(side_effect=raws)
    return llm


async def _generated(
    verdict: str, *answers: dict[str, Any] | BaseException, structured: bool
) -> tuple[NarrativeOutput | None, NarrativeAgent, list[Any]]:
    """The narrative, its agent, and the turns of each request."""
    llm = _model(*answers, structured=structured)
    supported = "malspark.reporting.narrative_agent.structured_output_supported_for_llm"
    with patch(supported, return_value=structured):
        agent = NarrativeAgent(llm=llm)
        out = await agent.generate(_report(verdict=verdict))
    sent = llm.with_structured_output.return_value.ainvoke if structured else llm.ainvoke
    return out, agent, [call.args[0] for call in sent.await_args_list]


@pytest.mark.parametrize("structured", [True, False])
@pytest.mark.parametrize("again", [[_ACTION], []])
@pytest.mark.asyncio
async def test_under_malware_an_empty_list_is_asked_for_once_more(
    structured: bool, again: list[Any]
) -> None:
    out, agent, asked = await _generated(
        "Malware", _answer(), _answer(defensive_recommendations=again), structured=structured
    )
    assert len(asked) == 2
    assert f"[{NO_RECOMMENDATION_CODE}]" in str(asked[1][-1].content)
    assert out is not None and len(out.defensive_recommendations) == len(again)
    # Given again it is the answer, and no finding stands against it.
    assert not agent.validation_tally.unresolved


@pytest.mark.parametrize("structured", [True, False])
@pytest.mark.parametrize("verdict", ["Benign", "Suspicious"])
@pytest.mark.asyncio
async def test_under_another_verdict_an_empty_list_is_not_asked_about(
    verdict: str, structured: bool
) -> None:
    out, _agent, asked = await _generated(verdict, _answer(), structured=structured)
    assert len(asked) == 1 and out is not None and not out.defensive_recommendations


def _the_list_stayed_empty(agent: NarrativeAgent, *, asked: bool = True) -> bool:
    """Whether the record holds the empty list once, as one the model was asked about or not."""
    rows = [r for r in agent.validation_tally.unresolved if r["code"] == NO_RECOMMENDATION_CODE]
    return len(rows) == 1 and ("asked" not in rows[0]) is asked


@pytest.mark.parametrize("structured", [True, False])
@pytest.mark.asyncio
async def test_an_answer_that_fits_stands_where_the_second_one_does_not(structured: bool) -> None:
    out, agent, asked = await _generated("Malware", _answer(), {"a": 1}, structured=structured)
    assert len(asked) == 2
    assert out is not None and out.executive_summary == _answer()["executive_summary"]
    assert _the_list_stayed_empty(agent)


class _Refused(Exception):
    """A request the provider calls malformed."""

    status_code = 400


@pytest.mark.parametrize("structured", [True, False])
@pytest.mark.parametrize(
    "error",
    [
        _Refused("bad request"),
        ValueError("x"),
        RuntimeError("x"),
        TimeoutError(),
        SpendCeilingStop("the ceiling does not admit the call"),
    ],
    ids=lambda error: type(error).__name__,
)
@pytest.mark.asyncio
async def test_an_answer_that_fits_stands_where_the_second_question_fails(
    error: Exception, structured: bool
) -> None:
    out, agent, asked = await _generated("Malware", _answer(), error, structured=structured)
    assert len(asked) == 2
    assert out is not None and out.executive_summary == _answer()["executive_summary"]
    assert not agent.unwritten
    # A call the ceiling did not admit was never sent.
    assert _the_list_stayed_empty(agent, asked=not isinstance(error, SpendCeilingStop))
    assert any("answer stands with its findings" in said for said in agent.degradations)


@pytest.mark.parametrize("structured", [True, False])
@pytest.mark.parametrize("stop", [asyncio.CancelledError, JobCancelled])
@pytest.mark.asyncio
async def test_a_cancelled_second_question_is_let_through(
    stop: type[BaseException], structured: bool
) -> None:
    with pytest.raises(stop):
        await _generated("Malware", _answer(), stop("stopped"), structured=structured)


@pytest.mark.asyncio
async def test_a_first_answer_that_does_not_fit_is_not_kept_by_a_failed_question() -> None:
    out, agent, asked = await _generated("Malware", {"a": 1}, _Refused("bad"), structured=False)
    assert len(asked) == 2 and out is None
    assert "_Refused" in agent.unwritten
