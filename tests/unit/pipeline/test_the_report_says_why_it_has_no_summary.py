"""The reason printed for an absent summary is the one that left it out, said once.

Driven through the report node with a real client on an in-memory transport: a
spend ceiling, a lost connection, a request the provider calls malformed and an
answer that does not fit its schema each leave no summary, and only the last is
said to be the schema's. The reason is the one sentence the report prints. An answer
that fits stands where the request for its correction is the malformed one.
"""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from malspark.core.spend import SpendCeilingStop
from malspark.reporting.narrative_agent import NarrativeAgent
from tests.unit.pipeline.test_a_reply_that_cannot_be_read_leaves_the_answer import (
    Reply,
    _completion,
    _error,
    _in_text,  # noqa: F401 — the fixture that keeps every call plain text
    _json,
    _openai,
)
from tests.unit.pipeline.test_the_report_node_answers_the_questions_asked import _container, _run
from tests.unit.pipeline.test_what_is_served_is_the_final_report import _state
from tests.unit.reporting.test_a_kept_wrong_citation_is_marked_with_its_holder import _summary

GOOD = _json(_completion({"content": _summary("It stops when a debugger is attached [ev_9999].")}))
UNFIT = _json(_completion({"content": json.dumps({"executive_summary": "Short."})}))
MALFORMED = _error(400, type="invalid_request_error")
NO_SUMMARY = "the report model wrote no summary: "


def _cut() -> httpx.Response:
    raise httpx.ConnectError("no route")


async def _reasons(agent: NarrativeAgent) -> list[str]:
    report = (await _run(_container(agent), _state()))["malware_report"]
    assert not report["executive_summary"]
    return [
        reason
        for reason in report["degradation_reasons"]
        if "summary" in reason or "narrative" in reason or "schema" in reason
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("replies", "why"),
    [
        pytest.param([_cut], "the narrative round failed (OpenAIConnectionError)", id="connection"),
        pytest.param(
            [MALFORMED], "the narrative round failed (OpenAIInvalidRequestError)", id="malformed"
        ),
        pytest.param(
            [UNFIT],
            "the report model's answer did not fit its schema after its retry",
            id="schema",
        ),
        pytest.param(
            [UNFIT, _cut],
            "the report model's answer did not fit its schema, and its correction was asked and "
            "no answer came: the connection to the model was lost",
            id="schema, its correction lost",
        ),
    ],
)
async def test_the_reason_is_the_true_one(replies: list[Reply], why: str) -> None:
    llm, _asked = _openai(*replies)

    assert await _reasons(NarrativeAgent(llm=llm)) == [NO_SUMMARY + why]


@pytest.mark.asyncio
async def test_an_answer_that_fits_stands_where_its_correction_is_malformed() -> None:
    llm, asked = _openai(GOOD, MALFORMED)

    report = (await _run(_container(NarrativeAgent(llm=llm)), _state()))["malware_report"]

    assert len(asked) == 2
    assert "It stops when a debugger is attached" in report["executive_summary"]
    assert [r for r in report["degradation_reasons"] if "narrative" in r] == [
        "The narrative round's answer stands with its findings, its correction failed "
        "(OpenAIInvalidRequestError)."
    ]


@pytest.mark.asyncio
async def test_a_ceiling_is_named_as_one(monkeypatch: pytest.MonkeyPatch) -> None:
    llm, asked = _openai(GOOD)
    agent = NarrativeAgent(llm=llm)

    def _refused(*_args: Any, **_kwargs: Any) -> Any:
        raise SpendCeilingStop("a report call is not paid for under the spend ceiling")

    monkeypatch.setattr(agent, "_call_limit", _refused)

    assert await _reasons(agent) == [
        f"{NO_SUMMARY}a report call is not paid for under the spend ceiling"
    ]
    assert asked == []
