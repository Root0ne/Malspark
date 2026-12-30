"""The structured path marks an unpublished value and asks what only the writer can answer.

A value the run does not publish (``report.unpublished_value``) is marked by the
platform, which knows its state: no turn is opened for it, and a turn another
finding opens says nothing of it. A finding of ``ASKED_ON_A_PARSED_ANSWER`` is
asked: the raw answer stands for the loop's first answer and its retry turn is
sent, as on the manual path, and a retry with nothing in it replaces nothing.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any
from unittest.mock import patch

from langchain_core.messages import AIMessage, BaseMessage, HumanMessage
from pydantic import BaseModel

from malspark.pipeline.validation import NUMERIC_CONFIDENCE_CODE, UNPUBLISHED_VALUE_CODE
from malspark.reporting.composer import ReportComposer, _ProseOut
from malspark.reporting.composer_pro import style_violations
from malspark.reporting.narrative_agent import published_answers
from tests.unit.reporting.test_an_unpublished_value_in_prose_carries_its_state import (
    PUBLISHED,
    REFUSED,
    _body,
    _report,
)


class _Structured:
    def __init__(self, llm: _Model, schema: type[BaseModel]) -> None:
        self.llm = llm
        self.schema = schema

    async def ainvoke(self, turns: list[BaseMessage], **_: Any) -> dict[str, Any]:
        self.llm.sent.append(list(turns))
        text = self.llm.answers.pop(0)
        return {
            "raw": AIMessage(content=text),
            "parsed": self.schema.model_validate(json.loads(text)),
            "parsing_error": None,
        }


class _Model:
    def __init__(self, *answers: str) -> None:
        self.answers = list(answers)
        self.sent: list[list[BaseMessage]] = []

    def with_structured_output(self, schema: type[BaseModel], **_: Any) -> _Structured:
        return _Structured(self, schema)


def _invoke(*answers: str) -> tuple[Any, _Model, Any]:
    llm = _Model(*answers)
    report = _report()
    comp = ReportComposer(llm=llm, per_section_timeout=5)  # type: ignore[arg-type]
    comp._report = report
    comp._answers = published_answers(report)
    with patch(
        "malspark.reporting.composer.structured_output_supported_for_llm", return_value=True
    ):
        result = asyncio.run(
            comp._invoke(
                [HumanMessage(content="write it")],
                _ProseOut,
                section="command_and_control",
                validators=[style_violations],
            )
        )
    return result, llm, report


NUMBERED = "The channel is C2 with confidence 0.95."
WORDED = "The channel is C2 with high confidence."


def test_a_structured_answer_naming_an_unpublished_value_is_marked_and_not_asked() -> None:
    body = _body(f"It uses {REFUSED} as C2.")

    result, llm, report = _invoke(json.dumps(body))

    assert len(llm.sent) == 1
    assert result is not None and REFUSED in result.body
    (row,) = report.flagged_statements
    assert (row.code, row.asked) == (UNPUBLISHED_VALUE_CODE, False)


def test_a_turn_another_finding_opens_says_nothing_of_the_value() -> None:
    wrong = json.dumps(_body(f"{NUMBERED} It uses {REFUSED}."))
    kept = json.dumps(_body(f"{WORDED} It uses {REFUSED}."))

    result, llm, report = _invoke(wrong, kept)

    assert len(llm.sent) == 2
    question = str(llm.sent[1][-1].content)
    assert "0.95" in question
    assert REFUSED not in question and UNPUBLISHED_VALUE_CODE not in question
    assert result is not None and WORDED in result.body
    (row,) = report.flagged_statements
    assert (row.sentence, row.asked) == (f"It uses {REFUSED}.", False)


def test_a_structured_answer_with_a_finding_the_report_asks_is_asked_once() -> None:
    result, llm, report = _invoke(json.dumps(_body(NUMBERED)), json.dumps(_body(WORDED)))

    assert len(llm.sent) == 2
    assert result is not None and result.body == WORDED
    assert report.flagged_statements == []


def test_a_kept_sentence_is_marked_after_the_question_was_asked() -> None:
    wrong = json.dumps(_body(NUMBERED))

    result, llm, report = _invoke(wrong, wrong)

    assert len(llm.sent) == 2
    assert result is not None and result.body == NUMBERED
    (row,) = report.flagged_statements
    assert (row.code, row.asked) == (NUMERIC_CONFIDENCE_CODE, True)


def test_a_clean_structured_answer_costs_no_second_call() -> None:
    clean = json.dumps(_body(f"It uses {PUBLISHED} as C2."))

    result, llm, _report_ = _invoke(clean)

    assert len(llm.sent) == 1
    assert result is not None and PUBLISHED in result.body


def test_a_refusing_retry_never_replaces_the_first_answer() -> None:
    result, llm, report = _invoke(json.dumps(_body(NUMBERED)), json.dumps({}))

    assert len(llm.sent) == 2
    assert result is not None and result.body == NUMBERED
    (row,) = report.flagged_statements
    assert row.code == NUMERIC_CONFIDENCE_CODE


def test_an_empty_retry_never_replaces_the_first_answer() -> None:
    result, llm, report = _invoke(json.dumps(_body(NUMBERED)), json.dumps(_body("")))

    assert len(llm.sent) == 2
    assert result is not None and result.body == NUMBERED
    assert len(report.flagged_statements) == 1
