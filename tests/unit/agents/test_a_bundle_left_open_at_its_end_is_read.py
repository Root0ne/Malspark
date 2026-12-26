"""A judge's bundle whose last brace is missing is read, and one that cannot be is told why.

A judge that closes its assessment one brace too late writes ``objects`` inside
it and ends with one brace too few. Everything it states is there: an answer
its model ended itself is closed at its very end, and the ``objects`` list is
moved back beside the assessment, recorded as settled, with no second turn. An
answer an output limit ended, that nothing says was finished, that stops
before its ``objects`` or that is more than one brace short, is the front of a
bundle and is never closed. Neither is one whose brace is missing at the end of
its severity or its family, where the judge's own confidence would be read as a
part's and lost. A bundle that still does not read is asked for once with the
decoder's complaint and how to write what stopped it.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any
from unittest.mock import MagicMock

import pytest
from langchain_core.messages import AIMessage

from malspark.agents.judge_agent import VERDICT_CUT_CODE, JudgeAgent, JudgeVerdict
from malspark.agents.judge_postprocess import (
    ASSESSMENT_RELOCATED_CODE,
    lift_objects_out_of_the_assessment,
)

ASSESSMENT: dict[str, Any] = {
    "verdict": "Malware",
    "confidence": 0.8,
    "severity": {"rating": "High", "rationale": "it hollows a process"},
    "malware_category": "loader",
}
MALWARE = {
    "type": "malware",
    "id": "malware--0f1e2d3c-4b5a-4968-8776-655443332211",
    "name": "loader",
    "is_family": False,
}
WHOLE = json.dumps(
    {"type": "bundle", "id": "b", "x_malspark_assessment": ASSESSMENT, "objects": [MALWARE]}
)
# The same bundle with the assessment's closing brace left out.
OPEN = WHOLE.replace('"loader"}, "objects"', '"loader", "objects"', 1)


def _said(text: str, **end: Any) -> AIMessage:
    return AIMessage(content=text, response_metadata=end or {"stop_reason": "end_turn"})


def _verdict(*answers: AIMessage) -> tuple[JudgeVerdict, list[Any]]:
    queue, asked = list(answers), []

    class _Llm:
        async def ainvoke(self, turns: Any) -> Any:
            asked.append(turns)
            return queue.pop(0)

    judge = JudgeAgent.__new__(JudgeAgent)
    judge.llm = _Llm()
    judge.logger = MagicMock()
    judge.token_ledger = None
    judge.truncation_ledger = None
    verdict = asyncio.run(
        judge.give_verdict(
            reports={"static": "it hollows"}, history=[], evidence_corpus=set(), sandbox_report=None
        )
    )
    return verdict, asked


def _question(asked: list[Any]) -> str:
    return str(asked[1][-1].content)


def test_the_open_bundle_is_one_brace_short() -> None:
    assert OPEN.count("{") == OPEN.count("}") + 1
    with pytest.raises(json.JSONDecodeError):
        json.loads(OPEN)


@pytest.mark.parametrize("end", [{"stop_reason": "end_turn"}, {"finish_reason": "stop"}])
def test_it_is_read_with_its_objects_in_place_and_no_second_turn(end: dict[str, str]) -> None:
    verdict, asked = _verdict(_said(OPEN, **end))

    assert len(asked) == 1
    bundle = verdict.bundle
    assert bundle.x_malspark_fallback_verdict is None
    assert bundle.x_malspark_assessment is not None
    assert bundle.x_malspark_assessment.verdict == "Malware"
    assert bundle.x_malspark_assessment.confidence == 0.8
    assert [obj.type for obj in bundle.objects] == ["malware"]
    assert ASSESSMENT_RELOCATED_CODE in verdict.fed_back
    assert not [v for v in verdict.violations if v.code == "verdict.not_json"]


def test_it_says_what_the_whole_bundle_says() -> None:
    whole, _ = _verdict(_said(WHOLE))
    left_open, _ = _verdict(_said(OPEN))

    # The ids and times are minted anew for each bundle.
    minted = {"id": True, "created": True, "modified": True}
    said = [
        v.bundle.model_dump(exclude={"id": True, "objects": {"__all__": minted}})
        for v in (whole, left_open)
    ]
    assert said[0] == said[1]


@pytest.mark.parametrize("end", [{"stop_reason": "max_tokens"}, {"finish_reason": "length"}])
def test_an_answer_the_output_limit_ended_is_never_closed(end: dict[str, str]) -> None:
    verdict, asked = _verdict(_said(OPEN, **end), _said(WHOLE))

    assert len(asked) == 2
    assert "verdict.not_json" in verdict.fed_back or VERDICT_CUT_CODE in verdict.fed_back


def test_an_answer_nothing_says_was_finished_is_never_closed() -> None:
    verdict, asked = _verdict(_said(OPEN, model_name="m"), _said(WHOLE))

    assert len(asked) == 2
    assert verdict.fed_back.get("verdict.not_json") == 1


def test_an_answer_that_ends_before_its_objects_is_asked_for_again() -> None:
    before_them = WHOLE[: WHOLE.index(', "objects"')]
    assert before_them.count("{") == before_them.count("}") + 1

    verdict, asked = _verdict(_said(before_them), _said(WHOLE))

    assert len(asked) == 2
    assert verdict.fed_back.get("verdict.not_json") == 1
    assert [obj.type for obj in verdict.bundle.objects] == ["malware"]


FAMILY = {"name": "Example", "confidence": 0.7, "evidence_ids": ["ev_0001"]}


def _bundle(**assessment: Any) -> str:
    return json.dumps({"type": "bundle", "x_malspark_assessment": assessment, "objects": [MALWARE]})


@pytest.mark.parametrize(
    ("whole", "end"),
    [
        # After the severity: the judge's confidence and category would be the severity's.
        (
            _bundle(
                verdict="Malware",
                severity=ASSESSMENT["severity"],
                confidence=0.8,
                malware_category="loader",
            ),
            'a process"}',
        ),
        # After the family: so would its category be the family's.
        (_bundle(verdict="Malware", family=FAMILY, malware_category="loader"), '"ev_0001"]}'),
        # And a confidence, which a family may hold itself, would be the family's.
        (_bundle(verdict="Malware", family={"name": "Example"}, confidence=0.8), '"Example"}'),
    ],
)
def test_a_brace_missing_inside_the_assessment_is_asked_about(whole: str, end: str) -> None:
    assert whole.count(end) == 1
    text = whole.replace(end, end[:-1])

    verdict, asked = _verdict(_said(text), _said(WHOLE))

    assert len(asked) == 2
    assert verdict.fed_back.get("verdict.not_json") == 1
    assert verdict.bundle.x_malspark_assessment is not None
    assert verdict.bundle.x_malspark_assessment.confidence == 0.8


def test_a_family_s_own_confidence_is_no_doubt_beside_the_judge_s() -> None:
    whole = _bundle(verdict="Malware", confidence=0.8, family=FAMILY)

    verdict, asked = _verdict(_said(whole.replace('}}, "objects"', '}, "objects"')))

    assert len(asked) == 1
    said = verdict.bundle.x_malspark_assessment
    assert said is not None and said.family is not None
    assert (said.confidence, said.family.confidence) == (0.8, 0.7)


@pytest.mark.parametrize(
    "text",
    [
        # The list of objects is open, or one of its objects.
        WHOLE.removesuffix("]}"),
        WHOLE.removesuffix("}]}"),
        # The assessment is, and may have had more to say.
        '{"type": "bundle", "objects": [], "x_malspark_assessment": {"verdict": "Malware", '
        '"severity": {"rating": "High", "rationale": "it hollows"}',
    ],
)
def test_one_that_leaves_more_than_the_last_brace_out_is_asked_for_again(text: str) -> None:
    verdict, asked = _verdict(_said(text), _said(WHOLE))

    assert len(asked) == 2
    assert verdict.fed_back.get("verdict.not_json") == 1
    assert [obj.type for obj in verdict.bundle.objects] == ["malware"]


def test_a_bundle_that_does_not_read_is_told_where_and_how_to_write_it() -> None:
    broken = WHOLE.replace("it hollows a process", 'it hollows a "process')
    _verdict_, asked = _verdict(_said(broken), _said(WHOLE))

    question = _question(asked)
    assert "was not a JSON STIX bundle" in question
    assert "Expecting ',' delimiter" in question
    assert 'a double quote as \\"' in question and "a line break as \\n" in question


def test_one_left_open_with_no_end_named_is_told_to_close_it() -> None:
    _verdict_, asked = _verdict(_said(OPEN, model_name="m"), _said(WHOLE))

    assert "close every object and list it opens" in _question(asked)


def test_prose_is_told_that_it_was_no_bundle_and_nothing_of_json() -> None:
    _verdict_, asked = _verdict(_said("The sample [ev_0001] is a loader."), _said(WHOLE))

    question = _question(asked)
    assert "was not a JSON STIX bundle" in question
    assert "not valid JSON" not in question


class TestTheMove:
    def test_the_list_goes_beside_the_assessment_unchanged(self) -> None:
        data = {"type": "bundle", "x_malspark_assessment": {**ASSESSMENT, "objects": [MALWARE]}}

        (row,) = lift_objects_out_of_the_assessment(data)

        assert (row.code, row.path) == (ASSESSMENT_RELOCATED_CODE, "objects")
        assert data == {
            "type": "bundle",
            "x_malspark_assessment": ASSESSMENT,
            "objects": [MALWARE],
        }

    @pytest.mark.parametrize(
        "data",
        [
            {"objects": [], "x_malspark_assessment": {"verdict": "Benign", "objects": [MALWARE]}},
            {"x_malspark_assessment": {"verdict": "Benign", "objects": "none"}},
            {"x_malspark_assessment": "Benign"},
            {"type": "bundle"},
        ],
    )
    def test_a_bundle_s_own_list_stands_and_nothing_else_is_moved(self, data: Any) -> None:
        before = json.dumps(data)

        assert lift_objects_out_of_the_assessment(data) == []
        assert json.dumps(data) == before
