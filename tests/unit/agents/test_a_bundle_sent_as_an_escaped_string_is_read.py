"""A verdict bundle sent as a JSON string is read as the bundle written plain.

One level of escaping is taken off, and only where the answer is that string,
or an object whose one property is. A string beside anything else, one escaped
twice and one that holds no bundle stay the text they are.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.agents.judge_agent import (
    JudgeAgent,
    stated_assessment_in,
    stated_indicators_in,
    unescaped_bundle,
)
from malspark.pipeline.outcome import decide_from_bundle, stated_confidence
from tests.linear_cost import assert_scales
from tests.unit.agents.test_the_stated_verdict_stands import FIRST, UNGROUNDED, _codes, _verdict

BENIGN = {
    "type": "bundle",
    "x_malspark_assessment": {"verdict": "Benign", "confidence": 0.8},
    "objects": [],
}
PLAIN = json.dumps(FIRST)
ESCAPED = json.dumps(PLAIN)


@pytest.mark.parametrize(
    "written",
    [
        ESCAPED,
        f"\n{ESCAPED}\n",
        f"```json\n{ESCAPED}\n```",
        json.dumps(json.dumps(FIRST, indent=2)),
    ],
    ids=["a string", "with blanks", "in a fence", "an indented bundle"],
)
def test_both_readers_read_it_as_the_plain_one(written: str) -> None:
    assert json.loads(unescaped_bundle(written)) == FIRST
    assert stated_assessment_in(written) == stated_assessment_in(PLAIN)
    assert stated_indicators_in(written) == stated_indicators_in(PLAIN) == [UNGROUNDED]


def test_one_property_that_holds_it_reads_as_the_plain_wrapper() -> None:
    written, plain = json.dumps({"answer": PLAIN}), json.dumps({"answer": FIRST})
    assert unescaped_bundle(written) == plain
    assert stated_assessment_in(written) == stated_assessment_in(plain) is not None


@pytest.mark.parametrize(
    "text",
    [
        PLAIN,
        json.dumps(ESCAPED),
        json.dumps({"note": PLAIN, "verdict": "Benign"}),
        json.dumps({"type": "bundle", "objects": [{"type": "note", "content": PLAIN}]}),
        json.dumps([PLAIN]),
        f"The sample writes {ESCAPED}",
        json.dumps(f"The sample writes {PLAIN}"),
        json.dumps(json.dumps({"type": "note", "of": "bundle", "x": {"type": "bundle"}})),
        ESCAPED[:-40],
        "",
    ],
    ids=[
        "plain",
        "escaped twice",
        "beside another property",
        "inside a bundle",
        "in a list",
        "in prose",
        "a string of prose",
        "another object",
        "cut",
        "empty",
    ],
)
def test_any_other_text_stays_as_it_is(text: str) -> None:
    assert unescaped_bundle(text) == text


@pytest.mark.asyncio
@pytest.mark.parametrize("wrap", [json.dumps, lambda text: f"```json\n{json.dumps(text)}\n```"])
async def test_the_judge_s_round_reads_the_whole_bundle_at_once(wrap: Any) -> None:
    verdict = await _verdict(wrap(json.dumps(BENIGN)))

    assert decide_from_bundle(verdict.bundle) == "Benign"
    assert stated_confidence(verdict.bundle) == 0.8
    assert verdict.bundle.x_malspark_fallback_verdict is None
    assert verdict.written == BENIGN
    assert "verdict.not_json" not in _codes(verdict)


def test_a_stored_answer_is_read_the_same_way() -> None:
    judge = JudgeAgent(None)  # type: ignore[arg-type]
    escaped = judge._bundle_from_response(ESCAPED, {}, {})
    assert decide_from_bundle(escaped) == "Malware"
    assert escaped.x_malspark_fallback_verdict is None


def test_the_reading_is_linear() -> None:
    assert_scales(
        lambda size: json.dumps(json.dumps({**FIRST, "note": '"\\{' * size})),
        20_000,
        unescaped_bundle,
    )
