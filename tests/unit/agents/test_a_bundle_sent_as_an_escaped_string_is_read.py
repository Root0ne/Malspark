"""A verdict bundle sent as a JSON string is read as the bundle written plain.

One level of escaping is taken off, and only where the whole answer is that one
string. A string under a property or beside anything else, one escaped twice and
one that is not one bundle as written stay the text they are.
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


@pytest.mark.parametrize(
    "text",
    [
        PLAIN,
        json.dumps(ESCAPED),
        json.dumps({"answer": PLAIN}),
        json.dumps(f"{json.dumps(BENIGN)}\n{PLAIN}"),
        json.dumps(PLAIN[:-1]),
        json.dumps('{"type": "bundle", "x": ' + "[" * 100_000),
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
        "under a property",
        "two bundles",
        "a bundle that lacks its end",
        "nested too deep",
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
@pytest.mark.parametrize(
    "first",
    [json.dumps({"answer": json.dumps(BENIGN)}), json.dumps(f"{json.dumps(BENIGN)}\n{PLAIN}")],
    ids=["under a property", "two bundles"],
)
async def test_the_judge_is_asked_again_for_any_other_form(first: str) -> None:
    verdict = await _verdict(first, FIRST)

    assert decide_from_bundle(verdict.bundle) == "Malware"
    assert verdict.bundle.x_malspark_fallback_verdict is None
    assert verdict.written == FIRST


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
