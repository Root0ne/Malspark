"""A publish state written once after a list of values is the state of each of them.

"A and B (state)" was read for B alone: A's text ends where B is written, so A was
asked about as a value without its state, although the sentence writes it. The state
now counts for every value of the list, where nothing but a comma or a joining word
stands between the values and the table refuses each in the same words. Values refused
for different reasons, a published value among them and words of any other kind between
them are read as before. Every value is synthetic.
"""

from __future__ import annotations

import pytest

from malspark.pipeline.validation import _unstated_values
from malspark.reporting.publish_parts import refused
from tests.linear_cost import assert_scales

A, B, C, APART, KEPT = (
    "a.example.net",
    "192.0.2.94",
    "198.51.100.7",
    "203.0.113.9",
    "192.0.2.200",
)
REASON = "no flow of the sample reached it"
ANSWERS = {
    **{value: refused(REASON) for value in (A, B, C)},
    APART: refused("it was seen in the file's strings alone"),
    KEPT: "yes",
}


def _flagged(sentence: str) -> list[str]:
    return [value for _k, value, _s in _unstated_values(sentence, lambda _k, v: ANSWERS.get(v, ""))]


@pytest.mark.parametrize(
    "values",
    [
        f"{A} and {B}",
        f"{A}, {B} and {C}",
        f"`{A}`, `{B}`, and `{C}`",
        f"{B}:443/tcp or {C}:80",
        f"{A} & {B}",
    ],
)
@pytest.mark.parametrize("state", [f"(no: {REASON})", "(not published by this run)"])
def test_the_state_after_a_list_is_each_value_s(values: str, state: str) -> None:
    assert _flagged(f"The capture names {values} {state}.") == []


@pytest.mark.parametrize(
    ("sentence", "flagged"),
    [
        (f"It names {APART} and {B} (no: {REASON}).", [APART]),
        (f"It names {A}, {APART} and {B} (no: {REASON}).", [A, APART]),
        (f"It names {A} and {KEPT} (no: {REASON}).", [A]),
        (f"It reads {A} and then connects to {B} (no: {REASON}).", [A]),
        (f"It names {A} (a host) and {B} (no: {REASON}).", [A]),
        (f"It names {A} and {B}.", [A, B]),
        (f"It names {A} and {B}, which are published.", [A, B]),
    ],
)
def test_any_other_place_of_the_state_is_read_as_before(sentence: str, flagged: list[str]) -> None:
    assert _flagged(sentence) == flagged


def test_a_long_list_is_read_in_linear_time() -> None:
    def sentence(n: int) -> str:
        return ", ".join(f"192.0.2.{i % 250}" for i in range(n)) + f" (no: {REASON})"

    assert_scales(
        sentence, 400, lambda text: _unstated_values(text, lambda _k, _v: refused(REASON))
    )
