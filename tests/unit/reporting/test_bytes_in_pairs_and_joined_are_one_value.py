"""Bytes a statement writes in pairs are the ones an entry writes joined, and the other way round.

Every value here is synthetic.
"""

from __future__ import annotations

import pytest

from malspark.reporting.statement_values import not_held
from tests.linear_cost import assert_scales

PAIRS, JOINED = "1f 2e 3d 4c", "1f2e3d4c"


@pytest.mark.parametrize(
    ("said", "held"),
    [
        (PAIRS, JOINED),
        (JOINED, PAIRS),
        (PAIRS.upper(), JOINED),
        (PAIRS, f"0x{JOINED}"),
        (f"0x{JOINED}", PAIRS),
        # The first bytes of a longer value, and bytes inside one.
        (PAIRS, f"{JOINED}5b6a"),
        (PAIRS, f"00{JOINED}5b"),
        (JOINED, f"row\\n{PAIRS} 5b"),
    ],
)
def test_the_same_bytes_are_held_in_either_notation(said: str, held: str) -> None:
    assert not_held(f"It begins with {said}.", [held]) == []


@pytest.mark.parametrize(
    ("said", "held"),
    [
        (PAIRS, "1f2e3d4d"),
        (JOINED, "1f 2e 3d 4d"),
        # Not at a whole byte, and half a byte more.
        (PAIRS, f"0{JOINED}0"),
        (PAIRS, f"{JOINED}5"),
        # Fewer than four bytes may stand there by chance.
        ("1f 2e 3d", f"00{JOINED}"),
        # Digits alone are a number, whatever bytes a dump shows.
        ("12345678", "0a 12 34 56 78 9a"),
    ],
)
def test_other_bytes_are_not_held(said: str, held: str) -> None:
    assert not_held(f"It begins with {said}.", [held]) != []


@pytest.mark.parametrize("held", [PAIRS, JOINED])
def test_a_word_or_an_amount_before_the_bytes_is_none_of_them(held: str) -> None:
    assert not_held(f"The first bytes should be {PAIRS}.", [held]) == []
    assert not_held(f"The 16 bytes: 16 {PAIRS}.", [f"16 bytes: {held}"]) == []
    # What stands beside them is held to the entry all the same.
    assert not_held(f"At 0x7711 it reads {PAIRS}.", [held]) == ["0x7711"]


def test_looking_for_bytes_stays_linear() -> None:
    assert_scales(lambda size: "12 34 5a 00 " * size, 4000, lambda text: not_held(text, [text]))
    assert_scales(
        lambda size: "1f 2e 3d 4c; " * size, 2000, lambda text: not_held(PAIRS, [text, JOINED])
    )
