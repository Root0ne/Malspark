"""The same material gives the same selection in every process.

What a row or a claim adds is a sum over a set of values, and a set's own order differs between
processes. A sum of fractions taken in that order differs in its last digit, which decides between
two units worth the same.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from itertools import permutations

import pytest

from malspark.reporting.section_selection import _Cover, _Pool, _Quoted

WEIGHTS = {"alpha": 0.1, "bravo": 0.2, "charlie": 0.3, "delta": 0.4, "echo": 0.7}
VALUES = tuple(WEIGHTS)
ORDERS = list(permutations(VALUES))


def _worth_left(order: Sequence[str]) -> float:
    """What a unit that states every value is still worth once each was shown elsewhere."""
    cover = _Cover([VALUES], [10], WEIGHTS.__getitem__, lead=0, more={0: 1.0}, again=0.3)
    cover.show(order)
    return cover.worth[0]


def _worth_of_a_row(order: Sequence[str]) -> float:
    pool = _Pool(1000, _Quoted([]), WEIGHTS.__getitem__)
    pool._told = lambda _text: order  # type: ignore[assignment, method-assign, return-value]
    pool.add("answer", 0, "a row of an answer")
    return pool.held[0][0]


@pytest.mark.parametrize("worth", [_worth_left, _worth_of_a_row])
def test_the_order_of_a_set_does_not_change_what_a_unit_is_worth(
    worth: Callable[[Sequence[str]], float],
) -> None:
    assert len({worth(order) for order in ORDERS}) == 1
