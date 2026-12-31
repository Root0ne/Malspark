"""The same material gives the same selection in every process.

What a claim or a row adds is taken from what a unit is worth once it is shown elsewhere, value by
value over a set, and a set's own order differs between processes. Fractions taken away in another
order leave another last digit, which decides between two units worth the same.
"""

from __future__ import annotations

from itertools import permutations

from malspark.reporting.section_selection import _Cover

WEIGHTS = {"alpha": 0.1, "bravo": 0.2, "charlie": 0.3, "delta": 0.4, "echo": 0.7}


def test_the_order_of_a_set_does_not_change_what_a_unit_is_worth() -> None:
    left = set()
    for order in permutations(WEIGHTS):
        cover = _Cover([order], [10], WEIGHTS.__getitem__, lead=0, more={0: 1.0}, again=0.3)
        whole = cover.worth[0]
        cover.show(reversed(order))
        left.add((whole, cover.worth[0]))
    assert len(left) == 1
