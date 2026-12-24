"""A Sigma value with ``*`` is matched piece by piece, with the regular expression's answers.

The expression a value stands for (``_regex_source``) tries every way to share
a text out between its ``*``, and a command line is the sample's to write: a
few thousand characters cost seconds. The pieces are matched left to right
instead. The two must agree on every value and text; the expression is run
here on short texts only.
"""

from __future__ import annotations

import random
import re

import pytest
from sigma.types import SigmaString
from tests.linear_cost import assert_scales

from malspark.analysis.sigma_layer import _regex_source, _search_of

# Characters whose case folds to another letter's, a line break and the ones a
# regular expression reads.
_TEXT = "aAbB.\\ \n\u017f\u212a\u0130sSkKiI"


def _agree(value: SigmaString, text: str) -> None:
    for strict in (True, False):
        source, flags = _regex_source(value, strict)
        expected = re.compile(source, re.IGNORECASE | flags).search(text) is not None
        found = bool(_search_of(value, source, flags, strict)(text))
        assert found == expected, (str(value), text, strict)


@pytest.mark.parametrize("seed", range(8))
def test_the_pieces_answer_as_the_expression_does(seed: int) -> None:
    rng = random.Random(seed)
    for _ in range(1500):
        value = "".join(rng.choice("aAbB. sKi**??\n") for _ in range(rng.randrange(1, 8)))
        text = "".join(
            rng.choice(_TEXT[: rng.choice([2, 5, 16])]) for _ in range(rng.randrange(12))
        )
        _agree(SigmaString(value), text)


@pytest.mark.parametrize(
    ("value", "text"),
    [
        ("*", ""),
        ("**", "a"),
        ("*a", "ba\n"),
        ("*a", "ba\n\n"),
        ("*\n", "a\n"),
        ("a*a", "a"),
        ("a*a", "aa"),
        ("ab*ba", "aba"),
        ("*?", ""),
        ("?*?", "a"),
        ("*a?c*", "abbabc"),
        ("*\u017f*", "S"),
    ],
)
def test_the_edges_agree(value: str, text: str) -> None:
    _agree(SigmaString(value), text)


@pytest.mark.parametrize("strict", [True, False])
def test_a_long_command_line_costs_its_length(strict: bool) -> None:
    value = SigmaString("* \\\\\\\\*\\\\*$*;*?|*")
    source, flags = _regex_source(value, strict)
    search = _search_of(value, source, flags, strict)

    def repeated_search(text: str) -> None:
        # One search of the smaller text is too quick to time.
        for _ in range(160):
            search(text)

    assert_scales(lambda size: "net use" + " \\\\" * size, 200_000, repeated_search)
