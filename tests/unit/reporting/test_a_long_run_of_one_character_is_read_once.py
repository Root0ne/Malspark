"""A reader of a text costs the text's length, whatever run of characters it holds.

A model's line, a sample's string and a tool's listing may hold a run of any
length: spaces, empty lines, letters with no dot after them. Each reader here
reads such a run once and not from each of its characters.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from malspark.pipeline.claim_drops import _stated_decimals
from malspark.pipeline.debate_facts import read_analysts_field, read_marks
from malspark.reporting import sentence_ends
from malspark.reporting.detection_signatures import _IMAGE_RE
from malspark.reporting.renderers.markdown import _DECLARED_NAME_RE, _defanged_text
from malspark.tools.errors import code_for_text
from tests.linear_cost import assert_scales_grown


def _pieces(text: str) -> list[str]:
    # What the reader keeps of a text it has read is no part of the measure.
    sentence_ends._emphasis_of.cache_clear()
    return sentence_ends.pieces(text)


# A reader, the text of a size it is measured on, and the size to start from.
_READERS: dict[str, tuple[Callable[[str], Any], Callable[[int], str]]] = {
    "a program's name among dots": (_IMAGE_RE.search, lambda n: "." * n),
    "a program's name among words": (_IMAGE_RE.search, lambda n: "run " * (n // 4)),
    "the names of a field": (read_analysts_field, lambda n: f"[analysts: a{' ' * n}b]"),
    "the mark that ends a line": (
        lambda text: read_marks([text]),
        lambda n: f"A line [blocking: why]{' ' * n}and more",
    ),
    "the list number of a line": (_stated_decimals, lambda n: "a" + "\n" * n + "b"),
    "a URL of one long word": (_defanged_text, lambda n: "https://h.example.com/" + "a" * n),
    "the name a listing declares, in letters": (_DECLARED_NAME_RE.search, lambda n: "a" * n),
    "the name a listing declares, before spaces": (
        _DECLARED_NAME_RE.search,
        lambda n: "a" * (n // 2) + " " * (n // 2),
    ),
    "the sentences of a line with emphasis": (_pieces, lambda n: "*a.* " * (n // 5)),
    "the sentences of a line with one open mark": (_pieces, lambda n: "*" + "._ " * (n // 3)),
    "the cause a failure's text names": (code_for_text, lambda n: "not a " + "a-" * (n // 2)),
}


@pytest.mark.parametrize("reader", _READERS)
def test_a_reader_costs_its_text_s_length(reader: str) -> None:
    call, text = _READERS[reader]
    assert_scales_grown(text, 1_000, call)


def test_the_readers_read_past_the_run() -> None:
    gap = " " * 5_000
    assert read_analysts_field(f"[analysts: a{gap},{gap}b and{gap}c]") == ["a", "b", "c"]
    [mark] = read_marks([f"A line [not blocking: why]{gap}.{gap}"])
    assert (mark.blocking, mark.reason) == (False, "why")
    # Of a run of empty lines and the number after it nothing is a stated value.
    assert _stated_decimals("7 keys" + "\n" * 5_000 + "2. and 9 more") == {"7", "9"}
    found = _IMAGE_RE.search("C:\\" + "." * 5_000 + "\\a b.exe.dll x")
    assert found is not None and found.group(1) == "a b.exe.dll"
    named = _DECLARED_NAME_RE.search(f"9{'1' * 5_000}  int 7FUN_1{gap}(int a)")
    assert named is not None and named.group(1) == "FUN_1"
    long_path = "a" * 5_000
    assert _defanged_text(f"see {long_path} and c2.example.com/{long_path}") == (
        f"see {long_path} and c2[.]example[.]com/{long_path}"
    )


def test_emphasis_is_read_on_its_own_line_of_each_text() -> None:
    assert sentence_ends.pieces("*Drops e.g.* a file.") == ["*Drops e.g.*", "a file."]
    # The mark opens on the line before, so it closes nothing here.
    for text, ends in (
        ("*Opens\nDrops a file.* It runs.", False),
        ("Opens\n*Drops a file.* It runs.", True),
    ):
        assert sentence_ends.ends_sentence(text, text.index(".*")) is ends
    # A mark with no letter or digit after it has opened no words.
    assert not sentence_ends.ends_sentence("*...* a", 3)
