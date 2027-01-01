"""A number of a listing whose bytes are a text is said to be that text.

A compiler stores a short text as a number, which no list of the file's strings holds.
"""

from __future__ import annotations

import json

import pytest

from malspark.agents.listing_notes import ListingNotes
from malspark.agents.number_texts import NumberText, number_texts
from malspark.analysis.program_map import program_map
from malspark.schemas.evidence import LedgerEntry
from tests.linear_cost import assert_scales

OPEN = 0x2D2D6E65706F2D2D  # --open--
FAST = int.from_bytes(b"--fa", "little")
MORE = int.from_bytes(b"ster", "little")


def _read(listing: str) -> list[tuple[str, int]]:
    return [(one.text, len(one.behind)) for one in number_texts(listing)]


@pytest.mark.parametrize(
    "line", ["  if (*p == 0x2d2d6e65706f2d2d) {", "  local_28 = 0x2d2d6e65706f2d2d;"]
)
def test_eight_bytes_that_read_as_text(line: str) -> None:
    assert number_texts(line) == [NumberText(OPEN, (), "--open--")]


@pytest.mark.parametrize(
    "line",
    [
        "  x = 0x6666666666666667;",  # a factor of a division
        "  x = 0x3030303030303030;",
        "  x = 0x2827262524232221;",
        "  x = 0x2122232425262728;",
        "  x = 0x2d2d6e65706f2d01;",
        "  x = 0x2d2d6e65706f2d2d00;",
        f"  *(undefined4 *)p = {hex(FAST)};",
        f"  x = {hex(FAST)};\n  y = {hex(MORE)};",
    ],
    ids=[
        "factor",
        "one byte again and again",
        "bytes that count up",
        "bytes that count down",
        "not printable",
        "longer",
        "four alone",
        "apart",
    ],
)
def test_a_number_that_need_not_be_a_text_is_not_said(line: str) -> None:
    assert number_texts(line) == []


def test_four_bytes_count_where_the_next_store_goes_on_right_behind() -> None:
    first, second = f"  *(undefined4 *)p = {hex(FAST)};\n", f" = {hex(MORE)};"
    assert _read(f"{first}  *(undefined4 *)((int)p + 4){second}") == [("--faster", 1)]
    assert _read(f"{first}  *(undefined4 *)((int)p + 8){second}") == []
    assert _read(f"{first}  *(undefined4 *)((int)q + 4){second}") == []


@pytest.mark.parametrize(
    "between",
    ["  p = FUN_00401200(8);\n", "}\nelse {\n", "  FUN_00401200(p);\n"],
    ids=["another place", "another path", "a call"],
)
def test_stores_with_anything_between_them_are_not_joined(between: str) -> None:
    first, second = (
        f"  {at} = {hex(value)};\n" for at, value in (("*p", OPEN), ("p[1]", OPEN + 1))
    )
    assert _read(first + second) == [("--open--.-open--", 1)]
    assert _read(first + between + second) == [("--open--", 0), (".-open--", 0)]


def _noted(listing: str) -> str:
    row = {"function": "0x401000", "plain_strings": [{"text": "a text", "at": "0x409000"}]}
    entry = LedgerEntry(
        id="ev_0024",
        tool="function_index",
        agent="pipeline",
        ok=True,
        output=json.dumps({"image_base": "0x400000", "rows": [row]}),
    )
    held = program_map([entry])
    code = LedgerEntry(id="ev_1", tool="decompile_function", agent="static", ok=True)
    return ListingNotes(lambda: held, lambda: []).note(code, listing)


def test_the_note_says_it_beside_the_listing() -> None:
    note = _noted(
        "void FUN_00401000(void)\n{\n  if (*p == 0x2d2d6e65706f2d2d) go(&DAT_00409000);\n}"
    )
    assert (
        "Numbers of this listing whose bytes read as text, the lowest byte first: "
        '0x2d2d6e65706f2d2d is "--open--"'
    ) in note


def test_the_cost_is_linear_in_the_listing() -> None:
    line = f"  *(undefined4 *)((int)p + 4) = {hex(FAST)};\n  x = 0x2d2d6e65706f2d2d;\n"
    assert_scales(lambda size: line * size, 200, number_texts)
