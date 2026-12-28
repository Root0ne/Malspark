"""A character written by its code point has one width per form, so two values never print alike.

``\\xNN`` below U+0100, ``\\uNNNN`` in the rest of the basic plane, ``\\UNNNNNNNN``
beyond it. A text stored with a wider ``\\x`` is still read back.
"""

from __future__ import annotations

from collections.abc import Callable

import pytest
from tests.linear_cost import assert_scales_grown

from malspark.agents._indicator_denylists import whole_value_in
from malspark.schemas.evidence import ENTRY_ID_JOIN_RE
from malspark.tools.transforms import _utf16_reading
from malspark.utils.written_forms import (
    code_escape,
    pack_escaped,
    pack_reads,
    sample_written_out,
    unseen_written_out,
    written_forms,
)

OVERRIDE, TAG, LINE_SEPARATOR = "\u202e", "\U000e0041", "\u2028"


@pytest.mark.parametrize("write", [pack_escaped, sample_written_out])
def test_two_values_do_not_print_alike(write: Callable[[str], str]) -> None:
    # The digits behind an escape are text: a tag character is not a mark and one digit.
    mark_and_digit, tag = "\ue004" + "1", TAG
    assert write(mark_and_digit) == "\\ue0041"
    assert write(tag) == "\\U000e0041"
    assert write("\x02" + "8") == "\\x028" != write("\u0378")


@pytest.mark.parametrize(
    ("ch", "written"),
    [("\x07", "\\x07"), (OVERRIDE, "\\u202e"), (LINE_SEPARATOR, "\\u2028"), (TAG, "\\U000e0041")],
)
def test_each_form_has_its_width(ch: str, written: str) -> None:
    assert unseen_written_out(ch) == written
    assert code_escape(ch) == written == pack_escaped(ch)
    assert _utf16_reading(ch.encode("utf-16-le")) == written


@pytest.mark.parametrize("value", [f"inv{OVERRIDE}fdp.exe", f"a{TAG}b", f"x{LINE_SEPARATOR}2024"])
def test_a_written_value_is_read_back_and_found(value: str) -> None:
    assert value in pack_reads(pack_escaped(value))
    assert pack_escaped(value) in written_forms(value)


def test_a_wider_escape_of_a_stored_text_is_read_back() -> None:
    assert f"inv{OVERRIDE}zz.exe" in pack_reads("inv\\x202ezz.exe")


@pytest.mark.parametrize("ch", [OVERRIDE, "\u200b", TAG, "\U0001d173"])
def test_a_text_stored_with_the_wider_escape_still_holds_its_value(ch: str) -> None:
    value = f"inv{ch}zz.exe"
    stored = f'"run inv\\x{ord(ch):x}zz.exe /q"'
    assert any(whole_value_in(form, stored) for form in written_forms(value))
    # The corpus holds it in one letter case, and so does the value asked of it.
    assert any(whole_value_in(form, stored.lower()) for form in written_forms(value.lower()))


def test_the_wider_escape_finds_no_other_value() -> None:
    stored = '"run inv\\x202ezz.exe /q"'
    for other in ("inv\u200bzz.exe", "invzz.exe", "inv zz.exe", f"inv{OVERRIDE}z.exe", "\u202f"):
        assert not any(whole_value_in(form, stored) for form in written_forms(other))
    # Only a character that is written out has it: a letter is searched as it is.
    assert not any("\\x" in form for form in written_forms("\u0416\u6587.exe"))


def test_a_printable_character_spelled_so_is_the_values_own_text() -> None:
    # The pack writes no letter by its number: a value that spells one is left as it is.
    assert pack_reads("\\u0041bc") == ()


@pytest.mark.parametrize("before", [OVERRIDE, TAG, "\x07"])
def test_an_id_behind_an_escape_is_written_out(before: str) -> None:
    said = sample_written_out(f"{before}ev_0003")
    assert said.endswith("ev\\x5f0003")


def test_an_id_whose_first_letter_ends_the_escape_is_found() -> None:
    assert ENTRY_ID_JOIN_RE.search("\\u200ev_0003")
    assert ENTRY_ID_JOIN_RE.search("\\U000e000ev_0003")


def test_reading_back_costs_in_line_with_its_length() -> None:
    assert_scales_grown(lambda n: "\\u202e\\x0a\\U000e0041" * n, 2_000, pack_reads)
