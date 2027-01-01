"""A list of texts a function builds in its frame and hands to a call is stated in its order.

Each image is laid out in memory by the test, its code written by hand. The first function is
the one called, the second the one that builds the list. What the code does not settle on every
path to the call is not stated: an entry is then not read, or there is no list. The texts
stand in a section nothing writes, and the frames are as small as a compiler makes them, so
that a list is one for certain, unless a test is about either.
"""

from __future__ import annotations

import random
import struct
from dataclasses import replace
from typing import Any

import pytest

from malspark.tools import artefact_index
from malspark.tools.pe_image import Image
from tests.linear_cost import assert_scales, peak_bytes

from .test_the_function_index_reads_counted_texts_and_tables import (
    BASE,
    CODE,
    DATA,
    GO,
    NOP,
    Emit,
    _count,
    _data_at,
    _lea,
    _load,
    _pointers,
    _raw,
    _store,
    _store_count,
)
from .test_the_function_index_reads_counted_texts_and_tables import _image as _writable_image

RAX, RCX, RDX, RBX, RSI, RDI, R8 = 0, 1, 2, 3, 6, 7, 8
# It gives back a text of its own, which is empty: xor eax, eax; xor ebx, ebx.
CALLEE = [_raw(b"\x31\xc0\x31\xdb")]
MAIN = CODE + 5
# Texts glued to one another, as a program that counts them keeps them, and where each is.
COUNTED = GO + b"\0programfirst partsecond part\x01"
PROGRAM, FIRST, SECOND = (len(GO) + 1, 7), (len(GO) + 8, 10), (len(GO) + 18, 11)
# The same, each ended by a zero.
ENDED = b"\0program\0first part\0second part\0"
E_PROGRAM, E_FIRST, E_SECOND = 1, 9, 20


def _image(*args: Any, **kwargs: Any) -> Image:
    """The image with its data in a section the program does not write."""
    image = _writable_image(*args, **kwargs)
    code, data = image.sections
    return replace(image, sections=[code, replace(data, characteristics=0x40000040)])


def _call(target: int = CODE) -> Emit:
    return lambda at: b"\xe8" + struct.pack("<i", target - at - 5)


def _slot(register: int, slot: int) -> Emit:
    """``lea r64, [rsp+slot]``."""
    rex = 0x48 | (register >> 3) << 2
    return _raw(bytes([rex, 0x8D, 0x44 | (register & 7) << 3, 0x24, slot]))


def _loaded(register: int, slot: int) -> Emit:
    """``mov r64, [rsp+slot]``."""
    rex = 0x48 | (register >> 3) << 2
    return _raw(bytes([rex, 0x8B, 0x44 | (register & 7) << 3, 0x24, slot]))


def _text(entry: int, text: tuple[int, int], length_first: bool = False) -> list[Emit]:
    """Put a counted text into the pair of slots ``entry``."""
    at, length = text
    pointer = [_lea(RDX, DATA + at), _store(RDX, 16 * entry)]
    count = [_store_count(length, 16 * entry + 8)]
    return [*count, *pointer] if length_first else [*pointer, *count]


def _hand(number: int, room: int | None = None, slot: int = 0) -> list[Emit]:
    """Hand the program's name and the list at ``slot`` to the call."""
    return [
        _lea(RAX, DATA + PROGRAM[0]),
        _count(RBX, PROGRAM[1]),
        _slot(RCX, slot),
        _count(RDI, number),
        _count(RSI, number if room is None else room),
        _call(),
    ]


CLOSE = _raw(b"\x48\x83\xec\x10")  # sub rsp, 0x10: room for one counted text at slot 0
FRAME = _raw(b"\x48\x83\xec\x38")  # sub rsp, 0x38: for two from slot 0 on
WIDE = _raw(b"\x48\x83\xec\x48")  # sub rsp, 0x48: for two pointers and a null from 0x30 on
DEEP = _raw(b"\x48\x83\xec\x58")  # sub rsp, 0x58: for five words from 0x30 on
BOTH = [*_text(0, FIRST), *_text(1, SECOND)]


def _in_file(text: str) -> dict[str, Any]:
    """How a text of a section the program may write is stated."""
    return {"text": text, "section_writable": True}


def _stated(body: list[Emit], data: bytes = COUNTED, is64: bool = True) -> list[dict[str, Any]]:
    assert _data_at([CALLEE, body]) == DATA
    return _lists_of(_image([CALLEE, body], data, is64))


def _lists_of(image: Image) -> list[dict[str, Any]]:
    answer = artefact_index.index_image(image)
    return [one for row in answer["rows"] for one in row.get("text_lists", [])]


def _items(body: list[Emit], data: bytes = COUNTED, is64: bool = True) -> list[list[Any]]:
    return [one["items"] for one in _stated(body, data, is64)]


class TestAListOfCountedTexts:
    def test_what_is_called_the_texts_before_and_the_entries_in_order(self) -> None:
        body = [FRAME, *BOTH, *_hand(2)]
        at = MAIN + sum(len(emit(0)) for emit in body) - 5
        assert _stated(body) == [
            {
                "at": hex(BASE + at),
                "callee": hex(BASE + CODE),
                "before": ["program"],
                "entries": 2,
                "items": ["first part", "second part"],
                "sources": [artefact_index.SELF],
            }
        ]

    @pytest.mark.parametrize("length_first", [False, True])
    def test_the_order_of_the_stores_is_not_the_order_of_the_list(self, length_first: bool) -> None:
        stores = [*_text(1, SECOND, length_first), *_text(0, FIRST, not length_first)]
        assert _items([FRAME, *stores, *_hand(2)]) == [["first part", "second part"]]
        assert _items([FRAME, *_hand(2)[:-1], *stores, _call()]) == [["first part", "second part"]]

    def test_the_last_store_of_a_slot_counts(self) -> None:
        assert _items([FRAME, *BOTH, *_text(0, SECOND), *_hand(2)]) == [
            ["second part", "second part"]
        ]

    def test_a_store_over_part_of_a_slot_leaves_no_list(self) -> None:
        over = _raw(b"\xc7\x44\x24\x0c\x01\x00\x00\x00")  # mov dword [rsp+0xc], 1
        assert _items([FRAME, *BOTH, over, *_hand(2)]) == []

    def test_a_store_through_an_unknown_register_leaves_no_list(self) -> None:
        assert _items([FRAME, *BOTH, _raw(b"\x49\x89\x03"), *_hand(2)]) == []  # mov [r11], rax

    @pytest.mark.parametrize(("number", "room"), [(3, 3), (1, 1), (2, 1), (0, 2)])
    def test_a_count_that_lies_is_no_list(self, number: int, room: int) -> None:
        assert _items([FRAME, *BOTH, *_hand(number, room)]) == []

    def test_an_entry_that_is_not_known_is_said_as_that(self) -> None:
        load = _raw(b"\x4e\x8b\x04\xc0\x4e\x8b\x0c\xc8")  # mov r8, [rax+r8*8]; r9 likewise
        unknown = [load, _store(R8, 0), _store(9, 8)]
        assert _items([FRAME, *unknown, *_text(1, SECOND), *_hand(2)]) == [[None, "second part"]]

    def test_a_list_with_no_text_is_none(self) -> None:
        unknown = [_store(R8, 0), _store(9, 8), _store(R8, 16), _store(9, 24)]
        assert _items([FRAME, *unknown, *_hand(2)]) == []

    def test_one_entry_is_a_list_only_beside_another_text(self) -> None:
        assert _items([CLOSE, *_text(0, FIRST), *_hand(1)]) == [["first part"]]
        assert _items([CLOSE, *_text(0, FIRST), *_hand(1)[2:]]) == []


class TestEveryPathToTheCall:
    def test_a_place_paths_meet_at_begins_anew(self) -> None:
        # je over the second text: on one path that slot was never written.
        second = _text(1, SECOND)
        size = sum(len(emit(0)) for emit in second)
        body = [FRAME, *_text(0, FIRST), _raw(bytes([0x74, size])), *second, *_hand(2)]
        assert _items(body) == []

    def test_a_branch_out_of_the_run_changes_nothing(self) -> None:
        assert _items([FRAME, *BOTH, _raw(b"\x74\x00"), *_hand(2)]) == []
        rest = _hand(2)
        size = sum(len(emit(0)) for emit in rest)
        assert _items([FRAME, *BOTH, _raw(bytes([0x74, size])), *rest, NOP]) == [
            ["first part", "second part"]
        ]

    def test_a_loop_around_the_list(self) -> None:
        turn = [*BOTH, *_hand(2)]
        size = sum(len(emit(0)) for emit in turn) + 2
        body = [FRAME, *turn, _raw(bytes([0x75, 256 - size]))]
        assert _items(body) == [["first part", "second part"]]

    def test_a_loop_into_the_middle_of_the_list(self) -> None:
        turn = [*_text(1, SECOND), *_hand(2)]
        size = sum(len(emit(0)) for emit in turn) + 2
        body = [FRAME, *_text(0, FIRST), *turn, _raw(bytes([0x75, 256 - size]))]
        assert _items(body) == []

    def test_a_jump_to_a_computed_address_says_nothing(self) -> None:
        body = [FRAME, *BOTH, *_hand(2), _raw(b"\xff\xe0")]  # jmp rax
        assert _items(body) == []


# A call that is handed the program's name and gives a text and its length.
MAKE = [_lea(RAX, DATA + PROGRAM[0]), _count(RBX, PROGRAM[1]), _call()]
# Its result saved below the list, another value between them, and put into the list's first entry.
KEEP = [_store(RAX, 8), _store(RBX, 0x10), _store(R8, 0x18)]
TAKE = [_loaded(RDX, 8), _store(RDX, 0x20), _loaded(RDX, 0x10), _store(RDX, 0x28)]
REST = [*_text(3, SECOND), *_hand(2, slot=0x20)]
MADE = {"made_by": hex(BASE + CODE), "made_from": ["program"]}


class TestAValueAnEarlierCallMade:
    def test_it_is_said_by_what_that_call_was_given(self) -> None:
        body = [FRAME, *MAKE, _store(RAX, 0), _store(RBX, 8), *_text(1, SECOND), *_hand(2)]
        assert _items(body) == [[MADE, "second part"]]

    def test_it_may_be_saved_and_loaded_again(self) -> None:
        other = [_count(RAX, 1), _call()]
        body = [WIDE, *MAKE, *KEEP, *other, *TAKE, *REST]
        assert _items(body) == [[MADE, "second part"]]

    def test_a_slot_stored_at_two_places_is_not_known(self) -> None:
        other = [_count(RAX, 1), _call()]
        body = [WIDE, *MAKE, *KEEP, *other, *KEEP, *other, *TAKE, *REST]
        assert _items(body) == [[None, "second part"]]

    def test_a_slot_not_stored_on_every_path_is_not_known(self) -> None:
        size = sum(len(emit(0)) for emit in KEEP)
        body = [WIDE, *MAKE, _raw(bytes([0x74, size])), *KEEP]
        assert _items([*body, *TAKE, *REST]) == [[None, "second part"]]

    def test_a_slot_whose_address_is_handed_on_is_not_known(self) -> None:
        handed = [_slot(RAX, 8), _call()]
        body = [DEEP, *MAKE, *KEEP, *handed, *TAKE, *REST]
        assert _items(body) == [[None, "second part"]]

    def test_a_slot_above_one_whose_address_is_handed_on_is_not_known(self) -> None:
        """What is handed the address of a slot may write what stands above it."""
        handed = [_slot(RAX, 0x40), _call()]
        body = [DEEP, *MAKE, *KEEP, *handed, *TAKE, *REST]
        assert _items(body) == [[MADE, "second part"]]
        keep, take = (
            [_store(RAX, 0x48), _store(RBX, 0x50)],
            [_loaded(RDX, 0x48), _loaded(RBX, 0x50)],
        )
        body = [DEEP, *MAKE, *keep, *handed, *take, _store(RDX, 0x20), _store(RBX, 0x28), *REST]
        assert _items(body) == [[None, "second part"]]

    def test_a_result_made_from_a_result(self) -> None:
        again = [*MAKE, *KEEP, _loaded(RBX, 0x10), _loaded(RAX, 8), _call()]
        body = [WIDE, *again, _store(RAX, 0x20), _store(RBX, 0x28), *REST]
        assert _items(body) == [[{**MADE, "made_from": [MADE]}, "second part"]]

    def test_a_register_the_code_did_not_set_for_the_call_is_not_said_as_given(self) -> None:
        body = [WIDE, *MAKE, _call(), _store(RAX, 0x20), _store(RBX, 0x28), *REST]
        assert _items(body) == [[{"made_by": MADE["made_by"]}, "second part"]]


class TestACallBetweenTheStores:
    def test_one_handed_no_address_of_the_frame_writes_no_entry(self) -> None:
        between = [_count(RAX, 1), _call()]
        body = [WIDE, *_text(1, FIRST), *between, *_text(2, SECOND), *_hand(2, slot=0x10)]
        assert _items(body) == [["first part", "second part"]]

    def test_one_handed_an_address_may_have_written_them(self) -> None:
        between = [_slot(RAX, 0), _call()]
        body = [FRAME, *_text(0, FIRST), *between, *_text(1, SECOND), *_hand(2)]
        assert _items(body) == []

    def test_an_address_kept_in_memory_may_have_led_to_them(self) -> None:
        between = [_slot(RAX, 0), _store(RAX, 0x28), _count(RAX, 1), _call()]
        body = [FRAME, *_text(0, FIRST), *between, *_text(1, SECOND), *_hand(2)]
        assert _items(body) == []

    def test_in_other_code_any_call_may(self) -> None:
        def body(between: list[Emit]) -> list[Emit]:
            return [
                WIDE,
                *(_lea(RAX, DATA + E_FIRST), _store(RAX, 0x30), *between),
                *(_lea(RAX, DATA + E_SECOND), _store(RAX, 0x38)),
                *(_slot(RCX, 0x30), _count(RDX, 2), _call()),
            ]

        assert _items(body([]), ENDED) == [["first part", "second part"]]
        assert _items(body([_call()]), ENDED) == []


class TestSixteenBytesAtOnce:
    """A pointer and its length copied together from the data."""

    BODY = [
        FRAME,
        lambda at: b"\x0f\x10\x05" + struct.pack("<i", DATA + len(COUNTED) - at - 7),
        _raw(b"\x0f\x11\x04\x24"),  # movups [rsp], xmm0
        *_text(1, SECOND),
        *_hand(2),
    ]
    HEADER = COUNTED + _pointers(DATA + FIRST[0], FIRST[1])

    def test_from_data_nothing_writes(self) -> None:
        image = _image([CALLEE, self.BODY], self.HEADER)
        constant = replace(image.sections[1], characteristics=0x40000040)
        image = replace(image, sections=[image.sections[0], constant])
        assert [one["items"] for one in _lists_of(image)] == [["first part", "second part"]]

    def test_from_data_the_program_may_write(self) -> None:
        (one,) = _lists_of(_writable_image([CALLEE, self.BODY], self.HEADER))
        assert one["items"] == [None, _in_file("second part")]


class TestTextsATerminatorEnds:
    @staticmethod
    def _body(*last: Emit) -> list[Emit]:
        return [
            WIDE,
            *(_lea(RAX, DATA + E_FIRST), _store(RAX, 0x30)),
            *(_lea(RAX, DATA + E_SECOND), _store(RAX, 0x38)),
            *last,
        ]

    def test_ended_by_a_null(self) -> None:
        body = self._body(_store_count(0, 0x40), _slot(RCX, 0x30), _call())
        assert _items(body, ENDED) == [["first part", "second part"]]
        assert _items(self._body(_slot(RCX, 0x30), _call()), ENDED) == []

    def test_the_text_before_the_list(self) -> None:
        program = _lea(RCX, DATA + E_PROGRAM)
        body = self._body(_store_count(0, 0x40), _slot(RDX, 0x30), program, _call())
        (one,) = _stated(body, ENDED)
        assert (one["before"], one["items"]) == (["program"], ["first part", "second part"])

    def test_a_number_that_is_no_address_is_no_entry(self) -> None:
        body = self._body(_store_count(7, 0x38), _store_count(0, 0x40), _slot(RCX, 0x30), _call())
        assert _items(body, ENDED) == []

    @pytest.mark.parametrize("closed", [True, False])
    def test_the_words_pushed_on_x86(self, closed: bool) -> None:
        base = 0x400000

        def push(value: int) -> Emit:
            return _raw(b"\x68" + struct.pack("<I", value))

        body = [
            *([push(0)] if closed else []),
            *(push(base + DATA + E_SECOND), push(base + DATA + E_FIRST)),
            _raw(b"\x8d\x04\x24"),  # lea eax, [esp]
            *([] if closed else [_raw(b"\x6a\x02")]),
            *(_raw(b"\x50"), push(base + DATA + E_PROGRAM), _call()),
            _raw(b"\x83\xc4\x0c"),  # add esp, 0xc: the call's arguments are taken off
        ]
        (one,) = _stated(body, ENDED, is64=False)
        assert (one["before"], one["items"]) == (["program"], ["first part", "second part"])


def _wide(*texts: str) -> tuple[bytes, list[int]]:
    """Texts in UTF-16LE one behind the other, and where each is."""
    data, places = b"\0\0", []
    for text in texts:
        places.append(len(data))
        data += text.encode("utf-16-le") + b"\0\0"
    return data, places


def _pointers_at(places: list[int], slot: int = 0x30) -> list[Emit]:
    """Store the addresses ``places`` of the data into slots in a row, and a null behind them."""
    out: list[Emit] = []
    for n, place in enumerate(places):
        out += [_lea(RAX, DATA + place), _store(RAX, slot + 8 * n)]
    return [*out, _store_count(0, slot + 8 * len(places))]


class TestAShortTextInUtf16:
    """One letter and a zero is also how a text in UTF-16LE begins."""

    def test_the_texts_beside_it_say_how_wide_a_character_is(self) -> None:
        data, places = _wide("cmd", "/c", "schtasks")
        body = [DEEP, *_pointers_at(places), _slot(RCX, 0x30), _call()]
        assert _items(body, data) == [["cmd", "/c", "schtasks"]]

    def test_the_text_before_the_list(self) -> None:
        data, (program, *places) = _wide("sc", "stop", "/quiet")
        body = [WIDE, *_pointers_at(places), _lea(RCX, DATA + program), _slot(RDX, 0x30), _call()]
        (one,) = _stated(body, data)
        assert (one["before"], one["items"]) == (["sc"], ["stop", "/quiet"])

    def test_texts_of_one_letter_in_a_row(self) -> None:
        data = b"\0y\0n\0longer\0"
        body = [DEEP, *_pointers_at([1, 3, 5]), _slot(RCX, 0x30), _call()]
        assert _items(body, data) == [["y", "n", "longer"]]

    @pytest.mark.parametrize("last", ["\u0444\u0430\u0439\u043b", "b"])
    def test_one_that_may_be_either_is_not_read(self, last: str) -> None:
        data, places = _wide("a" + last, "second part")
        alone = [WIDE, *_pointers_at(places[:1]), _lea(RCX, DATA + places[1])]
        assert _items([*alone, _slot(RDX, 0x30), _call()], data) == []
        both = [WIDE, *_pointers_at(places), _slot(RCX, 0x30), _call()]
        first = "ab" if last == "b" else None
        assert _items(both, data) == [[first, "second part"]]


# Two slots of a value the code took from somewhere, as a pointer and a length.
def _unknown(entry: int) -> list[Emit]:
    return [_store(R8, 16 * entry), _store(9, 16 * entry + 8)]


class TestARowOfStructures:
    """``{name, value}`` twice is four pointers, of which a count of two covers half."""

    ROWS = {
        "the second name not read": [*BOTH, *_unknown(2), *_text(3, FIRST), *_hand(2)],
        "every text read": [*BOTH, *_text(2, FIRST), *_text(3, FIRST), *_hand(2)],
        "one row": [*_text(0, FIRST), *_unknown(1), *_hand(1)],
    }

    @pytest.mark.parametrize("name", list(ROWS))
    def test_is_no_list_and_is_counted(self, name: str) -> None:
        answer = artefact_index.index_image(_image([CALLEE, [WIDE, *self.ROWS[name]]], COUNTED))
        assert [row["text_lists"] for row in answer["rows"] if "text_lists" in row] == []
        assert answer[artefact_index.LISTS_UNSURE] == 1
        assert "; 1 possible list of texts is not stated" in artefact_index.head_text(answer, 1)

    def test_one_whose_value_was_stored_before_a_branch(self) -> None:
        body = [FRAME, *_unknown(1), _raw(b"\x74\x00"), *_text(0, FIRST), *_hand(1)]
        assert _items(body) == []

    def test_one_another_call_was_handed_to_fill(self) -> None:
        body = [FRAME, _slot(RAX, 0), _call(), *_text(0, FIRST), *_hand(1)]
        assert _items(body) == []

    def test_one_of_pointers(self) -> None:
        body = [DEEP, *_pointers_at([E_FIRST, E_SECOND, E_PROGRAM, E_PROGRAM])]
        assert _items([*body, _slot(RCX, 0x30), _count(RDX, 2), _call()], ENDED) == []

    def test_one_a_null_stands_in(self) -> None:
        behind = [_lea(RAX, DATA + E_PROGRAM), _store(RAX, 0x48)]
        body = [DEEP, *_pointers_at([E_FIRST, E_SECOND]), *behind, _slot(RCX, 0x30), _call()]
        assert _items(body, ENDED) == []

    def test_a_name_and_a_number_that_is_no_length(self) -> None:
        pair = [_lea(RAX, DATA + E_FIRST), _store(RAX, 0x30), _store_count(7, 0x38)]
        other = [_lea(RAX, DATA + E_SECOND), _store(RAX, 0x40), _store_count(11, 0x48)]
        body = [DEEP, *pair, *other, _slot(RCX, 0x30), _count(RDX, 2), _call()]
        assert _items(body, ENDED) == []

    def test_a_list_with_something_behind_it_is_kept_where_the_callee_takes_lists(self) -> None:
        """Another function, whose frame has no room for rows, hands the same callee a list."""
        going_on = [WIDE, *BOTH, *_text(2, FIRST), *_hand(2)]
        ends = [FRAME, *_text(0, SECOND), *_text(1, FIRST), *_hand(2)]
        both = _lists_of(_image([CALLEE, going_on, ends], COUNTED))
        assert [one["items"] for one in both] == [
            ["first part", "second part"],
            ["second part", "first part"],
        ]
        # Another callee says nothing of this one's argument.
        other = [*ends[:-1], _call(MAIN)]
        (one,) = _lists_of(_image([CALLEE, going_on, other], COUNTED))
        assert one["items"] == ["second part", "first part"]

    def test_long_lists_of_two_lengths_do_not_show_what_a_callee_takes(self) -> None:
        """Arrays of rows have any number of them: what shows it is the room of the frame."""

        def body(number: int, room: int) -> list[Emit]:
            texts = [emit for n in range(number) for emit in _text(n, FIRST)]
            before = [*_unknown(number), _raw(b"\x74\x00")]
            frame = _raw(b"\x48\x81\xec" + struct.pack("<I", room))
            return [frame, *before, *texts, *_hand(number)]

        # Room for as many rows of two texts.
        assert _lists_of(_image([CALLEE, body(3, 0x60), body(3, 0x60)], COUNTED)) == []
        assert _lists_of(_image([CALLEE, body(3, 0x60), body(4, 0x80)], COUNTED)) == []
        # Room for the list and what the slot behind it held.
        both = _lists_of(_image([CALLEE, body(3, 0x48), body(4, 0x58)], COUNTED))
        assert [one["entries"] for one in both] == [3, 4]


def test_the_members_of_an_object_are_no_list() -> None:
    """An address of the image at which no text starts, as a thrown exception begins with."""
    data = ENDED + b"\0\0\x90\x12\0\0"
    body = [WIDE, *_pointers_at([len(ENDED) + 2, E_FIRST]), _slot(RCX, 0x30), _call()]
    assert _items(body, data) == []


class TestAddressesOfTheFrameThatLeaveIt:
    @staticmethod
    def _nested(between: list[Emit]) -> list[Emit]:
        """x86: a text kept in a slot, ``between``, and a list that takes it from there."""

        def put(slot: int, value: int) -> Emit:
            return _raw(b"\xc7\x45" + struct.pack("<bI", slot, value))

        return [
            _raw(b"\x55\x8b\xec\x83\xec\x20"),  # push ebp; mov ebp, esp; sub esp, 0x20
            put(-0x20, 0x400000 + DATA + E_FIRST),
            *between,
            _raw(b"\x8b\x45\xe0\x89\x45\xf0"),  # mov eax, [ebp-0x20]; mov [ebp-0x10], eax
            *(put(-0x0C, 0x400000 + DATA + E_SECOND), put(-0x08, 0)),
            *(_raw(b"\x8d\x45\xf0\x50"), _call(), _raw(b"\x83\xc4\x04")),
        ]

    @pytest.mark.parametrize("handed", [b"\x55", b"\x8b\xc5\x50", b"\x8d\x45\x00\x50"])
    def test_a_function_handed_the_frame_pointer_may_write_every_slot(self, handed: bytes) -> None:
        assert _items(self._nested([]), ENDED, False) == [["first part", "second part"]]
        nested = [_raw(handed), _call(), _raw(b"\x59")]
        assert _items(self._nested(nested), ENDED, False) == [[None, "second part"]]

    @pytest.mark.parametrize(
        "keep",
        [
            _raw(b"\x49\x89\x0b"),  # mov [r11], rcx
            lambda at: b"\x48\x89\x0d" + struct.pack("<i", DATA + 0x10 - at - 7),
            _raw(b"\x49\x87\x0b"),  # xchg [r11], rcx
            _raw(b"\x66\x48\x0f\x6e\xc1\x66\x41\x0f\xd6\x03"),  # by way of xmm0
        ],
        ids=["through a register", "in the data", "exchanged", "from a vector register"],
    )
    def test_one_kept_outside_the_frame_may_have_led_to_an_entry(self, keep: Emit) -> None:
        body = [FRAME, _slot(RCX, 0), keep, _count(RCX, 1), *_text(0, FIRST)]
        assert _items([*body, _count(RAX, 1), _call(), *_text(1, SECOND), *_hand(2)]) == []


class TestWhatACallWasGivenAndIsNotRead:
    def _made(self, *given: Emit) -> Any:
        body = [FRAME, *given, _call(), _store(RAX, 0), _store(RBX, 8), *_text(1, SECOND)]
        ((made, second),) = _items([*body, *_hand(2)])
        assert second == "second part"
        assert made.pop("made_by") == hex(BASE + CODE)
        return made

    FIRST_HERE = [_lea(RAX, DATA + FIRST[0]), _count(RBX, FIRST[1])]

    def test_an_argument_between_two_texts(self) -> None:
        last = [_lea(RSI, DATA + PROGRAM[0]), _count(R8, PROGRAM[1])]
        assert self._made(*self.FIRST_HERE, *last) == {"made_from": ["first part", None, "program"]}

    def test_an_argument_behind_the_last_text(self) -> None:
        load = [_raw(b"\x49\x8b\x0c\xcb"), _raw(b"\x49\x8b\x3c\xfb")]  # by an index from r11
        assert self._made(*self.FIRST_HERE, *load) == {"made_from": ["first part", None]}

    def test_a_number_is_read_and_no_text(self) -> None:
        assert self._made(*self.FIRST_HERE, _count(RCX, 5)) == {"made_from": ["first part"]}

    def test_an_argument_before_the_list(self) -> None:
        hand = [_loaded(RAX, 0x70), _loaded(RBX, 0x68), *_hand(2)[2:]]
        (one,) = _stated([FRAME, *BOTH, *hand])
        assert (one["before"], one["items"]) == ([None], ["first part", "second part"])


@pytest.mark.parametrize("number", [3, 4, 5, 40])
def test_a_number_beside_a_list_that_ends_before_it(number: int) -> None:
    body = [WIDE, *_pointers_at([E_FIRST, E_SECOND]), _slot(RCX, 0x30)]
    assert _items([*body, _count(RDX, number), _call()], ENDED) == []
    assert _items([*body, _call()], ENDED) == [["first part", "second part"]]


class TestWhatIsNoArgumentOfTheCall:
    def test_a_register_used_to_store_an_entry(self) -> None:
        """Its place before the list may be a number with a fraction, in another register."""
        stores = [_lea(RDX, DATA + E_FIRST), _store(RDX, 0x30), *_pointers_at([E_SECOND], 0x38)]
        (one,) = _stated([WIDE, *stores, _slot(R8, 0x30), _call()], ENDED)
        assert (one["before"], one["items"]) == ([None], ["first part", "second part"])

    @pytest.mark.parametrize(("taken", "stated"), [(4, 0), (8, 1)])
    def test_a_word_pushed_for_a_later_call(self, taken: int, stated: int) -> None:
        def push(value: int) -> Emit:
            return _raw(b"\x68" + struct.pack("<I", value))

        texts = [push(0), push(0x400000 + DATA + E_SECOND), push(0x400000 + DATA + E_FIRST)]
        call = [_raw(b"\x8d\x04\x24\x50\x6a\x05"), _call(), _raw(bytes([0x83, 0xC4, taken]))]
        assert len(_items([*texts, *call], ENDED, is64=False)) == stated

    def test_a_call_at_the_very_end_of_its_section(self) -> None:
        def push(value: int) -> Emit:
            return _raw(b"\x68" + struct.pack("<I", value))

        base = 0x400000 + 0x2000
        texts = [push(0), push(base + E_SECOND), push(base + E_FIRST), _raw(b"\x8d\x04\x24\x50")]
        image = _image([CALLEE, [*texts, _call()]], ENDED, is64=False)
        code, data = image.sections
        size = image.function_ends[-1] - 1 - code.rva
        cut = replace(code, virtual_size=size, raw_size=size)
        image = replace(image, sections=[cut, data], function_ends=[MAIN, code.rva + size])
        answer = artefact_index.index_image(image)
        assert not any("text_lists" in row for row in answer["rows"])
        assert answer[artefact_index.LISTS_UNSURE] == 1

    def test_a_slot_of_the_function_s_own(self) -> None:
        """Where a fifth argument would stand, and the function loads it again."""
        registers = [_count(RCX, 1), _count(RDX, 2), _count(R8, 3), _count(9, 4)]
        body = [WIDE, *_pointers_at([E_FIRST, E_SECOND]), _slot(RAX, 0x30), _store(RAX, 0x20)]
        body += [*registers, _call()]
        assert _items(body, ENDED) == [["first part", "second part"]]
        assert _items([*body, _loaded(RAX, 0x20)], ENDED) == []


def test_a_store_no_operand_names_leaves_no_list() -> None:
    store = _raw(b"\x66\x0f\xf7\xc1")  # maskmovdqu [rdi], xmm0, xmm1
    assert _items([FRAME, *BOTH, _slot(RDI, 0), store, *_hand(2)]) == []


@pytest.mark.parametrize(
    "over",
    [
        lambda at: b"\xc6\x05" + struct.pack("<iB", DATA + E_FIRST + 3 - at - 7, 0x58),
        lambda at: b"\x48\x8d\x05" + struct.pack("<i", DATA + E_FIRST - at - 7) + b"\xc6\x00\x58",
    ],
    ids=["at its address", "through a register"],
)
def test_a_text_the_function_writes_over_is_not_read(over: Emit) -> None:
    body = [WIDE, over, *_pointers_at([E_FIRST, E_SECOND]), _slot(RCX, 0x30), _call()]
    assert _items(body, ENDED) == [[None, "second part"]]
    (one,) = _lists_of(_writable_image([CALLEE, body], ENDED))
    assert one["items"] == [None, _in_file("second part")]


class TestHowItIsStated:
    def test_a_function_whose_code_stands_in_two_ranges(self) -> None:
        """The value is saved in one range and the list built in the other."""
        # The jump leads over the return of the first range and the callee's double.
        over = _raw(b"\xe9" + struct.pack("<i", 6))
        saved = [_lea(RAX, DATA + E_FIRST), _store(RAX, 0x28), _store(R8, 0x30)]
        head = [DEEP, *saved, _call(), over]
        tail = [
            *(_loaded(RDX, 0x28), _store(RDX, 0x38)),
            *(_lea(RAX, DATA + E_SECOND), _store(RAX, 0x40), _store_count(0, 0x48)),
            *(_slot(RCX, 0x38), _call()),
        ]
        image = _image([CALLEE, head, CALLEE, tail], ENDED)
        owners = [CODE, MAIN, image.function_starts[2], MAIN]
        (one,) = _lists_of(replace(image, function_owners=owners))
        assert one["items"] == ["first part", "second part"]

    def test_the_row_s_line_counts_them_and_the_answer_for_an_address_gives_them(self) -> None:
        answer = artefact_index.index_image(_image([CALLEE, [FRAME, *BOTH, *_hand(2)]], COUNTED))
        (row,) = (row for row in answer["rows"] if "text_lists" in row)
        assert "; hands 1 list of texts to a call (ev_1)" in artefact_index.row_line(row, "ev_1")
        row["text_lists"] *= 2
        assert "; hands 2 lists of texts to calls (ev_1)" in artefact_index.row_line(row, "ev_1")
        assert "text_lists" in artefact_index._TEXT_KEYS

    def test_a_list_is_no_artefact(self) -> None:
        image = _image([CALLEE, [FRAME, *BOTH, *_hand(2)]], COUNTED)
        (row,) = (row for row in artefact_index.index_image(image)["rows"] if "text_lists" in row)
        assert row["direct"] == len(row["plain_strings"])

    def test_a_list_past_the_bound_says_how_many_it_holds(self) -> None:
        number = artefact_index.TABLE_TEXTS_KEPT + 3
        room = _raw(b"\x48\x81\xec" + struct.pack("<I", 16 * number + 8))
        body = [room, _lea(RDX, 0x10000 + FIRST[0])]
        for n in range(number):
            body.append(_raw(b"\x48\x89\x94\x24" + struct.pack("<I", 16 * n)))
            body.append(_raw(b"\x48\xc7\x84\x24" + struct.pack("<II", 16 * n + 8, FIRST[1])))
        body += _hand(number)
        image = _image([CALLEE, body], COUNTED)
        moved = image.sections[1].rva
        body[1] = _lea(RDX, moved + FIRST[0])
        (one,) = _lists_of(_image([CALLEE, body], COUNTED + bytes(0x4000)))
        assert (one["entries"], len(one["items"]), one["items_left_out"]) == (number, 512, 3)

    def test_no_code_makes_the_reading_fail(self) -> None:
        source = random.Random(5)
        parts = [emit(MAIN) for emit in [*BOTH, *_hand(2), *TAKE, *KEEP]]
        for _ in range(60):
            code = b"".join(
                source.choice(parts) if source.random() < 0.8 else source.randbytes(3)
                for _ in range(80)
            )
            _lists_of(_image([CALLEE, [FRAME, _raw(code)]], COUNTED))


class TestTheCostStaysLinear:
    @staticmethod
    def _hold(size: int, body: Any) -> None:
        assert_scales(
            lambda n: _image([CALLEE, [FRAME, *body(n)]], COUNTED), size, artefact_index.index_image
        )

    def test_many_calls(self) -> None:
        self._hold(300, lambda n: [*BOTH, *_hand(2)] * n)

    def test_many_stores_of_one_slot(self) -> None:
        self._hold(1500, lambda n: [*BOTH * n, *_hand(2)])

    def test_long_lists_that_overlap(self) -> None:
        """Every end of one list is handed on; the first call that takes it is told its texts."""

        def build(size: int) -> Image:
            def body(data: int) -> list[Emit]:
                frame = _raw(b"\x48\x81\xec" + struct.pack("<I", 8 * size + 8))
                out = [frame, _lea(RDX, data + E_FIRST)]
                for n in range(size):
                    out.append(_raw(b"\x48\x89\x94\x24" + struct.pack("<I", 8 * n)))
                for n in range(size):
                    out.append(_raw(b"\x48\x8d\x8c\x24" + struct.pack("<I", 8 * n)))
                    out += [_count(RDX, size - n), _call()]
                return out

            return _image([CALLEE, body(_data_at([CALLEE, body(0)]))], ENDED)

        assert [one["entries"] for one in _lists_of(build(300))] == [300]
        assert_scales(build, 300, artefact_index.index_image)

    def test_results_of_results(self) -> None:
        self._hold(
            300, lambda n: [*MAKE, *KEEP, _loaded(RBX, 8), _loaded(RAX, 0), _call()] * n + REST
        )

    def test_one_function_of_much_code(self) -> None:
        """Its lists are read and stated: the data stands behind all of the code."""

        def build(size: int) -> Image:
            def body(data: int) -> list[Emit]:
                turn = [_lea(RDX, data + FIRST[0]), _store(RDX, 0), _store_count(10, 8)]
                turn += [_lea(RAX, data + PROGRAM[0]), _count(RBX, 7), _slot(RCX, 0)]
                turn += [_count(RDI, 1), _count(RSI, 1), _call(), _raw(b"\x74\x00")]
                return [CLOSE, *turn * size]

            return _image([CALLEE, body(_data_at([CALLEE, body(0)]))], COUNTED)

        assert len(_lists_of(build(300))) == 300
        assert_scales(build, 300, artefact_index.index_image)
        assert peak_bytes(lambda: artefact_index.index_image(build(1000))) < 25_000_000

    def test_functions_that_overlap(self) -> None:
        def build(size: int) -> Image:
            image = _image([CALLEE, [FRAME, *[*BOTH, *_hand(2)] * size]], COUNTED)
            turn = sum(len(emit(0)) for emit in [*BOTH, *_hand(2)])
            starts = [MAIN + 4 + turn * n for n in range(size)]
            end = image.function_ends[-1]
            return replace(
                image,
                function_starts=[CODE, MAIN, *starts[1:]],
                function_ends=[MAIN, *[end] * size],
                function_owners=[CODE, MAIN, *starts[1:]],
            )

        assert_scales(build, 200, artefact_index.index_image)

    def test_sections_that_lie(self) -> None:
        image = _image([CALLEE, [FRAME, *BOTH, *_hand(2)]], COUNTED)
        code, data = image.sections
        for sections in (
            [code, replace(data, virtual_size=1 << 31, raw_size=1 << 31)],
            [code, replace(data, raw_offset=code.raw_offset, raw_size=1 << 30)],
            [code, replace(data, raw_offset=1 << 31)],
            [code, code, data, replace(data, rva=code.rva)],
            [code, *[replace(data, name=str(n)) for n in range(200)]],
        ):
            # The parser holds a section to the bytes the file has.
            size = len(image.data)
            held = [
                replace(s, raw_size=max(0, min(s.raw_size, size - s.raw_offset))) for s in sections
            ]
            assert len(_lists_of(replace(image, sections=held))) <= 1

    def test_many_places_paths_meet_at(self) -> None:
        self._hold(600, lambda n: [*BOTH, _raw(b"\x74\x00"), *_hand(2)] * n)


def test_the_slot_of_a_load_is_read_from_constant_data_only() -> None:
    """``mov r64, [rip+disp32]`` of a pointer that nothing writes is the text it points to."""
    body = [
        *(FRAME, _load(RDX, DATA + len(COUNTED)), _store(RDX, 0), _store_count(FIRST[1], 8)),
        *(*_text(1, SECOND), *_hand(2)),
    ]
    image = _writable_image([CALLEE, body], COUNTED + _pointers(DATA + FIRST[0]))
    assert [one["items"] for one in _lists_of(image)] == [[None, _in_file("second part")]]
    constant = replace(image.sections[1], characteristics=0x40000040)
    image = replace(image, sections=[image.sections[0], constant])
    assert [one["items"] for one in _lists_of(image)] == [["first part", "second part"]]
