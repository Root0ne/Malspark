"""A list of texts a function builds in its frame and hands to a call is stated in its order.

Each image is laid out in memory by the test, its code written by hand. The first function is
the one called, the second the one that builds the list. What the code does not settle on every
path to the call is not stated: an entry is then not read, or there is no list.
"""

from __future__ import annotations

import random
import struct
from dataclasses import replace
from typing import Any

import pytest

from malspark.tools import artefact_index
from malspark.tools.pe_image import Image
from tests.linear_cost import assert_scales

from .test_the_function_index_reads_counted_texts_and_tables import (
    BASE,
    CODE,
    DATA,
    GO,
    NOP,
    Emit,
    _count,
    _data_at,
    _image,
    _lea,
    _load,
    _pointers,
    _raw,
    _store,
    _store_count,
)

RAX, RCX, RDX, RBX, RSI, RDI, R8 = 0, 1, 2, 3, 6, 7, 8
CALLEE = [NOP]
MAIN = CODE + 2
# Texts glued to one another, as a program that counts them keeps them, and where each is.
COUNTED = GO + b"\0programfirst partsecond part\x01"
PROGRAM, FIRST, SECOND = (len(GO) + 1, 7), (len(GO) + 8, 10), (len(GO) + 18, 11)
# The same, each ended by a zero.
ENDED = b"\0program\0first part\0second part\0"
E_PROGRAM, E_FIRST, E_SECOND = 1, 9, 20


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


FRAME = _raw(b"\x48\x83\xec\x78")  # sub rsp, 0x78
BOTH = [*_text(0, FIRST), *_text(1, SECOND)]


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
        unknown = [_store(R8, 0), _store(9, 8)]
        assert _items([FRAME, *unknown, *_text(1, SECOND), *_hand(2)]) == [[None, "second part"]]

    def test_a_list_with_no_text_is_none(self) -> None:
        unknown = [_store(R8, 0), _store(9, 8), _store(R8, 16), _store(9, 24)]
        assert _items([FRAME, *unknown, *_hand(2)]) == []

    def test_one_entry_is_a_list_only_beside_another_text(self) -> None:
        assert _items([FRAME, *_text(0, FIRST), *_hand(1)]) == [["first part"]]
        assert _items([FRAME, *_text(0, FIRST), *_hand(1)[2:]]) == []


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
# Its result saved below the list, and put into the list's first entry.
KEEP = [_store(RAX, 0), _store(RBX, 8)]
TAKE = [_loaded(RDX, 0), _store(RDX, 0x10), _loaded(RDX, 8), _store(RDX, 0x18)]
REST = [*_text(2, SECOND), *_hand(2, slot=0x10)]
MADE = {"made_from": ["program"]}


class TestAValueAnEarlierCallMade:
    def test_it_is_said_by_what_that_call_was_given(self) -> None:
        body = [FRAME, *MAKE, _store(RAX, 0), _store(RBX, 8), *_text(1, SECOND), *_hand(2)]
        assert _items(body) == [[MADE, "second part"]]

    def test_it_may_be_saved_and_loaded_again(self) -> None:
        other = [_count(RAX, 1), _call()]
        body = [FRAME, *MAKE, *KEEP, *other, *TAKE, *REST]
        assert _items(body) == [[MADE, "second part"]]

    def test_a_slot_stored_at_two_places_is_not_known(self) -> None:
        other = [_count(RAX, 1), _call()]
        body = [FRAME, *MAKE, *KEEP, *other, *KEEP, *other, *TAKE, *REST]
        assert _items(body) == [[None, "second part"]]

    def test_a_slot_not_stored_on_every_path_is_not_known(self) -> None:
        size = sum(len(emit(0)) for emit in KEEP)
        body = [FRAME, *MAKE, _raw(bytes([0x74, size])), *KEEP]
        assert _items([*body, *TAKE, *REST]) == [[None, "second part"]]

    def test_a_slot_whose_address_is_handed_on_is_not_known(self) -> None:
        handed = [_slot(RAX, 0), _call()]
        body = [FRAME, *MAKE, *KEEP, *handed, *TAKE, *REST]
        assert _items(body) == [[None, "second part"]]

    def test_a_slot_above_one_whose_address_is_handed_on_is_not_known(self) -> None:
        """What is handed the address of a slot may write what stands above it."""
        handed = [_slot(RAX, 0x40), _call()]
        body = [FRAME, *MAKE, *KEEP, *handed, *TAKE, *REST]
        assert _items(body) == [[MADE, "second part"]]
        keep, take = (
            [_store(RAX, 0x50), _store(RBX, 0x58)],
            [_loaded(RDX, 0x50), _loaded(RBX, 0x58)],
        )
        body = [FRAME, *MAKE, *keep, *handed, *take, _store(RDX, 0x10), _store(RBX, 0x18), *REST]
        assert _items(body) == [[None, "second part"]]

    def test_a_result_made_from_a_result(self) -> None:
        again = [*MAKE, *KEEP, _loaded(RBX, 8), _loaded(RAX, 0), _call()]
        body = [FRAME, *again, _store(RAX, 0x10), _store(RBX, 0x18), *REST]
        assert _items(body) == [[{"made_from": [MADE]}, "second part"]]

    def test_a_register_the_code_did_not_set_for_the_call_is_not_said_as_given(self) -> None:
        body = [FRAME, *MAKE, _call(), _store(RAX, 0x10), _store(RBX, 0x18), *REST]
        assert _items(body) == [[None, "second part"]]


class TestACallBetweenTheStores:
    def test_one_handed_no_address_of_the_frame_writes_no_entry(self) -> None:
        between = [_count(RAX, 1), _call()]
        body = [FRAME, *_text(0, FIRST), *between, *_text(1, SECOND), *_hand(2)]
        assert _items(body) == [["first part", "second part"]]

    def test_one_handed_an_address_may_have_written_them(self) -> None:
        between = [_slot(RAX, 0), _call()]
        body = [FRAME, *_text(0, FIRST), *between, *_text(1, SECOND), *_hand(2)]
        assert _items(body) == []

    def test_an_address_kept_in_memory_may_have_led_to_them(self) -> None:
        between = [_slot(RAX, 0), _store(RAX, 0x60), _count(RAX, 1), _call()]
        body = [FRAME, *_text(0, FIRST), *between, *_text(1, SECOND), *_hand(2)]
        assert _items(body) == []

    def test_in_other_code_any_call_may(self) -> None:
        def body(between: list[Emit]) -> list[Emit]:
            return [
                FRAME,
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
        assert _items(self.BODY, self.HEADER) == [[None, "second part"]]


class TestTextsATerminatorEnds:
    @staticmethod
    def _body(*last: Emit) -> list[Emit]:
        return [
            FRAME,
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
        ]
        (one,) = _stated(body, ENDED, is64=False)
        assert (one["before"], one["items"]) == (["program"], ["first part", "second part"])


class TestHowItIsStated:
    def test_a_function_whose_code_stands_in_two_ranges(self) -> None:
        """The value is saved in one range and the list built in the other."""
        # The jump leads over the return of the first range and the callee's double.
        over = _raw(b"\xe9" + struct.pack("<i", 3))
        head = [FRAME, _lea(RAX, DATA + E_FIRST), _store(RAX, 0x20), _call(), over]
        tail = [
            *(_loaded(RDX, 0x20), _store(RDX, 0x30)),
            *(_lea(RAX, DATA + E_SECOND), _store(RAX, 0x38), _store_count(0, 0x40)),
            *(_slot(RCX, 0x30), _call()),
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
        body = [_raw(b"\x48\x81\xec\x00\x80\x00\x00"), _lea(RDX, 0x10000 + FIRST[0])]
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
        def body(size: int) -> list[Emit]:
            out = [_lea(RDX, 0)]
            for n in range(size):
                out.append(_raw(b"\x48\x89\x94\x24" + struct.pack("<I", 8 * n)))
            for n in range(size):
                out += [_raw(b"\x48\x8d\x8c\x24" + struct.pack("<I", 8 * n)), _count(RDX, size)]
                out.append(_call())
            return out

        self._hold(300, body)

    def test_results_of_results(self) -> None:
        self._hold(
            300, lambda n: [*MAKE, *KEEP, _loaded(RBX, 8), _loaded(RAX, 0), _call()] * n + REST
        )

    def test_many_places_paths_meet_at(self) -> None:
        self._hold(600, lambda n: [*BOTH, _raw(b"\x74\x00"), *_hand(2)] * n)


def test_the_slot_of_a_load_is_read_from_constant_data_only() -> None:
    """``mov r64, [rip+disp32]`` of a pointer that nothing writes is the text it points to."""
    body = [
        *(FRAME, _load(RDX, DATA + len(COUNTED)), _store(RDX, 0), _store_count(FIRST[1], 8)),
        *(*_text(1, SECOND), *_hand(2)),
    ]
    image = _image([CALLEE, body], COUNTED + _pointers(DATA + FIRST[0]))
    assert [one["items"] for one in _lists_of(image)] == [[None, "second part"]]
    constant = replace(image.sections[1], characteristics=0x40000040)
    image = replace(image, sections=[image.sections[0], constant])
    assert [one["items"] for one in _lists_of(image)] == [["first part", "second part"]]
