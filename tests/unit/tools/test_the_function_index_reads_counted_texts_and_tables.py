"""A text is read where its length is counted, and a table of texts is read as one.

Each image is laid out in memory by the test: one function a list of
instructions written by hand, and a data section of texts, headers and arrays.
No PE file and no real program. A program "that counts its texts" is one whose
data holds a Go function table of its functions (``GO``).
"""

from __future__ import annotations

import struct
from collections.abc import Callable
from typing import Any

import pytest

from malspark.analysis.program_map import _read
from malspark.tools import artefact_index, data_texts
from malspark.tools.pe_image import Image, Section
from tests.linear_cost import assert_scales

from .synthetic_function_table import LAYOUTS, NEW, table_bytes

BASE = 0x140000000
CODE = 0x1000
RAW = 0x400
GLUED = b"\0onetwothree wordsfourth\xc3\xa9end\x01"
# Where each text of GLUED starts in it, and its bytes.
ONE, TWO, THREE, FOURTH = (1, 3), (4, 3), (7, 11), (18, 8)

Emit = Callable[[int], bytes]


def _lea(register: int, target: int) -> Emit:
    """``lea r64, [rip+disp32]`` of an offset from the image base."""
    rex = 0x48 | (register >> 3) << 2
    return lambda at: (
        bytes([rex, 0x8D, (register & 7) << 3 | 5]) + struct.pack("<i", target - at - 7)
    )


def _load(register: int, target: int) -> Emit:
    """``mov r64, [rip+disp32]``."""
    rex = 0x48 | (register >> 3) << 2
    return lambda at: (
        bytes([rex, 0x8B, (register & 7) << 3 | 5]) + struct.pack("<i", target - at - 7)
    )


def _count(register: int, value: int) -> Emit:
    """``mov r32, imm32``."""
    prefix = b"\x41" if register > 7 else b""
    return lambda at: prefix + bytes([0xB8 | register & 7]) + struct.pack("<I", value)


def _store(register: int, slot: int, base: int = 4) -> Emit:
    """``mov [base+slot], r64``."""
    rex = 0x48 | (register >> 3) << 2
    sib = b"\x24" if base == 4 else b""
    return lambda at: bytes([rex, 0x89, 0x40 | (register & 7) << 3 | base]) + sib + bytes([slot])


def _store_count(value: int, slot: int, base: int = 4) -> Emit:
    """``mov qword [base+slot], imm32``."""
    sib = b"\x24" if base == 4 else b""
    return lambda at: b"\x48\xc7" + bytes([0x40 | base]) + sib + struct.pack("<BI", slot, value)


def _raw(code: bytes) -> Emit:
    return lambda at: code


CALL_NEXT = _raw(b"\xe8\x00\x00\x00\x00")
NOP = _raw(b"\x90")
# A list grown at run time: its entry is written at ``[rax+rdx]``, the count first.
COUNT_INDEXED = _raw(b"\x48\xc7\x44\x10\x08\x03\x00\x00\x00")  # mov qword [rax+rdx+8], 3
INDEXED = _raw(b"\x4c\x89\x14\x10")  # mov [rax+rdx], r10


# Where a function table stands in a test's data: ``_image`` writes one of its functions there.
GO = b"\x01GO".ljust(0x180, b"\x01")


def _own_table(ranges: list[tuple[int, int]], base: int, is64: bool, layout: str) -> bytes:
    """A function table of the functions at ``ranges`` and of the byte after the last one."""
    entries = [begin for begin, _end in ranges] + [ranges[-1][1], ranges[-1][1] + 1]
    start = CODE if layout == NEW else -base
    names = [f"main.f{n}".encode() for n in range(len(entries) - 1)]
    pointer = 8 if is64 else 4
    held, _pairs = table_bytes(
        layout, pointer, [entry - start for entry in entries], names, text=base + CODE
    )
    assert len(held) <= len(GO)
    return held.ljust(len(GO), b"\0")


def _data_at(emitters: list[list[Emit]]) -> int:
    """Where the data section stands: past the code, whatever its size."""
    size = sum(len(emit(0)) for body in emitters for emit in body) + len(emitters)
    return CODE + (size // 0x1000 + 1) * 0x1000


def _image(
    bodies: list[list[Emit]],
    data: bytes,
    is64: bool = True,
    layout: str = NEW,
    covered: int | None = None,
) -> Image:
    """The image; ``covered``: how many of its functions the table at ``GO`` lists (all)."""
    base = BASE if is64 else 0x400000
    data_rva = _data_at(bodies)
    code = b""
    ranges = []
    for body in bodies:
        begin = CODE + len(code)
        for emit in body:
            code += emit(CODE + len(code))
        code += b"\xc3"
        ranges.append((begin, CODE + len(code)))
    code = code.ljust(data_rva - CODE, b"\xcc")
    if GO in data:
        data = data.replace(GO, _own_table(ranges[:covered], base, is64, layout))
    return Image(
        data=bytes(RAW) + code + data,
        image_base=base,
        is64=is64,
        size_of_image=data_rva + len(data) + 0x1000,
        sections=[
            Section(".text", CODE, len(code), RAW, len(code), 0x60000020),
            Section(".data", data_rva, len(data), RAW + len(code), len(data), 0xC0000040),
        ],
        function_starts=[r[0] for r in ranges],
        function_ends=[r[1] for r in ranges],
        function_owners=[r[0] for r in ranges],
    )


DATA = 0x2000


def _rows(body: list[Emit], data: bytes, is64: bool = True) -> dict[str, Any]:
    assert _data_at([body]) == DATA
    return artefact_index.index_image(_image([body], data, is64))


def _texts(answer: dict[str, Any]) -> list[tuple[str, int | None]]:
    return [
        (cell["text"], cell.get("length"))
        for row in answer["rows"]
        for cell in row["plain_strings"]
    ]


def _tables(answer: dict[str, Any]) -> list[tuple[int, int, list[str]]]:
    base = int(answer["image_base"], 16)
    return [
        (int(table["at"], 16) - base, table["entries"], table["texts"])
        for row in answer["rows"]
        for table in row.get("text_tables", [])
    ]


def _pointers(*values: int, base: int = BASE, word: str = "Q") -> bytes:
    """Offsets from the image base as pointers; a number below the code's start as it is."""
    return struct.pack(f"<{len(values)}{word}", *(v + base if v >= CODE else v for v in values))


class TestACountInTheCode:
    @pytest.mark.parametrize(
        ("address", "count"),
        [(0, 3), (3, 1), (1, 7), (7, 6), (6, 8), (8, 9), (9, 10), (10, 11)],
    )
    @pytest.mark.parametrize("count_first", [False, True])
    def test_every_register_pair_of_go_s_order(
        self, address: int, count: int, count_first: bool
    ) -> None:
        where = DATA + len(GO) + THREE[0]
        body = [_lea(address, where), NOP, _count(count, THREE[1])]
        answer = _rows(body[::-1] if count_first else body, GO + GLUED)
        assert _texts(answer) == [("three words", 11)]
        assert answer["rows"][0]["plain_strings"][0]["at"] == hex(BASE + where)

    @pytest.mark.parametrize(("address", "count"), [(1, 2), (2, 8), (8, 9)])
    @pytest.mark.parametrize("count_first", [False, True])
    def test_every_register_pair_of_the_platform_s_order(
        self, address: int, count: int, count_first: bool
    ) -> None:
        # No function table: the run shows that it is glued, one text ending where the next starts.
        body = [_lea(address, DATA + TWO[0]), _count(count, TWO[1])]
        body = body[::-1] if count_first else body
        body += [CALL_NEXT, _lea(1, DATA + THREE[0]), _count(2, THREE[1])]
        assert sorted(_texts(_rows(body, GLUED))) == [("three words", 11), ("two", 3)]

    @pytest.mark.parametrize("base", [4, 3])
    @pytest.mark.parametrize("count_first", [False, True])
    def test_a_slot_and_the_one_above_it(self, base: int, count_first: bool) -> None:
        where = DATA + len(GO) + FOURTH[0]
        stores = [_store(10, 0x20, base), _store_count(FOURTH[1], 0x28, base)]
        body = [_lea(10, where), *(stores[::-1] if count_first else stores)]
        assert _texts(_rows(body, GO + GLUED)) == [("fourth\u00e9", 8)]

    def test_a_count_in_a_register_stored_above_the_address(self) -> None:
        where = DATA + len(GO) + TWO[0]
        body = [_count(9, 3), _lea(10, where), _store(10, 0x20), _store(9, 0x28)]
        assert _texts(_rows(body, GO + GLUED)) == [("two", 3)]

    def test_a_slot_whose_base_register_moved_between_is_no_neighbour(self) -> None:
        where = DATA + len(GO) + TWO[0]
        moved = _raw(b"\x48\x83\xc3\x08")  # add rbx, 8
        body = [_lea(10, where), _store(10, 0x20, 3), moved, _store_count(3, 0x28, 3)]
        assert _texts(_rows(body, GO + GLUED)) == []

    @pytest.mark.parametrize("push", [True, False])
    def test_x86_words_on_the_stack(self, push: bool) -> None:
        def word(value: int) -> bytes:
            return struct.pack("<I", value + 0x400000 if value >= CODE else value)

        body: list[Emit] = []
        for start, length in (TWO, THREE):
            where = DATA + start
            if push:
                body += [_raw(b"\x6a" + bytes([length])), _raw(b"\x68" + word(where)), CALL_NEXT]
            else:
                body += [
                    _raw(b"\xc7\x04\x24" + word(where)),
                    _raw(b"\xc7\x44\x24\x04" + word(length)),
                    CALL_NEXT,
                ]
        assert sorted(_texts(_rows(body, GLUED, is64=False))) == [("three words", 11), ("two", 3)]

    def test_a_conditional_branch_not_taken_does_not_end_the_run(self) -> None:
        where = DATA + len(GO) + TWO[0]
        body = [_store_count(3, 0x28), _raw(b"\x75\x00"), _lea(10, where), _store(10, 0x20)]
        assert _texts(_rows(body, GO + GLUED)) == [("two", 3)]

    def test_a_call_ends_what_the_registers_hold(self) -> None:
        where = DATA + len(GO) + TWO[0]
        body = [_lea(0, where), CALL_NEXT, _count(3, 3)]
        assert _texts(_rows(body, GO + GLUED)) == []

    def test_of_two_constants_the_one_that_cuts_a_text_decides_then_the_nearer(self) -> None:
        where = DATA + len(GO) + THREE[0]
        past = len(GLUED)  # reaches the byte that is no text
        body = [_count(3, 11), NOP, _lea(0, where), _count(3, past)]
        assert _texts(_rows(body, GO + GLUED)) == [("three words", 11)]
        body = [_count(3, 11), NOP, _lea(0, where), _count(3, 5)]
        assert _texts(_rows(body, GO + GLUED)) == [("three", 5)]

    def test_a_reference_without_a_count_takes_the_one_the_others_agree_on(self) -> None:
        where = DATA + len(GO) + THREE[0]
        body = [_lea(0, where), _count(3, 11)]
        answer = artefact_index.index_image(_image([body, [_lea(1, where)]], GO + GLUED))
        assert _texts(answer) == [("three words", 11)] * 2

    @pytest.mark.parametrize(
        ("start", "length"),
        [
            (FOURTH[0], 7),  # in the middle of a character
            (THREE[0], len(GLUED) - THREE[0]),  # over a byte that is no text
            (THREE[0], 0x100000),  # past the section and the file
            (THREE[0], 1),
            (THREE[0], 0),
        ],
    )
    def test_a_count_that_cuts_no_text_reads_nothing(self, start: int, length: int) -> None:
        body = [_lea(0, DATA + len(GO) + start), _count(3, length)]
        assert _texts(_rows(body, GO + GLUED)) == []

    def test_a_pointer_whose_low_bytes_are_letters_is_no_text(self) -> None:
        data = GO + _pointers(0x6170) + bytes(0x7000)
        body = [_lea(0, DATA + len(GO)), _count(3, 2)]
        assert _texts(_rows(body, data)) == []

    @pytest.mark.parametrize("is64", [True, False])
    @pytest.mark.parametrize("through_header", [False, True])
    def test_a_pointer_into_the_code_is_no_text_either(
        self, is64: bool, through_header: bool
    ) -> None:
        # As many routines as the first one's address has letters in its low bytes.
        base, word, count = (BASE, "Q", 2) if is64 else (0x400000, "I", 3)
        routine = 0x4142
        data = _pointers(*(routine + 16 * n for n in range(count)), base=base, word=word)
        array = _data_at([[NOP] * routine])
        data += _pointers(array, count, base=base, word=word)
        where = array + (len(data) - 2 * struct.calcsize(word) if through_header else 0)
        if is64:
            body = [_lea(1, where), _count(2, count)]
        else:
            body = [_raw(b"\x6a\x03"), _raw(b"\x68" + struct.pack("<I", base + where)), CALL_NEXT]
        body += [_raw(b"\xc3"), _raw(bytes([0xCC]) * routine)]
        image = _image([body], data, is64)
        assert image.sections[1].rva == array
        assert artefact_index.index_image(image)["rows"] == []

    def test_a_count_of_one_ends_the_choice(self) -> None:
        # A value of eleven bytes, else one of one: the first length is not the second's.
        three, one = DATA + len(GO) + THREE[0], DATA + len(GO) + ONE[0]
        body = [
            *(_lea(0, three), _count(3, 11), _raw(b"\x75\x00")),
            *(_lea(0, one), _count(3, 1), CALL_NEXT, _lea(0, one)),
        ]
        assert _texts(_rows(body, GO + GLUED)) == [("three words", 11)]

    @pytest.mark.parametrize(
        "over",
        [
            _raw(b"\x48\x8b\x19"),  # mov rbx, [rcx]
            _raw(b"\x31\xdb"),  # xor ebx, ebx
            _count(3, 0),
            _lea(3, DATA),
        ],
    )
    @pytest.mark.parametrize("address_first", [False, True])
    def test_a_count_register_overwritten_before_the_call_is_no_count(
        self, over: Emit, address_first: bool
    ) -> None:
        body = [_lea(0, DATA + len(GO) + TWO[0]), _count(3, 3)]
        body = [*(body if address_first else body[::-1]), over, CALL_NEXT]
        assert _texts(_rows(body, GO + GLUED)) == []

    def test_a_count_register_a_branch_was_taken_with_is_a_count(self) -> None:
        # On the other side of the branch the register still holds it.
        body = [_lea(0, DATA + len(GO) + TWO[0]), _count(3, 3), _raw(b"\x75\x00\x31\xdb")]
        assert _texts(_rows(body, GO + GLUED)) == [("two", 3)]

    def test_a_slot_with_an_index_register_and_the_one_above_it(self) -> None:
        lea = _lea(10, DATA + len(GO) + TWO[0])
        assert _texts(_rows([COUNT_INDEXED, lea, INDEXED], GO + GLUED)) == [("two", 3)]
        moved = _raw(b"\x48\x83\xc2\x10")  # add rdx, 16
        body = [COUNT_INDEXED, moved, lea, INDEXED]
        assert _texts(_rows(body, GO + GLUED)) == []

    def test_a_call_a_branch_skips_ends_nothing_at_the_branch_s_target(self) -> None:
        lea = _lea(10, DATA + len(GO) + TWO[0])
        over_a_call = [_raw(b"\x75\x05"), CALL_NEXT]
        body = [COUNT_INDEXED, lea, *over_a_call, INDEXED]
        assert _texts(_rows(body, GO + GLUED)) == [("two", 3)]
        # Before the target the call has ended it.
        body = [COUNT_INDEXED, lea, _raw(b"\x75\x09"), CALL_NEXT, INDEXED]
        assert _texts(_rows(body, GO + GLUED)) == []

    @pytest.mark.parametrize("loads", [True, False])
    def test_an_address_and_a_count_of_two_paths_do_not_meet(self, loads: bool) -> None:
        # The skipped code takes the address after a call; the other path holds a number in the
        # register that is the count's there, loaded from memory or left by the call.
        lea = _lea(0, DATA + len(GO) + TWO[0])
        load = [_raw(b"\x48\x8b\x19")] if loads else []  # mov rbx, [rcx]
        skipped = [CALL_NEXT, lea, *load]
        size = sum(len(emit(0)) for emit in skipped)
        body = [_count(3, 2), _raw(bytes([0x75, size])), *skipped]
        body += [_store(0, 0x20), _store(3, 0x28)]
        assert _texts(_rows(body, GO + GLUED)) == []

    def test_a_place_on_the_stack_of_two_paths_does_not_meet_either(self) -> None:
        # The count stands on the stack at the branch; the skipped code takes the address after
        # a call and writes something unknown over the count.
        lea, unknown = _lea(0, DATA + len(GO) + TWO[0]), _store(6, 0x28)
        skipped = [CALL_NEXT, lea, unknown]
        size = sum(len(emit(0)) for emit in skipped)
        body = [_store_count(2, 0x28), _raw(bytes([0x75, size])), *skipped, _store(0, 0x20)]
        assert _texts(_rows(body, GO + GLUED)) == []

    def test_a_jump_over_the_other_side_ends_nothing_at_its_target(self) -> None:
        lea = _lea(10, DATA + len(GO) + TWO[0])
        body = [COUNT_INDEXED, _raw(b"\xeb\x05"), CALL_NEXT, lea, INDEXED]
        assert _texts(_rows(body, GO + GLUED)) == [("two", 3)]

    def test_the_other_side_of_a_branch_begins_with_what_stood_at_it(self) -> None:
        # The side not taken sets a count of its own and jumps past the other.
        body = [_lea(0, DATA + len(GO) + TWO[0]), _raw(b"\x75\x02\xeb\x05"), _count(3, 3)]
        assert _texts(_rows(body, GO + GLUED)) == [("two", 3)]

    def test_the_cost_of_branches_is_linear(self) -> None:
        def build(size: int) -> Image:
            step = [_store_count(3, 0x28), _raw(b"\x75\x05"), CALL_NEXT]
            return _image([step * (size * 100)], GO + GLUED)

        assert_scales(build, 10, artefact_index.index_image)

    def test_a_count_slot_overwritten_before_the_call_is_no_count(self) -> None:
        body = [_lea(10, DATA + len(GO) + TWO[0]), _store(10, 0x20), _store_count(3, 0x28)]
        body += [_store(11, 0x28), CALL_NEXT]
        assert _texts(_rows(body, GO + GLUED)) == []

    def test_a_count_register_used_again_after_the_call_was_one(self) -> None:
        body = [_lea(0, DATA + len(GO) + TWO[0]), _count(3, 3), CALL_NEXT, _raw(b"\x48\x8b\x19")]
        assert _texts(_rows(body, GO + GLUED)) == [("two", 3)]

    def test_at_equal_distance_the_slot_decides(self) -> None:
        where = DATA + len(GO) + THREE[0]
        body = [_count(3, 2), _lea(0, where), _store(0, 0x20), _store_count(5, 0x28)]
        assert _texts(_rows(body, GO + GLUED)) == [("three", 5)]


class TestATextThatATerminatorEnds:
    DATA_BYTES = b"\0a plain setting\0Kerberos\0"

    @pytest.mark.parametrize("beside", [2, 7, 15, 16, 200])
    def test_a_constant_beside_it_changes_nothing(self, beside: int) -> None:
        body = [_lea(1, DATA + 1), _count(2, beside)]
        assert _texts(_rows(body, self.DATA_BYTES)) == [("a plain setting", None)]

    def test_it_says_where_it_starts(self) -> None:
        row = _rows([_lea(1, DATA + 1)], self.DATA_BYTES)["rows"][0]
        assert row["plain_strings"] == [
            {
                "text": "a plain setting",
                "sources": [artefact_index.SELF],
                "at": hex(BASE + DATA + 1),
            }
        ]

    def test_a_number_beside_a_part_of_it_cuts_no_text_unless_it_ends_there(self) -> None:
        inside = DATA + 1 + len("a plain ")
        assert _texts(_rows([_lea(1, inside), _count(2, 2)], self.DATA_BYTES)) == []
        assert _texts(_rows([_lea(1, inside), _count(2, 7)], self.DATA_BYTES)) == [("setting", 7)]

    def test_a_short_one_is_read_only_by_its_own_length(self) -> None:
        data = b"\0Hello\0"
        assert _texts(_rows([_lea(1, DATA + 1), _count(2, 2)], data)) == []
        assert _texts(_rows([_lea(1, DATA + 1), _count(2, 5)], data)) == [("Hello", 5)]

    def test_among_counted_texts_a_glued_run_is_not_one_text(self) -> None:
        run = b"\0first textsecond text\0"
        start = DATA + len(GO) + 1
        second = [_lea(0, start + 10), _count(3, 11)]
        body = [_lea(0, start), CALL_NEXT, *second]
        assert _texts(_rows(body, GO + run)) == [("second text", 11)]
        assert _texts(_rows([_lea(0, start), _count(3, 10)], GO + run)) == [("first text", 10)]
        # Nothing shows that this one is glued.
        assert _texts(_rows([_lea(0, start)], GO + run)) == [("first textsecond text", None)]

    def test_among_glued_texts_a_cut_another_text_starts_in_is_none(self) -> None:
        body = [
            *(_lea(1, DATA + TWO[0]), _count(2, 3), CALL_NEXT),
            *(_lea(1, DATA + THREE[0]), _count(2, 11), CALL_NEXT),
            *(_lea(1, DATA + ONE[0]), _count(2, 5)),
        ]
        assert sorted(_texts(_rows(body, GLUED))) == [("three words", 11), ("two", 3)]


class TestATextBehindAHeader:
    @pytest.mark.parametrize("take", [_lea, _load])
    def test_the_text_and_both_addresses(self, take: Callable[[int, int], Emit]) -> None:
        header = DATA + 0x20
        data = b"\0onetwothree words".ljust(0x20, b"\0") + _pointers(DATA + THREE[0], 11)
        answer = _rows([take(0, header)], data)
        (cell,) = answer["rows"][0]["plain_strings"]
        assert (cell["text"], cell["length"]) == ("three words", 11)
        assert (cell["at"], cell["header"]) == (hex(BASE + DATA + 7), hex(BASE + header))
        found = _read("ev_0001", answer)
        for address in (BASE + header, BASE + DATA + 7, header):
            held = found.text_at(address)
            assert held is not None and held.text == "three words"

    @pytest.mark.parametrize(
        "header",
        [
            (DATA + 7, 0),
            (DATA + 7, 0x7FFFFFFFFFFFFFFF),
            (CODE, 11),  # into the code
            (0xFFFFFFFF, 11),
            (DATA + 7, 24),  # over a byte that is no text
        ],
    )
    def test_a_header_that_lies_leads_to_nothing(self, header: tuple[int, int]) -> None:
        data = GLUED.ljust(0x20, b"\0") + _pointers(*header)
        assert _rows([_lea(0, DATA + 0x20)], data)["rows"] == []

    def test_a_number_beside_a_pointer_to_a_terminated_text_is_no_length(self) -> None:
        data = b"\0option\0".ljust(0x20, b"\0") + _pointers(DATA + 1, 3)
        assert _rows([_lea(0, DATA + 0x20)], data)["rows"] == []

    @pytest.mark.parametrize(
        ("text", "number"),
        [
            ("Größe überschritten".encode(), 2),
            ("Größe überschritten".encode(), 4),
            ("Привет мир".encode(), 4),
            ("設定が見つかりません".encode(), 6),
            (b"Disk full\x07", 4),
            (b"Disk full\x07", 9),
            (b"Disk full\x7f", 9),
            ("Größe".encode("utf-16-le") + b"\0", 5),
            ("Привет".encode("utf-16-le") + b"\0", 4),
            ("中文版本".encode("utf-16-le") + b"\0", 2),
        ],
    )
    @pytest.mark.parametrize("beside", ["header", "register"])
    def test_a_number_beside_a_c_text_cuts_no_part_of_it(
        self, text: bytes, number: int, beside: str
    ) -> None:
        data = (b"\0\0" + text + b"\0").ljust(0x40, b"\0") + _pointers(DATA + 2, number)
        body = [_lea(1, DATA + 0x40)]
        if beside == "register":
            body = [_lea(1, DATA + 2), _count(2, number)]
        assert _rows(body, data)["rows"] == []

    def test_a_number_beside_a_pointer_into_a_text_cuts_no_part_of_it(self) -> None:
        data = b"\0not supported\0".ljust(0x20, b"\0") + _pointers(DATA + 5, 3)
        assert _rows([_lea(1, DATA + 0x20)], data)["rows"] == []

    @pytest.mark.parametrize("lead", [b"\0", b""])
    def test_the_end_of_a_text_another_one_shares_shows_no_glued_run(self, lead: bytes) -> None:
        # The number beside the whole text is where the shared end starts in it.
        first = "Größe ".encode()
        data = lead + first + "überschritten".encode() + b"\0"
        start = DATA + len(lead)
        body = [_lea(1, start), _count(2, len(first)), CALL_NEXT, _lea(1, start + len(first))]
        assert _rows(body, data)["rows"] == []

    def test_a_text_that_is_not_ascii_is_read_by_its_whole_length(self) -> None:
        text = "Größe überschritten"
        size = len(text.encode())
        data = (b"\0" + text.encode()).ljust(0x20, b"\0") + _pointers(DATA + 1, size)
        assert _texts(_rows([_lea(1, DATA + 0x20)], data)) == [(text, size)]
        assert _texts(_rows([_lea(1, DATA + 1), _count(2, size)], data)) == [(text, size)]

    def test_records_of_a_text_and_an_identifier_are_no_table(self) -> None:
        first, second = "Привет мир".encode(), "Готово".encode()
        data = (b"\0" + first + b"\0" + second).ljust(0x40, b"\0")
        data += _pointers(DATA + 1, 2, DATA + 2 + len(first), 4)
        assert _rows([_lea(1, DATA + 0x40)], data)["rows"] == []

    def test_headers_show_that_their_texts_are_glued(self) -> None:
        data = GLUED.ljust(0x20, b"\0") + _pointers(DATA + 4, 3, DATA + 7, 11)
        body = [_load(1, DATA + 0x20), CALL_NEXT, _load(1, DATA + 0x30)]
        assert sorted(_texts(_rows(body, data))) == [("three words", 11), ("two", 3)]

    def test_a_slice_of_numbers_is_no_text(self) -> None:
        numbers = struct.pack("<4H", 0x2D30, 0x2D67, 0x2F41, 1)
        data = bytes(8) + numbers + _pointers(DATA + 8, 3, 3) + GO
        assert _rows([_lea(0, DATA + 0x10)], data)["rows"] == []
        # A length after which a capacity could stand, of a text among texts.
        data = GLUED.ljust(0x20, b"\0") + _pointers(DATA + 7, 11, 12) + GO
        assert _texts(_rows([_lea(0, DATA + 0x20)], data)) == [("three words", 11)]

    def test_a_text_at_two_places_is_found_at_each(self) -> None:
        data = (b"\0setting one\0\0setting one\0").ljust(0x20, b"\0")
        data += _pointers(DATA + 14, 11) + _pointers(DATA + 14, 11)
        body = [
            emit
            for at in (DATA + 1, DATA + 0x20, DATA + 0x30)
            for emit in (_load(1, at) if at > DATA + 0x1F else _lea(1, at), CALL_NEXT)
        ]
        answer = _rows(body, data)
        (cell,) = answer["rows"][0]["plain_strings"]
        assert cell["at"] == hex(BASE + DATA + 1)
        assert [place["at"] for place in cell["also_at"]] == [hex(BASE + DATA + 14)] * 2
        found = _read("ev_0001", answer)
        for address in (DATA + 1, DATA + 14, DATA + 0x20, DATA + 0x30):
            held = found.text_at(BASE + address)
            assert held is not None and held.text == "setting one"
        assert len(found.functions[BASE + CODE].texts) == 1


class TestATableOfTexts:
    PLACES = (ONE, TWO, THREE, FOURTH)
    TEXTS = ["one", "two", "three words", "fourth\u00e9"]
    ARRAY = DATA + 0x20

    def _data(self) -> bytes:
        pairs = [part for start, length in self.PLACES for part in (DATA + start, length)]
        return GLUED.ljust(0x20, b"\0") + _pointers(*pairs)

    @staticmethod
    def _stated(answer: dict[str, Any]) -> list[bool]:
        """Whether each table's number is one the file states, as a cell and as a reader has it."""
        cells = [table for row in answer["rows"] for table in row["text_tables"]]
        read = _read("ev_0001", answer)
        stated = [not read.tables[int(cell["at"], 16)].ended for cell in cells]
        assert [cell.get("entries_read") for cell in cells] == [
            None if known else artefact_index.ENTRIES_READ for known in stated
        ]
        return stated

    @pytest.mark.parametrize("take", [_lea, _load])
    def test_through_a_slice_header(self, take: Callable[[int, int], Emit]) -> None:
        header = self.ARRAY + 0x40
        data = self._data() + _pointers(self.ARRAY, 3, 4)
        answer = _rows([take(0, header)], data)
        assert _tables(answer) == [(header, 3, self.TEXTS[:3])]
        row = answer["rows"][0]
        assert row["direct"] == 3 and row["plain_strings"] == []
        table = _read("ev_0001", answer).table_at(BASE + header)
        assert table is not None and (table.entries, table.texts) == (3, tuple(self.TEXTS[:3]))

    def test_by_the_count_the_code_states(self) -> None:
        answer = _rows([_lea(0, self.ARRAY), _count(3, 3)], self._data() + GO)
        assert _tables(answer) == [(self.ARRAY, 3, self.TEXTS[:3])]
        assert self._stated(answer) == [True]

    @pytest.mark.parametrize(("number", "stated"), [(4, True), (3, False), (2, False), (1, False)])
    def test_in_other_code_a_number_counts_only_what_holds_up(
        self, number: int, stated: bool
    ) -> None:
        # Else it may be a flag, and the texts past it would be left out silently.
        answer = _rows([_lea(1, self.ARRAY), _count(2, number)], self._data())
        assert _tables(answer) == [(self.ARRAY, 4, self.TEXTS)]
        assert self._stated(answer) == [stated]
        row = answer["rows"][0]
        beside = number if number in (2, 3) else None
        assert row["text_tables"][0].get("number_beside") == beside
        said = f", the code has {number} beside the address" in artefact_index.row_line(row, "ev_1")
        assert said == (beside is not None)

    @pytest.mark.parametrize("empty", [0, 1, 2, 4])
    def test_a_count_in_code_that_counts_takes_an_empty_entry_for_an_empty_text(
        self, empty: int
    ) -> None:
        places = [*self.PLACES]
        places.insert(empty, (0, 0))
        pairs = [part for start, length in places for part in (start and DATA + start, length)]
        data = GLUED.ljust(0x20, b"\0") + _pointers(*pairs) + GO
        answer = _rows([_lea(0, self.ARRAY), _count(3, 5), _count(1, 5)], data)
        assert _tables(answer) == [(self.ARRAY, 5, self.TEXTS)]
        assert self._stated(answer) == [True]

    def test_a_count_over_an_entry_of_another_shape_is_beside_the_reading(self) -> None:
        data = self._data() + _pointers(3, 3) + bytes(0x100) + GO
        answer = _rows([_lea(0, self.ARRAY), _count(3, 7)], data)
        assert _tables(answer) == [(self.ARRAY, 4, self.TEXTS)]
        assert self._stated(answer) == [False]
        assert answer["rows"][0]["text_tables"][0]["number_beside"] == 7

    def test_a_count_over_mostly_empty_entries_is_beside_the_reading(self) -> None:
        answer = _rows([_lea(0, self.ARRAY), _count(3, 9)], self._data() + bytes(0x100) + GO)
        assert _tables(answer) == [(self.ARRAY, 4, self.TEXTS)]
        assert answer["rows"][0]["text_tables"][0]["number_beside"] == 9

    @pytest.mark.parametrize("third", [(0, 0), (DATA + 1, 0)])
    def test_in_other_code_a_larger_number_is_said_beside_the_reading(
        self, third: tuple[int, int]
    ) -> None:
        places = (TWO, THREE, FOURTH, ONE)
        pairs = [part for start, length in places for part in (DATA + start, length)]
        data = GLUED.ljust(0x20, b"\0") + _pointers(*pairs[:4], *third, *pairs[4:])
        answer = _rows([_lea(1, self.ARRAY), _count(2, 5)], data)
        assert _tables(answer) == [(self.ARRAY, 2, self.TEXTS[1:3])]
        assert answer["rows"][0]["text_tables"][0]["number_beside"] == 5
        assert (
            "1 table of 2 texts, read up to the first entry that is no text, "
            "the code has 5 beside the address"
        ) in artefact_index.row_line(answer["rows"][0], "ev_1")

    def test_the_next_address_the_code_refers_to_is_said_to_end_a_reading(self) -> None:
        body = [_lea(1, self.ARRAY), CALL_NEXT, _load(1, self.ARRAY + 0x20)]
        answer = _rows(body, self._data())
        (table,) = answer["rows"][0]["text_tables"]
        assert (table["entries"], table["entries_read"]) == (
            2,
            artefact_index.ENTRIES_READ_TO_PLACE,
        )
        line = artefact_index.row_line(answer["rows"][0], "ev_1")
        assert "1 table of 2 texts, read up to the next address the code refers to (ev_1)" in line

    @pytest.mark.parametrize("takes_base", [True, False])
    def test_an_indexed_operand_beside_the_image_base_ends_a_reading(
        self, takes_base: bool
    ) -> None:
        # mov rdx, [r12 + rsi*8 + disp32]: the neighbouring table, from the image base.
        neighbour = _raw(b"\x49\x8b\x94\xf4" + struct.pack("<i", self.ARRAY + 0x20))
        body = [_lea(12, 0 if takes_base else DATA), neighbour]
        body += [CALL_NEXT, _lea(1, self.ARRAY), _count(2, 2)]
        answer = _rows(body, self._data())
        assert _tables(answer) == [
            (self.ARRAY, 2, self.TEXTS[:2]) if takes_base else (self.ARRAY, 4, self.TEXTS)
        ]
        assert self._stated(answer) == [takes_base]
        # It is no reference of the function's: the neighbour's texts are not in its row.
        assert answer["rows"][0]["plain_strings"] == []

    @pytest.mark.parametrize(
        ("behind", "read"), [(8, 4), (0x10, 4), (0x18, 4), (0x20, 2), (0x30, 3)]
    )
    def test_an_indexed_operand_right_behind_the_start_names_the_table_s_own_entries(
        self, behind: int, read: int
    ) -> None:
        # names[i].length and names[i + 1]: a table of fewer than two entries is none.
        own = _raw(b"\x49\x8b\x94\xf4" + struct.pack("<i", self.ARRAY + behind))
        body = [_lea(12, 0), own, CALL_NEXT, _lea(1, self.ARRAY)]
        assert _tables(_rows(body, self._data())) == [(self.ARRAY, read, self.TEXTS[:read])]

    def test_open_ended_as_many_as_hold_up(self) -> None:
        answer = _rows([_lea(1, self.ARRAY)], self._data() + _pointers(3, 3))
        assert _tables(answer) == [(self.ARRAY, 4, self.TEXTS)]
        assert self._stated(answer) == [False]

    @pytest.mark.parametrize("last", [b"", b"  ", b"\r\n", b"x"])
    def test_a_blank_or_a_single_character_does_not_extend_an_open_table(self, last: bytes) -> None:
        data = b"\0GET\0  \0HEAD\0" + last + b"\0"
        data = data.ljust(0x20, b"\0") + _pointers(DATA + 1, DATA + 5, DATA + 8, DATA + 13, 0)
        answer = _rows([_lea(1, self.ARRAY)], data)
        # A blank text between two others is one of them.
        assert _tables(answer) == [(self.ARRAY, 3, ["GET", "  ", "HEAD"])]
        assert self._stated(answer) == [False]

    def test_open_ended_up_to_the_next_place_the_code_refers_to(self) -> None:
        body = [_lea(1, self.ARRAY), CALL_NEXT, _lea(1, self.ARRAY + 0x20)]
        assert _tables(_rows(body, self._data())) == [
            (self.ARRAY, 2, self.TEXTS[:2]),
            (self.ARRAY + 0x20, 2, self.TEXTS[2:]),
        ]
        # Two headers side by side, each referred to by itself, are two texts.
        body = [_lea(1, self.ARRAY + 0x20), CALL_NEXT, _lea(1, self.ARRAY + 0x30)]
        answer = _rows(body, self._data())
        assert _tables(answer) == []
        assert [text for text, _length in _texts(answer)] == self.TEXTS[:1:-1]

    def test_a_load_from_an_array_reads_one_entry(self) -> None:
        answer = _rows([_load(1, self.ARRAY)], self._data())
        assert (_tables(answer), _texts(answer)) == ([], [("one", 3)])

    @pytest.mark.parametrize("is64", [True, False])
    def test_pointers_to_terminated_texts(self, is64: bool) -> None:
        base, word = (BASE, "Q") if is64 else (0x400000, "I")
        data = b"\0GET\0HEAD\0a longer name\0".ljust(0x20, b"\0")
        data += _pointers(DATA + 1, DATA + 5, DATA + 10, 0, base=base, word=word)
        take = _lea(1, self.ARRAY) if is64 else _raw(b"\x68" + struct.pack("<I", base + self.ARRAY))
        answer = _rows([take], data, is64)
        assert _tables(answer) == [(self.ARRAY, 3, ["GET", "HEAD", "a longer name"])]

    def test_records_of_another_shape_are_no_table(self) -> None:
        # Name, name, number: read as headers, every second one is a text.
        record = [DATA + 1, 3, DATA + 4, 3, 1]
        data = GLUED.ljust(0x20, b"\0") + _pointers(*record * 4)
        header = DATA + len(data)
        data += _pointers(self.ARRAY, 4, 4)
        assert _tables(_rows([_lea(0, header)], data)) == []

    def test_a_text_the_function_also_refers_to_is_one_artefact(self) -> None:
        body = [_lea(0, DATA + 7), _count(3, 11), CALL_NEXT, _lea(0, self.ARRAY)]
        answer = _rows(body, self._data() + GO)
        assert answer["rows"][0]["direct"] == 4
        assert _texts(answer) == [("three words", 11)]
        assert _tables(answer) == [(self.ARRAY, 4, self.TEXTS)]

    def test_a_long_table_keeps_its_first_texts_and_its_whole_count(self) -> None:
        entries = 100_000
        data = GLUED.ljust(0x20, b"\0") + _pointers(DATA + 4, 3, DATA + 7, 11) * (entries // 2)
        answer = _rows([_lea(1, self.ARRAY)], data)
        ((_at, stated, texts),) = _tables(answer)
        assert (stated, len(texts)) == (entries, data_texts.TABLE_TEXTS_KEPT)

    def test_a_long_text_of_a_table_is_shortened_and_counted(self) -> None:
        long = (b"\0" + b"a" * 5000).ljust(5008, b"\0")
        start = BASE + DATA + len(GO) + 1
        data = GO + long + struct.pack("<4Q", start, 5000, start, 4)
        body = [_lea(1, DATA + len(GO) + len(long))]
        (table,) = _rows(body, data)["rows"][0]["text_tables"]
        assert [len(t) for t in table["texts"]] == [data_texts.TABLE_TEXT_CHARS, 4]
        assert table["texts_shortened"] == 1

    def test_the_row_line_counts_it(self) -> None:
        header = self.ARRAY + 0x40
        data = self._data() + _pointers(self.ARRAY, 4, 4)
        row = _rows([_lea(1, header)], data)["rows"][0]
        assert "refers to 1 table of 4 texts (ev_0007);" in artefact_index.row_line(row, "ev_0007")

    def test_the_row_line_says_where_no_number_is_stated(self) -> None:
        row = _rows([_lea(1, self.ARRAY)], self._data())["rows"][0]
        said = "refers to 1 table of 4 texts, read up to the first entry that is no text (ev_0007);"
        assert said in artefact_index.row_line(row, "ev_0007")
        stated = {"at": "0x1", "entries": 1, "texts": ["one"], "sources": [artefact_index.SELF]}
        both = row | {"text_tables": [*row["text_tables"], stated]}
        line = artefact_index.row_line(both, "ev_0007")
        assert "refers to 1 table of 1 text (ev_0007), 1 table of 4 texts, read up to" in line

    @pytest.mark.parametrize("entries", ["many", None, [3], {"n": 3}, -3, True, 2.5])
    def test_a_row_whose_entries_are_no_number_is_still_said(self, entries: Any) -> None:
        row = {"function": "0x1", "text_tables": [{"at": "0x2", "entries": entries, "texts": []}]}
        assert "1 table of 0 texts" in artefact_index.row_line(row, "ev_0007")


class TestCodeOfTwoKindsInOneFile:
    """Code the function table does not cover is read as in a file without one."""

    TEXT = b"\0Installation could not finish\0".ljust(0x20, b"\0")

    def test_c_code_beside_covered_code(self) -> None:
        text = DATA + len(GO) + 1
        own = [_lea(0, DATA + len(GO) + 0x20 + TWO[0]), _count(3, 3)]
        linked = [
            *(_lea(8, text), _count(9, 16), CALL_NEXT),
            *(_lea(3, text), _count(1, 2)),
        ]
        # The table's last function is the one byte after the program's own.
        bodies = [own, [], linked]
        answer = artefact_index.index_image(_image(bodies, GO + self.TEXT + GLUED, covered=1))
        assert _texts(answer) == [("two", 3), ("Installation could not finish", None)]
        assert [row.get("own_code") for row in answer["rows"]] == [True, None]

    def test_a_table_the_file_only_carries_says_nothing_of_its_code(self) -> None:
        body = [_lea(8, DATA + 1), _count(9, 16)]
        whole = [("Installation could not finish", None)]
        # Another program's: its functions start where none of this one's does.
        table = _own_table([(CODE + 0x40, CODE + 0x80)], BASE, True, NEW)
        assert _texts(_rows(body, self.TEXT + table)) == whole
        # One that would fit, past every section.
        image = _image([body], self.TEXT)
        fits = _own_table([(CODE, image.function_ends[0])], BASE, True, NEW)
        assert _texts(artefact_index.index_image(_image([body], self.TEXT + fits))) != whole
        image.data += fits
        assert _texts(artefact_index.index_image(image)) == whole


class TestAFileThatCountsItsTexts:
    """Its functions are those of the table it carries, whatever that table's layout."""

    @pytest.mark.parametrize("layout", LAYOUTS)
    @pytest.mark.parametrize("is64", [True, False])
    def test_in_every_layout_of_the_table(self, layout: str, is64: bool) -> None:
        where = DATA + len(GO) + TWO[0]
        body = [_lea(0, where), _count(3, TWO[1])]
        if not is64:
            word = struct.pack("<I", 0x400000 + where)
            body = [_raw(b"\xc7\x04\x24" + word), _raw(b"\xc7\x44\x24\x04\x03\0\0\0"), CALL_NEXT]
        image = _image([body], GO + GLUED, is64, layout)
        assert _texts(artefact_index.index_image(image)) == [("two", 3)]
        # Without the table nothing shows that a text ends there.
        image = _image([body], bytes(len(GO)) + GLUED, is64)
        assert _texts(artefact_index.index_image(image)) == []


class TestTheCostStaysLinear:
    @staticmethod
    def _hold(build: Callable[[int], Image], small: int) -> None:
        assert_scales(build, small, artefact_index.index_image)

    def test_many_overlapping_counts_of_one_long_run(self) -> None:
        def build(size: int) -> Image:
            data = GO + b"\0" + b"a" * (size * 16) + b"\x01"
            body: list[Emit] = []
            for n in range(size):
                where = _place(size, len(GO) + 1 + n)
                body += [_lea(0, where), _count(3, size * 15)]
            return _image([body], data)

        def _place(size: int, inside: int) -> int:
            return _data_at([[_lea(0, 0), _count(3, 0)] * size]) + inside

        answer = artefact_index.index_image(build(500))
        assert answer[artefact_index.TEXTS_UNREAD] > 0
        assert "not read or not listed whole" in artefact_index.head_text(answer, 1)
        self._hold(build, 500)

    def test_many_parts_of_one_long_run_in_a_file_that_shows_no_counts(self) -> None:
        def build(size: int) -> Image:
            where = _data_at([[_lea(1, 0), _count(2, 0)] * size])
            body = [
                emit for n in range(size) for emit in (_lea(1, where + 2 + 3 * n), _count(2, 3))
            ]
            return _image([body], b"\0" + b"a" * (size * 16) + b"\0")

        self._hold(build, 500)

    def test_many_overlapping_slice_headers(self) -> None:
        def build(size: int) -> Image:
            where = _data_at([[_lea(0, 0)] * size])
            array, headers = where + 0x20, where + 0x20 + 16 * size
            data = GLUED.ljust(0x20, b"\0") + _pointers(where + 4, 3, where + 7, 11) * (size // 2)
            for n in range(size):
                data += _pointers(array + 16 * n, size - n, size - n)
            return _image([[_lea(0, headers + 24 * n) for n in range(size)]], data)

        self._hold(build, 1000)

    def test_a_reference_to_every_entry_of_a_long_array(self) -> None:
        def build(size: int) -> Image:
            where = _data_at([[_lea(0, 0)] * (size // 8)])
            data = GLUED.ljust(0x20, b"\0") + _pointers(where + 4, 3, where + 7, 11) * (size // 2)
            return _image([[_lea(0, where + 0x20 + 128 * n) for n in range(size // 8)]], data)

        self._hold(build, 2000)

    def test_many_blank_entries_at_the_end_of_many_open_tables(self) -> None:
        def build(size: int) -> Image:
            where = _data_at([[_lea(1, 0)] * (size // 8)])
            data = b"\0GET\0  \0".ljust(0x20, b"\0")
            data += _pointers(where + 1, where + 1) + _pointers(where + 5) * size
            return _image([[_lea(1, where + 0x20 + 64 * n) for n in range(size // 8)]], data)

        self._hold(build, 4000)

    def test_blank_entries_at_the_end_of_an_open_table_many_functions_refer_to(self) -> None:
        def build(size: int) -> Image:
            where = _data_at([[_lea(1, 0)]] * size)
            data = b"\0GET\0  \0".ljust(0x20, b"\0")
            data += _pointers(where + 1, where + 1) + _pointers(where + 5) * size
            return _image([[_lea(1, where + 0x20)]] * size, data)

        self._hold(build, 1000)

    def test_many_headers_into_one_long_run_in_other_code(self) -> None:
        def build(size: int) -> Image:
            where = _data_at([[_lea(1, 0)]])
            data = (b"\0" + b"a" * (size * 16)).ljust(size * 16 + 8, b"\0")
            data += b"".join(_pointers(where + 1 + 3 * n, 3) for n in range(size))
            return _image([[_lea(1, where + size * 16 + 8)]], data)

        self._hold(build, 1000)

    def test_many_counts_over_one_array_with_empty_entries(self) -> None:
        def build(size: int) -> Image:
            where = _data_at([[_lea(0, 0), _count(3, 0)] * size])
            data = GO + GLUED.ljust(0x20, b"\0")
            text = where + len(GO) + 1
            data += (_pointers(text, 3) + bytes(16)) * size
            array = where + len(GO) + 0x20
            body = [emit for n in range(size) for emit in (_lea(0, array), _count(3, size + n))]
            return _image([body], data)

        self._hold(build, 500)

    def test_a_long_table_many_functions_refer_to(self) -> None:
        def build(size: int) -> Image:
            where = _data_at([[_lea(0, 0)]] * size)
            data = GLUED.ljust(0x20, b"\0") + _pointers(where + 4, 3, where + 7, 11) * size
            return _image([[_lea(0, where + 0x20)]] * size, data)

        answer = artefact_index.index_image(build(1000))
        written = [len(row["text_tables"][0]["texts"]) for row in answer["rows"]]
        assert len(written) == 1000 and written[0] > 0 and written[-1] == 0
        assert answer[artefact_index.TEXTS_UNREAD] == written.count(0)
        self._hold(build, 500)
