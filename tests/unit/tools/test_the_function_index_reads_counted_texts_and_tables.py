"""A text is read where its length is counted, and a table of texts is read as one.

Each image is laid out in memory by the test: one function a list of
instructions written by hand, and a data section of texts, headers and arrays.
No PE file and no real program. A program "that counts its texts" is one whose
data starts with a Go function table's header.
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


def _go_header(word: int = 8, magic: bytes = b"\xd1\x08\x89\xd7") -> bytes:
    """A Go function table of two functions: its header and its entries, any magic number."""
    size = 8 + 8 * word
    numbers = (2, 1, 0, size, size + 8, size + 16, size + 24, size + 32)
    header = magic + bytes([0, 0, 1, word]) + struct.pack("<8Q" if word == 8 else "<8I", *numbers)
    return header + bytes(32) + struct.pack("<5I", 0, 0, 16, 0, 0x1000) + bytes(4)


GO = _go_header()


def _data_at(emitters: list[list[Emit]]) -> int:
    """Where the data section stands: past the code, whatever its size."""
    size = sum(len(emit(0)) for body in emitters for emit in body) + len(emitters)
    return CODE + (size // 0x1000 + 1) * 0x1000


def _image(bodies: list[list[Emit]], data: bytes, is64: bool = True) -> Image:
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
        stated = [read.tables[int(cell["at"], 16)].stated for cell in cells]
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
        answer = _rows(body, self._data() + _go_header())
        assert answer["rows"][0]["direct"] == 4
        assert _texts(answer) == [("three words", 11)]
        assert _tables(answer) == [(self.ARRAY, 4, self.TEXTS)]

    def test_a_long_table_keeps_its_first_texts_and_its_whole_count(self) -> None:
        entries = 100_000
        data = GLUED.ljust(0x20, b"\0") + _pointers(DATA + 1, 3, DATA + 4, 3) * (entries // 2)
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
        said = "refers to 1 table of 4 texts as far as entries hold up (ev_0007);"
        assert said in artefact_index.row_line(row, "ev_0007")
        stated = {"at": "0x1", "entries": 1, "texts": ["one"], "sources": [artefact_index.SELF]}
        both = row | {"text_tables": [*row["text_tables"], stated]}
        line = artefact_index.row_line(both, "ev_0007")
        assert "refers to 1 table of 1 text (ev_0007), 1 table of 4 texts as far as" in line

    @pytest.mark.parametrize("entries", ["many", None, [3], {"n": 3}, -3, True, 2.5])
    def test_a_row_whose_entries_are_no_number_is_still_said(self, entries: Any) -> None:
        row = {"function": "0x1", "text_tables": [{"at": "0x2", "entries": entries, "texts": []}]}
        assert "1 table of 0 texts" in artefact_index.row_line(row, "ev_0007")


class TestCodeOfTwoKindsInOneFile:
    """Code the function table does not cover is read as in a file without one."""

    TEXT = b"\0Installation could not finish\0"

    @staticmethod
    def _covering(begin: int, end: int) -> bytes:
        """A function table of one function, from ``begin`` to ``end``."""
        size = 72
        numbers = (1, 1, 0, size, size + 8, size + 16, size + 24, size + 32)
        header = b"\xf1\xff\xff\xff\0\0\1\x08" + struct.pack("<8Q", *numbers)
        pairs = struct.pack("<3I", begin - CODE, 0, end - CODE)
        return (header + bytes(32) + pairs).ljust(120, b"\0")

    def test_c_code_beside_covered_code(self) -> None:
        own = [_lea(0, DATA + 120 + 0x20 + TWO[0]), _count(3, 3)]
        size = sum(len(emit(0)) for emit in own) + 1
        linked = [
            *(_lea(8, DATA + 121), _count(9, 16), CALL_NEXT),
            *(_lea(3, DATA + 121), _count(1, 2)),
        ]
        data = self._covering(CODE, CODE + size) + self.TEXT.ljust(0x20, b"\0") + GLUED
        answer = artefact_index.index_image(_image([own, linked], data))
        assert _texts(answer) == [("two", 3), ("Installation could not finish", None)]

    def test_a_table_the_file_only_carries_says_nothing_of_its_code(self) -> None:
        body = [_lea(8, DATA + 1), _count(9, 16)]
        whole = [("Installation could not finish", None)]
        # Another program's: its functions start where none of this one's does.
        table = self._covering(CODE + 0x40, CODE + 0x80)
        assert _texts(_rows(body, self.TEXT.ljust(0x20, b"\0") + table)) == whole
        # One that would fit, past every section.
        image = _image([body], self.TEXT.ljust(0x400, b"\0"))
        image.data += self._covering(CODE, CODE + 0x100)
        assert data_texts.counted_code(image) == ()
        assert _texts(artefact_index.index_image(image)) == whole

    def test_the_entry_point_shows_whose_the_table_is(self) -> None:
        image = _image([[NOP]], self._covering(CODE + 0x40, CODE + 0x80))
        assert data_texts.counted_code(image) == ()
        assert data_texts.counted_code(image, CODE + 0x40) == ((CODE + 0x40, CODE + 0x80),)
        assert data_texts.counted_code(image, CODE + 0x44) == ()


class TestAFileThatCountsItsTexts:
    @pytest.mark.parametrize("word", [4, 8])
    def test_a_go_function_table_whatever_its_magic(self, word: int) -> None:
        image = _image([[NOP]], _go_header(word), is64=word == 8)
        assert data_texts.counted_code(image) == ((CODE, CODE + 0x1000),)

    def test_without_a_text_start_and_the_oldest_layout(self) -> None:
        size = 8 + 7 * 8
        offsets = (2, 1, size, size + 8, size + 16, size + 24, size + 32)
        table = struct.pack("<4Q", BASE + CODE, 0, BASE + CODE + 16, 0)
        table += struct.pack("<Q", BASE + CODE + 0x1000)
        held = b"\xfa\xff\xff\xff\0\0\1\x08" + struct.pack("<7Q", *offsets) + bytes(32) + table
        assert data_texts.counted_code(_image([[NOP]], held))
        oldest = b"\xfb\xff\xff\xff\0\0\1\x08" + struct.pack("<Q", 2) + table + bytes(64)
        assert data_texts.counted_code(_image([[NOP]], oldest))
        assert not data_texts.counted_code(_image([[NOP]], b"\xf0" + oldest[1:]))

    @pytest.mark.parametrize(
        "numbers",
        [
            (0, 1, 0, 72, 80, 88, 96, 104),  # no function
            (1 << 60, 1, 0, 72, 80, 88, 96, 104),
            (2, 1, 0, 72, 80, 80, 96, 104),  # offsets not in order
            (2, 1, 0, 72, 80, 88, 96, 1 << 40),
            (2, 1, 0, 8, 80, 88, 96, 104),  # an offset inside the header
        ],
    )
    def test_numbers_that_do_not_hold_up_are_no_table(self, numbers: tuple[int, ...]) -> None:
        held = b"\xf1\xff\xff\xff\0\0\1\x08" + struct.pack("<8Q", *numbers) + bytes(128)
        assert not data_texts.counted_code(_image([[NOP]], held))
        assert not data_texts.counted_code(_image([[NOP]], held[:40]))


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
            data = GLUED.ljust(0x20, b"\0") + _pointers(where + 1, 3, where + 4, 3) * (size // 2)
            for n in range(size):
                data += _pointers(array + 16 * n, size - n, size - n)
            return _image([[_lea(0, headers + 24 * n) for n in range(size)]], data)

        self._hold(build, 1000)

    def test_a_reference_to_every_entry_of_a_long_array(self) -> None:
        def build(size: int) -> Image:
            where = _data_at([[_lea(0, 0)] * (size // 8)])
            data = GLUED.ljust(0x20, b"\0") + _pointers(where + 1, 3, where + 4, 3) * (size // 2)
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

    def test_a_long_table_many_functions_refer_to(self) -> None:
        def build(size: int) -> Image:
            where = _data_at([[_lea(0, 0)]] * size)
            data = GLUED.ljust(0x20, b"\0") + _pointers(where + 1, 3, where + 4, 3) * size
            return _image([[_lea(0, where + 0x20)]] * size, data)

        answer = artefact_index.index_image(build(1000))
        written = [len(row["text_tables"][0]["texts"]) for row in answer["rows"]]
        assert len(written) == 1000 and written[0] > 0 and written[-1] == 0
        assert answer[artefact_index.TEXTS_UNREAD] == written.count(0)
        self._hold(build, 500)

    def test_many_headers_that_could_start_a_function_table(self) -> None:
        held = b"\xf1\xff\xff\xff\0\0\1\x08"
        assert_scales(lambda size: _image([[NOP]], held * size), 5000, data_texts.counted_code)
