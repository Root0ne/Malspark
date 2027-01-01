"""A list of texts is stated only where it is one on every path; else it is counted or said so.

Rows of structures begin as lists of texts do, so what settles it is the room the frame has:
each image is laid out in memory by the test, with the shapes compiled programs have.
"""

from __future__ import annotations

import json
import struct
from typing import Any

import pytest

from malspark.analysis.handed_calls import CallWords
from malspark.analysis.program_map import ProgramMap, _lists
from malspark.tools import artefact_index
from tests.linear_cost import assert_scales

from .test_a_function_hands_a_list_of_texts_to_a_call import (
    BOTH,
    CALLEE,
    COUNTED,
    DATA,
    E_FIRST,
    E_PROGRAM,
    E_SECOND,
    ENDED,
    FIRST,
    RAX,
    RCX,
    RDI,
    RDX,
    SECOND,
    _call,
    _hand,
    _image,
    _pointers_at,
    _slot,
    _text,
    _unknown,
    _writable_image,
)
from .test_the_function_index_reads_counted_texts_and_tables import (
    BASE,
    CODE,
    Emit,
    _count,
    _lea,
    _raw,
    _store,
    _store_count,
)


def _room(size: int) -> Emit:
    """``sub rsp, size``."""
    return _raw(b"\x48\x81\xec" + struct.pack("<I", size))


def _read(
    *bodies: list[Emit], data: bytes = COUNTED, is64: bool = True, writable: bool = False
) -> tuple[list[dict[str, Any]], int]:
    """The lists stated of the functions behind the callee, and how many are only counted."""
    laid_out = (_writable_image if writable else _image)([CALLEE, *bodies], data, is64)
    answer = artefact_index.index_image(laid_out)
    stated = [one for row in answer["rows"] for one in row.get("text_lists", [])]
    return stated, answer.get(artefact_index.LISTS_UNSURE, 0)


def _put(slot: int, value: int) -> Emit:
    """x86: ``mov dword [ebp+slot], value``."""
    return _raw(b"\xc7\x45" + struct.pack("<bI", slot, value))


# The first of the rows is set last; what set the others is not beside it.
ROWS = {
    "another function sets the other rows": [
        *(_room(0x40), _slot(RAX, 0x20), _call(), *BOTH, *_hand(2)),
    ],
    "a moving pointer sets all of them first": [
        # mov [rax], rbx; add rax, 8; jne back
        *(_room(0x40), _slot(RAX, 0), _raw(b"\x48\x89\x18\x48\x83\xc0\x08\x75\xf7")),
        *(*BOTH, *_hand(2)),
    ],
    "they stand in a structure another function sets": [
        *(_room(0x50), _slot(RAX, 0), _call()),
        *(_lea(RDX, DATA + FIRST[0]), _store(RDX, 0x10), _store_count(FIRST[1], 0x18)),
        *_hand(1, slot=0x10),
    ],
    "a text and a number a row, the second text not read": [
        *(_room(0x30), *_text(0, FIRST), *_unknown(1), *_unknown(2), *_hand(2)),
    ],
}


@pytest.mark.parametrize("name", list(ROWS))
def test_rows_the_frame_has_room_for_are_counted(name: str) -> None:
    assert _read(ROWS[name]) == ([], 1)


def test_the_same_list_in_a_frame_with_no_room_for_rows_is_stated() -> None:
    ((one,), unsure) = _read([_room(0x38), *BOTH, *_hand(2)])
    assert (one["items"], unsure) == (["first part", "second part"], 0)


def test_long_lists_of_two_lengths_do_not_show_what_a_callee_takes() -> None:
    """Arrays of three and of four rows, of which the first half is set last."""

    def body(number: int) -> list[Emit]:
        texts = [emit for n in range(number) for emit in _text(n, FIRST)]
        before = [*_unknown(number), _raw(b"\x74\x00")]
        return [_room(32 * number), *before, *texts, *_hand(number)]

    assert _read(body(3), body(4)) == ([], 2)


def test_rows_in_the_caller_s_frame_are_counted() -> None:
    """x86: an argument handed by value, which no return address stands behind."""
    texts = [_put(8, 0x400000 + DATA + E_FIRST), _put(12, 0x400000 + DATA + E_SECOND)]
    # push 2; lea eax, [ebp+8]; push eax; call; add esp, 8
    hand = [_raw(b"\x6a\x02\x8d\x45\x08\x50"), _call(), _raw(b"\x83\xc4\x08")]
    body = [_raw(b"\x55\x8b\xec"), *texts, *hand]
    assert _read(body, data=ENDED, is64=False) == ([], 1)


def test_a_sure_list_does_not_vouch_for_a_callee_that_takes_any_rows() -> None:
    """A sorter is handed three names by one function and three rows of two by another."""

    def body(room: int, texts: list[int]) -> list[Emit]:
        return [_room(room), *_pointers_at(texts), _slot(RCX, 0x30), _count(RDX, 3), _call()]

    names = body(0x50, [E_FIRST, E_SECOND, E_PROGRAM])
    rows = body(0x68, [E_FIRST, E_SECOND] * 3)
    ((one,), unsure) = _read(names, rows, data=ENDED)
    assert (one["items"], unsure) == (["first part", "second part", "program"], 1)


def _marked(text: str) -> dict[str, Any]:
    return {"text": text, "section_writable": True}


class TestATextTheProgramMayWrite:
    BODY = [_room(0x48), *_pointers_at([E_FIRST, E_SECOND]), _slot(RCX, 0x30), _call()]

    def test_is_stated_as_the_file_holds_it(self) -> None:
        ((one,), _unsure) = _read(self.BODY, data=ENDED, writable=True)
        assert one["items"] == [_marked("first part"), _marked("second part")]
        ((one,), _unsure) = _read(self.BODY, data=ENDED)
        assert one["items"] == ["first part", "second part"]

    def test_is_said_as_that_beside_a_listing(self) -> None:
        ((cell,), _unsure) = _read(self.BODY, data=ENDED, writable=True)
        (one,) = _lists({"text_lists": [json.loads(json.dumps(cell))]}, 0x1000)
        assert one.texts == {"first part", "second part"}
        held = "<as the file holds it, the program may change it>"
        said = CallWords([one], ProgramMap()).words(one)
        assert said == f'`"first part" {held} "second part" {held}`'


class TestAListAnEntryMayEnd:
    """An entry before the null that was not read may be null itself on a path."""

    # The second entry is loaded through a register nothing is known of.
    TWO = [
        *(_room(0x48), _lea(RAX, DATA + E_FIRST), _store(RAX, 0x28)),
        *(_raw(b"\x49\x8b\x03"), _store(RAX, 0x30)),
    ]

    def test_it_is_said_at_the_entry(self) -> None:
        ((cell,), _unsure) = _read(
            [*self.TWO, _store_count(0, 0x38), _slot(RCX, 0x28), _call()], data=ENDED
        )
        assert (cell["items"], cell["ends_at_null"]) == (["first part", None], True)
        (one,) = _lists({"text_lists": [cell]}, 0x1000)
        said = CallWords([one], ProgramMap()).words(one)
        assert said == '`"first part" {1} <or the end of the list>`'

    def test_a_list_of_texts_alone_and_one_with_its_number_say_nothing(self) -> None:
        ((one,), _unsure) = _read(TestATextTheProgramMayWrite.BODY, data=ENDED)
        assert "ends_at_null" not in one
        body = [_room(0x40), *self.TWO[1:], _slot(RCX, 0x28), _count(RDX, 2), _call()]
        ((one,), _unsure) = _read(body, data=ENDED)
        assert one["items"] == ["first part", None]
        assert "ends_at_null" not in one

    def test_a_result_is_not_said_to_be_made_from_what_stands_behind_it(self) -> None:
        behind = [_lea(RAX, DATA + E_SECOND), _store(RAX, 0x38), _store_count(0, 0x40)]
        body = [*self.TWO, *behind, _slot(RCX, 0x28), _call(), _store(RAX, 0x30)]
        body += [_lea(RAX, DATA + E_PROGRAM), _store(RAX, 0x38)]
        body += [_slot(RCX, 0x30), _count(RDX, 2), _call()]
        stated, _unsure = _read(body, data=ENDED)
        # The second entry is in both lists: the same value, and no more is known of it.
        made = {"made_by": hex(BASE + CODE), "made_from": ["first part", {"value": 1}]}
        assert stated[0]["items"][:2] == ["first part", {"value": 1}]
        assert stated[-1]["items"] == [made, "program"]


@pytest.mark.parametrize(
    "member",
    [
        [_lea(RAX, DATA + E_PROGRAM), _store(RAX, 0x48)],
        [_store(9, 0x48)],  # a value this reading does not follow
        [_raw(b"\xc7\x44\x24\x48\x01\x00\x00\x00")],  # mov dword [rsp+0x48], 1
    ],
    ids=["a text", "a value not read", "half a word"],
)
def test_a_structure_that_holds_more_behind_its_null_is_counted(member: list[Emit]) -> None:
    texts = _pointers_at([E_FIRST, E_SECOND])
    hand = [_slot(RCX, 0x30), _call()]
    assert _read([_room(0x58), *texts, *member, *hand], data=ENDED) == ([], 1)
    assert _read([_room(0x58), *member, *texts, *hand], data=ENDED) == ([], 1)
    ((one,), unsure) = _read([_room(0x58), *texts, *hand], data=ENDED)
    assert (one["items"], unsure) == (["first part", "second part"], 0)


def test_a_register_saved_behind_the_null_is_no_member() -> None:
    body = [_raw(b"\x53"), _room(0x48), *_pointers_at([E_FIRST, E_SECOND])]  # push rbx
    ((one,), unsure) = _read([*body, _slot(RCX, 0x30), _call()], data=ENDED)
    assert (one["items"], unsure) == (["first part", "second part"], 0)


@pytest.mark.parametrize("number", [3, 0x800])
def test_a_list_beside_a_larger_number_is_counted(number: int) -> None:
    body = [_room(0x48), *_pointers_at([E_FIRST, E_SECOND]), _slot(RCX, 0x30)]
    assert _read([*body, _count(RDX, number), _call()], data=ENDED) == ([], 1)


def test_an_x86_list_addressed_by_esp_after_a_call_is_counted() -> None:
    def put(slot: int, value: int) -> Emit:
        return _raw(b"\xc7\x44\x24" + struct.pack("<bI", slot, value))

    texts = [put(0, 0x400000 + DATA + E_FIRST), put(4, 0x400000 + DATA + E_SECOND), put(8, 0)]
    hand = [_raw(b"\x8d\x04\x24\x50"), _call(), _raw(b"\x83\xc4\x04")]
    room = _raw(b"\x83\xec\x0c")
    ((one,), unsure) = _read([room, *texts, *hand], data=ENDED, is64=False)
    assert (one["items"], unsure) == (["first part", "second part"], 0)
    assert _read([room, _call(), *texts, *hand], data=ENDED, is64=False) == ([], 1)


@pytest.mark.parametrize("take", [b"\x89\xe0", b"\x8b\xc4", b"\x89\xe6", b"\x8b\xfc"])
def test_an_x86_list_whose_address_is_the_stack_pointer_s_is_read(take: bytes) -> None:
    """``mov reg, esp``, in both encodings, where a compiler hands on the frame's lowest slot."""
    register = take[1] & 7 if take[0] == 0x89 else (take[1] >> 3) & 7

    def body(*behind: Emit) -> list[Emit]:
        slots = [0x400000 + DATA + E_FIRST, 0x400000 + DATA + E_SECOND, 0]
        texts = [
            _raw(b"\xc7\x44\x24" + struct.pack("<bI", 4 * n, slot)) for n, slot in enumerate(slots)
        ]
        hand = [_raw(take + bytes([0x50 | register])), _call(), _raw(b"\x83\xc4\x04")]
        return [_raw(bytes([0x83, 0xEC, 0x0C + 4 * len(behind)])), *texts, *behind, *hand]

    ((one,), unsure) = _read(body(), data=ENDED, is64=False)
    assert (one["items"], unsure) == (["first part", "second part"], 0)
    # mov [esp+12], ecx: what stands behind the null may be a structure's member.
    member = _raw(b"\x89\x4c\x24\x0c")
    assert _read(body(member), data=ENDED, is64=False) == ([], 1)


def test_the_code_past_the_bound_is_not_read_and_is_counted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    body = [_room(0x38), *BOTH, *_hand(2)]
    size = sum(len(emit(0)) for emit in body) + 1
    image = _image([CALLEE, body, [*body, *_text(0, SECOND)]], COUNTED)
    monkeypatch.setattr(artefact_index, "LISTS_CODE_READ", size)
    answer = artefact_index.index_image(image)
    assert sum(len(row.get("text_lists", [])) for row in answer["rows"]) == 1
    left = sum(len(emit(0)) for emit in _text(0, SECOND)) + size
    assert answer[artefact_index.LISTS_UNREAD] == {"functions": 1, "bytes": left}
    said = artefact_index.head_text(answer, 1)
    assert f"; 1 function was not read for lists of texts handed to calls: their {left}" in said


# {"first part", "second part", null} from 0x30 on, handed on; its next member would be at 0x48.
PAIR = [*_pointers_at([E_FIRST, E_SECOND]), _slot(RCX, 0x30), _call()]
STATED = ["first part", "second part"]
BRANCH = _raw(b"\x74\x00")  # je to the next instruction


def _pair(*before: Emit, room: int = 0x58, pair: list[Emit] = PAIR) -> tuple[list[Any], int]:
    """The entries of the lists stated of a function that does ``before`` first."""
    stated, unsure = _read([_room(room), *before, *pair], data=ENDED)
    return [one["items"] for one in stated], unsure


class TestAStructureSetInParts:
    def test_a_member_another_block_sets_is_seen(self) -> None:
        assert _pair(_store(9, 0x48), BRANCH) == ([], 1)
        assert _pair(BRANCH) == ([STATED], 0)
        assert _pair(_store(9, 0x50), BRANCH) == ([STATED], 0)

    def test_one_a_later_block_sets_is_seen(self) -> None:
        assert _pair(pair=[*PAIR, BRANCH, _store(9, 0x48)]) == ([], 1)

    @pytest.mark.parametrize("slot", [0x28, 0x30])
    def test_one_an_earlier_call_may_have_set_is_seen(self, slot: int) -> None:
        assert _pair(_slot(RCX, slot), _call()) == ([], 1)
        assert _pair(_slot(RCX, slot), _call(), BRANCH) == ([], 1)

    def test_a_call_handed_what_stands_above_the_list_or_no_address_sets_none(self) -> None:
        assert _pair(_slot(RCX, 0x50), _call()) == ([STATED], 0)
        assert _pair(_count(RCX, 1), _call()) == ([STATED], 0)

    def test_a_later_call_sets_none_unless_a_path_leads_back(self) -> None:
        later = [*PAIR, _slot(RCX, 0x28), _call()]
        assert _pair(pair=later) == ([STATED], 0)
        size = sum(len(emit(0)) for emit in later) + 2
        assert _pair(pair=[*later, _raw(bytes([0x75, 256 - size]))]) == ([], 1)

    def test_the_same_list_handed_on_twice_is_stated_twice(self) -> None:
        assert _pair(*PAIR) == ([STATED, STATED], 0)

    def test_a_result_is_not_said_to_be_made_from_a_structure(self) -> None:
        texts = [*_pointers_at([E_FIRST, E_SECOND], 0x28), _slot(RCX, 0x28), _call()]
        name = [_lea(RAX, DATA + E_PROGRAM), _store(RAX, 0x50), _slot(RCX, 0x48)]
        body = [*texts, _store(RAX, 0x48), *name, _count(RDX, 2), _call()]
        made = {"made_by": hex(BASE + CODE), "made_from": STATED}
        assert _pair(pair=body) == ([[made, "program"]], 1)
        assert _pair(_store(9, 0x40), BRANCH, pair=body) == (
            [[{"made_by": made["made_by"]}, "program"]],
            1,
        )


class TestARegisterPushedBehindTheNull:
    """x86: the texts pushed one by one, and before them what stands behind the null."""

    @staticmethod
    def _pushed(*before: bytes) -> tuple[list[Any], int]:
        push = [_raw(b"\x68" + struct.pack("<I", 0x400000 + DATA + at)) for at in (20, 9)]
        # lea eax, [esp]; push eax; call; add esp, 4
        hand = [_raw(b"\x8d\x04\x24\x50"), _call(), _raw(b"\x83\xc4\x04")]
        body = [_raw(b"".join(before)), _raw(b"\x6a\x00"), *push, *hand]
        stated, unsure = _read(body, data=ENDED, is64=False)
        return [one["items"] for one in stated], unsure

    @pytest.mark.parametrize("push", [b"\x53", b"\x55", b"\x56", b"\x57"])
    def test_one_the_callee_has_to_save_is_no_member(self, push: bytes) -> None:
        assert self._pushed(push) == ([STATED], 0)

    @pytest.mark.parametrize("push", [b"\x50", b"\x51", b"\x52"])
    def test_any_other_may_be_one(self, push: bytes) -> None:
        assert self._pushed(push) == ([], 1)

    def test_one_the_function_has_written_is_one(self) -> None:
        assert self._pushed(b"\x8b\x1b", b"\x53") == ([], 1)  # mov ebx, [ebx]; push ebx

    def test_a_word_of_memory_is_one(self) -> None:
        assert self._pushed(b"\xff\x33") == ([], 1)  # push dword [ebx]


@pytest.mark.parametrize(
    ("guard", "stated"),
    [
        (b"\x65\x48\x8b\x04\x25\x28\x00\x00\x00", True),  # mov rax, gs:[0x28]
        (b"\x64\x48\x8b\x04\x25\x28\x00\x00\x00", True),  # mov rax, fs:[0x28]
        (b"\x48\x8b\x03\x48\x33\xc4", True),  # mov rax, [rbx]; xor rax, rsp
        (b"\x48\x8b\x03\x48\x33\xc1", False),  # mov rax, [rbx]; xor rax, rcx
        (b"\x48\x8b\x03", False),
        # The guard's register, written again.
        (b"\x65\x48\x8b\x04\x25\x28\x00\x00\x00\x48\x8b\x03", False),
    ],
    ids=["gs", "fs", "mixed with rsp", "mixed with another", "a word", "written again"],
)
def test_the_guard_of_the_stack_is_no_member(guard: bytes, stated: bool) -> None:
    kept = [_raw(guard), _store(RAX, 0x48)]
    assert _pair(*kept) == (([STATED], 0) if stated else ([], 1))


class TestANumberThatIsNoCount:
    """``{a, b, flag}`` whose flag is the number of its texts, handed on beside it."""

    HAND = [_slot(RCX, 0x30), _count(RDX, 2), _call()]
    TEXTS = _pointers_at([E_FIRST, E_SECOND])[:-1]

    def _numbered(self, *before: Emit) -> tuple[list[Any], int]:
        return _pair(*before, room=0x48, pair=[*self.TEXTS, *self.HAND])

    def test_a_list_with_nothing_or_a_null_behind_it_is_stated(self) -> None:
        assert self._numbered() == ([STATED], 0)
        assert self._numbered(_store_count(0, 0x40)) == ([STATED], 0)

    def test_one_with_something_else_behind_it_is_counted(self) -> None:
        assert self._numbered(_store_count(2, 0x40)) == ([], 1)
        assert self._numbered(_store(9, 0x40)) == ([], 1)
        assert self._numbered(_store(9, 0x40), BRANCH) == ([], 1)
        # A null on one path only.
        assert self._numbered(_store(9, 0x40), _store_count(0, 0x40)) == ([], 1)


class TestWhatIsNoGuardOfTheStack:
    """Only the guard, and on x86 the chain of handlers, is left out of what is stored."""

    # mov rax, [rbx]; xor rax, rsp: the way one is read that is kept in the data.
    MIXED = [_raw(b"\x48\x8b\x03\x48\x33\xc4")]

    def test_what_a_call_leaves_in_the_guard_s_register(self) -> None:
        assert _pair(*self.MIXED, _store(RAX, 0x50), _call(), _store(RAX, 0x48)) == ([], 1)
        assert _pair(*self.MIXED, _store(RAX, 0x48), _call()) == ([STATED], 0)

    @pytest.mark.parametrize("at", [0x18, 0x30, 0x60])
    def test_another_word_that_stands_beside_it(self, at: int) -> None:
        load = _raw(b"\x65\x48\x8b\x04\x25" + struct.pack("<I", at))  # mov rax, gs:[at]
        assert _pair(load, _store(RAX, 0x48)) == ([], 1)

    def test_half_of_it_or_one_through_a_register(self) -> None:
        for load in (b"\x65\x8b\x04\x25\x28\x00\x00\x00", b"\x65\x48\x8b\x43\x28"):
            assert _pair(_raw(load), _store(RAX, 0x48)) == ([], 1)

    @pytest.mark.parametrize(
        ("load", "stated"),
        [
            (b"\x65\xa1\x14\x00\x00\x00", True),  # mov eax, gs:[0x14]
            (b"\x64\xa1\x00\x00\x00\x00", True),  # mov eax, fs:[0]
            (b"\x64\x8b\x05\x00\x00\x00\x00", True),
            (b"\x64\xa1\x18\x00\x00\x00", False),
            (b"\x64\x8b\x05\x30\x00\x00\x00", False),
        ],
    )
    def test_on_x86(self, load: bytes, stated: bool) -> None:
        found = TestARegisterPushedBehindTheNull._pushed(load, b"\x50")
        assert found == (([STATED], 0) if stated else ([], 1))

    @pytest.mark.parametrize(
        ("base", "stated"),
        [(b"\x48\x8d\x6c\x24\x20", True), (b"\x48\x8b\x2b", False)],
        ids=["lea rbp, [rsp+0x20]", "mov rbp, [rbx]"],
    )
    def test_one_mixed_with_rbp_only_where_that_is_a_frame_s(
        self, base: bytes, stated: bool
    ) -> None:
        mixed = _raw(b"\x48\x8b\x03\x48\x33\xc5")  # mov rax, [rbx]; xor rax, rbp
        found = _pair(_raw(base), mixed, _store(RAX, 0x48))
        assert found == (([STATED], 0) if stated else ([], 1))


# Ways the address in rax goes where a call may be handed it, each followed by a call.
HANDED = {
    "in its register": [_raw(b"\x48\x89\xc1")],  # mov rcx, rax
    "in a register the callee gives back": [_raw(b"\x48\x89\xc3")],  # mov rbx, rax
    "in the frame": [_store(RAX, 0x20)],
    "in memory": [_raw(b"\x49\x89\x03")],  # mov [r11], rax
    "past a branch": [_raw(b"\x48\x89\xc1"), BRANCH],
    "by a condition": [
        _raw(b"\x49\x0f\x44\xcb\x48\x0f\x45\xc8")
    ],  # cmove rcx, r11; cmovne rcx, rax
    "aligned": [_raw(b"\x48\x89\xc1\x48\x83\xe1\xf0")],  # mov rcx, rax; and rcx, -16
    "with a number added": [_raw(b"\x49\x01\xc3\x4c\x89\xd9")],  # add r11, rax; mov rcx, r11
    "at an index": [_raw(b"\x4a\x8d\x0c\xd8")],  # lea rcx, [rax+r11*8]
    "in a vector register": [_raw(b"\x66\x48\x0f\x6e\xc0")],  # movq xmm0, rax
}


@pytest.mark.parametrize("way", list(HANDED))
class TestAMemberWhoseOwnAddressIsHandedOn:
    def test_behind_a_null(self, way: str) -> None:
        hand = [_slot(RAX, 0x48), *HANDED[way], _call()]
        assert _pair(*hand) == ([], 1)
        assert _pair(pair=[*PAIR, *hand]) == ([], 1)

    def test_behind_a_number_of_entries(self, way: str) -> None:
        hand = [_slot(RAX, 0x40), *HANDED[way], _call()]
        numbered = [*TestANumberThatIsNoCount.TEXTS, *TestANumberThatIsNoCount.HAND]
        assert _pair(*hand, room=0x48, pair=numbered) == ([], 1)
        assert _pair(room=0x48, pair=[*numbered, *hand]) == ([], 1)

    def test_the_address_of_the_whole_and_of_another(self, way: str) -> None:
        assert _pair(_slot(RAX, 0x28), *HANDED[way], _call()) == ([], 1)
        assert _pair(_slot(RAX, 0x50), *HANDED[way], _call()) == ([STATED], 0)
        assert _pair(pair=[*PAIR, _slot(RAX, 0x28), *HANDED[way], _call()]) == ([STATED], 0)
        # What it is the address of is written before the call.
        assert _pair(_slot(RAX, 0x28), *HANDED[way], _store(9, 0x28), _call()) == ([], 1)


@pytest.mark.parametrize(
    "store",
    [b"\xf3\x48\xab", b"\x48\x89\x04\xcf", b"\x48\x89\x04\x39"],
    ids=["rep stosq", "mov [rdi+rcx*8], rax", "mov [rcx+rdi], rax"],
)
def test_a_store_of_no_stated_extent_reaches_what_stands_behind_the_null(store: bytes) -> None:
    assert _pair(_slot(RDI, 0x28), _raw(store)) == ([], 1)
    assert _pair(_slot(RDI, 0x28), _raw(store), BRANCH) == ([], 1)
    assert _pair(_slot(RDI, 0x48), _raw(store)) == ([], 1)
    assert _pair(_slot(RDI, 0x50), _raw(store)) == ([STATED], 0)


# Ways to store through an address computed from the stack or the frame pointer.
COMPUTED = {
    "add rax, rsp": b"\x48\x01\xe0\xc7\x00\x01\x00\x00\x00",  # ...; mov dword [rax], 1
    "add rax, rsp by its other form": b"\x48\x03\xc4\xc7\x00\x01\x00\x00\x00",
    "add rax, rbp": b"\x48\x8d\x6c\x24\x20\x48\x01\xe8\xc6\x40\xf0\x01",  # lea rbp, [rsp+0x20]; ...
    "cmovne rcx, rbp": b"\x48\x8d\x6c\x24\x20\x48\x0f\x45\xcd\xc6\x41\x28\x01",
}
NUMBERED = [*TestANumberThatIsNoCount.TEXTS, *TestANumberThatIsNoCount.HAND]


class TestAMemberStoredThroughAComputedAddress:
    @pytest.mark.parametrize("way", list(COMPUTED))
    def test_one_added_to_the_stack_or_the_frame_pointer(self, way: str) -> None:
        assert _pair(_raw(COMPUTED[way])) == ([], 1)

    def test_an_address_added_to_and_stored_through_with_no_call_between(self) -> None:
        # add rax, rcx; mov dword [rax], 1
        store = _raw(b"\x48\x01\xc8\xc7\x00\x01\x00\x00\x00")
        assert _pair(_slot(RAX, 0x28), store) == ([], 1)
        assert _pair(_slot(RAX, 0x48), store) == ([], 1)
        assert _pair(_slot(RAX, 0x50), store) == ([STATED], 0)

    @pytest.mark.parametrize("slot", [0x30, 0x3F, 0x47, 0x48, 0x4F])
    def test_an_indexed_store_that_begins_inside_the_list(self, slot: int) -> None:
        store = _raw(b"\xc6\x44\x04" + bytes([slot, 1]))  # mov byte [rsp+rax+slot], 1
        assert _pair(store) == ([], 1)
        assert _pair(pair=[*PAIR, store]) == ([], 1)

    def test_one_that_begins_behind_the_word_there_reaches_nothing(self) -> None:
        assert _pair(_raw(b"\xc6\x44\x04\x50\x01")) == ([STATED], 0)

    @pytest.mark.parametrize(
        ("slot", "stated"),
        [(0x28, True), (0x30, False), (0x3F, False), (0x47, False), (0x48, True)],
    )
    def test_the_displacement_beside_a_computed_address_counts(
        self, slot: int, stated: bool
    ) -> None:
        # lea rax, [rsp+rcx*4+0x60]; mov byte [rax+rdx+slot-0x60], 1
        store = b"\x48\x8d\x44\x8c\x60\xc6\x44\x10" + struct.pack("<bB", slot - 0x60, 1)
        expected = ([STATED], 0) if stated else ([], 1)
        assert _pair(_raw(store), room=0x48, pair=NUMBERED) == expected

    @pytest.mark.parametrize(
        ("slot", "stated"),
        [(0x28, True), (0x30, False), (0x3F, False), (0x47, False), (0x48, True)],
    )
    def test_the_same_beside_a_number(self, slot: int, stated: bool) -> None:
        store = _raw(b"\xc6\x44\x04" + bytes([slot, 1]))
        expected = ([STATED], 0) if stated else ([], 1)
        assert _pair(store, room=0x48, pair=NUMBERED) == expected

    def test_a_list_cleared_first_is_stated_beside_its_number(self) -> None:
        # lea rdi, [rsp+0x30]; ...; rep stosq
        clear = [_slot(RDI, 0x30), _raw(b"\x31\xc0\xf3\x48\xab")]  # xor eax, eax
        assert _pair(*clear, room=0x48, pair=NUMBERED) == ([STATED], 0)
        fill = [_slot(RDI, 0x30), _raw(b"\xf3\x48\xab")]
        assert _pair(*fill, room=0x48, pair=NUMBERED) == ([], 1)

    def test_an_address_beside_an_index_begins_no_store_at_the_list(self) -> None:
        # lea rcx, [rsp+0x30]; mov byte [rdx+rax], 1
        other = [_slot(RCX, 0x30), _raw(b"\xc6\x04\x02\x01")]
        assert _pair(*other, room=0x48, pair=NUMBERED) == ([STATED], 0)


class TestAnX86CallHandedAnAddress:
    """``{a, b, null}`` from ebp-0x10 on, and what sets the word behind it."""

    FRAME = [_raw(b"\x55\x8b\xec\x83\xec\x10")]  # push ebp; mov ebp, esp; sub esp, 0x10
    TEXTS = [_put(-16, 0x400000 + DATA + E_FIRST), _put(-12, 0x400000 + DATA + E_SECOND)]
    # lea eax, [ebp-0x10]; push eax; call; add esp, 4
    HAND = [_raw(b"\x8d\x45\xf0\x50"), _call(), _raw(b"\x83\xc4\x04")]

    def _found(self, *before: Emit) -> tuple[list[Any], int]:
        body = [*self.FRAME, *before, *self.TEXTS, _put(-8, 0), *self.HAND]
        stated, unsure = _read(body, data=ENDED, is64=False)
        return [one["items"] for one in stated], unsure

    @pytest.mark.parametrize("register", [0, 1, 2, 3, 6, 7])
    def test_in_any_register(self, register: int) -> None:
        def lea(slot: int) -> Emit:
            return _raw(b"\x8d" + struct.pack("<Bb", 0x45 | register << 3, slot))

        assert self._found(_call()) == ([STATED], 0)
        assert self._found(lea(-16), _call()) == ([], 1)
        assert self._found(lea(-4), _call()) == ([], 1)
        assert self._found(lea(-2), _call()) == ([], 1)

    def test_pushed_before_a_call_in_between(self) -> None:
        # lea eax, [ebp-0x10]; push eax; sub esp, 8; call; add esp, 8; call; add esp, 4
        between = [_raw(b"\x8d\x45\xf0\x50\x83\xec\x08"), _call(), _raw(b"\x83\xc4\x08")]
        assert self._found(*between, _call(), _raw(b"\x83\xc4\x04")) == ([], 1)

    def test_the_list_handed_on_twice(self) -> None:
        again = [*self.TEXTS, _put(-8, 0), *self.HAND]
        assert self._found(*again) == ([STATED, STATED], 0)

    def test_the_stack_pointer_put_aside_for_a_handler_is_handed_to_none(self) -> None:
        # The frame has two words more below the list: sub esp, 8; mov [ebp-0x14], esp
        aside = [_raw(b"\x83\xec\x08\x89\x65\xec"), _call()]
        assert self._found(*aside) == ([STATED], 0)

    def test_a_place_counted_from_another_stack_pointer_may_be_any(self) -> None:
        def put(slot: int, value: int) -> Emit:
            return _raw(b"\xc7\x44\x24" + struct.pack("<bI", slot, value))

        texts = [put(0, 0x400000 + DATA + E_FIRST), put(4, 0x400000 + DATA + E_SECOND), put(8, 0)]
        # sub esp, 0x10; ...; lea eax, [esp]; push eax; call; add esp, 4
        body = [_raw(b"\x83\xec\x10"), *texts, _raw(b"\x8d\x04\x24\x50"), _call()]
        body.append(_raw(b"\x83\xc4\x04"))
        ((one,), unsure) = _read([*body, _call()], data=ENDED, is64=False)
        assert (one["items"], unsure) == (STATED, 0)
        body += [_raw(b"\x8d\x44\x24\x0c\x50"), _call()]  # lea eax, [esp+0xc]; push eax
        assert _read(body, data=ENDED, is64=False) == ([], 1)


def test_many_lists_and_blocks_cost_what_their_code_does() -> None:
    def image(count: int) -> Any:
        turn = [_slot(RCX, 0x28), _call(), BRANCH, *PAIR, BRANCH]
        return _image([CALLEE, [_room(0x58), *turn * count]], ENDED)

    assert_scales(image, 300, artefact_index.index_image)


def test_many_addresses_handed_on_cost_what_their_code_does() -> None:
    """Each address goes into memory before a branch, and no call takes them."""

    def body(count: int) -> list[Emit]:
        away = _raw(b"\x49\x89\x03\x0f\x84\x00\x00\x10\x00")  # mov [r11], rax; je away
        # lea rax, [rsp+...], all above the list
        slots = [_raw(b"\x48\x8d\x84\x24" + struct.pack("<I", 8 * n)) for n in range(13, count)]
        return [emit for slot in slots for emit in (slot, away)]

    assert _pair(*body(20)) == ([STATED], 0)
    assert_scales(
        lambda count: _image([CALLEE, [_room(0x58), *body(count), *PAIR]], ENDED),
        500,
        artefact_index.index_image,
    )


@pytest.mark.parametrize(
    "turn",
    [b"\xc6\x84\x04", b"\x48\x8d\x84\x0c"],
    ids=["indexed stores", "computed addresses, each before a store"],
)
def test_many_stores_of_no_stated_extent_cost_what_their_code_does(turn: bytes) -> None:
    """All above the lists: ``mov byte [rsp+rax+n], 1``, or ``lea rax, [rsp+rcx+n]`` and a store."""

    def body(count: int) -> list[Emit]:
        store = b"\x01" if turn[0] == 0xC6 else b"\xc7\x00\x01\x00\x00\x00"
        slots = [_raw(turn + struct.pack("<I", 8 * n) + store) for n in range(13, count + 13)]
        return [*slots, *PAIR * (count // 8)]

    assert _pair(*body(8)) == ([STATED, STATED], 0)
    assert_scales(
        lambda count: _image([CALLEE, [_room(0x58), *body(count)]], ENDED),
        1000,
        artefact_index.index_image,
    )
