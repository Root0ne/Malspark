"""A list of texts is stated only where it is one on every path; else it is counted or said so.

Rows of structures begin as lists of texts do, so what settles it is the room the frame has:
each image is laid out in memory by the test, with the shapes compiled programs have.
"""

from __future__ import annotations

import json
import struct
from typing import Any

import pytest

from malspark.agents.listing_notes import _list_words
from malspark.analysis.program_map import _lists
from malspark.tools import artefact_index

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
        held = "(as the file holds it; the section is writable)"
        said = f'the list "first part" {held}, "second part" {held}'
        assert _list_words(one, "", True).endswith(said)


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
        said = 'the list "first part", (not read here; the list ends there if it is null)'
        assert _list_words(one, "", True).endswith(said)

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
        assert stated[-1]["items"] == [{"made_from": ["first part", None]}, "program"]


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
