"""A value a program puts into a list of texts while it runs is stated by where it comes from.

Each image is laid out in memory by the test, its code written by hand. Before the function that
builds the list stand the ones it calls: one that gives back a value of its own, one that takes
its first argument and gives one back, one that saves every register and puts them back, and one
that only clears memory. What the code does not settle on every path stays not read.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.analysis.handed_calls import call_said
from malspark.analysis.program_map import MadeFrom, _lists
from malspark.reporting.own_commands import _GAP, _word
from malspark.tools import artefact_index
from tests.linear_cost import assert_scales

from .test_a_function_hands_a_list_of_texts_to_a_call import (
    COUNTED,
    DEEP,
    E_SECOND,
    ENDED,
    FIRST,
    PROGRAM,
    R8,
    RAX,
    RBX,
    RCX,
    RDI,
    RDX,
    SECOND,
    _call,
    _hand,
    _image,
    _loaded,
    _slot,
    _text,
)
from .test_the_function_index_reads_counted_texts_and_tables import (
    BASE,
    CODE,
    DATA,
    Emit,
    _count,
    _lea,
    _raw,
    _store,
    _store_count,
)

# Where each function of the image being laid out starts: a call's length hangs on none of them.
_AT: dict[str, int] = {}


def _to(name: str) -> Emit:
    return lambda at: _call(_AT[name])(at)


CALLEES: dict[str, list[Emit]] = {
    "own": [_raw(b"\x31\xc0\x31\xdb")],  # xor eax, eax; xor ebx, ebx
    "takes": [_store(RAX, 8), _raw(b"\x31\xc0\x31\xdb")],  # its argument into the caller's frame
    "end": [],  # the byte after the last function the table lists
    "keeps": [_raw(b"\x50\x53"), _to("own"), _raw(b"\x5b\x58")],  # push and pop rax and rbx
    "clears": [_raw(b"\x0f\x11\x07")],  # movups [rdi], xmm0
}


def _size(body: list[Emit]) -> int:
    return sum(len(emit(0)) for emit in body)


# The list stands at 0x30, at the top of a frame of 0x58 bytes. Its first entry is the value a
# test is about: put there from rax and rbx, or saved at 0x10 and taken from there.
PUT = [_store(RAX, 0x30), _store(RBX, 0x38)]
KEEP = [_store(RAX, 0x10), _store(RBX, 0x18)]
TAKE = [_loaded(RDX, 0x10), _store(RDX, 0x30), _loaded(RDX, 0x18), _store(RDX, 0x38)]
LIST = [*_text(4, SECOND), *_hand(2, slot=0x30)[:-1], _to("own")]


def _laid_out(body: list[Emit], data: bytes, is64: bool = True, behind: Any = ()) -> Any:
    """The image, the function that builds the list first: a table as long as the text that
    stands for it has room for three functions, and only that one has to count its texts."""
    _AT.update(dict.fromkeys(CALLEES, CODE))
    bodies = {"main": body, **CALLEES, **{str(n): more for n, more in enumerate(behind)}}
    at = CODE
    for name, one in bodies.items():
        _AT[name] = at
        at += _size(one) + 1
    return _image(list(bodies.values()), data, is64, covered=3)


def _named(value: Any) -> Any:
    """What an answer states, with the name of a function of the test for its address."""
    if isinstance(value, list):
        return [_named(one) for one in value]
    if not isinstance(value, dict):
        return value
    names = {hex(base + at): name for name, at in _AT.items() for base in (BASE, 0x400000)}
    said = {key: _named(held) for key, held in value.items()}
    return {**said, "made_by": names[value["made_by"]]} if "made_by" in value else said


def _items(body: list[Emit], data: bytes = COUNTED, **how: Any) -> list[list[Any]]:
    image = _laid_out(body, data, **how)
    assert image.sections[1].rva == DATA
    rows = artefact_index.index_image(image)["rows"]
    return [_named(one["items"]) for row in rows for one in row.get("text_lists", [])]


def _first(body: list[Emit]) -> Any:
    """What stands in the first entry of a list whose second is a text."""
    (items,) = _items([DEEP, *body, *LIST])
    assert items[1] == "second part"
    return items[0]


def _by(callee: str, **more: Any) -> dict[str, Any]:
    return {"made_by": callee, **more}


def _jump(opcode: int, over: list[Emit]) -> Emit:
    return _raw(bytes([opcode, _size(over)]))


class TestMadeByACall:
    def test_one_handed_no_text_is_said_by_what_was_called(self) -> None:
        assert _first([_to("own"), *PUT]) == _by("own")
        assert _first([_to("own"), *KEEP, _count(RAX, 1), _to("own"), *TAKE]) == _by("own")

    def test_a_callee_that_puts_every_register_back_made_nothing(self) -> None:
        assert _first([_to("keeps"), *PUT]) is None

    def test_a_callee_that_leaves_the_registers_alone_made_nothing(self) -> None:
        clear = [_slot(RDI, 0x20), _to("clears")]
        assert _first([_to("own"), *clear, *PUT]) == _by("own")
        assert _first([*clear, *PUT]) == {"handed_in": "rax"}

    def test_halves_of_two_results_are_no_value(self) -> None:
        body = [_to("own"), _store(RAX, 0x30), _to("own"), _store(RBX, 0x38)]
        assert _first(body) is None

    def test_a_result_that_goes_on_to_a_callee_that_takes_it(self) -> None:
        inner = _by("own", value=2)
        said = _by("takes", value=1, made_from=[inner])
        assert _first([_to("own"), _to("takes"), *PUT]) == said
        assert _first([_to("own"), _to("own"), *PUT]) == _by("own")

    def test_a_call_through_a_register_has_no_name(self) -> None:
        assert _first([_raw(b"\xff\xd1"), *PUT]) is None

    def test_a_text_beside_it_keeps_its_place(self) -> None:
        program = [_lea(RCX, DATA + PROGRAM[0]), _count(RDI, PROGRAM[1])]
        made = [_to("own"), *KEEP, _loaded(RAX, 0x10), _loaded(RBX, 0x18), *program, _to("own")]
        assert _first([*made, *PUT]) == _by("own", made_from=[_by("own"), "program"])


class TestTheSameValue:
    def _both(self, *body: Emit) -> list[Any]:
        return [items[0] for items in _items([DEEP, *body])]

    def test_has_one_number_wherever_it_stands(self) -> None:
        twice = self._both(_to("own"), *KEEP, *TAKE, *LIST, *TAKE, *LIST)
        assert twice == [_by("own", value=1), {"value": 1}]

    def test_two_calls_of_one_function_have_two(self) -> None:
        one = [_to("own"), *PUT, *LIST]
        assert self._both(*one, *one) == [_by("own", value=1), _by("own", value=2)]

    def test_one_of_which_nothing_else_is_known(self) -> None:
        load = [_raw(b"\x48\x8b\x04\xc8\x48\x8b\x1c\xcb")]  # mov rax, [rax+rcx*8]; rbx likewise
        twice = self._both(*load, *KEEP, *TAKE, *LIST, *TAKE, *LIST)
        assert twice == [{"value": 1}] * 2
        assert self._both(*load, *PUT, *LIST) == [None]


class TestHandedIn:
    def test_a_register_the_function_came_with(self) -> None:
        assert _first([*PUT]) == {"handed_in": "rax"}
        assert _first([*KEEP, _count(RAX, 1), _to("own"), *TAKE]) == {"handed_in": "rax"}
        other = [_store(RBX, 0x30), _store(RCX, 0x38)]
        assert _first(other) == {"handed_in": "rbx"}

    def test_not_one_it_wrote_or_a_call_was_made_since(self) -> None:
        assert _first([_raw(b"\x48\x89\xd0"), *PUT]) is None  # mov rax, rdx
        assert _first([_raw(b"\x48\xff\xc0"), *PUT]) is None  # inc rax
        assert _first([_to("keeps"), *PUT]) is None

    def test_not_where_other_code_branches_to_its_start(self) -> None:
        body = [DEEP, *PUT, *LIST]
        leads = [lambda at: b"\x0f\x84" + (_AT["main"] - at - 6).to_bytes(4, "little", signed=True)]
        assert _items(body, behind=[CALLEES["own"]]) == [[{"handed_in": "rax"}, "second part"]]
        assert _items(body, behind=[leads]) == [[None, "second part"]]


class TestReadFromMemory:
    READ = [_raw(b"\x48\x8b\x08\x48\x8b\x58\x08"), _store(RCX, 0x30), _store(RBX, 0x38)]

    def test_by_what_leads_there(self) -> None:
        assert _first([_to("own"), *self.READ]) == {"read_from": _by("own")}
        assert _first(self.READ) == {"read_from": {"handed_in": "rax"}}

    def test_entry_by_entry_in_a_loop(self) -> None:
        turn = [*self.READ, *LIST, _loaded(RAX, 0x10)]
        turn += [_raw(b"\x48\x83\xc0\x10")]  # add rax, 0x10
        head = [_store(RAX, 0x10)]
        back = _raw(bytes([0x75, 256 - _size(head) - _size(turn) - 2]))
        # That the call comes back shows where its result is used right behind it.
        used = [_to("own"), _store(RAX, 0x20)]
        (items,) = _items([DEEP, *used, *head, *turn, back])
        assert items[0] == {"read_from": _by("own")}
        (items,) = _items([DEEP, _to("own"), *head, *turn, back])
        assert items[0] is None

    def test_not_through_an_index_or_at_an_address(self) -> None:
        index = _raw(b"\x48\x8b\x0c\x08\x48\x8b\x5c\x08\x08")  # [rax+rcx], [rax+rcx+8]
        assert _first([index, *self.READ[1:]]) is None
        table = _raw(b"\x48\x8b\x88\x00\x00\x40\x00\x48\x8b\x98\x08\x00\x40\x00")
        assert _first([table, *self.READ[1:]]) is None


class TestWherePathsMeet:
    MADE = [_lea(RAX, DATA + PROGRAM[0]), _count(RBX, PROGRAM[1]), _to("own")]
    ONE = _by("own", made_from=["program"])

    def test_the_values_they_bring(self) -> None:
        again = [_lea(RCX, DATA + FIRST[0]), _count(RDI, FIRST[1]), _to("takes")]
        # The second call comes back: its result is used right behind it elsewhere.
        used = [_to("takes"), _store(RAX, 0x20)]
        body = [*used, *self.MADE, _jump(0x74, again), *again, *PUT]
        other = _by("takes", made_from=[self.ONE, "first part"])
        assert _first(body) == {"one_of": [self.ONE, other]}

    def test_not_behind_a_call_that_may_not_come_back(self) -> None:
        again = [_to("takes")]
        assert _first([*self.MADE, _jump(0x74, again), *again, *PUT]) is None

    def test_not_where_one_is_not_known(self) -> None:
        other = [_raw(b"\x48\x8b\x04\xc8")]  # mov rax, [rax+rcx*8]
        assert _first([*self.MADE, _jump(0x74, other), *other, *PUT]) is None

    def test_one_value_on_every_path_is_that_value(self) -> None:
        other = [_count(RCX, 1)]
        assert _first([*self.MADE, _jump(0x74, other), *other, *PUT]) == self.ONE

    def test_not_where_other_code_leads_there_too(self) -> None:
        other = [_count(RCX, 1)]
        body = [DEEP, *self.MADE, _jump(0x74, other), *other]
        inside = _size(body)
        body += [*PUT, *LIST]
        leads = [
            lambda here: (
                b"\x0f\x84" + (_AT["main"] + inside - here - 6).to_bytes(4, "little", signed=True)
            )
        ]
        assert _items(body, behind=[leads]) == [[None, "second part"]]

    def test_the_same_choice_twice_is_one_value(self) -> None:
        again = [_lea(RCX, DATA + FIRST[0]), _count(RDI, FIRST[1]), _to("takes")]
        body = [_to("takes"), _store(RAX, 0x20), *self.MADE, _jump(0x74, again), *again, *KEEP]
        first, second = _items([DEEP, *body, *TAKE, *LIST, *TAKE, *LIST])
        assert first[0].keys() == {"value", "one_of"}
        assert second[0] == {"value": first[0]["value"]}


class TestASlot:
    OTHER = [_count(RAX, 1), _to("own")]

    def test_two_stores_of_two_values(self) -> None:
        assert _first([_to("own"), *KEEP, *self.OTHER, *KEEP, *self.OTHER, *TAKE]) is None

    def test_two_stores_of_one(self) -> None:
        twice = [_to("own"), *KEEP, *KEEP]
        assert _first([*twice, *self.OTHER, *TAKE]) == _by("own")

    def test_a_path_that_does_not_pass_the_store(self) -> None:
        assert _first([_to("own"), _jump(0x74, KEEP), *KEEP, *TAKE]) is None

    def test_an_address_handed_on(self) -> None:
        handed = [_slot(RAX, 0x10), _to("own")]
        assert _first([_to("own"), *KEEP, *handed, *TAKE]) is None


class TestCodeThatDoesNotCountItsTexts:
    """Pointers to terminated texts, a null behind them."""

    @staticmethod
    def _body(*value: Emit) -> list[Emit]:
        second = [_lea(RDX, DATA + E_SECOND), _store(RDX, 0x38), _store_count(0, 0x40)]
        return [DEEP, *value, _store(RAX, 0x30), *second, _slot(RCX, 0x30), _to("own")]

    def _first(self, *value: Emit) -> Any:
        (items,) = _items(self._body(*value), ENDED)
        assert items[1] == "second part"
        return items[0]

    def test_an_argument_by_its_number(self) -> None:
        copy = {RCX: b"\x48\x89\xc8", RDX: b"\x48\x89\xd0", R8: b"\x4c\x89\xc0"}
        said = [self._first(_raw(copy[register])) for register in (RCX, RDX, R8)]
        assert said == [{"handed_in": f"argument {n}"} for n in (1, 2, 3)]
        assert self._first(_loaded(RAX, 0x58 + 0x28 - 0x8)) is None
        fifth = _raw(b"\x48\x8b\x84\x24\x80\x00\x00\x00")  # mov rax, [rsp+0x80]
        assert self._first(fifth) == {"handed_in": "argument 5"}

    def test_a_register_that_is_no_argument(self) -> None:
        assert self._first() is None

    def test_a_result_kept_in_a_register_a_callee_gives_back(self) -> None:
        kept = [_to("own"), _raw(b"\x48\x89\xc6"), _to("takes"), _raw(b"\x48\x89\xf0")]
        assert self._first(*kept) == _by("own")

    def test_a_result_in_a_register_a_callee_may_write(self) -> None:
        lost = [_to("own"), _raw(b"\x48\x89\xc1"), _to("keeps"), _raw(b"\x48\x89\xc8")]
        assert self._first(*lost) is None


class TestOnX86:
    BASE = 0x400000

    def _first(self, *value: bytes) -> Any:
        second = b"\x68" + (self.BASE + DATA + E_SECOND).to_bytes(4, "little")
        # push 0; push "second part"; push eax; lea eax, [esp]; push eax; call; add esp, 0x10
        body = [*map(_raw, value), _raw(b"\x6a\x00" + second + b"\x50\x8d\x04\x24\x50"), _to("own")]
        ((first, other),) = _items([*body, _raw(b"\x83\xc4\x10")], ENDED, is64=False)
        assert other == "second part"
        return first

    def test_an_argument_on_the_stack(self) -> None:
        said = {"handed_in": "argument 2 on the stack"}
        assert self._first(b"\x8b\x44\x24\x08") == said  # mov eax, [esp+8]
        framed = b"\x55\x8b\xec", b"\x8b\x45\x0c"  # push ebp; mov ebp, esp; mov eax, [ebp+0xc]
        assert self._first(*framed) == said

    def test_not_one_the_function_wrote(self) -> None:
        assert self._first(b"\x89\x4c\x24\x08", b"\x8b\x44\x24\x08") is None
        assert self._first(b"\x8b\x04\x24") is None  # the return address

    def test_a_result(self) -> None:
        second = (self.BASE + DATA + E_SECOND).to_bytes(4, "little")
        body = [
            _raw(b"\x55\x8b\xec\x83\xec\x0c"),  # push ebp; mov ebp, esp; sub esp, 0xc
            *(_to("own"), _raw(b"\x89\x45\xf4")),  # mov [ebp-0xc], eax
            _raw(b"\xc7\x45\xf8" + second + b"\xc7\x45\xfc\x00\x00\x00\x00"),
            *(_raw(b"\x8d\x45\xf4\x50"), _to("own"), _raw(b"\x83\xc4\x04")),
        ]
        assert _items(body, ENDED, is64=False) == [[_by("own"), "second part"]]


def test_an_address_in_the_frame_leads_to_no_argument_of_the_function() -> None:
    """The argument stands in the caller's frame, past the return address."""
    save = [_raw(b"\x48\x89\x44\x24\x60"), _raw(b"\x48\x89\x5c\x24\x68")]
    take = [_loaded(RAX, 0x60), _loaded(RBX, 0x68), *PUT]
    handed = [_slot(RAX, 0x10), _to("own")]
    assert _first([*save, *handed, *take]) == {"handed_in": "rax"}
    above = [_slot(RAX, 0x60), _to("own")]
    assert _first([*save, *above, *take]) is None


@pytest.mark.parametrize("stated", [True, False])
def test_the_arguments_past_the_registers_stand_on_the_stack(stated: bool) -> None:
    registers = [_count(RAX, 0), _lea(RBX, DATA + FIRST[0]), _count(RCX, FIRST[1])]
    registers += [_count(n, 0) for n in (RDI, 6, 8, 9, 10)]
    last = [_count(11, 0)] if stated else []
    body = [*_text(0, SECOND), *registers, *last, _to("own"), *PUT]
    texts = ["first part", *(["second part"] if stated else [])]
    assert _first(body) == _by("own", made_from=texts)


class TestHowItReads:
    @staticmethod
    def _said(*items: Any) -> str:
        row = {"text_lists": [{"at": "0x1000", "entries": len(items), "items": list(items)}]}
        (one,) = _lists(row, 0x1000)
        return call_said(one)

    def test_each_origin(self) -> None:
        made = {"value": 1, "made_by": "0x2000", "made_from": [{"handed_in": "rax"}, None]}
        said = "0x1000 `<set at run time value 1 by 0x2000 from (handed in (rax)), ?>`"
        assert self._said(made) == said
        read = {"read_from": {"made_by": "CreateFileW"}}
        assert self._said(read) == "0x1000 `<set at run time read from (by CreateFileW)>`"
        one = {"one_of": ["a b", {"value": 2}]}
        assert self._said(one) == '0x1000 `<set at run time one of "a b" or (value 2)>`'

    def test_an_answer_written_before_is_still_read(self) -> None:
        old = self._said({"made_from": ["a b", None]}, None, {"made_from": [None]})
        assert old == (
            '0x1000 `<set at run time from "a b", ?> <set at run time> <set at run time>`'
        )

    def test_a_choice_is_no_text_of_a_command(self) -> None:
        assert _word(MadeFrom(("a", "b"), chosen=True)) == _GAP
        assert _word(MadeFrom((), by="0x2000", number=1)) == _GAP


def test_many_places_paths_meet_at_cost_what_their_code_does() -> None:
    other = [_count(RCX, 1)]
    turn = [_jump(0x74, other), *other, *PUT, *LIST]

    def image(count: int) -> Any:
        body = [DEEP, _to("own"), *turn * count]
        return _laid_out(body, COUNTED)

    assert _items([DEEP, _to("own"), *turn])[0][0] == _by("own")
    assert_scales(image, 15, artefact_index.index_image)
