"""A value a program puts into a list of texts while it runs is stated by where it comes from.

Each image is laid out in memory by the test, its code written by hand. Before the function that
builds the list stand the ones it calls: one that gives back a value of its own, one that takes
its first argument and gives one back, one that saves every register and puts them back, and one
that only clears memory. What the code does not settle on every path stays not read.
"""

from __future__ import annotations

import json
from dataclasses import replace
from typing import Any

import pytest

from malspark.analysis.handed_calls import VALUE_RE, CallWords
from malspark.analysis.program_map import ProgramMap, answer_map
from malspark.reporting.own_commands import _GAP, commands_held
from malspark.schemas.evidence import LedgerEntry
from malspark.tools import argument_lists, artefact_index
from malspark.tools.argument_lists import ArgumentLists
from malspark.tools.call_sites import decode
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
# test is about: put there from rax and rbx, or saved at 0x10 and taken from there. Another
# value stands between the two: code that has the list's address may count down to there.
PUT = [_store(RAX, 0x30), _store(RBX, 0x38)]
KEEP = [_store(RAX, 0x10), _store(RBX, 0x18), _store(R8, 0x20)]
TAKE = [_loaded(RDX, 0x10), _store(RDX, 0x30), _loaded(RDX, 0x18), _store(RDX, 0x38)]
LIST = [*_text(4, SECOND), *_hand(2, slot=0x30)[:-1], _to("own")]


def _laid_out(body: list[Emit], data: bytes, is64: bool = True, behind: Any = ()) -> Any:
    """The image, the function that builds the list first: a table as long as the text that
    stands for it has room for three functions, and only that one has to count its texts."""
    _AT.update(dict.fromkeys([*CALLEES, *map(str, range(len(behind)))], CODE))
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


class TestAFunctionThatOnlyCarriesAValue:
    """It is not the maker of what it saved and gave back, whatever it saved it in."""

    SWAP = (_raw(b"\x48\x91"),)  # xchg rax, rcx
    CLEAR = (_raw(b"\x31\xc0\x31\xdb"),)
    PART = (_raw(b"\x85\xc9\x74\x01\x90"),)  # test ecx, ecx; je +1; nop

    def _by_way_of(self, *callee: Emit) -> Any:
        ((first, _second),) = _items([DEEP, _to("own"), _to("0"), *PUT, *LIST], behind=[callee])
        return first

    def test_around_a_call(self) -> None:
        assert self._by_way_of(_to("keeps")) is None
        assert self._by_way_of(*self.SWAP, _to("keeps"), *self.SWAP) is None

    def test_in_a_vector_register(self) -> None:
        away = _raw(b"\x66\x48\x0f\x6e\xc0\x66\x48\x0f\x6e\xcb")  # movq xmm0, rax; xmm1, rbx
        back = _raw(b"\x66\x48\x0f\x7e\xc0\x66\x48\x0f\x7e\xcb")
        assert self._by_way_of(away, *self.CLEAR, *self.PART, back) is None

    def test_in_memory(self) -> None:
        away = _raw(b"\x49\x89\x46\x10\x49\x89\x5e\x18")  # mov [r14+0x10], rax; [r14+0x18], rbx
        back = _raw(b"\x49\x8b\x46\x10\x49\x8b\x5e\x18")
        assert self._by_way_of(away, *self.CLEAR, back) is None

    def test_on_one_of_two_paths(self) -> None:
        out = [_to("0")]
        # The call comes back: its result is used right behind it elsewhere.
        body = [DEEP, _to("0"), _store(RAX, 0x20), _to("own"), _store(RAX, 0x28)]
        body += [_jump(0x74, out), *out, *PUT, *LIST]
        ((first, _second),) = _items(body, behind=[[*self.SWAP, _to("keeps"), *self.SWAP]])
        assert first is None

    def test_by_an_instruction_that_changes_nothing(self) -> None:
        for code in (
            "3d45230100",  # cmp eax, 0x12345
            "a801",  # test al, 1
            "480fbae001",  # bt rax, 1
        ):
            assert self._by_way_of(_raw(bytes.fromhex(code))) == _by("own")
        for code in (
            "4809c0",  # or rax, rax
            "4883c000",  # add rax, 0
            "4883e0ff",  # and rax, -1
            "4989c4b805000000498d0424",  # mov r12, rax; mov eax, 5; lea rax, [r12]
        ):
            assert self._by_way_of(_raw(bytes.fromhex(code))) in (None, _by("own")), code

    def test_handed_a_text_it_did_not_make_its_result_from_it(self) -> None:
        keeper = [_raw(b"\x50\xb8\x01\x00\x00\x00\x58")]  # push rax; mov eax, 1; pop rax
        handed = [_lea(RCX, DATA + PROGRAM[0]), _count(RDI, PROGRAM[1]), _to("0")]
        ((first, _second),) = _items([DEEP, _to("own"), *handed, *PUT, *LIST], behind=[keeper])
        assert first is None

    def test_what_a_call_in_it_made_it_gives_back(self) -> None:
        assert self._by_way_of(_to("own")) == _by("0")

    def test_one_that_calls_itself(self) -> None:
        again = [_to("0")]
        assert self._by_way_of(*self.CLEAR, _jump(0x74, again), *again) == _by("0")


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

    def test_not_where_an_address_of_the_image_was_added(self) -> None:
        for number, said in (0x10, {"read_from": _by("own")}), (0x403000, None):
            add = _raw(b"\x48\x81\xc0" + number.to_bytes(4, "little"))  # add rax, number
            assert _first([_to("own"), add, *self.READ]) == said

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

    @pytest.mark.parametrize(
        "over",
        [
            b"\xc4\xa1\x78\x11\x04\x24",  # vmovups [rsp+r12], xmm0
            b"\x48\x89\x54\xcc\xf8",  # mov [rsp+rcx*8-8], rdx
        ],
    )
    def test_a_store_through_an_index_that_may_reach_it(self, over: bytes) -> None:
        assert _first([_to("own"), *KEEP, *self.OTHER, *TAKE]) == _by("own")
        assert _first([_to("own"), *KEEP, _raw(over), *self.OTHER, *TAKE]) is None

    def test_an_address_handed_on(self) -> None:
        handed = [_slot(RAX, 0x10), _to("own")]
        assert _first([_to("own"), *KEEP, *handed, *TAKE]) is None

    def test_an_address_above_it_handed_on(self) -> None:
        """Code that counts its texts hands an array on by its start; an index may be below none."""
        handed = [_slot(RAX, 0x20), _to("own")]
        assert _first([_to("own"), *KEEP, *handed, *TAKE]) == _by("own")
        # lea r8, [rsp+0x20]; mov r9, -1; mov [r8+r9*8], rdx
        over = _raw(bytes.fromhex("4c8d44242049c7c1ffffffff4b8914c8"))
        assert _first([_to("own"), *KEEP, over, *self.OTHER, *TAKE]) is None

    @pytest.mark.parametrize(
        "computed",
        [
            b"\x48\x8d\x44\xcc\x28",  # lea rax, [rsp+rcx*8+0x28]
            b"\x48\x8d\x44\x24\x28\x48\x01\xc8",  # lea rax, [rsp+0x28]; add rax, rcx
            b"\x48\x8d\x44\x24\x28\x48\x29\xc8",  # lea rax, [rsp+0x28]; sub rax, rcx
            b"\x48\x89\x54\xcc\x28",  # mov [rsp+rcx*8+0x28], rdx
        ],
    )
    def test_an_address_computed_from_one_above_it(self, computed: bytes) -> None:
        """An index may be below none, and other values of its own may stand between."""
        kept = [_to("own"), *KEEP, _store(R8, 0x20)]
        assert _first([*kept, _to("own"), *TAKE]) == _by("own")
        assert _first([*kept, _raw(computed), _to("own"), *TAKE]) is None

    def test_where_the_arguments_of_a_call_stand(self) -> None:
        """They are the callee's to write."""
        keep = [_store(RAX, 0), _store(RBX, 8), _store(R8, 0x20)]
        take = [_loaded(RDX, 0), _store(RDX, 0x30), _loaded(RDX, 8), _store(RDX, 0x38)]
        assert _first([_to("own"), *keep, *self.OTHER, *take]) is None


class TestAPathOfOtherCode:
    """Another function's code writes a slot and branches back to where an edge of ours leads."""

    def _first(self, *before: Emit) -> Any:
        body = [DEEP, *before]
        cold = lambda at: b"\x0f\x85" + (_AT["0"] - at - 6).to_bytes(4, "little", signed=True)  # noqa: E731
        inside = _size(body) + 6

        def back(at: int) -> bytes:
            return b"\xe9" + (_AT["main"] + inside - at - 5).to_bytes(4, "little", signed=True)

        leads = [_store(RDX, 0x10), back]
        ((first, _second),) = _items([*body, cold, *TAKE, *LIST], behind=[leads])
        return first

    def test_a_result_in_the_slot(self) -> None:
        assert self._first(_to("own"), *KEEP) is None

    def test_a_text_in_the_slot(self) -> None:
        text = [_lea(RAX, DATA + PROGRAM[0]), _count(RBX, PROGRAM[1])]
        assert self._first(*text, *KEEP) is None


class TestAHandler:
    def test_may_write_a_slot_before_the_code_goes_on(self) -> None:
        body = [DEEP, _to("own"), *KEEP, _count(RAX, 1), _to("own"), *TAKE, *LIST]
        image = _laid_out(body, COUNTED)
        for starts, said in ([], _by("own")), ([CODE], None):
            rows = artefact_index.index_image(replace(image, handled_starts=starts))["rows"]
            ((first, _second),) = (
                _named(x["items"]) for r in rows for x in r.get("text_lists", [])
            )
            assert first == said


class TestCodeThatDoesNotCountItsTexts:
    """Pointers to terminated texts, a null behind them."""

    @staticmethod
    def _body(*value: Emit) -> list[Emit]:
        second = [_lea(RDX, DATA + E_SECOND), _store(RDX, 0x40), _store_count(0, 0x48)]
        return [DEEP, *value, _store(RAX, 0x38), *second, _slot(RCX, 0x38), _to("own")]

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

    def _kept_in(self, slot: int, *between: Emit) -> Any:
        return self._first(_to("own"), _store(RAX, slot), *between, _loaded(RAX, slot))

    def test_a_slot_a_callee_may_write(self) -> None:
        """The room for its arguments, and what the code left below the stack pointer."""
        other = [_store(R8, 0x30), _to("own")]
        assert self._kept_in(0x28, *other) == _by("own")
        assert self._kept_in(0x10, *other) is None
        assert self._kept_in(0x20, *other) is None
        below = _raw(b"\x50\x59"), _to("own"), _raw(b"\x48\x8b\x44\x24\xf8")  # push rax; pop rcx
        assert self._first(_to("own"), *below) is None  # mov rax, [rsp-8]

    def test_a_slot_below_an_address_handed_on(self) -> None:
        """An array is filled from its end too, down to where another value stands."""
        assert self._kept_in(0x28, _store(R8, 0x30), _to("own")) == _by("own")
        assert self._kept_in(0x28, _to("own")) is None

    def test_a_slot_that_is_written_over(self) -> None:
        assert self._kept_in(0x28) == _by("own")
        assert self._kept_in(0x28, _raw(b"\xc5\xf8\xae\x5c\x24\x28")) is None  # vstmxcsr [rsp+0x28]

    @pytest.mark.parametrize(
        ("keep", "over", "take"),
        [
            ("4889c5", "c4e2c9f7ed", "4889e8"),  # shlx rbp, rbp, rsi
            ("4889c1", "e201cc", "4889c8"),  # rcx: loop +1; int3
        ],
    )
    def test_a_register_that_is_written(self, keep: str, over: str, take: str) -> None:
        kept = [_to("own"), _raw(bytes.fromhex(keep))]
        assert self._first(*kept, _raw(bytes.fromhex(take))) == _by("own")
        assert self._first(*kept, _raw(bytes.fromhex(over)), _raw(bytes.fromhex(take))) is None

    def test_a_helper_that_writes_a_register_did_not_keep_it(self) -> None:
        for helper, said in (b"\x31\xc9", _by("own")), (b"\xbb\x07\x00\x00\x00", None):
            # mov rbx, rax; call; mov rax, rbx: over xor ecx, ecx and over mov ebx, 7
            kept = [_to("own"), _raw(b"\x48\x89\xc3"), _to("0"), _raw(b"\x48\x89\xd8")]
            ((first, _second),) = _items(self._body(*kept), ENDED, behind=[[_raw(helper)]])
            assert first == said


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

    def test_a_slot_a_call_s_result_may_have_come_back_in(self) -> None:
        """Code that counts its texts hands results back where the arguments stood."""
        text, program = (
            (self.BASE + DATA + at).to_bytes(4, "little") for at in (SECOND[0], PROGRAM[0])
        )
        body = [
            # sub esp, 0x60; mov [esp+0x14], text; mov [esp+0x18], 11
            _raw(b"\x83\xec\x60\xc7\x44\x24\x14" + text + b"\xc7\x44\x24\x18\x0b\x00\x00\x00"),
            _to("own"),
            # mov eax, [esp+0x14]; mov ecx, [esp+0x18]; mov [esp+0x50], eax; mov [esp+0x54], ecx
            _raw(b"\x8b\x44\x24\x14\x8b\x4c\x24\x18\x89\x44\x24\x50\x89\x4c\x24\x54"),
            _raw(b"\xc7\x44\x24\x58" + text + b"\xc7\x44\x24\x5c\x0b\x00\x00\x00"),
            _raw(b"\xc7\x04\x24" + program + b"\xc7\x44\x24\x04\x07\x00\x00\x00"),
            # lea eax, [esp+0x50]; mov [esp+8], eax; the number of entries, and the room
            _raw(b"\x8d\x44\x24\x50\x89\x44\x24\x08\xc7\x44\x24\x0c\x02\x00\x00\x00"),
            *(_raw(b"\xc7\x44\x24\x10\x02\x00\x00\x00"), _to("own"), _raw(b"\x83\xc4\x60")),
        ]
        assert _items(body, COUNTED, is64=False) == [[None, "second part"]]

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

    # push ebp; mov ebp, esp; sub esp, 0x18; mov [ebp-0x10], ecx: between the slot and the list
    FRAMED = b"\x55\x8b\xec\x83\xec\x18\x89\x4d\xf0"

    def _behind_a_call(
        self, *callee: Emit, before: bytes = b"", after: bytes = b""
    ) -> tuple[Any, Any]:
        """A result kept over a call in ebx, and in a slot."""
        second = (self.BASE + DATA + E_SECOND).to_bytes(4, "little")
        out = []
        for keep, take in ((b"\x8b\xd8", b"\x8b\xc3"), (b"\x89\x45\xec", b"\x8b\x45\xec")):
            body = [_raw(self.FRAMED + before), _to("own"), _raw(keep), _to("0")]
            body += [_raw(after + take)]
            body += [_raw(b"\x89\x45\xf4\xc7\x45\xf8" + second)]  # the list, from [ebp-0xc] on
            body += [_raw(b"\xc7\x45\xfc\x00\x00\x00\x00\x8d\x45\xf4\x50"), _to("own")]
            body += [_raw(b"\x83\xc4\x04")]
            ((first, _second),) = _items(body, ENDED, is64=False, behind=[callee])
            out.append(first)
        return out[0], out[1]

    def test_a_helper_that_writes_a_register_did_not_keep_it(self) -> None:
        assert self._behind_a_call(_raw(b"\x31\xc9")) == (_by("own"), _by("own"))
        written = _raw(b"\xbb\x07\x00\x00\x00")  # mov ebx, 7
        assert self._behind_a_call(written) == (None, _by("own"))

    def test_a_pop_into_a_slot_writes_it(self) -> None:
        # lea esp, [ebp-0x18]; push edx; pop [esp+4]: the address is taken behind the pop
        over = b"\x8d\x65\xe8\x52\x8f\x44\x24\x04"
        assert self._behind_a_call(_raw(b"\x31\xc9"), after=over) == (_by("own"), None)

    def test_a_function_that_enters_a_handler_says_nothing_of_slots(self) -> None:
        chain = b"\x64\x89\x25\x00\x00\x00\x00"  # mov fs:[0], esp
        assert self._behind_a_call(_raw(b"\x31\xc9"), before=chain) == (_by("own"), None)
        zero = b"\x31\xc0\x64\x89\x20"  # xor eax, eax; mov fs:[eax], esp
        assert self._behind_a_call(_raw(b"\x31\xc9"), before=zero) == (_by("own"), None)
        # mov eax, fs:[ecx]; mov fs:[0x14], eax: nothing is entered
        local = b"\x64\x8b\x01\x64\xa3\x14\x00\x00\x00"
        assert self._behind_a_call(_raw(b"\x31\xc9"), before=local) == (_by("own"), _by("own"))


@pytest.mark.parametrize(
    ("code", "is64", "written"),
    [
        ("b405", True, {0}),  # mov ah, 5
        ("40b405", True, {4}),  # mov spl, 5
        ("88cf", False, {3}),  # mov bh, cl
        ("80cf04", False, {3}),  # or bh, 4
        ("c0e704", True, {3}),  # shl bh, 4
        ("8af9", True, {3}),  # mov bh, cl
        ("0f94c4", True, {0}),  # sete ah
        ("86e5", True, {0, 1}),  # xchg ch, ah
        ("0f01f9", True, {0, 1, 2, 7}),  # rdtscp
        ("660f3a63d30c", True, {1, 2, 3}),  # pcmpistri xmm2, xmm3, 12
        ("c4e260f3c8", True, {0, 1, 3}),  # blsr ebx, eax
        ("3d45230100", True, set()),  # cmp eax, 0x12345
        ("a801", True, set()),  # test al, 1
        ("a945230100", True, set()),  # test eax, 0x12345
        ("480fbae001", True, set()),  # bt rax, 1
        ("e200", True, {1}),  # loop
    ],
)
def test_the_registers_an_instruction_writes(code: str, is64: bool, written: set[int]) -> None:
    ins = decode(bytes.fromhex(code), 0, is64)
    assert ins is not None and 2 * ins.length == len(code) and ins.writes == written


def test_helpers_are_read_within_one_bound(monkeypatch: pytest.MonkeyPatch) -> None:
    read = []
    monkeypatch.setattr(
        argument_lists, "decode", lambda *given: (read.append(given[1]), decode(*given))[1]
    )
    image = _laid_out([DEEP], COUNTED)
    sled = b"\xfc" * 20_000  # cld
    lists = ArgumentLists(image, lambda _at: False, lambda _at: (0, sled), lambda _at, _ins: None)
    for target in range(10_000):
        assert not lists.left_alone(target)
    assert len(read) <= 1 << 16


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
    """A call stands as it is handed over, and where each value comes from once before it."""

    JOIN2, JOIN3, JOIN, SAME, FORMAT = (hex(0x2000 + 0x100 * n) for n in range(5))
    NAMES = {
        JOIN2: "runtime.concatstring2",
        JOIN3: "runtime.concatstring3",
        JOIN: "runtime.concatstrings",
        SAME: "runtime.convTstring",
        FORMAT: "lib.Format",
    }

    def _read(self, *calls: list[Any], **more: Any) -> ProgramMap:
        lists = [
            {"at": hex(0x1000 + n), "entries": len(items), "items": items}
            for n, items in enumerate(calls)
        ]
        row = {"function": "0x1000", "text_lists": lists}
        rows = [row, *more.pop("rows", [])]
        return answer_map("ev_0001", {"rows": rows, "function_names": self.NAMES} | more)

    def _said(self, *calls: list[Any], **more: Any) -> tuple[list[str], str]:
        held = self._read(*calls, **more)
        words = CallWords.of(held, 0x1000)
        lists = held.lists_of[0x1000]
        return [words.words(one)[1:-1] for one in lists], words.values(words.numbers(lists))

    @staticmethod
    def _joined(by: str, *given: Any, **more: Any) -> dict[str, Any]:
        return {"made_by": by, "made_from": list(given)} | more

    def test_each_origin(self) -> None:
        given = {"made_by": "0x9000", "made_from": ["%s", {"handed_in": "rax"}, None]}
        read = {"read_from": {"made_by": "CreateFileW"}}
        one = {"one_of": ["a b", {"value": 2}]}
        (said,), values = self._said([given, read, one, None])
        assert said == "{3} {4} {5} {6}"
        assert values.split("; ") == [
            "{2}, {6}: where it comes from was not read",
            '{3}: what 0x9000 gives back, given "%s", {7}, ?',
            "{4}: read from memory that {8} leads to",
            '{5}: by the path taken: `"a b"` or `{2}`',
            "{7}: an argument of this function, as it came in (rax)",
            "{8}: what CreateFileW gives back",
        ]

    def test_a_named_joiner_s_texts_stand_as_they_are_run(self) -> None:
        host = {"value": 1, "made_by": "0x9000"}
        share = self._joined(self.JOIN3, "\\\\", {"value": 1}, "\\share$")
        calls = [
            ["tool", self._joined(self.JOIN2, "/node:", host), "call"],
            [self._joined(self.JOIN2, "run -Path ", share)],
        ]
        said, values = self._said(*calls)
        assert said == ["tool /node:{1} call", '"run -Path \\\\{1}\\share$"']
        assert values == "{1}: what 0x9000 gives back"

    def test_the_same_text_given_back_is_no_value(self) -> None:
        held = {"value": 2, "made_by": "0x9000"}
        (said,), values = self._said([self._joined(self.SAME, held, value=1), {"value": 1}, "b"])
        assert said == "{2} {2} b" and values == "{2}: what 0x9000 gives back"
        (said,), _values = self._said([self._joined(self.SAME, "a")])
        assert said == "a"

    def test_a_list_of_texts_is_joined_where_it_was_read_whole(self) -> None:
        (said,), _values = self._said([self._joined(self.JOIN, "a", "b", "c")])
        assert said == "abc"
        for broken in (
            self._joined(self.JOIN, "a", None, "c"),
            self._joined(self.JOIN, "a", "b", left_out=2),
        ):
            (said,), values = self._said([broken])
            assert said == "{1}" and "runtime.concatstrings gives back, given" in values

    @pytest.mark.parametrize(
        ("given", "said"),
        [
            # A buffer that was not read stands before the texts.
            ((None, "a", "b", "c"), "abc"),
            (("a", None, "c"), "a{1}c"),
            (("a", None), "a{1}"),
            # Which text was not read is not known.
            ((None, "b"), "{1}"),
            (("a", "b"), "{1}"),
            (("a", "b", "c", "d"), "{1}"),
            (("x" * 4096, "b", "c"), "{1}"),
        ],
    )
    def test_texts_are_joined_only_where_each_is_accounted_for(
        self, given: tuple[Any, ...], said: str
    ) -> None:
        assert self._said([self._joined(self.JOIN3, *given)])[0] == [said]

    def test_no_other_maker_joins(self) -> None:
        for by in (self.FORMAT, "0x9000", "CreateFileW", "runtime.concatstring2"):
            (said,), values = self._said([self._joined(by, "a", "b")])
            assert said == "{1}" and values.endswith('gives back, given "a", "b"')

    def test_what_the_maker_holds_is_said_of_it(self) -> None:
        texts = ["ab", "GetThing failed", "GetThing failed", "x" * 61, "no thing", "third text"]
        row = {
            "function": "0x9000",
            "imports": [{"name": f"Import{n}"} for n in range(5)],
            "plain_strings": [{"text": t, "at": hex(0x8000 + 64 * n)} for n, t in enumerate(texts)],
        }
        _said, values = self._said([{"made_by": "0x9000"}], rows=[row])
        assert values == (
            "{1}: what 0x9000 (calls Import0, Import1, Import2; "
            'holds the texts "GetThing failed", "no thing") gives back'
        )
        _said, values = self._said([{"made_by": self.FORMAT}])
        assert values == f"{{1}}: what {self.FORMAT} lib.Format gives back"

    def test_a_number_is_the_index_s_own_and_any_other_value_has_one_above_those(self) -> None:
        first, second = {"value": 9, "made_by": "0x9000"}, {"value": 4, "handed_in": "rbx"}
        said, values = self._said([None, first, second], [{"value": 4}, {"value": 9}, None])
        assert said == ["{10} {9} {4}", "{4} {9} {11}"]
        assert values == (
            "{4}: an argument of this function, as it came in (rbx); {9}: what 0x9000 gives back; "
            "{10}, {11}: where it comes from was not read"
        )

    def test_two_places_are_two_numbers_told_together(self) -> None:
        made = {"made_by": self.FORMAT, "made_from": ["15:04"]}
        (said,), values = self._said([made, "/b", dict(made)])
        assert said == "{1} /b {2}"
        assert (
            values == f'{{1}}, {{2}}: each what {self.FORMAT} lib.Format gives back, given "15:04"'
        )

    def test_a_number_in_braces_of_a_text_is_written_apart_from_ours(self) -> None:
        text = self._joined(self.JOIN3, "{1} {x} {", {"handed_in": "rax"}, "} {22}")
        (said,), _values = self._said(["{3}", text, "{a}"])
        assert said == '"\\x7b3}" "\\x7b1} {x} {{1}} \\x7b22}" {a}'
        assert VALUE_RE.findall(said) == ["1"]

    def test_a_cut_text_keeps_its_own_braces_apart(self) -> None:
        text = self._joined(self.JOIN2, "{5}{6} ", {"handed_in": "rax"})
        held = self._read([text])
        (one,) = held.lists
        said = CallWords.of(held, 0x1000).words(one, lambda t, _numbers: f'"{t[:4]}" (cut)')
        assert said == '`"\\x7b5}{" (cut)`'

    def test_a_value_joined_of_itself_over_and_over_stays_short(self) -> None:
        first = {"value": 1, "made_by": "0x9000"}
        twice = [
            self._joined(self.JOIN2, {"value": n}, {"value": n}, value=n + 1) for n in range(1, 40)
        ]
        (said,), _values = self._said([first, *twice, "end"])
        assert said.startswith("{1} {1}{1} {1}{1}{1}{1} ") and len(said) < 4_000
        circle = self._joined(self.JOIN2, "a", {"value": 1}, value=1)
        assert self._said([circle])[0] == ["a{1}"]

    def test_an_answer_written_before_is_still_read(self) -> None:
        (said,), values = self._said([{"made_from": ["a b", None]}, None, {"made_from": [None]}])
        assert said == "{1} {2} {3}"
        assert values == (
            '{1}: what a call the index does not name gives back, given "a b", ?; '
            "{2}, {3}: where it comes from was not read"
        )

    def _commands(self, *items: Any) -> list[tuple[str, tuple[str, ...]]]:
        cell = {"at": "0x1000", "entries": len(items) + 1, "items": ["sc", *items]}
        data = {
            "rows": [{"function": "0x1000", "text_lists": [cell]}],
            "function_names": self.NAMES,
            "own_functions": {"0x1000": 64},
        }
        entry = LedgerEntry(
            id="ev_0001", tool="function_index", agent="pipeline", ok=True, output=json.dumps(data)
        )
        return [(one.program, one.words) for one in commands_held([entry])[1]]

    def test_a_command_of_the_code_is_read_as_it_is_run(self) -> None:
        host = self._joined(self.JOIN2, "\\\\", {"value": 1, "handed_in": "rax"})
        made = self._joined(self.FORMAT, "a %s", {"value": 1})
        run = self._joined(self.JOIN3, 'binPath="', made, '"')
        assert self._commands(host, self._joined(self.JOIN2, "cre", "ate"), "Name1", run) == [
            ("sc", (f"\\\\{_GAP}", "create", "Name1", f'binPath="{_GAP}a %s{_GAP}"'))
        ]
        # Another maker's texts stand apart, and a choice is no text of a command.
        ((_program, words),) = self._commands(made, {"one_of": ["a", "b"]}, {"value": 1})
        assert words == (f"a %s{_GAP}{_GAP}", _GAP, _GAP)


def test_many_places_paths_meet_at_cost_what_their_code_does() -> None:
    other = [_count(RCX, 1)]
    turn = [_jump(0x74, other), *other, *PUT, *LIST]

    def image(count: int) -> Any:
        body = [DEEP, _to("own"), *turn * count]
        return _laid_out(body, COUNTED)

    assert _items([DEEP, _to("own"), *turn])[0][0] == _by("own")
    assert_scales(image, 15, artefact_index.index_image)
