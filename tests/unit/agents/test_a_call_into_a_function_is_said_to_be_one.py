"""A listing that calls a place behind a function's start is told which function that is.

A decompiler makes a function of every place a call goes to, and shows a result and arguments
for it. The file's own function table says which of them start none.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.agents.listing_notes import ListingNotes
from malspark.analysis.program_map import program_map
from malspark.schemas.evidence import LedgerEntry
from tests.linear_cost import assert_scales

BASE = 0x400000
F, FILLS, NEXT = BASE + 0x1000, BASE + 0x2000, BASE + 0x2400
SAID = "Calls that enter a function behind its start, so the result and the arguments this listing"


def _notes(callees: tuple[int, ...] = (FILLS,), **changes: Any) -> ListingNotes:
    row = {
        "function": hex(F),
        "name": "main.run",
        "plain_strings": [{"text": "a text", "at": "0x409000"}],
        "callees": [hex(callee) for callee in callees],
    }
    data = {
        "image_base": hex(BASE),
        "named_by": "the file's own function table",
        "own_functions": {hex(F): 64},
        "function_names": {hex(FILLS): "lib.fill", hex(NEXT): "lib.next"},
        "rows": [row],
    } | changes
    entry = LedgerEntry(
        id="ev_0024", tool="function_index", agent="pipeline", ok=True, output=json.dumps(data)
    )
    held = program_map([entry])
    return ListingNotes(lambda: held, lambda: [])


def _note(notes: ListingNotes, *called: int, line: str = "  x = FUN_{:08x}(p, 8);\n") -> str:
    body = "".join(line.format(address) for address in called)
    code = LedgerEntry(id="ev_1", tool="decompile_function", agent="static", ok=True)
    return notes.note(code, f"void FUN_{F:08x}(void)\n{{\n{body}}}")


def test_the_note_names_the_function_and_where_it_starts() -> None:
    notes = _notes()
    note = _note(notes, FILLS + 0x139, FILLS + 0x150)
    assert SAID in note and note.count("lies in") == 2
    assert "0x402139 lies in lib.fill, which starts at 0x402000; 0x402150 lies in lib.f" in note
    assert SAID not in _note(notes, FILLS + 0x139)


def test_offsets_are_read_as_the_rest_of_the_listing_is() -> None:
    code = LedgerEntry(id="ev_1", tool="decompile_function", agent="static", ok=True)
    note = _notes().note(code, "void FUN_00001000(void)\n{\n  x = FUN_00002139(p, 8);\n}")
    assert "0x402139 (offset 0x2139) lies in lib.fill, which starts at 0x402000" in note


@pytest.mark.parametrize(
    ("notes", "called"),
    [
        (_notes(), FILLS),
        (_notes((FILLS, FILLS + 0x139)), FILLS + 0x139),
        (_notes(()), FILLS + 0x139),
        (_notes(named_by=""), FILLS + 0x139),
        (_notes((NEXT,)), NEXT + 0x10),
    ],
    ids=["its start", "a start too", "no call stated", "no table", "behind the last start"],
)
def test_what_the_table_does_not_settle_is_not_said(notes: ListingNotes, called: int) -> None:
    assert SAID not in _note(notes, called)


def test_a_place_the_listing_does_not_call_is_not_said() -> None:
    assert SAID not in _note(_notes(), FILLS + 0x139, line="  x = &LAB_{:08x};\n")


def test_the_cost_is_linear_in_the_calls() -> None:
    def build(size: int) -> tuple[ListingNotes, list[int]]:
        names = {hex(FILLS + 0x40 * n): f"lib.f{n}" for n in range(size + 1)}
        starts = [FILLS + 0x40 * n for n in range(size)]
        return _notes(tuple(starts), function_names=names), [at + 8 for at in starts]

    assert_scales(build, 150, lambda held: _note(held[0], *held[1]))
