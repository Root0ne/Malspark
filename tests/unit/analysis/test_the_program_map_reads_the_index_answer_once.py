"""One reading of the function index gives every reader its functions, names, texts and tables.

A reader asks by address, virtual or as an offset from the image base, and
gets what the answer states or nothing; an answer that lists no rows is no
map, and the map says why. Every name and address here is synthetic.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from tests.linear_cost import assert_scales

from malspark.analysis.program_map import (
    NO_INDEX,
    CodeHead,
    ProgramMap,
    ProgramText,
    TextTable,
    program_map,
)
from malspark.schemas.evidence import LedgerEntry

BASE = 0x400000
INDEX = {
    "v": 1,
    "kind": "function_index",
    "reader": "function_table",
    "arguments": {"path": "path", "carved": "carved_path"},
}


def _entry(data: Any = None, number: int = 24, **more: Any) -> LedgerEntry:
    held = {"structured": data, "output": json.dumps(data)} if data is not None else {}
    return LedgerEntry.model_validate(
        {
            "id": f"ev_{number:04d}",
            "agent": "pipeline",
            "stage": "triage_pack",
            "tool": "code_index",
            "facts": INDEX,
            "ok": True,
        }
        | held
        | more
    )


def _index() -> dict[str, Any]:
    return {
        "image_base": hex(BASE),
        "named_by": "the file's function table",
        "own_functions": {hex(BASE + 0x1000): 320, hex(BASE + 0x3000): 48},
        "function_names": {hex(BASE + 0x3000): "main.last", hex(BASE + 0x9000): "runtime.first"},
        "rows": [
            {
                "function": hex(BASE + 0x1000),
                "offset": "0x1000",
                "direct": 3,
                "name": "main.first",
                "size": 320,
                "plain_strings": [
                    {"text": "counted", "at": hex(BASE + 0x5000), "length": 7, "sources": []},
                    {"text": "terminated", "at": hex(BASE + 0x5010), "sources": []},
                    {"text": "no place", "sources": []},
                ],
                "text_tables": [
                    {"at": hex(BASE + 0x6000), "entries": 3, "texts": ["one", "two"]},
                    {"at": "nowhere", "texts": ["dropped"]},
                ],
            },
            {"function": hex(BASE + 0x2000), "offset": "0x2000", "direct": 1},
        ],
    }


def test_a_reader_gets_functions_names_texts_and_tables_by_address() -> None:
    found = program_map([_entry(_index())])

    assert found
    assert (found.entry, found.image_base, found.named_by) == (
        "ev_0024",
        BASE,
        "the file's function table",
    )
    first = found.function_at(BASE + 0x1000)
    assert first is not None
    assert (first.name, first.own, first.size, first.artefacts) == ("main.first", True, 320, 3)
    assert [t.text for t in first.texts] == ["counted", "terminated"]
    assert found.text_at(BASE + 0x5000) == ProgramText(BASE + 0x5000, "counted", 7)
    assert found.text_at(BASE + 0x5010) == ProgramText(BASE + 0x5010, "terminated", None)
    assert found.table_at(BASE + 0x6000) == TextTable(BASE + 0x6000, ("one", "two"), 3)
    assert found.name_at(BASE + 0x9000) == "runtime.first"
    assert found.name_at(BASE + 0x2000) == ""


def test_an_offset_from_the_image_base_reads_the_same() -> None:
    found = program_map([_entry(_index())])

    assert found.text_at(0x5000) == found.text_at(BASE + 0x5000)
    assert found.name_at(0x9000) == "runtime.first"
    assert found.function_at(0x1000) == found.function_at(BASE + 0x1000)
    assert found.text_at(0x5001) is None
    assert found.text_at(-1) is None


def test_the_programs_own_functions_are_all_there_rows_or_not() -> None:
    found = program_map([_entry(_index())])

    assert found.own() == (BASE + 0x1000, BASE + 0x3000)
    last = found.function_at(BASE + 0x3000)
    assert last is not None
    assert (last.name, last.size, last.artefacts, last.texts) == ("main.last", 48, 0, ())
    other = found.function_at(BASE + 0x2000)
    assert other is not None
    assert not other.own


def test_an_index_that_states_none_of_it_is_a_map_without_it() -> None:
    row = {"function": hex(BASE + 0x2000), "offset": "0x2000", "direct": 1}
    found = program_map([_entry({"image_base": hex(BASE), "rows": [row]})])

    assert found
    assert found.own() == ()
    assert not found.names
    assert not found.texts


@pytest.mark.parametrize(
    ("entries", "why"),
    [
        ([], NO_INDEX),
        ([_entry(ok=False)], "[ev_0024] the function index failed"),
        ([_entry(truncated=True)], "[ev_0024] the function index's answer is not kept"),
        ([_entry({"function": hex(BASE), "callees": []})], NO_INDEX),
        ([_entry(_index(), facts={"v": 1, "kind": "strings"})], NO_INDEX),
    ],
)
def test_no_whole_index_is_no_map_and_says_why(entries: list[LedgerEntry], why: str) -> None:
    found = program_map(entries)

    assert not found
    assert found.absent == why
    assert found.function_at(BASE + 0x1000) is None


def test_the_last_whole_index_counts() -> None:
    later = _index() | {"named_by": "another table"}
    asked = {"function": hex(BASE + 0x1000), "callees": []}
    found = program_map([_entry(_index()), _entry(later, 30), _entry(asked, 31)])

    assert (found.entry, found.named_by) == ("ev_0030", "another table")


def test_a_text_reached_through_a_header_is_found_at_both_addresses() -> None:
    data = _index()
    data["rows"][0]["plain_strings"].append(
        {"text": "behind", "at": hex(BASE + 0x5040), "length": 6, "header": hex(BASE + 0x7000)}
    )
    found = program_map([_entry(data)])
    expected = ProgramText(BASE + 0x5040, "behind", 6, BASE + 0x7000)
    assert found.text_at(BASE + 0x5040) == found.text_at(0x7000) == expected


def test_the_calls_and_the_addresses_taken_are_read_by_function() -> None:
    row = {
        "function": hex(BASE + 0x1000),
        "callees": [hex(BASE + 0x2000), "no address"],
        "callers": [hex(BASE + 0x3000)],
        "takes_address_of": [hex(BASE + 0x4000)],
    }
    data = {
        "image_base": hex(BASE),
        "rows": [row, "no row"],
        "other_callees": {hex(BASE + 0x3000): [hex(BASE + 0x1000), hex(BASE + 0x2000)]},
        "addresses_taken": {hex(BASE + 0x2000): [hex(BASE + 0x4000)], "bad": ["0x1"]},
    }
    found = program_map([_entry(data)])

    assert found.calls == {
        BASE + 0x1000: (BASE + 0x2000,),
        BASE + 0x3000: (BASE + 0x1000, BASE + 0x2000),
    }
    assert found.address_takers == {BASE + 0x4000: (BASE + 0x1000, BASE + 0x2000)}


def _calls(calls: dict[int, list[int]], **more: Any) -> ProgramMap:
    stated = {hex(a): [hex(c) for c in callees] for a, callees in calls.items()}
    return program_map(
        [_entry({"image_base": hex(BASE), "rows": [], "other_callees": stated, **more})]
    )


def test_a_head_calls_others_and_no_function_of_the_index_calls_it() -> None:
    one, two, shared, below, leaf = (BASE + 0x1000 * n for n in range(1, 6))
    ring = [BASE + 0x9000, BASE + 0xA000]
    found = _calls(
        {
            one: [shared, one],
            two: [shared, below],
            below: [leaf],
            ring[0]: [ring[1]],
            ring[1]: [ring[0]],
            BASE + 0xB000: [BASE + 0xB000],
        },
        addresses_taken={hex(leaf): [hex(one)]},
    )

    # A call of itself is no call of it by another, and makes it no caller either.
    assert found.heads == (
        CodeHead(two, calls=2, alone=2),
        CodeHead(one, calls=1, alone=0, taken_in=(leaf,)),
    )
    assert _calls({}).heads == ()
    assert program_map([]).heads == ()


def test_heads_of_equal_reach_stand_by_calls_then_size_then_address() -> None:
    shared, other = BASE + 0x8000, BASE + 0x8100
    rows = [{"function": hex(BASE + 0x3000), "size": 64, "callees": [hex(shared)]}]
    found = _calls(
        {
            BASE + 0x1000: [shared],
            BASE + 0x2000: [shared],
            BASE + 0x4000: [shared, other],
            BASE + 0x5000: [other],
        },
        rows=rows,
    )

    assert [head.address - BASE for head in found.heads] == [0x4000, 0x3000, 0x1000, 0x2000, 0x5000]


@pytest.mark.parametrize("shape", ["heads", "rings", "chain"])
def test_the_heads_of_a_hostile_call_graph_cost_linear_time(shape: str) -> None:
    def run(size: int) -> Any:
        at = [BASE + 0x10 * n for n in range(1, size + 1)]
        calls = {
            "heads": {a: [BASE] for a in at},
            "rings": {a: [at[n ^ 1], BASE] for n, a in enumerate(at[: size & ~1])},
            "chain": {a: [b, BASE] for a, b in zip(at, at[1:], strict=False)},
        }[shape]
        entry = _entry(
            {"rows": [], "other_callees": {hex(a): [hex(c) for c in cs] for a, cs in calls.items()}}
        )

        def read() -> None:
            assert len(program_map([entry]).heads) == {"heads": size, "rings": 0, "chain": 1}[shape]

        return read

    assert_scales(run, 25_000, factor=4)
