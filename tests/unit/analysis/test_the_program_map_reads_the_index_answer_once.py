"""One reading of the function index gives every reader its functions, names, texts and tables.

A reader asks by address, virtual or as an offset from the image base, and
gets what the answer states or nothing; an answer that lists no rows is no
map, and the map says why. Every name and address here is synthetic.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from tests.linear_cost import assert_scales_grown

from malspark.analysis.program_map import (
    NO_INDEX,
    ProgramFunction,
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


def _texts(*spans: tuple[int, str, int | None]) -> ProgramMap:
    texts = {at: ProgramText(at, text, length) for at, text, length in spans}
    held = ProgramFunction(0x401000, texts=tuple(texts.values()))
    other = ProgramFunction(0x402000, texts=tuple(texts.values())[:1])
    return ProgramMap(image_base=0x400000, functions={0x401000: held, 0x402000: other}, texts=texts)


def test_the_text_an_address_lies_in_is_the_one_that_starts_last() -> None:
    held = _texts(
        (0x500000, "a" * 100, None),
        (0x500010, "bbbb", 4),
        (0x500050, "c" * 0x40, None),
        (0x500200, "é", None),
    )
    wanted = {
        0x4FFFFF: None,
        0x500000: 0x500000,
        0x500010: 0x500010,
        0x500013: 0x500010,
        0x500014: 0x500000,
        0x50004F: 0x500000,
        0x500050: 0x500050,
        0x50008F: 0x500050,
        0x500090: None,
        0x500201: 0x500200,
        0x500202: None,
        # An offset from the image base.
        0x100011: 0x500010,
    }
    for address, start in wanted.items():
        found = held.text_over(address)
        assert (found.address if found else None) == start, hex(address)
    assert ProgramMap(absent="none").text_over(0x500000) is None


def test_every_address_reads_as_a_scan_of_the_texts_does() -> None:
    spans = [(0x500000 + (n * 37) % 211, "x" * (1 + (n * 53) % 60), None) for n in range(80)]
    held = _texts(*spans)
    for address in range(0x4FFFF0, 0x500140):
        over = [t for t in held.texts.values() if t.address <= address < t.address + t.size]
        assert held.text_over(address) == max(over, key=lambda t: t.address, default=None)


def test_the_functions_that_refer_to_a_text_are_listed() -> None:
    held = _texts((0x500000, "one", None), (0x500010, "two", None))
    assert held.referring_to(0x500000) == (0x401000, 0x402000)
    assert held.referring_to(0x100010) == (0x401000,)
    assert held.referring_to(0x500001) == ()


def test_an_import_is_held_with_the_functions_that_call_it() -> None:
    data = _index()
    data["rows"][0]["imports"] = [{"name": "CreateFileW", "sources": []}, {"name": 5}, "x"]
    data["rows"][1]["imports"] = [{"name": "CreateFileW"}, {"name": "ReadFile"}]
    found = program_map([_entry(data)])

    assert found.imports == {
        "CreateFileW": (BASE + 0x1000, BASE + 0x2000),
        "ReadFile": (BASE + 0x2000,),
    }


def test_a_text_searched_for_is_found_in_every_name_and_text_once() -> None:
    data = _index()
    data["rows"][0]["imports"] = [{"name": "oneCall"}]
    data["rows"][0]["text_tables"].append({"at": hex(BASE + 0x6010), "texts": ["one", "counted"]})
    found = program_map([_entry(data)])

    def held(term: str, **how: bool) -> list[tuple[str, str, int | None, int]]:
        return [(s.part, s.value, s.address, s.at) for s in found.holding(term, **how)]

    # A text two tables list, or a table and the code, is one text.
    assert held("one") == [("import", "oneCall", None, 0), ("table", "one", BASE + 0x6000, 0)]
    assert held("nte") == [("text", "counted", BASE + 0x5000, 3)]
    assert held("main.") == [
        ("function", "main.last", BASE + 0x3000, 0),
        ("function", "main.first", BASE + 0x1000, 0),
    ]
    assert held("COUNTED") == [] and len(held("COUNTED", any_case=True)) == 1
    assert held("") == held("counted\0terminated") == held("absent") == []
    assert ProgramMap(absent="none").holding("one") == []


def test_a_search_is_linear_in_the_texts() -> None:
    def build(count: int) -> ProgramMap:
        return ProgramMap(texts={n: ProgramText(n, "aa" * 8) for n in range(count)})

    def read(held: ProgramMap) -> object:
        return len(ProgramMap(texts=held.texts).holding("a"))

    assert_scales_grown(build, 5_000, read, factor=4)


def test_reading_which_text_holds_an_address_is_linear_to_build() -> None:
    def build(count: int) -> ProgramMap:
        # Every text runs to the end of the last: all of them overlap.
        return _texts(*((0x500000 + n, "x", count - n) for n in range(count)))

    def read(held: ProgramMap) -> object:
        return ProgramMap(texts=held.texts).text_over(0x500001)

    assert_scales_grown(build, 5_000, read, factor=4)
