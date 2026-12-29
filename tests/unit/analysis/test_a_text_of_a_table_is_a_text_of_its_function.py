"""A text a function reaches through a table of texts is a text of that function for every reader.

The index lists a table's texts beside the function's other texts
(``text_tables``). One reading (``program_map.row_texts``) gives all of them:
to the names a denial is read against, to the roots an entry's values have and
to the link from a behaviour to the code. Every name and address is synthetic.
"""

from __future__ import annotations

import json
from typing import Any

from tests.linear_cost import assert_scales_grown

from malspark.analysis import behaviour_code
from malspark.analysis.evidence_roots import EntryRoots, _read_function_index
from malspark.analysis.program_map import row_texts
from malspark.reporting.ledger_entities import RunNames, run_names
from malspark.reporting.section_agreement import _no_text_tied, _text_fact
from malspark.schemas.evidence import LedgerEntry

BASE = 0x400000
ROUTINE = BASE + 0x1000
TABLE = {"at": hex(BASE + 0x5000), "entries": 4, "texts": ["first name", "second name", "Third"]}


def _data(**parts: Any) -> dict[str, Any]:
    row = {"function": hex(ROUTINE), "offset": "0x1000", "callees": [], **parts}
    return {"image_base": hex(BASE), "rows": [row], "other_callees": {}, "resolved_slots": {}}


def _names(data: dict[str, Any]) -> RunNames:
    facts = {"v": 1, "kind": "function_index", "reader": "function_table"}
    entry = LedgerEntry(id="ev_0025", tool="code_index", output=json.dumps(data), facts=facts)
    return run_names([entry], (BASE,))


def test_a_row_gives_its_decoded_its_plain_and_its_tables_texts() -> None:
    row = {
        "text_tables": [TABLE, "no table", {"texts": "no list"}],
        "plain_strings": [{"text": "plain"}, {"text": 7}, None],
        "decoded_strings": [{"text": "decoded", "sources": ["ev_0019"]}, {"text": ""}],
    }
    assert [(key, text) for key, text, _ in row_texts(row)] == [
        ("decoded_strings", "decoded"),
        ("plain_strings", "plain"),
        *(("text_tables", text) for text in TABLE["texts"]),
    ]


def test_a_function_with_a_table_alone_is_never_said_to_have_no_text() -> None:
    names = _names(_data(text_tables=[TABLE]))
    routine = next(iter(names.rows))
    assert names.texts_of[routine] == ["first name", "second name", "third"]
    fact = _text_fact("second name", names)
    assert fact is not None and "the function index (ev_0025) ties it to the" in fact.text
    # A function whose row lists none is still said to have none.
    bare = _names(_data())
    assert not bare.texts_of and "ties no text" in _no_text_tied(bare, routine)


def test_a_tables_text_has_its_functions_root() -> None:
    found = EntryRoots()
    _read_function_index(found, _data(text_tables=[TABLE]))
    assert set(found.by_value) == {"first name", "second name", "third"}
    assert set().union(*found.by_value.values()) == set(found.roots)


def test_a_behaviour_is_linked_to_the_code_that_holds_its_text_in_a_table() -> None:
    placed = behaviour_code._index_functions(_data(text_tables=[TABLE]))
    assert placed == {text: ["0x1000"] for text in TABLE["texts"]}


def test_the_reading_is_linear_in_a_table() -> None:
    assert_scales_grown(
        lambda n: {"text_tables": [{"texts": [f"text {i}" for i in range(n)]}]},
        2_000,
        lambda row: sum(1 for _ in row_texts(row)),
    )
