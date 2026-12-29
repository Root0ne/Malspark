"""A function index's long lists are numbers in the report, with the entry that holds them.

An index lists every function of the program, most of them its libraries': the
ledger keeps the list, the report says how long it is. A short one is drawn row
by row, as any answer is. Every value is synthetic.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.reporting.ledger_report import build_sections
from malspark.schemas.evidence import LedgerEntry

BASE = 0x400000


def _index(rows: int, tool: str = "function_index", **more: Any) -> LedgerEntry:
    listed = [{"function": hex(BASE + 0x10 * i), "direct": 1} for i in range(rows)]
    answer = {
        "image_base": hex(BASE),
        "functions_known": rows,
        "function_sources": {"entry point": 1},
        "rows": listed,
        "other_callees": {hex(BASE + 0x10 * i): [hex(BASE)] for i in range(rows)},
    }
    return LedgerEntry(id="ev_0009", tool=tool, args={}, structured=answer, **more)


def _drawn(entry: LedgerEntry) -> dict[str, Any]:
    return {s.title: s for s in build_sections([entry]) if "ev_0009" in s.evidence_ids}


@pytest.mark.parametrize(
    "more",
    [
        {},
        {
            "tool": "routine_table",
            "facts": {"v": 1, "kind": "function_index", "reader": "function_table"},
        },
    ],
)
def test_a_long_list_is_said_with_its_length(more: dict[str, Any]) -> None:
    sections = _drawn(_index(900, **more))
    assert len(sections) == 1
    rows = dict(next(iter(sections.values())).rows)
    said = "900, listed by address in the evidence ledger's entry"
    assert rows["rows"] == rows["other callees"] == said
    assert rows["functions known"] == "900"


def test_a_short_index_is_drawn_row_by_row() -> None:
    sections = _drawn(_index(3))
    assert sorted(len(s.rows) for s in sections.values())[0] == 3
    assert not any("listed by address" in str(s.rows) for s in sections.values())
