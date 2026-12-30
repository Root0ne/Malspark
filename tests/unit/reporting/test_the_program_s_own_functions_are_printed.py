"""The program's own functions stand in the bundle, read from the run's function index.

Where the index states the program's own functions, the report keeps a row for
each and the bundle prints them, saying first that they were read from the
file. The analyst report says how many there are and where they stand. Where
the index states none, nothing is kept and nothing is printed. Every value
here is synthetic.
"""

from __future__ import annotations

import json
import re
from typing import Any

import pytest

from malspark.agents.own_code import Listed
from malspark.reporting import program_functions
from malspark.reporting.composer_pro import held_text
from malspark.reporting.models import (
    DynamicBehavior,
    FileHashes,
    MalwareReport,
    NetworkDomain,
    NetworkIOCs,
    OwnFunctions,
    ProcessNode,
    SampleIdentity,
)
from malspark.reporting.program_functions import own_functions
from malspark.reporting.renderers.markdown import MarkdownRenderer
from malspark.schemas.evidence import LedgerEntry
from tests.linear_cost import assert_scales

BASE = 0x400000
FIRST, SECOND, LIBRARY = BASE + 0x1000, BASE + 0x2000, BASE + 0x9000
KIND = {
    "v": 1,
    "kind": "function_index",
    "reader": "function_table",
    "arguments": {"path": "path", "carved": "carved_path"},
}


def _entry(data: dict[str, Any]) -> LedgerEntry:
    return LedgerEntry.model_validate(
        {
            "id": "ev_0024",
            "agent": "pipeline",
            "stage": "triage_pack",
            "tool": "code_index",
            "facts": KIND,
            "ok": True,
            "structured": data,
            "output": json.dumps(data),
        }
    )


def _function(address: int, texts: list[str], **more: Any) -> dict[str, Any]:
    cells = [{"text": text, "at": hex(address + 0x100000 + n)} for n, text in enumerate(texts)]
    return {"function": hex(address), "direct": len(texts), "plain_strings": cells} | more


def _index(**more: Any) -> dict[str, Any]:
    return {
        "image_base": hex(BASE),
        "named_by": "the file's function table",
        "own_functions": {hex(FIRST): 320, hex(SECOND): 48},
        "function_names": {hex(SECOND): f"FUN_{SECOND:08x}"},
        "rows": [
            _function(
                FIRST,
                ["alpha text", "beta | `text`"],
                name="main.first",
                callees=[hex(SECOND), hex(LIBRARY)],
                imports=[{"name": "ReadFile"}],
                text_tables=[{"at": hex(BASE + 0x6000), "entries": 3, "texts": ["one", "two"]}],
            ),
            _function(LIBRARY, ["library text"]),
        ],
    } | more


def _report(own: OwnFunctions | None) -> MalwareReport:
    return MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="7" * 64), file_name="sample.exe"),
        verdict="Malware",
        overall_confidence=0.9,
        own_functions=own,
    )


def _printed(own: OwnFunctions | None, layout: str = "bundle") -> str:
    return MarkdownRenderer(layout=layout).render(_report(own))


def test_the_bundle_lists_each_own_function_with_its_size_calls_and_texts() -> None:
    own = own_functions([_entry(_index())])
    assert own is not None
    text = _printed(own)

    assert "### The program's own functions" in text
    assert "The platform read these functions from the file" in text
    assert (
        "this is the program's code, not a record of what ran. "
        "2 functions of the program's own code." in text
    )
    assert '| 0x401000 | `main.first` | 320 | 3 | 2 | `"alpha text"`, ' in text
    assert "| 0x402000 | - | 48 | - | 0 | - |" in text
    assert '| 0x406000 | 3 | 0x401000 | `"one"`, `"two"` and 1 more |' in text
    assert "library text" not in text
    assert "analyst" not in text.split("### The program's own functions")[1].split("##")[0]


def test_the_head_names_section_6_only_where_that_section_holds_what_ran() -> None:
    report = _report(own_functions([_entry(_index())]))
    # Of network rows alone section 6 says that they stand elsewhere.
    report.network = NetworkIOCs(domains=[NetworkDomain(fqdn="a.example.org", source="sandbox")])
    text = MarkdownRenderer(layout="bundle").render(report)
    assert "The sandbox recorded network activity only; it is in " in text
    assert "not a record of what ran. 2 functions of the" in text

    report.dynamic = DynamicBehavior(process_tree=[ProcessNode(pid=4, name="sample.exe")])
    text = MarkdownRenderer(layout="bundle").render(report)
    assert "not a record of what ran, which section 6 holds. 2 functions of the" in text


def test_a_function_says_which_entries_hold_its_code_where_the_reading_is_given() -> None:
    own = own_functions([_entry(_index())], Listed(whole={FIRST: ("ev_0050", "ev_0061")}))
    text = _printed(own)

    assert "2 functions of the program's own code; an agent opened the code of 1." in text
    assert "| ev_0050, ev_0061 |" in text
    assert "| not opened by any agent |" in text
    head = _printed(own, "analyst")
    assert re.search(
        r": 2\[\[\d+\]\]\(\S+\); an agent opened the code of 1; the evidence bundle", head
    )


def test_a_function_not_listed_whole_is_said_to_be() -> None:
    read = Listed(whole={FIRST: ("ev_0050",)}, in_part={SECOND: ("ev_0061",)})
    own = own_functions([_entry(_index())], read)
    text = _printed(own)

    assert (
        "2 functions of the program's own code; an agent opened the code of 1; the code of 1 "
        "more was opened only in part."
    ) in text
    assert "| ev_0050 |" in text
    assert "| ev_0061 (only in part) |" in text
    assert "the code of 1 more was opened only in part; the evidence" in _printed(own, "analyst")


def test_where_no_function_was_listed_the_head_says_so_once_and_no_row_does() -> None:
    text = _printed(own_functions([_entry(_index())], Listed()))

    assert "2 functions of the program's own code; an agent opened the code of none." in text
    assert "not opened by any agent" not in text
    assert '| 0x401000 | `main.first` | 320 | 3 | 2 | `"alpha text"`, ' in text


def test_a_row_the_entry_had_no_room_for_states_no_number_of_texts() -> None:
    text = _printed(own_functions([_entry(_index(left_out={"rows": 1}))]))

    assert "| 0x401000 | `main.first` | 320 | 3 | 2 |" in text
    assert "| 0x402000 | - | 48 | - | - | - |" in text
    assert "or had no room for the function's row. Source" in text


def test_a_table_whose_number_of_entries_is_a_reading_says_what_ended_it() -> None:
    table = {"at": hex(BASE + 0x6000), "entries": 2, "texts": ["one", "two"], "entries_read": "x"}
    index = _index(rows=[_function(FIRST, [], text_tables=[table])])
    own = own_functions([_entry(index)])

    said = "2, read up to the first entry that is no text"
    assert f'| 0x406000 | {said} | 0x401000 | `"one"`, `"two"` |' in _printed(own)
    stated = own_functions([_entry(_index())])
    assert stated is not None
    assert "entries_read" not in stated.tables[0].model_dump()


def test_texts_without_an_address_are_not_counted_as_none() -> None:
    cells = [{"text": "alpha text"}, {"text": "beta text"}]
    row = {"function": hex(FIRST), "direct": 2, "plain_strings": cells}
    text = _printed(own_functions([_entry(_index(rows=[row]))]))

    assert "| 0x401000 | - | 320 | 0 | - | - |" in text
    assert "| 0x402000 | - | 48 | - | 0 | - |" in text
    assert "Texts is a dash where it lists texts without their addresses or had no room" in text


def test_the_analyst_report_says_how_many_and_where_they_stand() -> None:
    text = _printed(own_functions([_entry(_index())]), "analyst")

    assert re.search(
        r"Functions of the program's own code, read from the file: 2\[\[\d+\]\]\(\S+\); ", text
    )
    assert "evidence-bundle.html#sec-static-properties" in text
    assert "main.first" not in text


@pytest.mark.parametrize("own", [{}, None])
def test_an_index_without_own_functions_prints_nothing(own: Any) -> None:
    data = _index()
    data.pop("own_functions")
    if own is not None:
        data["own_functions"] = own

    assert own_functions([_entry(data)]) is None
    assert own_functions([]) is None
    assert "own_functions" not in _report(None).model_dump()
    for layout in ("bundle", "full", "analyst"):
        assert "program's own" not in _printed(None, layout)


def test_every_bound_says_what_it_left_out(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(program_functions, "FUNCTIONS_KEPT", 1)
    texts = [f"{n:03d}" + "t" * 400 for n in range(20)]
    own = own_functions([_entry(_index(rows=[_function(SECOND, texts)]))])
    assert own is not None

    (row,) = own.rows
    assert row.address == hex(SECOND)
    assert max(map(len, row.texts)) <= program_functions.TEXT_CHARS
    assert sum(map(len, row.texts)) <= program_functions.TEXTS_CHARS
    text = _printed(own)
    assert f" and {20 - len(row.texts)} more |" in text
    assert "_Not shown here: 1 more, in ev_0024._" in text


def test_a_text_of_the_sample_cites_no_entry_and_is_held_by_no_other_reading() -> None:
    texts = ["see [ev_0999] there", "only in the table"]
    own = own_functions([_entry(_index(rows=[_function(FIRST, texts)]))])
    report = _report(own)

    assert "ev_0999" not in report.model_dump_json()
    assert "ev_0999" not in _printed(own)
    assert "only in the table" in _printed(own)
    assert "only in the table" not in held_text(report)


def test_a_large_index_costs_its_length() -> None:
    def entries(size: int) -> list[LedgerEntry]:
        rows = [_function(BASE + 16 * n, [f"text {n}", "shared"]) for n in range(size)]
        own = {row["function"]: 16 for row in rows}
        return [_entry(_index(rows=rows, own_functions=own))]

    assert_scales(entries, 1_000, own_functions)
