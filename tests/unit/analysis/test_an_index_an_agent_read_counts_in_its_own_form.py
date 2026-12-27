"""A function index an agent read is an index the run read, in whatever form it was answered.

The pack's entry can keep its call alone while an agent's own call answers the
same index as a table of text lines, or one routine at a time. What the
report's writer is told names the entries, who read them, whether they cover
the index and what the form lacks; "no index was read" is said only where none
was. Every name and address here is synthetic.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from tests.linear_cost import assert_scales, assert_scales_grown

from malspark.agents.function_map import function_artefacts
from malspark.analysis.function_index_reads import index_reads, table_row
from malspark.core.config import Settings
from malspark.core.container import ServiceContainer
from malspark.pipeline import nodes
from malspark.pipeline.function_claims import function_facts
from malspark.pipeline.run_state import index_read_line, render_run_state
from malspark.pipeline.triage_pack import INDEX_TOOL, pack_entries
from malspark.reporting.ledger_entities import run_names
from malspark.reporting.section_agreement import _api_fact, _text_at_fact, _text_fact
from malspark.schemas.evidence import LedgerEntry
from malspark.tools.artefact_index import SELF, head_text, row_line

BASE = 0x400000
INDEX = {
    "v": 1,
    "kind": "function_index",
    "reader": "function_table",
    "arguments": {"path": "path", "carved": "carved_path"},
}
CALLED, OTHER = "OpenGateW", "CloseGate"


def _row(offset: int, *, calls: tuple[str, ...] = (), texts: int = 0) -> dict[str, Any]:
    return {
        "function": hex(BASE + offset),
        "offset": hex(offset),
        "direct": len(calls) + texts,
        "imports": [{"name": name, "sources": [SELF]} for name in calls],
        "plain_strings": [{"text": f"text {n}", "sources": [SELF]} for n in range(texts)],
        "callers": [],
        "callees": [hex(BASE + 0x9000)],
    }


ROWS = [
    _row(0x1000, calls=(CALLED,), texts=2),
    _row(0x2000, texts=1),
    _row(0x3000, calls=(OTHER,)),
]


def _answered(total: int = len(ROWS), **more: Any) -> dict[str, Any]:
    return {
        "tool": "function_index",
        "image_base": hex(BASE),
        "functions_known": 9,
        "total": total,
        "undecoded_functions": 0,
        "absent": {"rule_source": "no: this server runs none"},
        "joined": ["header"],
        **more,
    }


def _table(rows: list[dict[str, Any]], total: int = len(ROWS)) -> dict[str, Any]:
    data = _answered(total)
    lines = [head_text(data, total), *(row_line(row, "this answer") for row in rows)]
    return data | {"table": "\n".join(lines)}


def _one(row: dict[str, Any], total: int = len(ROWS)) -> dict[str, Any]:
    return _answered(total, row=row_line(row, "this answer"))


def _entry(
    number: int, data: Any, agent: str = "reader", tool: str = "list_code_facts", **more: Any
) -> LedgerEntry:
    """An index answer: its kind decides, never the name a server gives its tool."""
    return LedgerEntry(
        id=f"ev_{number:04d}",
        seq=number,
        agent=agent,
        tool=tool,
        output="" if data is None else json.dumps(data),
        structured=data,
        facts=INDEX,
        **more,
    )


def _dropped() -> LedgerEntry:
    return _entry(24, None, "pipeline", INDEX_TOOL, truncated=True)


def _said(entries: list[LedgerEntry], name: str = "OtherThing") -> tuple[str, str]:
    # An API the run holds and no index row calls.
    imports = LedgerEntry(id="ev_0005", tool="header", structured={"imports": [{"function": name}]})
    names = run_names([*entries, imports], (BASE,))
    fact = _api_fact(name.lower(), names, {}, {})
    assert fact is not None
    return fact.text, fact.qualifier


class TestWhatTheWriterIsTold:
    def test_a_whole_table_is_named_with_its_entry_its_reader_and_its_form(self) -> None:
        text, printed = _said([_dropped(), _entry(31, _table(ROWS))])
        assert (
            "the function index (ev_0031) lists no call to it; it was read whole in ev_0031 by "
            "reader, as a table (3 routines); it counts a routine's strings without their texts; "
            "not joined in it: rule_source; no routine was read from ev_0024: its answer was "
            "dropped (evidence byte budget)" in text
        )
        assert printed == "the function index lists no call to OtherThing"

    def test_a_call_a_table_line_names_is_listed_from_its_routine(self) -> None:
        names = run_names([_dropped(), _entry(31, _table(ROWS))], (BASE,))
        fact = _api_fact(CALLED.lower(), names, {}, {})
        assert fact is not None
        assert "the function index (ev_0031) lists a call to it from the routine at" in fact.text
        assert "ev_0031" in fact.cites

    def test_a_row_the_cut_pack_index_holds_stays_its_own(self) -> None:
        pack = _entry(24, _answered(rows=ROWS[:2]), "pipeline", INDEX_TOOL, truncated=True)
        names = run_names([pack, _entry(31, _table(ROWS))], (BASE,))
        for name, entry in ((CALLED, "ev_0024"), (OTHER, "ev_0031")):
            fact = _api_fact(name.lower(), names, {}, {})
            assert fact is not None and fact.cites == frozenset({entry})
        fact = _text_fact(next(iter(names.texts)), names)
        assert fact is not None and fact.cites == frozenset({"ev_0024"})

    def test_an_entry_that_names_no_agent_is_an_agent_s(self) -> None:
        assert "in ev_0031 by an agent, as a table" in _said([_entry(31, _table(ROWS), "")])[0]

    def test_routines_read_one_by_one_are_a_part(self) -> None:
        entries = [_dropped(), _entry(31, _one(ROWS[0])), _entry(32, _one(ROWS[1]), "second")]
        text, printed = _said(entries)
        assert "lists no call to it among the routines read from it" in text
        assert (
            "read in part in ev_0031, ev_0032 by reader, second, one routine at a time "
            "(2 routines; the others were not read)" in text
        )
        assert printed.endswith("among the routines read from it")

    def test_routines_that_hold_nothing_are_still_what_was_read(self) -> None:
        text, printed = _said([_dropped(), _entry(31, _one(_row(0x7000)))])
        assert "lists no call to it among the routines read from it" in text
        assert printed.endswith("among the routines read from it")

    def test_many_entries_are_counted_past_the_first_and_all_are_cited(self) -> None:
        entries = [_entry(31 + n, _one(_row(0x100 * n + 0x100, calls=("A",)))) for n in range(40)]
        imports = LedgerEntry(
            id="ev_0005", tool="header", structured={"imports": [{"function": "OtherThing"}]}
        )
        fact = _api_fact("otherthing", run_names([*entries, imports], (BASE,)), {}, {})
        assert fact is not None
        assert "ev_0036 and 34 more) lists no call" in fact.text and "ev_0037" not in fact.text
        assert len(fact.cites) == 41

    def test_a_call_is_cited_to_the_answer_that_lists_it(self) -> None:
        entries = [_entry(31, _one(ROWS[0])), _entry(32, _one(ROWS[1]))]
        fact = _api_fact(CALLED.lower(), run_names(entries, (BASE,)), {}, {})
        assert fact is not None and fact.cites == frozenset({"ev_0031"})

    def test_an_index_only_dropped_is_said_dropped(self) -> None:
        text, printed = _said([_dropped()])
        assert (
            "no routine of a function index was read (ev_0024: its answer was dropped "
            "(evidence byte budget)), so none lists whether a routine calls it" in text
        )
        assert "ev_" not in printed and "was dropped" in printed

    def test_no_answer_at_all_is_the_one_case_of_no_index(self) -> None:
        text, printed = _said([])
        assert "no function index was read, so none lists" in text
        assert printed.startswith("no function index was read, so none lists")

    @pytest.mark.parametrize(
        ("entry", "why"),
        [
            (_entry(31, None, ok=False, error="ValueError: x"), "failed"),
            (_entry(31, _answered(not_read="no: another machine")), "none of this file's code"),
            (_entry(31, _answered(row="no: no function holds it")), "it answered no routine"),
            (_entry(31, {"listing": [1, 2]}), "a form the platform reads no routines from"),
        ],
    )
    def test_an_answer_that_lists_nothing_is_said_with_why(
        self, entry: LedgerEntry, why: str
    ) -> None:
        text, _ = _said([entry])
        assert "ev_0031: " in text and why in text
        assert "no function index was read" not in text

    def test_an_index_of_another_file_is_not_the_sample_s(self) -> None:
        text, _ = _said([_entry(31, _table(ROWS), args={"carved_path": "/carved/x"})])
        assert "no function index was read" in text

    def test_strings_a_line_only_counts_are_never_said_absent(self) -> None:
        listed = LedgerEntry(id="ev_0040", tool="x")
        for entries, expected in (
            ([_entry(31, _table(ROWS))], "counts that routine's strings and does not write them"),
            ([_entry(31, _one(ROWS[2]))], "was read in part, and no row of that routine was read"),
        ):
            names = run_names([*entries, listed], (BASE,))
            from malspark.reporting.ledger_entities import hold_data

            at = BASE + 0x8000
            hold_data(names, BASE + 0x1000, f"  use(&DAT_{at:x});", ("ev_0040",), ("DAT_",))
            fact = _text_at_fact(f"{BASE + 0x1000:x}:{at:x}", names)
            assert fact is not None
            assert expected in fact.text
            assert "ties no text" not in fact.text


class TestThePackSOwnRows:
    def _pack(self) -> LedgerEntry:
        return _entry(24, _answered(rows=ROWS, other_callees={}), "pipeline")

    def test_whole_rows_are_said_as_they_were(self) -> None:
        text, printed = _said([self._pack()])
        assert '"OtherThing": the function index (ev_0024) lists no call to it; ev_0005' in text
        assert printed == "the function index lists no call to OtherThing"

    def test_an_answer_about_one_routine_takes_the_place_of_no_index(self) -> None:
        entries = [self._pack(), _entry(31, _one(ROWS[1])), _entry(32, _table(ROWS))]
        found = function_artefacts(entries)
        assert found.index_entry == "ev_0024"
        assert len(found.index_rows) == len(ROWS)
        assert run_names(entries, (BASE,)).index_entry == "ev_0024"


class TestWholeIsProven:
    def test_a_line_short_is_a_part(self) -> None:
        reads = index_reads([_entry(31, _table(ROWS[:-1]))])
        assert reads.whole() == () and "read in part" in reads.said()

    def test_a_cut_line_is_not_a_row(self) -> None:
        data = _table(ROWS)
        data["table"] = data["table"][:-10]
        assert index_reads([_entry(31, data, truncated=True)]).whole() == ()

    def test_parts_that_cover_the_index_are_whole(self) -> None:
        parts = [_entry(31, _table(ROWS[:2])), _entry(32, _one(ROWS[1])), _entry(33, _one(ROWS[2]))]
        reads = index_reads(parts)
        assert [r.entry for r in reads.whole()] == ["ev_0031", "ev_0033"]
        assert "read whole in ev_0031, ev_0033" in reads.said()

    def test_parts_of_two_indexes_never_count_together(self) -> None:
        other = _one(ROWS[2]) | {"joined": ["header", "decoder"]}
        assert index_reads([_entry(31, _table(ROWS[:2])), _entry(32, other)]).whole() == ()

    def test_a_routine_with_nothing_of_its_own_covers_nothing(self) -> None:
        parts = [_entry(31, _table(ROWS[:2])), _entry(32, _one(_row(0x7000)))]
        assert index_reads(parts).whole() == ()

    def test_a_table_that_states_no_total_proves_nothing(self) -> None:
        data = _table(ROWS)
        del data["total"]
        assert index_reads([_entry(31, data)]).whole() == ()

    def test_a_repeat_is_read_once(self) -> None:
        again = _entry(32, _table(ROWS), repeated_of="ev_0031")
        assert len(index_reads([_entry(31, _table(ROWS)), again]).read) == 1


class TestARowOfText:
    def test_the_names_are_read_back_as_the_sample_wrote_them(self) -> None:
        name = 'odd"n\\ame): calls'
        row = _row(0x1000, calls=(name, "Plain"), texts=3) | {
            "names": ['ex): "port'],
            "entry_point": True,
        }
        read = table_row(row_line(row, "this answer"))
        assert read is not None
        at, cells = read
        assert at == BASE + 0x1000
        assert [c["name"] for c in cells["imports"]] == [name, "Plain"]
        assert cells["strings_counted"] == 3

    def test_every_kind_of_cell_is_read(self) -> None:
        row = _row(0x1000, calls=("A",)) | {
            "slot_calls": [{"name": "B", "sources": ["ev_0002"]}],
            "resolved": [{"name": "C", "sources": ["ev_0002"]}],
            "decoded_strings": [{"text": "t", "sources": ["ev_0003"]}],
            "rules": [{"rule": "r", "sources": ["ev_0004"]}],
            "plain_strings": [{"text": "u", "sources": [SELF]}],
        }
        read = table_row(row_line(row, "ev_0009"))
        assert read is not None
        cells = read[1]
        assert [cells[k][0]["name"] for k in ("imports", "slot_calls", "resolved")] == list("ABC")
        assert cells["strings_counted"] == 2 and cells["own"]


class TestTheOtherReaders:
    def _state(self, *read: LedgerEntry) -> dict[str, Any]:
        return {"evidence_ledger": [e.model_dump(mode="json") for e in [_dropped(), *read]]}

    def test_the_run_state_says_who_read_it_again(self) -> None:
        state = self._state(_entry(31, _table(ROWS)))
        (line,) = [x for x in render_run_state(state).split("\n") if "function index" in x]
        assert line.startswith(
            "function index: [ev_0024] no: its output was dropped (evidence byte budget); the "
            "index was read whole in ev_0031 by reader, as a table (3 routines);"
        )
        assert line.endswith("function_index tool serves it whole or by address.")

    def test_the_writer_s_line_stands_only_where_an_agent_read_it(self) -> None:
        state = self._state(_entry(31, _table(ROWS)))
        rows = state["evidence_ledger"]
        line = index_read_line(rows, pack_entries(rows))
        assert line.startswith(
            "function index, beside [ev_0024]: the index was read whole in ev_0031 by reader"
        )
        rows = self._state()["evidence_ledger"]
        assert index_read_line(rows, pack_entries(rows)) == ""

    @pytest.mark.parametrize("bound", [4000, 0])
    def test_the_writer_s_pack_carries_the_line_inside_its_bound(
        self, monkeypatch: pytest.MonkeyPatch, bound: int
    ) -> None:
        seen: list[int] = []
        monkeypatch.setattr(nodes, "upstream_chars", lambda *_a, **_k: bound)
        monkeypatch.setattr(
            nodes, "pack_block", lambda _entries, chars, **_: seen.append(chars) or "PACK"
        )
        container = ServiceContainer(Settings(_env_file=None), mock=True)
        state: Any = self._state(_entry(31, _table(ROWS)))
        line = index_read_line(state["evidence_ledger"], pack_entries(state["evidence_ledger"]))
        assert nodes.pack_text(state, container, for_reporter=True) == f"PACK\n{line}"
        assert nodes.pack_text(self._state(), container, for_reporter=True) == "PACK"
        # No bound stays none; else the line's room is the pack's.
        assert seen == [bound - len(line) - 1 if bound else 0, bound]

    def test_the_claim_check_reads_no_text_form(self) -> None:
        # A line writes no string and no callee, so nothing a claim says is absent from it.
        facts = function_facts([_entry(31, _table(ROWS))], function_artefacts([_dropped()]))
        assert facts.absent.startswith("no: [ev_0024]")
        assert not facts.rows


def test_a_table_is_read_in_linear_time() -> None:
    def entries(n: int) -> list[LedgerEntry]:
        rows = [_row(0x1000 + 16 * i, calls=(f"Api{i % 50}", "B"), texts=1) for i in range(n)]
        return [_entry(31, _table(rows, n))]

    assert_scales(entries, 1500, lambda made: run_names(made, (BASE,)), factor=4)


@pytest.mark.parametrize(
    "piece",
    ['"', "\\", '"a", ', "(", 'calls "', "export ", "called by 1, ", "1 plain string (x), "],
)
def test_a_hostile_line_is_read_in_linear_time(piece: str) -> None:
    for head in ("- 0x1: ", '- 0x1 (export "', '- 0x1: calls "a', "- 0x1: refers to "):
        assert_scales_grown(lambda n, h=head: h + piece * n, 4000, table_row, factor=4)
