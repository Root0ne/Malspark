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
from malspark.analysis.function_index_reads import index_reads, plain_name, table_row
from malspark.core.config import Settings
from malspark.core.container import ServiceContainer
from malspark.pipeline import nodes
from malspark.pipeline.run_state import index_read_line, render_run_state
from malspark.pipeline.triage_pack import INDEX_TOOL, pack_entries, render_pack
from malspark.reporting.ledger_entities import hold_data, run_names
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


def _text_at(entries: list[LedgerEntry], routine: int) -> Any:
    """What is said of a data address the routine's listing (ev_0040) names."""
    names, at = run_names(entries, (BASE,)), BASE + 0x8000
    hold_data(names, BASE + routine, f"  use(&DAT_{at:x});", ("ev_0040",), ("DAT_",))
    fact = _text_at_fact(f"{BASE + routine:x}:{at:x}", names)
    assert fact is not None
    return fact


def _calls(entries: list[LedgerEntry], name: str) -> Any:
    """What is said of an API the file imports."""
    imports = LedgerEntry(id="ev_0005", tool="header", structured={"imports": [{"function": name}]})
    fact = _api_fact(name.lower(), run_names([*entries, imports], (BASE,)), {}, {})
    assert fact is not None
    return fact


class TestWhatTheWriterIsTold:
    def test_a_whole_table_is_named_with_its_entry_its_reader_and_its_form(self) -> None:
        text, printed = _said([_dropped(), _entry(31, _table(ROWS))])
        assert (
            "the function index (ev_0031) lists no call to it; it was read whole by reader, as a "
            "table (3 routines); a routine's line counts its strings without their texts; sources "
            "it did not include: rule_source; no routine was read from ev_0024: its answer was "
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
        assert "read whole by an agent, as a table" in _said([_entry(31, _table(ROWS), "")])[0]

    def test_routines_read_one_by_one_are_a_part(self) -> None:
        entries = [_dropped(), _entry(31, _one(ROWS[0])), _entry(32, _one(ROWS[1]), "second")]
        text, printed = _said(entries)
        assert "lists no call to it among the routines read from it" in text
        assert (
            "the function index (ev_0031, ev_0032) lists no call to it among the routines read "
            "from it; it was read in part by reader, second, one routine at a time "
            "(2 routines; it lists others too)" in text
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
            (
                _entry(31, _answered(row='- 0x401000: calls "A'), truncated=True),
                "its answer was cut, and no routine can be read from it",
            ),
            (
                _entry(31, _answered(row="- 0x401000: jumps nowhere")),
                "a form the platform reads no routines from",
            ),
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
            ([_entry(31, _table(ROWS))], "counts its strings and does not write them"),
            (
                [_entry(31, _one(ROWS[2]))],
                "no row of that routine was read from the function index (ev_0031), so whether it "
                "ties a text to it is not known",
            ),
        ):
            fact = _text_at([*entries, listed], 0x1000)
            assert expected in fact.text
            assert "ties no text" not in fact.text


# What a second reader lists that ``ROWS`` does not.
SECRET = _row(0x5000, calls=("SecretApi",))


class TestACallAnyAnswerListsIsListed:
    """No sentence says the index lists no call that an answer the run holds lists."""

    @pytest.mark.parametrize("first", [ROWS, []])
    def test_a_second_table_that_lists_more_is_read_too(self, first: list[dict[str, Any]]) -> None:
        entries = [
            _entry(31, _table(first, len(first))),
            _entry(32, _table([*ROWS, SECRET], 4), "second"),
        ]
        fact = _calls(entries, "SecretApi")
        assert "the function index (ev_0032) lists a call to it from the routine at" in fact.text
        assert fact.cites == frozenset({"ev_0032"})
        text, printed = _said([_dropped(), *entries])
        assert "ev_0032) lists no call to it; it was read whole" in text
        assert "(4 routines)" in text
        assert printed == "the function index lists no call to OtherThing"

    def test_a_part_beside_a_whole_table_makes_the_whole_a_part(self) -> None:
        entries = [_entry(31, _table(ROWS)), _entry(32, _one(SECRET, 90), "second")]
        assert "(ev_0032) lists a call to it" in _calls(entries, "SecretApi").text
        text, printed = _said(entries)
        assert (
            "the function index (ev_0031, ev_0032) lists no call to it among the routines read "
            "from it; it was read in part by reader, second, as a table and one routine at a time "
            "(4 routines; it lists others too)" in text
        )
        assert printed.endswith("among the routines read from it")

    def test_two_answers_that_name_different_calls_in_one_routine_keep_both(self) -> None:
        other = [_row(0x1000, calls=("SecretApi",)), *ROWS[1:]]
        entries = [_entry(31, _table(ROWS)), _entry(32, _table(other), "second")]
        for name, entry in ((CALLED, "ev_0031"), ("SecretApi", "ev_0032")):
            fact = _calls(entries, name)
            assert f"the function index ({entry}) lists a call to it" in fact.text
            assert fact.cites == frozenset({entry})

    def test_a_routine_one_answer_lists_twice_keeps_the_names_of_both(self) -> None:
        entries = [_entry(31, _table([*ROWS, _row(0x1000, calls=("SecretApi",))]))]
        for name in (CALLED, "SecretApi"):
            assert "(ev_0031) lists a call to it" in _calls(entries, name).text

    def test_an_answer_that_adds_nothing_is_not_named(self) -> None:
        text, _ = _said([_entry(31, _table(ROWS)), _entry(32, _one(ROWS[0]), "second")])
        assert "the function index (ev_0031) lists no call" in text and "second" not in text

    def test_strings_a_second_answer_counts_are_counted(self) -> None:
        bare_of_texts = [_row(0x1000, calls=(CALLED,)), *ROWS[1:]]
        entries = [_entry(31, _table(bare_of_texts)), _entry(32, _table(ROWS), "second")]
        assert "(ev_0032) counts its strings" in _text_at(entries, 0x1000).text

    @pytest.mark.parametrize("last", ["the pack's", "an agent's"])
    def test_whole_rows_in_the_pack_s_form_deny_no_call_another_answer_lists(
        self, last: str
    ) -> None:
        pack = _entry(24, _answered(rows=ROWS, other_callees={}), "pipeline", INDEX_TOOL)
        if last == "the pack's":
            entries = [pack, _entry(31, _one(SECRET, 90))]
            name, entry = "SecretApi", "ev_0031"
        else:
            # The last answer in that form is the index the facts name.
            entries = [pack, _entry(31, _answered(rows=[SECRET], other_callees={}))]
            name, entry = CALLED, "ev_0024"
        fact = _calls(entries, name)
        assert f"the function index ({entry}) lists a call to it" in fact.text
        assert fact.cites == frozenset({entry})


class TestAnAnswerThatSaysItIsAPart:
    @pytest.mark.parametrize(
        ("says", "args"),
        [
            ({"truncated": True}, {}),
            ({"has_more": True}, {}),
            ({"next_offset": 3}, {}),
            ({"meta": {"next_cursor": "x"}}, {}),
            ({"page": 1, "pages": 9}, {}),
            ({"offset": 40}, {}),
            ({"total_matched": 4000}, {}),
            ({"returned": 2}, {}),
        ],
    )
    def test_its_count_proves_nothing_whole(
        self, says: dict[str, Any], args: dict[str, Any]
    ) -> None:
        text, printed = _said([_entry(31, _table(ROWS) | says, args=args)])
        assert "it was read in part by reader, as a table (3 routines; it lists others too)" in text
        assert printed.endswith("among the routines read from it")

    @pytest.mark.parametrize(
        ("says", "args"),
        [
            ({}, {"pattern": "Gate"}),
            ({}, {"limit": 3}),
            ({}, {"limit": "3"}),
            ({}, {"offset": 5}),
            ({"page": 1}, {}),
        ],
    )
    def test_a_call_that_may_have_left_routines_out_proves_neither(
        self, says: dict[str, Any], args: dict[str, Any]
    ) -> None:
        text, printed = _said([_entry(31, _table(ROWS) | says, args=args)])
        assert (
            "it was read by reader, as a table (3 routines; whether it lists others is not known)"
            in text
        )
        assert printed.endswith("among the routines read from it")

    @pytest.mark.parametrize(
        ("says", "args"),
        [
            ({"truncated": False, "next_offset": None, "returned": 3, "total_matched": 3}, {}),
            ({}, {"limit": 100, "offset": 0, "pattern": "", "cursor": None}),
        ],
    )
    def test_an_answer_that_left_nothing_out_is_whole(
        self, says: dict[str, Any], args: dict[str, Any]
    ) -> None:
        text, _ = _said([_entry(31, _table(ROWS) | says, args=args)])
        assert "it was read whole by reader" in text

    def test_pages_read_to_the_end_are_not_said_to_leave_routines_out(self) -> None:
        pages = [
            _entry(31, _table(ROWS[:2], 4) | {"next_offset": 2}),
            _entry(32, _table([ROWS[2], SECRET], 4) | {"offset": 2}),
        ]
        text, printed = _said(pages)
        assert "as a table (4 routines; whether it lists others is not known)" in text
        assert printed.endswith("among the routines read from it")
        assert (
            "it was read in part by reader, as a table (2 routines; it lists others too)"
            in (_said(pages[:1])[0])
        )

    def test_a_table_and_the_one_routine_it_left_out_are_not_said_in_part(self) -> None:
        # The two state their joined sources differently, so no count of theirs proves a whole.
        alone = _one(ROWS[2]) | {"joined": ["header", "decoder"]}
        text, _ = _said([_entry(31, _table(ROWS[:2])), _entry(32, alone)])
        assert "(3 routines; whether it lists others is not known)" in text

    @pytest.mark.parametrize("says", [{"truncated": True}, {}])
    def test_an_answer_that_states_more_routines_leaves_none_whole(
        self, says: dict[str, Any]
    ) -> None:
        more = _table(ROWS, 4000) | says
        text, printed = _said([_entry(31, _table(ROWS)), _entry(32, more, "second")])
        # The entry the larger number stands in is named with the one the rows are from.
        assert (
            "the function index (ev_0031, ev_0032) lists no call to it among the routines read "
            "from it; it was read in part by reader, second, as a table "
            "(3 routines; it lists others too)" in text
        )
        assert printed.endswith("among the routines read from it")

    @pytest.mark.parametrize("says", [{"total_count": 4000}, {"total_matched": 4000}])
    @pytest.mark.parametrize("total", [3, None])
    def test_more_routines_stated_under_another_count_leave_none_whole(
        self, says: dict[str, Any], total: int | None
    ) -> None:
        more = _table(ROWS) | says | {"total": total}
        text, printed = _said([_entry(31, _table(ROWS)), _entry(32, more, "second")])
        assert "(ev_0031, ev_0032) lists no call to it among the routines read from it" in text
        how = {
            # Of the index's own rows; the other may count every function of the program.
            "total_matched": "it was read in part by reader, second, as a table (3 routines; it "
            "lists others too)",
            "total_count": "it was read by reader, second, as a table (3 routines; it counts "
            "4000, and whether it lists others is not known)",
        }
        assert how[next(iter(says))] in text
        assert printed.endswith("among the routines read from it")

    @pytest.mark.parametrize("key", ["total_count", "totalCount"])
    def test_a_count_of_the_program_s_functions_does_not_say_it_lists_others(
        self, key: str
    ) -> None:
        text, printed = _said([_entry(31, _table(ROWS) | {key: 4000})])
        assert (
            "it was read by reader, as a table (3 routines; it counts 4000, and whether it "
            "lists others is not known)" in text
        )
        assert printed.endswith("among the routines read from it")

    def test_routines_read_one_by_one_are_no_whole_of_more(self) -> None:
        entries = [_entry(31 + n, _one(row) | {"total_count": 4000}) for n, row in enumerate(ROWS)]
        text, printed = _said(entries)
        assert (
            "it was read by reader, one routine at a time (3 routines; it counts 4000, and "
            "whether" in text
        )
        assert printed.endswith("among the routines read from it")

    def test_a_routine_a_table_lists_with_nothing_of_its_own_is_one_it_listed(self) -> None:
        text, _ = _said([_entry(31, _table([*ROWS, _row(0x7000)], 4))])
        assert "as a table (4 routines; whether it lists others is not known)" in text

    def test_a_line_that_is_no_row_proves_nothing_whole(self) -> None:
        data = _table(ROWS)
        cut = row_line(_row(0x1000, calls=("SecretApi",)), "this answer").partition(");")[0]
        data["table"] = f"{data['table']}\n{cut}"
        text, printed = _said([_entry(31, data)], "SecretApi")
        assert "(3 routines; whether it lists others is not known)" in text
        assert printed == (
            "the function index lists no call to SecretApi among the routines read from it"
        )

    def test_a_line_not_read_is_named_beside_a_whole_table(self) -> None:
        data = _table(ROWS)
        cut = row_line(_row(0x1000, calls=("SecretApi",)), "this answer").partition(");")[0]
        data["table"] = f"{data['table']}\n{cut}"
        text, printed = _said([_entry(31, _table(ROWS)), _entry(32, data, "second")], "SecretApi")
        assert "(ev_0031, ev_0032) lists no call to it among the routines read from it" in text
        assert "by reader, second, as a table (3 routines; whether it lists others" in text
        assert printed.endswith("among the routines read from it")

    def test_more_routines_than_an_index_states_prove_its_count_wrong(self) -> None:
        entries = [_entry(31, _table(ROWS)), _entry(32, _one(SECRET))]
        assert not index_reads(entries).whole()


class TestARoutineThatHoldsNothing:
    @pytest.mark.parametrize("before", [[], [_entry(30, _table(ROWS))]])
    def test_it_is_said_read_and_without_a_string(self, before: list[LedgerEntry]) -> None:
        fact = _text_at([*before, _entry(31, _one(_row(0x7000)))], 0x7000)
        assert "the function index (ev_0031) lists no string for that routine" in fact.text
        assert "ev_0031" in fact.cites and "no row of that routine" not in fact.text


class TestWhatTheAnswerStatesItLacks:
    def test_code_the_decoder_did_not_reach_and_a_doubtful_import_table_are_said(self) -> None:
        data = _table(ROWS) | {"undecoded_functions": 7, "imports_cut": "no: past the cap"}
        text, _ = _said([_entry(31, data)])
        assert (
            "; in 7 functions the decoder stopped early, so calls and strings past that point are "
            "not in it; its import table was read with gaps or doubts, which the answer states"
            in text
        )
        assert "decoder" not in _said([_entry(31, _table(ROWS))])[0]

    def test_answers_that_differ_are_not_said_alike(self) -> None:
        second = _table([*ROWS, SECRET], 4) | {"undecoded_functions": 1, "absent": {}}
        said = index_reads([_entry(31, _table(ROWS)), _entry(32, second)]).said()
        assert (
            "; sources not every answer included: rule_source; in at least 1 function the" in said
        )

    @pytest.mark.parametrize("cut", ['{"tool": "function_index", "table": "- 0x40', None])
    def test_a_cut_answer_is_said_cut(self, cut: str | None) -> None:
        # Cut as raw text, or as a document whose table kept its head alone.
        held = None if cut else _answered(table="3 of the 9 functions")
        entry = _entry(31, held, truncated=True)
        if cut:
            entry = entry.model_copy(update={"output": cut})
        assert (
            "ev_0031: its answer was cut, and no routine can be read from it" in _said([entry])[0]
        )

    def test_long_names_are_cut(self) -> None:
        data = _table(ROWS) | {"absent": {f"{n}" + '"' * 4000: "no" for n in range(9)}}
        said = index_reads([_entry(31, data, "a" * 4000)]).said()
        assert "a" * 60 + "…," in said and "and 3 more" in said
        assert len(said) < 800


class TestThePackSOwnRows:
    def _pack(self) -> LedgerEntry:
        return _entry(24, _answered(rows=ROWS, other_callees={}), "pipeline")

    def test_whole_rows_are_said_as_they_were(self) -> None:
        text, printed = _said([self._pack()])
        assert '"OtherThing": the function index (ev_0024) lists no call to it; ev_0005' in text
        assert printed == "the function index lists no call to OtherThing"

    def test_an_answer_in_another_form_is_named_beside_whole_rows(self) -> None:
        other = _entry(31, {"functions": [{"calls": ["SecretApi"]}]})
        text, printed = _said([self._pack(), other], "SecretApi")
        assert "(ev_0024) lists no call to it; no routine was read from ev_0031: its" in text
        assert printed == "the function index lists no call to SecretApi"

    def test_a_line_not_read_beside_whole_rows_leaves_no_flat_denial(self) -> None:
        data = _table(ROWS)
        cut = row_line(_row(0x1000, calls=("SecretApi",)), "this answer").partition(");")[0]
        data["table"] = f"{data['table']}\n{cut}"
        text, printed = _said([self._pack(), _entry(31, data)], "SecretApi")
        assert (
            "(ev_0024) lists no call to it among the routines it lists; a routine's line could "
            "not be read in ev_0031; ev_0005" in text
        )
        assert printed.endswith("among the routines it lists")

    @pytest.mark.parametrize(
        "more",
        [
            {"total": 4000, "truncated": True},
            {"total": 4000},
            {"total_count": 4000},
        ],
    )
    def test_whole_rows_beside_an_answer_that_states_more_are_not_said_whole(
        self, more: dict[str, Any]
    ) -> None:
        text, printed = _said([self._pack(), _entry(31, _table(ROWS) | more)])
        assert "(ev_0024) lists no call to it among the routines it lists; ev_0005" in text
        assert printed.endswith("among the routines it lists")

    @pytest.mark.parametrize("more", [{"total": 4000}, {"total_count": 4000}])
    def test_rows_fewer_than_the_pack_s_index_states_are_not_said_whole(
        self, more: dict[str, Any]
    ) -> None:
        held = _answered(rows=ROWS, other_callees={}) | more
        text, printed = _said([_entry(24, held, "pipeline", INDEX_TOOL)])
        assert "(ev_0024) lists no call to it among the routines it lists; ev_0005" in text
        assert printed.endswith("among the routines it lists")

    @pytest.mark.parametrize(
        ("rows", "total"),
        [
            # The pack's own index counts more routines than the whole table lists.
            (ROWS[:2], 5),
            # Its rows hold a routine the whole table does not.
            ([ROWS[0], _row(0x6000)], None),
        ],
    )
    def test_cut_rows_a_whole_table_does_not_cover_are_not_said_whole(
        self, rows: list[dict[str, Any]], total: int | None
    ) -> None:
        held = _answered(rows=rows) | {"total": total}
        pack = _entry(24, held, "pipeline", INDEX_TOOL, truncated=True)
        text, printed = _said([pack, _entry(31, _table(ROWS))])
        assert (
            "the function index (ev_0024, ev_0031) lists no call to it among the routines read "
            "from it; the index agents asked for was read whole in ev_0031 by reader" in text
        )
        assert printed.endswith("among the routines read from it")

    def test_cut_rows_a_whole_table_covers_are_whole_with_it(self) -> None:
        pack = _entry(24, _answered(rows=ROWS[:2]), "pipeline", INDEX_TOOL, truncated=True)
        _, printed = _said([pack, _entry(31, _table(ROWS))])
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

    @pytest.mark.parametrize("joined", [["header", "decoder"], "decoder, header"])
    def test_parts_of_two_indexes_never_count_together(self, joined: Any) -> None:
        other = _one(ROWS[2]) | {"joined": joined}
        assert index_reads([_entry(31, _table(ROWS[:2])), _entry(32, other)]).whole() == ()

    def test_the_sources_of_an_index_are_the_same_in_a_text_and_in_a_list(self) -> None:
        table = _table(ROWS[:2]) | {"joined": "decoder, header"}
        other = _one(ROWS[2]) | {"joined": ["header", "decoder"]}
        assert len(index_reads([_entry(31, table), _entry(32, other)]).whole()) == 2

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


class TestAnImportIsOneNameInEverySpelling:
    @pytest.mark.parametrize(
        ("called", "listed"),
        [
            ("NETLIB.dll!#115", "Ordinal_115"),
            ("#115", "Ordinal_115"),
            ("Ordinal_115", "#115"),
            ("netlib.OpenVault", "OpenVault"),
            ("NETLIB.dll.OpenVault", "OpenVault"),
            ("_OpenVault@8", "OpenVault"),
            ("@OpenVault@8", "OpenVault"),
            ("__imp_OpenVault", "OpenVault"),
            ("NETLIB.dll!__imp__OpenVault@8", "OpenVault"),
        ],
    )
    def test_a_call_a_row_lists_is_never_denied_under_the_list_s_spelling(
        self, called: str, listed: str
    ) -> None:
        rows = [_row(0x1000, calls=(called,))]
        pack = _entry(24, _answered(1, rows=rows, other_callees={}), "pipeline", INDEX_TOOL)
        imports = LedgerEntry(
            id="ev_0005",
            tool="header",
            structured={"imports": [{"dll": "NETLIB.dll", "function": listed}]},
        )
        for index in (pack, _entry(31, _table(rows, 1))):
            names = run_names([index, imports], (BASE,))
            assert len(names.apis) == 1
            fact = _api_fact(next(iter(names.apis)), names, {}, {})
            assert fact is not None and "lists a call to" in fact.qualifier

    def test_a_dot_is_part_of_a_name_whose_prefix_is_no_library_of_the_file(self) -> None:
        assert plain_name("runtime.start", {"netlib"}) == "runtime.start"
        assert plain_name("memcpy@LIBC_2.2") == "memcpy@LIBC_2.2"
        assert plain_name("_open") == "_open"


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

    def test_the_run_state_says_it_beside_rows_that_were_cut(self) -> None:
        pack = _entry(24, _answered(rows=ROWS[:2]), "pipeline", INDEX_TOOL, truncated=True)
        rows = [e.model_dump(mode="json") for e in (pack, _entry(31, _table(ROWS)))]
        block = render_run_state({"evidence_ledger": rows})
        (line,) = [x for x in block.split("\n") if "function index" in x]
        assert "lists the 2 functions" in line
        assert "callees; the index was read whole in ev_0031 by reader, as a table" in line

    def test_a_whole_answer_beside_an_index_that_states_more_is_whole_for_itself(self) -> None:
        held = _answered(rows=ROWS[:2]) | {"total": 5}
        pack = _entry(24, held, "pipeline", INDEX_TOOL, truncated=True)
        read = _entry(31, _table(ROWS))
        said = "the index agents asked for was read whole in ev_0031 by reader"
        assert said in index_read_line([pack, read], [pack])
        # Where the answer covers what the pack's entry states, it is the index.
        pack = _entry(24, held | {"total": 3}, "pipeline", INDEX_TOOL, truncated=True)
        assert ": the index was read whole in ev_0031" in index_read_line([pack, read], [pack])

    @pytest.mark.parametrize("rows", [7, "a row", {"function": "0x401000"}, None])
    def test_rows_that_are_no_list_are_no_routines(self, rows: Any) -> None:
        pack, read = (
            _entry(24, _answered(rows=rows), "pipeline", INDEX_TOOL),
            _entry(31, _table(ROWS)),
        )
        assert index_reads([read]).covers(rows, None)
        assert ": the index was read whole in ev_0031" in index_read_line([pack, read], [pack])
        assert render_pack([pack], 0) == "[ev_0024] function index: no: it holds no readable rows"
        assert not run_names([pack]).callees
        assert run_names([pack, read]).api(CALLED) is not None

    def test_a_bound_with_no_room_for_the_line_leaves_it_out(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(nodes, "upstream_chars", lambda *_a, **_k: 200)
        container = ServiceContainer(Settings(_env_file=None), mock=True)
        state: Any = self._state(_entry(31, _table(ROWS)))
        text = nodes.pack_text(state, container, for_reporter=True)
        assert "beside [ev_0024]" not in text and len(text) <= 200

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
            nodes,
            "pack_block_and_index_chars",
            lambda _entries, chars, **_: (seen.append(chars) or "PACK", 0),
        )
        container = ServiceContainer(Settings(_env_file=None), mock=True)
        state: Any = self._state(_entry(31, _table(ROWS)))
        line = index_read_line(state["evidence_ledger"], pack_entries(state["evidence_ledger"]))
        assert nodes.pack_text(state, container, for_reporter=True) == f"PACK\n{line}"
        assert nodes.pack_text(self._state(), container, for_reporter=True) == "PACK"
        # No bound stays none; else the line's room is the pack's.
        assert seen == [bound - len(line) - 1 if bound else 0, bound]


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
