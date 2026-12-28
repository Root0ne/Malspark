"""A rewrite that changes what a sentence says happened is asked beside its entries' rows.

The agreement round's question shows entries by id alone, so a rewrite that turns an act into
a denial, or a denial into an act, was judged on another section's words. Where a turn goes
out anyway, each such rewrite is asked once more with the rows of the entries cited on either
side. The rows are part of an entry, so they are read and named as no source. The question is no
finding, opens no turn and is bounded, what did not fit named. Values and ids are made up.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.pipeline.validation import EntryTexts
from malspark.reporting.entry_denials import entry_shown
from malspark.reporting.section_agreement import (
    _RETRY_ROWS_CHARS,
    ENTRY_ROWS_CODE,
    FACT,
    REWRITE_DENIES_ENTRY_CODE,
    SECTION_5,
    SYSTEM_PROMPT,
    UNKNOWN_SOURCE_CODE,
    Passage,
    agreement_violations,
)
from tests.linear_cost import assert_scales_grown
from tests.unit.reporting.test_a_rewrite_never_denies_what_the_cited_entry_holds import (
    CLOSING,
    DENIAL,
    KEY,
    ON,
    SECTION,
    _entries,
    _entry,
    _passage,
    _round,
    _row,
    _rows_answer,
    _texts,
)

ACT = "The relay was started twice in the run [ev_0003]."
NO_ACT = "The relay was not started in the run [ev_0002]."


def _asked(
    said: str, rewrite: str, source: Passage = SECTION, entries: EntryTexts | None = None
) -> list[Any]:
    step = _passage("execution_flow.1", said)
    found = agreement_violations(
        {"sentences": [_row(step.id, said, rewrite, source.id)]},
        [source, step],
        ["ev_0001", "ev_0002", "ev_0003"],
        None,
        entries or _entries(),
    )
    return [v for v in found if v.code == ENTRY_ROWS_CODE]


@pytest.mark.parametrize(("said", "rewrite"), [(ACT, NO_ACT), (NO_ACT, ACT)])
def test_a_denial_added_or_lost_is_asked_with_the_rows_of_both_sides(
    said: str, rewrite: str
) -> None:
    (found,) = _asked(said, rewrite)
    assert found.question_only
    assert "row 1 changes what execution_flow.1 says happened, on evasion." in found.message
    # A short entry stands whole, of either side.
    assert "ev_0003, whole: " in found.shown and "a plain listing of two lines" in found.shown
    assert "ev_0002, whole: " in found.shown
    assert "The entry decides, not the section." in found.shown
    # The answer that passes: a keep names a source the row may name.
    assert "If the rows show what the sentence says, keep it, naming evasion." in found.shown


def test_an_entry_shown_whole_is_shown_once_a_retry() -> None:
    steps = [_passage(f"execution_flow.{n}", ACT) for n in (1, 2)]
    rows = [_row(s.id, ACT, NO_ACT, "evasion") for s in steps]
    found = agreement_violations(
        {"sentences": rows}, [SECTION, *steps], ["ev_0002", "ev_0003"], None, _entries()
    )
    first, again = [v.shown for v in found if v.code == ENTRY_ROWS_CODE]
    assert "ev_0003, whole: " in first and "a plain listing" in first
    assert "ev_0003, shown whole at row 1 above" in again and "a plain listing" not in again


def test_no_question_where_no_denial_changes_or_no_model_states_it() -> None:
    assert not _asked(ACT, "The relay was started once in the run [ev_0003].")
    fact = _passage("ledger.1", "a call", FACT, cites=frozenset({"ev_0003"}))
    assert not _asked(ACT, NO_ACT, fact)
    # Nothing cited on either side, and nothing in the passage's record.
    assert not _asked("The relay was started.", "The relay was not started.")


def test_a_section_5_sentence_is_answered_by_facts_and_not_asked() -> None:
    held = _passage("discovery", ACT, SECTION_5)
    found = agreement_violations(
        {"sentences": [_row("discovery", ACT, NO_ACT, "evasion")]},
        [SECTION, held],
        ["ev_0002", "ev_0003"],
        None,
        _entries(),
    )
    assert ENTRY_ROWS_CODE not in {v.code for v in found}


def test_a_long_entry_is_shown_by_its_rows_and_says_how_many_more() -> None:
    entry = _entry(1, _rows_answer(*["Add-IndexSkip " + "y " * 900] * 6))
    shown, any_row = entry_shown("ev_0001", entry, ["Add-IndexSkip"], 6000)
    assert any_row and shown.count("Add-IndexSkip") == 4
    assert shown.endswith("; 2 more rows in ev_0001, not shown")
    assert len(shown) < 4 * 700
    none, any_row = entry_shown("ev_0001", entry, ["Set-Relay"], 6000)
    assert not any_row and "no row of it writes a value" in none
    cut, any_row = entry_shown("ev_0001", entry, ["Add-IndexSkip"], 99)
    assert not any_row and "are not shown, for their length" in cut


def test_the_rows_of_one_retry_are_bounded_and_what_is_left_is_named() -> None:
    long = _entry(1, _rows_answer(*["start relay-7a.bin " + "y " * 900] * 9))
    entries = EntryTexts.from_ledger([long, _entry(2, "a"), _entry(3, "b"), _entry(4, "c")])
    steps = [
        _passage(f"execution_flow.{n}", f"Step {n} starts relay-7a.bin [ev_0001].")
        for n in range(1, 21)
    ]
    rows = [
        _row(s.id, s.text, f"Step {n} is not shown to start anything [ev_0002].", "evasion")
        for n, s in enumerate(steps, 1)
    ]
    found = agreement_violations(
        {"sentences": rows}, [SECTION, *steps], ["ev_0001", "ev_0002"], None, entries
    )
    asked = [v for v in found if v.code == ENTRY_ROWS_CODE]
    said = "".join(v.shown for v in asked)
    assert len(said) < _RETRY_ROWS_CHARS + 400 * len(rows)


def test_an_entry_no_row_of_which_is_shown_is_not_asked_about() -> None:
    rows = _rows_answer(*["shell -c Get-Relay " + "y " * 400] * 9)
    said = "The copy is the submitted file [ev_0001]."
    denied = "Whether the copy is the submitted file is not established [ev_0001]."
    entries = _entries(rows)
    assert not _asked(said, denied, entries=entries)


def test_a_path_written_with_doubled_backslashes_finds_its_row() -> None:
    path = "D:\\Data\\relay.bin"
    # A row of another process, so that it settles nothing by itself.
    row = {"command_line": f"shell -c start {path}", "sample_process_tree": False}
    held = {"items": [row, *({"command_line": "quiet " + "y " * 900} for _ in range(9))]}
    said = f"The sample starts {path} [ev_0001].".replace("\\", "\\\\")
    denied = "It is not established that the sample starts it [ev_0001]."
    (found,) = _asked(said, denied, entries=_entries(held))
    assert "no row of it" not in found.shown and "shell -c start" in found.shown


def test_the_rows_beside_a_refusal_count_with_the_rest_of_the_retry() -> None:
    held = _rows_answer(*["start relay-7a.bin " + "y " * 900] * 9)
    steps = [
        _passage(f"execution_flow.{n}", f"Step {n} starts relay-7a.bin [ev_0001].")
        for n in range(1, 41)
    ]
    rows = [
        _row(s.id, s.text, f"Step {n} was not seen to start relay-7a.bin [ev_0001].", "evasion")
        for n, s in enumerate(steps, 1)
    ]
    found = agreement_violations(
        {"sentences": rows}, [SECTION, *steps], ["ev_0001"], None, _entries(held)
    )
    refused = [v for v in found if v.code == REWRITE_DENIES_ENTRY_CODE]
    assert len(refused) == 40
    assert sum(len(v.shown) for v in refused) < _RETRY_ROWS_CHARS + 200 * len(rows)
    assert "ev_0001 are not shown, for the length of this question" in refused[-1].shown


# A row the round refuses for its own reasons, so a turn goes out.
WRONG = _row("conclusion", CLOSING, "It was made ready [ev_0009].", ON)
KEY_LOST = "The sample was not seen to change anything [ev_0001] [ev_0002]."


def _kept(passage: str, sentence: str) -> dict[str, Any]:
    return {**_row(passage, sentence, ""), "decision": "keep", "reason": "no source speaks of it"}


def test_the_question_opens_no_turn_alone_and_is_recorded_nowhere() -> None:
    lost = {
        "sentences": [
            _row("key_findings.1", KEY, KEY_LOST, ON),
            _kept("conclusion", CLOSING),
            _kept(ON, DENIAL),
        ]
    }
    report, reporter, done = _round(lost)
    assert len(reporter.turns) == 1
    assert _texts(report)[0] == KEY_LOST
    assert ENTRY_ROWS_CODE not in {r["code"] for r in done.tally.unresolved}
    assert ENTRY_ROWS_CODE not in done.tally.by_code


@pytest.mark.parametrize(
    "rewrite",
    [
        "Whether the sample turned the indexer off is not established [ev_0001].",
        "The sample turned the indexer off and added two skip entries [ev_0001].",
    ],
)
def test_beside_a_finding_it_is_asked_and_its_entry_is_no_source(rewrite: str) -> None:
    first = {"sentences": [_row("key_findings.1", KEY, KEY_LOST, ON), WRONG]}
    last = {"sentences": [_row("key_findings.1", KEY, rewrite, "ev_0001")]}
    report, reporter, done = _round(first, last)
    question = str(reporter.turns[1][-1].content)
    assert f"[{ENTRY_ROWS_CODE}]" in question and "Add-IndexSkip -SkipFolder D:" in question
    assert "may be named as a source" not in question
    assert _texts(report)[0] == KEY
    assert UNKNOWN_SOURCE_CODE in {r["code"] for r in done.tally.unresolved}
    assert ENTRY_ROWS_CODE not in done.tally.by_code


def test_the_first_turn_says_what_an_entry_s_rows_stand_above() -> None:
    assert (
        "An entry's rows stand above a section 5 passage: where the rows shown hold what a "
        "sentence says, no section 5 passage states otherwise."
    ) in SYSTEM_PROMPT


def test_the_reader_costs_what_its_text_is_long() -> None:
    assert_scales_grown(
        lambda n: _entry(1, _rows_answer(*["shell -c Add-IndexSkip " + "y " * 90] * n)),
        50,
        lambda entry: entry_shown("ev_0001", entry, ["Add-IndexSkip"], 6000),
    )
