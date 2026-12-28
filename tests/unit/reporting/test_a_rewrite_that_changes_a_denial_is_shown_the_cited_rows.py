"""A rewrite that changes what a sentence says happened is asked beside its entries' rows.

The agreement round's question shows entries by id alone, so a rewrite that turns an act into
a denial, or a denial into an act, was judged on another section's words. Where a turn goes
out anyway, each such rewrite is asked once more with the rows of the entries cited on either
side, and an entry shown there may be named as the source of the answer. The question is no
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
    REWRITTEN_CODE,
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
    SAID,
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
    assert "If the rows show what the sentence says, keep it." in found.shown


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
    shown = entry_shown("ev_0001", entry, ["Add-IndexSkip"], 6000)
    assert shown.count("Add-IndexSkip") == 4
    assert shown.endswith("; 2 more rows in ev_0001, not shown")
    assert len(shown) < 4 * 700
    assert "no row of it writes a value" in entry_shown("ev_0001", entry, ["Set-Relay"], 6000)
    assert "are not shown, for their length" in entry_shown("ev_0001", entry, ["Add-IndexSkip"], 99)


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


def test_beside_a_finding_it_is_asked_and_its_entry_may_be_named_as_the_source() -> None:
    first = {"sentences": [_row("key_findings.1", KEY, KEY_LOST, ON), WRONG]}
    # On the rows shown the model says what they show, naming the entry alone.
    right = "The sample turned the indexer off and added one skip entry for D: [ev_0001]."
    last = {"sentences": [_row("key_findings.1", KEY, right, "ev_0001")]}
    report, reporter, done = _round(first, last)
    question = str(reporter.turns[1][-1].content)
    assert f"[{ENTRY_ROWS_CODE}]" in question and "Add-IndexSkip -SkipFolder D:" in question
    assert _texts(report)[0] == right
    assert done.tally.by_code.get(REWRITTEN_CODE) == 1
    assert ENTRY_ROWS_CODE not in done.tally.by_code


def test_a_row_refused_for_naming_an_entry_stays_refused_where_the_retry_leaves_it_out() -> None:
    # The retry shows the rows of ev_0001 for another sentence and answers that one alone: the
    # first answer's row, given before they were shown, is not taken up on them.
    twice = _row("execution_flow.1", SAID, SAID[:-1] + " twice.", "ev_0001")
    first = {"sentences": [_row("key_findings.1", KEY, KEY_LOST, ON), twice, WRONG]}
    last = {"sentences": [_kept("key_findings.1", KEY)]}
    report, reporter, _done = _round(first, last)
    assert "Add-IndexSkip -SkipFolder D:" in str(reporter.turns[1][-1].content)
    assert SAID in _texts(report)


def test_an_entry_no_question_showed_is_no_source() -> None:
    first = {"sentences": [_row("execution_flow.1", SAID, SAID[:-1] + " twice.", "ev_0001"), WRONG]}
    _report, reporter, _done = _round(first, first)
    question = str(reporter.turns[1][-1].content)
    assert f"[{UNKNOWN_SOURCE_CODE}]" in question and "names ev_0001 as what" in question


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
