"""A rewrite that changes what a sentence says happened is asked beside its entries' rows.

The agreement round's question shows entries by id alone, so a rewrite that turns an act into
a denial, or a denial into an act, was judged on another section's words. Where a turn goes
out anyway, each such rewrite is asked once more with the rows of the entries cited on either
side; the entry decides, and the model reads it. Code refuses no denial of an act by itself,
only one that takes out a value an entry holds or calls it not shown. A keep the
question offered stands, whatever another section says; a rewrite given again is printed. The
rows are part of an entry, so they are read and named as no source. The question is no
finding, opens no turn and is bounded, what did not fit named. Values and ids are made up.
"""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime
from typing import Any

import pytest

from malspark.pipeline.validation import EntryTexts
from malspark.reporting.entry_denials import (
    HeldValues,
    affirmed_values,
    entry_shown,
    held_rows,
    new_denials,
    rows_text,
)
from malspark.reporting.models import (
    FileHashes,
    FlowStep,
    KeyFinding,
    MalwareReport,
    SampleIdentity,
    TechnicalAnalysis,
    TechnicalSubsection,
)
from malspark.reporting.section_agreement import (
    _RETRY_ROWS_CHARS,
    CLAIM_LED,
    DROPPED_CODE,
    ENTRY_ROWS_CODE,
    FACT,
    REWRITE_LOSES_HELD_VALUE_CODE,
    SECTION_5,
    SYSTEM_PROMPT,
    UNKNOWN_SOURCE_CODE,
    Passage,
    Refuted,
    agreement_violations,
    apply_rows,
    ask_section_agreement,
)
from malspark.schemas.evidence import LedgerEntry
from tests.linear_cost import assert_scales_grown

# What the section 5 writer says of an act it was not shown the rows of.
DENIAL = "No change of a skip entry appears in the records read [ev_0002]."
SAID = (
    "The sample turns the indexer off with Set-IndexOption -DisableScan, and adds skip entries "
    "with Add-IndexSkip -SkipFolder [ev_0001]."
)
KEY = "The sample turned the indexer off and added skip entries [ev_0001]."
CLOSING = "In all, it adds a skip entry with Add-IndexSkip -SkipFolder [ev_0001]."
ON = "evasion_antiforensics"


def _rows_answer(*commands: str) -> dict[str, Any]:
    return {
        "items": [
            {
                "id": f"proc:{at}",
                "fields": {
                    "pid": 5100 + at,
                    "command_line": command,
                    "extra": {"sample_process_tree": True},
                },
            }
            for at, command in enumerate(commands)
        ]
    }


def _entry(number: int, answer: Any, tool: str = "some_list") -> LedgerEntry:
    text = answer if isinstance(answer, str) else json.dumps(answer)
    return LedgerEntry(
        id=f"ev_{number:04d}",
        tool=tool,
        output=text,
        structured=None if isinstance(answer, str) else answer,
    )


HELD = _rows_answer(
    "shell -c Set-IndexOption -DisableScan 1",
    "shell -c Add-IndexSkip -SkipFolder D:\\ -Now",
)


def _entries(held: Any = HELD) -> EntryTexts:
    return EntryTexts.from_ledger(
        [
            _entry(1, held),
            _entry(2, {"strings": ["Add-IndexSkip", "quiet"]}),
            _entry(3, "a plain listing\nof two lines"),
            _entry(4, {"packets": 12}),
        ]
    )


def _passage(pid: str, text: str, kind: str = CLAIM_LED, **more: Any) -> Passage:
    from malspark.schemas.evidence import entry_ids_in

    written: list[str] = []
    passage = Passage(
        id=pid,
        label=pid,
        text=text,
        kind=kind,
        cites=more.pop("cites", frozenset(entry_ids_in(text))),
        write=written.append if kind in (CLAIM_LED, SECTION_5) else None,
        **more,
    )
    passage.__dict__["written"] = written
    return passage


def _row(passage: str, sentence: str, rewrite: str, *sources: str) -> dict[str, Any]:
    return {
        "passage": passage,
        "sentence": sentence,
        "decision": "rewrite",
        "rewrite": rewrite,
        "sources": list(sources),
    }


SECTION = _passage("evasion", DENIAL, SECTION_5)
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
    # The two answers that pass: a keep naming a source the row may name, or the rewrite again.
    assert "If the rows show what the sentence says, keep it, naming evasion; such" in found.shown
    # Each rewrite here gives up the entry its sentence cites, which the turn refuses beside it.
    assert "give the rewrite again, what else is refused of it mended." in found.shown


def test_the_question_says_what_else_is_refused_of_the_rewrite_and_what_a_refused_keep_leaves() -> (
    None
):
    # A second source the round holds none of: the rewrite given again as it is would fail.
    place = _passage("conclusion", CLOSING, closing=True)
    row = _row(place.id, CLOSING, DENYING[0], "evasion", "ev_0001")
    ids = ["ev_0001", "ev_0002"]
    found = agreement_violations({"sentences": [row]}, [SECTION, place], ids, None, _entries())
    assert UNKNOWN_SOURCE_CODE in {v.code for v in found}
    (asked,) = [v for v in found if v.code == ENTRY_ROWS_CODE]
    assert "give the rewrite again, what else is refused of it mended." in asked.shown
    # A sentence no keep passes for: the two ends that are left.
    held = _passage("evasion_antiforensics", CLOSING, unkept=frozenset({CLOSING}))
    row = _row(held.id, CLOSING, DENYING[0], "evasion")
    found = agreement_violations({"sentences": [row]}, [SECTION, held], ids, None, _entries())
    (asked,) = [v for v in found if v.code == ENTRY_ROWS_CODE]
    assert "keep it, naming" not in asked.shown
    assert "rewrite it in your own words on the rows shown, or drop it." in asked.shown


# Each a denial of what was done, true or false: code does not say which. Each still writes the
# values its sentence states.
DENYING = [
    "Add-IndexSkip -SkipFolder was never executed in the run [ev_0001] [ev_0002].",
    "Add-IndexSkip -SkipFolder was not seen to change anything [ev_0001] [ev_0002].",
    "Add-IndexSkip -SkipFolder stands in the strings, and no execution of it is recorded "
    "[ev_0001] [ev_0002].",
    "The command names add-indexskip -skipfolder, and the run shows no entry of it "
    "[ev_0001] [ev_0002].",
    "The sample runs Add-IndexSkip with -SkipFolder; whether an entry was added is not "
    "established [ev_0001] [ev_0002].",
]
# Each takes out a value its sentence states and ev_0001 holds, or calls it not shown.
LOSING = [
    "Add-IndexSkip was never executed in the run [ev_0001] [ev_0002].",
    "No execution of a skip change appears in the records read [ev_0001] [ev_0002].",
    "The skip entry names are not shown in the rows read [ev_0001] [ev_0002].",
    "Add-IndexSkip -SkipFolder is not shown in the rows read [ev_0001] [ev_0002].",
    "No skip entry was added [ev_0001] [ev_0002].",
]


@pytest.mark.parametrize("closing", [False, True])
@pytest.mark.parametrize("rewrite", DENYING)
def test_code_refuses_no_denial_by_itself(rewrite: str, closing: bool) -> None:
    place = _passage("conclusion", CLOSING, closing=closing)
    payload = {"sentences": [_row(place.id, CLOSING, rewrite, "evasion")]}
    ids = ["ev_0001", "ev_0002"]
    found = agreement_violations(payload, [SECTION, place], ids, None, _entries())
    assert {v.code for v in found} == {ENTRY_ROWS_CODE}
    assert "what your rewrite says, give the rewrite again. The sources" in found[0].shown
    counts, _records = apply_rows(payload, [SECTION, place], citable=ids, entries=_entries())
    assert counts["rewritten"] == 1 and place.__dict__["written"] == [rewrite]


@pytest.mark.parametrize("closing", [False, True])
@pytest.mark.parametrize("rewrite", LOSING)
def test_a_denial_that_takes_out_a_value_an_entry_holds_is_refused(
    rewrite: str, closing: bool
) -> None:
    place = _passage("conclusion", CLOSING, closing=closing)
    payload = {"sentences": [_row(place.id, CLOSING, rewrite, "evasion")]}
    ids = ["ev_0001", "ev_0002"]
    found = agreement_violations(payload, [SECTION, place], ids, None, _entries())
    assert {v.code for v in found} == {ENTRY_ROWS_CODE, REWRITE_LOSES_HELD_VALUE_CODE}
    counts, _records = apply_rows(payload, [SECTION, place], citable=ids, entries=_entries())
    assert counts["rewritten"] == 0 and place.__dict__["written"] in ([], [CLOSING])


@pytest.mark.parametrize("closing", [False, True])
@pytest.mark.parametrize("whole", ["", "a table cell, every sentence of which is answered"])
@pytest.mark.parametrize("sources", [("evasion",), ("the rows of ev_0001",), ()])
def test_a_keep_the_question_offered_stands_in_every_passage(
    closing: bool, whole: str, sources: tuple[str, ...]
) -> None:
    place = _passage("conclusion", CLOSING, closing=closing, whole=whole)
    ids, record = ["ev_0001", "ev_0002"], Refuted.of(_entries())
    first = {"sentences": [_row(place.id, CLOSING, DENYING[0], "evasion")]}
    (asked,) = agreement_violations(first, [SECTION, place], ids, None, _entries(), refuted=record)
    assert "keep it, naming evasion" in asked.shown
    keep = {**_row(place.id, CLOSING, "", *sources), "decision": "keep"}
    last = {"sentences": [keep]}
    assert not agreement_violations(last, [SECTION, place], ids, None, _entries(), refuted=record)
    counts, records = apply_rows(
        last, [SECTION, place], citable=ids, entries=_entries(), refuted=record
    )
    assert (counts["dropped"], counts["rewritten"]) == (0, 0)
    assert place.__dict__["written"] in ([], [CLOSING])
    assert DROPPED_CODE not in {r.code for r in records}


def test_a_row_shown_says_whose_process_it_is_behind_the_value() -> None:
    fields = {f"field_{n}": "y " * 40 for n in range(20)}
    row = {**fields, "command_line": "shell -c Add-IndexSkip", "sample_process_tree": False}
    entry = _entry(1, {"items": [row, *({"command_line": "quiet " + "y " * 900} for _ in "abc")]})
    shown, _any = entry_shown("ev_0001", entry, ["Add-IndexSkip"], 6000)
    assert "Add-IndexSkip" in shown and "sample_process_tree" in shown
    assert shown.index("Add-IndexSkip") < shown.index("sample_process_tree")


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
    row = {"command_line": f"shell -c start {path}", "sample_process_tree": False}
    held = {"items": [row, *({"command_line": "quiet " + "y " * 900} for _ in range(9))]}
    said = f"The sample starts {path} [ev_0001].".replace("\\", "\\\\")
    denied = "It is not established that the sample starts it [ev_0001]."
    (found,) = _asked(said, denied, entries=_entries(held))
    assert "no row of it" not in found.shown and "shell -c start" in found.shown


def _report() -> MalwareReport:
    return MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="c" * 64), file_name="sample.exe"),
        verdict="Malware",
        generated_at=datetime(2026, 1, 1, tzinfo=UTC),
        key_findings=[KeyFinding(text=KEY, evidence_ids=["ev_0001"])],
        technical_analysis=TechnicalAnalysis(
            execution_flow=[FlowStep(order=1, action=SAID, evidence_refs=["ev_0001"])],
            evasion_antiforensics=TechnicalSubsection(
                title="Evasion", body=DENIAL, evidence_refs=["ev_0002"]
            ),
            analyst_conclusion=TechnicalSubsection(title="Conclusion", body=CLOSING),
        ),
    )


class _Reporter:
    def __init__(self, *answers: Any) -> None:
        self.answers = list(answers)
        self.degradations: list[str] = []
        self.turns: list[Any] = []

    async def ask(self, turns: Any, *, call: str, what: str) -> Any:
        from langchain_core.messages import AIMessage

        self.turns.append(turns)
        return AIMessage(content=json.dumps(self.answers.pop(0)))


def _round(*answers: Any) -> tuple[MalwareReport, _Reporter, Any]:
    report, reporter, entries = _report(), _Reporter(*answers), _entries()
    done = asyncio.run(
        ask_section_agreement(
            reporter, report, citable_ids=list(entries.texts), evidence_texts=entries
        )
    )
    return report, reporter, done


def _texts(report: MalwareReport) -> tuple[str, str, str]:
    ta = report.technical_analysis
    assert ta is not None and ta.analyst_conclusion is not None
    return (
        report.key_findings[0].text,
        ta.execution_flow[0].action,
        ta.analyst_conclusion.body,
    )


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


def test_the_kept_sentence_is_in_the_report_and_the_rewrite_given_again_is_too() -> None:
    first = {
        "sentences": [
            _row("key_findings.1", KEY, KEY_LOST, ON),
            _row("conclusion", CLOSING, KEY_LOST, ON),
            _row("execution_flow.1", SAID, "It was made ready [ev_0009].", ON),
        ]
    }
    kept = {**_row("conclusion", CLOSING, "", ON), "decision": "keep"}
    again = _row("key_findings.1", KEY, KEY_LOST, ON)
    report, reporter, done = _round(first, {"sentences": [kept, again]})
    question = str(reporter.turns[1][-1].content)
    assert question.count(f"[{ENTRY_ROWS_CODE}]") == 2
    assert "If the rows show what your rewrite says, give the rewrite again." in question
    assert _texts(report) == (KEY_LOST, SAID, CLOSING)
    assert done.summary["dropped"] == 0


def test_a_value_in_most_entries_decides_nothing() -> None:
    same = _rows_answer("Add-IndexSkip -SkipFolder")
    entries = EntryTexts.from_ledger([_entry(n, same) for n in range(1, 6)])
    values = HeldValues(entries)
    assert values.common("-SkipFolder") and not values.common("-DisableScan")


def test_the_values_a_sentence_affirms_are_named_ones() -> None:
    said = (
        "It writes D:\\Data\\relay.bin and HKLM\\Software\\Relay\\Run with /q --quiet, at "
        "0x4010a0, from 5312 to 7781 [ev_0123]; it never reads other.bin; 4000 files stand."
    )
    assert list(affirmed_values(said)) == [
        "D:\\Data\\relay.bin",
        "HKLM\\Software\\Relay\\Run",
        "--quiet",
        "0x4010a0",
        "5312",
        "7781",
    ]


def test_a_row_shown_is_bounded_and_says_what_it_leaves_out() -> None:
    long = "x " * 900 + "Add-IndexSkip " + "y " * 900
    entry = _entry(1, _rows_answer(*[long] * 6))
    text, more = rows_text(entry, ["Add-IndexSkip"])
    assert more == 2 and text.count("Add-IndexSkip") == 4 and len(text) < 4 * 700


def test_the_value_readers_cost_what_their_text_is_long() -> None:
    assert_scales_grown(lambda n: "Set-A \\ -x.y (0x1; not " * n, 200, affirmed_values)
    assert_scales_grown(lambda n: "never (d ; no a, b) " * n, 100, lambda t: new_denials(SAID, t))
    assert_scales_grown(
        lambda n: _entry(1, _rows_answer(*["shell -c Add-IndexSkip"] * n)),
        50,
        lambda entry: held_rows(entry, ["Add-IndexSkip"]),
    )


def test_the_reader_costs_what_its_text_is_long() -> None:
    assert_scales_grown(
        lambda n: _entry(1, _rows_answer(*["shell -c Add-IndexSkip " + "y " * 90] * n)),
        50,
        lambda entry: entry_shown("ev_0001", entry, ["Add-IndexSkip"], 6000),
    )
