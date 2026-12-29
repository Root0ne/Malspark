"""A value an entry holds is not taken out of the report by a check of its words.

A table cell joining values is read value by value, by one helper for every table; a row is
withheld where none of its values is held, and printed with the others named where some are.
In the agreement round an entry that holds a value stands above a section that calls it not
shown, and a sentence whose quote is refused stands where the entries it cites bear it out. A
false row, a sentence a source contradicts and one no entry holds go as before. Names, values
and ids are made up.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.pipeline.validation import (
    STATED_VALUE_INSIDE_A_TOKEN_CODE,
    STATED_VALUE_UNHELD_CODE,
    EntryTexts,
    ValidationTally,
    joined_values,
    stated_value_violations,
)
from malspark.reporting.entry_denials import affirms, new_hedge, stated_values, still_states
from malspark.reporting.models import (
    ConfigItem,
    FileHashes,
    HostIdentifier,
    MalwareReport,
    SampleIdentity,
    TechnicalAnalysis,
)
from malspark.reporting.renderers.markdown import ANALYST, BUNDLE, MarkdownRenderer
from malspark.reporting.section_agreement import (
    CLAIM_LED,
    DROPPED_CODE,
    ENTRY_ROWS_CODE,
    HELD_KEPT_CODE,
    REWRITE_LOSES_HELD_VALUE_CODE,
    REWRITTEN_CODE,
    SECTION_5,
    Passage,
    agreement_violations,
    apply_rows,
)
from malspark.schemas.evidence import LedgerEntry, entry_ids_in
from tests.linear_cost import assert_scales_grown

_RUN = "HKLM\\SOFTWARE\\Example\\Run"
_USER = "HKCU\\SOFTWARE\\Example\\Run"


def _entry(number: int, *lines: str) -> LedgerEntry:
    return LedgerEntry(
        id=f"ev_{number:04d}", tool="some_list", output=json.dumps({"rows": list(lines)})
    )


def _entries() -> EntryTexts:
    return EntryTexts.from_ledger(
        [
            _entry(1, _RUN, _USER, "startAlpha", "startBeta", "ONLOGON", "D:\\Up and Down\\a"),
            _entry(2, "helperTool.exe", "0x40a1f0", "mixBlocks"),
            _entry(3, "bootfileAlphaSvcBetaSrvGammaAgtclosing"),
            _entry(4, "a plain line"),
            _entry(5, "another line"),
        ]
    )


# ---------------------------------------------------------------------------
# Joined values in a table
# ---------------------------------------------------------------------------


def _found(value: str, *refs: str, table: str = "items") -> list[Any]:
    row = {"key": "Setting", "kind": "string", "value": value, "evidence_refs": list(refs)}
    return stated_value_violations({table: [{**row, "how_obtained": "decompiled"}]}, _entries())


@pytest.mark.parametrize("table", ["items", "identifiers"])
@pytest.mark.parametrize(
    "value",
    [
        "startAlpha and startBeta",
        "startAlpha / startBeta",
        "startAlpha with startBeta",
        "startAlpha, startBeta, and ONLOGON",
        f"{_RUN} and {_USER}",
        "D:\\Up and Down\\a",
    ],
)
def test_a_cell_joining_held_values_is_held(table: str, value: str) -> None:
    assert _found(value, "ev_0001", table=table) == []


def test_a_cell_naming_each_value_with_its_key_is_held() -> None:
    assert _found(f"startAlpha ({_RUN}) and startBeta ({_USER})", "ev_0001") == []


@pytest.mark.parametrize("table", ["items", "identifiers"])
def test_only_the_value_no_entry_holds_is_named(table: str) -> None:
    (found,) = _found("startAlpha and startOmega", "ev_0001", table=table)
    assert found.code == STATED_VALUE_UNHELD_CODE
    assert found.unheld == ((1, ("startOmega",)),)
    assert "'startOmega' was not found" in found.message


@pytest.mark.parametrize("value", ["startOmega and startPsi", "startOmega", "D:\\Up and Down\\b"])
def test_a_false_row_holds_no_part(value: str) -> None:
    (found,) = _found(value, "ev_0001")
    assert found.code == STATED_VALUE_UNHELD_CODE and not found.unheld


@pytest.mark.parametrize(
    "value",
    ["search and destroy", "D:\\Lost and Found\\x", "one", "alphaSvc and a", "D:\\Lost and Sub\\x"],
)
def test_a_name_with_a_joining_word_is_one_value(value: str) -> None:
    assert joined_values(value) == []


def test_short_names_listed_together_are_read_in_the_strings_one_entry_joins() -> None:
    (found,) = _found("AlphaSvc, BetaSrv, GammaAgt", "ev_0003")
    assert found.code == STATED_VALUE_INSIDE_A_TOKEN_CODE and not found.asked
    # One of them alone, and a list with a name that is not there, are asked about.
    assert _found("BetaSrv", "ev_0003")[0].code == STATED_VALUE_UNHELD_CODE
    assert _found("AlphaSvc, BetaSrv, DeltaSvc", "ev_0003")[0].code == STATED_VALUE_UNHELD_CODE


def _report(config: str, identifier: str) -> MalwareReport:
    analysis = TechnicalAnalysis(
        configuration=[
            ConfigItem(
                key="Start names",
                value=config,
                how_obtained="static-string",
                evidence_refs=["ev_0001"],
            )
        ],
        host_identifiers=[
            HostIdentifier(kind="service", value=identifier, evidence_refs=["ev_0001"])
        ],
    )
    tally = ValidationTally()
    for table, rows in (
        ("items", analysis.configuration),
        ("identifiers", analysis.host_identifiers),
    ):
        found = stated_value_violations({table: [r.model_dump() for r in rows]}, _entries())
        tally.record_unresolved("composer", found)
    return MalwareReport(
        identity=SampleIdentity(file_name="s.bin", hashes=FileHashes(sha256="0" * 64)),
        technical_analysis=analysis,
        run_summary={"validation": tally.to_dict()},
    )


def test_a_row_held_in_part_is_printed_with_the_rest_named() -> None:
    report = _report("startAlpha and startOmega", "startBeta and startPsi")
    text = MarkdownRenderer(layout=ANALYST).render(report)
    for value, other in (("startAlpha", "startOmega"), ("startBeta", "startPsi")):
        (row,) = [line for line in text.splitlines() if f"{value} and {other}" in line]
        assert f"(not borne out by the entries this row cites: `{other}`)" in row
    assert "not printed here" not in text


def test_a_row_no_part_of_which_is_held_is_withheld_and_said() -> None:
    report = _report("startOmega and startPsi", "startChi")
    text = MarkdownRenderer(layout=ANALYST).render(report)
    assert "startOmega" not in text and "startChi" not in text
    assert "1 further configuration row is not printed here" in text
    assert "1 further host identifier row is not printed here" in text
    # The bundle's tables hold each with the reason.
    bundle = MarkdownRenderer(layout=BUNDLE).render(report)
    for value in ("startOmega and startPsi", "startChi"):
        (row,) = [line for line in bundle.splitlines() if line.startswith("|") and value in line]
        assert "report.value_not_in_cited_entry" in row


# ---------------------------------------------------------------------------
# The agreement round
# ---------------------------------------------------------------------------


def _passage(pid: str, text: str, kind: str = CLAIM_LED, **more: Any) -> Passage:
    written: list[str] = []
    passage = Passage(
        id=pid,
        label=pid,
        text=text,
        kind=kind,
        cites=more.pop("cites", frozenset(entry_ids_in(text))),
        write=written.append,
        **more,
    )
    passage.__dict__["written"] = written
    return passage


SAID = "The sample adds startAlpha under the Run key and a task with ONLOGON [ev_0001]."
DENIAL = "The value names are not shown in the listings read [ev_0004]."
SECTION = _passage("persistence", DENIAL, SECTION_5)
LOSES = (
    "The sample adds a value under the Run key [ev_0001]; the value names are not shown in the "
    "listings read [ev_0004]."
)


def _ask(said: str, rewrite: str, source: Passage = SECTION, **more: Any) -> tuple[Any, ...]:
    step = _passage("execution_flow.1", said, **more)
    row = {
        "passage": step.id,
        "sentence": said,
        "decision": "rewrite",
        "rewrite": rewrite,
        "sources": [source.id],
    }
    citable = [f"ev_{n:04d}" for n in range(1, 6)]
    asked = agreement_violations({"sentences": [row]}, [source, step], citable, None, _entries())
    counts, records = apply_rows(
        {"sentences": [row]}, [source, step], citable=citable, entries=_entries()
    )
    return asked, counts, records, step.__dict__["written"]


@pytest.mark.parametrize("closing", [False, True])
def test_a_rewrite_losing_a_held_value_to_a_denial_is_not_applied(closing: bool) -> None:
    asked, counts, records, written = _ask(SAID, LOSES, closing=closing)
    (found,) = [v for v in asked if v.code == REWRITE_LOSES_HELD_VALUE_CODE]
    assert "'startAlpha' in ev_0001; 'ONLOGON' in ev_0001" in found.message
    # The rows of the entries both sides cite are shown beside the refusal.
    (rows,) = [v for v in asked if v.code == ENTRY_ROWS_CODE]
    assert "ev_0001, whole: " in rows.shown and "ev_0004, whole: " in rows.shown
    assert counts["rewritten"] == counts["dropped"] == 0 and counts["not_applied"] == 1
    assert written in ([], [SAID]) and not records


def test_a_value_denied_with_the_bracket_naming_it_is_lost() -> None:
    rewrite = (
        "The sample adds startAlpha under the Run key [ev_0001]; the task settings (ONLOGON) are "
        "not confirmed in the listings [ev_0004]."
    )
    (found,) = [v for v in _ask(SAID, rewrite)[0] if v.code == REWRITE_LOSES_HELD_VALUE_CODE]
    assert "ONLOGON" in found.message and "startAlpha" not in found.message


@pytest.mark.parametrize(
    ("said", "rewrite"),
    [
        # Another value in its place, and nothing denied: a correction.
        (
            SAID,
            "The sample adds startBeta under the Run key, a task with ONLOGON [ev_0001, ev_0004].",
        ),
        # The value stays, and what was done with it is denied: the rows are asked about.
        (
            SAID,
            "startAlpha and ONLOGON stand in the strings [ev_0001]; no write of either was seen "
            "in the run [ev_0004].",
        ),
        # A value no entry holds is not protected.
        (
            "The sample adds startOmega under the Run key [ev_0001].",
            "The sample adds a value under the Run key [ev_0001]; its name is not shown [ev_0004].",
        ),
    ],
)
def test_a_correction_is_applied(said: str, rewrite: str) -> None:
    asked, counts, records, written = _ask(said, rewrite)
    assert REWRITE_LOSES_HELD_VALUE_CODE not in [v.code for v in asked]
    assert counts["rewritten"] == 1 and written == [rewrite]
    assert [v.code for v in records] == [REWRITTEN_CODE]


def test_a_rewrite_less_sure_than_its_sentence_is_asked_with_the_rows() -> None:
    said = "The code shows startAlpha written under the Run key [ev_0001]."
    less = "The code suggests startAlpha is written under the Run key [ev_0001] [ev_0004]."
    asked, counts, _records, _written = _ask(said, less)
    assert [v.code for v in asked] == [ENTRY_ROWS_CODE]
    assert "If the rows show what the sentence says, keep it" in asked[0].shown
    assert counts["rewritten"] == 1  # The model's answer decides.
    assert new_hedge(said, less) and not new_hedge(less, less) and not new_hedge(less, said)


BULLET = "The sample starts helperTool.exe at 0x40a1f0, a step whose output was not captured."


def _kept(
    sentence: str, section: str = "A helper runs.", quote: str = "words that stand nowhere"
) -> tuple[dict[str, int], list[Any], list[str]]:
    source = _passage("evasion", section, SECTION_5)
    bullet = _passage(
        "capability_summary.1",
        sentence,
        closing=True,
        whole="a capability bullet",
        held=(sentence,),
        cites=frozenset({"ev_0002"}),
    )
    row = {
        "passage": bullet.id,
        "sentence": sentence,
        "decision": "keep",
        "quote": quote,
        "sources": [source.id],
    }
    counts, records = apply_rows({"sentences": [row]}, [source, bullet], entries=_entries())
    return counts, records, bullet.__dict__["written"]


def test_a_sentence_its_entries_bear_out_loses_the_quote_and_stands() -> None:
    counts, records, written = _kept(BULLET)
    assert counts["dropped"] == 0 and counts["held_kept"] == 1
    assert written in ([], [BULLET])
    (record,) = records
    assert record.code == HELD_KEPT_CODE and record.answered
    assert "ev_0002 holds every value it states" in record.message


def test_a_value_no_entry_holds_is_named_beside_the_sentence_that_stands() -> None:
    said = "Keystream mixed by mixBlocks (0x40a1f0) after otherRoutine"
    counts, _records, written = _kept(said)
    assert counts["dropped"] == 0
    assert written == [f"{said} (not borne out by an entry cited: otherRoutine)"]


@pytest.mark.parametrize(
    ("sentence", "section"),
    [
        # No value of it is held; more are not than are; it only denies.
        ("The sample starts otherTool.exe.", "A helper runs."),
        ("helperTool.exe starts otherTool.exe and thirdTool.exe.", "A helper runs."),
        ("No start of helperTool.exe was recorded.", "A helper runs."),
        # The section says what it denies.
        (BULLET, "The output of the step was captured whole."),
    ],
)
def test_a_sentence_its_entries_do_not_bear_out_is_left_out(sentence: str, section: str) -> None:
    counts, records, _written = _kept(sentence, section)
    assert counts["dropped"] == 1
    assert [v.code for v in records] == [DROPPED_CODE]


def test_a_condition_a_clause_opens_on_is_no_denial_of_the_rest() -> None:
    assert not affirms("It showed two banner lines.", "without options it showed two banner lines")
    assert affirms("The shadow copy was deleted.", "no shadow copy was deleted")
    assert not affirms("No shadow copy was deleted.", "no shadow copy was deleted")


def test_a_value_is_still_stated_where_only_another_thing_is_called_not_shown() -> None:
    values = ["startAlpha", "ONLOGON"]
    for text in (
        "The rule STARTALPHA matches [ev_0001], and the run shows no ONLOGON entry, as "
        "ONLOGON is a name alone.",
        "The sample runs startAlpha with ONLOGON; whether it started is not established.",
        "The sample runs startAlpha with ONLOGON, whether it started is not established.",
        "startAlpha with ONLOGON was never executed.",
    ):
        assert still_states(text, values) == set(values), text
    assert still_states("The names (startAlpha, ONLOGON) are not confirmed.", values) == set()
    assert still_states("startAlphaX runs with ONLOGON.", values) == {"ONLOGON"}


def test_the_readers_are_linear() -> None:
    said = "startAlpha runs (ONLOGON, C:\\a\\b.exe) is not shown; raw_name_x at 0x40a1f0 is, "
    assert_scales_grown(lambda n: said * n, 50, stated_values)
    assert_scales_grown(lambda n: said * n, 50, lambda text: still_states(text, ["startAlpha"]))
    joined = "startAlpha runs, and nothing, but it is not shown, so "
    assert_scales_grown(lambda n: joined * n, 50, lambda text: still_states(text, ["x_y"]))
    assert_scales_grown(lambda n: "alphaSvc and betaSvc, " * n, 50, joined_values)
