"""A value an entry holds is not taken out of the report by a check of its words.

A table cell joining values is read value by value, by one helper for every table; a row is
withheld where none of its values is held, and printed with the others named where some are.
In the agreement round an entry that holds a value stands above a section that calls it not
shown, and a sentence whose quote is refused stands where a section 5 statement or a fact says
the same, or where it is a cell of values its entries hold. Any other sentence, a false row
and a right correction end as before. Names, values and ids are made up.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.pipeline import events
from malspark.pipeline.validation import (
    STATED_VALUE_INSIDE_A_TOKEN_CODE,
    STATED_VALUE_UNHELD_CODE,
    EntryTexts,
    ValidationTally,
    joined_values,
    stated_value_violations,
)
from malspark.reporting.entry_denials import (
    affirms,
    called_unshown,
    checkable_values,
    new_hedge,
    only_values,
    says_the_same,
)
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
    FACT,
    HELD_KEPT_CODE,
    REWRITE_LOSES_HELD_VALUE_CODE,
    REWRITTEN_CODE,
    SECTION_5,
    Passage,
    Refuted,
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
            _entry(6, "AES-256", "port 443"),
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


@pytest.mark.parametrize(
    "value", [f"AES-256 with key {'ab12' * 8}", "evil.example.net port 443", "AES-256 and XTEA-128"]
)
def test_a_port_or_an_algorithm_s_name_alone_holds_no_row(value: str) -> None:
    (found,) = _found(value, "ev_0006")
    assert found.code == STATED_VALUE_UNHELD_CODE and not found.unheld


@pytest.mark.parametrize(
    "other", ["http://evil.example/payload", "C:\\Evil\\bad.exe", "x" * 230 + ".example"]
)
def test_the_mark_names_a_value_whole(other: str) -> None:
    # As in a job, whose configured values are registered.
    events.remember_secret_values([], scope="job")
    try:
        (found,) = _found(f"startAlpha, {other}", "ev_0001")
    finally:
        events.forget_secret_values()
    assert found.unheld == ((1, (other,)),)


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


@pytest.mark.parametrize(
    ("said", "rewrite", "lost"),
    [
        (
            SAID,
            "The sample adds startAlpha under the Run key [ev_0001]; the task settings (ONLOGON) "
            "are not confirmed in the listings [ev_0004].",
            ["ONLOGON"],
        ),
        (
            "The task starts at the trigger ONLOGON [ev_0001].",
            "A task is created [ev_0001], and no trigger is named [ev_0004].",
            ["ONLOGON"],
        ),
        (SAID, "startAlpha is not shown in the listings read [ev_0001] [ev_0004].", ["startAlpha"]),
        # Not the noun the value stands under, and no noun at all.
        (SAID, "The sample writes the Run key [ev_0001]; no account is named [ev_0004].", []),
        (SAID, "The sample writes the Run key [ev_0001]; the host names are not shown.", []),
        (
            "The code writes the Run-key values startAlpha [ev_0001].",
            "The code writes the key [ev_0001]; the Run value names are not shown [ev_0004].",
            ["startAlpha"],
        ),
    ],
)
def test_only_a_value_called_not_shown_is_lost(said: str, rewrite: str, lost: list[str]) -> None:
    assert called_unshown(said, rewrite) == lost
    codes = [v.code for v in _ask(said, rewrite)[0]]
    assert (REWRITE_LOSES_HELD_VALUE_CODE in codes) is bool(lost)


RAN = "The sample executes helperTool.exe with mixBlocks [ev_0002]."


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
            "The sample adds the value startOmega under the Run key [ev_0001].",
            "The sample adds a value under the Run key [ev_0001]; its name is not shown [ev_0004].",
        ),
        # What was done with the value is denied, in any words.
        (RAN, "No execution of helperTool.exe with mixBlocks was recorded [ev_0002] [ev_0004]."),
        (RAN, "helperTool.exe is not shown as executed [ev_0002] [ev_0004]."),
        (RAN, "helperTool.exe was not seen running [ev_0002] [ev_0004]."),
        (RAN, "The helperTool.exe execution is not shown in the listings [ev_0002] [ev_0004]."),
        (
            "The sample installs the service startBeta [ev_0001].",
            "No service of the sample is recorded [ev_0001] [ev_0004].",
        ),
        # The comma behind a citation ends its clause: the value is written before it.
        (
            "It writes a MIXBLOCKS trailer, and it deletes the copies [ev_0002].",
            "It writes a MIXBLOCKS trailer [ev_0002], it carries deletion text whose execution "
            "is not established [ev_0004], and it stops.",
        ),
    ],
)
def test_a_correction_is_applied(said: str, rewrite: str) -> None:
    asked, counts, records, written = _ask(said, rewrite)
    assert REWRITE_LOSES_HELD_VALUE_CODE not in [v.code for v in asked]
    assert counts["rewritten"] == 1 and written == [rewrite]
    assert [v.code for v in records] == [REWRITTEN_CODE]


def _launched() -> EntryTexts:
    held = {"launched_with": "--modeAlpha", "processes": [{"command_line": "s.exe --modeAlpha"}]}
    return EntryTexts.from_ledger(
        [
            LedgerEntry(id="ev_0001", tool="a_run", output=json.dumps(held), structured=held),
            _entry(4, "a plain line"),
            _entry(5, "another line"),
        ]
    )


def test_what_the_sample_was_launched_with_is_no_value_an_entry_holds() -> None:
    entries = _launched()
    assert Refuted.of(entries).gave("--modeAlpha")
    said = "The option parser takes the option --modeAlpha [ev_0001]."
    rewrite = "The option parser takes an option [ev_0001]; the option is not named [ev_0004]."
    assert called_unshown(said, rewrite) == ["--modeAlpha"]
    step = _passage("execution_flow.1", said)
    row = {"passage": step.id, "sentence": said, "decision": "rewrite", "rewrite": rewrite}
    payload = {"sentences": [{**row, "sources": [SECTION.id]}]}
    ids = ["ev_0001", "ev_0004"]
    counts, _records = apply_rows(payload, [SECTION, step], citable=ids, entries=entries)
    assert counts["rewritten"] == 1


def test_a_rewrite_less_sure_than_its_sentence_is_asked_with_the_rows() -> None:
    said = "The code shows startAlpha written under the Run key [ev_0001]."
    less = "The code suggests startAlpha is written under the Run key [ev_0001] [ev_0004]."
    asked, counts, _records, _written = _ask(said, less)
    assert [v.code for v in asked] == [ENTRY_ROWS_CODE]
    assert "If the rows show what the sentence says, keep it" in asked[0].shown
    assert counts["rewritten"] == 1  # The model's answer decides.
    assert new_hedge(said, less) and not new_hedge(less, less) and not new_hedge(less, said)


BULLET = "The sample starts helperTool.exe at 0x40a1f0, a step whose output was not captured."
SAME = (
    "In the run the sample starts helperTool.exe from the code at 0x40a1f0, and the output of "
    "that step was not captured."
)


def _kept(
    sentence: str,
    *sections: str,
    whole: str = "a capability bullet",
    rows: tuple[dict[str, Any], ...] = (),
    kind: str = SECTION_5,
    **more: Any,
) -> tuple[dict[str, int], list[Any], list[str]]:
    sources = [
        _passage(f"section.{n}", text, kind, **more)
        for n, text in enumerate(sections or ("A helper runs.",), 1)
    ]
    cell = _passage(
        "capability_summary.1",
        sentence,
        closing=True,
        whole=whole,
        held=(sentence,),
        cites=frozenset({"ev_0002"}),
    )
    row = {
        "passage": cell.id,
        "sentence": sentence,
        "decision": "keep",
        "quote": "words that stand nowhere",
        "sources": [sources[0].id],
    }
    counts, records = apply_rows(
        {"sentences": [row, *rows]}, [*sources, cell], entries=_entries(), citable=["ev_0002"]
    )
    return counts, records, cell.__dict__["written"]


@pytest.mark.parametrize("kind", [SECTION_5, FACT])
def test_a_sentence_another_passage_says_stands_as_written(kind: str) -> None:
    counts, records, written = _kept(BULLET, SAME, kind=kind, cites=frozenset({"ev_0002"}))
    assert counts["dropped"] == 0 and counts["held_kept"] == 1
    assert written in ([], [BULLET])
    (record,) = records
    assert record.code == HELD_KEPT_CODE and record.answered
    assert "section.1 says the same" in record.message


def test_a_statement_another_row_says_otherwise_of_bears_nothing_out() -> None:
    row = {"passage": "section.1", "sentence": SAME, "decision": "keep", "sources": ["fact.1"]}
    assert _kept(BULLET, SAME, rows=(row,))[0]["dropped"] == 1
    assert _kept(BULLET, SAME, silent=True)[0]["dropped"] == 1


# Each names helperTool.exe, which ev_0002 holds, beside what no entry holds or no section says.
INVENTED = [
    "helperTool.exe connects to 203.0.113.77 over TLS.",
    "helperTool.exe connects to update.evil-host.example.",
    "helperTool.exe fetches https://evil.example/payload.",
    f"helperTool.exe drops a file with MD5 {'0a1b' * 8}.",
    'helperTool.exe writes the text "all is lost".',
    "helperTool.exe encrypts files with RC4 and deletes shadow copies.",
    "helperTool.exe was run by the sample.",
    "helperTool.exe deletes the backups.",
    "Which process ran helperTool.exe, and with which arguments, was not established.",
]


@pytest.mark.parametrize("sentence", INVENTED)
@pytest.mark.parametrize(
    "section",
    [
        "A helper runs.",
        "helperTool.exe stands in the strings of the sample, a file it carries.",
        "helperTool.exe was never started in the run and deletes no backups.",
        "The sample starts helperTool.exe, and its parent and arguments are recorded.",
    ],
)
def test_an_invented_value_or_a_false_act_is_left_out(sentence: str, section: str) -> None:
    counts, records, written = _kept(sentence, section)
    assert counts["dropped"] == 1
    assert [v.code for v in records] == [DROPPED_CODE]
    assert not any("helperTool" in text for text in written)


def test_a_sentence_a_second_section_denies_is_left_out() -> None:
    said = "The sample starts helperTool.exe in the run."
    assert _kept(said, "In the run the sample starts helperTool.exe.")[0]["dropped"] == 0
    denied = "The sample never starts helperTool.exe in the run."
    assert _kept(said, "In the run the sample starts helperTool.exe.", denied)[0]["dropped"] == 1


CELL = "a table cell, every sentence of which is answered"


def test_a_cell_of_values_its_entries_hold_stands() -> None:
    cell = "mixBlocks (0x40a1f0), 4235760"
    counts, records, written = _kept(cell, whole=CELL)
    assert counts["dropped"] == 0 and written in ([], [cell])
    assert "ev_0002 holds every value it states" in records[0].message
    assert _kept(cell)[0]["dropped"] == 1  # No cell: a sentence of the summary.


@pytest.mark.parametrize(
    "cell",
    [
        "mixBlocks (0x40a1f0), RC4",
        "mixBlocks, key at 0x40ffff",
        "counter mode in mixBlocks",
        "mixBlocks deletes copies",
        "copies wiped by mixBlocks",
        "No mixBlocks",
        "a plain phrase",
    ],
)
def test_a_cell_with_one_thing_no_entry_holds_or_an_act_is_left_out(cell: str) -> None:
    assert _kept(cell, whole=CELL)[0]["dropped"] == 1


@pytest.mark.parametrize(
    ("sentence", "statement"),
    [
        ("alphaTool starts betaTool.", "betaTool starts alphaTool."),
        (
            "The sample deletes startAlpha in the Run key.",
            "The sample adds startAlpha in the Run key.",
        ),
        ("alphaTool deletes shadow copies on disk.", "alphaTool deletes old copies on disk."),
        ("It starts alphaTool.", "It would start alphaTool."),
        ("It starts alphaTool at logon.", "It likely starts alphaTool at logon."),
        ("It encrypts all files with alphaTool.", "It encrypts files with alphaTool."),
        ("It reads three files with alphaTool.", "It reads two files with alphaTool."),
        ("It opens C:\\a\\b.exe files.", "It opens b.exe files."),
        ("It asks evil.example hosts.", "It asks update.evil.example hosts."),
    ],
)
def test_a_statement_that_says_another_thing_is_not_the_same(sentence: str, statement: str) -> None:
    assert not says_the_same(sentence, statement)
    assert says_the_same(sentence, sentence)


def test_a_sentence_that_names_nothing_is_said_nowhere_else() -> None:
    assert not says_the_same("None imported.", "None imported.")


def test_a_number_is_the_same_in_decimal_and_hex() -> None:
    assert says_the_same("The buffer takes 64 plain bytes.", "The plain buffer takes 0x40 bytes.")


def test_every_checkable_value_is_read_whole() -> None:
    text = 'It sends "a b" from 10.0.0.1 to https://evil.example/p, C:\\x\\y.exe and RC4 [ev_0001].'
    values = ["a b", "10.0.0.1", "https://evil.example/p", "C:\\x\\y.exe", "RC4"]
    assert checkable_values(text) == values
    assert only_values("CBC, mixBlocks") and not only_values("It is mixBlocks")


def test_a_condition_a_clause_opens_on_is_no_denial_of_the_rest() -> None:
    assert not affirms("It showed two banner lines.", "without options it showed two banner lines")
    assert affirms("The shadow copy was deleted.", "no shadow copy was deleted")
    assert not affirms("No shadow copy was deleted.", "no shadow copy was deleted")


def test_the_readers_are_linear() -> None:
    said = "startAlpha runs (ONLOGON, C:\\a\\b.exe) is not shown; raw_name_x at 0x40a1f0 is, "
    assert_scales_grown(lambda n: said * n, 50, lambda text: called_unshown(SAID, text))
    assert_scales_grown(lambda n: said * n, 50, checkable_values)
    assert_scales_grown(lambda n: said * n, 50, lambda text: says_the_same(SAID, text))
    assert_scales_grown(lambda n: "mixBlocks, some bytes " * n, 50, only_values)
    assert_scales_grown(lambda n: "alphaSvc and betaSvc, " * n, 50, joined_values)
