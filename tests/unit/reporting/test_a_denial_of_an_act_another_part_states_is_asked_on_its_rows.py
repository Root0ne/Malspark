"""A section 5 denial of an act another part of the report states is asked on the rows.

The section's writer denied an act whose rows it was not shown, while a finding stated the act
and cited the entry that records it. The round listed both and tied neither to the other. The
denial is now held on the entry's rows: rewritten to what the entry shows, or left out after two
refusals. A claim whose entry's rows do not match sets no denial aside, and the judge's word on
a technique is not touched. Every name, value and id here is made up.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import pytest

from malspark.reporting.denied_acts import Statement, denials_of, tied_denials
from malspark.reporting.section_agreement import DROPPED_CODE, FACT, Passage, passages_of
from malspark.schemas.evidence import LedgerEntry
from tests.linear_cost import assert_scales_grown
from tests.unit.reporting.test_a_rewrite_never_denies_what_the_cited_entry_holds import (
    CLOSING,
    KEY,
    ON,
    _entry,
    _report,
    _Reporter,
    _row,
)

LITERAL = "The routine stores the text 'Add-IndexSkip -SkipFolder' [ev_0002]."
DENIED = "No execution of a skip change appears in the records read."
BODY = f"{LITERAL} {DENIED}"


def _rows(command: str, in_tree: bool = True) -> dict[str, Any]:
    fields = {"pid": 9, "command_line": command, "extra": {"sample_process_tree": in_tree}}
    return {"items": [{"id": "proc:9", "fields": fields}]}


def _ledger(command: str = "shell -c Add-IndexSkip -SkipFolder D:\\", in_tree: bool = True) -> Any:
    return [
        _entry(1, _rows(command, in_tree)),
        _entry(2, {"strings": ["Add-IndexSkip -SkipFolder"]}),
        _entry(3, "a plain listing"),
        _entry(4, {"packets": 12}),
    ]


def _with(body: str) -> Any:
    report = _report()
    assert report.technical_analysis is not None
    assert report.technical_analysis.evasion_antiforensics is not None
    report.technical_analysis.evasion_antiforensics.body = body
    return report


def _facts(body: str, ledger: Sequence[LedgerEntry]) -> list[Passage]:
    return [
        p
        for p in passages_of(_with(body), entries=ledger)
        if p.kind == FACT and "denied act" in p.label
    ]


def test_the_denial_is_shown_the_rows_the_other_part_cites() -> None:
    (fact,) = _facts(BODY, _ledger())
    assert fact.id.startswith("entry.") and fact.speaks_to == (DENIED,)
    assert f"{ON} denies" in fact.text and "execution_flow.1 states it on ev_0001" in fact.text
    assert "Add-IndexSkip -SkipFolder D:" in fact.text
    assert "Rewrite the denial to what this entry shows, citing it" in fact.text
    # No sentence a model could copy as a finding.
    assert "No named API" not in fact.text and "no named API" not in fact.text


@pytest.mark.parametrize(
    ("body", "ledger"),
    [
        # The rows hold the value, of a process that is not the sample's.
        (BODY, _ledger(in_tree=False)),
        # The entry cited holds no such row: the claim alone sets nothing aside.
        (BODY, _ledger("shell Get-Date")),
        # Another act is denied, one of the file's own words shared.
        (f"{LITERAL} No start of a relay was seen in the records read.", _ledger()),
        # What the sentence affirms beside its denial is not what it denies.
        ("The run shows Add-IndexSkip -SkipFolder, not a start of the relay.", _ledger()),
        # A question left open.
        (f"{LITERAL} Whether no skip change was executed is not known.", _ledger()),
    ],
)
def test_no_denial_is_asked_where_no_row_speaks_of_its_act(body: str, ledger: Any) -> None:
    assert _facts(body, ledger) == []


def _answered(*answers: Any) -> tuple[str, Any]:
    import asyncio

    from malspark.pipeline.validation import EntryTexts
    from malspark.reporting.section_agreement import ask_section_agreement

    report, entries = _with(BODY), EntryTexts.from_ledger(_ledger())
    done = asyncio.run(
        ask_section_agreement(
            _Reporter(*answers), report, citable_ids=list(entries.texts), evidence_texts=entries
        )
    )
    assert report.technical_analysis is not None
    section = report.technical_analysis.evasion_antiforensics
    return section.body if section is not None else "", done


def _with_the_rest(row: dict[str, Any]) -> dict[str, Any]:
    keep = {"decision": "keep", "reason": "no source speaks of it"}
    return {"sentences": [row, {**_row("conclusion", CLOSING, ""), **keep}]}


def test_a_denial_kept_twice_is_left_out_and_the_rest_stands() -> None:
    kept = {**_row(ON, DENIED, "", "entry.1"), "decision": "keep"}
    body, done = _answered(_with_the_rest(kept), _with_the_rest(kept))
    assert DENIED not in body and LITERAL in body
    assert done.tally.by_code.get(DROPPED_CODE) == 1


@pytest.mark.parametrize(
    "rewrite",
    [
        "A process of the sample ran Add-IndexSkip -SkipFolder on a folder [ev_0001].",
        "The process rows show the skip change run by a process of the sample [ev_0001].",
        "The strings alone were read for this section; the run records Add-IndexSkip executed "
        "by the sample [ev_0001].",
        "The records read show the execution of a skip change [ev_0001].",
        "A skip change was executed: the sample ran Add-IndexSkip [ev_0001].",
    ],
)
def test_a_denial_rewritten_to_what_the_entry_shows_stands_so(rewrite: str) -> None:
    row = _row(ON, DENIED, rewrite, "entry.1")
    body, _done = _answered(_with_the_rest(row), _with_the_rest(row))
    assert body == f"{LITERAL} {rewrite}"


@pytest.mark.parametrize(
    ("body", "step", "fields"),
    [
        (
            "No deletion of relaydrv.sys was recorded in the run.",
            "The sample creates relaydrv.sys in its folder [ev_0001].",
            {"command_line": "copy relaydrv.sys"},
        ),
        (
            "No write into RelayHostSvc by the sample was recorded.",
            "The sample starts the service RelayHostSvc [ev_0001].",
            {"command_line": "net start RelayHostSvc"},
        ),
        (
            "No execution of Add-IndexSkip was recorded.",
            "The command line of the sample names Add-IndexSkip as a help topic [ev_0001].",
            {"command_line": "sample.exe --help Add-IndexSkip"},
        ),
        (
            "No change of HKLM\\SOFTWARE\\Relay\\Host was recorded.",
            "The sample opens HKLM\\SOFTWARE\\Relay\\Host and reads its version [ev_0001].",
            {"operation": "RegQueryValue", "path": "HKLM\\SOFTWARE\\Relay\\Host"},
        ),
        (
            "No write by the sample into 4880 was recorded.",
            "The sample starts a shell as its child 4880 [ev_0001].",
            {"guest_pid": "4880", "command_line": "shell /c echo"},
        ),
        (
            "No start of RelayHostSvc was recorded.",
            "The sample starts RelayHostSvc [ev_0001].",
            {"command_line": "net start RelayHostSvc", "result": "error 1058"},
        ),
        # A program registered to run later, and one a service would run.
        (
            "No execution of relay.exe was recorded in the run.",
            "The sample registers relay.exe to run at every start [ev_0001].",
            {"command_line": "schtasks /create /tn Relay /tr D:\\relay.exe"},
        ),
        (
            "RelayHostSvc was never executed in the run.",
            "The sample creates RelayHostSvc so that it is executed at boot [ev_0001].",
            {"command_line": "sc create RelayHostSvc binPath= D:\\relay.exe"},
        ),
        (
            "No download of relaypkg.zip was recorded in the run.",
            "The sample downloads relaypkg.zip [ev_0001].",
            {"operation": "CreateFile", "path": "D:\\Downloads\\relaypkg.zip"},
        ),
        # A denial of an act code does not decide, false as it is.
        (
            "No deletion of relay.bin was recorded in the run.",
            "The sample deletes relay.bin [ev_0001].",
            {"operation": "DeleteFile", "path": "D:\\relay.bin"},
        ),
        # Which of two runs the denial is about is told before it.
        (
            "The second detonation ends early. relay.exe was never executed in the run.",
            "The sample starts relay.exe [ev_0001].",
            {"command_line": "D:\\relay.exe"},
        ),
    ],
)
def test_a_statement_or_a_row_of_another_act_ties_no_denial(
    body: str, step: str, fields: dict[str, Any]
) -> None:
    report = _with(body)
    report.technical_analysis.execution_flow[0].action = step
    rows = {"items": [{"pid": 9, **fields, "sample_process_tree": True}]}
    facts = passages_of(report, entries=[_entry(1, rows), *_ledger()[1:]])
    assert not [p for p in facts if p.kind == FACT and "denied act" in p.label]


def test_the_reason_a_technique_is_not_published_states_no_act() -> None:
    fields = ({"pid": 9, "command_line": "shell -c Add-IndexSkip", "sample_process_tree": True},)
    entries = {"ev_0001": _entry(1, {"items": list(fields)})}
    denials = denials_of("No execution of Add-IndexSkip was recorded.")
    said = "The sample ran Add-IndexSkip [ev_0001]."
    tied = tied_denials(denials, [Statement("claim.1", said)], entries, lambda _value: False)
    assert [t.place for t in tied] == ["claim.1"]
    reason = Passage(
        id="attack_note.T1622", label="the reason T1622 is not published", text=said, kind="other"
    )
    section = Passage(id=ON, label=ON, text=denials[0][0], kind="section 5")
    from malspark.reporting.section_agreement import _denied_act_passages

    assert not _denied_act_passages([section], [reason], entries, frozenset(), 0)
    reason.label = "a claim"
    assert len(_denied_act_passages([section], [reason], entries, frozenset(), 0)) == 1


def test_the_readers_cost_what_their_text_is_long() -> None:
    assert_scales_grown(lambda n: f"{BODY} " * n, 20, denials_of)
    entry = {"ev_0001": _entry(1, _rows("shell -c Add-IndexSkip -SkipFolder D:\\"))}
    said = Statement("key_findings.1", f"{KEY} Add-IndexSkip -SkipFolder ran [ev_0001].")
    assert_scales_grown(
        lambda n: denials_of(f"{BODY} " * n),
        20,
        lambda denials: tied_denials(denials, [said], entry, lambda _value: False),
    )
