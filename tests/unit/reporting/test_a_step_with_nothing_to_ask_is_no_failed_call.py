"""A step the run made no call for is counted apart, and no surface calls it a failed call.

A reputation step no server declares, a step whose own condition does not hold, an
emulator that is not installed: the pack files an entry saying so, and the report of
every such run read "1 of 39 tool calls failed and was not redone: reputation", while the
run state its agents read said that nothing had failed.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest

from malspark.agents.evidence_recorder import EvidenceRecorder
from malspark.analysis.efficiency import uncited_record
from malspark.pipeline.nodes import (
    STEP_NO_SERVER,
    STEP_WITHHELD,
    STEP_WITHHELD_UNREAD,
    evidence_summary,
)
from malspark.pipeline.triage_pack import (
    CONDITION_UNMET,
    FILE_NOT_HANDED,
    FILE_NOT_TAKEN_IN,
    NO_ARTEFACT_STORE,
    NO_CAPTURE,
    NO_TOOL_TO_CALL,
    NOT_RUN_PREFIX,
    STOPPED_BY_BUDGET,
)
from malspark.reporting.builder import evidence_index_rows
from malspark.reporting.composer_pro import MEASURED_LIST_FACT, measured_limitation_facts
from malspark.reporting.limitation_inventory import (
    FAILED,
    NOT_RUN,
    build_inventory,
    failed_counts,
    inventory_rows,
    printed_rows,
)
from malspark.reporting.models import (
    FileHashes,
    MalwareReport,
    SampleIdentity,
    TechnicalAnalysis,
    TechnicalSubsection,
)
from malspark.reporting.renderers.layout import ANALYST, BUNDLE
from malspark.reporting.renderers.markdown import MarkdownRenderer
from malspark.reporting.section_agreement import passages_of
from malspark.schemas.evidence import LedgerEntry, step_not_run

NO_LOOKUP = "no server declares a lookup; no lookup was made"
HELD = LedgerEntry(id="ev_0001", tool="read_header", output="{}", agent="pipeline")
UNASKED = LedgerEntry(
    id="ev_0002", tool="look_up", ok=False, error=f"not run: {NO_LOOKUP}", agent="pipeline"
)
LOST = LedgerEntry(
    id="ev_0003",
    tool="list_parts",
    ok=False,
    error=NO_TOOL_TO_CALL.format(why="box could not be attached"),
    agent="pipeline",
)
BROKEN = LedgerEntry(
    id="ev_0004", tool="lift_routine", ok=False, error="the program is not open", agent="reader"
)


def _report(*ledger: LedgerEntry) -> MalwareReport:
    report = MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64)),
        generated_at=datetime(2026, 1, 1, tzinfo=UTC),
        evidence_index=evidence_index_rows(ledger),
        run_summary={"evidence": evidence_summary(ledger)},
    )
    report.limitation_inventory = build_inventory(report, list(ledger))
    return report


def _rows(report: MalwareReport) -> dict[str, str]:
    return {row.part: row.text for row in inventory_rows(report.limitation_inventory)}


def _filed(reason: str, **over: Any) -> LedgerEntry:
    """The pack's entry of a step it made no call for."""
    said = reason if reason.startswith(NOT_RUN_PREFIX) else f"{NOT_RUN_PREFIX} {reason}"
    fields: dict[str, Any] = {"id": "ev_0002", "tool": "look_up", "agent": "pipeline", **over}
    return LedgerEntry(ok=False, error=said, output=said, **fields)


@pytest.mark.parametrize("entry", [HELD, LOST, BROKEN])
def test_a_call_that_was_made_or_lost_its_tool_is_none(entry: LedgerEntry) -> None:
    assert not step_not_run(entry) and not step_not_run(entry.model_dump(mode="json"))


@pytest.mark.parametrize(
    "reason",
    [
        NO_LOOKUP,
        "the emulator is not installed",
        STEP_WITHHELD.format(server="box", tool="look_up"),
        STEP_NO_SERVER.format(server="box", tool="look_up"),
        CONDITION_UNMET.format(step="identify", value="format", wanted="'elf'", why="it is 'pe'"),
        NO_ARTEFACT_STORE,
        NO_CAPTURE,
    ],
)
def test_a_step_with_nothing_to_ask_is_one(reason: str) -> None:
    entry = _filed(reason)
    assert step_not_run(entry) and step_not_run(entry.model_dump(mode="json"))


@pytest.mark.parametrize(
    "reason",
    [
        STOPPED_BY_BUDGET + "60 seconds was spent",
        FILE_NOT_HANDED.format(why="art_1 could not reach box: TimeoutError"),
        FILE_NOT_TAKEN_IN.format(what="sandbox capture", why="PermissionError"),
        STEP_WITHHELD_UNREAD.format(server="box"),
    ],
)
def test_a_step_whose_answer_the_run_was_to_have_stays_a_failed_call(reason: str) -> None:
    lost = _filed(reason)

    assert not step_not_run(lost)
    summary = evidence_summary([HELD, lost])
    assert summary["failed"] == 1 and "not_run" not in summary
    report = _report(HELD, lost)
    rows = _rows(report)
    assert NOT_RUN not in rows and rows[FAILED].startswith("Tool calls: 1 of 2 failed ")
    # Its reason is an operator's to act on and stands in the report; a budget stop is the
    # setting at work and is left out there, as the run state leaves it out.
    listed = [(row["tool"], row["error"]) for row in summary["failures"]]
    page = MarkdownRenderer(layout=BUNDLE).render(report)
    if lost.error.startswith(STOPPED_BY_BUDGET):
        assert listed == [] and "Tool failures:" not in page
    else:
        assert listed == [("look_up", lost.error)] and "Tool failures:" in page


def test_a_step_with_nothing_to_ask_is_not_listed_among_the_failures() -> None:
    assert [row["tool"] for row in evidence_summary([HELD, UNASKED, LOST, BROKEN])["failures"]] == [
        "list_parts",
        "lift_routine",
    ]


def test_the_live_feed_marks_it_and_no_other_call() -> None:
    told: list[dict[str, Any]] = []
    for agent in ("pipeline", "reader"):
        recorder = EvidenceRecorder(
            agent, stage="triage_pack", sink=lambda _name, data: told.append(data)
        )
        for said in (f"{NOT_RUN_PREFIX} {NO_LOOKUP}", STOPPED_BY_BUDGET + "60 s was spent"):
            recorder.record(tool="look_up", args={}, server=None, output=said, ok=False, error=said)

    assert [(one["agent"], one["ok"], one.get("not_run")) for one in told] == [
        ("pipeline", False, True),
        ("pipeline", False, None),
        ("reader", False, None),
        ("reader", False, None),
    ]


@pytest.mark.parametrize("said", ["not run: the box is off", STOPPED_BY_BUDGET + "9 s was spent"])
def test_an_agent_s_call_is_a_failed_call_whatever_its_tool_answered(said: str) -> None:
    call = _filed(said, agent="reader")
    assert not step_not_run(call)
    summary = evidence_summary([HELD, call])
    assert summary["failed"] == 1
    assert [row["error"] for row in summary["failures"]] == [said]


def test_the_run_summary_counts_it_apart_and_every_entry_once() -> None:
    summary = evidence_summary([HELD, UNASKED, LOST, BROKEN])

    assert (summary["entries"], summary["ok"], summary["failed"], summary["not_run"]) == (
        4,
        1,
        2,
        1,
    )
    assert "repeats" not in summary
    assert "not_run" not in evidence_summary([HELD, LOST, BROKEN])
    record = uncited_record([HELD, UNASKED, LOST, BROKEN], {})
    assert record is not None and record["failed"] == 2


def test_the_inventory_says_it_with_its_reason_and_calls_the_others_failed() -> None:
    report = _report(HELD, UNASKED, LOST, BROKEN)

    assert failed_counts(report.limitation_inventory) == (2, 0)
    rows = _rows(report)
    assert rows[FAILED].startswith("Tool calls: 2 of 4 failed and were not redone: list_parts ")
    assert "look_up" not in rows[FAILED]
    assert rows[NOT_RUN] == (
        f'Steps not run, each with the reason recorded: look_up (ev_0002): "{NO_LOOKUP}".'
    )


def test_a_run_whose_only_such_entry_it_is_had_no_failed_call() -> None:
    report = _report(HELD, UNASKED)

    assert FAILED not in _rows(report)
    page = MarkdownRenderer(layout=ANALYST).render(report)
    assert "failed and was not redone" not in page and "The evidence is partial" not in page
    assert (
        "- Steps not run, each with the reason recorded: "
        f'look_up[[1]](evidence-bundle.html#cite-1): "{NO_LOOKUP}".'
    ) in page
    bundle = MarkdownRenderer(layout=BUNDLE).render(report)
    assert "Evidence: 2 tool call(s), 1 recorded as not run (see " in bundle
    assert "2 ledger entries, 1 ok, 0 failed, 1 recorded as not run, 0 trimmed" in bundle
    assert "| ev_0002 | pipeline | - | look_up | not run | 0 ms | no |" in bundle


def test_the_agreement_round_is_shown_it_as_what_it_is() -> None:
    ledger = [HELD, UNASKED, BROKEN]
    report = _report(*ledger)
    report.technical_analysis = TechnicalAnalysis(
        analyst_limitations=TechnicalSubsection(
            title="Limitations", body="Whether it runs was not observed [ev_0001]."
        )
    )

    facts = [p.text for p in passages_of(report, entries=ledger) if p.id.startswith("inv.")]
    assert any(text.startswith('ev_0004 ("lift_routine") failed: ') for text in facts)
    assert not any("ev_0002" in text and " failed" in text for text in facts)
    assert any(text.startswith("Steps not run, each with the reason recorded: ") for text in facts)


def test_the_page_names_three_reasons_and_the_bundle_every_step_by_its_reason() -> None:
    reasons = ["it is off", "no file", "no file", "no capture", "no file", "no file", "no store"]
    steps = [_filed(why, id=f"ev_01{at:02}") for at, why in enumerate(reasons)]
    report = _report(HELD, *steps)

    assert _rows(report)[NOT_RUN] == (
        'Steps not run, each with the reason recorded: look_up (ev_0100): "it is off"; '
        "look_up (ev_0101), look_up (ev_0102), look_up (ev_0104), look_up (ev_0105): "
        '"no file"; look_up (ev_0103): "no capture"; look_up (ev_0106): "no store".'
    )
    (printed,) = [r.text for r in printed_rows(report.limitation_inventory) if r.part == NOT_RUN]
    assert printed == (
        'Steps not run, each with the reason recorded: look_up (ev_0100): "it is off"; '
        "look_up (ev_0101), look_up (ev_0102), look_up (ev_0104) and 1 more, listed in the "
        'bundle: "no file"; look_up (ev_0103): "no capture"; and 1 more, listed in the bundle.'
    )
    # The writer of section 11 is shown the words section 11 prints.
    (shown,) = [
        text
        for text in measured_limitation_facts(report)[MEASURED_LIST_FACT]
        if text.startswith("Steps not run")
    ]
    assert shown == printed
    bundle = MarkdownRenderer(layout=BUNDLE).render(report)
    assert 'look_up (ev_0106): "no store".' in bundle and "listed in the bundle" not in bundle


def test_one_a_later_call_of_the_same_question_answered_is_not_listed() -> None:
    asked: dict[str, Any] = {"tool": "emulate", "server": "box", "args": {"address": "0x401a30"}}
    unasked = _filed(STEP_NO_SERVER.format(server="box", tool="emulate"), **asked)
    later = LedgerEntry(id="ev_0005", output='{"value": 1}', agent="reader", **asked)

    report = _report(HELD, unasked, later)
    assert NOT_RUN not in _rows(report) and FAILED not in _rows(report)
    summary = evidence_summary([HELD, unasked, later])
    assert summary["not_run"] == 1 and "redone" not in summary
