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

from malspark.analysis.efficiency import uncited_record
from malspark.pipeline.nodes import evidence_summary
from malspark.pipeline.triage_pack import NO_TOOL_TO_CALL, STOPPED_BY_BUDGET
from malspark.reporting.builder import evidence_index_rows
from malspark.reporting.limitation_inventory import (
    FAILED,
    NOT_RUN,
    build_inventory,
    failed_counts,
    inventory_rows,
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


@pytest.mark.parametrize("entry", [HELD, LOST, BROKEN])
def test_only_a_step_no_answer_was_lost_by_is_one(entry: LedgerEntry) -> None:
    assert not step_not_run(entry)
    assert step_not_run(UNASKED) and step_not_run(UNASKED.model_dump(mode="json"))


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


def test_past_three_the_rest_is_counted() -> None:
    steps = [UNASKED.model_copy(update={"id": f"ev_01{at:02}"}) for at in range(5)]
    said = _rows(_report(HELD, *steps))[NOT_RUN]
    assert said.count("look_up (ev_") == 3
    assert said.endswith("; and 2 more, listed in the bundle.")


def test_one_a_later_call_of_the_same_question_answered_is_not_listed() -> None:
    asked: dict[str, Any] = {"tool": "emulate", "server": "box", "args": {"address": "0x401a30"}}
    stopped = LedgerEntry(
        id="ev_0002",
        ok=False,
        error=STOPPED_BY_BUDGET + "60 seconds was spent",
        agent="pipeline",
        **asked,
    )
    later = LedgerEntry(id="ev_0005", output='{"value": 1}', agent="reader", **asked)

    report = _report(HELD, stopped, later)
    assert NOT_RUN not in _rows(report) and FAILED not in _rows(report)
    summary = evidence_summary([HELD, stopped, later])
    assert summary["not_run"] == 1 and "redone" not in summary
