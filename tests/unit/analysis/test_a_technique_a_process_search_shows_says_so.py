"""A cited search of the sample's processes is named where its rows show the act.

A source that gives no evidence root is not counted, and the note beside the technique
said only that. The search may still hold the very command the claim states, in a row the
platform marked as of the sample's process tree: the note names the entry, and the count,
the support and the corroboration stay as they were.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from malspark.analysis.corroboration import corroborated, corroboration_row
from malspark.pipeline.evidence_summary import _source_facts
from malspark.pipeline.validation import corroboration
from malspark.reporting.narrative_agent import support_note
from malspark.schemas.evidence import LedgerEntry
from malspark.schemas.isr_models import AgentISR, ClaimEvidence

COMMAND = "tool.exe clear Journal"


def _entry(entry_id: str, items: list[dict[str, Any]]) -> LedgerEntry:
    answer = {"section": "processes", "items": items}
    return LedgerEntry(
        id=entry_id,
        tool="sandbox_items",
        agent="dynamic",
        structured=answer,
        output=json.dumps(answer),
        ok=True,
    )


def _item(item: str, command: str, name: str = "tool.exe", in_tree: bool = True) -> dict[str, Any]:
    fields = {"pid": item.rpartition(":")[2], "name": name, "command_line": command}
    if in_tree:
        fields["sample_process_tree"] = True
    return {"id": item, "kind": "processes", "fields": fields}


def _row(claim: str, items: list[dict[str, Any]]) -> dict[str, Any]:
    isr = AgentISR(
        agent_id="dynamic",
        domain="dynamic",
        confidence_score=0.9,
        claims=[
            ClaimEvidence(
                claim=claim, evidence_ref="[ev_0001]", confidence=0.9, technique_id="T1070"
            )
        ],
    )
    return corroboration({"dynamic": isr}, [_entry("ev_0001", items)])["T1070"]


SHOWN = [_item("d2/proc:97", COMMAND), _item("d2/proc:98", "tool.exe clear Other")]


def test_the_entry_is_named_and_nothing_is_counted_for_it() -> None:
    row = _row(f"The sample clears a journal with `{COMMAND}` (d2).", SHOWN)
    assert row["shown_in"] == ["ev_0001"]
    assert corroboration_row(row)["shown_in"] == ["ev_0001"]
    assert row["support"] == "unobserved"
    assert not corroborated(row)
    note = support_note(SimpleNamespace(**row))
    assert note == (
        "published as observed in ev_0001: 1 source: 1 citation not tied to a row of the "
        "record; not counted as a separate source"
    )
    assert "observed in ev_0001: 1 source" in _source_facts(row)


def test_a_later_detonation_s_item_says_why_it_gives_no_root() -> None:
    row = _row(f"The sample clears a journal with `{COMMAND}`.", SHOWN[:1])
    assert row["roots_not_read"] == [
        "ev_0001: no: d2/proc:97 is an item of a further detonation, whose rows are given no root"
    ]


@pytest.mark.parametrize(
    ("claim", "items"),
    [
        # The rows are of a process that is not the sample's.
        (f"It runs `{COMMAND}`.", [_item("d2/proc:97", COMMAND, in_tree=False)]),
        # The statement denies the command.
        (f"No process ran `{COMMAND}`.", SHOWN),
        # It names what no row holds.
        ("It runs `tool.exe wipe Journal`.", SHOWN),
        # It names the process alone, which every row of it holds.
        (
            r"The process C:\Temp\Alpha.exe cleared a journal.",
            [_item("d2/proc:97", r"C:\Temp\Alpha.exe /q", name=r"C:\Temp\Alpha.exe")],
        ),
    ],
)
def test_an_entry_that_shows_no_such_act_is_not_named(
    claim: str, items: list[dict[str, Any]]
) -> None:
    row = _row(claim, items)
    assert "shown_in" not in row
    assert "observed" not in support_note(SimpleNamespace(**row))
