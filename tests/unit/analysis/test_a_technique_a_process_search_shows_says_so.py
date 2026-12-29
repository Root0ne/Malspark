"""A cited search of the sample's processes is named where a command line holds the claim's value.

A source that gives no evidence root is not counted. The search may still hold a value the
claim names, in the command line of a process the sample started: the note names the entry
and says that much, never that the act was observed, and the count, the support and the
corroboration stay as they were.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from malspark.analysis.corroboration import corroborated, corroboration_row
from malspark.pipeline.evidence_summary import _source_facts
from malspark.pipeline.validation import corroboration, shown_not_counted
from malspark.reporting.narrative_agent import support_note
from malspark.reporting.navigator_layer import build_layer
from malspark.reporting.renderers.stix_renderer import _support_by_pattern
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


def _item(
    item: str, command: str, name: str = "tool.exe", in_tree: bool = True, parent: str = "90"
) -> dict[str, Any]:
    pid = item.rpartition(":")[2]
    fields: dict[str, Any] = {"pid": pid, "ppid": parent, "name": name, "command_line": command}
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


# The submitted file as it was launched: the platform wrote its arguments.
LAUNCH = _item("d2/proc:90", "sample.exe --pass x1y2", name="sample.exe", parent="80")
SHOWN = [LAUNCH, _item("d2/proc:97", COMMAND), _item("d2/proc:98", "tool.exe clear Other")]


def test_the_entry_is_named_and_nothing_is_counted_for_it() -> None:
    row = _row(f"The sample clears a journal with `{COMMAND}` (d2).", SHOWN)
    assert row["shown_in"] == ["ev_0001"]
    assert corroboration_row(row)["shown_in"] == ["ev_0001"]
    assert row["support"] == "unobserved"
    assert not corroborated(row)
    note = support_note(SimpleNamespace(**row))
    assert note == (
        "published with its support not settled: 1 source: 1 citation not tied to a row of the "
        "record; ev_0001 records a command line with a value its claim names, not counted as a "
        "separate source"
    )
    assert note.removeprefix("published with its ") in _source_facts(row)


def test_a_later_detonation_s_item_says_why_it_gives_no_root() -> None:
    row = _row(f"The sample clears a journal with `{COMMAND}`.", SHOWN[1:2])
    assert row["roots_not_read"] == [
        "ev_0001: no: d2/proc:97 is an item of a further detonation, whose rows are given no root"
    ]


@pytest.mark.parametrize(
    ("claim", "items"),
    [
        # The rows are of a process that is not the sample's.
        (f"It runs `{COMMAND}`.", [LAUNCH, _item("d2/proc:97", COMMAND, in_tree=False)]),
        # The sample's own launch, whose arguments are the platform's.
        ("The sample checks its key with `sample.exe --pass x1y2`.", SHOWN),
        # A process whose parent is not listed as of the sample's tree.
        (f"It runs `{COMMAND}`.", [_item("d2/proc:97", COMMAND)]),
        # The statement denies the command.
        (f"No process ran `{COMMAND}`.", SHOWN),
        # It names what no row holds.
        ("It runs `tool.exe wipe Journal`.", SHOWN),
        # It names the process alone, which every row of it holds.
        (
            r"The process C:\Temp\Alpha.exe cleared a journal.",
            [LAUNCH, _item("d2/proc:97", r"C:\Temp\Alpha.exe /q", name=r"C:\Temp\Alpha.exe")],
        ),
    ],
)
def test_an_entry_that_holds_no_such_value_is_not_named(
    claim: str, items: list[dict[str, Any]]
) -> None:
    row = _row(claim, items)
    assert "shown_in" not in row
    assert "observed" not in support_note(SimpleNamespace(**row))


def test_a_value_the_sample_passes_on_from_its_launch_is_the_platform_s() -> None:
    items = [LAUNCH, _item("d2/proc:97", "sample.exe --pass x1y2 --all", name="sample.exe")]
    entry = _entry("ev_0001", items)
    claim = "It starts itself again with `--pass x1y2`."
    isr = SimpleNamespace(
        claims=[SimpleNamespace(claim=claim, evidence_ref="[ev_0001]", technique_id="T1070")]
    )
    held, tree = ["ev_0001"], {("", "", "90")}
    assert shown_not_counted("T1070", held, {"dynamic": isr}, {"ev_0001": entry}, tree) == held
    entry.structured["launched_with"] = "--pass x1y2"
    assert shown_not_counted("T1070", held, {"dynamic": isr}, {"ev_0001": entry}, tree) == []


def test_a_command_line_with_the_claim_s_path_is_no_observation_of_the_act() -> None:
    path = r"C:\Temp\note.txt"
    items = [LAUNCH, _item("d2/proc:97", f"notepad.exe {path}", name="notepad.exe")]
    row = _row(f"The binary contains a routine that would write `{path}`.", items)
    mapping = SimpleNamespace(**row)
    note = support_note(mapping)
    assert "ev_0001 records a command line with a value its claim names" in note
    assert "observed" not in note
    report = SimpleNamespace(ttp_mappings=[SimpleNamespace(technique_id="T1070", **row)])
    [(_support, stix)] = _support_by_pattern(report).values()
    [technique] = build_layer({"ttp_mappings": [{"technique_id": "T1070", **row}]})["techniques"]
    said = {one["name"]: one["value"] for one in technique["metadata"]}
    assert said["support"] == "support not settled"
    assert said["support note"] == stix == note.removeprefix("published with its ")
