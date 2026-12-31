"""A technique whose row cites an observed act of the sample is not marked a rule match alone.

A rule that tags a technique and no analyst claim of it made the ATT&CK table
say "rule match only", also where the published row cites a record of the
sample's own processes that shows what it states. The row now keeps those
entries (``observed_entries``), read from the run's ledger with the readers of
the tree's marks and of the launch, and the mark stands only where it has none:
where the row rests on the rule's own entry, where the record is of another
process, of the platform's own launch of the sample, of nothing the statement
affirms, or does not say whose it is.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from malspark.analysis.corroboration import SampleActs, rule_match_only
from malspark.analysis.launch_ordered import ASKED_BY_THE_LAUNCH
from malspark.core.declared_reading import facts_record
from malspark.core.platform_sources import SANDBOX_SOURCE
from malspark.extractors.capability_matrix import TECHNIQUE_REVIEW_PROPERTY, build_capability_matrix
from malspark.reporting.models import TTPMapping
from malspark.schemas.evidence import LedgerEntry
from malspark.schemas.sandbox_report import WHOSE_ACT_KEY
from tests.linear_cost import assert_scales

COMMAND = 'reg.exe add HKCU\\Software\\Harbor /v StartHelm /d "C:\\work\\helm.exe"'


def _entry(entry_id: str, tool: str, answer: dict[str, Any], **over: Any) -> LedgerEntry:
    return LedgerEntry(
        id=entry_id,
        tool=tool,
        agent="dynamic",
        structured=answer,
        output=json.dumps(answer),
        **{"ok": True, **over},
    )


def _signatures(name: str = "Changes a registry value", **over: Any) -> LedgerEntry:
    row = {"name": name, "technique_ids": ["T1112"], "sample_process_tree": True, **over}
    return _entry("ev_0001", "sandbox_signatures", {"signatures": [row], "total": 1})


def _process(pid: str, command: str, name: str, parent: str, tree: bool | None = True) -> Any:
    fields: dict[str, Any] = {"pid": pid, "ppid": parent, "name": name, "command_line": command}
    if tree is not None:
        fields["sample_process_tree"] = tree
    return fields


LAUNCH = _process("90", "harbor.exe --quiet", "harbor.exe", "80")


def _processes(*rows: dict[str, Any], **over: Any) -> LedgerEntry:
    answer = {"processes": [LAUNCH, *rows], **over.pop("answer", {})}
    return _entry("ev_0002", "sandbox_processes", answer, **over)


CHILD = _process("97", COMMAND, "reg.exe", "90")
SAID = "reg.exe of the sample's own tree writes the value StartHelm (ev_0002)."


def _built(reason: str, ledger: list[LedgerEntry], entries: list[str]) -> list[TTPMapping]:
    review = {
        "asked": ["T1112"],
        "checked_decisions": [
            {"technique_id": "T1112", "decision": "map", "reason": reason, "evidence_ids": entries}
        ],
    }
    _cells, mappings = build_capability_matrix(
        stix_output={TECHNIQUE_REVIEW_PROPERTY: review}, isr_reports={}, ledger=ledger
    )
    return mappings


def _marked(mappings: list[TTPMapping], claimed_by: list[str] | None = None) -> dict[str, str]:
    row = {"asserted_by": ["sandbox"], "claimed_by": claimed_by or []}
    return rule_match_only(
        SimpleNamespace(
            run_summary={"corroboration": {"T1112": row}},
            rule_match_strings={},
            ttp_mappings=mappings,
        )
    )


def test_a_row_that_cites_an_observed_act_is_not_marked() -> None:
    (row,) = _built(SAID, [_signatures(), _processes(CHILD)], ["ev_0001", "ev_0002"])

    assert row.technique_id == "T1112"
    assert row.observed_entries == ["ev_0002"]
    assert _marked([row]) == {}


def test_a_row_that_cites_the_rule_s_own_entry_alone_stays_marked() -> None:
    said = "The signature 'Changes a registry value' fired for reg.exe and StartHelm (ev_0001)."
    (row,) = _built(said, [_signatures(), _processes(CHILD)], ["ev_0001"])

    assert row.observed_entries == []
    assert _marked([row]) == {"T1112": "rule match only (sandbox), no analyst claim"}


@pytest.mark.parametrize(
    ("said", "rows"),
    [
        # Another process's act.
        (SAID, [_process("97", COMMAND, "reg.exe", "12", tree=False)]),
        # The record does not say whose it is.
        (SAID, [_process("97", COMMAND, "reg.exe", "90", tree=None)]),
        # Nothing of what the statement names.
        (SAID, [_process("97", "cmd.exe /c exit", "cmd.exe", "90")]),
        # The statement denies it.
        ("No process of the sample ran reg.exe or wrote StartHelm (ev_0002).", [CHILD]),
        # The sample's own launch, which the platform made.
        ("harbor.exe was started with --quiet and changes the registry (ev_0002).", [CHILD]),
        # A place in the code and a number, which name no act.
        ("The routine at 0x401000 is called 4096 times (ev_0002).",
         [_process("97", "cmd.exe 0x401000 4096", "cmd.exe", "90")]),
    ],
)  # fmt: skip
def test_a_record_that_shows_no_act_of_the_sample_leaves_the_mark(
    said: str, rows: list[dict[str, Any]]
) -> None:
    (row,) = _built(said, [_signatures(), _processes(*rows)], ["ev_0001", "ev_0002"])

    assert row.observed_entries == []
    assert "T1112" in _marked([row])


@pytest.mark.parametrize(
    ("named", "command", "shown"),
    [
        ("net.exe", "dotnet.exe run", False),
        ("dotnet.exe", "dotnet.exe run", True),
        ("net.exe", "C:\\Windows\\System32\\net.exe use", True),
        ("net.exe", "C:/tools/net.exe use", True),
        ("net.exe", "C:\\work\\net.exe.bak", False),
        ("C:\\work\\helm.exe", "cmd.exe /c C:\\work\\helm.exe -q", True),
        ("C:\\work\\helm.exe", "cmd.exe /c C:\\work\\helm.exe.tmp", False),
        ("helm.exe", "cmd.exe /c C:\\work\\my-helm.exe", False),
    ],
)
def test_a_name_counts_whole_and_never_inside_a_longer_one(
    named: str, command: str, shown: bool
) -> None:
    """A whole name, or a whole part of a path."""
    ledger = [_processes(_process("97", command, "work.dat", "90"))]
    said = f"The sample runs {named} (ev_0002)."

    assert SampleActs(ledger).shown([said], ["ev_0002"]) == (["ev_0002"] if shown else [])


def test_a_failed_call_shows_nothing() -> None:
    ledger = [_signatures(), _processes(CHILD, ok=False)]
    assert SampleActs(ledger).shown([SAID], ["ev_0002"]) == []


def test_what_the_launch_text_asked_for_is_not_the_sample_s() -> None:
    """A further detonation ran with arguments an agent wrote."""
    given = f"/run {COMMAND}"
    launched = _process("90", f"harbor.exe {given}", "harbor.exe", "80")
    listing = _entry(
        "ev_0002",
        "sandbox_processes",
        {"detonation": "d2", "launched_with": given, "processes": [launched, CHILD]},
        source=SANDBOX_SOURCE,
    )
    assert SampleActs([listing]).shown([SAID], ["ev_0002"]) == []


@pytest.mark.parametrize("asked", [True, False])
def test_a_signature_the_launch_text_asked_for_shows_no_act(asked: bool) -> None:
    """An item's indicators do not name its signature: the item is left out whole."""
    name, given = "Changes a registry value", {"detonation": "d2", "launched_with": "/run x"}
    whose = {WHOSE_ACT_KEY: ASKED_BY_THE_LAUNCH} if asked else {}
    process = {"image": "reg.exe", "id": "97", "sample_process_tree": True}
    item = {"id": "d2/sig:3", "fields": {"name": name}, "indicators": [{"process": process}]}
    listed = {"signature": name, "process": process}
    rule = {"name": name, "technique_ids": ["T1112"], **whose}
    answers = [
        ("ev_0001", "sandbox_signatures", {"signatures": [rule]}),
        ("ev_0002", "sandbox_items", {"items": [item]}),
        ("ev_0003", "sandbox_signatures", {"signatures": [], "indicators": [listed]}),
    ]
    ledger = [
        _entry(
            entry_id,
            tool,
            {**given, **answer},
            source=SANDBOX_SOURCE,
            facts=facts_record("sandbox", tool),
        )
        for entry_id, tool, answer in answers
    ]
    shown = SampleActs(ledger).shown([SAID], ["ev_0002", "ev_0003"])
    assert shown == ([] if asked else ["ev_0002", "ev_0003"])


def test_a_row_stored_before_reads_as_it_did() -> None:
    (row,) = _built(SAID, [_signatures(), _processes(CHILD)], ["ev_0001", "ev_0002"])
    stored = row.model_dump(mode="json")
    assert stored.pop("observed_entries") == ["ev_0002"]
    old = TTPMapping.model_validate(stored)

    assert "observed_entries" not in old.model_dump(mode="json")
    assert "T1112" in _marked([old])


def test_an_analyst_s_claim_needs_no_reading() -> None:
    (row,) = _built(SAID, [_signatures(), _processes(CHILD)], ["ev_0001", "ev_0002"])
    assert _marked([row], claimed_by=["dynamic"]) == {}


def test_reading_the_acts_stays_linear() -> None:
    def _ledger(size: int) -> list[LedgerEntry]:
        rows = [
            _process(str(n), f"cmd.exe /c {n}", "cmd.exe", "90") for n in range(100, 100 + size)
        ]
        return [_processes(*rows)]

    assert_scales(_ledger, 1_000, lambda held: SampleActs(held).shown([SAID], ["ev_0002"]))
