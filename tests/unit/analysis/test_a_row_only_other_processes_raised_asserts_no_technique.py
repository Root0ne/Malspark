"""A row that states only processes outside the sample's tree raised it asserts no technique.

An asserting tool's row says "this sample did T". A row that carries
``sample_process_tree: false`` says it of another process of the guest: its
techniques are no assertion about the sample, whichever tool wrote it. The row
stays readable as what it is. A row that states ``true``, or nothing, reads as
its tool declares it.

Every value is synthetic.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.analysis.technique_ids import rows_of_the_sample
from malspark.extractors.capability_matrix import judge_questions
from malspark.pipeline.evidence_summary import (
    OTHERS_NOT_COUNTED,
    asserted_techniques,
    collect,
    summarise,
)
from malspark.pipeline.triage_pack import _declared_rules
from malspark.pipeline.validation import corroboration, technique_sources
from malspark.reporting.ledger_report import build_sections
from malspark.schemas.evidence import LedgerEntry
from malspark.schemas.isr_models import AgentISR, ClaimEvidence
from malspark.schemas.sandbox_report import SAMPLE_TREE_KEY

TID = "T1112"
OWN = "T1082"


def _entry(eid: str, tool: str, structured: Any, **kwargs: Any) -> LedgerEntry:
    return LedgerEntry(id=eid, tool=tool, structured=structured, agent="pipeline", **kwargs)


def _signatures(**stated: Any) -> LedgerEntry:
    return _entry(
        "ev_0002",
        "sandbox_signatures",
        {
            "signatures": [
                {"name": "Changes a shell setting", "technique_ids": [TID], **stated},
                {"name": "Reads the version", "technique_ids": [OWN]},
            ],
            "indicators": [
                {"signature": "Changes a shell setting", "process": {"id": "104"}},
                {"signature": "Reads the version", "process": {"id": "85"}},
            ],
        },
    )


OUTSIDE = {SAMPLE_TREE_KEY: False}


@pytest.mark.parametrize("stated", [{}, {SAMPLE_TREE_KEY: True}])
def test_a_row_of_the_tree_or_of_nobody_asserts_as_its_tool_declares(stated: Any) -> None:
    entry = _signatures(**stated)

    assert asserted_techniques(entry) == {TID, OWN}
    assert set(collect({}, [entry])) == {TID, OWN}
    assert rows_of_the_sample(entry.structured) is entry.structured


def test_a_row_of_another_process_is_no_source_of_its_technique() -> None:
    entry = _signatures(**OUTSIDE)

    assert asserted_techniques(entry) == {OWN}
    assert set(collect({}, [entry])) == {OWN}
    assert set(technique_sources({}, [entry])) == {OWN}
    assert TID not in corroboration({}, [entry])


def test_a_claim_is_not_backed_by_the_row_it_cites() -> None:
    claim = ClaimEvidence(
        claim="A shell value is set", evidence_ref="[ev_0002]", confidence=0.6, technique_id=TID
    )
    isrs = {"dynamic": AgentISR(agent_id="dynamic", domain="dynamic", claims=[claim])}

    own, other = (corroboration(isrs, [_signatures(**s)])[TID] for s in ({}, OUTSIDE))

    assert own["source_kinds"] == {"rule": 1}
    assert other["source_kinds"] == {"unplaced": 1}


def test_the_judge_s_summary_says_the_row_is_not_counted() -> None:
    def line(*ledger: LedgerEntry, tid: str = TID) -> str:
        (found,) = (row for row in summarise(isrs, ledger).splitlines() if tid in row)
        return found

    claims = [
        ClaimEvidence(claim="It is done", evidence_ref="[ev_0002]", confidence=0.6, technique_id=t)
        for t in (TID, OWN)
    ]
    isrs = {"dynamic": AgentISR(agent_id="dynamic", domain="dynamic", claims=claims)}
    other = _signatures(**OUTSIDE)

    assert ": 1 source(s) — dynamic (0.60)" in line(other)
    assert line(other).endswith(OTHERS_NOT_COUNTED)
    assert OTHERS_NOT_COUNTED not in line(other, tid=OWN)
    assert OTHERS_NOT_COUNTED not in line(_signatures())
    # Another answer's row that is the sample's is counted as the same source.
    assert OTHERS_NOT_COUNTED not in line(other, _signatures().model_copy(update={"id": "ev_0003"}))


def test_the_rule_is_the_key_s_and_not_a_tool_s() -> None:
    row = {"rule": "r", "attck": [TID], "addresses": ["0x1300"]}

    assert asserted_techniques(_entry("ev_0003", "capa", {"capabilities": [row]})) == {TID}
    assert not asserted_techniques(
        _entry("ev_0003", "capa", {"capabilities": [{**row, **OUTSIDE}]})
    )


def test_the_pack_gives_the_row_no_technique() -> None:
    rows = [{"rule": "r", "attck": [TID]}, {"rule": "s", "attck": [OWN], **OUTSIDE}]

    shaped = _declared_rules(_entry("ev_0003", "capa", {"capabilities": rows}))

    assert shaped is not None
    assert [(r["rule"], r["attck"]) for r in shaped["capabilities"]] == [("r", [TID]), ("s", [])]


def test_the_table_keeps_the_row_and_says_whose_it_is() -> None:
    text = str(build_sections([_signatures(**OUTSIDE)]))

    assert f"{TID} (outside the sample's process tree)" in text
    assert f"{OWN} (" not in text


@pytest.mark.parametrize(("stated", "asked"), [(OUTSIDE, True), ({SAMPLE_TREE_KEY: True}, False)])
def test_a_technique_only_such_a_row_names_is_asked_with_the_fact(stated: Any, asked: bool) -> None:
    listing = _entry(
        "ev_0001",
        "sandbox_processes",
        {
            "processes": [
                {"pid": 85, "ppid": 56, "name": "a1b2c3.exe"},
                {"pid": 104, "ppid": 60, "name": "explorer.exe"},
            ]
        },
    )

    questions, _ = judge_questions(
        {},
        {},
        ledger=[listing, _signatures(**stated)],
        submitted={"file_name": "a1b2c3.exe", "sha256": ""},
    )
    question = {q.technique_id: q for q in questions}[TID]

    assert question.kind == "checked"
    assert ("explorer.exe (sandbox process 104)" in question.foreign) is asked
