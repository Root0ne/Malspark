"""A claim that says what a row it cites is called describes the technique the row names.

A rule that matched the sample, or a signature its detonation raised, names a
technique beside its own name. A claim that cites the entry and says in its own
words what the row is called ("encode data using a rolling key") is about that
technique, whatever words the vendored data describe it with. The tag alone is
no description: a claim that repeats the tag, quotes the row's name, writes
another act than the row's, or cites the entry for an absence is asked the
does-not-describe question as before. The analysts' check, the judge's question
and the check of a judge's map read the rows alike.

Every sentence, rule and id here is made up for the test.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.analysis.technique_rows import TechniqueRows
from malspark.core.declared_reading import facts_record
from malspark.extractors.capability_matrix import judge_questions
from malspark.pipeline.validation import (
    CLAIM_DOES_NOT_DESCRIBE_CODE,
    claim_asked_whether_it_describes,
    mapped_technique_violations,
    said_by_a_cited_row,
    validate_isr,
)
from malspark.schemas.evidence import LedgerEntry
from malspark.schemas.isr_models import AgentISR, ClaimEvidence
from malspark.tools import knowledge
from tests.linear_cost import assert_scales

PE = {"platform": "windows", "file_type": "pe"}
TID = "T1539"
ROW = "gather jar entries for replay"


def _entry(eid: str = "ev_0002", **more: Any) -> LedgerEntry:
    signatures = [
        {"name": ROW, "technique_ids": [TID]},
        {"name": "Opens a named pipe", "technique_ids": ["T1559.001"]},
    ]
    return LedgerEntry(
        id=eid,
        tool="sandbox_signatures",
        structured={"signatures": signatures},
        agent="pipeline",
        source="pack",
        facts=facts_record("sandbox", "sandbox_signatures"),
        **more,
    )


ROWS = TechniqueRows([_entry()])
SAID = "Routine 0x4100 gathers the jar entries it needs for a replay."


def _claim(text: str, evidence: str = "[ev_0002]", technique: str = TID) -> ClaimEvidence:
    return ClaimEvidence(claim=text, evidence_ref=evidence, confidence=0.8, technique_id=technique)


def _asked(claim: ClaimEvidence, rows: TechniqueRows | None = ROWS) -> bool:
    isr = AgentISR(agent_id="static", domain="static", claims=[claim])
    found = validate_isr(isr, attck=knowledge, sample=PE, technique_rows=rows)
    asked = CLAIM_DOES_NOT_DESCRIBE_CODE in [v.code for v in found]
    # The judge's side asks the same question of the same claim.
    assert claim_asked_whether_it_describes(claim, TID, knowledge, PE, rows) == asked
    return asked


def test_a_claim_saying_what_the_cited_row_is_called_is_not_asked() -> None:
    assert _asked(_claim(SAID), None)
    assert not _asked(_claim(SAID))
    # Cited in brackets in the sentence, as on the line.
    assert not _asked(_claim(f"{SAID[:-1]} [ev_0002].", "as listed"))


@pytest.mark.parametrize(
    ("text", "evidence"),
    [
        # The tag, or the row's name in quotes, says nothing of the sample.
        ("The sandbox tags this run with the id.", "[ev_0002]"),
        (f'The signature "{ROW}" fired on the sample.', "[ev_0002]"),
        # Its objects without its act.
        ("The jar entries are listed for a replay.", "[ev_0002]"),
        # Another entry, one cited for an absence, or an act said not to be seen.
        (SAID, "[ev_0003]"),
        (SAID, "listing 0x4100; NOT IN: [ev_0002]"),
        ("Gathering of jar entries for a replay was not observed.", "[ev_0002]"),
        # Another row of the same entry.
        ("Routine 0x4100 opens a named pipe.", "[ev_0002]"),
    ],
)
def test_a_claim_that_does_not_say_it_is_asked(text: str, evidence: str) -> None:
    assert _asked(_claim(text, evidence))


def test_a_repeated_call_s_entry_is_read_as_the_first() -> None:
    again = LedgerEntry(id="ev_0005", tool="sandbox_signatures", repeated_of="ev_0002")

    assert not _asked(_claim(SAID, "[ev_0005]"), TechniqueRows([_entry(), again]))


def test_a_stored_row_is_read_as_the_entry_it_is() -> None:
    rows = TechniqueRows([_entry().model_dump(mode="json"), {"id": 3}])

    assert rows.names(["EV_0002"], TID) == [ROW]
    assert rows.names(["ev_0002"], "T1559") == ["Opens a named pipe"]


def test_a_tool_that_asserts_no_technique_lends_no_row() -> None:
    entry = LedgerEntry(
        id="ev_0002", tool="any_reader", structured={"rule": ROW, "technique_ids": [TID]}
    )

    assert TechniqueRows([entry]).names(["ev_0002"], TID) == []


def test_the_judge_s_question_and_its_map_read_the_rows() -> None:
    isr = {"static": AgentISR(agent_id="static", domain="static", claims=[_claim(SAID)])}
    bundle = {"type": "bundle", "objects": []}

    def _check(**given: Any) -> str:
        questions, _notes = judge_questions(bundle, isr, PE, attck=knowledge, **given)
        return next(question.check for question in questions if question.technique_id == TID)

    assert _check()
    assert not _check(ledger=[_entry()])

    def _mapped(rows: TechniqueRows | None) -> list[str]:
        found = mapped_technique_violations(
            TID, SAID, ["ev_0002"], ["ev_0002"], attck=knowledge, sample=PE, rows=rows
        )
        return [v.code for v in found]

    assert _mapped(None) == [CLAIM_DOES_NOT_DESCRIBE_CODE]
    assert _mapped(ROWS) == []


def test_a_long_claim_and_a_long_answer_cost_their_length() -> None:
    def built(size: int) -> tuple[ClaimEvidence, TechniqueRows]:
        rows = [{"name": f"gather jar entry{n} for replay", "technique_ids": [TID]}
                for n in range(size)]  # fmt: skip
        entry = _entry().model_copy(update={"structured": {"signatures": rows}})
        text = " ".join(f'jarEntry{n} is "gathered" for SeReplay{n}Privilege,' for n in range(size))
        return _claim(text), TechniqueRows([entry])

    assert_scales(built, 200, lambda given: said_by_a_cited_row(given[0], TID, given[1]))
