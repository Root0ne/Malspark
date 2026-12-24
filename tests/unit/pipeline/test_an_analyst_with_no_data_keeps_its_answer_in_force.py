"""An analyst that has no data to revise keeps the answer in force, text and claims together.

Every sentence here is made up for the test.
"""

from __future__ import annotations

from malspark.pipeline.nodes import answer_not_revised
from malspark.schemas.isr_models import AgentISR, ClaimEvidence


def _isr(sentence: str, revision_round: int) -> AgentISR:
    return AgentISR(
        agent_id="static",
        domain="static",
        revision_round=revision_round,
        claims=[ClaimEvidence(claim=sentence, evidence_ref="[ev_0001]", confidence=0.8)],
    )


def test_the_answer_of_the_last_round_stands_and_not_the_first_report() -> None:
    in_force = _isr("The sample writes a Run key.", 1)

    report, isr = answer_not_revised("static", "no data", "round one's report", in_force, 2)

    assert report == "round one's report"
    assert [c.claim for c in isr.claims] == ["The sample writes a Run key."]


def test_a_stale_note_of_the_report_is_replaced_and_the_given_answer_left_as_it_was() -> None:
    in_force = _isr("The sample writes a Run key.", 1)
    in_force.note_report_in_force("an older report")

    _report, isr = answer_not_revised("static", "no data", "the merged report", in_force, 2)

    assert isr.report_in_force == "the merged report"
    assert in_force.report_in_force == "an older report"


def test_an_analyst_with_no_claim_gets_an_empty_answer_and_keeps_its_report() -> None:
    report, isr = answer_not_revised("static", "no data", "prose", None, 1)

    assert report == "prose"
    assert isr.claims == [] and isr.revision_round == 1
