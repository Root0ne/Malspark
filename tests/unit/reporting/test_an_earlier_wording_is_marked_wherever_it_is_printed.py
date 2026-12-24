"""An earlier wording of a claim says so on every surface that prints the claim.

A claim carried beside a later wording of it stands with it, and the two are
one claim in two versions. Whoever reads the earlier one, a model or a
person, is told which claim is the later wording, so the earlier one is never
read as a finding of its own. Every value here is made up for the test.
"""

from __future__ import annotations

from typing import Any

from malspark.agents.base_agent import read_claim_blocks
from malspark.agents.judge_agent import technique_question_text
from malspark.extractors.capability_matrix import build_capability_matrix, judge_questions
from malspark.pipeline.events import claims_to_payload
from malspark.pipeline.revision_merge import merge_revision
from malspark.reporting.claim_coverage import claims_not_discussed
from malspark.reporting.composer import _bundle_text
from malspark.reporting.evidence_bundles import ROUTED_REF, _claims_text, bundle_for
from malspark.reporting.models import (
    ClaimNotDiscussed,
    FileHashes,
    MalwareReport,
    SampleIdentity,
)
from malspark.reporting.narrative_agent import build_prompt_text
from malspark.reporting.renderers.layout import ANALYST
from malspark.reporting.renderers.markdown import MarkdownRenderer
from malspark.schemas.isr_models import (
    AgentISR,
    beside_note,
    carried_marker,
    retry_added_marker,
)

EARLIER = "The routine at 0x405000 lists hosts through 0x1030 and keeps them in a table."
LATER = "The routine at 0x405000 lists hosts through 0x1034 and keeps them in a table."
OTHER = "The sample lists the hosts of the local network."
MARK = "the analyst's later wording is claim 2 of the answer"


def _block(sentence: str, technique: str = "T1018") -> str:
    return f"CLAIM: {sentence}\nEVIDENCE: [ev_0001]\nCONFIDENCE: 0.8\nTECHNIQUE: {technique}\n---\n"


def _isr(text: str) -> AgentISR:
    isr = AgentISR(agent_id="static", domain="static", claims=read_claim_blocks(text).claims)
    isr.note_answer_text(text)
    return isr


def _answers(round_: int = 1, technique: str = "T1018") -> dict[str, AgentISR]:
    """The earlier wording and the later one, as the merge of a revision leaves them."""
    answer = _block(LATER, technique)
    merged = merge_revision(_isr(_block(EARLIER)), _isr(answer), answer, round_).merged
    assert merged is not None
    assert [c.claim for c in merged.claims] == [EARLIER, LATER]
    assert merged.claims[0].carried_beside and not merged.claims[1].carried_beside
    return {"static": merged}


def _report(isrs: dict[str, AgentISR], **fields: Any) -> MalwareReport:
    cells, maps = build_capability_matrix(stix_output=None, isr_reports=isrs)
    report = MalwareReport(
        verdict="Malware",
        identity=SampleIdentity(hashes=FileHashes(sha256="f" * 64)),
        capability_matrix=cells,
        ttp_mappings=maps,
        **fields,
    )
    report.claims_not_discussed = claims_not_discussed(report, isrs)
    return report


def _line(text: str, sentence: str) -> str:
    (line,) = [line for line in text.splitlines() if sentence in line]
    return line


def test_the_judge_s_summary_and_the_transcript_carry_it() -> None:
    isr = _answers()["static"]
    summary = isr.to_text_summary()

    assert MARK in _line(summary, EARLIER) and MARK not in _line(summary, LATER)
    earlier, later = claims_to_payload(isr.claims)
    assert MARK in earlier["carried_note"] and "carried_note" not in later


def test_the_report_models_are_told() -> None:
    isrs = _answers()
    for text in (
        _bundle_text("execution_flow", bundle_for("execution_flow", _report(isrs), None, isrs)),
        build_prompt_text(_report(isrs), isrs),
    ):
        assert MARK in _line(text, "[static claim 1]")
        assert MARK not in _line(text, "[static claim 2]")


def test_the_mark_routes_no_claim_to_a_section() -> None:
    isrs = _answers()
    earlier, later = _claims_text(_report(isrs), isrs)

    assert "0x1030" in earlier["evidence_ref"]
    assert "0x1030" not in earlier[ROUTED_REF] and MARK not in earlier[ROUTED_REF]
    assert ROUTED_REF not in later


def test_the_judge_s_question_about_a_technique_carries_it() -> None:
    asked = judge_questions({"objects": []}, _answers())[0]
    text = technique_question_text(asked, {})

    assert MARK in _line(text, EARLIER) and MARK not in _line(text, LATER)


class TestTheAttackTable:
    def test_the_later_wording_is_the_row_s_statement_and_the_earlier_is_marked(self) -> None:
        (cell,) = _report(_answers()).capability_matrix

        assert cell.evidence[0] == LATER
        assert cell.evidence[1].startswith(EARLIER) and MARK in cell.evidence[1]
        (earlier,) = [s for s in cell.statements if EARLIER in s]
        assert MARK in earlier and f"static: {LATER}" in cell.statements
        assert "carried forward" not in cell.note

    def test_both_reports_print_the_later_wording(self) -> None:
        report = _report(_answers())

        full = MarkdownRenderer().render(report)
        assert LATER in _line(full, "| T1018 |") and EARLIER not in full
        assert "0x1030" not in MarkdownRenderer(layout=ANALYST).render(report)

    def test_a_technique_only_the_earlier_wording_names_says_so(self) -> None:
        report = _report(_answers(technique="T1057"))
        cell = next(c for c in report.capability_matrix if c.technique_id == "T1018")

        assert cell.note == "only an earlier wording of a claim names it"
        row = _line(MarkdownRenderer().render(report), "| T1018 |")
        assert row.count(MARK) == 1

    def test_the_row_speaks_for_no_claim_that_is_only_carried(self) -> None:
        beside = _answers(technique="T1057")["static"]
        carried = _isr(_block(OTHER)).claims[0].model_copy(update={"carried_since_round": 2})
        other = AgentISR(agent_id="dynamic", domain="dynamic", claims=[carried])
        report = _report({"static": beside, "dynamic": other})
        cell = next(c for c in report.capability_matrix if c.technique_id == "T1018")

        assert cell.note == carried_marker(2)
        assert [MARK in s for s in cell.statements] == [True, False]

    def test_the_note_stands_with_a_statement_a_retry_added(self) -> None:
        earlier = _answers(technique="T1057")["static"].claims[0]
        earlier = earlier.model_copy(update={"added_by_retry_in_round": 1})
        isrs = {"static": AgentISR(agent_id="static", domain="static", claims=[earlier])}
        cells, _maps = build_capability_matrix(stix_output=None, isr_reports=isrs)

        (said,) = cells[0].statements
        assert MARK in said and retry_added_marker(1) in said

    def test_two_analysts_of_one_domain_with_one_sentence_are_told_apart(self) -> None:
        plain = _isr(_block(EARLIER))
        plain.agent_id = "static_two"
        report = _report({"static": _answers(technique="T1057")["static"], "static_two": plain})
        cell = next(c for c in report.capability_matrix if c.technique_id == "T1018")

        assert [MARK in s for s in cell.statements] == [True, False]
        assert cell.statements[1] == f"static: {EARLIER}"


class TestTheClaimsTheBodyDoesNotName:
    def test_one_a_further_turn_left_beside_its_later_wording_is_listed_with_it(self) -> None:
        report = _report(_answers(0))
        text = MarkdownRenderer().render(report)
        section = text[text.index("### 13.1") :]

        assert MARK in _line(section, EARLIER) and MARK not in _line(section, LATER)

    def test_one_a_revision_left_is_counted_as_an_earlier_wording(self) -> None:
        text = MarkdownRenderer().render(_report(_answers(1)))

        assert "1 of them an earlier wording of a claim that stands beside it" in text

    def test_a_row_without_a_later_wording_is_stored_as_before(self) -> None:
        row = ClaimNotDiscussed(agent="a", claim_number=1, claim="c")

        assert "carried_beside" not in row.model_dump()
        assert ClaimNotDiscussed.model_validate(row.model_dump()) == row


def test_a_claim_only_carried_has_no_such_note() -> None:
    claim = _answers()["static"].claims[1].model_copy(update={"carried_since_round": 1})

    assert beside_note(claim) == ""
