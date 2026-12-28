"""A prompt says whose each block of it is.

The verdict, its confidence, the severity, the category and the judge's family are a model's
statements. They stand under a heading that says so, apart from what tools and code recorded,
in the prompt of the summary, of the questions and of the sections; a row the analysts listed
stands apart from the parsers' facts too. Every value here is made up for the test.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.pipeline.outcome import UNREAD_REASON
from malspark.reporting import evidence_bundles
from malspark.reporting.composer import (
    JUDGED_FACTS_HEADING,
    LISTED_FACTS_HEADING,
    RECORD_FACTS_HEADING,
    _bundle_text,
)
from malspark.reporting.composer_pro import analyst_bundle
from malspark.reporting.evidence_bundles import bundle_for, judge_stated
from malspark.reporting.models import (
    FamilyAttribution,
    FileHashes,
    MalwareReport,
    SampleIdentity,
    SeverityAssessment,
)
from malspark.reporting.narrative_agent import (
    JUDGE_STATEMENTS_HEADING,
    RECORDED_HEADING,
    build_prompt_text,
    system_prompt,
)
from malspark.reporting.question_round import QuestionEvidence, question_prompt_text


def _report(family_source: str = "judge") -> MalwareReport:
    return MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64), file_type="PE32"),
        verdict="Malware",
        overall_confidence=0.8,
        malware_category="loader",
        severity=SeverityAssessment(rating="High", business_impact="Files are lost."),
        attribution=FamilyAttribution(family="Example7731", family_source=family_source),
    )


def _blocks(text: str) -> tuple[str, str]:
    """The judge's block of a round's prompt, and what follows it."""
    _before, rest = text.split(f"{JUDGE_STATEMENTS_HEADING}\n", 1)
    judged, recorded = rest.split(f"\n{RECORDED_HEADING}\n", 1)
    return judged, recorded


def _rounds(report: MalwareReport) -> list[str]:
    return [build_prompt_text(report), question_prompt_text(report, ["q"], QuestionEvidence())]


def test_the_judge_s_statements_stand_apart_in_both_rounds() -> None:
    for text in _rounds(_report()):
        judged, recorded = _blocks(text)

        for name in (
            "Verdict: Malware",
            "Overall confidence: 0.80",
            "Severity: High",
            "Malware category: ",
            "Attribution family: ",
        ):
            assert name in judged and name not in recorded
        assert "Published ATT&CK techniques:" in recorded
        assert "DETERMINISTIC" not in text
    assert "deterministic" not in system_prompt()


def test_a_family_the_sandbox_named_is_recorded() -> None:
    for text in _rounds(_report("sandbox")):
        judged, recorded = _blocks(text)

        assert "Attribution family: " in recorded and "Attribution family: " not in judged


@pytest.mark.parametrize(
    ("section", "source", "judged"),
    [
        (
            "summary",
            "judge",
            ["verdict", "verdict_confidence", "family", "category", "severity"],
        ),
        (
            "conclusion",
            "sandbox",
            ["verdict", "verdict_confidence", "category", "severity", "business_impact"],
        ),
    ],
)
def test_the_closing_sections_read_the_judge_s_statements_as_the_judge_s(
    section: str, source: str, judged: list[str]
) -> None:
    text = _bundle_text(section, analyst_bundle(section, _report(source)))

    assert _under(text, JUDGED_FACTS_HEADING) == judged
    assert _under(text, RECORD_FACTS_HEADING) == (["family"] if source == "sandbox" else [])
    assert "DETERMINISTIC FACTS:" not in text


def test_a_verdict_nobody_assessed_is_no_statement_of_the_judge_s() -> None:
    report = _report().model_copy(update={"verdict_not_assessed": "the judge gave no answer"})

    assert "verdict" not in judge_stated(report)


@pytest.mark.parametrize(
    "said",
    [
        {"run_summary": {"verdict_reading": "fallback"}},
        {"run_summary": {"verdict_reading": "unstated"}},
        {"run_summary": {"verdict_reading": "unrecognised"}},
        {"run_summary": {"verdict_reading": "stated"}, "degradation_reasons": [UNREAD_REASON]},
        {"verdict_not_assessed": "the run was stopped"},
    ],
)
def test_a_verdict_the_judge_did_not_state_is_none_of_its_statements(said: dict[str, Any]) -> None:
    report = _report().model_copy(
        update={"verdict": "Suspicious", "overall_confidence": None, **said}
    )

    for text in _rounds(report):
        judged, recorded = _blocks(text)
        for name in ("Verdict: ", "Overall confidence: not assessed"):
            assert name in recorded and name not in judged
        assert ("Verdict: not assessed (the run was stopped)" in recorded) == (
            "verdict_not_assessed" in said
        )
    for section, bundle in (
        ("executive_summary", bundle_for("executive_summary", report, None, None)),
        ("conclusion", analyst_bundle("conclusion", report)),
    ):
        text = _bundle_text(section, bundle)
        assert "verdict" in _under(text, RECORD_FACTS_HEADING)
        assert "verdict" not in _under(text, JUDGED_FACTS_HEADING)


@pytest.mark.parametrize("reading", ["stated", "fallback", None])
def test_a_verdict_with_the_judge_s_confidence_is_the_judge_s(reading: str | None) -> None:
    # An answer cut after its assessment is read as a fallback and states the verdict whole.
    summary = {} if reading is None else {"verdict_reading": reading}
    judged, _recorded = _blocks(_rounds(_report().model_copy(update={"run_summary": summary}))[0])

    assert "Verdict: Malware" in judged and "Overall confidence: 0.80" in judged


def test_a_report_stored_before_the_reading_was_kept_reads_as_before() -> None:
    report = _report().model_copy(update={"overall_confidence": None})

    assert "verdict" in judge_stated(report)


def _under(text: str, heading: str) -> list[str]:
    if f"\n{heading}\n" not in text:
        return []
    block = text.split(f"{heading}\n", 1)[1].split("\n\n", 1)[0]
    return [line[2:].split(":", 1)[0] for line in block.splitlines()]


@pytest.mark.parametrize(
    ("section", "source", "judged"),
    [
        ("executive_summary", "judge", ["verdict", "confidence", "category", "severity"]),
        ("introduction", "judge", ["category", "family"]),
        ("introduction", "sandbox", ["category"]),
    ],
)
def test_a_section_reads_the_judge_s_statements_under_their_heading(
    section: str, source: str, judged: list[str]
) -> None:
    text = _bundle_text(section, bundle_for(section, _report(source), None, None))

    assert _under(text, JUDGED_FACTS_HEADING) == judged
    assert not set(judged) & set(_under(text, "DETERMINISTIC FACTS:"))


@pytest.mark.parametrize("section", ["mitigations", "persistence_detail"])
def test_a_row_the_analysts_listed_is_no_parser_s_fact(
    section: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(evidence_bundles, "_assessed_persistence", lambda _report: ["service x"])
    text = _bundle_text(section, bundle_for(section, _report(), None, None))

    assert _under(text, LISTED_FACTS_HEADING) == ["persistence_assessed"]
    assert "persistence_assessed" not in _under(text, "DETERMINISTIC FACTS:")
    assert JUDGED_FACTS_HEADING not in text
