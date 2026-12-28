"""The narrative's questions follow the verdict that stands, and no action is an answer.

A Benign report is asked what the program is, what was examined and what was not
checked; a run without a verdict what would settle it. The answer may hold an empty
list of actions under any verdict, and each renderer says so in those words.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.pipeline.outcome import NO_CLAIMS_REASON
from malspark.pipeline.validation import schema_violations
from malspark.reporting.builder import MalwareReportBuilder
from malspark.reporting.models import (
    DefensiveRecommendation,
    FileHashes,
    MalwareReport,
    SampleIdentity,
)
from malspark.reporting.narrative_agent import (
    BENIGN_EXAMPLE_OBJECT,
    EXAMPLE_OBJECT,
    NarrativeOutput,
    system_prompt,
    system_prompts,
)
from malspark.reporting.renderers.bundle import render_products
from malspark.reporting.renderers.markdown import NO_ACTION_RECOMMENDED

_ASKED_OF_A_THREAT = ("most important risk", "containment call to action", "how it persists")


def _report(**given: Any) -> MalwareReport:
    return MalwareReport(identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64)), **given)


def _printed(report: MalwareReport) -> tuple[str, str]:
    """The analyst's report and the evidence bundle."""
    products = render_products(report)
    return products.report_markdown, products.bundle_markdown


def _answer(**changes: Any) -> dict[str, Any]:
    return {**json.loads(BENIGN_EXAMPLE_OBJECT), **changes}


@pytest.mark.parametrize("verdict", ["Malware", "Suspicious"])
def test_a_threat_is_asked_for_its_risk_and_containment(verdict: str) -> None:
    prompt = system_prompt(_report(verdict=verdict))
    assert all(words in prompt for words in _ASKED_OF_A_THREAT)
    assert EXAMPLE_OBJECT in prompt


def test_a_benign_program_is_asked_what_was_examined_and_what_was_not() -> None:
    prompt = system_prompt(_report(verdict="Benign"))
    assert not any(words in prompt for words in _ASKED_OF_A_THREAT)
    assert "what this run did not check" in prompt
    assert BENIGN_EXAMPLE_OBJECT in prompt and EXAMPLE_OBJECT not in prompt


@pytest.mark.parametrize(
    "given",
    [
        {"verdict_not_assessed": "the run was stopped"},
        {"verdict": "Suspicious", "degradation_reasons": [NO_CLAIMS_REASON]},
    ],
)
def test_a_run_without_a_verdict_is_asked_what_would_settle_it(given: dict[str, Any]) -> None:
    prompt = system_prompt(_report(**given))
    assert "what would settle it" in prompt
    assert not any(words in prompt for words in _ASKED_OF_A_THREAT)


def test_no_prompt_demands_a_number_of_actions_and_none_holds_a_marker() -> None:
    prompts = system_prompts()
    assert len(set(prompts)) == 3
    assert not any("three entries" in prompt or "\x00" in prompt for prompt in prompts)


def test_an_empty_list_of_actions_is_an_answer_and_a_missing_one_is_asked_for() -> None:
    assert NarrativeOutput.model_validate(_answer()).defensive_recommendations == []
    assert schema_violations(NarrativeOutput, _answer(), code="narrative.schema") == []
    without = _answer()
    del without["defensive_recommendations"]
    assert [
        v.path for v in schema_violations(NarrativeOutput, without, code="narrative.schema")
    ] == ["defensive_recommendations"]


def test_each_report_says_that_no_action_is_recommended() -> None:
    report = MalwareReportBuilder.apply_narrative(_report(verdict="Benign"), _answer())
    for text in _printed(report):
        assert NO_ACTION_RECOMMENDED in text
        assert "gave no recommendation" not in text


def test_a_summary_that_was_not_written_recommends_nothing_of_its_own() -> None:
    report = MalwareReportBuilder.apply_fallback_narrative(_report(verdict="Benign"))
    for text in _printed(report):
        assert NO_ACTION_RECOMMENDED not in text
        assert "gave no recommendation" in text


def test_an_action_given_is_printed() -> None:
    action = DefensiveRecommendation(
        category="other", action="Renew the certificate.", rationale="It ended.", priority="P2"
    )
    report = _report(executive_summary="x", defensive_recommendations=[action])
    assert NO_ACTION_RECOMMENDED not in _printed(report)[0]
