"""The degraded mark and its sentence say what the run lost, and nothing it did not.

An answer that was no bundle and stated its assessment whole gave the run its
verdict: the reason is listed and the run is not marked. Any other fault of the
judge's answer keeps the mark, and the header names the fault: such a run had
all the evidence it gathered, so it is not said to have had less.
"""

from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import AsyncMock

import pytest

from malspark.agents.judge_agent import (
    VERDICT_FALLBACK_CODE,
    VERDICT_FALLBACK_REASON,
    VERDICT_RETRY_FAILED_CODE,
    VERDICT_RETRY_FAILED_NOTHING_REASON,
    VERDICT_RETRY_FAILED_REASON,
    VERDICT_RETRY_FAILED_TEXT_REASON,
    VERDICT_RETRY_UNSENT_REASON,
    VERDICT_TIMEOUT_REASON,
    JudgeVerdict,
)
from malspark.agents.judge_postprocess import ASSESSMENT_UNREADABLE_REASON
from malspark.pipeline.nodes import make_judge_node
from malspark.pipeline.outcome import (
    INCONCLUSIVE_REASON,
    answer_fault_clause,
    unrecognised_verdict_reason,
    unstated_verdict_reason,
)
from malspark.pipeline.validation import Violation
from malspark.reporting.renderers.markdown import MarkdownRenderer
from malspark.schemas.evidence import EvidenceCounter
from malspark.schemas.stix_models import Bundle
from tests.unit.pipeline.test_degraded_mode_at_the_judge_node import _Container, _state
from tests.unit.reporting.test_renderers_markdown import _build

_LESS = "less evidence than a full analysis"


def _fallback(assessment: dict[str, Any] | None, decision: str = "Malware") -> Bundle:
    held: dict[str, Any] = {
        "objects": [],
        "x_malspark_fallback_verdict": {"decision": decision, "source": "extracted"},
    }
    if assessment is not None:
        held["x_malspark_assessment"] = assessment
    return Bundle.model_validate(held)


def _judged(bundle: Bundle, *codes: tuple[str, str], pack: tuple[str, ...] = ()) -> dict[str, Any]:
    container = _Container(EvidenceCounter())
    judge = container.get_judge_agent(role="judge")
    judge.give_verdict = AsyncMock(
        return_value=JudgeVerdict(
            bundle=bundle,
            violations=[Violation(code=code, message=message) for code, message in codes],
            retries=0,
            fed_back={},
        )
    )
    return asyncio.run(make_judge_node(container)(_state(list(pack))))


def _header(reasons: list[str], degraded: bool = True) -> str:
    report = _build()
    report.degraded_mode = degraded
    report.degradation_reasons = list(reasons)
    rendered = MarkdownRenderer().render(report)
    return next((line for line in rendered.splitlines() if "[DEGRADED RUN]" in line), "")


_FELL_BACK = (VERDICT_FALLBACK_CODE, VERDICT_FALLBACK_REASON)
_STATED = {"verdict": "Malware", "confidence": 0.9}


class TestAFallbackThatKeptTheStatedVerdict:
    def test_it_is_listed_and_does_not_mark_the_run(self) -> None:
        update = _judged(_fallback(_STATED), _FELL_BACK)

        assert update["final_decision"] == "Malware"
        assert update["verdict_fallback"]["stated"] is True
        assert update["degradation_reasons"] == [VERDICT_FALLBACK_REASON]
        assert update["degraded_mode"] is False
        assert update["run_summary"]["degraded_mode"] is False

    def test_nor_does_the_retry_that_failed_over_it(self) -> None:
        said = f"{VERDICT_RETRY_FAILED_TEXT_REASON}: it answered with no text"
        update = _judged(_fallback(_STATED), _FELL_BACK, (VERDICT_RETRY_FAILED_CODE, said))

        assert update["degraded_mode"] is False
        assert update["degradation_reasons"] == [
            VERDICT_FALLBACK_REASON,
            VERDICT_RETRY_FAILED_TEXT_REASON,
        ]

    def test_a_loss_beside_it_still_marks_the_run(self) -> None:
        update = _judged(_fallback(_STATED), _FELL_BACK, pack=("triage.capa_failed",))
        assert update["degraded_mode"] is True

    @pytest.mark.parametrize("assessment", [None, {"verdict": "Benign", "confidence": 0.9}])
    def test_a_verdict_the_answer_did_not_state_whole_marks_it(self, assessment: Any) -> None:
        assert _judged(_fallback(assessment), _FELL_BACK)["degraded_mode"] is True

    def test_a_retry_that_failed_over_a_whole_bundle_marks_it(self) -> None:
        bundle = Bundle.model_validate({"objects": [], "x_malspark_assessment": _STATED})
        update = _judged(bundle, (VERDICT_RETRY_FAILED_CODE, VERDICT_RETRY_FAILED_REASON))
        assert update["degraded_mode"] is True


def _stating(verdict: Any) -> Bundle:
    return Bundle.model_validate({"objects": [], "x_malspark_assessment": {"verdict": verdict}})


_FAULTS = [
    VERDICT_FALLBACK_REASON,
    VERDICT_TIMEOUT_REASON,
    VERDICT_RETRY_FAILED_REASON,
    VERDICT_RETRY_FAILED_TEXT_REASON,
    VERDICT_RETRY_FAILED_NOTHING_REASON,
    VERDICT_RETRY_UNSENT_REASON,
    f"{ASSESSMENT_UNREADABLE_REASON}: x_malspark_assessment.confidence",
    unrecognised_verdict_reason(_stating("Zebra-word")),
    unstated_verdict_reason(_stating(None)),
    "judge failed (TimeoutError)",
    "The agent judge reached its spend ceiling of 0.01 USD: it made no further model call.",
]


class TestTheSentence:
    @pytest.mark.parametrize("reason", _FAULTS)
    def test_a_fault_of_the_answer_is_named_and_no_evidence_is_said_lost(self, reason: str) -> None:
        clause = answer_fault_clause(reason)
        header = _header([reason])

        assert clause and clause[1:] in header
        assert _LESS not in header and "Zebra" not in header
        assert "the verdict above is tentative" in header

    def test_what_else_the_run_recorded_is_said_to_be_there(self) -> None:
        header = _header([VERDICT_RETRY_FAILED_REASON, "mcp server 'analysis' unavailable"])
        assert VERDICT_RETRY_FAILED_REASON[1:] in header
        assert "and this run recorded other limitations;" in header
        assert _LESS not in header

    @pytest.mark.parametrize(
        "reason", ["mcp server 'analysis' unavailable", INCONCLUSIVE_REASON, "an unknown reason"]
    )
    def test_any_other_reason_reads_as_it_did(self, reason: str) -> None:
        assert answer_fault_clause(reason) == ""
        assert _LESS in _header([reason])

    def test_a_lost_tool_is_still_what_the_sentence_names(self) -> None:
        header = _header(["triage.capa_failed", VERDICT_RETRY_FAILED_REASON])
        assert "The run went without capa; the verdict above is tentative." in header
