"""A run stopped part-way keeps the report it had, and says what it does not have.

The report node's own report when it returned; else the report it was
building, with every composer section already written into it; else the
deterministic report from the state. A stage that did not run is not filled
in: no summary is written, and with no judge no verdict is claimed. The run
summary is the judge's when there is one, else built from the state, and what
the run spent is read again at the stop.
"""

from __future__ import annotations

import time
from types import SimpleNamespace
from typing import Any

import pytest

from malspark.core.config import Settings
from malspark.core.container import ServiceContainer
from malspark.pipeline.stopped_run import (
    NO_REPORT_STAGE,
    NO_VERDICT_REASON,
    REPORT_STAGE_STOPPED,
    partial_report,
    stopped_run_summary,
    stopped_state,
)
from malspark.reporting.models import MalwareReport
from malspark.reporting.renderers import MarkdownRenderer

NOTE = "Stopped by the job timeout (60 s, core.job_timeout) 61 s into the run, here."


@pytest.fixture
def container() -> ServiceContainer:
    return ServiceContainer(Settings(_env_file=None), mock=True)


def _state(**extra: Any) -> dict[str, Any]:
    return {
        "file_hash": "b" * 64,
        "file_name": "sample.exe",
        "run_started_at": time.time() - 61,
        "reports": {"static": "the static analyst's prose"},
        "isr_reports": {},
        "evidence_ledger": [],
        "discussion_history": [],
        "degradation_reasons": [],
        "stage_results": {},
        **extra,
    }


class TestTheState:
    def test_the_report_node_s_state_wins_over_the_last_step(self) -> None:
        app = SimpleNamespace(built_report={"a": 1}, latest_state={"b": 2})
        assert stopped_state(app) == {"a": 1}

    def test_otherwise_the_last_complete_step(self) -> None:
        app = SimpleNamespace(built_report=None, latest_state={"b": 2})
        assert stopped_state(app) == {"b": 2}

    def test_a_run_stopped_before_its_first_step_has_an_empty_state(self) -> None:
        assert stopped_state(SimpleNamespace()) == {}


class TestThePartialReport:
    def test_before_the_report_stage_the_deterministic_report_says_what_did_not_run(
        self, container: ServiceContainer
    ) -> None:
        dump = partial_report(_state(), container, note=NOTE)
        assert dump is not None
        report = MalwareReport.model_validate(dump)
        assert report.degraded_mode is True
        assert report.degradation_reasons[-1] == NOTE
        assert NO_VERDICT_REASON in report.degradation_reasons
        assert NO_REPORT_STAGE in report.degradation_reasons
        assert report.overall_confidence is None
        assert report.executive_summary == ""
        assert report.key_findings == []
        markdown = MarkdownRenderer().render(report)
        assert "No summary was written: the run was stopped before its report stage" in markdown
        assert NOTE in markdown

    def test_with_no_judge_the_verdict_is_not_assessed_and_no_judge_is_named(
        self, container: ServiceContainer
    ) -> None:
        dump = partial_report(_state(), container, note=NOTE)
        assert dump is not None
        assert dump["verdict_not_assessed"] == "the run was stopped before its verdict stage ran"
        markdown = MarkdownRenderer().render(MalwareReport.model_validate(dump))
        assert (
            "Verdict: not assessed (the run was stopped before its verdict stage ran) "
            "_(Not assessed)_"
        ) in markdown
        assert "**Verdict:** not assessed (the run was stopped" in markdown
        assert "Assessed by the judge" not in markdown
        assert "Suspicious" not in markdown
        # Every sentence about the verdict states that no judge stated one.
        assert (
            "**[NO VERDICT]** No verdict and no confidence were assessed: the run was stopped "
            "before its verdict stage ran, so no judge stated one."
        ) in markdown
        assert "NO CONFIDENCE ASSESSED" not in markdown
        assert "a judge stated the verdict" not in markdown
        assert "so no judge stated a verdict or a STIX bundle" in markdown
        assert "the judge assessed none" not in markdown

    @pytest.mark.parametrize("ends", ["interrupted", "finished"])
    def test_a_run_stopped_inside_its_judge_is_not_said_to_have_stopped_before_it(
        self, container: ServiceContainer, ends: str
    ) -> None:
        container.cancellation.node_started("judge")
        getattr(container.cancellation, f"node_{ends}")("judge")
        dump = partial_report(_state(), container, note=NOTE)
        summary = stopped_run_summary(_state(), container, note=NOTE)
        assert dump is not None
        said = "the run was stopped while its verdict stage was running"
        assert dump["verdict_not_assessed"] == said
        reason = f"verdict not assessed: {said}, so no verdict was reached"
        assert reason in dump["degradation_reasons"]
        assert summary["degradation_reasons"] == [reason, NOTE]
        markdown = MarkdownRenderer().render(MalwareReport.model_validate(dump))
        assert "before its verdict stage" not in markdown

    def test_with_a_judge_the_verdict_is_the_judge_s(self, container: ServiceContainer) -> None:
        dump = partial_report(_state(final_decision="Malware"), container, note=NOTE)
        assert dump is not None
        assert dump["verdict"] == "Malware"
        assert dump["verdict_not_assessed"] is None
        assert "Assessed by the judge" in MarkdownRenderer().render(
            MalwareReport.model_validate(dump)
        )

    def test_the_grounds_the_judge_named_for_it_are_kept(self, container: ServiceContainer) -> None:
        held = {
            "verdict": "Malware",
            "standing": [{"sentence": "It drops a note.", "evidence_ids": ["ev_0001"]}],
        }
        dump = partial_report(
            _state(final_decision="Malware", verdict_grounds=held), container, note=NOTE
        )
        assert dump is not None
        assert dump["verdict_grounds"]["standing"][0]["sentence"] == "It drops a note."
        # Without a verdict there is nothing they are the grounds of.
        unjudged = partial_report(_state(verdict_grounds=held), container, note=NOTE)
        assert unjudged is not None and "verdict_grounds" not in unjudged

    @pytest.mark.parametrize(("published", "confidence"), [("Suspicious", None), ("Benign", 0.8)])
    def test_the_confidence_is_the_judge_s_in_the_verdict_it_stated(
        self, container: ServiceContainer, published: str, confidence: float | None
    ) -> None:
        """One the platform published in place of the judge's Benign carries none."""
        stated = {
            "type": "bundle",
            "objects": [],
            "x_malspark_assessment": {"verdict": "Benign", "confidence": 0.8},
        }
        dump = partial_report(
            _state(final_decision=published, stix_output=stated), container, note=NOTE
        )
        assert dump is not None
        assert (dump["verdict"], dump["overall_confidence"]) == (published, confidence)

    def test_a_report_stopped_in_the_making_keeps_its_written_sections(
        self, container: ServiceContainer
    ) -> None:
        dump = partial_report(_state(), container, note=NOTE)
        in_progress = MalwareReport.model_validate(dump)
        in_progress.degradation_reasons = []
        in_progress.intro_background = "the introduction the composer wrote"
        container.report_in_progress = in_progress
        in_progress.executive_summary = "the narrative's summary"
        in_progress.run_summary = {}
        container.report_in_progress = in_progress
        kept = partial_report(_state(final_decision="Malware"), container, note=NOTE)
        assert kept is not None
        assert kept["intro_background"] == "the introduction the composer wrote"
        assert kept["degradation_reasons"] == [REPORT_STAGE_STOPPED, NOTE]
        # The closing steps that need nothing else ran on a copy; the object the
        # report node was writing is untouched.
        assert "claims_not_discussed" in kept["run_summary"]
        assert "claims_not_discussed" not in (in_progress.run_summary or {})
        markdown = MarkdownRenderer().render(MalwareReport.model_validate(kept))
        assert (
            "the extended STIX export (the stored bundle is the judge's own when the judge "
            "ran, and there is none when it did not)"
        ) in markdown

    def test_a_report_stopped_inside_the_narrative_says_the_run_stopped(
        self, container: ServiceContainer
    ) -> None:
        held = MalwareReport.model_validate(partial_report(_state(), container, note=NOTE))
        held.degradation_reasons = []
        held.verdict_not_assessed = None
        container.report_in_progress = held
        kept = partial_report(_state(final_decision="Malware"), container, note=NOTE)
        markdown = MarkdownRenderer().render(MalwareReport.model_validate(kept))
        assert (
            "No summary was written: the run was stopped before the report's narrative "
            "round answered."
        ) in markdown
        assert "the report model wrote none" not in markdown

    def test_a_returned_report_is_kept_as_it_was(self, container: ServiceContainer) -> None:
        state = _state(malware_report={"verdict": "Benign", "degradation_reasons": ["x"]})
        kept = partial_report(state, container, note=NOTE)
        assert kept == {
            "verdict": "Benign",
            "degradation_reasons": ["x", NOTE],
            "degraded_mode": True,
        }


class TestTheRunSummary:
    def test_with_no_judge_it_is_built_from_the_state_with_what_was_spent(
        self, container: ServiceContainer
    ) -> None:
        container.get_token_ledger().add(
            {"input_tokens": 700, "output_tokens": 70}, agent="static", model="m1"
        )
        summary = stopped_run_summary(_state(), container, note=NOTE)
        assert summary["final_decision"] == "Unknown"
        assert summary["file_hash"] == "b" * 64
        assert summary["tokens"]["input_tokens"] == 700
        assert summary["degraded_mode"] is True
        assert summary["degradation_reasons"] == [NO_VERDICT_REASON, NOTE]
        assert summary["elapsed_seconds"] >= 60
        # Every stage of the profile is a row; the ones that did not report say so.
        assert summary["stages"]
        assert all(row["reason"] == "stage did not report" for row in summary["stages"])

    def test_the_judge_s_summary_is_kept_and_its_spend_read_again(
        self, container: ServiceContainer
    ) -> None:
        judge_summary = {
            "final_decision": "Malware",
            "degraded_mode": False,
            "degradation_reasons": ["an earlier reason"],
            "tokens": {"llm_calls": 1},
        }
        ledger = container.get_token_ledger()
        ledger.add({"input_tokens": 10, "output_tokens": 1}, agent="judge", model="m1")
        ledger.add({"input_tokens": 20, "output_tokens": 2}, agent="reporter", model="m1")
        summary = stopped_run_summary(
            _state(final_decision="Malware", run_summary=judge_summary), container, note=NOTE
        )
        assert summary["final_decision"] == "Malware"
        assert summary["tokens"]["llm_calls"] == 2
        assert summary["degradation_reasons"] == ["an earlier reason", NOTE]
        assert judge_summary["degradation_reasons"] == ["an earlier reason"]
