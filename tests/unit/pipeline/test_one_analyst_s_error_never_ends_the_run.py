"""An error nobody expected in one analyst, or in one grounding step, costs that part alone."""

from __future__ import annotations

import asyncio
import concurrent.futures
import logging
from typing import Any
from unittest.mock import AsyncMock

import pytest

from malspark.agents.judge_agent import JudgeVerdict
from malspark.agents.run_evidence_corpus import CorpusState
from malspark.core import cancellation
from malspark.core.exceptions import ConfigurationError, DataLoadError
from malspark.pipeline import nodes
from malspark.pipeline.events import FAILURE_REASON_CHARS, masked_failure
from malspark.pipeline.nodes import _grounding_evidence, make_judge_node, make_stage_agent_node
from malspark.reporting.renderers.markdown import _sandbox_reason
from malspark.schemas.evidence import EvidenceCounter
from malspark.schemas.stix_models import Bundle
from tests.stages import ANALYSIS_STAGE
from tests.unit.pipeline.test_degraded_mode_at_the_judge_node import _Container, _state
from tests.unit.pipeline.test_evidence_ledger_channel import _analysis_state, _Analyst, _Chunk
from tests.unit.pipeline.test_evidence_ledger_channel import _container as _analyst_container

SECRET = "sk-" + "L" * 32
LOUD = f"no value at https://user:{SECRET}@llm.internal/v1 in /home/operator/data/input.json"


def _crashed(error: BaseException) -> dict[str, Any]:
    container = _analyst_container(
        {"static": _Analyst("static", EvidenceCounter())}, {"static": [_Chunk("PE32.")]}
    )

    def _boom(_name: str) -> Any:
        raise error

    container.get_agent = _boom  # type: ignore[method-assign]
    return make_stage_agent_node(ANALYSIS_STAGE, "static", container)(_analysis_state())


class TestTheAnalystNode:
    @pytest.mark.parametrize(
        "error",
        [
            DataLoadError(LOUD),
            ConfigurationError(LOUD),
            KeyError(LOUD),
            TypeError(LOUD),
            AttributeError(LOUD),
            OSError(LOUD),
            ValueError(LOUD),
            concurrent.futures.CancelledError(),
        ],
        ids=lambda e: type(e).__name__,
    )
    def test_any_error_is_recorded_as_a_crashed_analyst(
        self, error: Exception, caplog: pytest.LogCaptureFixture
    ) -> None:
        with caplog.at_level(logging.ERROR):
            update = _crashed(error)
        name = type(error).__name__
        assert update["reports"]["static"].startswith("[ERROR] static crashed")
        assert name in update["reports"]["static"]
        assert update["isr_reports"]["static"].claims == []
        (record,) = update["stage_results"].values()
        said = record["agent_reasons"]["static"]
        assert record["ran"] is True and said.startswith("static crashed (") and name in said
        assert SECRET not in said and "/home/operator" not in said
        assert any(r.exc_info for r in caplog.records), "the traceback is in the log"

    @pytest.mark.parametrize(
        "error", [cancellation.JobCancelled("stop"), KeyboardInterrupt(), asyncio.CancelledError()]
    )
    def test_a_cancellation_still_ends_it(self, error: BaseException) -> None:
        with pytest.raises(type(error)):
            _crashed(error)

    def test_a_call_cancelled_with_its_job_ends_it(self, monkeypatch: pytest.MonkeyPatch) -> None:
        job = cancellation.Cancellation()
        job.cancel("the operator stopped it")
        monkeypatch.setattr(nodes, "current_job", lambda: job)
        with pytest.raises(cancellation.JobCancelled):
            _crashed(concurrent.futures.CancelledError())


class TestTheMaskedReason:
    def test_it_is_the_class_and_the_words_masked_on_one_bounded_line(self) -> None:
        said = masked_failure(ValueError(LOUD))
        assert said.startswith("ValueError: no value at")
        assert SECRET not in said and "/home/operator" not in said
        long = masked_failure(ValueError("word\x1b\n" * 400))
        assert "\n" not in long and "\x1b" not in long
        assert len(long) < FAILURE_REASON_CHARS + 60

    def test_a_failure_with_no_words_is_its_class(self) -> None:
        assert masked_failure(ValueError()) == "ValueError"

    def test_a_crash_that_names_the_sandbox_is_not_why_there_is_none(self) -> None:
        from types import SimpleNamespace

        stages = [{"agent_reasons": {"static": "static crashed (KeyError: 'sandbox')"}}]
        report: Any = SimpleNamespace(
            run_summary={"stages": stages}, degradation_reasons=["no sandbox configured"]
        )
        assert _sandbox_reason(report) == "no sandbox configured"


class TestTheGroundingEvidence:
    def _judge(self) -> dict[str, Any]:
        container = _Container(EvidenceCounter())
        verdict = JudgeVerdict(bundle=Bundle(objects=[]), violations=[], retries=0, fed_back={})
        self.give_verdict = AsyncMock(return_value=verdict)
        container.get_judge_agent(role="judge").give_verdict = self.give_verdict
        return asyncio.run(make_judge_node(container)(_state([])))

    def test_answers_that_cannot_be_read_leave_the_verdict_and_are_said(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _boom(*_a: Any) -> Any:
            raise KeyError("odd")

        monkeypatch.setattr(nodes, "_what_the_run_saw", _boom)
        update = self._judge()
        assert self.give_verdict.await_args is not None
        assert self.give_verdict.await_args.kwargs["searched"] == []
        assert self.give_verdict.await_args.kwargs["corpus_state"].partial
        assert not any("judge failed" in r for r in update["degradation_reasons"])
        assert any(
            "the run's tool answers were not read for grounding (KeyError)" in reason
            for reason in update["degradation_reasons"]
        )
        assert update["degraded_mode"] is True

    def test_a_token_step_that_fails_keeps_the_answers_and_makes_an_absence_a_note(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from malspark.agents import judge_postprocess

        def _boom(**_k: Any) -> Any:
            raise TypeError("odd")

        monkeypatch.setattr(judge_postprocess, "build_evidence_corpus", _boom)
        monkeypatch.setattr(
            nodes, "_what_the_run_saw", lambda *_a: (["an answer"], CorpusState(complete=True))
        )
        seen, state, tokens = _grounding_evidence(None, [], {})
        assert seen == ["an answer"] and tokens == set()
        assert state.partial
        assert state.why == "the sandbox report's values were not read for grounding (TypeError)"
