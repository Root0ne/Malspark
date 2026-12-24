"""An error nobody expected in one analyst, or in one grounding step, costs that part alone."""

from __future__ import annotations

import asyncio
import concurrent.futures
import logging
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest

from malspark.agents.judge_agent import JudgeVerdict
from malspark.agents.run_evidence_corpus import CorpusState
from malspark.core import cancellation
from malspark.core.exceptions import ConfigurationError, DataLoadError
from malspark.core.spend import SpendCeilingStop
from malspark.pipeline import nodes
from malspark.pipeline.events import FAILURE_REASON_CHARS, masked_failure
from malspark.pipeline.nodes import _grounding_evidence, make_judge_node, make_stage_agent_node
from malspark.pipeline.sandbox_status import (
    SYNTHETIC_KEY,
    says_no_sandbox,
    unread_addresses_reason,
)
from malspark.pipeline.validation import partial_grounding_reason
from malspark.reporting.renderers.markdown import _sandbox_reason
from malspark.schemas.evidence import EvidenceCounter
from malspark.schemas.sandbox_report import TRIAGE_UNREAD_URLS_CHANNEL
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

    def test_an_error_raised_over_a_spend_stop_is_not_answered(self) -> None:
        error = KeyError("odd")
        error.__context__ = SpendCeilingStop("the job's spend ceiling is reached")
        update = _crashed(error)
        assert update["reports"]["static"] == ""
        (record,) = update["stage_results"].values()
        assert record["agent_reasons"]["static"] == (
            "not answered: the job's spend ceiling is reached"
        )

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


class TestWhyThereIsNoSandbox:
    """Only a reason that says so is printed as why; one that mentions the sandbox is not."""

    def _why(self, reasons: list[str], agent_reason: str = "") -> str:
        stages = [{"agent_reasons": {"static": agent_reason}}]
        report: Any = SimpleNamespace(run_summary={"stages": stages}, degradation_reasons=reasons)
        return _sandbox_reason(report)

    def test_a_reason_about_something_else_is_passed_over(self) -> None:
        channels = {TRIAGE_UNREAD_URLS_CHANNEL: [{"url": "odd"}]}
        unread = unread_addresses_reason({"channels": channels})
        partial = partial_grounding_reason(
            CorpusState(
                complete=False,
                why=nodes.CORPUS_NOT_READ.format(what="the sandbox report's values", error="E"),
            )
        )
        returned = "further detonation d2 asked for by static returned no sandbox report"
        others = [unread or "", partial, returned]
        assert all("sandbox" in reason for reason in others)
        crashed = "static crashed (KeyError: 'no sandbox')"
        assert self._why(others, crashed) == ""
        assert self._why([*others, "no sandbox configured"], crashed) == "no sandbox configured"

    def test_every_sentence_that_says_so_is_read(self) -> None:
        for said in (
            nodes.sandbox_degradation_reason(None),
            nodes.sandbox_degradation_reason(None, "HTTP 503"),
            nodes.sandbox_degradation_reason({SYNTHETIC_KEY: True}),
            nodes.skipped_analysts_reason(nodes.NO_SANDBOX_DATA_REASON, ["dynamic"]),
        ):
            assert said is not None and says_no_sandbox(said)
        assert self._why([], nodes.SYNTHETIC_SANDBOX_REASON) == nodes.SYNTHETIC_SANDBOX_REASON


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
