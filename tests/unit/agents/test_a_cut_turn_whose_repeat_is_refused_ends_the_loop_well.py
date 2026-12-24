"""A tool loop whose cut turn the spend ceiling does not repeat is written up, not lost.

A turn the ceiling does not admit ends the tool phase, and the agent writes its
answer from what it gathered. A turn that was admitted, was cut by the
provider and does not fit a second time is the same end. A connection that
fails where the ceiling refused nothing fails the loop as it always did.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

import openai
import pytest
from langchain_core.outputs import ChatResult

from malspark.agents.judge_agent import judge_output_cap
from malspark.core.config import Settings
from malspark.core.exceptions import AnalystError
from malspark.core.spend import SpendMeter
from malspark.core.token_ledger import TokenLedger
from malspark.llm import transient
from malspark.llm.generation_rate import model_name_of
from malspark.llm.transient import attach_retry_recorder, with_transient_retries
from tests.unit.agents.test_a_loop_has_no_default_limit import _analyst, _records, _run
from tests.unit.agents.test_a_loop_turn_is_held_by_the_spend import _Binding
from tests.unit.agents.test_the_judge_s_mediation_turns_are_held import _Judge
from tests.unit.agents.test_the_judge_s_mediation_turns_are_held import _run as _mediate
from tests.unit.llm.test_a_repeated_request_is_admitted_again import _cut


@pytest.fixture(autouse=True)
def _no_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(transient, "_wait_for", lambda *_a, **_k: 0.0)


def _metered(model: Any, ceiling: float | None, measured: int, agent: str) -> TokenLedger:
    """10 USD a million output tokens, input free; no ceiling for ``None``."""
    meter = None
    if ceiling is not None:
        name = model_name_of(model)
        meter = SpendMeter(
            ceiling, {name: {"input_usd_per_mtok": 0.0, "output_usd_per_mtok": 10.0}}, table={}
        )
        meter.settle({"input_tokens": 0, "output_tokens": measured}, name)
    ledger = TokenLedger(spend=meter)
    attach_retry_recorder(model, ledger, agent)
    return ledger


def _left(meter: SpendMeter) -> int:
    """The output tokens what is left pays for."""
    return int((float(meter.ceiling_usd or 0.0) - meter.spent()) * 1e5)


class _CutAfterALookup(_Binding):
    """Looks one thing up; the next turn is cut where 1,200 tokens are left."""

    meter: Any = None
    cut: list[int] = []

    def _generate(self, messages: Any, *args: Any, **kwargs: Any) -> ChatResult:
        if getattr(messages[-1], "type", "") == "tool":
            self.cut.append(1)
            raise _cut(100 if self.meter is None else _left(self.meter) - 1_200)
        return super()._generate(messages, *args, **kwargs)


class TestAnAnalyst:
    def test_writes_up_what_it_gathered(self) -> None:
        model = with_transient_retries(_CutAfterALookup)(calls=2, seen=[], caps=[], cut=[])
        ledger = _metered(model, 0.06, 1_000, "static")
        model.meter = ledger.spend
        agent = _analyst(model, ledger)

        answer = _run(agent)

        assert "it reads its own strings" in answer
        assert model.cut == [1], "the cut turn was not repeated"
        assert ledger.spend is not None and ledger.spend.spent() <= 0.06
        (record,) = _records(agent)
        assert record["cap"] == "spend"

    def test_loses_a_connection_no_ceiling_refused_as_before(self) -> None:
        model = with_transient_retries(_CutAfterALookup)(calls=2, seen=[], caps=[], cut=[])
        agent = _analyst(model, _metered(model, None, 0, "static"))

        with pytest.raises((AnalystError, openai.APIConnectionError)):
            _run(agent)

        assert model.cut == [1, 1, 1]


class _CutJudge(_Judge):
    """Looks one technique up; the next turn is cut where 700 tokens are left."""

    meter: Any = None
    cut: list[int] = []

    def _generate(self, messages: Any, *args: Any, **kwargs: Any) -> ChatResult:
        if getattr(messages[-1], "type", "") == "tool":
            self.cut.append(1)
            raise _cut(_left(self.meter) - 700)
        return super()._generate(messages, *args, **kwargs)


def test_the_judge_writes_its_reasoning_from_what_it_gathered() -> None:
    model = with_transient_retries(_CutJudge)(caps=[], cut=[])
    cfg = Settings(_env_file=None)
    with patch("malspark.agents.judge_agent.get_settings", lambda: cfg):
        cap = int(judge_output_cap().tokens)
    ceiling = cap * 10.0 / 1e6 / 2
    ledger = _metered(model, ceiling, 500, "judge")
    model.meter = ledger.spend

    judge, answer = _mediate(model, ledger)

    assert "agreement" in answer
    assert model.cut == [1]
    assert ledger.spend is not None and ledger.spend.spent() <= ceiling
    assert [row["cap"] for row in judge.drain_budget_records()] == ["spend"]
