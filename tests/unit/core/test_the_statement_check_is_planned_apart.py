"""The statement check's calls are planned apart from the report's, and only where it is on.

They take nothing kept for the report's own calls, the agreement question asked after them
included, and what was planned for them and not asked is kept from nobody.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any

import pytest
from langchain_core.language_models.fake_chat_models import FakeMessagesListChatModel
from langchain_core.messages import AIMessage, HumanMessage

from malspark.core.config import Settings
from malspark.core.container import ServiceContainer
from malspark.core.spend import SpendCeilingStop, SpendMeter, spend_plan_ended
from malspark.llm.context_window import tokens_for_chars
from malspark.reporting.composer import COMPOSED_SECTIONS
from malspark.reporting.narrative_agent import NarrativeAgent
from malspark.reporting.section_agreement import AGREEMENT_CALL
from malspark.reporting.statement_questions import REQUEST_CHARS
from malspark.reporting.statement_round import QUESTION_CALL, READING_CALL

# 10 USD a million output tokens: 10,000 tokens are 0.10 USD.
PRICES = {"m": {"input_usd_per_mtok": 0.0, "output_usd_per_mtok": 10.0}}


def _meter(ceiling: float, **plan: int) -> SpendMeter:
    """A meter whose job spent 0.10 USD on one single-shot answer of 10,000 tokens."""
    meter = SpendMeter(ceiling, PRICES, table={})
    meter.settle({"input_tokens": 0, "output_tokens": 10_000}, "m")
    meter.plan_tail({kind: ("m", calls, 0, 10_000) for kind, calls in plan.items()})
    return meter


def _admit(meter: SpendMeter, kind: str, cap: int = 10_000) -> int | None:
    return meter.admit(kind=kind, model="m", prompt_chars=0, cap_tokens=cap)


def _planned(mode: str, composer: bool = True) -> dict[str, Any]:
    settings = Settings(_env_file=None)
    settings.reporting.composer_enabled = composer
    settings.reporting.statement_check = mode  # type: ignore[assignment]
    meter = SpendMeter(5.0, PRICES, table={})
    ServiceContainer(settings, mock=False)._plan_the_verdict_and_report(meter)
    return meter._tail


def test_the_check_is_planned_only_where_it_is_on() -> None:
    off, question, reading = _planned("off"), _planned("question"), _planned("reading")

    assert set(off) == {"verdict", "report"}
    assert off["report"][1] == len(COMPOSED_SECTIONS) + 2
    assert {kind: question[kind] for kind in off} == off
    assert {kind: reading[kind] for kind in off} == off
    assert question["statement"][1] == len(COMPOSED_SECTIONS)
    assert reading["statement"][1] == 2 * len(COMPOSED_SECTIONS)
    assert 0 < question["statement"][2] <= tokens_for_chars(REQUEST_CHARS)
    assert set(_planned("reading", composer=False)) == {"verdict", "report"}


@pytest.mark.parametrize("cap", [10_000, 100_000])
def test_a_report_call_is_held_as_if_no_check_were_planned(cap: int) -> None:
    apart, alone = _meter(0.45, report=2, statement=9), _meter(0.45, report=2)

    assert _admit(apart, "report", cap) == _admit(alone, "report", cap)
    assert apart._tail["report"] == alone._tail["report"]


def test_the_tools_leave_room_for_the_check() -> None:
    with pytest.raises(SpendCeilingStop):
        _admit(_meter(0.75, report=1, statement=2), "revision")
    assert _admit(_meter(0.75, report=1), "revision") is None


def test_the_agreement_question_is_paid_for_after_any_number_of_checks() -> None:
    # 0.60 USD left, 0.20 of it for the agreement question and its retry.
    meter = _meter(0.705, report=1, statement=2)
    asked = 0
    with pytest.raises(SpendCeilingStop):
        for _ in range(9):
            _admit(meter, "statement")
            meter.settle({"input_tokens": 0, "output_tokens": 10_000}, "m", QUESTION_CALL)
            asked += 1

    assert asked == 4
    assert meter._tail["report"][1] == 1
    assert not meter.exhausted()
    assert _admit(meter, "report") is None


def test_what_the_check_did_not_ask_is_kept_from_nobody() -> None:
    meter = _meter(0.75, report=1, statement=9)

    spend_plan_ended(SimpleNamespace(spend=meter), "statement")

    assert _admit(meter, "revision") is None
    spend_plan_ended(None, "statement")


@pytest.mark.parametrize(
    ("call", "left"),
    [(READING_CALL, (1, 1)), (QUESTION_CALL, (1, 1)), (AGREEMENT_CALL, (0, 2))],
)
def test_the_reporter_s_call_is_taken_from_its_own_plan(call: str, left: tuple[int, int]) -> None:
    from malspark.core.token_ledger import TokenLedger

    ledger = TokenLedger()
    ledger.spend = _meter(9.0, report=1, statement=2)
    reporter = NarrativeAgent(
        llm=FakeMessagesListChatModel(responses=[AIMessage(content="{}")]),
        token_ledger=ledger,
        model_label="m",
        output_cap=1_000,
    )

    turns = [HumanMessage(content="a question")]
    asyncio.run(reporter.ask(turns, call=call, what="a question's"))

    assert (ledger.spend._tail["report"][1], ledger.spend._tail["statement"][1]) == left
