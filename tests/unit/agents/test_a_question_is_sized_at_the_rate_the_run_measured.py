"""A question's room is worked out at the characters a token the run's own calls held.

The room was the window at the budget's three characters a token, while code and tool
answers hold about two: a question packed up to its room was larger than the window, and
the provider refused it. A stand-in run whose calls held 2.1 characters a token sends each
question of the judge through a small window here, and none is larger than it.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from malspark.agents.base_agent import BaseAnalyst, BudgetMeter
from malspark.agents.judge_agent import JudgeAgent
from malspark.core.input_meter import InputMeter
from malspark.llm.context_window import PROBED, ContextBudget, WindowFact, room_chars_per_token
from malspark.reporting.composer import ReportComposer
from malspark.reporting.verdict_grounds import GROUNDS_SYSTEM
from malspark.schemas.isr_models import AgentISR, ClaimEvidence
from malspark.schemas.stix_models import Bundle

HELD = 2.1
WINDOW, CAP = 40_000, 4_000
# Longer than the window at any rate; each line its own, as a listing's are.
LONG = "\n".join(f"0x{n:06x} mov eax, [ebp+{n}]" for n in range(8_000))
SHORT = "\n".join(LONG.splitlines()[:900])


def _meter(*rows: tuple[str, int, int | None]) -> InputMeter:
    meter = InputMeter()
    for agent, chars, tokens in rows:
        row = meter.request(agent, {"task": chars}, stage="analysis", kind="call")
        meter.answered(row, None if tokens is None else {"input_tokens": tokens})
    return meter


MEASURED = _meter(("static", 21_000, 10_000))


class _Llm:
    def __init__(self) -> None:
        self.sent: list[int] = []
        self.texts: list[str] = []

    async def ainvoke(self, messages: Any, **_: Any) -> Any:
        texts = [str(getattr(m, "content", None) or m[1]) for m in messages]
        self.sent.append(sum(map(len, texts)))
        self.texts.append("\n".join(texts))
        return MagicMock(content="CONTRADICTIONS: NONE\nagreement_confidence: 0.9")


def _judge(meter: Any = MEASURED, window: int = WINDOW) -> tuple[JudgeAgent, _Llm]:
    llm = _Llm()
    judge = JudgeAgent(llm=llm)  # type: ignore[arg-type]
    budget = ContextBudget(WindowFact(window, PROBED, "a stand-in"))
    judge._container = SimpleNamespace(
        input_meter=meter, get_context_budget=lambda: budget, get_server_registry=lambda: None
    )
    judge._output_cap = lambda: SimpleNamespace(tokens=CAP)  # type: ignore[method-assign,return-value]
    judge._reading_model = lambda *_: (None, None)  # type: ignore[method-assign]
    judge._supports_structured_output = lambda: False  # type: ignore[method-assign]
    return judge, llm


def _isrs() -> dict[str, AgentISR]:
    claim = ClaimEvidence(
        claim="The sample builds its server names from the date",
        evidence_ref="[ev_0012]",
        confidence=0.6,
        technique_id="T1568.002",
    )
    return {"static": AgentISR(agent_id="static", domain="static", claims=[claim])}


def _mediation(judge: JudgeAgent, text: str) -> None:
    asyncio.run(
        judge.mediate(reports={"static": text}, history=[], isr_reports={}, reputation_asked=True)
    )


def _verdict(judge: JudgeAgent, text: str) -> None:
    asyncio.run(
        judge.give_verdict(
            reports={"static": text},
            history=[],
            isr_reports={},
            evidence_summary="",
            sandbox_report=None,
        )
    )


def _techniques(judge: JudgeAgent, text: str) -> None:
    bundle = Bundle.model_validate({"objects": []})
    asyncio.run(
        judge.decide_techniques(
            bundle, _isrs(), reports={"static": "A report."}, evidence_texts={"ev_0012": text}
        )
    )


def _grounds(judge: JudgeAgent, text: str) -> None:
    bundle = Bundle.model_validate({"objects": []})
    question, _part, _facts = judge.grounds_question(bundle, "Malicious", reports={"static": text})
    turns = [("system", GROUNDS_SYSTEM), ("human", question)]
    asyncio.run(judge.llm.ainvoke(turns))


QUESTIONS = pytest.mark.parametrize("ask", [_mediation, _verdict, _techniques, _grounds])


class TestNoQuestionIsLargerThanTheWindow:
    @QUESTIONS
    def test_a_question_packed_to_its_room_fits_beside_its_answer(self, ask: Any) -> None:
        judge, llm = _judge()

        ask(judge, LONG)

        assert llm.sent[0] / HELD + CAP <= WINDOW
        assert llm.sent[0] > 0.6 * (WINDOW - CAP) * HELD, "the room is used"

    @QUESTIONS
    def test_a_question_the_room_holds_is_the_one_it_was(self, ask: Any) -> None:
        (judge, now), (before, then) = _judge(), _judge()
        ask(judge, SHORT)
        with patch.object(BudgetMeter, "_room_rate", lambda _self, most=3, **_: float(most)):
            ask(before, SHORT)

        assert now.texts == then.texts and SHORT in now.texts[0]

    def test_the_answer_left_in_the_window_is_counted_at_the_same_rate(self) -> None:
        judge, _llm = _judge()
        turns = [SimpleNamespace(content="x" * 63_000)]

        left = judge._output_left(turns)

        assert left is not None and 0 < left <= WINDOW - 63_000 / HELD

    def test_an_analyst_s_question_after_its_loop(self) -> None:
        analyst = SimpleNamespace(name="static", _container=_judge()[0]._container)
        analyst._context_budget = lambda: BaseAnalyst._context_budget(analyst)  # type: ignore[arg-type]

        def fits(chars: int) -> bool:
            turns = [SimpleNamespace(content="x" * chars)]
            return BaseAnalyst._fits_the_window(analyst, turns, CAP)  # type: ignore[arg-type]

        room = BaseAnalyst._window_room_chars(analyst, CAP)  # type: ignore[arg-type]
        assert room is not None and room / HELD + CAP <= WINDOW
        assert fits(int(room)) and not fits(int((WINDOW - CAP) * HELD) + 1)

    def test_a_section_of_the_report(self) -> None:
        composer = ReportComposer(
            llm=None,  # type: ignore[arg-type]
            per_section_timeout=5,
            window_tokens=WINDOW,
            output_cap=CAP,
            input_meter=MEASURED,
        )

        room = composer._room_chars()

        assert room is not None and room / HELD + CAP <= WINDOW


class TestWhetherAQuestionIsSentIsNotDecidedByTheCautiousRate:
    """A question not sent is lost for certain; one the provider refuses loses no more."""

    @pytest.mark.parametrize(
        ("meter", "held"),
        [(InputMeter(), WINDOW - 80_000 // 3 - 1), (_meter(("judge", 10_000, 10_000)), 0)],
    )
    def test_a_second_call_of_the_judge(self, meter: InputMeter, held: int) -> None:
        """Its answer is held to what a measured rate leaves, and to nothing less unmeasured."""
        judge, _llm = _judge(meter)
        turns = [SimpleNamespace(content="x" * 80_000)]

        assert judge._output_left(turns, whether=True) == WINDOW - 80_000 // 3 - 1
        assert judge._output_left(turns) == held

    def test_the_grounds_question_reaches_the_model(self) -> None:
        judge, llm = _judge(InputMeter())
        turns = [SimpleNamespace(content="x" * 80_000)]

        asyncio.run(
            judge.answer_after_the_verdict(turns, ledger=None, call="grounds", what="The grounds")
        )

        assert llm.sent == [80_000]

    def test_an_analyst_s_question_where_no_count_was_reported(self) -> None:
        analyst = SimpleNamespace(name="static", _container=_judge(InputMeter())[0]._container)
        analyst._context_budget = lambda: BaseAnalyst._context_budget(analyst)  # type: ignore[arg-type]
        turns = [SimpleNamespace(content="x" * 100_000)]

        assert BaseAnalyst._fits_the_window(analyst, turns, CAP)  # type: ignore[arg-type]


def test_the_mediation_keeps_its_first_answer_free_at_the_same_rate() -> None:
    (measured, _), (outside, _) = _judge(), _judge(None)
    for judge in (measured, outside):
        judge._built_cap_tokens = lambda: CAP  # type: ignore[method-assign,return-value]

    kept = outside._mediation_entries_reserve() - measured._mediation_entries_reserve()

    assert kept == pytest.approx(CAP * (3 - 0.9 * HELD), abs=1)


class TestTheRate:
    def test_the_agent_s_own_calls_come_before_the_run_s(self) -> None:
        meter = _meter(("judge", 20_000, 10_000), ("static", 28_000, 10_000))

        assert room_chars_per_token(meter, "judge") == pytest.approx(1.8)
        assert room_chars_per_token(meter, "network") == pytest.approx(2.16)

    def test_before_a_call_is_counted_it_is_cautious(self) -> None:
        assert room_chars_per_token(InputMeter(), "judge") == 2.0
        assert room_chars_per_token(_meter(("judge", 9_000, None)), "judge") == 2.0

    @pytest.mark.parametrize("most", [1, 3, 4])
    def test_it_is_never_above_the_budget_s_own(self, most: int) -> None:
        prose = _meter(("judge", 50_000, 10_000))

        assert room_chars_per_token(prose, "judge", most) == most
        assert room_chars_per_token(InputMeter(), "judge", most) <= most

    def test_outside_a_job_the_budget_s_own_stands(self) -> None:
        assert room_chars_per_token(None, "judge", 4) == 4.0

    def test_a_count_out_of_all_measure_leaves_a_room(self) -> None:
        assert room_chars_per_token(_meter(("judge", 100, 10_000)), "judge") == 1.0
