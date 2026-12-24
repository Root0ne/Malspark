"""The verdict and the report calls are made in order, on the money that is left for them.

A planned call that does not fit above the reserve of the ones after it is made
on what is left all the same; one that is refused is planned no more, so
nothing stays kept for it. The ceiling holds throughout, and a ceiling met
while only the verdict and the report were left to write is said to have been
met there.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.analysis.run_summary import spend_lines
from malspark.core.spend import SpendCeilingStop, SpendMeter
from malspark.llm.context_window import CHARS_PER_TOKEN

# 10 USD a million output tokens: 10,000 tokens are 0.10 USD.
OUTPUT_ONLY = {"m": {"input_usd_per_mtok": 0.0, "output_usd_per_mtok": 10.0}}
WITH_INPUT = {"m": {"input_usd_per_mtok": 1.0, "output_usd_per_mtok": 10.0}}

# The usage records of a finished job (``token_ledger.call_record``).
RECORDS = [
    {"model": "m", "call": "report section", "reported": True, "output_tokens": 5_000},
    {"model": "m", "call": "failed attempt", "reported": True, "output_tokens": 90_000},
    {"model": "m", "call": "verdict", "reported": False},
]


def _meter(ceiling: float, prices: dict[str, Any] = OUTPUT_ONLY, **plan: int) -> SpendMeter:
    """A meter whose job spent 0.10 USD on one single-shot answer of 10,000 tokens."""
    meter = SpendMeter(ceiling, prices, table={})
    meter.settle({"input_tokens": 0, "output_tokens": 10_000}, "m")
    meter.plan_tail({kind: ("m", calls, 0, 10_000) for kind, calls in plan.items()})
    return meter


def _admit(meter: SpendMeter, kind: str, prompt: int = 0, cap: int = 10_000) -> int | None:
    return meter.admit(kind=kind, model="m", prompt_chars=prompt * CHARS_PER_TOKEN, cap_tokens=cap)


def _settle(meter: SpendMeter, tokens: int, call: str = "report section") -> None:
    meter.settle({"input_tokens": 0, "output_tokens": tokens}, "m", call)


class TestAPlannedCallIsMadeWhereWhatIsLeftPaysForIt:
    def test_the_verdict_and_both_reports_are_made_though_their_retries_do_not_fit(self) -> None:
        # 0.40 USD left; the three calls and a retry of each would be 0.60.
        meter = _meter(0.50, verdict=1, report=2)

        assert _admit(meter, "verdict") is None
        _settle(meter, 10_000, "verdict")
        for _ in range(2):
            assert _admit(meter, "report") is None
            _settle(meter, 10_000)

        assert meter.spent() == pytest.approx(0.40)
        assert "refused_calls" not in meter.snapshot()

    def test_a_long_answer_is_held_to_its_even_share_of_what_is_left(self) -> None:
        # 0.25 USD left for two reports, each with a cap of 100,000 tokens.
        meter = _meter(0.35, report=2)

        first = _admit(meter, "report", cap=100_000)
        assert first is not None and abs(first - 12_500) <= 1
        assert "its share of the 0.2500 USD" in meter.snapshot()["held_calls"][-1]
        _settle(meter, 11_000)
        second = _admit(meter, "report", cap=100_000)
        assert second is not None and abs(second - 14_000) <= 1

    def test_a_report_the_money_left_does_not_pay_for_is_refused_with_what_it_needs(self) -> None:
        meter = _meter(0.15, report=1)

        with pytest.raises(SpendCeilingStop) as stopped:
            _admit(meter, "report")

        assert stopped.value.needs_usd == pytest.approx(0.10)

    @pytest.mark.parametrize("ceiling", [0.15, 0.25, 0.42, 0.61, 0.95, 1.40])
    def test_calls_that_use_all_they_are_given_never_pass_the_ceiling(self, ceiling: float) -> None:
        meter = _meter(ceiling, WITH_INPUT, verdict=1, report=6)

        for kind, call in [("verdict", "verdict"), *[("report", "report section")] * 6]:
            try:
                held = _admit(meter, kind, prompt=5_000, cap=30_000)
            except SpendCeilingStop:
                continue
            answered = 30_000 if held is None else held
            meter.settle({"input_tokens": 5_000, "output_tokens": answered}, "m", call)

        assert meter.spent() <= ceiling + 1e-9


class TestARefusedPlannedCallIsPlannedNoMore:
    def test_the_sections_after_it_are_made(self) -> None:
        # The first section's prompt alone would cost 1 USD; 0.30 USD is left.
        meter = _meter(0.40, WITH_INPUT, report=3)

        with pytest.raises(SpendCeilingStop):
            _admit(meter, "report", prompt=1_000_000)

        (row,) = meter.snapshot()["reserve"]
        assert row["calls"] == 2
        assert not meter.exhausted(), "two sections are still to be asked for"
        for _ in range(2):
            assert _admit(meter, "report") is None
            _settle(meter, 10_000)

    def test_the_last_one_refused_exhausts_the_spend(self) -> None:
        meter = _meter(0.15, report=1)

        with pytest.raises(SpendCeilingStop):
            _admit(meter, "report")

        assert meter.exhausted()


class TestWhereTheCeilingWasMet:
    def test_met_by_the_last_section_it_ended_no_tool_phase(self) -> None:
        meter = _meter(0.20, report=1)
        _admit(meter, "report")
        _settle(meter, 10_000)

        said = meter.reason()

        assert "was reached" in said and "after every tool phase had ended" in said
        assert "still running" not in said
        block = meter.snapshot()
        assert block["exhausted_stage"] == "verdict and report"
        assert "tool phases" not in spend_lines(block)[0]

    def test_met_by_a_tool_loop_it_ended_the_tool_phases(self) -> None:
        meter = _meter(1.00, report=1)
        _admit(meter, "loop turn")
        _settle(meter, 90_000, "tool loop turn")

        assert "The tool phases still running ended there" in meter.reason()
        block = meter.snapshot()
        assert "exhausted_stage" not in block
        assert "the tool phases still running ended there" in spend_lines(block)[0]


def test_every_way_a_charge_was_estimated_is_said_once() -> None:
    meter = SpendMeter(5.0, OUTPUT_ONLY, table={})
    for source in ("the stream ended early", "the attempt failed", "the attempt failed"):
        meter.settle(None, "m", estimated={"output_tokens": 1_000, "source": source})

    block = meter.snapshot()

    assert block["estimated_source"] == "the stream ended early; the attempt failed"
    (line,) = [said for said in spend_lines(block) if "is estimated for 3 call(s)" in said]
    assert line.endswith("(the stream ended early; the attempt failed)")


class TestAMeterThatContinuesAFinishedJob:
    def test_what_the_job_spent_counts_from_the_first_call_on(self) -> None:
        meter = SpendMeter(1.0, OUTPUT_ONLY, table={})
        meter.start_from(0.90, RECORDS)

        assert meter.spent() == pytest.approx(0.90)
        held = _admit(meter, "report", cap=100_000)
        assert held is not None and abs(held - 10_000) <= 1

    def test_a_question_the_rest_does_not_pay_for_is_refused_with_what_it_needs(self) -> None:
        meter = SpendMeter(1.0, OUTPUT_ONLY, table={})
        meter.start_from(0.96, RECORDS)

        with pytest.raises(SpendCeilingStop):
            _admit(meter, "report", cap=100_000)

        refused = meter.last_refusal()
        assert refused is not None and refused[1] == pytest.approx(0.05)

    def test_a_job_that_spent_its_ceiling_is_asked_nothing_more(self) -> None:
        meter = SpendMeter(1.0, OUTPUT_ONLY, table={})
        meter.start_from(1.0, RECORDS)

        with pytest.raises(SpendCeilingStop):
            _admit(meter, "report")
