"""With the switch on, a section past its model's price step is given a selection below it.

Off, which is the default, no request changes; on, neither does the request of a section that
stays below the step, nor any request to a model without a step or a price.
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest

from malspark.core.config import ReportingConfig
from malspark.core.input_meter import InputMeter
from malspark.core.spend import Price, SpendMeter, price_step_chars
from malspark.reporting.composer import _SYSTEM, SELECTED_NOTE, ReportComposer
from malspark.reporting.models import FileHashes, MalwareReport, SampleIdentity

STEP = Price(0.1, 0.5, tiers=((200_000, Price(0.3, 1.0)), (100_000, Price(0.5, 2.5))))
STEPPED = "claude-haiku-5-5"


def _meter(*rows: tuple[str, int, int | None]) -> InputMeter:
    """A meter holding one request a row: its agent, its characters, its reported tokens."""
    meter = InputMeter()
    for number, (agent, chars, tokens) in enumerate(rows):
        row = meter.request(agent, {"task": chars}, kind=f"call {number}")
        if tokens is not None:
            meter.answered(row, {"input_tokens": tokens})
    return meter


class _Model:
    def __init__(self) -> None:
        self.sent: dict[str, str] = {}

    async def ainvoke(self, messages: list[Any], **_: Any) -> Any:
        text = str(messages[1].content)
        section = text.split("The evidence for the ", 1)[-1].split(" section", 1)[0]
        self.sent.setdefault(section, text)
        return SimpleNamespace(content=json.dumps({"text": "An example."}))


def _composed(claims: int, label: str = STEPPED, **options: Any) -> ReportComposer:
    rows = [
        SimpleNamespace(
            claim=f"The sample writes value_{n} at 0x40{n:04x}. " + "It goes on so. " * 80,
            evidence_ref="ev_0001",
        )
        for n in range(claims)
    ]
    composer = ReportComposer(
        llm=_Model(),  # type: ignore[arg-type]
        per_section_timeout=30,
        token_ledger=SimpleNamespace(spend=SpendMeter()),
        model_label=label,
        **{
            "window_tokens": 1_000_000,
            "output_cap": 1000,
            "input_meter": _meter(("reporter", 2_000, 1_000)),
            **options,
        },
    )
    report = MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="e" * 64)), verdict="Malware"
    )
    with patch(
        "malspark.reporting.composer.structured_output_supported_for_llm", return_value=False
    ):
        asyncio.run(
            composer.compose(
                report,
                isr_reports={"static": SimpleNamespace(claims=rows)},
                facts_block="Facts read before analysis",
            )
        )
    return composer


class TestTheStep:
    def test_the_first_step_at_the_characters_a_token(self) -> None:
        assert price_step_chars(STEP, 2.1) == 210_000

    @pytest.mark.parametrize("price", [None, Price(0.1, 0.5)])
    def test_a_model_without_a_step_has_none(self, price: Price | None) -> None:
        assert price_step_chars(price, 2.1) is None


class TestTheMeasure:
    def test_an_agent_s_own_requests_first_then_the_run_s(self) -> None:
        meter = _meter(("static", 2_100, 1_000), ("dynamic", 9_000, 3_000))
        assert meter.chars_per_token("static") == pytest.approx(2.1)
        assert meter.chars_per_token("reporter") == pytest.approx(11_100 / 4_000)

    def test_a_request_nobody_counted_measures_nothing(self) -> None:
        assert _meter(("static", 2_100, None)).chars_per_token("static") is None


class TestTheSwitch:
    def test_it_is_off_by_default(self) -> None:
        assert ReportingConfig().sections_aim_at_price_step is False
        assert ReportComposer(llm=_Model()).aim_at_price_step is False  # type: ignore[arg-type]

    def test_off_no_request_changes(self) -> None:
        off = _composed(200)
        without = _composed(200, input_meter=None, label="")
        assert off.llm.sent == without.llm.sent  # type: ignore[attr-defined]
        assert SELECTED_NOTE not in "".join(off.llm.sent.values())  # type: ignore[attr-defined]

    def test_on_a_section_past_the_step_is_given_a_selection_below_it(self) -> None:
        on = _composed(200, aim_at_price_step=True)
        prompt = on.llm.sent["introduction"]  # type: ignore[attr-defined]

        # 100,000 tokens at the two characters a token the reporter's requests held.
        assert SELECTED_NOTE in prompt
        assert 0.75 * 200_000 < len(_SYSTEM) + len(prompt) < 0.95 * 200_000
        assert not [said for said in on.degradations if "exceeds" in said]

    def test_on_a_section_below_it_is_sent_as_before(self) -> None:
        assert (
            _composed(60, aim_at_price_step=True).llm.sent  # type: ignore[attr-defined]
            == _composed(60).llm.sent  # type: ignore[attr-defined]
        )

    @pytest.mark.parametrize("label", ["", "a-model-nobody-prices", "deepseek-v4-flash"])
    def test_on_a_model_without_a_step_or_a_price_is_never_touched(self, label: str) -> None:
        assert (
            _composed(200, label, aim_at_price_step=True).llm.sent  # type: ignore[attr-defined]
            == _composed(200, label).llm.sent  # type: ignore[attr-defined]
        )

    def test_the_smaller_of_the_window_and_the_step_holds(self) -> None:
        on = _composed(200, aim_at_price_step=True, window_tokens=16_000)
        prompt = on.llm.sent["introduction"]  # type: ignore[attr-defined]
        assert len(_SYSTEM) + len(prompt) <= 45_000

    def test_a_section_that_is_given_a_selection_leaves_its_group(self) -> None:
        with patch("malspark.reporting.composer._caches_once_answered", return_value=True):
            off, on = _composed(200), _composed(200, aim_at_price_step=True)
        given = {name for name, selected in on._selected.items() if selected}
        assert "introduction" in given and not any(off._selected.values())
        assert on._noted_sections == off._noted_sections - given
