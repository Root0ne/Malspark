"""How the provider says an answer ended: at its cap, at the window, or refused.

An answer the window cut is a cut answer whatever its token count, a cap larger
than the window stays a configuration fault, and a refused answer is recorded
as a refusal rather than as an empty one.
"""

from __future__ import annotations

from typing import Any

import anthropic
import httpx2
import pytest
from langchain_core.messages import AIMessage

from malspark.agents.base_agent import answer_cut_at_cap
from malspark.agents.judge_agent import JudgeAgent
from malspark.analysis.run_summary import RunSummaryBuilder
from malspark.core.token_ledger import TokenLedger, record_response_usage
from malspark.core.truncation_ledger import hit_length_cap, limit_reached, refusal_of
from malspark.llm.context_window import window_full_error


def _answer(ended: str, *, produced: int = 900, key: str = "stop_reason") -> AIMessage:
    return AIMessage(
        content="CLAIM: it reads",
        response_metadata={key: ended},
        usage_metadata={"input_tokens": 10, "output_tokens": produced, "total_tokens": 10},
    )


class TestAnAnswerTheWindowEnded:
    def test_it_is_a_cut_answer(self) -> None:
        assert hit_length_cap(_answer("model_context_window_exceeded")) is True
        assert hit_length_cap(_answer("end_turn")) is False

    def test_the_limit_said_is_what_the_window_left(self) -> None:
        cut = _answer("model_context_window_exceeded")
        assert answer_cut_at_cap(cut, 32_000) == (900, "CLAIM: it reads")
        assert limit_reached(cut, 32_000) == 900

    def test_an_answer_its_cap_ended_names_the_cap(self) -> None:
        assert answer_cut_at_cap(_answer("max_tokens"), 32_000) == (32_000, "CLAIM: it reads")
        assert answer_cut_at_cap(_answer("max_tokens"), 0) == (900, "CLAIM: it reads")
        assert answer_cut_at_cap(_answer("end_turn"), 32_000) is None


def _refused(said: str, status: int = 400) -> Exception:
    request = httpx2.Request("POST", "https://api.example.com/v1/messages")
    response = httpx2.Response(status, request=request)
    return anthropic.BadRequestError(said, response=response, body=None)


class TestAFullWindow:
    @pytest.mark.parametrize(
        ("said", "full"),
        [
            (
                "input length and `max_tokens` exceed context limit: 190000 + 32000 > 200000, "
                "decrease input length or `max_tokens` and try again",
                True,
            ),
            (
                "input length and `max_tokens` exceed context limit: 1,200 + 200,000 > 200,000",
                False,
            ),
            ("input length and `max_tokens` exceed context limit", False),
            (
                "The input token count (1200000) exceeds the maximum number of tokens "
                "allowed (1048576).",
                True,
            ),
            ("max_tokens: 200000 > 128000, which is the maximum allowed", False),
        ],
        ids=["prompt-grew", "cap-is-the-window", "no-numbers", "prompt-alone", "cap-too-large"],
    )
    def test_the_sentence_is_read_by_its_numbers(self, said: str, full: bool) -> None:
        assert window_full_error(_refused(said)) is full

    def test_langchain_s_own_class_says_it_whatever_the_words(self) -> None:
        from langchain_anthropic.chat_models import AnthropicContextOverflowError

        request = httpx2.Request("POST", "https://api.example.com/v1/messages")

        def _typed(status: int) -> Exception:
            response = httpx2.Response(status, request=request)
            return AnthropicContextOverflowError("too much input", response=response, body=None)

        assert window_full_error(_typed(400)) is True
        assert window_full_error(_typed(429)) is False, "a quota counted in tokens is no window"


class TestARefusalIsCalledOne:
    @pytest.mark.parametrize(
        ("key", "ended"),
        [
            ("stop_reason", "refusal"),
            ("finish_reason", "content_filter"),
            ("finish_reason", "SAFETY"),
        ],
    )
    def test_the_provider_s_word_is_read(self, key: str, ended: str) -> None:
        assert refusal_of(_answer(ended, key=key)) == ended.lower()

    def test_no_other_ending_is(self) -> None:
        for ended in ("end_turn", "stop", "max_tokens", "tool_use", ""):
            assert refusal_of(_answer(ended)) is None
        assert refusal_of(object()) is None

    @pytest.mark.parametrize(
        "answer",
        [
            AIMessage(content="", additional_kwargs={"refusal": "I can't help with that."}),
            AIMessage(content=[{"type": "refusal", "refusal": "I can't help with that."}]),
        ],
        ids=["field", "block"],
    )
    def test_a_refusal_beside_the_text_is_one_and_its_words_are_not_quoted(
        self, answer: AIMessage
    ) -> None:
        assert refusal_of(answer) == "refusal"
        assert refusal_of(AIMessage(content="{}", additional_kwargs={"refusal": None})) is None

    def test_the_run_summary_states_it(self) -> None:
        ledger = TokenLedger()
        record_response_usage(
            ledger, _answer("refusal"), agent="judge", model="one/large", call="verdict"
        )
        summary = RunSummaryBuilder(start_time=0.0).set_token_usage(ledger.snapshot()).build()
        assert summary.models is not None
        assert summary.models["judge"]["refusals"] == [
            {"model": "one/large", "reason": "verdict: refusal"}
        ]
        said = summary.to_markdown()
        assert "## Refused Answers" in said
        assert "`judge` (one/large): verdict: refusal" in said

    def test_a_run_without_one_reads_as_it_did(self) -> None:
        ledger = TokenLedger()
        record_response_usage(ledger, _answer("end_turn"), agent="judge", model="one/large")
        snapshot: dict[str, Any] = ledger.snapshot()
        assert "refusals" not in snapshot
        summary = RunSummaryBuilder(start_time=0.0).set_token_usage(snapshot).build()
        assert "Refused Answers" not in summary.to_markdown()

    def test_the_mediator_s_empty_answer_says_so(self) -> None:
        judge = JudgeAgent.__new__(JudgeAgent)
        assert judge._no_answer_reason(_answer("refusal"), 100) == (
            "the model refused to answer (refusal)"
        )
