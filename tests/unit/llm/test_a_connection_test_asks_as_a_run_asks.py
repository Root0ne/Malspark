"""The connection test names its output cap as a run does, and thought counts as an answer.

OpenAI's reasoning models refuse ``max_tokens``, which a run never sends them.
A model that thinks before it writes may spend the test's few tokens on
thought alone; it has answered.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.core.config import Settings
from malspark.llm.openai_provider import OpenAIProvider
from malspark.llm.provider_base import COMPLETION_MAX_TOKENS, facts_of

HOSTED = "https://models.example.com/v1"
LOCAL = "http://127.0.0.1:8080/v1"


def _body(endpoint: str, compat: str = "auto") -> dict[str, Any]:
    settings = Settings(_env_file=None, llm={"openai": {"api_key": "not-a-key", "compat": compat}})
    return OpenAIProvider.one_turn_request(settings, endpoint, "a-model").body


@pytest.mark.parametrize(
    ("endpoint", "compat"),
    [("", "auto"), ("https://api.openai.com/v1", "auto"), (HOSTED, "auto"), (LOCAL, "standard")],
)
def test_an_openai_endpoint_is_sent_the_field_its_clients_send(endpoint: str, compat: str) -> None:
    body = _body(endpoint, compat)
    assert body["max_completion_tokens"] == COMPLETION_MAX_TOKENS
    assert "max_tokens" not in body


@pytest.mark.parametrize(
    ("endpoint", "compat"), [(LOCAL, "auto"), (HOSTED, "llama_cpp"), (HOSTED, "deepseek")]
)
def test_the_dialects_that_read_the_older_field_keep_it(endpoint: str, compat: str) -> None:
    body = _body(endpoint, compat)
    assert body["max_tokens"] == COMPLETION_MAX_TOKENS
    assert "max_completion_tokens" not in body


class TestThoughtIsAnAnswer:
    @pytest.mark.parametrize(
        ("provider", "payload"),
        [
            (
                "gemini",
                {
                    "candidates": [{"content": {"role": "model"}, "finishReason": "MAX_TOKENS"}],
                    "usageMetadata": {"promptTokenCount": 4, "thoughtsTokenCount": 8},
                },
            ),
            ("gemini", {"candidates": [{"finishReason": "MAX_TOKENS"}]}),
            (
                "openai",
                {
                    "choices": [{"message": {"content": ""}, "finish_reason": "length"}],
                    "usage": {"completion_tokens_details": {"reasoning_tokens": 8}},
                },
            ),
            (
                "anthropic",
                {"content": [], "stop_reason": "max_tokens", "usage": {"output_tokens": 8}},
            ),
        ],
    )
    def test_the_tokens_it_took_say_so(self, provider: str, payload: dict[str, Any]) -> None:
        assert facts_of(provider).said_something(payload) is True

    @pytest.mark.parametrize(
        ("provider", "payload"),
        [
            ("gemini", {"candidates": [{"finishReason": "STOP"}]}),
            ("gemini", {"candidates": [{"content": {"parts": [{"text": " "}]}}]}),
            (
                "openai",
                {
                    "choices": [{"message": {"content": ""}, "finish_reason": "stop"}],
                    "usage": {"completion_tokens_details": {"reasoning_tokens": 0}},
                },
            ),
            ("openai", {"choices": [{"message": {}}], "usage": None}),
            (
                "anthropic",
                {"content": [], "stop_reason": "end_turn", "usage": {"output_tokens": 0}},
            ),
        ],
    )
    def test_an_answer_with_nothing_in_it_is_still_nothing(
        self, provider: str, payload: dict[str, Any]
    ) -> None:
        assert facts_of(provider).said_something(payload) is False
