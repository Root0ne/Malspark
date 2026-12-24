"""The models a fresh installation starts with are ones their provider still serves."""

from __future__ import annotations

import pytest

from malspark.core.config import Settings
from malspark.core.spend import table_prices
from malspark.llm.anthropic_history import binds_thinking_to_prefix
from malspark.llm.anthropic_provider import fixed_sampling_source, thinks_by_default_source
from malspark.llm.context_window import table_window
from malspark.llm.model_output_limits import _table_rows


def _shipped() -> list[tuple[str, str]]:
    """Every provider block's default model names, as a settings file that names none has them."""
    llm = Settings(_env_file=None).llm
    found = []
    for name in type(llm).model_fields:
        block = getattr(llm, name)
        for role in ("expert_model", "judge_model"):
            model = type(block).model_fields.get(role) if hasattr(block, "model_fields") else None
            if model is not None:
                found.append((f"{name}.{role}", str(model.default)))
    return found


def test_no_default_is_on_the_sdk_s_list_of_retired_models() -> None:
    from anthropic.resources.messages.messages import DEPRECATED_MODELS

    shipped = _shipped()
    assert "anthropic.expert_model" in dict(shipped) and "openai.judge_model" in dict(shipped)
    assert [(where, model) for where, model in shipped if model in DEPRECATED_MODELS] == []


@pytest.mark.parametrize("role", ["anthropic.expert_model", "anthropic.judge_model"])
def test_the_anthropic_default_has_its_documented_figures(role: str) -> None:
    model = dict(_shipped())[role]
    window = table_window(model)
    assert window is not None and window.tokens == 1_000_000
    assert _table_rows()[model][0] == 128_000
    price = table_prices()[model]
    assert (price.input, price.output, price.cached_input) == (2.0, 10.0, 0.1)
    assert (price.cache_write, price.cache_write_1h) == (2.5, 4.0)
    assert not price.tiers, "one price at every prompt length"
    assert fixed_sampling_source(model)
    assert thinks_by_default_source(model)
    assert binds_thinking_to_prefix(model)
