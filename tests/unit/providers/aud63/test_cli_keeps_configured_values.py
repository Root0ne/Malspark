"""The CLI replaces a configured value only by an option it is given, and every reader sees it."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from typer.testing import CliRunner

from malspark import cli
from malspark.agents.composition import active_profile
from malspark.core.config import Settings, get_settings, reset_settings_cache


@pytest.fixture(autouse=True)
def _no_settings_left() -> Iterator[None]:
    reset_settings_cache()
    yield
    reset_settings_cache()


def _run(monkeypatch: pytest.MonkeyPatch, args: list[str], **environ: str) -> tuple[Settings, Any]:
    """The settings the run was built with, over an environment that configures both values."""
    configured = {"LLM__PROVIDER": "anthropic", "NEGOTIATION__MAX_ITERATIONS": "7", **environ}
    for name, value in configured.items():
        monkeypatch.setenv(name, value)
    seen: dict[str, Any] = {}

    class _App:
        def __init__(self, config: Settings, mock: bool, **_options: Any) -> None:
            seen["config"], seen["global"] = config, get_settings()
            raise RuntimeError("stop")

    monkeypatch.setattr(cli, "MalsparkApp", _App)
    monkeypatch.setattr(cli, "_release", lambda app: None)
    CliRunner().invoke(cli.app, ["analyze", "abc", *args])
    return seen["config"], seen["global"]


def _limits(config: Settings) -> set[int]:
    """The round limit each debate stage of the active team would run under."""
    stages = [s for s in active_profile(config).stages if s.debate is not None]
    assert stages
    return {stage.debate.max_rounds for stage in stages if stage.debate is not None}


def test_unset_options_keep_the_configured_values(monkeypatch: pytest.MonkeyPatch) -> None:
    config, _ = _run(monkeypatch, [])
    assert config.llm.provider == "anthropic"
    assert config.negotiation.max_iterations == 7
    assert _limits(config) == {7}


def test_given_options_replace_them(monkeypatch: pytest.MonkeyPatch) -> None:
    config, _ = _run(monkeypatch, ["-i", "3", "-p", "ollama"])
    assert config.negotiation.max_iterations == 3
    assert config.llm.provider == "ollama"


def test_the_round_limit_holds_in_the_team_s_debate_stages(monkeypatch: pytest.MonkeyPatch) -> None:
    config, _ = _run(monkeypatch, ["-i", "1"])
    assert _limits(config) == {1}


def test_an_option_leaves_the_rest_of_its_block_as_configured(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config, _ = _run(
        monkeypatch, ["-i", "2", "-p", "ollama"], NEGOTIATION__CONSENSUS_THRESHOLD="0.6"
    )
    assert config.negotiation.consensus_threshold == 0.6


def test_a_reader_of_the_process_s_settings_sees_the_same_ones(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config, installed = _run(monkeypatch, ["-p", "ollama"])
    assert installed is config


def test_mock_mode_leaves_the_provider_alone(monkeypatch: pytest.MonkeyPatch) -> None:
    config, _ = _run(monkeypatch, ["--mock", "-p", "ollama"])
    assert config.llm.provider == "anthropic"
