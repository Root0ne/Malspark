"""A failed round's log line names the failure and repeats no word of a provider or a gateway.

A gateway can quote the request it refused, credential included, and an error
of this program can quote the gateway. The class and the status say what
happened; a message is kept only where the error is Python's or this
program's own from end to end.
"""

from __future__ import annotations

import re
from pathlib import Path

import httpx
import openai
import pytest

from malspark.llm.fallback import ModelStalled
from malspark.llm.transient import fault_for_log

SRC = Path(__file__).resolve().parents[3] / "src" / "malspark"
QUOTED = "the request was: Authorization: a-quoted-credential"


def _refused(code: int = 502) -> openai.APIStatusError:
    request = httpx.Request("POST", "http://127.0.0.1:8080/v1")
    return openai.APIStatusError(QUOTED, response=httpx.Response(code, request=request), body=None)


def _raised(outer: Exception, inner: BaseException | None, *, explicit: bool) -> Exception:
    """``outer`` as raised while ``inner`` was handled, or from it."""
    try:
        try:
            raise inner if inner is not None else KeyError("x")
        except BaseException as exc:
            if explicit:
                raise outer from exc
            raise outer  # noqa: B904
    except Exception as caught:
        return caught


@pytest.mark.parametrize("explicit", [True, False])
def test_an_error_that_quotes_a_provider_is_named_by_its_classes(explicit: bool) -> None:
    said = fault_for_log(_raised(RuntimeError(f"failed: {QUOTED}"), _refused(), explicit=explicit))
    assert said == "RuntimeError <- APIStatusError 502"


def test_a_provider_s_error_is_named_by_its_class_and_status() -> None:
    assert fault_for_log(_refused(429)) == "APIStatusError 429"


def test_a_plain_error_that_left_a_model_s_call_is_no_message() -> None:
    failure = ValueError(QUOTED)
    failure.malspark_call_failed = True  # type: ignore[attr-defined]
    assert fault_for_log(failure) == "ValueError"


def test_a_provider_s_error_in_a_group_is_no_message() -> None:
    said = fault_for_log(ExceptionGroup(QUOTED, [ValueError(QUOTED), _refused()]))
    assert "quoted" not in said and "APIStatusError 502" in said


def test_an_error_of_the_program_keeps_its_message() -> None:
    assert fault_for_log(KeyError("commands")) == "KeyError: 'commands'"
    assert fault_for_log(ValueError()) == "ValueError"


def test_a_stall_says_how_long_was_waited() -> None:
    stall = _raised(ModelStalled("no answer in 300 s"), httpx.ReadTimeout(QUOTED), explicit=True)
    assert fault_for_log(stall) == "ModelStalled: no answer in 300 s <- ReadTimeout"


def test_a_deadline_that_repeats_the_client_s_words_is_no_message() -> None:
    stall = _raised(ModelStalled(f"timed out: {QUOTED}"), httpx.ReadTimeout(QUOTED), explicit=True)
    assert fault_for_log(stall) == "ModelStalled <- ReadTimeout"


def test_an_error_that_is_its_own_cause_is_said_once() -> None:
    first, second = ValueError("a"), ValueError("b")
    first.__cause__, second.__cause__ = second, first
    assert fault_for_log(first) == "ValueError: a <- ValueError: b"


@pytest.mark.parametrize(
    "module", ["narrative_agent", "composer", "question_round", "section_agreement"]
)
def test_no_report_round_logs_an_error_s_own_text(module: str) -> None:
    text = (SRC / "reporting" / f"{module}.py").read_text(encoding="utf-8")
    calls = re.findall(r"logger\.(?:warning|error)\((?:[^()]|\([^()]*\))*\)", text)
    assert any("fault_for_log(exc)" in call for call in calls)
    assert [call for call in calls if re.search(r",\s*exc\s*,?\s*\)\Z", call)] == []
