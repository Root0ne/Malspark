"""A number a sandbox, a tool or a model wrote out of range is a value not read, never an error.

``json.loads`` reads ``1e999`` and ``Infinity`` as an infinite number and a
long run of digits as a whole one of any size. ``int`` raises on the first and
``float`` on the second, and not with the error a wrong word raises.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest

from malspark.analysis.directed_text import file_regions
from malspark.analysis.sigma_layer import _stated_pid
from malspark.extractors.network_extractor import corroboration_reason
from malspark.llm.generation_rate import measured_generation, measured_prompt_read
from malspark.llm.transient import retry_after
from malspark.pipeline.evidence_summary import _as_confidence
from malspark.pipeline.nodes import _overall_confidence
from malspark.pipeline.outcome import stated_confidence as bundle_confidence
from malspark.pipeline.triage_pack import _n
from malspark.pipeline.validation import _weak_alignment, validate_isr
from malspark.providers.sandbox_tools import _count, _stated_counts
from malspark.reporting.call_bindings import _UNCHANGED, _bindings_of_reference
from malspark.reporting.ledger_projection import _hex, _int, _optional_int
from malspark.reporting.renderers.stix_renderer import _whole_listing
from malspark.schemas.sandbox_report import _int as sandbox_int
from malspark.schemas.stix_models import stated_confidence

INFINITE = [json.loads(text) for text in ("1e999", "-1e999", "Infinity", "NaN")]
LONG = json.loads("9" * 400)


def _regions(value: Any) -> Any:
    return file_regions(
        {
            "sections": [{"name": ".text", "raw_offset": value, "raw_size": 1}],
            "certificate_table": {"offset": value, "size": 1},
            "overlay": {"present": True, "offset": value},
        }
    )


def _counts(value: Any) -> Any:
    return _stated_counts({"behavior": {"apistats": {"84": {"CreateFileW": value, "Sleep": 2}}}})


def _bound(value: Any) -> Any:
    call = {
        "followed": "a frame slot",
        _UNCHANGED: True,
        "argument": value,
        "callee": {"import": "a.dll!B"},
    }
    passed = {"callee": {"function": "f"}, "output_passed_to": call}
    return list(_bindings_of_reference("x", "ascii", {"passed_to": passed}, "0x1", {}, {}))


@pytest.mark.parametrize("value", INFINITE)
@pytest.mark.parametrize(
    ("read", "not_read"),
    [
        (_optional_int, None),
        (_int, 0),
        (sandbox_int, 0),
        (_stated_pid, 0),
        (_count, 0),
        (_counts, {("84", "Sleep"): 2}),
        (_regions, ([], 3)),
        (_bound, []),
        (lambda v: corroboration_reason("strings", {"malicious": v}), None),
        (lambda v: _whole_listing({"total": v}, []), False),
        (
            lambda v: measured_prompt_read(
                SimpleNamespace(
                    response_metadata={"prompt_eval_count": v, "prompt_eval_duration": 1}
                )
            ),
            None,
        ),
        (
            lambda v: measured_generation(
                SimpleNamespace(response_metadata={"eval_count": v, "eval_duration": 1}), 1.0
            ),
            None,
        ),
    ],
)
def test_an_infinite_number_is_not_read(
    read: Callable[[Any], Any], not_read: Any, value: Any
) -> None:
    assert read(value) == not_read


@pytest.mark.parametrize("value", INFINITE)
def test_an_infinite_number_is_shown_as_it_is_written(value: Any) -> None:
    assert _n(value) == _hex(value) == str(value)


@pytest.mark.parametrize(
    "read",
    [
        _as_confidence,
        stated_confidence,
        lambda v: _overall_confidence(SimpleNamespace(verdict="Malware", confidence=v)),
        lambda v: bundle_confidence(
            SimpleNamespace(x_malspark_assessment=SimpleNamespace(verdict="Malware", confidence=v))
        ),
    ],
)
def test_a_confidence_of_four_hundred_digits_is_none(read: Callable[[Any], Any]) -> None:
    assert read(LONG) is None


def test_an_alignment_score_out_of_range_is_no_score() -> None:
    claim = SimpleNamespace(claim="The sample persists.", alignment=None)
    _weak_alignment(claim, "T1547.001", lambda *_, **__: {"gate_score": LONG}, 0.5)
    assert claim.alignment == {"gate_score": 0.0, "candidates": []}


@pytest.mark.parametrize("value", [LONG, "high", [0.4]], ids=["long", "word", "list"])
def test_a_candidate_s_score_that_is_no_number_keeps_the_other_candidates(value: Any) -> None:
    claim = SimpleNamespace(claim="The sample persists.", alignment=None)
    answer = {
        "gate_score": 0.2,
        "candidates": [
            {"technique_id": "T1053.005", "score_gate": value},
            {"technique_id": "T1547.001", "score_gate": 0.7},
        ],
    }
    _weak_alignment(claim, "T1547.001", lambda *_, **__: answer, 0.5)
    assert claim.alignment == {
        "gate_score": 0.2,
        "candidates": [
            {"technique_id": "T1053.005", "score_gate": 0.0},
            {"technique_id": "T1547.001", "score_gate": 0.7},
        ],
    }


@pytest.mark.parametrize("value", ["inf", "-inf", "1e999", "nan"])
def test_a_wait_no_clock_can_hold_is_the_default(value: str) -> None:
    refused = RuntimeError("429")
    refused.response = SimpleNamespace(headers={"retry-after": value})  # type: ignore[attr-defined]
    assert retry_after(refused, 7) == 7


def test_a_claim_s_confidence_out_of_range_is_asked_about() -> None:
    claim = SimpleNamespace(claim="x", evidence_ref="[ev_0001]", confidence=LONG, technique_id=None)
    found = validate_isr(SimpleNamespace(claims=[claim], agent_id="static"))
    assert any("confidence" in violation.code for violation in found)
