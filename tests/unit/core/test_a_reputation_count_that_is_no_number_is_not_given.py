"""A count a text pattern captured is read as a number, or is not given; it never raises.

The pattern is the operator's or a server's, so what its group captures may be
a number with grouping separators, a word or a fraction.
"""

from __future__ import annotations

import logging
from typing import Any

import pytest

from malspark.core import reputation
from malspark.core.declared_reading import FACTS_VERSION
from malspark.core.reputation import reputation_of
from malspark.core.tool_declarations import ReputationFacts, ToolFacts
from malspark.reporting.builder import _reputation_answers
from malspark.schemas.evidence import build_entry

PATTERN = r"detections: (?P<malicious>\S+) of (?P<total>[^;]+);"


def _facts(*patterns: str) -> ReputationFacts:
    return ReputationFacts(service="Lookup", text_patterns=patterns or (PATTERN,))


@pytest.mark.parametrize(
    ("written", "read"),
    [
        ("1,204", 1204),
        ("1.204", None),
        ("1.204.000", 1204000),
        ("0.125", None),
        ("0,500", None),
        ("-1", None),
        ("+5", None),
        ("1_2", None),
        ("0", 0),
        ("1'204'000", 1204000),
        ("1 204", 1204),
        ("1\u202f204", 1204),
        ("1204", 1204),
        ("1,20", None),
        ("1,204.000", None),
        ("0.5", None),
        ("many", None),
        ("9" * 5000, None),
    ],
)
def test_a_total_is_read_with_its_separators_or_not_given(written: str, read: int | None) -> None:
    assert _facts().counts_in_text(f"detections: 3 of {written};") == (3, read, None)


def test_a_flagged_count_that_is_no_number_leaves_the_next_pattern_to_read_it() -> None:
    text = "detections: some of 70; 4 bad"
    assert _facts().counts_in_text(text) is None
    assert _facts(PATTERN, r"(?P<malicious>\d+) bad").counts_in_text(text) == (4, None, None)


def test_what_is_not_read_is_a_bounded_warning(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        _facts().counts_in_text(f"detections: 3 of {'x' * 900};")
    (record,) = [r for r in caplog.records if "is no number" in r.getMessage()]
    assert record.levelno == logging.WARNING and len(record.getMessage()) < 200


def _entry(output: str) -> Any:
    facts = ToolFacts(kind="reputation", reputation=_facts())
    entry = build_entry(
        entry_id="ev_0001",
        seq=1,
        agent="pipeline",
        tool="check",
        args={},
        server="mine",
        output=output,
    )
    # An entry that stored its facts and no record: every reader reads the answer again.
    stored = {"v": FACTS_VERSION, **facts.model_dump(mode="json", exclude_defaults=True)}
    return entry.model_copy(update={"facts": stored})


def test_an_answer_with_a_grouped_total_reaches_the_report() -> None:
    (answer,) = _reputation_answers([_entry("detections: 3 of 1,204;")])
    assert (answer.malicious, answer.total) == (3, 1204)


def test_an_answer_that_cannot_be_read_costs_no_reader_anything(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    from malspark.pipeline.triage_pack import render_pack

    def _boom(*_a: Any, **_k: Any) -> Any:
        raise TypeError("odd")

    monkeypatch.setattr(reputation, "read_answer", _boom)
    entry = _entry("detections: 3 of 70;")
    assert entry.reputation is None
    with caplog.at_level(logging.WARNING):
        assert reputation_of(entry) is None
    assert "ev_0001 was not read (TypeError)" in caplog.text
    assert _reputation_answers([entry]) == []
    assert "detections: 3 of 70" in render_pack([entry], 0)
