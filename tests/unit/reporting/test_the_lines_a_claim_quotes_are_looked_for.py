"""The line a claim quotes beside an entry's id is looked for, and what was found is recorded.

An analyst quotes the deciding line of an entry after its id. The line is compared by its
letters and digits with the entry as it was read and stored, and with the triage pack, which
words an entry its own way. The bundle prints the result beside the claim; no analyst is asked
about it and the analyst report prints nothing of it.
"""

from __future__ import annotations

import json
from dataclasses import replace
from typing import Any

import pytest

from malspark.analysis.evidence_quotes import quoted_of_entries
from malspark.pipeline.validation import EntryTexts
from malspark.reporting.claim_coverage import record_claims, record_quoted_lines
from malspark.reporting.models import FileHashes, MalwareReport, SampleIdentity
from malspark.reporting.quoted_lines import (
    FOUND,
    FOUND_SHORTENED,
    NOT_COMPARED,
    NOT_FOUND,
    LinesRead,
)
from malspark.reporting.renderers.layout import ANALYST, BUNDLE
from malspark.reporting.renderers.markdown import QUOTED_LINES_RULE, MarkdownRenderer
from malspark.schemas.evidence import LedgerEntry
from malspark.schemas.isr_models import AgentISR, ClaimEvidence
from tests.linear_cost import assert_scales

ANSWER = {
    "rows": [
        {"name": "MaxRetries", "type": "REG_DWORD", "data": 5},
        {"path": r"C:\Work\quill.dat", "note": 'it says "hello"\nand stops'},
        {"code": "iVar1 = Open(a, 0x20);\n  if (iVar1 != 0) {\n    Close(a);\n  }"},
    ]
}
PACK = "- settings [ev_0001]: 3 values, of which MaxRetries (REG_DWORD) = 5"


def _entries(**fields: Any) -> EntryTexts:
    entry = LedgerEntry(
        id="ev_0001", agent="a", server="s", tool="read", output=json.dumps(ANSWER), **fields
    )
    return EntryTexts.from_ledger([entry])


@pytest.mark.parametrize(
    ("quoted", "state"),
    [
        (r"C:\Work\quill.dat", FOUND),
        (r"C:\\Work\\quill.dat", FOUND),
        ("it says “hello” and stops", FOUND),
        ("iVar1 = Open(a,0x20); if (iVar1 != 0)", FOUND),
        # As the pack words it.
        ("MaxRetries (REG_DWORD) = 5", FOUND),
        ("iVar1 = Open(a … Close(a);", FOUND_SHORTENED),
        ("iVar1 = Open(a, 0x20); Close(a);", FOUND_SHORTENED),
        ("3 values, MaxRetries = 5", FOUND_SHORTENED),
        # Another value, another order, another line.
        ("MaxRetries (REG_DWORD) = 7", NOT_FOUND),
        ("Close(a); … iVar1 = Open(a", NOT_FOUND),
        (r"C:\Work\inkpot.dat", NOT_FOUND),
        ("= 5", NOT_COMPARED),
    ],
)
def test_a_quoted_line_is_read_by_its_letters_and_digits(quoted: str, state: str) -> None:
    assert LinesRead(_entries(), PACK).state_of("ev_0001", quoted) == state


def test_a_line_only_the_pack_words_so_is_not_found_without_it() -> None:
    assert LinesRead(_entries()).state_of("ev_0001", "3 values, of which MaxRetries") == NOT_FOUND


def test_an_entry_not_held_whole_and_one_without_a_text_are_not_compared() -> None:
    lines = LinesRead(replace(_entries(), partial=frozenset({"ev_0001"})))

    assert lines.state_of("ev_0001", "MaxRetries (REG_DWORD) = 7") == NOT_COMPARED
    assert lines.state_of("ev_0001", "iVar1 = Open(a, 0x20)") == FOUND
    assert lines.state_of("ev_0009", "MaxRetries (REG_DWORD) = 5") == NOT_COMPARED


def test_each_quotation_goes_with_the_entry_before_it() -> None:
    line = '[ev_0001] "first line", "second line"; [ev_0002] `third line`; seen "elsewhere"'

    assert list(quoted_of_entries(line)) == [
        ("ev_0001", "first line"),
        ("ev_0001", "second line"),
        ("ev_0002", "third line"),
    ]


def _report(evidence: str, entries: EntryTexts | None) -> MalwareReport:
    claim = ClaimEvidence(claim="It retries.", evidence_ref=evidence, confidence=0.5)
    report = MalwareReport(identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64)))
    isr = AgentISR(agent_id="static", domain="static", claims=[claim])
    record_claims(report, {"static": isr})
    record_quoted_lines(report, entries, PACK)
    return report


def test_the_bundle_prints_what_was_found_and_the_analyst_report_does_not() -> None:
    report = _report(
        '[ev_0001] "MaxRetries (REG_DWORD) = 5"; [ev_0001] "MaxRetries (REG_DWORD) = 7"; '
        'NOT IN: [ev_0002] "nothing of it"',
        _entries(),
    )

    bundle = MarkdownRenderer(layout=BUNDLE).render(report)
    assert "quoted lines: 1 found, 1 not found (ev_0001)" in bundle
    assert bundle.count(QUOTED_LINES_RULE) == 1
    analyst = MarkdownRenderer(layout=ANALYST).render(report)
    assert "quoted line" not in analyst
    (row,) = report.model_dump(mode="json")["claims_in_force"]
    assert row["quoted_lines"] == [
        {"entry_id": "ev_0001", "state": "found"},
        {"entry_id": "ev_0001", "state": "not found"},
    ]


@pytest.mark.parametrize("evidence", ["[ev_0001]", 'the row "MaxRetries" of it'])
def test_a_claim_that_quotes_no_entry_s_line_has_no_mark(evidence: str) -> None:
    report = _report(evidence, _entries())

    assert "quoted_lines" not in report.model_dump(mode="json")["claims_in_force"][0]
    assert QUOTED_LINES_RULE not in MarkdownRenderer(layout=BUNDLE).render(report)


def test_a_report_closed_without_the_run_s_entries_says_nothing_of_the_lines() -> None:
    report = _report('[ev_0001] "MaxRetries (REG_DWORD) = 5"', None)

    assert "quoted_lines" not in report.model_dump(mode="json")["claims_in_force"][0]


@pytest.mark.parametrize("piece", ["a … ", "ab; ", '[ev_0001] "', "\\n", "word "])
def test_the_cost_grows_with_the_quotation(piece: str) -> None:
    held = _entries()
    assert_scales(
        lambda n: '[ev_0001] "x' + piece * n + '"',
        4000,
        lambda line: LinesRead(held, PACK).of(line),
    )


@pytest.mark.parametrize("piece", ["ab ab ", "x\n", "}", "\\u0041"])
def test_the_cost_grows_with_the_texts_searched(piece: str) -> None:
    held = _entries()
    assert_scales(
        lambda n: piece * n,
        4000,
        lambda pack: LinesRead(held, pack).state_of("ev_0001", "ab … cd; ef gh"),
    )
