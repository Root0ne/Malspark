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
from malspark.reporting.models import EvidenceIndexRow, FileHashes, MalwareReport, SampleIdentity
from malspark.reporting.quoted_lines import (
    FOUND,
    FOUND_SHORTENED,
    NOT_COMPARED,
    NOT_FOUND,
    ONLY_IN_THE_PACK,
    LinesRead,
)
from malspark.reporting.renderers.layout import ANALYST, BUNDLE
from malspark.reporting.renderers.markdown import MarkdownRenderer, quoted_lines_rule
from malspark.schemas.evidence import LedgerEntry
from malspark.schemas.isr_models import AgentISR, ClaimEvidence
from tests.linear_cost import assert_scales, assert_under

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
        ("3 values, of which MaxRetries", FOUND + ONLY_IN_THE_PACK),
        # The entry holds its words, the pack the whole of it: the entry is asked first.
        ("MaxRetries (REG_DWORD) = 5", FOUND_SHORTENED),
        ("iVar1 = Open(a … Close(a);", FOUND_SHORTENED),
        ("iVar1 = Open(a, 0x20); Close(a);", FOUND_SHORTENED),
        ("3 values, MaxRetries = 5", FOUND_SHORTENED + ONLY_IN_THE_PACK),
        # Another value, another order, another line.
        ("MaxRetries (REG_DWORD) = 7", NOT_FOUND),
        ("Close(a); … iVar1 = Open(a", NOT_FOUND),
        (r"C:\Work\inkpot.dat", NOT_FOUND),
        ("= 5", NOT_COMPARED),
    ],
)
def test_a_quoted_line_is_read_by_its_letters_and_digits(quoted: str, state: str) -> None:
    assert LinesRead(_entries(), PACK).state_of("ev_0001", quoted) == state


def _state(output: str, quoted: str) -> str:
    entry = LedgerEntry(id="ev_0001", agent="a", server="s", tool="read", output=output)
    return LinesRead(EntryTexts.from_ledger([entry])).state_of("ev_0001", quoted)


@pytest.mark.parametrize(
    ("output", "quoted"),
    [
        ('{"MaxRetries": 50}', "MaxRetries = 5"),
        ("size 0x4000", "size 0x40"),
        ("port 4431", "port 443"),
        ("port 1443 open", "443 open"),
        ("version 12.3", "version 1.23"),
        ("version 1.23", "version 1.2"),
        ("the ratio is 1.5", "the ratio is 1"),
        ("at 0x400000 it", "400000"),
        ("tag ab123456cd", "123456"),
        ("value is 0x40", "value is 0"),
    ],
)
def test_a_number_the_entry_does_not_write_is_not_found(output: str, quoted: str) -> None:
    assert _state(output, quoted) == NOT_FOUND


@pytest.mark.parametrize(
    ("output", "quoted", "state"),
    [
        ("size 0x4000, done", "size: 0x4000", FOUND),
        ("size 1,048,576 bytes", "size 1048576", FOUND),
        ("size 1048576 bytes", "size 1,048,576", FOUND),
        ("values [5,100]", "values [5, 100]", FOUND),
        ("10MB of it", "10 MB of it", FOUND),
        ("version 1.23.", "version 1.23", FOUND),
        # Cut by the quotation itself, which says so.
        ("tag a1b2c3d4e5f6", "tag a1b2c3…", FOUND_SHORTENED),
        ("tag a1b2c3d4e5f6", "…d4e5f6", FOUND_SHORTENED),
    ],
)
def test_a_number_is_read_past_its_spacing_and_grouping(
    output: str, quoted: str, state: str
) -> None:
    assert _state(output, quoted) == state


# A right quotation written down in another way than the text, and the same with a digit altered.
@pytest.mark.parametrize(
    ("output", "quoted", "altered", "state"),
    [
        # Cut by an ellipsis behind a space or a bracket.
        ("tag a1b2c3d4e5f6", "tag a1b2c3d4[...]", "tag a1b2c3d5[...]", FOUND_SHORTENED),
        ("tag a1b2c3d4e5f6", "a1b2c3d4 ...", "a1b2c3d5 ...", FOUND_SHORTENED),
        ("tag a1b2c3d4e5f6 ok", "a1b2c3d4[…] ok", "a1b2c3d5[…] ok", FOUND_SHORTENED),
        ("tag a1b2c3d4e5f6 ok", "(…) c3d4e5f6 ok", "(…) c3d4e5f7 ok", FOUND_SHORTENED),
        # Defanged in one of the two.
        ("to 192.0.2.7:443 up", "192[.]0[.]2[.]7:443", "192[.]0[.]2[.]8:443", FOUND),
        ("http://192.0.2.7/a", "hxxp://192.0.2[.]7/a", "hxxp://192.0.2[.]77/a", FOUND),
        ("hxxp://192[.]0[.]2[.]7/a", "http://192.0.2.7/a", "http://192.0.2.1/a", FOUND),
        # Bytes joined and apart, as a part of a dump too.
        ("at 4d5a9000 it", "4d 5a 90 00", "4d 5a 91 00", FOUND),
        ("at 4d 5a 90 00 03 00", "4D5A9000", "4d5a9100", FOUND),
        ("at 4d 5a 90 00 03 00", "5a 90 00", "4d5a0300", FOUND),
        ("at 4d5a90000300 it", "4d 5a 90 00 ...", "4d 5a 91 00 ...", FOUND_SHORTENED),
        # A unit beside its number and apart.
        ("a size of 512B", "size of 512 B", "size of 513 B", FOUND),
        ("a size of 512 B", "size of 512B", "size of 51B", FOUND),
        # Grouped.
        ("size 1048576 bytes", "size 1 048 576", "size 1 048 577", FOUND),
        ("size 1048576 bytes", "size 1_048_576", "size 1_048_577", FOUND),
        ("size 1048576 bytes", "size 1.048.576", "size 1.048.577", FOUND),
        ("size 1 048 576 B", "size 1048576B", "size 1048577B", FOUND),
    ],
)
def test_a_line_written_down_in_another_way_is_found_and_an_altered_one_is_not(
    output: str, quoted: str, altered: str, state: str
) -> None:
    assert _state(output, quoted) == state
    assert _state(output, altered) == NOT_FOUND


@pytest.mark.parametrize(
    ("output", "quoted"),
    [
        ("build 1100200 of it", "version 1.100.200"),
        ("build 100200100200 of it", "build 100.200.100.200"),
        ("the ratio is 1048", "the ratio is 1.048"),
        ("the ports 80443", "the ports 80 443"),
        ("the size is 512 blocks", "size is 512B"),
        # A short number before an ellipsis is one quoted whole.
        ("MaxRetries = 50", "MaxRetries = 5 ..."),
        ("on port 4431", "on port 443 [...]"),
    ],
)
def test_what_may_mean_another_number_is_not_read_as_one(output: str, quoted: str) -> None:
    assert _state(output, quoted) == NOT_FOUND


@pytest.mark.parametrize("quoted", ["111111", "1" * 2000, "…111111 x", "a 1111112"])
def test_a_text_of_one_digit_is_read_at_once(quoted: str) -> None:
    lines = "1" * 2_000_000
    assert_under(lambda: LinesRead(_entries(), lines).state_of("ev_0001", quoted), 0.5)


@pytest.mark.parametrize("text", ["Привет мир", "Ärger über", "設定ファイル名", "𠮷野家 Quelle"])
def test_a_text_the_entry_writes_by_its_characters_numbers_is_found(text: str) -> None:
    assert "\\u" in json.dumps({"a": text})
    assert _state(json.dumps({"a": text}), text) == FOUND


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


def _report(evidence: str, entries: EntryTexts | None, pack: str = PACK) -> MalwareReport:
    claim = ClaimEvidence(claim="It retries.", evidence_ref=evidence, confidence=0.5)
    report = MalwareReport(identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64)))
    # The pack is written of the entries the pipeline called for itself.
    caller = "pipeline" if pack else "static"
    report.evidence_index = [EvidenceIndexRow(id="ev_0001", agent=caller, tool="read")]
    isr = AgentISR(agent_id="static", domain="static", claims=[claim])
    record_claims(report, {"static": isr})
    record_quoted_lines(report, entries, pack)
    return report


def test_the_bundle_prints_what_was_found_and_the_analyst_report_does_not() -> None:
    report = _report(
        '[ev_0001] "iVar1 = Open(a, 0x20)"; [ev_0001] "MaxRetries (REG_DWORD) = 7"; '
        'NOT IN: [ev_0002] "nothing of it"',
        _entries(),
    )

    bundle = MarkdownRenderer(layout=BUNDLE).render(report)
    assert "quoted lines: 1 found, 1 not found (ev_0001)" in bundle
    assert bundle.count(quoted_lines_rule(True)) == 1
    analyst = MarkdownRenderer(layout=ANALYST).render(report)
    assert "quoted line" not in analyst
    (row,) = report.model_dump(mode="json")["claims_in_force"]
    assert row["quoted_lines"] == [
        {"entry_id": "ev_0001", "state": "found"},
        {"entry_id": "ev_0001", "state": "not found"},
    ]


def test_the_bundle_says_of_a_line_that_only_the_pack_holds_it() -> None:
    bundle = MarkdownRenderer(layout=BUNDLE).render(
        _report('[ev_0001] "3 values, of which MaxRetries"; [ev_0001] "= 5"', _entries())
    )

    assert (
        "quoted lines: 1 found only in the triage pack (ev_0001), 1 not compared (ev_0001)"
    ) in bundle
    assert "only in the triage pack means" in quoted_lines_rule(True)
    assert "not compared means" in quoted_lines_rule(True)


def test_the_explanation_names_the_pack_only_where_the_run_has_one() -> None:
    bundle = MarkdownRenderer(layout=BUNDLE).render(
        _report('[ev_0001] "iVar1 = Open(a, 0x20)"', _entries(), pack="")
    )

    assert bundle.count(quoted_lines_rule(False)) == 1
    assert "pack" not in quoted_lines_rule(False)
    for pack in (True, False):
        assert "grouped in another way than there may be not found" in quoted_lines_rule(pack)


@pytest.mark.parametrize("evidence", ["[ev_0001]", 'the row "MaxRetries" of it'])
def test_a_claim_that_quotes_no_entry_s_line_has_no_mark(evidence: str) -> None:
    report = _report(evidence, _entries())

    assert "quoted_lines" not in report.model_dump(mode="json")["claims_in_force"][0]
    assert "A line a claim quotes" not in MarkdownRenderer(layout=BUNDLE).render(report)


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


@pytest.mark.parametrize(
    "piece", ["ab ab ", "x\n", "}", "\\u0041", "\\" * 80, "1,234", "ab1 ", "4d "]
)
def test_the_cost_grows_with_the_texts_searched(piece: str) -> None:
    held = _entries()
    assert_scales(
        lambda n: piece * n,
        4000,
        lambda pack: LinesRead(held, pack).state_of("ev_0001", "ab … cd; ef gh"),
    )
