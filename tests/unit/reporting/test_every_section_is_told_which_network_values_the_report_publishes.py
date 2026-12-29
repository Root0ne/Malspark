"""A section's writer is told which network values the report publishes, with the reason.

Its facts hold what the parsers read and the sandbox recorded: a guest's own
traffic stood there with no word that it is not published, and the addresses the
sandbox extracted from a note, which the report publishes, stood in none of them.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

import pytest

from malspark.reporting import composer
from malspark.reporting.composer import (
    NOT_IN_THE_LIST,
    PUBLISHED_INDICATOR_CHARS,
    PUBLISHED_INDICATOR_ENTRIES,
    PUBLISHED_INDICATORS_HEADING,
    PUBLISHED_INDICATORS_LISTED,
    ReportComposer,
    _published_indicators,
)
from malspark.reporting.models import (
    ConsolidatedIOC,
    MalwareReport,
    NetworkDomain,
    NetworkIOCs,
    TechnicalSubsection,
)
from malspark.reporting.narrative_agent import PublishedAnswers, published_answers
from malspark.schemas.evidence import ENTRY_ID_RE
from tests.unit._extracted_runs import CHAT, LEAK, NOTE_ITEM, WALLET_SHOP, entry, report_of


def _row(value: str, answer: str, kind: str = "url", **over: Any) -> ConsolidatedIOC:
    return ConsolidatedIOC(type=kind, kind=kind, value=value, published=answer, **over)


def _said(*rows: ConsolidatedIOC) -> str:
    report = report_of(entry("ev_0003", [NOTE_ITEM]))
    return _published_indicators(published_answers(report, rows=list(rows)))


def test_each_published_value_stands_with_its_kind_its_reason_and_its_entries() -> None:
    said = _said(
        _row("http://a.example7731.com/x", "yes: extracted, ev_0003", evidence_ids=["ev_0003"]),
        _row("c.example7731.com", "yes: its host", "domain", evidence_ids=["ev_0003", "ev_0009"]),
        _row("b.example7731.com", "no: a guest's own traffic", "domain"),
        _row("198.51.100.7", "yes", "ip"),
        _row("C:\\x.exe", "yes: the judge kept it", "path"),
    )

    assert said.splitlines() == [
        PUBLISHED_INDICATORS_HEADING,
        '- url "http://a.example7731.com/x": "extracted, ev_0003"',
        '- domain "c.example7731.com": "its host" [ev_0003, ev_0009]',
        '- ip "198.51.100.7"',
        NOT_IN_THE_LIST,
    ]
    assert "not in this list was read or recorded in this run and is not published" in (
        NOT_IN_THE_LIST
    )


def test_a_run_that_publishes_none_says_so_and_one_without_a_value_says_nothing() -> None:
    none = _said(_row("b.example7731.com", "no: a guest's own traffic", "domain"))
    assert none.splitlines() == [
        PUBLISHED_INDICATORS_HEADING,
        "- none; this run publishes no network indicator.",
        NOT_IN_THE_LIST,
    ]
    assert _said(_row("C:\\x.exe", "yes: the judge kept it", "path")) == ""
    assert _published_indicators(PublishedAnswers(table={})) == ""
    # A table that could not be read, and a composer no report was handed to.
    assert _published_indicators(composer._table_not_read) == ""
    assert _published_indicators(None) == ""


def test_past_the_bound_the_rest_is_counted_and_no_value_is_said_to_be_unpublished() -> None:
    count = PUBLISHED_INDICATORS_LISTED + 1_234
    said = _said(*(_row(f"http://h{n}.example7731.com/", "yes: kept") for n in range(count)))

    assert len(said.splitlines()) == PUBLISHED_INDICATORS_LISTED + 2
    assert said.endswith(
        "- and 1,234 more, published and not listed here: a network value that is not in this "
        "list may be one of them"
    )
    assert NOT_IN_THE_LIST not in said


def test_a_long_value_and_a_long_reason_stand_by_their_head_and_their_length() -> None:
    value, why = "http://a.example7731.com/" + "x" * 20_000, "kept " + "y" * 9_000
    line = _said(_row(value, f"yes: {why}")).splitlines()[1]

    assert line == (
        f'- url "{value[:PUBLISHED_INDICATOR_CHARS]}" (its first 300 of 20,025 characters): '
        f'"{why[:PUBLISHED_INDICATOR_CHARS]}" (its first 300 of 9,005 characters)'
    )


def test_a_reason_cut_short_names_whole_entry_ids_and_the_others_stand_beside_it() -> None:
    ids = [f"ev_{n:04}" for n in range(50, 85)]
    why = ", ".join(["the sandbox extracted it", *ids])
    line = _said(_row("http://a.example7731.com/", f"yes: {why}", evidence_ids=ids)).splitlines()[1]

    written, _, beside = line.partition(" characters) [")
    assert len(why) > PUBLISHED_INDICATOR_CHARS and f" of {len(why)}" in written
    held = ENTRY_ID_RE.findall(written)
    assert held == ids[: len(held)] and len(held) > 25
    assert beside == ", ".join(ids[len(held) :]) + "]"


@pytest.mark.parametrize("lead", range(7))
def test_no_entry_id_is_cut_where_no_word_ends_near_the_bound(lead: int) -> None:
    ids = [f"ev_{n:04}" for n in range(1, 61)]
    why = "read:" + "." * lead + "/".join(ids)
    line = _said(_row("a.example7731.com", f"yes: {why}", "domain", evidence_ids=ids)).splitlines()

    written, _, beside = line[1].partition(" characters) [")
    held = ENTRY_ID_RE.findall(written)
    assert "ev_" not in ENTRY_ID_RE.sub("", written)
    assert held == ids[: len(held)] and len(held) > 30
    assert beside.startswith(", ".join(ids[len(held) :][:PUBLISHED_INDICATOR_ENTRIES]))


def test_past_ten_entries_the_rest_is_counted() -> None:
    ids = [f"ev_{n:04}" for n in range(1, 1_213)]
    line = _said(_row("a.example7731.com", "yes: kept", "domain", evidence_ids=ids)).splitlines()[1]
    assert line == (
        f'- domain "a.example7731.com": "kept" [{", ".join(ids[:PUBLISHED_INDICATOR_ENTRIES])} '
        "and 1,202 more]"
    )


def test_the_head_of_every_section_holds_what_the_sandbox_extracted() -> None:
    report: MalwareReport = report_of(entry("ev_0003", [NOTE_ITEM]))
    report.network = NetworkIOCs(domains=[NetworkDomain(fqdn="time.example.org", source="strings")])
    writer = ReportComposer(llm=MagicMock())
    writer._answers = published_answers(report)

    heads = {
        section: "\n\n".join(
            writer._whole_request(
                section,
                writer._bundle(section, report, None),
                report,
                None,
                TechnicalSubsection,
                "Write it.",
            ).head
        )
        for section in ("configuration", "communications", "command_and_control", "mitigations")
    }

    for head in heads.values():
        assert PUBLISHED_INDICATORS_HEADING in head
        assert f'- url "{CHAT}": ' in head and f'- url "{LEAK}": ' in head
        assert "ev_0003" in head
        # Read or recorded, and not published: left to the facts, which name it.
        assert WALLET_SHOP not in head and "time.example.org" not in head
    assert len(set(heads.values())) == 1
