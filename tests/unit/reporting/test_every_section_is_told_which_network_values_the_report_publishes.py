"""A section's writer is told which network values the report publishes, with the reason.

Its facts hold what the parsers read and the sandbox recorded: a guest's own
traffic stood there with no word that it is not published, and the addresses the
sandbox extracted from a note, which the report publishes, stood in none of them.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

from malspark.reporting import composer
from malspark.reporting.composer import (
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
    ]
    assert "is not listed here was read or recorded in this run and is not published" in (
        PUBLISHED_INDICATORS_HEADING
    )


def test_a_run_that_publishes_none_says_so_and_one_without_a_value_says_nothing() -> None:
    assert _said(_row("b.example7731.com", "no: a guest's own traffic", "domain")).endswith(
        "- none; this run publishes no network indicator."
    )
    assert _said(_row("C:\\x.exe", "yes: the judge kept it", "path")) == ""
    assert _published_indicators(PublishedAnswers(table={})) == ""
    # A table that could not be read, and a composer no report was handed to.
    assert _published_indicators(composer._table_not_read) == ""
    assert _published_indicators(None) == ""


def test_past_the_bound_the_rest_is_counted() -> None:
    count = PUBLISHED_INDICATORS_LISTED + 1_234
    said = _said(*(_row(f"http://h{n}.example7731.com/", "yes: kept") for n in range(count)))

    assert len(said.splitlines()) == PUBLISHED_INDICATORS_LISTED + 2
    assert said.endswith("- and 1,234 more, not listed here")


def test_the_head_of_every_section_holds_what_the_sandbox_extracted() -> None:
    report: MalwareReport = report_of(entry("ev_0003", [NOTE_ITEM]))
    report.network = NetworkIOCs(domains=[NetworkDomain(fqdn="time.example.org", source="strings")])
    writer = ReportComposer(llm=MagicMock())
    writer._answers = published_answers(report)

    heads = {
        section: "\n\n".join(
            writer._head_for(
                section,
                writer._bundle(section, report, None),
                report,
                None,
                TechnicalSubsection,
                "Write it.",
            )[0]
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
