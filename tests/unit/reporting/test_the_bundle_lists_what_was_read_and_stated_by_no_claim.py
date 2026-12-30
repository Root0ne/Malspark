"""The evidence bundle lists what an analyst read and no claim states; the report says nothing.

Every name and value here is made up for the test.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from malspark.analysis.run_summary import RunSummaryBuilder
from malspark.reporting.models import FileHashes, MalwareReport, SampleIdentity
from malspark.reporting.renderers.bundle import LOOKS_TITLE, render_products

RECORD: dict[str, Any] = {
    "asked_at_most": 2,
    "questions": [
        {
            "asked": 1,
            "items": [
                {
                    "item": "A",
                    "kind": "texts",
                    "what": "0x401000",
                    "count": 2,
                    "entries": ["ev_0003"],
                    "quoted": ['"the lamp | is <b>lit</b>"'],
                    "outcome": "declined",
                    "reason": "help text",
                },
                {
                    "item": "B",
                    "kind": "sandbox",
                    "what": "8 of 9 command line(s) of stopper.exe",
                    "count": 8,
                    "entries": ["ev_0005"],
                    "outcome": "open",
                },
                {"item": "C", "kind": "gaps", "what": "0x402000", "outcome": "it was opened"},
            ],
            "no_room": 0,
        }
    ],
    "not_put": 3,
    "dropped_values": [
        {"value": '"lamp.ini"', "entry": "ev_0003", "outcome": "declined", "reason": "misread"}
    ],
    "dropped_not_asked": 1,
    "dropped_waiting": [{"value": '"wick.dat"', "entry": "ev_0004"}],
}


def _report(record: Any) -> MalwareReport:
    row = {"loops": 1, **({"open_looks": record} if record is not None else {})}
    return MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="ab" * 32), file_name="sample.exe"),
        generated_at=datetime(2026, 1, 1, tzinfo=UTC),
        run_summary={"budget": {"my_reader": row}},
    )


def test_the_bundle_says_the_counts_and_the_open_and_declined_items() -> None:
    products = render_products(_report(RECORD))

    (part,) = [p for p in products.bundle_markdown.split("\n## ") if LOOKS_TITLE in p]
    assert "3 item(s), 1 closed by a claim or an entry, 1 declined, 1 open" in part
    assert "at most 2; the bound is on the question, not on the analyst's calls" in part
    assert "declined (help text)" in part and "<b>" not in part
    assert "8 of 9 command line" in part and "0x402000" not in part
    assert "3 item(s) open at its last turn were not put to it" in part
    assert (
        "1 asked about, 1 not asked (at most 8 a turn, and only beside" in part
        and "misread" in part
        and "wick" in part
    )
    assert LOOKS_TITLE in products.bundle_html and LOOKS_TITLE in products.bundle_json


def test_an_item_closed_in_part_says_how_much_of_it() -> None:
    row = {"item": "A", "kind": "sandbox", "what": "81 command line(s) of stopper.exe"}
    row |= {"count": 81, "closed": 1, "outcome": "a claim states it", "entries": ["ev_0005"]}
    row |= {"reason": "the rest is alike"}
    record = {**RECORD, "questions": [{"asked": 1, "items": [row]}]}

    (part,) = [
        p
        for p in render_products(_report(record)).bundle_markdown.split("\n## ")
        if LOOKS_TITLE in p
    ]
    assert "1 closed by a claim or an entry (1 of them in part), 0 declined, 0 open" in part
    assert "1 of 81 stated by a claim (the rest is alike)" in part


def test_the_analyst_report_says_nothing_of_it() -> None:
    held, none = render_products(_report(RECORD)), render_products(_report(None))

    assert LOOKS_TITLE not in held.report_markdown
    assert held.report_markdown == none.report_markdown


def test_a_run_without_a_record_prints_no_block() -> None:
    assert LOOKS_TITLE not in render_products(_report(None)).bundle_markdown
    assert LOOKS_TITLE not in render_products(_report("not a record")).bundle_markdown


def test_the_summary_keeps_an_analyst_s_last_record() -> None:
    rows = [{"open_looks": {"not_put": 1}}, {"steps_used": 1}, {"open_looks": RECORD}]
    builder = RunSummaryBuilder(0.0).set_budget({"my_reader": rows, "other": [{"steps_used": 1}]})

    budget = builder.build().to_dict()["budget"]
    assert budget["my_reader"]["open_looks"] == RECORD
    assert "open_looks" not in budget["other"]


def test_a_turn_that_put_no_list_and_what_was_said_without_a_claim_are_told() -> None:
    row = {"item": "A", "kind": "texts", "what": "0x401000", "count": 1, "outcome": "open"}
    row |= {"entries": ["ev_0005"], "said": "only its help text"}
    record = {**RECORD, "not_run": "no tools", "questions": [{"asked": 1, "items": [row]}]}

    (part,) = [
        p
        for p in render_products(_report(record)).bundle_markdown.split("\n## ")
        if LOOKS_TITLE in p
    ]
    assert "Asked 1 time(s)" in part and "Not put at a turn it was due: no tools." in part
    assert ": open, said of it without a claim: only its help text" in part
