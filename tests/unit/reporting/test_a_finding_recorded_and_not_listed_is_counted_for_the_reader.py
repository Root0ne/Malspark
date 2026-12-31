"""A finding of a check more often wrong than right is counted for a reader and not listed.

``validation.RECORDED_NOT_LISTED`` names the codes. The run's record keeps each
finding whole and ``by_code`` counts it. The report, its technique rows, the run
summary's text, its log line, the command line and the console list the other
findings, and say beside them how many were recorded and not listed.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from malspark.analysis.run_summary import RunSummaryBuilder, summary_counts_line
from malspark.cli import _print_run_summary_inline
from malspark.pipeline.validation import (
    CLAIM_DOES_NOT_DESCRIBE_CODE,
    OPENS_NO_TURN_OF_ITS_OWN,
    RECORDED_NOT_LISTED,
    Violation,
    listed_findings,
    not_listed_clause,
    validation_metrics,
)
from malspark.reporting.renderers.markdown import _ROW_WORDS, MarkdownRenderer
from tests.unit.reporting._report_shapes import rich_report

OTHER = "attck.absence_claim"
CLAUSE = (
    f"3 findings of `{CLAIM_DOES_NOT_DESCRIBE_CODE}` "
    "(full text in `validation.unresolved` of the run summary JSON)"
)

ROWS = [
    {
        "agent": "static",
        "code": CLAIM_DOES_NOT_DESCRIBE_CODE,
        "message": "CLAIM 'opens a window' carries TECHNIQUE T1055 Process Injection.",
        "subject": "T1055",
        "count": "2",
    },
    {
        "agent": "static",
        "code": OTHER,
        "message": "TECHNIQUE T1055 is on a claim that reads as absence.",
        "subject": "T1055",
    },
    {
        "agent": "dynamic",
        "code": CLAIM_DOES_NOT_DESCRIBE_CODE,
        "message": "CLAIM 'closes a window' carries TECHNIQUE T1547.001.",
        "subject": "T1547.001",
    },
]
SUMMARY = {"validation": {"retries": 1, "unresolved": ROWS}}


def _report(*rows: dict[str, str]) -> str:
    report = rich_report()
    report.run_summary["validation"]["unresolved"] = list(rows)
    return MarkdownRenderer().render(report)


def _validation(markdown: str) -> str:
    """The line that counts the findings, and the list under it."""
    return markdown[markdown.index("**Validation:**") :].split("\n\n**", 1)[0]


class TestTheRecord:
    def test_the_finding_is_kept_whole_and_counted(self) -> None:
        found = Violation(code=CLAIM_DOES_NOT_DESCRIBE_CODE, message="m", subject="T1055")
        metrics = validation_metrics(0, [("static", found), ("static", found)])

        assert metrics["by_code"] == {CLAIM_DOES_NOT_DESCRIBE_CODE: 2}
        assert [(row["code"], row["message"], row["count"]) for row in metrics["unresolved"]] == [
            (CLAIM_DOES_NOT_DESCRIBE_CODE, "m", "2")
        ]

    def test_a_check_that_is_not_listed_opens_no_turn_either(self) -> None:
        assert CLAIM_DOES_NOT_DESCRIBE_CODE in RECORDED_NOT_LISTED
        assert RECORDED_NOT_LISTED <= OPENS_NO_TURN_OF_ITS_OWN


class TestTheHelpers:
    def test_the_others_are_listed_as_they_are(self) -> None:
        assert listed_findings(ROWS) == [ROWS[1]]

    def test_what_is_left_out_is_counted_by_its_folded_count(self) -> None:
        assert not_listed_clause(ROWS) == CLAUSE
        assert not_listed_clause(ROWS[2:]).startswith("1 finding of ")
        assert not_listed_clause([ROWS[1]]) == not_listed_clause([]) == ""


class TestTheReport:
    def test_it_is_counted_apart_and_not_listed(self) -> None:
        said = _validation(_report(*ROWS))

        assert "1 finding(s) left unresolved" in said
        assert f"; recorded, not listed: {CLAUSE}" in said
        assert f"`{OTHER}` (static)" in said
        assert "opens a window" not in said and "closes a window" not in said

    def test_it_is_no_doubt_beside_the_technique(self) -> None:
        markdown = _report(*ROWS)
        about = re.compile(r"\| T1(055|547\.001) \|")
        rows = [line for line in markdown.splitlines() if about.search(line)]

        assert len(rows) >= 2
        assert any(f"unresolved: {_ROW_WORDS[OTHER]}" in row for row in rows)
        assert not any(_ROW_WORDS[CLAIM_DOES_NOT_DESCRIBE_CODE] in row for row in rows)

    def test_a_run_without_one_reads_as_it_did(self) -> None:
        assert "not listed" not in _validation(_report(ROWS[1]))


class TestTheRunSummary:
    def test_its_text_counts_it_apart_and_does_not_list_it(self) -> None:
        built = RunSummaryBuilder(start_time=0.0).set_validation(
            {"retries": 1, "by_code": {}, "unresolved": ROWS}
        )
        text = built.build().to_markdown()

        assert "| Unresolved findings | 1 |" in text
        assert f"| Recorded, not listed | {CLAUSE} |" in text
        assert "reads as absence" in text and "opens a window" not in text

    def test_with_nothing_else_left_no_list_is_opened(self) -> None:
        built = RunSummaryBuilder(start_time=0.0).set_validation(
            {"retries": 0, "by_code": {}, "unresolved": [ROWS[0]]}
        )
        text = built.build().to_markdown()

        assert "| Unresolved findings | 0 |" in text
        assert "Still wrong after the retry" not in text

    def test_the_log_line_says_what_the_report_says(self) -> None:
        assert summary_counts_line(SUMMARY).endswith(f"unresolved=1, not listed={CLAUSE}")
        assert summary_counts_line({}).endswith("unresolved=0")


def test_the_command_line_counts_it_apart(capsys: pytest.CaptureFixture[str]) -> None:
    _print_run_summary_inline(SUMMARY)
    said = capsys.readouterr().out

    assert f"1 feedback retry | 1 unresolved | recorded, not listed: {CLAUSE}" in said
    assert "reads as absence" in said and "opens a window" not in said


def test_the_console_leaves_out_the_same_codes() -> None:
    rows = Path(__file__).resolve().parents[3] / "apps/web/src/lib/validationRows.ts"
    text = rows.read_text(encoding="utf-8")
    opened = text.index("const RECORDED_NOT_LISTED")
    body = text[text.index("[", opened) : text.index("]", opened)]

    assert set(re.findall(r'"([^"]+)"', body)) == RECORDED_NOT_LISTED
