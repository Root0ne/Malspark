"""A configuration or identifier row's mark says whether its finding was ever asked.

A finding first raised by the answer to a section's only retry is recorded as
not asked (``"asked": "false"``), but the table rows it names printed the same
mark as a row the model was asked about and kept. The mark reads the row's
record: a finding never asked says so. It is written in words, never as the
finding's code, which a reader of the table cannot read. A row whose value a
cited entry holds only inside a longer run of text is printed as any other, in
both reports, whether its finding was recorded as asked or not: a reader cannot
use such a mark, and the finding stands in the bundle's list.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.pipeline.validation import (
    STATED_VALUE_INSIDE_A_TOKEN_CODE,
    STATED_VALUE_UNHELD_CODE,
    UNCITED_CONFIGURATION_CODE,
    UNCITED_IDENTIFIER_CODE,
)
from malspark.reporting.models import (
    ConfigItem,
    FileHashes,
    HostIdentifier,
    MalwareReport,
    SampleIdentity,
    TechnicalAnalysis,
)
from malspark.reporting.renderers.markdown import MarkdownRenderer

UNHELD = "no record of the value found in the entries cited"
UNCITED = "cites no entry of this run"


def _rendered(*rows: dict[str, Any]) -> tuple[str, str]:
    report = MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64)),
        verdict="Malware",
        technical_analysis=TechnicalAnalysis(
            configuration=[
                ConfigItem(
                    key="Interval",
                    value="7000",
                    how_obtained="decrypted",
                    evidence_refs=["ev_0020"],
                )
            ],
            host_identifiers=[
                HostIdentifier(kind="file name", value="ExampleNote.txt", evidence_refs=["ev_0005"])
            ],
        ),
        run_summary={
            "validation": {"unresolved": [{"agent": "composer:x", **row} for row in rows]}
        },
    )
    text = MarkdownRenderer().render(report)
    config = next(line for line in text.splitlines() if line.startswith("| Interval"))
    host = next(line for line in text.splitlines() if "ExampleNote.txt" in line)
    return config, host


def test_identifier_row_mark_says_not_asked_for_a_finding_born_in_the_retry() -> None:
    _config, host = _rendered(
        {
            "code": STATED_VALUE_UNHELD_CODE,
            "message": "identifier 1 (x: 'y') is in …",
            "asked": "false",
        },
        {
            "code": UNCITED_IDENTIFIER_CODE,
            "message": "identifier 1 cites nothing …",
            "asked": "false",
        },
    )

    assert f"({UNHELD}; not asked)" in host
    assert f"({UNCITED}; not asked)" in host


def test_configuration_row_mark_says_not_asked_for_a_finding_born_in_the_retry() -> None:
    config, _host = _rendered(
        {
            "code": STATED_VALUE_UNHELD_CODE,
            "message": "configuration items 1, 3 are each in none …",
            "asked": "false",
        },
        {
            "code": UNCITED_CONFIGURATION_CODE,
            "message": "configuration item 1 cites nothing …",
            "asked": "false",
        },
    )

    assert f"({UNHELD}; not asked)" in config
    assert f"({UNCITED}; not asked)" in config


def test_a_row_the_model_was_asked_about_keeps_its_mark() -> None:
    config, host = _rendered(
        {"code": STATED_VALUE_UNHELD_CODE, "message": "configuration item 1 (a: 'b') is in …"},
        {"code": STATED_VALUE_UNHELD_CODE, "message": "identifier 1 (a: 'b') is in …"},
    )

    assert f"ev_0020 ({UNHELD})" in config
    assert f"ev_0005 ({UNHELD})" in host
    assert "not asked" not in config + host


def test_one_asked_finding_naming_the_row_makes_its_mark_asked() -> None:
    _config, host = _rendered(
        {"code": STATED_VALUE_UNHELD_CODE, "message": "identifier 1 (a: 'b') is in …"},
        {
            "code": STATED_VALUE_UNHELD_CODE,
            "message": "identifier 1 (a: 'c') is in …",
            "asked": "false",
        },
    )

    assert f"({UNHELD})" in host
    assert "not asked" not in host


def _two_tables(asked: bool) -> MalwareReport:
    flag = {} if asked else {"asked": "false"}
    return MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64)),
        verdict="Malware",
        technical_analysis=TechnicalAnalysis(
            configuration=[
                ConfigItem(
                    key="Interval",
                    value="7000",
                    how_obtained="decrypted",
                    evidence_refs=["ev_0020"],
                ),
                ConfigItem(
                    key="Note",
                    value="ExampleNote.txt",
                    how_obtained="decrypted",
                    evidence_refs=["ev_0020"],
                ),
            ],
            host_identifiers=[
                HostIdentifier(
                    kind="file name",
                    value="ExampleKept.txt",
                    purpose="ransom note",
                    evidence_refs=["ev_0005"],
                ),
                HostIdentifier(
                    kind="file name",
                    value="ExampleRunOn.txt",
                    purpose="ransom note",
                    evidence_refs=["ev_0005"],
                ),
            ],
        ),
        run_summary={
            "validation": {
                "unresolved": [
                    {
                        "agent": "composer:host_identifiers",
                        "code": STATED_VALUE_INSIDE_A_TOKEN_CODE,
                        "message": "identifier 2 (file name: 'ExampleRunOn.txt') stands in …",
                        **flag,
                    },
                    {
                        "agent": "composer:configuration",
                        "code": STATED_VALUE_INSIDE_A_TOKEN_CODE,
                        "message": "configuration item 2 (Note: 'ExampleNote.txt') stands in …",
                        **flag,
                    },
                ]
            }
        },
    )


@pytest.mark.parametrize("asked", [True, False])
def test_a_row_inside_a_run_is_printed_unmarked_in_both_reports(asked: bool) -> None:
    from malspark.reporting.renderers.layout import ANALYST

    report = _two_tables(asked=asked)

    for text in (
        MarkdownRenderer().render(report),
        MarkdownRenderer(layout=ANALYST).render(report),
    ):
        for value in ("ExampleNote.txt", "ExampleKept.txt", "ExampleRunOn.txt"):
            row = next(line for line in text.splitlines() if value in line and "|" in line)
            assert STATED_VALUE_INSIDE_A_TOKEN_CODE not in row and UNHELD not in row
            assert "longer run" not in row
