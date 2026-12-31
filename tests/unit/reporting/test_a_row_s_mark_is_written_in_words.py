"""A mark a check leaves on a table row says what it found in words, never by the check's code."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from malspark.pipeline import validation
from malspark.pipeline.validation import (
    STATED_VALUE_UNHELD_CODE,
    UNCITED_CONFIGURATION_CODE,
    UNCITED_IDENTIFIER_CODE,
)
from malspark.reporting.renderers.markdown import _OTHER_ROW_WORDS, _ROW_WORDS, MarkdownRenderer
from tests.unit.reporting._report_shapes import rich_report

TECHNIQUE_CODES = sorted(
    {
        value
        for name, value in vars(validation).items()
        if name.endswith("_CODE") and isinstance(value, str) and value.startswith("attck.")
    }
    | {"stix.credit_without_claim"}
)


def _rows(code: str) -> list[str]:
    report = rich_report()
    report.run_summary["validation"]["unresolved"].append(
        {"agent": "static", "code": code, "message": "TECHNIQUE T1055 …", "subject": "T1055"}
    )
    text = MarkdownRenderer().render(report)
    return [line for line in text.splitlines() if "| T1055 |" in line]


def test_every_check_of_a_technique_has_its_words() -> None:
    assert len(TECHNIQUE_CODES) > 5
    assert set(TECHNIQUE_CODES) <= set(_ROW_WORDS)
    assert {STATED_VALUE_UNHELD_CODE, UNCITED_CONFIGURATION_CODE, UNCITED_IDENTIFIER_CODE} <= set(
        _ROW_WORDS
    )


def test_the_words_are_plain() -> None:
    for words in [*_ROW_WORDS.values(), _OTHER_ROW_WORDS]:
        assert len(words) <= 60 and not re.search(r"[a-z]\.[a-z]|_|;|\|", words), words


@pytest.mark.parametrize("code", [*TECHNIQUE_CODES, "attck.a_check_of_tomorrow"])
def test_no_technique_row_prints_a_code(code: str) -> None:
    rows = _rows(code)
    assert rows and not any(code in row or "attck." in row for row in rows)
    if code == "attck.a_check_of_tomorrow":
        assert any(f"unresolved: {_OTHER_ROW_WORDS}" in row for row in rows)


def test_the_console_writes_the_same_words() -> None:
    prose = Path(__file__).parents[3] / "apps/web/src/components/analysis/reportProse.ts"
    if not prose.is_file():
        pytest.skip("the console's sources are not in this tree")
    (block,) = re.findall(r"const ROW_WORDS = \{\n(.*?)\n\};", prose.read_text("utf-8"), re.DOTALL)
    written = dict(re.findall(r'^  "([^"]+)": "([^"]+)",$', block, re.MULTILINE))

    assert len(written) == len(block.splitlines()) >= 2
    assert written.items() <= _ROW_WORDS.items()
