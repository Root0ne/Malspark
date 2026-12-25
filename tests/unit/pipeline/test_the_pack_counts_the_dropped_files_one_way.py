"""The pack's dropped-files line and its section index count one list alike.

The rows of the platform's own launcher are no files of the run: the view lists them apart,
and the index numbers every row. Both lines state the same split, no row is taken away, and
every id still opens its row. A list without a launcher's row is counted as it always was.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.analysis.sandbox_sections import section_index
from malspark.pipeline.triage_pack import _sandbox_dropped, _sandbox_sections
from malspark.providers.sandbox_tools import sandbox_dropped_files, sandbox_items
from malspark.schemas.sandbox_report import LINEAGE_KEY, LINEAGE_LAUNCHER

LAUNCHER = [
    {"name": "launch.ps1", "sha256": "a" * 64, LINEAGE_KEY: LINEAGE_LAUNCHER},
    {"name": "host-1", "addr": 4096, "length": 10, LINEAGE_KEY: LINEAGE_LAUNCHER},
]
FILE = {"name": "note.txt", "sha256": "b" * 64}
REGION = {"name": "dump-1", "addr": 8192, "length": 10}


def _lines(rows: list[dict[str, Any]], detonation: str) -> tuple[str, str]:
    """The dropped-files line, and the ``dropped`` part of the section index's line."""
    report = {"dropped_files": rows}
    index = _sandbox_sections(section_index(report, None, detonation))
    (part,) = [p for p in index.split("; ") if p.startswith("`dropped`")]
    return _sandbox_dropped(sandbox_dropped_files(report)), part


@pytest.mark.parametrize(
    ("rows", "words", "ids"),
    [
        (LAUNCHER, "0 files, and 2 more of the platform's launcher", "2 (drop:1 to drop:2)"),
        (LAUNCHER[:1], "0 files, and 1 more of the platform's launcher", "1 (drop:1)"),
        (
            [FILE, *LAUNCHER],
            "1 files, and 2 more of the platform's launcher",
            "3 (drop:1 to drop:3)",
        ),
        (
            [*LAUNCHER, FILE, REGION],
            "1 files and 1 memory regions, and 2 more of the platform's launcher",
            "4 (drop:1 to drop:4)",
        ),
    ],
    ids=["only the launcher's", "one of the launcher's", "both", "both and a region"],
)
def test_both_lines_state_the_same_split(rows: list[dict[str, Any]], words: str, ids: str) -> None:
    line, index = _lines(rows, "d2")

    assert line == words
    assert index == f"`dropped` {ids}: {words}"


@pytest.mark.parametrize("detonation", ["", "d2"])
def test_a_list_without_a_launcher_s_row_is_counted_as_it_was(detonation: str) -> None:
    assert _lines([FILE, FILE], detonation) == ("2 files", "`dropped` 2 (drop:1 to drop:2)")
    assert _lines([], detonation) == ("0 files", "`dropped` 0")
    row = section_index({"dropped_files": [FILE]}, None, detonation)["sections"]["dropped"]
    assert row == {"items": 1, "prefix": "drop"}


def test_every_id_still_opens_its_row() -> None:
    rows = [FILE, *LAUNCHER]
    opened = sandbox_items({"dropped_files": rows}, "dropped", ids=["drop:1", "drop:2", "drop:3"])

    assert [item["fields"]["name"] for item in opened["items"]] == [r["name"] for r in rows]
