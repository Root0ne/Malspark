"""The pack's dropped-files line, its section index and its directed-text step count one list alike.

The rows of the platform's own launcher are no files of the run: the view lists them apart,
and the index numbers every row. All three state the same split, no row is taken away, and
every id still opens its row. A list without a launcher's row is counted as it always was, and
the directed-text step names a list of files alone as it always did.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.analysis.sandbox_sections import section_index
from malspark.pipeline.triage_pack import (
    DROPPED_SOURCE,
    _sandbox_dropped,
    _sandbox_sections,
    directed_text_answer,
)
from malspark.providers.sandbox_tools import sandbox_dropped_files, sandbox_items
from malspark.schemas.sandbox_report import LINEAGE_KEY, LINEAGE_LAUNCHER

LAUNCHER = [
    {"name": "launch.ps1", "sha256": "a" * 64, LINEAGE_KEY: LINEAGE_LAUNCHER},
    {"name": "host-1", "addr": 4096, "length": 10, LINEAGE_KEY: LINEAGE_LAUNCHER},
]
FILE = {"name": "note.txt", "sha256": "b" * 64}
LEFT = "more rows left by the platform's own launcher"
REGION = {"name": "dump-1", "addr": 8192, "length": 10}


def _lines(rows: list[dict[str, Any]], detonation: str) -> tuple[str, str]:
    """The dropped-files line, and the ``dropped`` part of the section index's line."""
    report = {"dropped_files": rows}
    index = _sandbox_sections(section_index(report, None, detonation))
    (part,) = [p for p in index.split("; ") if p.startswith("`dropped`")]
    return _counted(report), part


def _counted(report: dict[str, Any], normalised_by: Any = None) -> str:
    """The count the dropped-files line starts with, without whose the rows are."""
    line = _sandbox_dropped(sandbox_dropped_files(report, normalised_by=normalised_by))
    return line.split("; ")[0]


@pytest.mark.parametrize(
    ("rows", "words", "ids"),
    [
        (LAUNCHER, f"0 files, and 2 {LEFT}", "2 (drop:1 to drop:2)"),
        (LAUNCHER[:1], f"0 files, and 1 {LEFT}", "1 (drop:1)"),
        (
            [FILE, *LAUNCHER],
            f"1 files, and 2 {LEFT}",
            "3 (drop:1 to drop:3)",
        ),
        (
            [*LAUNCHER, FILE, REGION],
            f"1 files and 1 memory regions, and 2 {LEFT}",
            "4 (drop:1 to drop:4)",
        ),
        ([FILE, REGION], "1 files and 1 memory regions", "2 (drop:1 to drop:2)"),
    ],
    ids=["only the launcher's", "one of the launcher's", "both", "both and a region", "a region"],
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


def test_all_is_said_only_where_the_line_counts_no_other_rows() -> None:
    def line(rows: list[dict[str, Any]]) -> str:
        return _sandbox_dropped(sandbox_dropped_files({"dropped_files": rows}))

    assert line([FILE, FILE]) == "2 files; all with no process read"
    assert line([FILE, *LAUNCHER]).endswith(f"{LEFT}; 1 with no process read")


def test_every_id_still_opens_its_row() -> None:
    rows = [FILE, *LAUNCHER]
    opened = sandbox_items({"dropped_files": rows}, "dropped", ids=["drop:1", "drop:2", "drop:3"])

    assert [item["fields"]["name"] for item in opened["items"]] == [r["name"] for r in rows]


def _directed(rows: list[dict[str, Any]], normalised_by: Any = None) -> tuple[int, list[str]]:
    """The files the directed-text step counts, and what it names of the list as not read."""
    report = {"dropped": rows}
    answer = directed_text_answer("", None, [], {}, report, normalised_by=normalised_by)
    (scanned,) = [row for row in answer["scanned"] if row["source"] == DROPPED_SOURCE]
    unread = [row["source"] for row in answer["not_scanned"]]
    return scanned["files"], [source for source in unread if "dropped" in source]


@pytest.mark.parametrize(
    ("rows", "files"),
    [([FILE, REGION], 1), (LAUNCHER, 0), ([*LAUNCHER, FILE, REGION], 1)],
    ids=["a region", "only the launcher's", "both and a region"],
)
def test_the_directed_text_step_counts_what_the_line_counts(
    rows: list[dict[str, Any]], files: int
) -> None:
    line = _counted({"dropped": rows})

    assert _directed(rows) == (files, [f"the bytes of the dropped-files list ({line})"])


def test_the_directed_text_step_names_files_alone_as_it_did() -> None:
    assert _directed([FILE, FILE]) == (2, ["the 2 dropped files' bytes"])


def test_the_directed_text_step_reads_a_region_as_the_run_s_reader_declares_it() -> None:
    rows = [FILE, {"kind": "region", "path": "C:\\a.dat"}]
    run = ("triage", "triage", "tasks")
    line = _counted({"dropped": rows}, run)

    assert line == "1 files and 1 memory regions"
    assert _directed(rows, run) == (1, [f"the bytes of the dropped-files list ({line})"])
