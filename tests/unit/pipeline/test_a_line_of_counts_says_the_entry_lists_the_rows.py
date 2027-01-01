"""A pack line that only counts a sandbox's rows says how many of them its entry lists.

With counts alone, a reader of the pack took the entry to hold no more. Every value is made up.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.pipeline.triage_pack import render_pack
from malspark.providers.sandbox_tools import sandbox_dropped_files, sandbox_network
from malspark.schemas.evidence import LedgerEntry, build_entry
from malspark.schemas.sandbox_report import LINEAGE_KEY, LINEAGE_LAUNCHER

FILE = {"name": "note.txt", "sha256": "b" * 64}
REGION = {"name": "dump-1", "addr": 8192, "length": 10}
LAUNCHER = {"name": "launch.ps1", "sha256": "a" * 64, LINEAGE_KEY: LINEAGE_LAUNCHER}


def _entry(tool: str, answer: dict[str, Any], **args: Any) -> LedgerEntry:
    return build_entry(
        entry_id="ev_0001",
        seq=1,
        agent="pipeline",
        tool=tool,
        args=args,
        server="pipeline",
        output=json.dumps({**args, **answer}),
    )


def _dropped(answer: dict[str, Any]) -> str:
    return render_pack([_entry("sandbox_dropped_files", answer)], 0)


@pytest.mark.parametrize(
    ("rows", "said"),
    [
        (
            [FILE, REGION],
            "1 files and 1 memory regions; all with no process read; the entry lists all 2 rows",
        ),
        ([FILE], "1 files; all with no process read; the entry lists the row"),
        (
            [FILE, REGION, LAUNCHER],
            "1 files and 1 memory regions, and 1 more rows left by the platform's own launcher; "
            "2 with no process read; the entry lists all 3 rows",
        ),
        ([], "0 files"),
    ],
    ids=["two kinds", "one row", "the launcher's too", "none"],
)
def test_the_dropped_files_line(rows: list[dict[str, Any]], said: str) -> None:
    answer = sandbox_dropped_files({"dropped_files": rows})

    assert _dropped(answer) == f"[ev_0001] sandbox dropped files: {said}"


def test_a_page_of_the_rows_is_said_to_be_one() -> None:
    answer = {"dropped": [FILE] * 3, "total": 1200}

    assert _dropped(answer).endswith("; the entry lists 3 of the 1,200 rows")


@pytest.mark.parametrize(
    "answer",
    [
        {"total": 12},
        {"dropped": [], "total": 12},
        {"dropped": [FILE], "total": "many"},
        {"dropped": [FILE] * 3, "total": 3, "read_in_part": ["dropped_files"]},
        {"dropped": [FILE] * 3, "total": 0},
        {"dropped": [FILE] * 2, "files": [FILE] * 2, "total": 2},
    ],
)
def test_an_entry_whose_rows_the_count_does_not_tell_says_nothing_of_it(
    answer: dict[str, Any],
) -> None:
    assert "the entry lists" not in _dropped(answer)


def test_an_entry_the_platform_cut_says_nothing_of_it() -> None:
    entry = _entry("sandbox_dropped_files", {"dropped": [FILE, FILE]})
    cut = entry.model_copy(update={"truncated": True})

    assert "the entry lists" in render_pack([entry], 0)
    assert "the entry lists" not in render_pack([cut], 0)


def test_the_network_line() -> None:
    flow = {"src": "192.0.2.1", "dst": "192.0.2.7", "dport": 443}
    answer = sandbox_network({"network": {"tcp": [flow, {**flow, "dport": 80}]}})
    line = render_pack([_entry("sandbox_network", answer)], 0)

    assert "tcp 2" in line and line.endswith("; the entry lists all 2 rows")


@pytest.mark.parametrize("args", [{}, {"detonation": "d2"}], ids=["the job's own", "a later one"])
def test_it_is_said_in_the_room_left_and_costs_no_other_word(args: dict[str, Any]) -> None:
    answer = sandbox_dropped_files({"dropped_files": [FILE, REGION]})
    entry = _entry("sandbox_dropped_files", answer, **args)
    whole = render_pack([entry], 4_000)
    said = "; the entry lists all 2 rows"

    assert whole.endswith(f"1 memory regions; all with no process read{said}")
    assert render_pack([entry], 0) == whole == render_pack([entry], len(whole))
    assert render_pack([entry], len(whole) - 1) == whole.removesuffix(said)
