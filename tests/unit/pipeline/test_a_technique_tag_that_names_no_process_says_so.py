"""A sandbox signature that names no process is offered as that.

The sandbox watches the whole guest. A signature that names no process says that
whose act it describes is not stated: to the agents on its row and in the pack's line.
One that tags a technique stays a source of it, and the judge's summary says so too.
"""

from __future__ import annotations

from typing import Any

from malspark.core.declared_reading import facts_record
from malspark.pipeline.evidence_summary import WHOSE_ACT_NOT_SAID, collect, summarise
from malspark.pipeline.triage_pack import (
    _DETAIL,
    PackDetail,
    _sandbox_dropped,
    _sandbox_signatures,
)
from malspark.providers.sandbox_tools import sandbox_signatures
from malspark.schemas.evidence import LedgerEntry
from malspark.schemas.sandbox_report import (
    IN_TREE_ACTED_ON,
    IN_TREE_ACTING,
    IN_TREE_AS_KEY,
    SAMPLE_TREE_KEY,
    WHOSE_ACT_KEY,
    WHOSE_ACT_NOT_STATED,
    act_not_stated,
)

BARE, MADE, UNTAGGED = "Reads the clock", "Runs a shell", "Sleeps"


def _signature(name: str, technique: str = "", pid: int | None = None) -> dict[str, Any]:
    marks = [] if pid is None else [{"pid": pid}]
    return {"name": name, "ttps": [technique] if technique else [], "marks": marks}


def _view(*signatures: dict[str, Any]) -> dict[str, Any]:
    report = {"behavior": {"processes": []}, "signatures": list(signatures)}
    return sandbox_signatures(report, normalised_by=("cape2", "cape2", ""))


def _entry(view: dict[str, Any]) -> LedgerEntry:
    return LedgerEntry(
        id="ev_0001",
        tool="sandbox_signatures",
        structured=view,
        agent="pipeline",
        source="pack",
        facts=facts_record("sandbox", "sandbox_signatures"),
    )


VIEW = _view(_signature(BARE, "T1124"), _signature(MADE, "T1059", 7), _signature(UNTAGGED))


def test_each_row_that_names_no_process_says_so() -> None:
    assert [WHOSE_ACT_KEY in row for row in VIEW["signatures"]] == [True, False, True]


def test_without_the_report_s_reader_nothing_is_said_of_it() -> None:
    (row,) = sandbox_signatures({"signatures": [_signature(BARE, "T1124")]})["signatures"]
    assert WHOSE_ACT_KEY not in row


def test_a_row_whose_field_may_hold_a_process_says_nothing_of_it() -> None:
    marks = ({"type": "ioc", "process": "a.exe"}, {"type": "ioc", "image_path": "C:\\a.exe"})
    for mark in marks:
        (row,) = _view({**_signature(UNTAGGED, "T1124"), "marks": [mark]})["signatures"]
        assert WHOSE_ACT_KEY not in row
    (row,) = _view({**_signature(UNTAGGED), "marks": [{"type": "file", "ioc": "x"}]})["signatures"]
    assert row[WHOSE_ACT_KEY] == WHOSE_ACT_NOT_STATED


def test_a_row_stored_in_earlier_words_is_read_as_before() -> None:
    row = {"name": BARE, WHOSE_ACT_KEY: "not stated: it names no process"}
    assert f"no process is read of these: {BARE}" in _sandbox_signatures({"signatures": [row]})
    assert not act_not_stated({WHOSE_ACT_KEY: "asked for by the launch arguments"})
    assert not act_not_stated({})


def test_the_pack_s_line_says_it_beside_the_name() -> None:
    line = _sandbox_signatures(VIEW)
    assert f", no process is read of these: {BARE}, {UNTAGGED})" in line
    assert f"({MADE} (by " in line
    placed_by_pid = _sandbox_signatures({"signatures": [{"name": MADE, "pids": ["7"]}]})
    assert f"{MADE} (of a process the sample's tree does not settle, pid 7)" in placed_by_pid


def test_a_name_without_a_note_is_said_to_be_of_the_sample_s_tree() -> None:
    made = {"name": MADE, "pids": ["7"], SAMPLE_TREE_KEY: True, IN_TREE_AS_KEY: IN_TREE_ACTING}
    line = _sandbox_signatures({"signatures": [made, VIEW["signatures"][0]]})
    assert f"{MADE}, no process is read of these: {BARE})" in line
    assert "any other name without a note is of a process in the sample's tree" in line
    # Nothing was read of it, or the tree's process is only the one acted on, by nobody named.
    for other in (
        {"name": UNTAGGED},
        {"name": UNTAGGED, SAMPLE_TREE_KEY: True},
        {"name": UNTAGGED, SAMPLE_TREE_KEY: True, IN_TREE_AS_KEY: IN_TREE_ACTED_ON},
    ):
        line = _sandbox_signatures({"signatures": [made, other, VIEW["signatures"][0]]})
        assert "without a note" not in line


def test_where_names_are_cut_the_number_without_a_process_is_said_first() -> None:
    made = [{"name": f"s{n}", "pids": ["7"], SAMPLE_TREE_KEY: True} for n in range(8)]
    bare = [{"name": f"u{n}", WHOSE_ACT_KEY: WHOSE_ACT_NOT_STATED} for n in range(3)]
    told = _DETAIL.set(PackDetail.at(6))
    try:
        line = _sandbox_signatures({"signatures": made + bare})
    finally:
        _DETAIL.reset(told)
    assert line.startswith("11 signatures, 3 of them with no process read, names as")
    assert "of 11 listed: s0" in line
    assert "without a note" not in line


def test_the_dropped_files_line_says_whose_they_are() -> None:
    rows = [
        {"name": "a", "pids": ["7"], SAMPLE_TREE_KEY: True},
        {"name": "b", "pids": ["9"], SAMPLE_TREE_KEY: False},
        {"name": "c", "pids": ["11"]},
        {"name": "d"},
    ]
    assert _sandbox_dropped({"dropped": rows, "total": 4, "memory_regions": 1}) == (
        "3 files and 1 memory regions; 1 of processes in the sample's tree, 1 of others, "
        "1 of processes whose tree is not settled, 1 with no process read"
    )
    assert _sandbox_dropped({"dropped": rows[3:], "total": 1}).endswith("all with no process read")
    # A page of a longer list says nothing of the rows it does not hold.
    assert "process" not in _sandbox_dropped({"dropped": rows, "total": 9})


def test_the_technique_stays_a_source_and_the_summary_says_whose_act_is_open() -> None:
    ledger = [_entry(VIEW)]
    assert set(collect({}, ledger)) == {"T1124", "T1059"}
    lines = {
        tid: line
        for line in summarise({}, ledger).splitlines()
        for tid in ("T1124", "T1059")
        if tid in line
    }
    assert lines["T1124"].endswith(WHOSE_ACT_NOT_SAID)
    assert WHOSE_ACT_NOT_SAID not in lines["T1059"]


def test_one_signature_that_names_its_process_settles_the_technique() -> None:
    view = _view(_signature(BARE, "T1124"), _signature(MADE, "T1124", 7))
    assert WHOSE_ACT_NOT_SAID not in summarise({}, [_entry(view)])


def test_an_answer_recorded_before_rows_said_it_reads_as_it_did() -> None:
    rows = [{k: v for k, v in row.items() if k != WHOSE_ACT_KEY} for row in VIEW["signatures"]]
    assert WHOSE_ACT_NOT_SAID not in summarise({}, [_entry({**VIEW, "signatures": rows})])
