"""A sandbox signature's technique tag that names no process is offered as that.

The sandbox watches the whole guest. A signature that tags a technique and
names no process stays a source of it, and says that whose act it describes is
not stated: to the agents on its row, in the pack's line and in the judge's
summary.
"""

from __future__ import annotations

from typing import Any

from malspark.core.declared_reading import facts_record
from malspark.pipeline.evidence_summary import WHOSE_ACT_NOT_SAID, collect, summarise
from malspark.pipeline.triage_pack import _sandbox_signatures
from malspark.providers.sandbox_tools import sandbox_signatures
from malspark.schemas.evidence import LedgerEntry
from malspark.schemas.sandbox_report import WHOSE_ACT_KEY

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


def test_only_a_tagged_row_that_names_no_process_says_so() -> None:
    assert [WHOSE_ACT_KEY in row for row in VIEW["signatures"]] == [True, False, False]


def test_without_the_report_s_reader_nothing_is_said_of_it() -> None:
    (row,) = sandbox_signatures({"signatures": [_signature(BARE, "T1124")]})["signatures"]
    assert WHOSE_ACT_KEY not in row


def test_the_pack_s_line_says_it_beside_the_name() -> None:
    line = _sandbox_signatures(VIEW)
    assert f"{BARE} (names no process)" in line
    assert f"{MADE} (names no process)" not in line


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
