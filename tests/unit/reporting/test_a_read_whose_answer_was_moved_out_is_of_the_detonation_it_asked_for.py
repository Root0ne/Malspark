"""A further detonation's read is known by its call where the ledger holds its answer no more.

A read's answer names its detonation. One the evidence budget moved out of the
ledger holds no answer, and was taken for a read of the job's own detonation:
a name the platform gave the sample was then said to be held elsewhere and
published as the sample's, and what the read holds was said to be observed in
the job's own detonation. The call still names the detonation it asked for,
and is read by it.

Every value is synthetic.
"""

from __future__ import annotations

from typing import Any

from malspark.analysis.detonation_reads import asked_detonation_name, own_detonation_read
from malspark.reporting.builder import evidence_index_rows
from malspark.reporting.platform_names import given_names_record
from malspark.schemas.evidence import LedgerEntry

from ._launch_runs import further_reads, own_reads
from .test_a_name_the_platform_gave_is_not_published_as_the_sample_s import (
    LAUNCH,
    MEMBER,
    _report,
    _upload,
)


def _moved(entry: LedgerEntry, preview: str = "", **args: Any) -> LedgerEntry:
    return entry.model_copy(
        update={
            "args": args or {"detonation": "d2"},
            "output": preview,
            "structured": None,
            "truncated": True,
        }
    )


def _reads() -> list[LedgerEntry]:
    return further_reads(LAUNCH, _report(written=(f"C:\\Stage\\{MEMBER}",)))


def test_its_call_names_the_detonation() -> None:
    whole = next(e for e in _reads() if e.tool == "sandbox_dropped_files")
    moved = _moved(whole)

    assert asked_detonation_name(moved) == "d2" and not own_detonation_read(moved)
    # An answer the entry holds speaks for itself, and a call that names none is the job's own.
    assert asked_detonation_name(whole) == ""
    own = _moved(own_reads()[0], limit=5)
    assert asked_detonation_name(own) == "" and own_detonation_read(own)


def test_an_argument_that_is_no_detonation_s_name_is_read_as_none() -> None:
    whole = _reads()[0]
    for held in ("d2/x", "", 2, None, "d2\nd3"):
        assert asked_detonation_name(_moved(whole, detonation=held)) == ""


def test_the_evidence_index_marks_it_with_that_detonation() -> None:
    reads = _reads()
    at = next(n for n, e in enumerate(reads) if e.tool == "sandbox_dropped_files")
    whole = evidence_index_rows(reads)
    reads[at] = _moved(reads[at])
    rows = evidence_index_rows(reads)

    assert rows[at].observed_in and rows[at].observed_in == whole[at].observed_in


def test_it_holds_no_name_the_platform_gave_its_own_archive() -> None:
    reads = _reads()
    at = next(n for n, e in enumerate(reads) if e.tool == "sandbox_dropped_files")
    reads[at] = _moved(reads[at], preview=f'{{"dropped": [{{"path": "C:\\\\Stage\\\\{MEMBER}"')
    record = given_names_record(None, [*own_reads(), *reads], uploads=[_upload()])

    assert [row.held_by for row in record if row.name == MEMBER] == [[]]
