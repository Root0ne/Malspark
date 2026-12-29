"""The evidence page marks a step the pipeline had nothing to call for, and no other row.

The console draws the mark in place of "error". It is read off the row's own words when
the row is served: no column holds it, and the row's digest does not cover it.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

import pytest

from app.schemas.evidence import EvidenceEntryResponse
from app.services import ledger_chain
from app.worker.analysis_worker import _evidence_row
from malspark.pipeline.triage_pack import NOT_RUN_PREFIX, STOPPED_BY_BUDGET
from malspark.schemas.evidence import LedgerEntry

_WRITTEN = datetime(2026, 12, 29, 12, 0, 0, tzinfo=UTC)
UNASKED = f"{NOT_RUN_PREFIX} no server declares a lookup; no lookup was made"


def _row(said: str | None, agent: str = "pipeline") -> Any:
    fields: dict[str, Any] = {"id": "ev_0002", "tool": "look_up", "agent": agent, "seq": 2}
    fields["started_at"] = 1_700_000_000.0
    if said is not None:
        fields |= {"ok": False, "error": said, "output": said}
    entry = LedgerEntry(**fields).model_dump(mode="json")
    row = _evidence_row(entry, job_id=uuid.uuid4(), written_at=_WRITTEN)
    row.id = uuid.uuid4()
    return row


def _served(row: Any) -> dict[str, Any]:
    return dict(json.loads(EvidenceEntryResponse.model_validate(row).model_dump_json()))


def test_such_a_step_is_marked_and_keeps_its_reason() -> None:
    row = _row(UNASKED)
    served = _served(row)

    assert served["not_run"] is True and served["ok"] is False and served["error"] == UNASKED
    assert "not_run" not in ledger_chain.entry_fields(row)
    # A ledger entry read back from the page is the entry that was stored.
    back = LedgerEntry.model_validate({**served, "id": served["entry_id"]})
    assert back.error == UNASKED and not hasattr(back, "not_run")


@pytest.mark.parametrize(
    "row",
    [
        _row(None),
        _row("the program is not open"),
        _row(STOPPED_BY_BUDGET + "60 s was spent before this step"),
        _row(UNASKED, agent="reader"),
    ],
)
def test_no_other_row_is(row: Any) -> None:
    assert "not_run" not in _served(row)


def test_a_mark_handed_in_is_not_taken_over() -> None:
    body = _served(_row("the program is not open")) | {"not_run": True}
    assert EvidenceEntryResponse.model_validate(body).not_run is None
