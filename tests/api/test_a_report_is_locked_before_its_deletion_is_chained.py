"""Every path that deletes a stored report locks its row before it appends to the audit chain.

An enrichment that writes into a sealed report holds the row and then appends.
A delete that appended first would hold the chain while it waits for the row,
and the database would end one of the two.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy.dialects import postgresql

from app.api.v1 import samples
from app.services import audit_chain, report_service
from app.worker.analysis_worker import _supersede_previous_report

USER: Any = SimpleNamespace(id=uuid.uuid4())


class _Session:
    """Answers the report to every read of one, and keeps what happened in order."""

    def __init__(self, report: Any) -> None:
        self.report = report
        self.happened: list[str] = []

    async def execute(self, statement: Any, *_: Any) -> Any:
        written = str(statement.compile(dialect=postgresql.dialect()))
        if written.startswith("SELECT") and "FROM analysis_reports" in written:
            locked = "FOR UPDATE" in written
            self.happened.append("locked" if locked else "read")
        found = [self.report] if self.report is not None else []
        return SimpleNamespace(
            scalar_one_or_none=lambda: self.report,
            scalars=lambda: SimpleNamespace(all=lambda: found),
        )

    async def delete(self, row: Any) -> None:
        self.happened.append("deleted")

    async def flush(self) -> None:
        return None


async def _owner(db: Any) -> Any:
    return await report_service.ReportService(db).delete_report(uuid.uuid4(), USER)


async def _with_the_sample(db: Any) -> Any:
    return await samples._delete_reports(db, uuid.uuid4(), USER)


async def _by_a_new_run(db: Any) -> Any:
    return await _supersede_previous_report(db, uuid.uuid4())


PATHS = pytest.mark.parametrize("delete", [_owner, _with_the_sample, _by_a_new_run])


@pytest.fixture
def chained(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _record(db: Any, report: Any, *, user_id: Any = None) -> Any:
        db.happened.append("chained")
        return object()

    monkeypatch.setattr(audit_chain, "record_report_deletion", _record)
    monkeypatch.setattr(report_service, "record_report_deletion", _record)


@PATHS
@pytest.mark.asyncio
async def test_the_row_is_locked_then_the_deletion_chained_then_the_row_deleted(
    delete: Callable[[Any], Awaitable[Any]], chained: None
) -> None:
    db = _Session(SimpleNamespace(id=uuid.uuid4()))
    await delete(db)
    assert db.happened == ["locked", "chained", "deleted"]


@PATHS
@pytest.mark.asyncio
async def test_a_row_that_is_gone_once_the_lock_is_held_is_not_found(
    delete: Callable[[Any], Awaitable[Any]], chained: None
) -> None:
    db = _Session(None)
    assert not await delete(db)
    assert db.happened == ["locked"]
