"""A report deleted while an enrichment writes into it: both end, and both are on the audit chain.

The enrichment holds the report's row and then appends to the chain. A delete
that held the chain while it waited for the row would leave each waiting for
the other, and PostgreSQL would end one of them.
"""

from __future__ import annotations

import asyncio
import threading
import uuid
from collections.abc import Awaitable, Callable
from typing import Any

import pytest
import sqlalchemy as sa

from app.api.v1.samples import _delete_reports
from app.models.audit import AuditChainHead, AuditLog
from app.models.job import AnalysisJob
from app.models.report import AnalysisReport
from app.models.sample import Sample
from app.models.user import User
from app.services import audit_chain, ledger_chain, technique_descriptions
from app.services.report_service import ReportService
from app.worker.analysis_worker import _supersede_previous_report
from app.worker.enrich_worker import write_under_lock

KEY = ledger_chain.derive_key("report-lock-order-test-material")
WAITING = sa.text(
    "SELECT count(*) FROM pg_stat_activity "
    "WHERE datname = current_database() AND wait_event_type = 'Lock'"
)


async def _stored_report(factory: Any) -> tuple[User, Sample, AnalysisReport]:
    """A finished job of one sample, with a sealed report."""
    user = User(
        id=uuid.uuid4(), email="o@example.test", hashed_password="x", full_name="o", role="analyst"
    )
    sample = Sample(
        id=uuid.uuid4(),
        sha256="e" * 64,
        original_filename="sample.exe",
        file_size_bytes=1,
        storage_path="samples/ee/e",
        uploaded_by=user.id,
    )
    job = AnalysisJob(
        id=uuid.uuid4(), sample_id=sample.id, created_by=user.id, status="completed", config={}
    )
    report = AnalysisReport(
        id=uuid.uuid4(),
        job_id=job.id,
        verdict="Malware",
        malware_report={"verdict": "Malware"},
        run_summary={},
        ledger_seal={"digest": "1" * 64, "core_digest": "c" * 64},
    )
    async with factory() as session:
        for row in (user, sample, job, report):
            session.add(row)
            await session.flush()
        await session.commit()
    return user, sample, report


async def _owner(db: Any, user: User, sample: Sample, report: AnalysisReport) -> None:
    assert await ReportService(db).delete_report(report.id, user)


async def _with_the_sample(db: Any, user: User, sample: Sample, report: AnalysisReport) -> None:
    await _delete_reports(db, sample.id, user)


async def _by_a_new_run(db: Any, user: User, sample: Sample, report: AnalysisReport) -> None:
    await _supersede_previous_report(db, report.job_id)


@pytest.mark.parametrize("delete", [_owner, _with_the_sample, _by_a_new_run])
@pytest.mark.asyncio
async def test_the_delete_waits_for_the_enrichment_and_both_are_recorded(
    factory: Any, monkeypatch: pytest.MonkeyPatch, delete: Callable[..., Awaitable[None]]
) -> None:
    monkeypatch.setattr(ledger_chain, "platform_key_status", lambda: (KEY, None))
    user, sample, report = await _stored_report(factory)
    holds_the_row, may_go_on = threading.Event(), threading.Event()

    def _described(techniques: Any, payload: Any) -> tuple[Any, None]:
        # The enrichment calls this between its row lock and its append.
        holds_the_row.set()
        assert may_go_on.wait(timeout=30)
        return techniques, None

    monkeypatch.setattr(technique_descriptions, "described", _described)

    async def _delete() -> None:
        async with factory() as session:
            await session.execute(sa.text("SET LOCAL lock_timeout = '10s'"))
            await delete(session, user, sample, report)
            await session.commit()

    enrichment = asyncio.create_task(
        write_under_lock(factory, report.id, lambda stored, column: ({**stored, "new": 1}, column))
    )
    try:
        assert await asyncio.to_thread(holds_the_row.wait, 30)
        deletion = asyncio.create_task(_delete())
        async with asyncio.timeout(30), factory() as watcher:
            while not await watcher.scalar(WAITING):
                await watcher.rollback()
                await asyncio.sleep(0.02)
    finally:
        may_go_on.set()
    ended = await asyncio.gather(enrichment, deletion, return_exceptions=True)
    assert ended == [True, None]

    async with factory() as session:
        assert await session.get(AnalysisReport, report.id) is None
        rows = (await session.scalars(sa.select(AuditLog).order_by(AuditLog.chain_seq))).all()
        head = await session.get(AuditChainHead, audit_chain.HEAD_NAME)
    assert [row.action for row in rows] == [audit_chain.REPORT_AMEND, audit_chain.REPORT_DELETE]
    assert audit_chain.verify_audit_chain(rows, {KEY.key_id: KEY}, head).broken_at is None
