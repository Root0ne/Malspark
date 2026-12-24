"""Whoever puts a job's report away takes the job's row first, as a follow-up question does.

A follow-up holds the job's row and then appends to the audit chain. A delete of
the sample, or a run that ends under a cancelled job and replaces its earlier
report, that held the report and the chain while it waited for the job's row
would leave each waiting for the other, and PostgreSQL would end one of them.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Awaitable, Callable
from types import SimpleNamespace
from typing import Any

import pytest
import sqlalchemy as sa

from app.api.v1.samples import _delete_reports
from app.models.audit import AuditChainHead, AuditLog
from app.models.job import AnalysisJob
from app.models.report import AnalysisReport
from app.models.sample import Sample
from app.models.user import User
from app.runtime_config import runtime_config
from app.services import audit_chain, ledger_chain
from app.worker.analysis_worker import _RunInHand, _store_the_completion
from malspark.core.config import Settings

KEY = ledger_chain.derive_key("job-row-first-test-material")
WAITING = sa.text(
    "SELECT count(*) FROM pg_stat_activity "
    "WHERE datname = current_database() AND wait_event_type = 'Lock'"
)


async def _cancelled_job_with_a_report(factory: Any) -> SimpleNamespace:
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
        id=uuid.uuid4(), sample_id=sample.id, created_by=user.id, status="cancelled", config={}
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
    return SimpleNamespace(user=user, sample=sample, job=job, report=report)


async def _with_the_sample(factory: Any, stored: SimpleNamespace) -> None:
    async with factory() as session:
        await _delete_reports(session, stored.sample.id, stored.user)
        await session.execute(
            sa.delete(AnalysisJob).where(AnalysisJob.sample_id == stored.sample.id)
        )
        await session.commit()


async def _by_a_run_that_ends_late(factory: Any, stored: SimpleNamespace) -> None:
    run = _RunInHand(
        ctx={"db_session": factory},
        job_id=str(stored.job.id),
        job_uuid=stored.job.id,
        app=SimpleNamespace(container=None),
        core_settings=Settings(_env_file=None),
        result={},
    )
    ended = await _store_the_completion(
        run, elapsed=1.0, stix_bundle=None, run_summary={}, technique_column=([], None)
    )
    assert ended.row_status == "cancelled"


@pytest.mark.parametrize("put_away", [_with_the_sample, _by_a_run_that_ends_late])
@pytest.mark.asyncio
async def test_a_follow_up_on_the_job_waits_and_both_are_recorded(
    factory: Any,
    monkeypatch: pytest.MonkeyPatch,
    put_away: Callable[[Any, SimpleNamespace], Awaitable[None]],
) -> None:
    async def _nothing_saved() -> dict[str, Any]:
        return {}

    monkeypatch.setattr(runtime_config, "_overrides", _nothing_saved)
    monkeypatch.setattr(ledger_chain, "platform_key_status", lambda: (KEY, None))
    stored = await _cancelled_job_with_a_report(factory)
    record = audit_chain.record_report_deletion
    holds_both, may_go_on = asyncio.Event(), asyncio.Event()

    async def _recorded(db: Any, report: Any, **kwargs: Any) -> Any:
        # The report and the chain are held from here on.
        written = await record(db, report, **kwargs)
        holds_both.set()
        await may_go_on.wait()
        return written

    monkeypatch.setattr(audit_chain, "record_report_deletion", _recorded)

    async def _follow_up() -> bool:
        async with factory() as session:
            await session.execute(
                sa.select(AnalysisJob.id).where(AnalysisJob.id == stored.job.id).with_for_update()
            )
            landed = await audit_chain.append(
                session,
                action=audit_chain.REPORT_FOLLOW_UP,
                resource_type="job",
                resource_id=str(stored.job.id),
                details={},
                key=KEY,
                user_id=stored.user.id,
            )
            await session.commit()
        return landed is not None

    async with asyncio.timeout(30):
        first = asyncio.create_task(put_away(factory, stored))
        try:
            await holds_both.wait()
            second = asyncio.create_task(_follow_up())
            async with factory() as watcher:
                while not await watcher.scalar(WAITING):
                    await watcher.rollback()
                    await asyncio.sleep(0.02)
        finally:
            may_go_on.set()
        ended = await asyncio.gather(first, second, return_exceptions=True)
    assert ended == [None, True]

    async with factory() as session:
        assert await session.get(AnalysisReport, stored.report.id) is None
        rows = (await session.scalars(sa.select(AuditLog).order_by(AuditLog.chain_seq))).all()
        head = await session.get(AuditChainHead, audit_chain.HEAD_NAME)
    # Between the two stands the seal of the report a late run stores.
    assert rows[0].action == audit_chain.REPORT_DELETE
    assert rows[-1].action == audit_chain.REPORT_FOLLOW_UP
    assert audit_chain.verify_audit_chain(rows, {KEY.key_id: KEY}, head).broken_at is None
