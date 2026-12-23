"""Two connections that append to the audit chain at the same time both land, one after the other.

The chain's next row is computed from its last one, so an append holds
PostgreSQL's advisory lock from before it reads the last row until its
transaction ends. Without the lock the second append computes the seq the
first one took, the unique index refuses it, and its audit row is lost.
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
import sqlalchemy as sa

from app.models.audit import AuditChainHead, AuditLog
from app.services import audit_chain, ledger_chain

KEY = ledger_chain.derive_key("audit-lock-test-material")


async def _append(session: Any, name: str) -> Any:
    return await audit_chain.append(
        session, action=name, resource_type="job", resource_id=name, details={}, key=KEY
    )


async def _until_one_waits(factory: Any) -> None:
    """Until a connection to this database waits for a lock another one holds."""
    waiting = sa.text(
        "SELECT count(*) FROM pg_stat_activity "
        "WHERE datname = current_database() AND wait_event_type = 'Lock'"
    )
    async with asyncio.timeout(30), factory() as watcher:
        while not await watcher.scalar(waiting):
            await watcher.rollback()
            await asyncio.sleep(0.02)


@pytest.mark.asyncio
async def test_the_second_append_waits_for_the_first_and_follows_it(factory: Any) -> None:
    async def _second() -> Any:
        async with factory() as session:
            row = await _append(session, "second")
            await session.commit()
            return row

    async with factory() as session:
        assert await _append(session, "first") is not None
        second = asyncio.create_task(_second())
        await _until_one_waits(factory)
        await session.commit()
    assert await second is not None, "the second append was lost"

    async with factory() as session:
        rows = (await session.scalars(sa.select(AuditLog).order_by(AuditLog.chain_seq))).all()
        head = await session.get(AuditChainHead, audit_chain.HEAD_NAME)
    assert [(row.chain_seq, row.action) for row in rows] == [(1, "first"), (2, "second")]
    check = audit_chain.verify_audit_chain(rows, {KEY.key_id: KEY}, head)
    assert check.broken_at is None and check.verified == [1, 2]


@pytest.mark.asyncio
async def test_many_appends_at_once_make_one_unbroken_chain(factory: Any) -> None:
    async def _one(name: str) -> bool:
        async with factory() as session:
            row = await _append(session, name)
            await session.commit()
            return row is not None

    assert all(await asyncio.gather(*(_one(f"append-{n}") for n in range(12))))

    async with factory() as session:
        rows = (await session.scalars(sa.select(AuditLog))).all()
        head = await session.get(AuditChainHead, audit_chain.HEAD_NAME)
    check = audit_chain.verify_audit_chain(rows, {KEY.key_id: KEY}, head)
    assert check.broken_at is None and check.verified == list(range(1, 13))
