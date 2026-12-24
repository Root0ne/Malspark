"""A job's event numbers never repeat and never go back, whatever Redis forgets.

The number is the feed's identity: a client resumes from it and the table
holds one row per number. Redis counts; a counter it lost, or one it did not
advance while it was away, is brought back up to what was handed out.
"""

from __future__ import annotations

import logging
import uuid
from typing import Any
from unittest.mock import MagicMock

import fakeredis
import pytest
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import IntegrityError

from app.worker import analysis_worker
from app.worker.analysis_worker import _JobEventBuffer, _next_seq, _seq_key


@pytest.fixture
def job_id() -> Any:
    name = str(uuid.uuid4())
    yield name
    analysis_worker._LAST_SEQ.pop(name, None)
    analysis_worker._EVENT_BUFFERS.pop(name, None)


class _Flaky:
    """A fake Redis whose ``INCR`` can be made to fail."""

    def __init__(self) -> None:
        self.redis = fakeredis.FakeAsyncRedis()
        self.down = False

    def __getattr__(self, name: str) -> Any:
        return getattr(self.redis, name)

    async def incr(self, key: str) -> int:
        if self.down:
            raise ConnectionError("away")
        return int(await self.redis.incr(key))


@pytest.mark.asyncio
async def test_an_outage_is_numbered_through(job_id: str) -> None:
    redis = _Flaky()
    numbers = [await _next_seq(redis, job_id) for _ in range(3)]
    redis.down = True
    numbers += [await _next_seq(redis, job_id) for _ in range(2)]
    redis.down = False
    numbers += [await _next_seq(redis, job_id) for _ in range(3)]
    assert numbers == [1, 2, 3, 4, 5, 6, 7, 8]
    # Another process that numbers this job next goes on from there.
    assert int(await redis.get(_seq_key(job_id))) == 8


@pytest.mark.asyncio
async def test_a_lost_key_is_counted_on_from(job_id: str) -> None:
    redis = _Flaky()
    numbers = [await _next_seq(redis, job_id) for _ in range(4)]
    await redis.delete(_seq_key(job_id))
    numbers += [await _next_seq(redis, job_id) for _ in range(3)]
    assert numbers == [1, 2, 3, 4, 5, 6, 7]


@pytest.mark.asyncio
async def test_concurrent_publishers_after_an_outage_take_different_numbers(job_id: str) -> None:
    import asyncio

    redis = _Flaky()
    redis.down = True
    numbers = [await _next_seq(redis, job_id) for _ in range(5)]
    redis.down = False
    numbers += await asyncio.gather(*(_next_seq(redis, job_id) for _ in range(20)))
    assert len(set(numbers)) == len(numbers)
    assert min(numbers[5:]) > 5


class _Table:
    """The job's stored events: the highest number, and the rows a batch may add."""

    def __init__(self, highest: int | None = None, taken: tuple[int, ...] = ()) -> None:
        self.highest = highest
        self.taken = set(taken)
        self.rows: list[int] = []
        self.statements: list[Any] = []

    def __call__(self) -> _Table:
        self.pending: list[int] = []
        return self

    async def __aenter__(self) -> _Table:
        return self

    async def __aexit__(self, *exc: object) -> bool:
        return False

    def add_all(self, rows: list[Any]) -> None:
        self.pending = [row.seq for row in rows]

    async def execute(self, statement: Any) -> Any:
        result = MagicMock()
        result.scalar.return_value = self.highest
        if getattr(statement, "is_insert", False):
            self.statements.append(statement)
            params = statement.compile(dialect=postgresql.dialect()).params
            asked = [v for k, v in params.items() if k.startswith("seq")]
            kept = [seq for seq in asked if seq not in self.taken]
            self.pending = kept
            result.scalars.return_value.all.return_value = kept
        return result

    async def commit(self) -> None:
        if self.taken & set(self.pending):
            raise IntegrityError("INSERT", {}, Exception("uq_job_events_job_seq"))
        self.rows += self.pending


@pytest.mark.asyncio
async def test_a_counter_behind_the_table_is_brought_up_to_it(job_id: str) -> None:
    redis = _Flaky()
    await redis.set(_seq_key(job_id), 4)
    analysis_worker._start_event_feed(job_id, _Table(highest=70))
    assert [await _next_seq(redis, job_id) for _ in range(2)] == [71, 72]


@pytest.mark.asyncio
async def test_a_stored_job_is_numbered_on_with_redis_away(job_id: str) -> None:
    redis = _Flaky()
    redis.down = True
    analysis_worker._start_event_feed(job_id, _Table(highest=70))
    assert await _next_seq(redis, job_id) == 71


@pytest.mark.asyncio
async def test_a_batch_loses_only_the_rows_whose_number_is_taken(
    job_id: str, caplog: pytest.LogCaptureFixture
) -> None:
    table = _Table(taken=(2, 3))
    buffer = _JobEventBuffer(job_id, table)  # type: ignore[arg-type]
    for seq in range(1, 6):
        await buffer.add(seq, "agent_message", {"n": seq}, "2026-01-01T00:00:00+00:00")
    with caplog.at_level(logging.WARNING):
        await buffer.flush()

    assert table.rows == [1, 4, 5]
    [statement] = table.statements
    written = str(statement.compile(dialect=postgresql.dialect()))
    assert "ON CONFLICT ON CONSTRAINT uq_job_events_job_seq DO NOTHING" in written
    assert any("2 of 5 event(s)" in r.getMessage() for r in caplog.records)
