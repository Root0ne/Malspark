"""A follow-up question under a ceiling is stopped, and its lock and its cost are as they should be.

What only a server shows: whether a cancelled waiter's connection is closed
there, whether the record of the cost waits for a commit that is still on its
way, and whether two API processes count each other's questions. A request is
cancelled through a scope, as the app's middleware cancels one, which cancels
again at every wait until the task has ended.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from types import SimpleNamespace
from typing import Any

import anyio
import pytest
import pytest_asyncio
import sqlalchemy as sa
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.api.v1.jobs import _answer_and_store
from app.models.follow_up import JobFollowUp
from app.models.job import AnalysisJob
from app.models.job_event import JobEvent
from app.models.report import AnalysisReport
from app.models.sample import Sample
from app.models.user import User
from app.services import follow_up, settings_service
from malspark.reporting.models import QuestionAnswer
from tests.unit.reporting.test_a_follow_up_is_answered_from_the_stored_run import _payload

# Every connection to this database but the one that asks.
OTHERS = sa.text(
    "SELECT pid, xact_start IS NOT NULL OR backend_xmin IS NOT NULL AS in_transaction "
    "FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid() "
    "AND backend_type = 'client backend'"
)
LOCKS = sa.text(
    "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' "
    "AND database = (SELECT oid FROM pg_database WHERE datname = current_database())"
)
IN_COMMIT = sa.text(
    "SELECT pid FROM pg_stat_activity WHERE datname = current_database() AND wait_event = 'PgSleep'"
)
# The commit of a follow-up takes a second, and a cancelled statement does not end it.
HELD_COMMIT = (
    """
    CREATE FUNCTION held_commit() RETURNS trigger LANGUAGE plpgsql AS $$
    DECLARE until timestamptz := clock_timestamp() + interval '1 s';
    BEGIN
      WHILE clock_timestamp() < until LOOP
        BEGIN
          PERFORM pg_sleep(extract(epoch FROM until - clock_timestamp()));
        EXCEPTION WHEN query_canceled THEN NULL;
        END;
      END LOOP;
      RETURN NULL;
    END $$
    """,
    """
    CREATE CONSTRAINT TRIGGER held_commit AFTER INSERT ON job_follow_ups
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION held_commit()
    """,
)


def _usage(call: str, usd: float) -> dict[str, Any]:
    return {
        "agent": "reporter",
        "model": "gpt-test",
        "call": call,
        "reported": True,
        "input_tokens": 100,
        "output_tokens": 50,
        "priced_usd": usd,
    }


async def _until[T](read: Callable[[], Awaitable[T]]) -> T:
    """What ``read`` answers once it is something."""
    async with asyncio.timeout(20):
        while not (found := await read()):
            await asyncio.sleep(0.02)
    return found


@pytest_asyncio.fixture
async def factory(engine: Any) -> AsyncIterator[Any]:
    """Sessions of an engine that asks a pooled connection whether it lives, as the app's does.

    A commit that is cancelled leaves a closed connection in the pool.
    """
    own = create_async_engine(engine.url, pool_pre_ping=True)
    try:
        yield async_sessionmaker(own, expire_on_commit=False)
    finally:
        await own.dispose()


@pytest_asyncio.fixture
async def job(factory: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    """A finished job whose run spent 0.30 USD of a ceiling of 1; every answer costs 0.10."""

    async def _overrides(db: Any) -> dict[str, Any]:
        return {"llm.max_spend_usd_per_job": 1.0}

    async def _no_counter(job_id: Any, count: int, **kwargs: Any) -> None:
        return None

    async def _answer(prepared: Any, question: str) -> follow_up.Answered:
        answer = QuestionAnswer(question=question, outcome="not_determinable", checks=["why"])
        return follow_up.Answered(answer=answer, model="m", usage=[_usage("follow-up", 0.10)])

    monkeypatch.setattr(settings_service, "load_core_overrides", _overrides)
    monkeypatch.setattr(follow_up, "reserve_seqs", _no_counter)
    monkeypatch.setattr(follow_up, "answer", _answer)
    monkeypatch.setattr(
        "app.services.ledger_chain.platform_key_status", lambda: (None, "no key in this test")
    )
    ids = SimpleNamespace(user=uuid.uuid4(), sample=uuid.uuid4(), job=uuid.uuid4())
    async with factory() as session:
        session.add(
            User(
                id=ids.user,
                email="owner@example.test",
                hashed_password="x",
                full_name="owner",
                role="analyst",
            )
        )
        await session.flush()
        session.add(
            Sample(
                id=ids.sample,
                sha256="d" * 64,
                original_filename="sample.exe",
                file_size_bytes=1,
                storage_path="x",
                uploaded_by=ids.user,
            )
        )
        await session.flush()
        session.add(
            AnalysisJob(
                id=ids.job,
                sample_id=ids.sample,
                created_by=ids.user,
                status="completed",
                config={},
            )
        )
        await session.flush()
        session.add(
            AnalysisReport(
                job_id=ids.job,
                verdict="Malware",
                malware_report=_payload(),
                run_summary={"spend": {"spent_usd": 0.30}, "tokens": {"llm_calls": 1}},
            )
        )
        session.add(
            JobEvent(job_id=ids.job, seq=1, type="model_usage", payload=_usage("verdict", 0.30))
        )
        await session.commit()
    return ids


async def _ask(factory: Any, ids: Any) -> None:
    """One question, asked as the route asks it."""
    async with factory() as db:
        prepared = await follow_up.prepare(db, await db.get(AnalysisJob, ids.job))
        await db.commit()
        async with follow_up.one_at_a_time(db, prepared):
            await _answer_and_store(db, prepared, "Q?", ids.user)


async def _kept(factory: Any, ids: Any) -> tuple[int, list[float]]:
    """How many follow-ups are stored, and what each recorded call of one was charged."""
    async with factory() as session:
        rows = await session.scalar(sa.select(sa.func.count()).select_from(JobFollowUp))
        events = await session.scalars(
            sa.select(JobEvent.payload).where(JobEvent.job_id == ids.job).order_by(JobEvent.seq)
        )
        return rows, [p["priced_usd"] for p in events if p["call"] == "follow-up"]


@pytest.mark.asyncio
@pytest.mark.parametrize("scoped", [True, False], ids=["a scope", "once"])
async def test_a_cancelled_waiter_leaves_no_connection_and_no_lock(
    engine: Any, scoped: bool
) -> None:
    db = SimpleNamespace(bind=engine)
    entered: list[int] = []

    async def _wait() -> None:
        async with follow_up._across_processes(db, "a job"):
            entered.append(1)

    async with engine.connect() as watcher:
        await watcher.execution_options(isolation_level="AUTOCOMMIT")

        async def _others() -> list[Any]:
            return list((await watcher.execute(OTHERS)).all())

        async with follow_up._across_processes(db, "a job"):
            (holder,) = await _others()

            async def _waiting() -> bool:
                return len(await _others()) == 2

            async with anyio.create_task_group() as group:
                task = asyncio.create_task(_wait()) if not scoped else None
                if scoped:
                    group.start_soon(_wait)
                await _until(_waiting)
                await asyncio.sleep(follow_up.LOCK_ASKED_EVERY / 2)
                assert [row.in_transaction for row in await _others()] == [False, False]
                if task is not None:
                    task.cancel()
                    await asyncio.wait([task])
                group.cancel_scope.cancel()

            async def _gone() -> bool:
                return [row.pid for row in await _others()] == [holder.pid]

            async with asyncio.timeout(3):
                await _until(_gone)
        assert entered == []
        assert await watcher.scalar(LOCKS) == 0


@pytest.mark.asyncio
@pytest.mark.parametrize(("ended", "stored"), [(False, 1), (True, 0)], ids=["lands", "ended"])
async def test_a_stop_while_the_commit_is_on_its_way_counts_the_calls_once(
    engine: Any, factory: Any, job: Any, ended: bool, stored: int
) -> None:
    async with engine.begin() as connection:
        for statement in HELD_COMMIT:
            await connection.execute(sa.text(statement))

    async with engine.connect() as watcher:
        await watcher.execution_options(isolation_level="AUTOCOMMIT")
        async with anyio.create_task_group() as group:
            group.start_soon(_ask, factory, job)
            pid = await _until(lambda: watcher.scalar(IN_COMMIT))
            group.cancel_scope.cancel()
            if ended:
                with anyio.CancelScope(shield=True):
                    await watcher.execute(sa.text("SELECT pg_terminate_backend(:p)"), {"p": pid})

    assert await _kept(factory, job) == (stored, [0.10])


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("cancelled", "counted", "recorded"),
    [(False, 0.40, [0.10, 0.10]), (True, 0.31, [0.01, 0.10])],
    ids=["answered", "cancelled"],
)
async def test_a_question_of_another_process_counts_the_one_before_it(
    engine: Any,
    factory: Any,
    job: Any,
    monkeypatch: pytest.MonkeyPatch,
    cancelled: bool,
    counted: float,
    recorded: list[float],
) -> None:
    # Two processes share no lock of one process's own.
    monkeypatch.setattr(follow_up, "_asking_lock", lambda job_id: asyncio.Lock())
    answered = follow_up.answer
    answering, go_on = asyncio.Event(), asyncio.Event()
    read: list[float] = []

    async def _answer(prepared: Any, question: str) -> follow_up.Answered:
        read.append(prepared.spent.usd)
        if len(read) == 1:
            prepared.usage.append(_usage("follow-up", 0.01))
            answering.set()
            await go_on.wait()
        return await answered(prepared, question)

    monkeypatch.setattr(follow_up, "answer", _answer)
    other = create_async_engine(engine.url)
    try:
        async with anyio.create_task_group() as first:
            first.start_soon(_ask, factory, job)
            await asyncio.wait_for(answering.wait(), 20)
            second = asyncio.create_task(_ask(async_sessionmaker(other), job))
            # Long enough to have asked for the lock twice.
            await asyncio.sleep(1.5 * follow_up.LOCK_ASKED_EVERY)
            assert len(read) == 1 and not second.done()
            if cancelled:
                first.cancel_scope.cancel()
            else:
                go_on.set()
        await asyncio.wait_for(second, 20)
    finally:
        await other.dispose()

    assert read == pytest.approx([0.30, counted])
    assert await _kept(factory, job) == (1 if cancelled else 2, recorded)
