"""A worker past its memory ceiling ends without touching the job queued behind the last one.

A real ``arq`` worker over a fake Redis, with the real recycle hook and the
real signal: two jobs are queued, the first leaves the process past its
ceiling, and the second must still be in the queue, neither started nor
failed, for the worker the supervisor starts next.
"""

from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import AsyncMock, patch

import fakeredis
from arq.connections import ArqRedis
from arq.constants import (
    in_progress_key_prefix,
    job_key_prefix,
    result_key_prefix,
    retry_key_prefix,
)
from arq.worker import Worker, func

from app.worker import analysis_worker

QUEUE = "arq:queue"


def _worker(server: fakeredis.FakeServer, started: list[str], ended: list[str]) -> Worker:
    """The analysis worker's hooks around a job that only says it ran."""

    async def run_analysis(ctx: dict[str, Any], job_id: str) -> str:
        started.append(job_id)
        await asyncio.sleep(0.05)
        return job_id

    async def on_shutdown(ctx: dict[str, Any]) -> None:
        ended.append("shutdown")

    settings = analysis_worker.WorkerSettings
    return Worker(
        functions=[func(run_analysis, name="run_analysis")],
        queue_name=QUEUE,
        redis_pool=ArqRedis(
            connection_pool=fakeredis.FakeAsyncRedis(server=server).connection_pool
        ),
        on_job_start=settings.on_job_start,
        on_job_end=settings.on_job_end,
        after_job_end=settings.after_job_end,
        on_shutdown=on_shutdown,
        max_jobs=settings.max_jobs,
        max_tries=settings.max_tries,
        job_timeout=settings.job_timeout,
        poll_delay=0.02,
    )


async def _queue(server: fakeredis.FakeServer, *job_ids: str) -> None:
    pool = ArqRedis(connection_pool=fakeredis.FakeAsyncRedis(server=server).connection_pool)
    for job_id in job_ids:
        await pool.enqueue_job("run_analysis", job_id, _job_id=job_id, _queue_name=QUEUE)


async def _keys(server: fakeredis.FakeServer, job_id: str) -> dict[str, bool]:
    redis = fakeredis.FakeAsyncRedis(server=server)
    return {
        "queued": await redis.zscore(QUEUE, job_id) is not None,
        "job": bool(await redis.exists(job_key_prefix + job_id)),
        "in_progress": bool(await redis.exists(in_progress_key_prefix + job_id)),
        "tried": bool(await redis.exists(retry_key_prefix + job_id)),
        "result": bool(await redis.exists(result_key_prefix + job_id)),
    }


def _run_until_it_ends(*job_ids: str) -> tuple[fakeredis.FakeServer, list[str], list[str]]:
    server = fakeredis.FakeServer()
    started: list[str] = []
    ended: list[str] = []
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        loop.run_until_complete(_queue(server, *job_ids))
        worker = _worker(server, started, ended)
        loop.call_later(20, lambda: worker.main_task and worker.main_task.cancel())
        with (
            patch("malspark.core.memprobe.rss_mb", return_value=9001.0),
            # The fake answers no INFO, which arq only logs at its start.
            patch("arq.worker.log_redis_info", new=AsyncMock()),
        ):
            worker.run()
    finally:
        asyncio.set_event_loop(None)
        loop.close()
    return server, started, ended


def test_the_job_behind_the_one_that_tripped_it_stays_queued() -> None:
    server, started, ended = _run_until_it_ends("first", "second")

    assert started == ["first"]
    # The worker ended through arq's own stop path, which runs the shutdown hook.
    assert ended == ["shutdown"]
    assert asyncio.run(_keys(server, "second")) == {
        "queued": True,
        "job": True,
        "in_progress": False,
        "tried": False,
        "result": False,
    }
    # And the job that tripped it is finished, with its result kept.
    first = asyncio.run(_keys(server, "first"))
    assert first["result"] and not first["queued"] and not first["in_progress"]
