"""The copies a killed worker left go with the periodic sweep, once nobody owns their job.

A worker killed mid-job never releases its sample copies, and the worker that
replaces it starts minutes later, long before a sweep by age would reach them.
The hold beside each copy names its job, and the job's owner heartbeat says
whether anybody is still running it.
"""

from __future__ import annotations

import asyncio
import os
import time
import uuid
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch

import fakeredis
import pytest
from tests.integration._session_probe import SessionFactory, rows_for

from app.worker import analysis_worker, sample_files

pytestmark = pytest.mark.posix

SHA = "ab" * 32


@pytest.fixture(autouse=True)
def _directories(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from app import config as api_config
    from app import runtime_config as rc

    async def _no_overrides() -> dict[str, Any]:
        return {}

    monkeypatch.setattr(rc.runtime_config, "_overrides", _no_overrides)
    monkeypatch.setenv("UPLOAD_TEMP_DIR", str(tmp_path / "tmp"))
    monkeypatch.setenv("SAMPLES_DIR", str(tmp_path / "samples"))
    monkeypatch.setattr(analysis_worker, "HOLD_RECHECK_SECONDS", 0.05, raising=False)
    api_config._settings = None
    yield
    api_config._settings = None


def _held(job_id: str, *, directory: Path | None = None, minutes_old: float = 10) -> Path:
    """A copy ``job_id`` holds, last touched ``minutes_old`` ago."""
    copy = (directory or sample_files.temp_dir()) / f"{SHA}.exe"
    sample_files.hold_copy(copy, job_id, lambda target: target.write_bytes(b"MZ") and None)
    then = time.time() - minutes_old * 60
    for path in copy.parent.iterdir():
        os.utime(path, (then, then))
    return copy


async def _sweep(redis: Any) -> None:
    """One whole pass of the worker's periodic sweep."""
    ctx = {"db_session": SessionFactory(rows_for(None, None)), "redis": redis}
    passed = asyncio.Event()
    sweep = analysis_worker._sweep_dead_copies

    async def _then_say_so(conn: Any) -> None:
        try:
            await sweep(conn)
        finally:
            passed.set()

    with (
        patch.object(analysis_worker, "_sweep_orphan_jobs", new=AsyncMock()),
        patch.object(analysis_worker, "_sweep_dead_copies", new=_then_say_so),
    ):
        task = asyncio.create_task(
            analysis_worker.sweep_orphans_forever(ctx, first_delay=0, interval=3600)
        )
        await asyncio.wait_for(passed.wait(), timeout=60)
        task.cancel()
        await asyncio.wait({task})


async def _own(redis: Any, job_id: str) -> None:
    await redis.set(analysis_worker.job_owner_key(job_id), "another:1", ex=90)


@pytest.mark.asyncio
async def test_a_dead_job_s_copies_go_from_every_directory() -> None:
    job = str(uuid.uuid4())
    downloaded = _held(job)
    mirrored = _held(job, directory=sample_files.work_dir())
    await _sweep(fakeredis.FakeAsyncRedis())
    assert not downloaded.exists() and not mirrored.exists()
    left = [p.name for d in (downloaded.parent, mirrored.parent) for p in d.iterdir()]
    assert [name for name in left if SHA in name] == []


@pytest.mark.asyncio
async def test_a_download_cut_short_goes_with_its_hold() -> None:
    job = str(uuid.uuid4())
    copy = _held(job)
    copy.rename(copy.with_name(f"{copy.name}.part-{job}"))
    await _sweep(fakeredis.FakeAsyncRedis())
    assert [p.name for p in copy.parent.iterdir()] == []


@pytest.mark.asyncio
async def test_a_live_job_keeps_the_copy_a_dead_one_shared() -> None:
    dead, live = str(uuid.uuid4()), str(uuid.uuid4())
    _held(dead)
    copy = _held(live)
    redis = fakeredis.FakeAsyncRedis()
    await _own(redis, live)
    await _sweep(redis)
    assert copy.exists()
    assert [p.name for p in copy.parent.iterdir() if ".held-by-" in p.name] == [
        f"{copy.name}.held-by-{live}"
    ]


@pytest.mark.asyncio
async def test_a_job_this_process_is_running_keeps_its_copy() -> None:
    job = str(uuid.uuid4())
    copy = _held(job)
    analysis_worker._OWNED_JOBS.add(job)
    try:
        await _sweep(fakeredis.FakeAsyncRedis())
    finally:
        analysis_worker._OWNED_JOBS.discard(job)
    assert copy.exists()


@pytest.mark.asyncio
async def test_a_hold_younger_than_a_heartbeat_s_life_is_left() -> None:
    copy = _held(str(uuid.uuid4()), minutes_old=0)
    await _sweep(fakeredis.FakeAsyncRedis())
    assert copy.exists()


@pytest.mark.asyncio
async def test_an_unreadable_redis_removes_nothing() -> None:
    copy = _held(str(uuid.uuid4()))
    redis = AsyncMock()
    redis.mget = AsyncMock(side_effect=ConnectionError("away"))
    await _sweep(redis)
    assert copy.exists()


@pytest.mark.asyncio
async def test_a_heartbeat_that_comes_back_saves_the_copy() -> None:
    """A Redis that lost its keys says nobody owns a live job until its next refresh."""
    job = str(uuid.uuid4())
    copy = _held(job)
    redis = fakeredis.FakeAsyncRedis()
    read = redis.mget
    reads: list[int] = []

    async def _mget(keys: Any) -> Any:
        answer = await read(keys)
        reads.append(1)
        await _own(redis, job)
        return answer

    redis.mget = _mget
    await _sweep(redis)
    assert len(reads) == 2
    assert copy.exists()
