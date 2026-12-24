"""A job whose sample cannot be fetched fails and says so, before any model is called."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.worker import analysis_worker as worker_module
from app.worker.analysis_worker import run_analysis
from tests.integration._session_probe import ReachableStore, fake_job
from tests.integration.test_a_finished_report_survives_the_store import (
    _factory,
    _isolated_runtime_settings,  # noqa: F401 — a fixture
    _pipeline_result,
    redis_stub,  # noqa: F401 — a fixture
)


@pytest.fixture(autouse=True)
def _directories(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from app import config as api_config

    monkeypatch.setattr(worker_module, "SAMPLE_READ_PAUSES", (0.0, 0.0, 0.0))
    api_config._settings = None
    with patch.dict(
        "os.environ",
        {
            "MALSPARK_MOCK_MODE": "true",
            "UPLOAD_TEMP_DIR": str(tmp_path / "tmp"),
            "SAMPLES_DIR": str(tmp_path / "samples"),
        },
        clear=False,
    ):
        yield
    api_config._settings = None


class _Store(ReachableStore):
    """Fails each download with the next of ``failures``, then hands the sample over."""

    def __init__(self, *failures: Exception) -> None:
        self.failures = list(failures)
        self.asked = 0

    def fget_object(self, bucket: str, object_name: str, file_path: str) -> None:
        self.asked += 1
        if self.failures:
            raise self.failures.pop(0)
        super().fget_object(bucket, object_name, file_path)


def _answered(code: str, status: int) -> Exception:
    from minio.error import S3Error

    return S3Error(
        response=MagicMock(status=status),
        code=code,
        message="m",
        resource="r",
        request_id="i",
        host_id="h",
    )


async def _run(store: Any, redis: MagicMock) -> tuple[dict[str, Any], Any, AsyncMock]:
    job = fake_job()
    factory, row = _factory(job)
    graph = AsyncMock(return_value=_pipeline_result())
    with (
        patch("minio.Minio", return_value=store),
        patch("malspark.app.MalsparkApp.arun", new=graph),
    ):
        result = await run_analysis({"redis": redis, "db_session": factory}, str(job.id))
    return result, row.row, graph


@pytest.mark.asyncio
async def test_a_missing_object_is_said_at_once(redis_stub: MagicMock) -> None:  # noqa: F811
    store = _Store(*[_answered("NoSuchKey", 404)] * 9)
    result, row, graph = await _run(store, redis_stub)
    assert store.asked == 1, "an object that is not there is not asked for again"
    graph.assert_not_called()
    assert result["status"] == row.status == "failed"
    assert row.error_message.startswith("The sample is not in the object store")


@pytest.mark.asyncio
async def test_a_store_that_stays_away_is_asked_a_few_times(
    redis_stub: MagicMock,  # noqa: F811
) -> None:
    store = _Store(*[ConnectionError("a host name")] * 9)
    result, row, graph = await _run(store, redis_stub)
    assert store.asked == 4
    graph.assert_not_called()
    assert result["status"] == row.status == "failed"
    assert row.error_message.startswith("The sample could not be read from the object store")
    assert "ConnectionError" in row.error_message and "a host name" not in row.error_message


@pytest.mark.parametrize("failure", [ConnectionError("x"), _answered("SlowDown", 503)])
@pytest.mark.asyncio
async def test_a_transient_error_costs_the_run_nothing(
    redis_stub: MagicMock,  # noqa: F811
    failure: Exception,
) -> None:
    store = _Store(failure)
    result, row, graph = await _run(store, redis_stub)
    assert store.asked == 2
    assert result["status"] == row.status == "completed"
    assert graph.call_args.kwargs["sample_path"]


@pytest.mark.asyncio
async def test_one_attempt_is_a_short_one(redis_stub: MagicMock) -> None:  # noqa: F811
    """The client neither tries again itself nor waits long: the attempts here do both."""
    from app.services import object_store

    with patch.object(object_store, "bounded_client", return_value=_Store()) as built:
        await _run(_Store(), redis_stub)
    built.assert_any_call(read_seconds=15.0, retries=0)


@pytest.mark.asyncio
async def test_a_refusal_is_not_asked_again(redis_stub: MagicMock) -> None:  # noqa: F811
    store = _Store(*[_answered("AccessDenied", 403)] * 9)
    result, _row, graph = await _run(store, redis_stub)
    assert store.asked == 1
    graph.assert_not_called()
    assert result["status"] == "failed"
