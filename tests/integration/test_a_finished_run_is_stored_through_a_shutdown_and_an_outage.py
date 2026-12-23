"""A run whose graph returned is stored, whatever ends the worker or the database meanwhile.

From the moment the graph has returned, storing its result is one unit: a
shutdown that lands inside it waits for it, within the grace the compose file
already gives, and a database that cannot be reached is waited for and written
to again. Nothing is written twice: an attempt whose answer was lost is looked
for before the next one, and an error the database gave for what it was handed
is never tried again.

Nothing here reaches a service: the database is the tracking factory from
``_session_probe`` with the job row's WHERE clauses evaluated, and Redis is a
stub.
"""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from sqlalchemy.exc import IntegrityError

from app.models.report import AnalysisReport
from app.worker import analysis_worker as worker_module
from app.worker import lasting_store
from app.worker.analysis_worker import run_analysis
from tests.integration import _session_probe
from tests.integration._session_probe import ReachableStore, SessionFactory, fake_job
from tests.integration.test_a_finished_report_survives_the_store import (
    _CountedRow,
    _factory,
    _pipeline_result,
    _published_types,
    _stored,
    redis_stub,  # noqa: F401 — a fixture
)

REFUSED = "connection refused"


@pytest.fixture(autouse=True)
def _isolated(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    from app import config as api_config
    from app import runtime_config as rc
    from malspark.core.config import reset_settings_cache

    async def _allowed() -> dict[str, Any]:
        return {"api.mock_mode_allowed": True}

    monkeypatch.setattr(rc.runtime_config, "_overrides", _allowed)
    api_config._settings = None
    with (
        patch("minio.Minio", return_value=ReachableStore()),
        patch.dict(
            "os.environ",
            {
                "MALSPARK_MOCK_MODE": "true",
                "UPLOAD_TEMP_DIR": str(tmp_path / "tmp"),
                "SAMPLES_DIR": str(tmp_path / "samples"),
            },
            clear=False,
        ),
    ):
        yield
    api_config._settings = None
    reset_settings_cache()


@pytest.fixture(autouse=True)
def _no_real_pauses(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(lasting_store, "STORE_RETRY_PAUSES", (0.0,))


async def _run(factory: SessionFactory, redis: MagicMock, job: Any) -> dict[str, Any]:
    return await run_analysis({"redis": redis, "db_session": factory}, str(job.id))


def _returns(result: dict[str, Any]) -> Any:
    return patch("malspark.app.MalsparkApp.arun", new=AsyncMock(return_value=result))


# ── a shutdown while the result is being stored ─────────────────────


async def _shut_down_inside_the_store(
    redis: MagicMock, factory: SessionFactory, job: Any, *, holds: float
) -> asyncio.Task[Any]:
    """Cancel the job's task, as arq does on SIGTERM, while the technique column is read."""
    inside = asyncio.Event()
    read = worker_module._technique_column

    async def _slow(result: dict[str, Any]) -> Any:
        inside.set()
        await asyncio.sleep(holds)
        return await read(result)

    with (
        _returns(_pipeline_result()),
        patch.object(worker_module, "_technique_column", new=_slow),
    ):
        task = asyncio.create_task(_run(factory, redis, job))
        await inside.wait()
        task.cancel()
        await asyncio.wait({task}, timeout=30)
    return task


@pytest.mark.asyncio
async def test_a_shutdown_while_the_report_is_stored_waits_for_it(
    redis_stub: MagicMock,  # noqa: F811
) -> None:
    job = fake_job()
    factory, row = _factory(job)

    task = await _shut_down_inside_the_store(redis_stub, factory, job, holds=0.1)

    assert task.done()
    assert row.row.status == "completed"
    [report] = _stored(factory, AnalysisReport)
    assert report.incomplete_reason is None
    assert "completed" in _published_types(redis_stub)
    # The job ended finished, so arq drops its queue entry instead of running it again.
    assert not task.cancelled() and task.result()["status"] == "completed"


@pytest.mark.asyncio
async def test_a_store_that_does_not_fit_the_grace_is_abandoned_and_said(
    redis_stub: MagicMock,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr(worker_module, "STOP_KEEP_GRACE", 0.05)
    job = fake_job()
    factory, row = _factory(job)

    with caplog.at_level(logging.ERROR):
        task = await _shut_down_inside_the_store(redis_stub, factory, job, holds=3600)

    assert task.cancelled()
    assert row.row.status == "failed"
    assert row.row.error_message == worker_module.NOT_STORED_BY_SHUTDOWN
    assert _stored(factory, AnalysisReport) == []
    assert any("was abandoned" in r.getMessage() for r in caplog.records)


@pytest.mark.asyncio
async def test_a_shutdown_in_the_moment_the_graph_returns_keeps_the_whole_result(
    redis_stub: MagicMock,  # noqa: F811
) -> None:
    """The stop and the graph's return land in one turn of the loop: the result stands."""
    job = fake_job()
    factory, row = _factory(job)
    holder: dict[str, asyncio.Task[Any]] = {}

    async def _returns_as_the_stop_lands(self: Any, **_: Any) -> dict[str, Any]:
        await asyncio.sleep(0.01)
        asyncio.get_running_loop().call_soon(holder["task"].cancel)
        return _pipeline_result()

    with patch("malspark.app.MalsparkApp.arun", new=_returns_as_the_stop_lands):
        holder["task"] = asyncio.create_task(_run(factory, redis_stub, job))
        await asyncio.wait({holder["task"]}, timeout=30)

    assert row.row.status == "completed"
    [report] = _stored(factory, AnalysisReport)
    assert report.incomplete_reason is None


# ── a database that cannot be reached while the result is being stored ──


def _down_at_commit(
    monkeypatch: pytest.MonkeyPatch,
    row: _CountedRow,
    failures: list[Exception],
    *,
    landed: bool = False,
) -> list[str | None]:
    """The report's commit fails with each of ``failures`` in turn.

    Returned, for each that failed: the ``incomplete_reason`` of its report.
    """
    commit = _session_probe.TrackedSession.commit
    raised: list[str | None] = []

    async def _commit(self: Any) -> None:
        reports = [o for o in self._record.added if isinstance(o, AnalysisReport)]
        if reports and failures:
            failure = failures.pop(0)
            raised.append(reports[0].incomplete_reason)
            if not landed:
                # Rolled back by the server: neither the row's completion nor the report is there.
                self._record.added.clear()
                row.row.status = "running"
            raise failure
        await commit(self)

    monkeypatch.setattr(_session_probe.TrackedSession, "commit", _commit)
    return raised


@pytest.mark.asyncio
async def test_a_short_outage_is_waited_for_and_the_report_stored_whole(
    redis_stub: MagicMock,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    job = fake_job()
    factory, row = _factory(job)
    raised = _down_at_commit(
        monkeypatch, row, [ConnectionRefusedError(REFUSED), ConnectionResetError(REFUSED)]
    )
    with _returns(_pipeline_result()), caplog.at_level(logging.WARNING):
        result = await _run(factory, redis_stub, job)

    assert len(raised) == 2
    assert result["status"] == "completed"
    assert row.row.status == "completed"
    [report] = _stored(factory, AnalysisReport)
    assert report.incomplete_reason is None
    waited = [r.getMessage() for r in caplog.records if "waits for the database" in r.getMessage()]
    assert len(waited) == 2
    assert "ConnectionRefusedError" in waited[0]


@pytest.mark.asyncio
async def test_each_attempt_opens_a_session_of_its_own(
    redis_stub: MagicMock,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    job = fake_job()
    factory, row = _factory(job)
    completions: list[int] = []
    on_execute = factory._on_execute

    def _watch(record: Any, statement: Any) -> None:
        on_execute(record, statement)
        if getattr(statement, "is_update", False) and statement.table.name == "analysis_jobs":
            if _session_probe.values_of(statement).get("status") == "completed":
                completions.append(record.index)

    factory._on_execute = _watch
    _down_at_commit(monkeypatch, row, [ConnectionRefusedError(REFUSED)])
    with _returns(_pipeline_result()):
        await _run(factory, redis_stub, job)
    assert len(completions) == 2 and len(set(completions)) == 2


@pytest.mark.asyncio
async def test_an_attempt_that_landed_is_not_written_again(
    redis_stub: MagicMock,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    job = fake_job()
    factory, row = _factory(job)
    _down_at_commit(monkeypatch, row, [ConnectionResetError(REFUSED)], landed=True)
    with _returns(_pipeline_result()):
        result = await _run(factory, redis_stub, job)

    assert result["status"] == "completed"
    assert "error_after_completion" not in result
    assert len(_stored(factory, AnalysisReport)) == 1
    # What follows a stored report follows it here too.
    assert "completed" in _published_types(redis_stub)


@pytest.mark.asyncio
async def test_an_integrity_error_is_never_tried_again(
    redis_stub: MagicMock,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    job = fake_job()
    factory, row = _factory(job)
    raised = _down_at_commit(
        monkeypatch, row, [IntegrityError("INSERT", {}, Exception("duplicate key"))]
    )
    with _returns(_pipeline_result()):
        result = await _run(factory, redis_stub, job)

    assert len(raised) == 1
    assert result["status"] == "failed"
    [kept] = _stored(factory, AnalysisReport)
    assert worker_module.POST_GRAPH_STEP in kept.incomplete_reason


@pytest.mark.asyncio
async def test_an_outage_longer_than_the_budget_is_given_up_on_once(
    redis_stub: MagicMock,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The complete report and the incomplete copy after it share one budget."""
    monkeypatch.setattr(lasting_store, "STORE_RETRY_PAUSES", (0.05,))
    monkeypatch.setattr(lasting_store, "STORE_WAIT_SECONDS", 0.3)
    job = fake_job()
    factory, row = _factory(job)
    raised = _down_at_commit(monkeypatch, row, [ConnectionRefusedError(REFUSED) for _ in range(99)])
    with _returns(_pipeline_result()):
        result = await _run(factory, redis_stub, job)
    assert result["status"] == "failed"
    assert raised.count(None) >= 1
    assert len([r for r in raised if r]) == 1, "one attempt for the copy marked incomplete"


@pytest.mark.asyncio
async def test_a_shutdown_ends_the_wait_for_the_database_within_its_grace(
    redis_stub: MagicMock,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(lasting_store, "STORE_RETRY_PAUSES", (30.0,))
    monkeypatch.setattr(worker_module, "STOP_KEEP_GRACE", 1.0)
    job = fake_job()
    factory, row = _factory(job)
    raised = _down_at_commit(monkeypatch, row, [ConnectionRefusedError(REFUSED) for _ in range(9)])
    with _returns(_pipeline_result()):
        task = asyncio.create_task(_run(factory, redis_stub, job))
        while not raised and not task.done():
            await asyncio.sleep(0.01)
        await asyncio.sleep(0.05)
        assert not task.done(), "the store waits for the database"
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 30)
    assert row.row.error_message == worker_module.NOT_STORED_BY_SHUTDOWN
    assert len(raised) == 2, "the shutdown ended the pause for one more attempt"


@pytest.mark.asyncio
async def test_a_shutdown_in_a_pause_stores_the_report_when_the_database_is_back(
    redis_stub: MagicMock,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(lasting_store, "STORE_RETRY_PAUSES", (30.0,))
    monkeypatch.setattr(worker_module, "STOP_KEEP_GRACE", 5.0)
    job = fake_job()
    factory, row = _factory(job)
    raised = _down_at_commit(monkeypatch, row, [ConnectionRefusedError(REFUSED)])
    with _returns(_pipeline_result()):
        task = asyncio.create_task(_run(factory, redis_stub, job))
        while not raised and not task.done():
            await asyncio.sleep(0.01)
        await asyncio.sleep(0.05)
        task.cancel()
        result = await asyncio.wait_for(task, 30)
    assert result["status"] == row.row.status == "completed"
    assert len(_stored(factory, AnalysisReport)) == 1


def _commit_that_never_returns(
    monkeypatch: pytest.MonkeyPatch, *, times: int, lands: Any = None
) -> list[str]:
    """The report's commit gets no answer ``times`` times; ``lands`` is called as it starts."""
    commit = _session_probe.TrackedSession.commit
    silent: list[str] = []

    async def _commit(self: Any) -> None:
        reports = [o for o in self._record.added if isinstance(o, AnalysisReport)]
        if reports and len(silent) < times:
            silent.append("silent")
            if lands is not None:
                lands()
            else:
                self._record.added.clear()
            await asyncio.sleep(3600)
        await commit(self)

    monkeypatch.setattr(_session_probe.TrackedSession, "commit", _commit)
    return silent


@pytest.mark.asyncio
async def test_a_commit_that_never_returns_is_cut_off_and_tried_again(
    redis_stub: MagicMock,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(lasting_store, "STORE_ATTEMPT_SECONDS", 2.0)
    job = fake_job()
    factory, row = _factory(job)

    silent = _commit_that_never_returns(monkeypatch, times=1)
    commit = _session_probe.TrackedSession.close

    async def _rolled_back(self: Any) -> None:
        if self._record.in_transaction and silent and not _stored(factory, AnalysisReport):
            row.row.status = "running"
        await commit(self)

    monkeypatch.setattr(_session_probe.TrackedSession, "close", _rolled_back)
    with _returns(_pipeline_result()):
        result = await asyncio.wait_for(_run(factory, redis_stub, job), 30)
    assert silent == ["silent"]
    assert result["status"] == row.row.status == "completed"
    assert len(_stored(factory, AnalysisReport)) == 1


@pytest.mark.parametrize("seen", ["before the copy", "by the copy"])
@pytest.mark.asyncio
async def test_a_commit_that_lands_late_is_not_replaced_by_the_incomplete_copy(
    redis_stub: MagicMock,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    seen: str,
) -> None:
    """The wait for the database is over when the first attempt's commit takes effect."""
    monkeypatch.setattr(lasting_store, "STORE_ATTEMPT_SECONDS", 2.0)
    monkeypatch.setattr(lasting_store, "STORE_WAIT_SECONDS", 0.0)
    job = fake_job()
    factory, row = _factory(job)
    # The commit is under way: its report is written, its completion not yet seen.
    _commit_that_never_returns(
        monkeypatch, times=1, lands=lambda: setattr(row.row, "status", "running")
    )
    status_now = worker_module.job_status_now
    reads: list[str] = []

    async def _status(*args: Any) -> str | None:
        reads.append("read")
        if len(reads) == 1:
            row.row.status = "completed"
            if seen == "by the copy":
                return None  # the first read had no answer; the commit lands after it
        return await status_now(*args)

    monkeypatch.setattr(worker_module, "job_status_now", _status)
    queued = AsyncMock()
    with (
        _returns(_pipeline_result()),
        patch("app.worker.enrich_worker.enqueue_enrichment", new=queued),
    ):
        result = await asyncio.wait_for(_run(factory, redis_stub, job), 30)

    [report] = _stored(factory, AnalysisReport)
    assert report.incomplete_reason is None
    assert result["status"] == row.row.status == "completed"
    published = _published_types(redis_stub)
    assert published.count("completed") == 1 and "error" not in published
    queued.assert_awaited_once()


@pytest.mark.asyncio
async def test_a_row_the_last_attempt_completed_is_never_announced_as_failed(
    redis_stub: MagicMock,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The commit landed, its answer did not come, and the grace ended."""
    monkeypatch.setattr(worker_module, "STOP_KEEP_GRACE", 0.05)
    job = fake_job()
    factory, row = _factory(job)

    silent = _commit_that_never_returns(
        monkeypatch, times=1, lands=lambda: setattr(row.row, "status", "completed")
    )
    with _returns(_pipeline_result()):
        task = asyncio.create_task(_run(factory, redis_stub, job))
        while not silent and not task.done():
            await asyncio.sleep(0.01)
        task.cancel()
        await asyncio.wait({task}, timeout=30)
    assert task.cancelled()
    assert row.row.status == "completed"
    published = _published_types(redis_stub)
    assert "error" not in published and published.count("completed") == 1


@pytest.mark.parametrize(("status", "times"), [("completed", 1), ("running", 0)])
@pytest.mark.asyncio
async def test_a_run_given_up_after_its_commit_landed_is_enriched(
    redis_stub: MagicMock,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    status: str,
    times: int,
) -> None:
    """A completion the row already carries is followed by its enrichment; no other one is."""
    monkeypatch.setattr(worker_module, "STOP_KEEP_GRACE", 0.05)
    job = fake_job()
    factory, row = _factory(job)
    silent = _commit_that_never_returns(
        monkeypatch, times=1, lands=lambda: setattr(row.row, "status", status)
    )
    queued = AsyncMock()
    with (
        _returns(_pipeline_result()),
        patch("app.worker.enrich_worker.enqueue_enrichment", new=queued),
    ):
        task = asyncio.create_task(_run(factory, redis_stub, job))
        while not silent and not task.done():
            await asyncio.sleep(0.01)
        task.cancel()
        await asyncio.wait({task}, timeout=30)
    assert task.cancelled()
    assert row.row.status == ("completed" if times else "failed")
    assert queued.await_count == times


@pytest.mark.asyncio
async def test_a_row_the_operator_cancelled_is_not_announced_as_failed(
    redis_stub: MagicMock,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(worker_module, "STOP_KEEP_GRACE", 0.05)
    job = fake_job()
    factory, row = _factory(job)
    silent = _commit_that_never_returns(
        monkeypatch, times=1, lands=lambda: setattr(row.row, "status", "cancelled")
    )
    with _returns(_pipeline_result()):
        task = asyncio.create_task(_run(factory, redis_stub, job))
        while not silent and not task.done():
            await asyncio.sleep(0.01)
        task.cancel()
        await asyncio.wait({task}, timeout=30)
    assert row.row.status == "cancelled"
    published = _published_types(redis_stub)
    assert "error" not in published and "cancelled" in published


@pytest.mark.asyncio
async def test_a_shutdown_before_the_pipeline_starts_ends_the_row(
    redis_stub: MagicMock,  # noqa: F811
) -> None:
    job = fake_job()
    factory, row = _factory(job)
    downloading = asyncio.Event()

    async def _slow(*_: Any, **__: Any) -> None:
        downloading.set()
        await asyncio.sleep(3600)

    with (
        _returns(_pipeline_result()),
        patch.object(worker_module, "download_the_sample", new=_slow),
    ):
        task = asyncio.create_task(_run(factory, redis_stub, job))
        await asyncio.wait_for(downloading.wait(), 30)
        task.cancel()
        await asyncio.wait({task}, timeout=30)
    assert task.cancelled()
    assert row.row.status == "failed"
    assert row.row.error_message == worker_module.NOT_STARTED_BY_SHUTDOWN
    assert _published_types(redis_stub).count("error") == 1


@pytest.mark.asyncio
async def test_a_second_shutdown_during_the_store_ends_the_row_too(
    redis_stub: MagicMock,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    job = fake_job()
    factory, row = _factory(job)
    inside = asyncio.Event()

    async def _slow(_: Any) -> Any:
        inside.set()
        await asyncio.sleep(3600)

    with (
        _returns(_pipeline_result()),
        patch.object(worker_module, "_technique_column", new=_slow),
    ):
        task = asyncio.create_task(_run(factory, redis_stub, job))
        await asyncio.wait_for(inside.wait(), 30)
        task.cancel()
        await asyncio.sleep(0.05)
        task.cancel()
        await asyncio.wait({task}, timeout=30)
    assert task.cancelled()
    assert row.row.error_message == worker_module.NOT_STORED_BY_SHUTDOWN


@pytest.mark.asyncio
async def test_a_slow_memory_write_does_not_cost_the_enrichment(
    redis_stub: MagicMock,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The enrichment is queued first, and the log names the memory write as what was cut short."""
    import threading

    monkeypatch.setattr(worker_module, "STOP_KEEP_GRACE", 0.05)
    job = fake_job()
    factory, row = _factory(job)
    writing, release = threading.Event(), threading.Event()

    def _remember(self: Any) -> bool:
        writing.set()
        release.wait(30)
        return False

    queued = AsyncMock()
    try:
        with (
            _returns(_pipeline_result()),
            patch("malspark.app.MalsparkApp.remember_the_run", new=_remember),
            patch("app.worker.enrich_worker.enqueue_enrichment", new=queued),
            caplog.at_level(logging.ERROR),
        ):
            task = asyncio.create_task(_run(factory, redis_stub, job))
            while not writing.is_set() and not task.done():
                await asyncio.sleep(0.01)
            task.cancel()
            await asyncio.wait({task}, timeout=30)
    finally:
        release.set()
    queued.assert_awaited_once()
    assert row.row.status == "completed"
    [abandoned] = [r.getMessage() for r in caplog.records if "was abandoned" in r.getMessage()]
    assert abandoned.startswith("Remembering the stored run")
    assert "error" not in _published_types(redis_stub)


@pytest.mark.asyncio
async def test_a_partial_report_waits_for_the_database_too(
    redis_stub: MagicMock,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """What the operator's cancel keeps is stored through the same outage."""
    job = fake_job()
    factory, row = _factory(job)
    raised = _down_at_commit(monkeypatch, row, [ConnectionRefusedError(REFUSED)])

    async def _cancelled(self: Any, **_: Any) -> dict[str, Any]:
        self.latest_state = {"file_hash": "a" * 64, "reports": {"static": "prose"}}
        redis_stub.get = AsyncMock(return_value=b"1")
        raise asyncio.CancelledError

    with patch("malspark.app.MalsparkApp.arun", new=_cancelled):
        result = await _run(factory, redis_stub, job)
    assert result["status"] == "cancelled"
    assert len(raised) == 1
    assert len(_stored(factory, AnalysisReport)) == 1


class _EngineAsked(Exception):
    """Ends a startup once it asked for its engine."""


@pytest.mark.parametrize("startup", ["analysis", "enrichment"])
@pytest.mark.asyncio
async def test_both_workers_check_a_pooled_connection_before_they_use_it(startup: str) -> None:
    from app.worker import enrich_worker

    engine = MagicMock(side_effect=_EngineAsked)
    start, where = (
        (worker_module.startup, "app.worker.analysis_worker.create_async_engine")
        if startup == "analysis"
        # Imported inside the function.
        else (enrich_worker.enrich_startup, "sqlalchemy.ext.asyncio.create_async_engine")
    )
    with (
        patch(where, new=engine),
        patch("app.bootstrap.require_bootstrap"),
        patch("app.logging_config.setup_logging"),
        patch.object(worker_module, "setup_logging"),
        pytest.raises(_EngineAsked),
    ):
        await start({})
    assert engine.call_args.kwargs["pool_pre_ping"] is True


# ── a graph that raised ─────────────────────────────────────────────


@pytest.mark.asyncio
async def test_a_graph_that_raised_keeps_what_the_run_had_produced(
    redis_stub: MagicMock,  # noqa: F811
) -> None:
    job = fake_job()
    factory, row = _factory(job)

    async def _raises(self: Any, **_: Any) -> dict[str, Any]:
        self.latest_state = {
            "file_hash": "a" * 64,
            "file_name": "sample.exe",
            "reports": {"static": "the static analyst's prose"},
        }
        self.failed_step = "node dynamic"
        raise KeyError("a value nobody should publish")

    with patch("malspark.app.MalsparkApp.arun", new=_raises):
        result = await _run(factory, redis_stub, job)

    assert result["status"] == "failed"
    assert row.row.status == "failed"
    assert row.row.error_message.startswith("KeyError (error id ")
    [report] = _stored(factory, AnalysisReport)
    assert report.agent_reports == {"static": "the static analyst's prose"}
    assert report.verdict == "Unknown"
    assert report.incomplete_reason.startswith("Stopped by an error (KeyError, error id ")
    assert "node dynamic" in report.incomplete_reason
    assert "nobody should publish" not in report.incomplete_reason
    assert report.malware_report["degradation_reasons"][-1] == report.incomplete_reason
    assert report.run_summary["degraded_mode"] is True
