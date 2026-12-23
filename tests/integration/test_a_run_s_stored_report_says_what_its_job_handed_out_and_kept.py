"""Whichever way a run ends, its stored report says what the job handed out and kept.

A run ends completed, failed after its report was built, or stopped by the
operator. Each of them stores a report, and each report carries the readings
of the sample copies the job handed out (one taken before the pipeline starts,
one after it ends and before the copies are removed), the target the sandbox
named where that is not the sample, and the parts of an answer the job's
object store keeps whole. A completed run also queues its report's enrichment,
on the queue the operator's setting names.

The whole worker runs here on the job harness: the pipeline is a stand-in that
does to the job's container and copies what a run does, the object store holds
its objects in memory, and nothing reaches a service.
"""

from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.worker import analysis_worker as worker_module
from app.worker.analysis_worker import ANALYSIS_QUEUE, run_analysis
from app.worker.enrich_worker import ENRICHMENT_QUEUE
from malspark.analysis.sample_integrity import (
    AT_END,
    AT_START,
    DOWNLOAD,
    MIRROR,
    RECORD_KEY,
    SANDBOX_KEY,
)
from malspark.schemas.evidence_spill import spill_part
from tests.integration._session_probe import (
    JobRow,
    SessionFactory,
    TrackedSession,
    fake_job,
    fake_sample,
    rows_for,
)

SAMPLE = b"MZ the bytes taken in"
INTAKE = hashlib.sha256(SAMPLE).hexdigest()
CHANGED = b"MZ other bytes"
ANOTHER_TARGET = hashlib.sha256(b"another file").hexdigest()
ANSWER = "the whole answer of a call"


class _Store:
    """A MinIO client double: it serves the one sample and keeps what is put."""

    def __init__(self) -> None:
        self.objects: dict[str, bytes] = {}
        self.removed: list[str] = []

    def bucket_exists(self, _bucket: str) -> bool:
        return True

    def fget_object(self, _bucket: str, path: str, target: str) -> None:
        assert path == f"samples/{INTAKE[:2]}/{INTAKE}"
        Path(target).write_bytes(SAMPLE)

    def put_object(
        self, _bucket: str, path: str, data: Any, length: int, content_type: str
    ) -> None:
        self.objects[path] = data.read()

    def remove_object(self, _bucket: str, path: str) -> None:
        self.objects.pop(path, None)
        self.removed.append(path)


class _Run:
    """The pipeline's stand-in: it reads and changes the job's copies, and ends as told."""

    def __init__(self, ends: str, stop: Any) -> None:
        self.ends = ends
        self.stop = stop
        self.handed: list[bytes] = []
        self.copies: list[Path] = []

    async def __call__(self, app: Any, copies: list[Path]) -> dict[str, Any]:
        self.copies = copies
        self.handed = [path.read_bytes() for path in copies]
        for path in copies:
            path.write_bytes(CHANGED)
        container = app.container
        container.sample_sha256 = INTAKE
        container.sandbox_target_claim = {
            "provider": "triage",
            "task_id": "9",
            "sha256": ANOTHER_TARGET,
        }
        ref = spill_part(container.get_evidence_spill(), "answer", ANSWER)
        state = {
            "file_hash": INTAKE,
            "file_name": "sample.exe",
            "run_started_at": 1.0,
            "final_decision": "Malware",
            "reports": {"static": "static prose"},
            "revised_reports": {},
            "isr_reports": {},
            "evidence_ledger": [
                {
                    "id": "ev_0001",
                    "seq": 1,
                    "agent": "static",
                    "tool": "strings",
                    "args": {},
                    "output": "cut",
                    "ok": True,
                    "spilled": [ref],
                }
            ],
            "discussion_history": [],
            "degradation_reasons": [],
            "stage_results": {},
            "run_summary": {"degraded_mode": False, "degradation_reasons": []},
            "malware_report": {"verdict": "Malware", "degradation_reasons": []},
        }
        if self.ends == "stopped":
            app.latest_state = state
            self.stop()
            await asyncio.sleep(3600)
        if self.ends == "failed":
            app.built_report = state
            app.failed_step = "node after_report"
            raise RuntimeError("a step after the report")
        return state


@pytest.fixture
def settings_in_force(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """The operator's stored ``api.`` settings, a test may add to."""
    from app import runtime_config as rc

    stored: dict[str, Any] = {"api.mock_mode_allowed": True, "api.enrichment_enabled": False}

    async def _overrides() -> dict[str, Any]:
        return stored

    monkeypatch.setattr(rc.runtime_config, "_overrides", _overrides)
    return stored


@pytest.fixture
def store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    """The object store in memory, and every folder of the worker under ``tmp_path``."""
    from app import config as api_config
    from app.services import object_store
    from malspark.core.config import reset_settings_cache

    held = _Store()
    monkeypatch.setattr(object_store, "client", lambda *_a, **_k: held)
    monkeypatch.setenv("MALSPARK_MOCK_MODE", "true")
    monkeypatch.setenv("UPLOAD_TEMP_DIR", str(tmp_path / "tmp"))
    monkeypatch.setenv("SAMPLES_DIR", str(tmp_path / "samples"))
    monkeypatch.setattr(api_config, "_settings", None)
    yield held
    reset_settings_cache()


async def _run_the_job(tmp_path: Path, ends: str) -> tuple[_Run, SessionFactory, Any, Any]:
    job = fake_job()
    row = JobRow(job)
    factory = SessionFactory(
        rows_for(job, fake_sample(job.sample_id, sha256=INTAKE)), on_execute=row
    )
    redis = MagicMock()
    for name in ("publish", "aclose", "set", "delete"):
        setattr(redis, name, AsyncMock())
    redis.get = AsyncMock(return_value=None)

    def _cancelled_by_the_operator() -> None:
        row.row.status = "cancelled"
        redis.get = AsyncMock(return_value=b"1")

    run = _Run(ends, _cancelled_by_the_operator)

    async def _arun(self: Any, **_: Any) -> dict[str, Any]:
        copies = [path for path in sorted(tmp_path.rglob("*")) if path.is_file()]
        return await run(self, [path for path in copies if path.read_bytes() == SAMPLE])

    pool = MagicMock()
    pool.enqueue_job = AsyncMock(return_value=MagicMock(job_id="enrich"))
    pool.delete = AsyncMock()
    pool.exists = AsyncMock(return_value=0)
    with (
        patch("malspark.app.MalsparkApp.arun", new=_arun),
        patch.object(worker_module, "CANCEL_POLL_SECONDS", 0.01),
    ):
        result = await run_analysis(
            {"redis": redis, "db_session": factory, "arq_pool": pool}, str(job.id)
        )
    return run, factory, pool, result


def _added(factory: SessionFactory, model: type) -> list[Any]:
    return [obj for session in factory.sessions for obj in session.added if isinstance(obj, model)]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("ends", "status"), [("completed", "completed"), ("failed", "failed"), ("stopped", "cancelled")]
)
async def test_the_report_carries_the_copies_the_target_and_the_kept_parts(
    ends: str, status: str, tmp_path: Path, store: _Store, settings_in_force: dict[str, Any]
) -> None:
    from app.models.evidence import EvidenceEntry
    from app.models.report import AnalysisReport

    run, factory, _, result = await _run_the_job(tmp_path, ends)

    assert result["status"] == status, result
    # The download and the mirror written for the server that opens it.
    assert run.handed == [SAMPLE, SAMPLE]
    [report] = _added(factory, AnalysisReport)

    # Read before the pipeline had them and after it, while they still stood.
    record = report.run_summary[RECORD_KEY]
    read = [(r["copy"], r["at"], r["sha256"]) for r in record["readings"]]
    changed = hashlib.sha256(CHANGED).hexdigest()
    assert sorted(read) == sorted(
        [
            (DOWNLOAD, AT_START, INTAKE),
            (MIRROR, AT_START, INTAKE),
            (DOWNLOAD, AT_END, changed),
            (MIRROR, AT_END, changed),
        ]
    )
    assert record["changed"] is True
    assert not any(path.exists() for path in run.copies)

    # The sandbox's own target, on the report of every end.
    assert report.run_summary[SANDBOX_KEY]["sandbox_sha256"] == ANOTHER_TARGET
    assert report.run_summary[SANDBOX_KEY]["expected_sha256"] == INTAKE

    # The part is in the job's store under the key its row gives.
    [row] = _added(factory, EvidenceEntry)
    [ref] = row.spilled
    assert "error" not in ref
    assert store.objects[ref["key"]] == ANSWER.encode()


@pytest.mark.asyncio
async def test_a_part_the_store_does_not_take_is_said_on_the_stored_row(
    tmp_path: Path, store: _Store, settings_in_force: dict[str, Any]
) -> None:
    """The writes are waited for before the rows are built: no row names an absent object."""
    from app.models.evidence import EvidenceEntry

    def _refused(*_a: Any, **_k: Any) -> None:
        raise OSError("refused")

    store.put_object = _refused  # type: ignore[method-assign]

    _, factory, _, result = await _run_the_job(tmp_path, "completed")

    assert result["status"] == "completed", result
    [row] = _added(factory, EvidenceEntry)
    [ref] = row.spilled
    assert ref["error"] == "upload_failed (OSError)" and "key" not in ref


@pytest.mark.asyncio
async def test_the_job_s_store_takes_no_part_once_the_ledger_is_stored(
    tmp_path: Path,
    store: _Store,
    settings_in_force: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.models.evidence import EvidenceEntry
    from app.services import object_store

    sinks: list[Any] = []
    late: list[dict[str, Any]] = []
    make, add = object_store.evidence_spill, TrackedSession.add

    def _made(*args: Any, **kwargs: Any) -> Any:
        sinks.append(make(*args, **kwargs))
        return sinks[-1]

    def _added_row(self: Any, obj: Any) -> None:
        if isinstance(obj, EvidenceEntry):
            late.extend(spill_part(sink, "output", "after") for sink in sinks)
        add(self, obj)

    monkeypatch.setattr(object_store, "evidence_spill", _made)
    monkeypatch.setattr(TrackedSession, "add", _added_row)

    await _run_the_job(tmp_path, "completed")

    assert [ref["error"] for ref in late] == ["upload_failed (store closed)"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("dedicated", "queue"), [(True, ENRICHMENT_QUEUE), (False, ANALYSIS_QUEUE)]
)
async def test_a_completed_run_queues_its_enrichment_where_the_setting_says(
    dedicated: bool,
    queue: str,
    tmp_path: Path,
    store: _Store,
    settings_in_force: dict[str, Any],
) -> None:
    from app.models.report import AnalysisReport

    settings_in_force["api.enrichment_enabled"] = True
    settings_in_force["api.enrichment_dedicated_worker"] = dedicated

    _, factory, pool, result = await _run_the_job(tmp_path, "completed")

    assert result["status"] == "completed", result
    [report] = _added(factory, AnalysisReport)
    pool.enqueue_job.assert_awaited_once()
    call = pool.enqueue_job.await_args
    assert call.args == ("enrich_threat_intel", str(report.id))
    assert call.kwargs["_queue_name"] == queue


@pytest.mark.asyncio
@pytest.mark.parametrize("ends", ["completed", "failed", "stopped"])
async def test_no_enrichment_is_queued_where_it_is_off_or_the_run_did_not_complete(
    ends: str, tmp_path: Path, store: _Store, settings_in_force: dict[str, Any]
) -> None:
    settings_in_force["api.enrichment_enabled"] = ends != "completed"

    _, _, pool, _ = await _run_the_job(tmp_path, ends)

    pool.enqueue_job.assert_not_awaited()
