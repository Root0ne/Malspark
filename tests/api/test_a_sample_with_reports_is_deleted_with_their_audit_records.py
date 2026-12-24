"""Deleting a sample deletes its reports first, each with its record on the audit chain.

The route runs over the real models on SQLite with foreign keys enforced, so a
report left behind refuses the job's delete as PostgreSQL would. The async
driver for SQLite is not a dependency, so a thin adapter awaits the synchronous
session's calls.
"""

from __future__ import annotations

import threading
import uuid
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
import sqlalchemy as sa
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.dialects import postgresql
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.api.v1 import samples as module
from app.database import Base, get_db
from app.deps import require_active_user
from app.models.audit import AuditLog
from app.models.evidence import EvidenceEntry
from app.models.job import AnalysisJob
from app.models.report import AgentFinding, AgentMessage, AnalysisReport
from app.models.sample import Sample
from app.models.sandbox_report import SandboxReportRow
from app.models.user import User
from app.services import audit_chain, ledger_chain, object_store
from tests.credential_shapes import lowercase_body


@compiles(postgresql.JSONB, "sqlite")
def _jsonb(element, compiler, **kw):  # noqa: ANN001, ANN202
    return "JSON"


@compiles(postgresql.INET, "sqlite")
def _inet(element, compiler, **kw):  # noqa: ANN001, ANN202
    return "TEXT"


class _Nested:
    def __init__(self, session: Session) -> None:
        self.savepoint = session.begin_nested()

    async def __aenter__(self) -> None:
        self.savepoint.__enter__()

    async def __aexit__(self, *exc: Any) -> Any:
        return self.savepoint.__exit__(*exc)


class _Awaited:
    """An ORM ``Session``'s calls, awaited as ``AsyncSession``'s are."""

    def __init__(self, session: Session) -> None:
        self.session = session

    async def execute(self, statement: Any, *args: Any, **kwargs: Any) -> Any:
        return self.session.execute(statement, *args, **kwargs)

    async def get(self, *args: Any, **kwargs: Any) -> Any:
        return self.session.get(*args, **kwargs)

    async def delete(self, row: Any) -> None:
        self.session.delete(row)

    async def flush(self) -> None:
        self.session.flush()

    async def commit(self) -> None:
        self.session.commit()

    def add(self, row: Any) -> None:
        self.session.add(row)

    def begin_nested(self) -> _Nested:
        return _Nested(self.session)


@pytest.fixture(autouse=True)
def _no_worker_holds_a_job(monkeypatch: pytest.MonkeyPatch) -> None:
    """Redis answers that no worker holds a job of the sample any more."""
    redis = MagicMock(aclose=AsyncMock())
    redis.mget = AsyncMock(side_effect=lambda keys: [None] * len(keys))
    monkeypatch.setattr(module, "_owners_redis", lambda: redis)


@pytest.fixture
def stored(monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    engine = sa.create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )

    @sa.event.listens_for(engine, "connect")
    def _connected(connection: Any, _record: Any) -> None:
        connection.execute("PRAGMA foreign_keys=ON")
        # The lock on the sample's bytes is PostgreSQL's.
        connection.create_function("hashtextextended", 2, lambda text, seed: 0)
        connection.create_function("pg_advisory_xact_lock", 1, lambda key: None)

    Base.metadata.create_all(engine)
    session = Session(engine, expire_on_commit=False)
    owner = User(
        id=uuid.uuid4(), email="o@example.test", hashed_password="x", full_name="o", role="analyst"
    )
    sample = Sample(
        id=uuid.uuid4(),
        sha256="e" * 64,
        original_filename="sample.exe",
        file_size_bytes=1,
        storage_path="samples/ee/e",
        uploaded_by=owner.id,
    )
    session.add(owner)
    session.flush()
    session.add(sample)
    session.flush()
    reports = []
    for index in range(3):
        job = AnalysisJob(
            id=uuid.uuid4(),
            sample_id=sample.id,
            created_by=owner.id,
            status="completed" if index < 2 else "failed",
            config={},
        )
        session.add(job)
        session.flush()
        if index == 2:
            continue  # a job that ended without a report
        report = AnalysisReport(
            id=uuid.uuid4(),
            job_id=job.id,
            verdict="Malware",
            ledger_seal={"digest": f"{index}" * 64, "core_digest": "c" * 64},
        )
        report.agent_findings.append(AgentFinding(agent_name="static", domain="static"))
        session.add(report)
        reports.append((report.id, job.id))
    session.commit()
    # A request starts with nothing loaded.
    session.expunge_all()

    key = ledger_chain.derive_key(lowercase_body(43), ledger_chain.KEY_LABEL)
    monkeypatch.setattr(ledger_chain, "platform_key_status", lambda: (key, None))
    monkeypatch.setattr(module, "_minio_client", lambda: MagicMock())
    monkeypatch.setattr(object_store, "remove_prefix", lambda store, prefix: 0)
    monkeypatch.setattr("app.worker.sample_files.remove_for_sha", lambda sha, subdirs=None: [])

    async def _settings(db: Any) -> Any:
        return MagicMock()

    monkeypatch.setattr(module, "effective_core_settings", _settings)
    app = FastAPI()
    app.include_router(module.router, prefix="/api/v1")

    async def _db() -> Any:
        try:
            yield _Awaited(session)
            session.commit()
        except Exception:
            session.rollback()
            raise

    app.dependency_overrides[get_db] = _db
    app.dependency_overrides[require_active_user] = lambda: SimpleNamespace(id=owner.id)
    yield SimpleNamespace(
        client=TestClient(app), session=session, sample=sample.id, owner=owner.id, reports=reports
    )
    session.close()


def _count(session: Session, model: Any) -> int:
    return session.scalar(sa.select(sa.func.count()).select_from(model)) or 0


def test_everything_the_sample_owns_goes_and_each_report_leaves_its_record(stored: Any) -> None:
    answered = stored.client.delete(f"/api/v1/samples/{stored.sample}")

    assert answered.status_code == 204, answered.text
    for model in (Sample, AnalysisJob, AnalysisReport, AgentFinding, AgentMessage):
        assert _count(stored.session, model) == 0, model
    for model in (EvidenceEntry, SandboxReportRow):
        assert _count(stored.session, model) == 0, model
    rows = stored.session.scalars(
        sa.select(AuditLog)
        .where(AuditLog.action == audit_chain.REPORT_DELETE)
        .order_by(AuditLog.chain_seq)
    ).all()
    assert {(row.details["report_id"], row.resource_id) for row in rows} == {
        (str(report), str(job)) for report, job in stored.reports
    }
    assert [row.chain_seq for row in rows] == [1, 2]
    assert {row.user_id for row in rows} == {stored.owner}


def test_a_deletion_that_cannot_be_recorded_deletes_nothing(
    stored: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    recorded: list[Any] = []

    async def _second_refused(db: Any, report: Any, *, user_id: Any = None) -> Any:
        recorded.append(report.id)
        if len(recorded) == 2:
            raise audit_chain.DeletionNotChained(report.id)
        return object()

    monkeypatch.setattr(audit_chain, "record_report_deletion", _second_refused)
    answered = stored.client.delete(f"/api/v1/samples/{stored.sample}")

    assert answered.status_code == 503
    assert "nothing was deleted" in answered.json()["detail"]
    assert _count(stored.session, AnalysisReport) == 2
    assert _count(stored.session, AnalysisJob) == 3 and _count(stored.session, Sample) == 1


def test_the_objects_are_removed_in_the_store_s_own_threads(
    stored: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A store that does not answer holds none of the threads the API's other work runs in."""
    stored.session.add(
        SandboxReportRow(
            id=uuid.uuid4(),
            sample_id=stored.sample,
            storage_path="sandbox-reports/one",
            format="cape",
            size_bytes=1,
            sha256_of_blob="f" * 64,
            sample_sha256_match=True,
            uploaded_by=stored.owner,
        )
    )
    stored.session.commit()
    stored.session.expunge_all()
    ran_in: dict[str, str] = {}

    def _removed(store: Any, path: str) -> int:
        ran_in[path.split("/")[0]] = threading.current_thread().name
        return 0

    monkeypatch.setattr(object_store, "remove_prefix", _removed)
    monkeypatch.setattr(object_store, "remove", _removed)
    assert stored.client.delete(f"/api/v1/samples/{stored.sample}").status_code == 204

    assert set(ran_in) == {"evidence", "sandbox-reports", "samples"}
    assert [name for name in ran_in.values() if not name.startswith("object-store")] == []
