"""The statements the app writes for PostgreSQL run on one, through the routes that send them.

The app is the one ``create_app()`` builds, over a migrated database: the
upload's insert that yields to a row already there and its lock on the
sample's bytes, the JSON paths the dashboard and a sandbox report's delete
read, the package's read-only snapshot, and the lock every write of the
report formats holds.
"""

from __future__ import annotations

import hashlib
import io
import tarfile
import uuid
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
import pytest_asyncio
import sqlalchemy as sa

from app.api.v1 import samples
from app.main import create_app
from app.models.audit import AuditLog
from app.models.job import AnalysisJob
from app.models.report import AnalysisReport
from app.models.sample import Sample
from app.models.sandbox_report import SandboxReportRow
from app.models.user import User
from app.services import object_store, report_formats_lock
from tests.app_database import bearer, point_the_app_at


def _user(name: str) -> User:
    return User(
        id=uuid.uuid4(),
        email=f"{name}@example.test",
        hashed_password="x",
        full_name=name,
        role="analyst",
        is_active=True,
        token_generation=0,
    )


@pytest_asyncio.fixture
async def api(factory: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> Any:
    from app.config import settings

    point_the_app_at(monkeypatch, factory)
    monkeypatch.setattr(settings, "upload_temp_dir", str(tmp_path))
    stored: list[str] = []

    async def _stored(*, storage_path: str, **_kw: Any) -> None:
        stored.append(storage_path)

    removed: list[str] = []
    monkeypatch.setattr(samples, "store_sample_bytes", _stored)
    monkeypatch.setattr(object_store, "client", lambda *_a, **_kw: None)
    monkeypatch.setattr(object_store, "remove", lambda _store, path: removed.append(path))
    monkeypatch.setattr(object_store, "remove_prefix", lambda _store, prefix: 0)

    one, two = _user("one"), _user("two")
    async with factory() as session:
        session.add_all([one, two])
        await session.commit()
    # An address the audit log's column holds: the test client's own is a word.
    transport = httpx.ASGITransport(app=create_app(), client=("127.0.0.1", 50000))
    async with httpx.AsyncClient(transport=transport, base_url="http://test/api/v1") as client:
        yield SimpleNamespace(
            client=client, factory=factory, one=one, two=two, stored=stored, removed=removed
        )


async def _upload(api: SimpleNamespace, user: User, content: bytes) -> str:
    answer = await api.client.post(
        "/samples/upload", headers=bearer(user), files={"file": ("sample.bin", content)}
    )
    assert answer.status_code == 201, answer.text
    return str(answer.json()["id"])


@pytest.mark.asyncio
async def test_a_sample_is_one_row_per_user_and_one_object(api: SimpleNamespace) -> None:
    content = b"the same bytes"
    first = await _upload(api, api.one, content)
    assert await _upload(api, api.one, content) == first
    second = await _upload(api, api.two, content)
    assert second != first
    # Each is given the row of their own again.
    assert await _upload(api, api.two, content) == second

    path = (
        f"samples/{hashlib.sha256(content).hexdigest()[:2]}/{hashlib.sha256(content).hexdigest()}"
    )
    assert api.stored == [path]
    async with api.factory() as session:
        owners = (await session.scalars(sa.select(Sample.uploaded_by))).all()
        audited = (await session.scalars(sa.select(AuditLog).order_by(AuditLog.created_at))).all()
    assert sorted(owners) == sorted([api.one.id, api.two.id])
    assert [str(row.ip_address) for row in audited] == ["127.0.0.1"] * 4
    assert [row.details["deduplicated"] for row in audited] == [False, True, False, True]


@pytest.mark.asyncio
async def test_a_sample_s_bytes_go_with_its_last_row(api: SimpleNamespace) -> None:
    kept = {user.id: await _upload(api, user, b"shared") for user in (api.one, api.two)}
    for user, removed in ((api.one, 0), (api.two, 1)):
        gone = await api.client.delete(f"/samples/{kept[user.id]}", headers=bearer(user))
        assert gone.status_code == 204, gone.text
        assert len(api.removed) == removed


async def _run(api: SimpleNamespace, status: str, **config: Any) -> SimpleNamespace:
    """A stored run of ``one``'s: its sample, a sandbox report, the job and its report."""
    ids = SimpleNamespace(**{k: uuid.uuid4() for k in ("sample", "sandbox", "job", "report")})
    if "sandbox_report_id" in config:
        config["sandbox_report_id"] = str(ids.sandbox)
    async with api.factory() as session:
        session.add(
            Sample(
                id=ids.sample,
                sha256=hashlib.sha256(ids.sample.bytes).hexdigest(),
                original_filename="sample.bin",
                file_size_bytes=1,
                storage_path="samples/x",
                uploaded_by=api.one.id,
            )
        )
        await session.flush()
        session.add(
            SandboxReportRow(
                id=ids.sandbox,
                sample_id=ids.sample,
                storage_path="sandbox/x",
                format="cape2",
                size_bytes=1,
                sha256_of_blob="0" * 64,
                sample_sha256_match=True,
                uploaded_by=api.one.id,
            )
        )
        session.add(
            AnalysisJob(
                id=ids.job,
                sample_id=ids.sample,
                created_by=api.one.id,
                status=status,
                duration_seconds=12.5,
                config=config,
            )
        )
        await session.flush()
        session.add(
            AnalysisReport(
                id=ids.report,
                job_id=ids.job,
                verdict="Malware",
                run_summary={"evidence": {"by_tool": {"a_tool": 3}}},
            )
        )
        await session.commit()
    return ids


@pytest.mark.asyncio
async def test_the_dashboard_reads_its_counts(api: SimpleNamespace) -> None:
    for _ in range(2):
        await _run(api, "completed")
    tools = await api.client.get("/dashboard/tools", headers=bearer(api.one))
    assert tools.json()["tools"] == [{"tool": "a_tool", "calls": 6, "runs": 2}]
    stats = (await api.client.get("/dashboard/stats", headers=bearer(api.one))).json()
    assert stats["verdict_distribution"] == {"Malware": 2}
    assert stats["avg_duration_seconds"] == 12.5


@pytest.mark.asyncio
@pytest.mark.parametrize(("config", "status"), [({"sandbox_report_id": ""}, 409), ({}, 204)])
async def test_a_sandbox_report_a_waiting_run_names_is_not_deleted(
    api: SimpleNamespace, config: dict[str, Any], status: int
) -> None:
    ids = await _run(api, "pending", **config)
    answer = await api.client.delete(
        f"/samples/{ids.sample}/sandbox-reports/{ids.sandbox}", headers=bearer(api.one)
    )
    assert answer.status_code == status, answer.text


@pytest.mark.asyncio
async def test_a_package_is_built_from_one_snapshot(api: SimpleNamespace) -> None:
    ids = await _run(api, "completed")
    answer = await api.client.get(f"/jobs/{ids.job}/package", headers=bearer(api.one))
    assert answer.status_code == 200, answer.text
    with tarfile.open(fileobj=io.BytesIO(answer.content)) as package:
        assert any(name.endswith("manifest.json") for name in package.getnames())


@pytest.mark.asyncio
async def test_a_write_of_the_report_formats_keeps_every_other_connection_s_out(
    factory: Any,
) -> None:
    free = sa.text("SELECT pg_try_advisory_xact_lock(:key)")
    key = {"key": report_formats_lock._LOCK_KEY}
    async with factory() as writer, factory() as other:
        async with report_formats_lock.report_formats_serialised(writer):
            assert await other.scalar(free, key) is False
        # Held past the block, until the write commits.
        assert await other.scalar(free, key) is False
        await writer.commit()
        assert await other.scalar(free, key) is True
