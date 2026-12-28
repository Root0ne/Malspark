"""A list page reads the columns it answers with, never a stored report or transcript.

A job, a sample and a report each bring what hangs from them by default; a page
of a hundred rows would read a hundred whole runs to print one line of each.
The lists run over the real models on SQLite, awaited through a thin adapter,
and every statement they send is recorded.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest
import sqlalchemy as sa
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.dialects import postgresql
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.api.v1 import dashboard, jobs, reports, samples
from app.database import Base, get_db
from app.deps import get_current_user
from app.models.job import AnalysisJob
from app.models.report import AgentFinding, AgentMessage, AnalysisReport
from app.models.sample import Sample
from app.models.user import User


@compiles(postgresql.JSONB, "sqlite")
def _jsonb(element, compiler, **kw):  # noqa: ANN001, ANN202
    return "JSON"


@compiles(postgresql.INET, "sqlite")
def _inet(element, compiler, **kw):  # noqa: ANN001, ANN202
    return "TEXT"


# What no list answers with: the stored documents, the transcript's text and
# the findings' own columns.
UNREAD = ("malware_report", "stix_bundle", "agent_messages.", "agent_findings.agent_name")


@pytest.fixture
def world() -> Iterator[SimpleNamespace]:
    engine = sa.create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    session = Session(engine, expire_on_commit=False)
    owner, other = (
        User(
            id=uuid.uuid4(),
            email=f"{name}@example.test",
            hashed_password="x",
            full_name=name,
            role="analyst",
        )
        for name in ("owner", "other")
    )
    session.add_all([owner, other])
    session.flush()
    for index, user in enumerate((owner, other)):
        sample = Sample(
            id=uuid.uuid4(),
            sha256=str(index) * 64,
            original_filename=f"{user.full_name}.exe",
            file_size_bytes=1,
            storage_path="samples/x",
            uploaded_by=user.id,
        )
        session.add(sample)
        session.flush()
        job = AnalysisJob(
            id=uuid.uuid4(), sample_id=sample.id, created_by=user.id, status="completed", config={}
        )
        session.add(job)
        session.flush()
        report = AnalysisReport(
            id=uuid.uuid4(),
            job_id=job.id,
            verdict="Malware",
            overall_confidence=0.9,
            mitre_techniques=[{"id": "T1055"}, {"id": "T1027"}],
            malware_report={"large": "document"},
            incomplete_reason="kept",
        )
        report.agent_findings.extend(
            AgentFinding(agent_name=name, domain="static") for name in ("a", "b", "c")
        )
        report.transcript.append(AgentMessage(seq=0, speaker="a", role="analyst", round=0))
        session.add(report)
    session.commit()
    session.expunge_all()

    statements: list[str] = []
    sa.event.listen(
        engine,
        "before_cursor_execute",
        lambda _c, _cur, statement, *_rest: statements.append(statement),
    )

    class _Awaited:
        async def execute(self, *args: Any, **kwargs: Any) -> Any:
            return session.execute(*args, **kwargs)

    app = FastAPI()
    for module in (dashboard, jobs, reports, samples):
        app.include_router(module.router, prefix="/api/v1")
    app.dependency_overrides[get_db] = _Awaited
    app.dependency_overrides[get_current_user] = lambda: SimpleNamespace(id=owner.id)
    yield SimpleNamespace(client=TestClient(app), statements=statements, session=session)
    session.close()


@pytest.mark.parametrize("path", ["jobs", "samples", "reports"])
def test_a_list_reads_no_stored_run(world: SimpleNamespace, path: str) -> None:
    answer = world.client.get(f"/api/v1/{path}")
    assert answer.status_code == 200, answer.text
    assert answer.json()["total"] == len(answer.json()["items"]) == 1
    read = [name for name in UNREAD for s in world.statements if name in s.lower()]
    assert read == []


def test_the_job_list_still_names_the_sample(world: SimpleNamespace) -> None:
    item = world.client.get("/api/v1/jobs").json()["items"][0]
    assert (item["sample_filename"], item["sample_sha256"]) == ("owner.exe", "0" * 64)


def test_the_report_list_answers_as_before(world: SimpleNamespace) -> None:
    item = world.client.get("/api/v1/reports").json()["items"][0]
    assert item["created_at"]
    assert {k: v for k, v in item.items() if k not in ("id", "job_id", "created_at")} == {
        "sample_filename": "owner.exe",
        "verdict": "Malware",
        "overall_confidence": 0.9,
        "malware_category": None,
        "techniques_count": 2,
        "findings_count": 3,
        "incomplete_reason": "kept",
        "verdict_not_given": None,
    }


def test_a_run_no_judge_gave_a_verdict_is_counted_apart(world: SimpleNamespace) -> None:
    def _stats() -> tuple[dict[str, int], int]:
        body = world.client.get("/api/v1/dashboard/stats").json()
        return body["verdict_distribution"], body["verdicts_not_given"]

    assert _stats() == ({"Malware": 1}, 0)
    for report in world.session.scalars(sa.select(AnalysisReport)):
        report.verdict = "Suspicious"
        report.run_summary = {"verdict_not_given": "the judge did not answer"}
    world.session.commit()
    assert _stats() == ({}, 1)
    listed = world.client.get("/api/v1/reports").json()["items"]
    assert [item["verdict_not_given"] for item in listed] == ["the judge did not answer"]


@pytest.mark.parametrize("path", ["dashboard/stats", "reports"])
def test_a_run_s_summary_is_opened_only_under_the_word_that_may_stand_in(
    world: SimpleNamespace, path: str
) -> None:
    """A stored summary holds the whole run's record; a judge's own word needs none of it."""
    assert world.client.get(f"/api/v1/{path}").status_code == 200
    opened = [statement for statement in world.statements if "run_summary" in statement]
    assert opened
    guarded = re.compile(r"CASE WHEN \(analysis_reports\.verdict = \?\) THEN .+? END")
    assert [s for s in opened if "run_summary" in guarded.sub("", s)] == []
