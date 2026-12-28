"""A finished job can be asked a follow-up question; a job that has not finished cannot.

``POST /jobs/{id}/follow-ups`` reads the stored run, ends its transaction,
asks the reporter's model and writes the answer in a new one; ``GET`` lists the
job's follow-ups. Both are the job owner's alone, checked the way every job
route checks it (``AnalysisService.get_job``): another account's job is not
found. A job still pending or running is a 409 that says why.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from contextlib import suppress
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import anyio
import pytest
import sqlalchemy as sa
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.dialects import postgresql
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool, StaticPool

from app.api.v1.jobs import _answer_and_store, _get_service, router
from app.database import Base, async_engine, get_db
from app.deps import get_current_user
from app.models.follow_up import JobFollowUp
from app.models.job import AnalysisJob
from app.models.job_event import JobEvent
from app.models.report import AnalysisReport
from app.models.sample import Sample
from app.models.user import User
from app.services import follow_up
from malspark.reporting.models import QuestionAnswer

OWNER = uuid.uuid4()


class _Session:
    """The bits of ``AsyncSession`` the routes touch, with a transaction flag."""

    def __init__(self) -> None:
        self.in_transaction = False
        self.commits = 0
        self.rollbacks = 0

    async def commit(self) -> None:
        self.in_transaction = False
        self.commits += 1

    async def rollback(self) -> None:
        self.in_transaction = False
        self.rollbacks += 1

    async def close(self) -> None:
        self.in_transaction = False


class _Jobs:
    """``AnalysisService`` as the routes use it: a job is found for its owner only."""

    def __init__(self, job: Any) -> None:
        self.job = job

    async def get_job(self, job_id: uuid.UUID, user: Any) -> Any:
        if self.job is None or self.job.id != job_id or user.id != self.job.created_by:
            return None
        return self.job


def _job(status: str = "completed") -> Any:
    return MagicMock(id=uuid.uuid4(), status=status, created_by=OWNER, config={})


def _row(job_id: uuid.UUID, question: str = "Does it beacon?") -> Any:
    answer = QuestionAnswer(question=question, outcome="not_determinable", checks=["why"])
    return MagicMock(
        id=uuid.uuid4(),
        job_id=job_id,
        report_id=uuid.uuid4(),
        question=question,
        outcome="not_determinable",
        answer=answer.model_dump(mode="json"),
        model="openai gpt-test",
        model_source="the current report model",
        report_sha256="a" * 64,
        record=None,
        notes=["this follow-up is not on the audit chain: no key"],
        answered_at=datetime(2026, 10, 23, tzinfo=UTC),
    )


@pytest.fixture
def session() -> _Session:
    return _Session()


def _client(session: _Session, job: Any, user_id: uuid.UUID = OWNER) -> TestClient:
    app = FastAPI()
    app.include_router(router, prefix="/api/v1")
    app.dependency_overrides[get_current_user] = lambda: MagicMock(id=user_id)
    app.dependency_overrides[get_db] = lambda: session
    app.dependency_overrides[_get_service] = lambda: _Jobs(job)
    return TestClient(app)


@pytest.mark.parametrize("status", ["pending", "running"])
def test_a_job_that_has_not_finished_is_a_409_that_says_why(
    session: _Session, status: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def _never(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("nothing is asked of a job that has not finished")

    monkeypatch.setattr(follow_up, "answer", _never)
    job = _job(status)

    res = _client(session, job).post(f"/api/v1/jobs/{job.id}/follow-ups", json={"question": "q"})

    assert res.status_code == 409
    assert f"has not finished (it is {status})" in res.json()["detail"]


def test_another_accounts_job_is_not_found_for_asking_or_listing(
    session: _Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def _never(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("another account's job is never read")

    monkeypatch.setattr(follow_up, "prepare", _never)
    monkeypatch.setattr(follow_up, "list_for", _never)
    job = _job()
    client = _client(session, job, user_id=uuid.uuid4())

    asked = client.post(f"/api/v1/jobs/{job.id}/follow-ups", json={"question": "q"})
    listed = client.get(f"/api/v1/jobs/{job.id}/follow-ups")

    assert (asked.status_code, listed.status_code) == (404, 404)


def test_a_blank_question_is_refused(session: _Session) -> None:
    job = _job()

    res = _client(session, job).post(f"/api/v1/jobs/{job.id}/follow-ups", json={"question": " \n "})

    assert res.status_code == 422


def test_a_report_deleted_while_answering_is_a_409_and_nothing_is_kept(
    session: _Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def _prepare(db: Any, found: Any) -> str:
        return "prepared"

    async def _answer(prepared: Any, question: str) -> follow_up.Answered:
        answer = QuestionAnswer(question=question, outcome="not_determinable")
        return follow_up.Answered(answer=answer, model="m")

    async def _store(*args: Any, **kwargs: Any) -> Any:
        raise follow_up.FollowUpRefused(409, "the report was deleted")

    monkeypatch.setattr(follow_up, "prepare", _prepare)
    monkeypatch.setattr(follow_up, "answer", _answer)
    monkeypatch.setattr(follow_up, "store", _store)
    job = _job()

    res = _client(session, job).post(f"/api/v1/jobs/{job.id}/follow-ups", json={"question": "q"})

    assert res.status_code == 409
    assert session.rollbacks == 1


def test_the_follow_ups_are_listed_oldest_first(
    session: _Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    job = _job()
    rows = [_row(job.id, "first?"), _row(job.id, "second?")]

    async def _list(db: Any, job_id: uuid.UUID) -> list[Any]:
        assert job_id == job.id
        return rows

    monkeypatch.setattr(follow_up, "list_for", _list)

    res = _client(session, job).get(f"/api/v1/jobs/{job.id}/follow-ups")

    assert res.status_code == 200
    assert [f["question"] for f in res.json()["follow_ups"]] == ["first?", "second?"]


# ── Against a real database session ──────────────────────────────────
#
# The job is read by the real ``AnalysisService`` and the follow-up written by
# the real service over SQLAlchemy's ORM ``Session`` on an in-memory SQLite
# database. The async driver for SQLite (``aiosqlite``) is not a dependency of
# this repository, so ``AsyncSession`` itself is not used: a thin adapter awaits
# the synchronous session's calls, and ``Session.in_transaction()`` is what the
# transaction check reads.


@compiles(postgresql.JSONB, "sqlite")
def _jsonb(element, compiler, **kw):  # noqa: ANN001, ANN202
    return "JSON"


@compiles(postgresql.INET, "sqlite")
def _inet(element, compiler, **kw):  # noqa: ANN001, ANN202
    return "TEXT"


class _Awaited:
    """An ORM ``Session``'s calls, awaited as ``AsyncSession``'s are."""

    def __init__(self, session: Session) -> None:
        self.session = session

    async def execute(self, statement: Any, *args: Any, **kwargs: Any) -> Any:
        return self.session.execute(statement, *args, **kwargs)

    async def get(self, *args: Any, **kwargs: Any) -> Any:
        return self.session.get(*args, **kwargs)

    def add(self, row: Any) -> None:
        self.session.add(row)

    async def flush(self) -> None:
        self.session.flush()

    async def commit(self) -> None:
        self.session.commit()

    async def rollback(self) -> None:
        self.session.rollback()

    async def close(self) -> None:
        return None


def _user(email: str) -> User:
    return User(id=uuid.uuid4(), email=email, hashed_password="x", full_name=email, role="analyst")


@pytest.fixture
def stored(monkeypatch: pytest.MonkeyPatch) -> Any:
    from app.services import settings_service
    from tests.unit.reporting.test_a_follow_up_is_answered_from_the_stored_run import _payload

    async def _overrides(db: Any) -> dict[str, Any]:
        return {}

    async def _reserved(job_id: Any, count: int, **kwargs: Any) -> int:
        return 1

    monkeypatch.setattr(settings_service, "load_core_overrides", _overrides)
    monkeypatch.setattr(follow_up, "reserve_seqs", _reserved)
    monkeypatch.setattr(
        "app.services.ledger_chain.platform_key_status", lambda: (None, "no key in this test")
    )
    engine = sa.create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    # Every table the models declare: the ORM loads a job's relationships too.
    Base.metadata.create_all(engine)
    session = Session(engine, expire_on_commit=False)
    owner, other = _user("owner@example.test"), _user("other@example.test")
    sample = Sample(
        id=uuid.uuid4(),
        sha256="d" * 64,
        original_filename="sample.exe",
        file_size_bytes=1,
        storage_path="x",
        uploaded_by=owner.id,
    )
    job = AnalysisJob(
        id=uuid.uuid4(), sample_id=sample.id, created_by=owner.id, status="completed", config={}
    )
    report = AnalysisReport(job_id=job.id, verdict="Malware", malware_report=_payload())
    report.run_summary = {}
    session.add_all([owner, other, sample, job, report])
    session.commit()
    return SimpleNamespace(session=session, owner=owner, other=other, job=job, report=report)


def _real_client(stored: Any, user: User) -> TestClient:
    app = FastAPI()
    app.include_router(router, prefix="/api/v1")
    app.dependency_overrides[get_current_user] = lambda: user
    app.dependency_overrides[get_db] = lambda: _Awaited(stored.session)
    return TestClient(app)


def test_another_users_job_is_not_found_by_the_real_service(stored: Any) -> None:
    client = _real_client(stored, stored.other)

    asked = client.post(f"/api/v1/jobs/{stored.job.id}/follow-ups", json={"question": "q"})
    listed = client.get(f"/api/v1/jobs/{stored.job.id}/follow-ups")

    assert (asked.status_code, listed.status_code) == (404, 404)
    assert stored.session.query(JobFollowUp).count() == 0


def test_the_owner_is_answered_with_no_transaction_open_while_the_model_answers(
    stored: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    held: list[bool] = []

    async def _answer(prepared: Any, question: str) -> follow_up.Answered:
        held.append(stored.session.in_transaction())
        answer = QuestionAnswer(question=question, outcome="not_determinable", checks=["why"])
        return follow_up.Answered(answer=answer, model="openai gpt-test", usage=[{"call": "x"}])

    monkeypatch.setattr(follow_up, "answer", _answer)
    client = _real_client(stored, stored.owner)

    res = client.post(f"/api/v1/jobs/{stored.job.id}/follow-ups", json={"question": "Q?"})
    listed = client.get(f"/api/v1/jobs/{stored.job.id}/follow-ups")

    assert res.status_code == 201, res.text
    assert held == [False], "a transaction was held across the model's answer"
    assert [f["question"] for f in listed.json()["follow_ups"]] == ["Q?"]
    assert listed.json()["follow_ups"][0]["notes"] == [
        "this follow-up is not on the audit chain: no key in this test"
    ]
    assert stored.session.query(JobEvent).filter_by(type="model_usage").count() == 1
    assert stored.session.get(AnalysisReport, stored.report.id).malware_report == (
        stored.report.malware_report
    )


def test_ledger_rows_with_null_columns_reach_the_question_as_the_database_returns_them(
    stored: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.models.evidence import EvidenceEntry

    # NULL in every nullable column of the table, as a row whose entry carried
    # nothing there, or one older than the column, is stored.
    nullable = [c.name for c in EvidenceEntry.__table__.columns if c.nullable]
    stored.session.add_all(
        [
            EvidenceEntry(
                **{name: None for name in nullable},
                job_id=stored.job.id,
                entry_id=f"ev_000{seq}",
                seq=seq,
                agent="static",
                tool="strings",
                output="beacons to example.test",
            )
            for seq in (1, 2)
        ]
    )
    stored.session.commit()
    read: list[Any] = []

    async def _answer(prepared: Any, question: str) -> follow_up.Answered:
        read.append(prepared.run)
        answer = QuestionAnswer(
            question=question, outcome="established", answer="Yes [ev_0002].",
            evidence_ids=["ev_0002"],
        )  # fmt: skip
        return follow_up.Answered(answer=answer, model="openai gpt-test", notes=prepared.run.notes)

    monkeypatch.setattr(follow_up, "answer", _answer)
    client = _real_client(stored, stored.owner)

    res = client.post(f"/api/v1/jobs/{stored.job.id}/follow-ups", json={"question": "Q?"})

    assert res.status_code == 201, res.text
    assert {"started_at", "ran_on", "args_nulls_withheld", "structured_from_server"} <= set(
        nullable
    )
    (run,) = read
    assert [e.id for e in run.ledger] == ["ev_0001", "ev_0002"]
    assert not any("ledger" in note for note in res.json()["notes"])


# ── Under a spend ceiling ────────────────────────────────────────────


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


@pytest.fixture
def ceiling(stored: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    """The stored job under a ceiling of 1 USD, its run having spent 0.30; what each ask read."""
    from app.services import settings_service

    async def _overrides(db: Any) -> dict[str, Any]:
        return {"llm.max_spend_usd_per_job": 1.0}

    monkeypatch.setattr(settings_service, "load_core_overrides", _overrides)
    read: list[Any] = []
    taken = iter(range(100, 200))

    async def _reserved(job_id: Any, count: int, **kwargs: Any) -> int:
        return next(taken)

    async def _answer(prepared: Any, question: str) -> follow_up.Answered:
        assert not stored.session.in_transaction()
        read.append(prepared.spent)
        answer = QuestionAnswer(question=question, outcome="not_determinable", checks=["why"])
        return follow_up.Answered(
            answer=answer, model="openai gpt-test", usage=[_usage("follow-up", 0.10)]
        )

    monkeypatch.setattr(follow_up, "reserve_seqs", _reserved)
    monkeypatch.setattr(follow_up, "answer", _answer)
    stored.session.add(
        JobEvent(
            job_id=stored.job.id,
            seq=1,
            type="model_usage",
            payload=_usage("verdict", 0.30),
            ts=datetime(2026, 10, 23, tzinfo=UTC),
        )
    )
    stored.report.run_summary = {"spend": {"spent_usd": 0.30}, "tokens": {"llm_calls": 1}}
    stored.session.commit()
    client = _real_client(stored, stored.owner)

    def _ask() -> Any:
        return client.post(f"/api/v1/jobs/{stored.job.id}/follow-ups", json={"question": "Q?"})

    return SimpleNamespace(ask=_ask, read=read, stored=stored)


def test_a_question_starts_from_what_the_run_and_every_question_before_it_spent(
    ceiling: Any,
) -> None:
    assert [ceiling.ask().status_code for _ in range(3)] == [201, 201, 201]

    assert [spent.usd for spent in ceiling.read] == pytest.approx([0.30, 0.40, 0.50])
    assert [len(spent.records) for spent in ceiling.read] == [1, 2, 3]
    assert ceiling.read[-1].note == ""


def test_what_was_spent_still_counts_once_the_usage_events_are_past_their_retention(
    ceiling: Any,
) -> None:
    ceiling.ask()
    ceiling.ask()
    ceiling.stored.session.query(JobEvent).delete()
    ceiling.stored.session.commit()

    assert ceiling.ask().status_code == 201

    assert ceiling.read[-1].usd == pytest.approx(0.50)
    assert ceiling.read[-1].records == []
    assert [row.spent_usd for row in ceiling.stored.session.query(JobFollowUp)] == [0.10] * 3


_REPORTER_ROW = {
    "llm_calls": 4,
    "input_tokens": 4_000,
    "output_tokens": 2_000,
    "models": {"gpt-test": 4},
}


def test_the_reporter_s_mean_answer_is_read_from_the_run_summary_once_its_calls_are_gone(
    ceiling: Any,
) -> None:
    ceiling.stored.report.run_summary = {
        "spend": {"spent_usd": 0.30},
        "tokens": {"llm_calls": 9, "per_agent": {"reporter": _REPORTER_ROW}},
    }
    ceiling.stored.session.query(JobEvent).delete()
    ceiling.stored.session.commit()

    ceiling.ask()

    (mean,) = ceiling.read[-1].records
    assert (mean["agent"], mean["model"], mean["reported"]) == ("reporter", "gpt-test", True)
    assert (mean["input_tokens"], mean["output_tokens"]) == (1_000, 500)
    # The question's own call is on the events now, and is what a next one reads.
    ceiling.ask()
    assert [record["call"] for record in ceiling.read[-1].records] == ["follow-up"]


@pytest.mark.parametrize("events", [True, False], ids=["events", "stored"])
def test_the_reporter_s_own_share_counts_the_run_and_every_question(
    ceiling: Any, monkeypatch: pytest.MonkeyPatch, events: bool
) -> None:
    from app.services import settings_service

    async def _overrides(db: Any) -> dict[str, Any]:
        return {"llm.agents": {"reporter": {"max_spend_usd": 5.0}}}

    # The reporter's own ceiling alone, with none on the job.
    monkeypatch.setattr(settings_service, "load_core_overrides", _overrides)
    session = ceiling.stored.session
    session.add(
        JobEvent(
            job_id=ceiling.stored.job.id,
            seq=2,
            type="model_usage",
            payload={**_usage("loop turn", 0.40), "agent": "static"},
            ts=datetime(2026, 10, 23, tzinfo=UTC),
        )
    )
    ceiling.stored.report.run_summary = {
        "spend": {
            "spent_usd": 0.70,
            "agent_ceilings": {"reporter": {"spent_usd": 0.30, "unpriced_tokens": 70}},
        },
        "tokens": {"llm_calls": 2},
    }
    session.commit()
    ceiling.ask()
    if not events:
        session.query(JobEvent).delete()
        session.commit()
    ceiling.ask()

    usd, tokens = ceiling.read[-1].reporter
    assert usd == pytest.approx(0.40)
    assert tokens == 70


def test_the_reporter_s_unpriced_tokens_count_the_questions_after_the_run_s_events_are_gone(
    ceiling: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.services import settings_service

    async def _overrides(db: Any) -> dict[str, Any]:
        return {"llm.agents": {"reporter": {"max_unpriced_tokens": 150_000}}}

    monkeypatch.setattr(settings_service, "load_core_overrides", _overrides)
    session = ceiling.stored.session
    session.query(JobEvent).delete()
    for seq in (2, 3):
        payload = {**_usage("follow-up", 0.0), "model": "local-model", "input_tokens": 49_950}
        del payload["priced_usd"]
        session.add(
            JobEvent(
                job_id=ceiling.stored.job.id,
                seq=seq,
                type="model_usage",
                payload=payload,
                ts=datetime(2026, 10, 23, tzinfo=UTC),
            )
        )
    ceiling.stored.report.run_summary = {
        "spend": {"agent_ceilings": {"reporter": {"unpriced_tokens": 100_000}}},
        "tokens": {"llm_calls": 1},
    }
    session.commit()

    ceiling.ask()

    assert ceiling.read[-1].reporter[1] == 200_000


def test_the_reporter_s_share_of_a_run_that_kept_none_is_its_mean_call_priced(
    ceiling: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.services import settings_service

    price = {"input_usd_per_mtok": 0.0, "output_usd_per_mtok": 100.0}

    async def _overrides(db: Any) -> dict[str, Any]:
        return {"llm.max_spend_usd_per_job": 1.0, "llm.model_prices": {"gpt-test": price}}

    monkeypatch.setattr(settings_service, "load_core_overrides", _overrides)
    row = {**_REPORTER_ROW, "models": {"gpt-test": 3, "local-model": 1}}
    ceiling.stored.report.run_summary = {
        "spend": {"spent_usd": 0.30},
        "tokens": {"llm_calls": 9, "per_agent": {"reporter": row}},
    }
    ceiling.stored.session.query(JobEvent).delete()
    ceiling.stored.session.commit()

    ceiling.ask()

    usd, tokens = ceiling.read[-1].reporter
    assert usd == pytest.approx(3 * 500 * 100.0 / 1_000_000)
    assert tokens == 1_500


def test_a_run_whose_spend_is_recorded_nowhere_any_more_is_said(ceiling: Any) -> None:
    ceiling.stored.report.run_summary = {"tokens": {"llm_calls": 1}}
    ceiling.stored.session.query(JobEvent).delete()
    ceiling.stored.session.commit()

    ceiling.ask()

    assert ceiling.read[-1].note == follow_up.RUN_SPEND_GONE


def test_a_question_the_ceiling_refuses_is_a_409_and_nothing_is_stored(
    ceiling: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def _refuse(prepared: Any, question: str) -> follow_up.Answered:
        raise follow_up.FollowUpRefused(409, "the question needs at least 0.9 USD")

    monkeypatch.setattr(follow_up, "answer", _refuse)

    res = ceiling.ask()

    assert res.status_code == 409
    assert "needs at least 0.9 USD" in res.json()["detail"]
    assert ceiling.stored.session.query(JobFollowUp).count() == 0


def test_an_answer_that_cannot_be_stored_leaves_what_it_cost(
    ceiling: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = follow_up.store

    async def _deleted(*args: Any, **kwargs: Any) -> Any:
        raise follow_up.FollowUpRefused(409, "the report was deleted")

    monkeypatch.setattr(follow_up, "store", _deleted)
    assert ceiling.ask().status_code == 409
    monkeypatch.setattr(follow_up, "store", real)
    ceiling.ask()

    assert ceiling.read[-1].usd == pytest.approx(0.40)


def test_with_no_ceiling_nothing_is_read_of_what_was_spent(
    stored: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def _never(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("with no ceiling nothing is counted")

    async def _answer(prepared: Any, question: str) -> follow_up.Answered:
        assert prepared.spent is None
        answer = QuestionAnswer(question=question, outcome="not_determinable", checks=["why"])
        return follow_up.Answered(answer=answer, model="m")

    monkeypatch.setattr(follow_up, "spent_so_far", _never)
    monkeypatch.setattr(follow_up, "answer", _answer)

    res = _real_client(stored, stored.owner).post(
        f"/api/v1/jobs/{stored.job.id}/follow-ups", json={"question": "Q?"}
    )

    assert res.status_code == 201, res.text


@pytest.mark.asyncio
async def test_two_questions_asked_together_never_count_the_same_remainder(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    paid = [0.30]

    async def _spent(db: Any, prepared: Any) -> follow_up.JobSpend:
        return follow_up.JobSpend(usd=paid[0])

    monkeypatch.setattr(follow_up, "spent_so_far", _spent)
    settings = SimpleNamespace(llm=SimpleNamespace(max_spend_usd_per_job=1.0))
    job_id = uuid.uuid4()
    read: list[float] = []

    async def _ask() -> None:
        prepared = SimpleNamespace(job_id=job_id, settings=settings, spent=None)
        async with follow_up.one_at_a_time(_Session(), prepared):
            read.append(prepared.spent.usd)
            await asyncio.sleep(0)
            paid[0] += 0.10

    await asyncio.gather(_ask(), _ask(), _ask())

    assert read == pytest.approx([0.30, 0.40, 0.50])


# ── A question that is stopped ───────────────────────────────────────


def _usage_rows(stored: Any) -> list[dict[str, Any]]:
    stored.session.rollback()
    rows = stored.session.query(JobEvent).filter_by(type="model_usage").order_by(JobEvent.seq)
    return [row.payload for row in rows]


class _AnsweredThenSilent:
    """A priced reporter whose first answer needs a correction and whose second never comes."""

    model_name = "gpt-test"

    def __init__(self) -> None:
        self.asked_again = asyncio.Event()
        self.calls = 0

    async def ainvoke(self, *args: Any, **kwargs: Any) -> Any:
        from langchain_core.messages import AIMessage

        self.calls += 1
        if self.calls > 1:
            self.asked_again.set()
            await asyncio.Event().wait()
        return AIMessage(
            content=json.dumps({"answers": []}),
            usage_metadata={"input_tokens": 120, "output_tokens": 30, "total_tokens": 150},
        )


async def _stopped(task: asyncio.Task[Any]) -> None:
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


@pytest.mark.asyncio
async def test_a_question_stopped_in_its_second_call_leaves_what_the_first_cost(
    stored: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from malspark.core.container import ServiceContainer
    from malspark.reporting.narrative_agent import NarrativeAgent

    model = _AnsweredThenSilent()

    def _reporter(self: ServiceContainer) -> NarrativeAgent:
        return NarrativeAgent(
            llm=model,  # type: ignore[arg-type]
            token_ledger=self._token_ledger,
            model_label="gpt-test",
        )

    monkeypatch.setattr(ServiceContainer, "get_narrative_agent", _reporter)
    monkeypatch.setattr(follow_up, "_learn_reporter_windows", lambda settings: None)
    monkeypatch.setattr("malspark.pipeline.nodes.pack_text", lambda *a, **k: "PACK")
    db: Any = _Awaited(stored.session)
    prepared = await follow_up.prepare(db, stored.job)
    prepared.mock = False
    await db.commit()

    asking = asyncio.create_task(_answer_and_store(db, prepared, "Q?", stored.owner.id))
    await asyncio.wait_for(model.asked_again.wait(), 30)
    await _stopped(asking)

    (paid,) = _usage_rows(stored)
    assert (paid["agent"], paid["call"], paid["output_tokens"]) == ("reporter", "follow-up", 30)
    assert stored.session.query(JobFollowUp).count() == 0


@pytest.fixture
def paid_answer(stored: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    """A prepared question whose answer has come and cost 0.10 USD."""

    async def _answer(prepared: Any, question: str) -> follow_up.Answered:
        answer = QuestionAnswer(question=question, outcome="not_determinable", checks=["why"])
        return follow_up.Answered(answer=answer, model="m", usage=[_usage("follow-up", 0.10)])

    monkeypatch.setattr(follow_up, "answer", _answer)
    return SimpleNamespace(job_id=stored.job.id, usage=[], follow_up_id=uuid.uuid4())


@pytest.mark.asyncio
async def test_a_question_stopped_while_it_is_stored_leaves_what_it_cost(
    stored: Any, paid_answer: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    storing = asyncio.Event()

    async def _store(db: Any, *args: Any, **kwargs: Any) -> Any:
        # Half written: what this transaction holds goes with it.
        db.add(JobEvent(job_id=stored.job.id, seq=90, type="model_usage", payload={}))
        await db.flush()
        storing.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(follow_up, "store", _store)
    db: Any = _Awaited(stored.session)
    asking = asyncio.create_task(_answer_and_store(db, paid_answer, "Q?", None))
    await asyncio.wait_for(storing.wait(), 30)
    await _stopped(asking)

    assert [row["priced_usd"] for row in _usage_rows(stored)] == [0.10]


@pytest.mark.asyncio
async def test_a_second_stop_does_not_stop_the_record_of_the_cost(
    stored: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    answering, numbering, go_on = asyncio.Event(), asyncio.Event(), asyncio.Event()
    prepared = SimpleNamespace(job_id=stored.job.id, usage=[], follow_up_id=uuid.uuid4())

    async def _answer(found: Any, question: str) -> Any:
        found.usage.append(_usage("follow-up", 0.10))
        answering.set()
        await asyncio.Event().wait()

    async def _reserved(job_id: Any, count: int, **kwargs: Any) -> int:
        numbering.set()
        await go_on.wait()
        return 7

    monkeypatch.setattr(follow_up, "answer", _answer)
    monkeypatch.setattr(follow_up, "reserve_seqs", _reserved)
    db: Any = _Awaited(stored.session)
    asking = asyncio.create_task(_answer_and_store(db, prepared, "Q?", None))
    await asyncio.wait_for(answering.wait(), 30)
    asking.cancel()
    await asyncio.wait_for(numbering.wait(), 30)
    asking.cancel()
    await asyncio.sleep(0)
    go_on.set()
    with pytest.raises(asyncio.CancelledError):
        await asking

    assert [row["priced_usd"] for row in _usage_rows(stored)] == [0.10]


@pytest.mark.asyncio
async def test_a_stop_during_the_commit_counts_the_calls_once(
    stored: Any, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    committed = asyncio.Event()

    class _NoReply(_Awaited):
        """The answer's commit lands and its reply never comes."""

        async def commit(self) -> None:
            await super().commit()
            if not committed.is_set():
                committed.set()
                await asyncio.Event().wait()

    async def _no_number(job_id: Any, count: int, **kwargs: Any) -> None:
        return None

    async def _answer(prepared: Any, question: str) -> follow_up.Answered:
        answer = QuestionAnswer(question=question, outcome="not_determinable", checks=["why"])
        return follow_up.Answered(answer=answer, model="m", usage=[_usage("follow-up", 0.10)])

    monkeypatch.setattr(follow_up, "reserve_seqs", _no_number)
    monkeypatch.setattr(follow_up, "answer", _answer)
    db: Any = _Awaited(stored.session)
    prepared = await follow_up.prepare(db, stored.job)
    await db.commit()
    no_reply: Any = _NoReply(stored.session)
    asking = asyncio.create_task(_answer_and_store(no_reply, prepared, "Q?", None))
    await asyncio.wait_for(committed.wait(), 30)
    await _stopped(asking)

    assert [row["priced_usd"] for row in _usage_rows(stored)] == [0.10]
    assert stored.session.query(JobFollowUp).count() == 1
    assert "was not recorded" not in caplog.text


@pytest.mark.asyncio
async def test_the_record_of_the_cost_is_waited_for_once_in_a_cancelled_scope(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    waits: list[Any] = []
    shield = asyncio.shield

    def _counted(task: Any) -> Any:
        waits.append(task)
        return shield(task)

    monkeypatch.setattr(asyncio, "shield", _counted)
    ended: list[int] = []

    async def _work() -> None:
        await asyncio.sleep(0.05)
        ended.append(1)

    async def _asked() -> None:
        try:
            await asyncio.Event().wait()
        finally:
            await follow_up.to_its_end(_work())

    async with anyio.create_task_group() as asking:
        asking.start_soon(_asked)
        await asyncio.sleep(0.01)
        asking.cancel_scope.cancel()

    assert ended == [1]
    assert len(waits) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("usage", "said"),
    [
        ([_usage("follow-up", 0.10), _usage("follow-up", 0.02)], "0.12 USD"),
        ([{"call": "follow-up"}], "at no known price"),
    ],
)
async def test_a_cost_that_could_not_be_recorded_is_logged_with_its_amount(
    caplog: pytest.LogCaptureFixture, usage: list[dict[str, Any]], said: str
) -> None:
    class _Away(_Session):
        async def execute(self, *args: Any) -> Any:
            raise OSError("the server closed the connection")

    prepared: Any = SimpleNamespace(job_id=uuid.uuid4(), follow_up_id=uuid.uuid4())

    await follow_up.keep_usage(_Away(), prepared, usage, 7)

    (line,) = [r.getMessage() for r in caplog.records if r.levelname == "ERROR"]
    assert f"was not stored, {said}, was not recorded (OSError)" in line


class _Silent(_Session):
    """A database that keeps the connection open and answers nothing."""

    def __init__(self) -> None:
        super().__init__()
        self.asked = asyncio.Event()

    async def rollback(self) -> None:
        self.asked.set()
        await asyncio.Event().wait()


@pytest.mark.asyncio
async def test_a_cost_whose_record_is_cancelled_is_logged_with_its_amount(
    caplog: pytest.LogCaptureFixture,
) -> None:
    prepared: Any = SimpleNamespace(job_id=uuid.uuid4(), follow_up_id=uuid.uuid4())
    db = _Silent()
    kept = asyncio.ensure_future(follow_up.keep_usage(db, prepared, [_usage("follow-up", 0.10)], 7))
    await db.asked.wait()
    kept.cancel()

    with pytest.raises(asyncio.CancelledError):
        await kept

    (line,) = [r.getMessage() for r in caplog.records if r.levelname == "ERROR"]
    assert "was not stored, 0.1 USD, was not recorded (CancelledError)" in line


@pytest.mark.asyncio
async def test_a_database_that_never_answers_ends_the_record_of_the_cost(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(follow_up, "USAGE_WRITE_TIMEOUT", 0.01, raising=False)
    prepared: Any = SimpleNamespace(job_id=uuid.uuid4(), follow_up_id=uuid.uuid4())

    await asyncio.wait_for(
        follow_up.keep_usage(_Silent(), prepared, [_usage("follow-up", 0.10)], 7), 5
    )

    (line,) = [r.getMessage() for r in caplog.records if r.levelname == "ERROR"]
    assert "was not stored, 0.1 USD, was not recorded (TimeoutError)" in line


class _Deaf(_Session):
    """A database whose driver, once cancelled, waits for an answer to that too."""

    async def rollback(self) -> None:
        self.rollbacks += 1
        with suppress(asyncio.CancelledError):
            await asyncio.Event().wait()
        await asyncio.Event().wait()


@pytest.mark.asyncio
async def test_a_driver_that_waits_on_once_cancelled_ends_the_record_of_the_cost(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(follow_up, "USAGE_WRITE_TIMEOUT", 0.01)
    monkeypatch.setattr(follow_up, "GIVE_UP_GRACE", 0.01)
    prepared: Any = SimpleNamespace(job_id=uuid.uuid4(), follow_up_id=uuid.uuid4())
    db = _Deaf()
    kept = asyncio.ensure_future(follow_up.keep_usage(db, prepared, [_usage("follow-up", 0.10)], 7))

    ended, _ = await asyncio.wait({kept}, timeout=3)
    while not kept.done():
        kept.cancel()
        await asyncio.sleep(0)

    assert ended, "the write outlived its bound"
    assert kept.exception() is None
    # The rollback after the write is held to the same bound.
    assert db.rollbacks == 2
    (line,) = [r.getMessage() for r in caplog.records if r.levelname == "ERROR"]
    assert "was not stored, 0.1 USD, was not recorded (TimeoutError)" in line


@pytest.mark.asyncio
@pytest.mark.parametrize("ends", ["the bound", "a cancellation", "a lost connection"])
async def test_a_cost_whose_commit_is_cut_off_is_said_to_be_perhaps_recorded(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch, ends: str
) -> None:
    committing = asyncio.Event()

    class _Cut(_Session):
        async def execute(self, *args: Any) -> Any:
            return SimpleNamespace(scalar_one_or_none=lambda: None)

        async def commit(self) -> None:
            committing.set()
            if ends == "a lost connection":
                raise OSError("the server closed the connection")
            await asyncio.Event().wait()

    if ends == "the bound":
        monkeypatch.setattr(follow_up, "USAGE_WRITE_TIMEOUT", 0.01)
    prepared: Any = SimpleNamespace(job_id=uuid.uuid4(), follow_up_id=uuid.uuid4())
    kept = asyncio.ensure_future(
        follow_up.keep_usage(_Cut(), prepared, [_usage("follow-up", 0.10)], 7)
    )
    await committing.wait()
    if ends == "a cancellation":
        kept.cancel()
    await asyncio.wait({kept}, timeout=3)

    assert kept.done()
    assert kept.cancelled() is (ends == "a cancellation")
    (line,) = [r.getMessage() for r in caplog.records if r.levelname == "ERROR"]
    assert "was not stored, 0.1 USD, may not have been recorded (" in line


# ── The connection a question's place is held on ─────────────────────


class _Lock:
    """An engine of the lock's own: what was opened on it, said on it and closed.

    ``held`` is how many times another process still has the lock when it is asked for.
    """

    def __init__(self, fails: Exception | None = None, held: float = 0) -> None:
        self.fails = fails
        self.held = held
        self.said: list[str] = []
        self.open = 0
        self.disposed = 0

    async def connect(self) -> _Lock:
        if self.fails is not None:
            raise self.fails
        self.open += 1
        return self

    async def execution_options(self, **options: Any) -> _Lock:
        assert options == {"isolation_level": "AUTOCOMMIT"}
        return self

    async def execute(self, statement: Any, params: Any = None) -> Any:
        self.said.append(str(statement))
        taken = len(self.said) > self.held
        return SimpleNamespace(scalar=lambda: taken)

    async def close(self) -> None:
        # The driver waits for the server's word, and a wait can be cancelled.
        await asyncio.sleep(0)
        self.open -= 1

    async def dispose(self) -> None:
        self.disposed += 1


class _RoutesPool:
    """The routes' engine on PostgreSQL, which no question may take a connection of."""

    dialect = SimpleNamespace(name="postgresql")

    def connect(self) -> Any:
        raise AssertionError("a connection of the routes' pool was taken for the lock")


class _OnPostgres(_Session):
    bind = _RoutesPool()


def _limited_job() -> Any:
    settings = SimpleNamespace(llm=SimpleNamespace(max_spend_usd_per_job=1.0))
    return SimpleNamespace(job_id=uuid.uuid4(), settings=settings, spent=None)


@pytest.fixture
def nothing_spent(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _spent(db: Any, prepared: Any) -> follow_up.JobSpend:
        return follow_up.JobSpend(usd=0.0)

    monkeypatch.setattr(follow_up, "spent_so_far", _spent)


@pytest.mark.asyncio
@pytest.mark.usefixtures("nothing_spent")
async def test_the_place_is_held_on_a_connection_of_its_own(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lock = _Lock()
    monkeypatch.setattr("app.database.unpooled_engine", lambda like: lock)

    async with follow_up.one_at_a_time(_OnPostgres(), _limited_job()):
        assert lock.open == 1
        assert ["pg_try_advisory_lock" in said for said in lock.said] == [True]

    assert (lock.open, lock.disposed) == (0, 1)


@pytest.mark.asyncio
@pytest.mark.usefixtures("nothing_spent")
async def test_a_place_another_process_holds_is_asked_for_again_on_the_same_connection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lock = _Lock(held=2)
    monkeypatch.setattr("app.database.unpooled_engine", lambda like: lock)
    monkeypatch.setattr(follow_up, "LOCK_ASKED_EVERY", 0.001)

    async with follow_up.one_at_a_time(_OnPostgres(), _limited_job()):
        assert (len(lock.said), lock.open) == (3, 1)

    assert (lock.open, lock.disposed) == (0, 1)


@pytest.mark.asyncio
@pytest.mark.usefixtures("nothing_spent")
@pytest.mark.parametrize("held", [0, float("inf")], ids=["asking", "waiting"])
async def test_a_question_whose_scope_is_cancelled_closes_its_connection(
    monkeypatch: pytest.MonkeyPatch, held: float
) -> None:
    lock = _Lock(held=held)
    monkeypatch.setattr("app.database.unpooled_engine", lambda like: lock)

    async def _ask() -> None:
        async with follow_up.one_at_a_time(_OnPostgres(), _limited_job()):
            await asyncio.Event().wait()

    async with anyio.create_task_group() as asking:
        asking.start_soon(_ask)
        while not lock.said:
            await asyncio.sleep(0)
        await asyncio.sleep(0.01)
        assert lock.open == 1
        asking.cancel_scope.cancel()

    assert (lock.open, lock.disposed) == (0, 1)


@pytest.mark.asyncio
@pytest.mark.usefixtures("nothing_spent")
async def test_a_question_whose_place_cannot_be_held_is_refused_and_not_asked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lock = _Lock(fails=OSError("too many connections"))
    monkeypatch.setattr("app.database.unpooled_engine", lambda like: lock)
    asked: list[int] = []

    with pytest.raises(follow_up.FollowUpRefused) as refused:
        async with follow_up.one_at_a_time(_OnPostgres(), _limited_job()):
            asked.append(1)

    assert asked == []
    assert refused.value.status_code == 503
    assert "could not be opened (OSError)" in refused.value.detail
    assert lock.disposed == 1


class _SilentLock(_Lock):
    """A database that answers nothing at one step, and nothing to the first stop either."""

    def __init__(self, at: str) -> None:
        super().__init__()
        self.at = at

    async def _never(self, step: str) -> None:
        if step != self.at:
            return
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            await asyncio.Event().wait()

    async def connect(self) -> _Lock:
        await self._never("connect")
        return await super().connect()

    async def execute(self, statement: Any, params: Any = None) -> Any:
        await self._never("ask")
        return await super().execute(statement, params)

    async def close(self) -> None:
        await self._never("close")
        await super().close()


@pytest.mark.asyncio
@pytest.mark.usefixtures("nothing_spent")
@pytest.mark.parametrize("at", ["connect", "ask", "close"])
async def test_a_silent_database_holds_a_question_s_place_no_longer_than_the_bound(
    monkeypatch: pytest.MonkeyPatch, at: str
) -> None:
    lock = _SilentLock(at)
    monkeypatch.setattr("app.database.unpooled_engine", lambda like: lock)
    monkeypatch.setattr(follow_up, "LOCK_TIMEOUT", 0.01)
    monkeypatch.setattr(follow_up, "GIVE_UP_GRACE", 0.01)
    asked: list[int] = []

    async def _ask() -> None:
        async with follow_up.one_at_a_time(_OnPostgres(), _limited_job()):
            asked.append(1)

    asking = asyncio.create_task(_ask())
    await asyncio.wait({asking}, timeout=5)

    assert asking.done()
    refused = asking.exception()
    if at == "close":
        # The answer is there: a lock the server let go of late costs it nothing.
        assert (refused, asked) == (None, [1])
    else:
        assert isinstance(refused, follow_up.FollowUpRefused)
        assert (refused.status_code, asked) == (503, [])
        assert "could not be opened (TimeoutError)" in refused.detail
    assert lock.disposed == 1
    assert not follow_up._place().locked()


@pytest.mark.asyncio
@pytest.mark.usefixtures("nothing_spent")
async def test_four_questions_are_asked_at_once_and_the_next_opens_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lock = _Lock()
    monkeypatch.setattr("app.database.unpooled_engine", lambda like: lock)
    go_on = asyncio.Event()
    inside: list[Any] = []

    async def _ask(prepared: Any) -> None:
        async with follow_up.one_at_a_time(_OnPostgres(), prepared):
            inside.append(prepared.job_id)
            await go_on.wait()

    async def _settled() -> None:
        for _ in range(50):
            await asyncio.sleep(0)

    first = _limited_job()
    # Two questions of one job take one place: three other jobs still get theirs.
    jobs = [first, first, *[_limited_job() for _ in range(5)]]
    tasks = [asyncio.create_task(_ask(job)) for job in jobs]
    await _settled()

    assert follow_up.ASKED_AT_ONCE == 4
    assert (len(inside), lock.open) == (4, 4)
    assert len(set(inside)) == 4

    go_on.set()
    await asyncio.gather(*tasks)
    assert (len(inside), lock.open, lock.disposed) == (7, 0, 7)


@pytest.mark.asyncio
async def test_the_connection_is_opened_where_the_routes_are_and_kept_in_no_pool() -> None:
    from app.database import unpooled_engine

    engine = unpooled_engine(async_engine)

    assert engine.url == async_engine.url
    assert isinstance(engine.pool, NullPool)
    assert not isinstance(async_engine.pool, NullPool)
    await engine.dispose()
