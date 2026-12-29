"""Follow-up questions on a finished job: read the stored run, ask, keep the answer beside it.

An analyst asks a new question of a job that has finished
(``POST /jobs/{id}/follow-ups``). It is answered by the report's question round
from what the job stored (``malspark.reporting.follow_up``): no tool is called
and nothing is analysed again. Three steps, so no database transaction is held
across the model call, taken inside :func:`one_at_a_time`:

1. :func:`prepare` reads the job's stored report, ledger and per-agent
   findings, the digest of the stored report as it reads now and the settings
   the reporter's model is built from (the run's recorded reporter model, else
   the current one). A job still pending or running, or one that stored no
   report to answer from, is refused (:class:`FollowUpRefused`).
2. :func:`answer` builds the reporter as the report stage builds it (its
   output cap, its window) and asks the question round once, with its one
   retry. It is asked under the job's spend ceiling and the reporter's own,
   both counted from what the job has already spent; a question the rest does
   not pay for is refused. Its calls are recorded on a token ledger of their
   own under ``follow-up``.
3. :func:`store` writes the follow-up row, the calls' ``model_usage`` records
   onto the job's event table (numbered from the job's event counter, so the
   job's usage counts them and no later publish collides) and, when the
   platform holds the chain key, a keyed record of the follow-up onto the
   audit chain (``report.follow_up``), all in one transaction. The stored
   report is never changed: the record names the report digest it was answered
   from, beside the report's seal and its last amendment.
"""

from __future__ import annotations

import asyncio
import hashlib
import math
import uuid
import weakref
from collections.abc import AsyncIterator, Coroutine, Mapping
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import anyio

from app.logging_config import get_logger

logger = get_logger("services.follow_up")

# The states a job is still producing its run in: nothing is stored to answer from.
UNFINISHED = ("pending", "running")


class FollowUpRefused(Exception):
    """A follow-up the job cannot be asked: the HTTP status and the sentence that says why."""

    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


@dataclass
class Prepared:
    """What :func:`prepare` read: the stored run, the report it was read from, the settings."""

    job_id: uuid.UUID
    report_id: uuid.UUID
    report_sha256: str
    seal: Any
    last_amendment: Any
    run: Any
    settings: Any
    model_source: str
    mock: bool = False
    # What the job has spent, read by :func:`one_at_a_time` where a ceiling is set.
    spent: JobSpend | None = None
    # The calls :func:`answer` made so far, each as it was recorded: what the
    # question has cost already where it is stopped before it is answered.
    usage: list[dict[str, Any]] = field(default_factory=list)
    # The id its row is stored under, known before it is: a commit whose reply
    # never came is told from one that did not land by it.
    follow_up_id: uuid.UUID = field(default_factory=uuid.uuid4)


@dataclass
class JobSpend:
    """What a job and its follow-ups have spent so far, and the usage records it was read from."""

    usd: float
    # The records, or one of the reporter's mean answer where its own are gone.
    records: list[dict[str, Any]] = field(default_factory=list)
    # The reporter's own share: US dollars, and the tokens of its unpriced calls.
    reporter: tuple[float, int] = (0.0, 0)
    # Said on the answer where part of what was spent is no longer recorded.
    note: str = ""


@dataclass
class Answered:
    """What :func:`answer` produced: the answer, the model asked, its calls, what it noted."""

    answer: Any
    model: str
    usage: list[dict[str, Any]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _refused_unfinished(status: str) -> FollowUpRefused:
    return FollowUpRefused(
        409,
        f"The job has not finished (it is {status}). A follow-up question is answered from "
        "a finished run's stored report and ledger; ask it once the job has finished.",
    )


async def _rows(db: Any, table: Any, *where: Any, order: Any) -> list[dict[str, Any]]:
    from sqlalchemy import select

    from app.services.run_export import row_of

    found = await db.execute(select(table).where(*where).order_by(*order))
    return [row_of(m) for m in found.mappings()]


async def prepare(db: Any, job: Any) -> Prepared:
    """Read what a follow-up on ``job`` is answered from; :class:`FollowUpRefused` if nothing.

    ``job`` is the caller's own job, as the job routes read it. Only reads.
    """
    from malspark.core.settings_overrides import StoredValueRefused, settings_from_store
    from malspark.reporting.follow_up import (
        CURRENT_MODEL,
        UNBUILT_MODEL,
        reporter_overrides,
        stored_run,
    )
    from sqlalchemy import select

    from app.models.evidence import EvidenceEntry
    from app.models.report import AgentFinding, AnalysisReport
    from app.services import ledger_chain
    from app.services.settings_service import load_core_overrides

    status = str(getattr(job, "status", "") or "")
    if status in UNFINISHED:
        raise _refused_unfinished(status)
    report = (
        await db.execute(select(AnalysisReport).where(AnalysisReport.job_id == job.id))
    ).scalar_one_or_none()
    if report is None:
        raise FollowUpRefused(
            409, f"The job {status} without storing a report, so there is nothing to answer from."
        )
    if not isinstance(report.malware_report, dict):
        raise FollowUpRefused(
            422,
            "The job's stored report predates the structured report payload, so a follow-up "
            "question cannot be answered from it.",
        )
    evidence = EvidenceEntry.__table__
    findings = AgentFinding.__table__
    try:
        run = stored_run(
            report.malware_report,
            await _rows(db, evidence, evidence.c.job_id == job.id, order=(evidence.c.seq,)),
            await _rows(
                db,
                findings,
                findings.c.report_id == report.id,
                order=(findings.c.created_at, findings.c.id),
            ),
            report.run_summary,
        )
    except ValueError as exc:
        raise FollowUpRefused(422, f"The job's {exc}; nothing can be answered from it.") from None
    payload = report.malware_report
    amendments = payload.get(ledger_chain.AMENDMENTS_KEY)
    last = amendments[-1] if isinstance(amendments, list) and amendments else None
    summary = report.run_summary if isinstance(report.run_summary, dict) else {}
    overrides = await load_core_overrides(db)
    # The current settings first: a value refused there is the current
    # settings' fault, never the run's recorded model's.
    try:
        current = settings_from_store(overrides)
    except StoredValueRefused:
        # Which key and why is the operator's detail, logged where it was
        # refused; the analyst is told what to do.
        raise FollowUpRefused(
            422,
            "A stored setting value is refused; an administrator fixes it in the console "
            "(Settings, Configuration). Nothing is asked.",
        ) from None
    except Exception as exc:  # noqa: BLE001 — said by class, as the job route says it
        raise FollowUpRefused(
            422, f"The current settings are refused ({type(exc).__name__}); nothing is asked."
        ) from None
    settings, source = current, CURRENT_MODEL
    try:
        merged, source = reporter_overrides(overrides, summary.get("settings_snapshot"), current)
        if merged != overrides:
            settings = settings_from_store(merged, stored_keys=())
    except Exception as exc:  # noqa: BLE001 — the run's model is not asked, and said why
        settings, source = current, UNBUILT_MODEL.format(error=type(exc).__name__)
    # A job that ran as a mock is answered as one: it had no report model.
    mock = bool((getattr(job, "config", None) or {}).get("mock_mode"))
    return Prepared(
        job_id=job.id,
        report_id=report.id,
        report_sha256=ledger_chain.report_digest(report),
        seal=report.ledger_seal,
        last_amendment=last,
        run=run,
        settings=settings,
        model_source=source,
        mock=mock,
    )


def _learn_reporter_windows(settings: Any) -> None:
    """Ask each of the reporter's models for its window once, off the event loop.

    What the reporter's output cap is derived from; the answers are cached for
    the process (``context_window.learn_window``), so building the reporter
    on the loop afterwards asks nothing. Never raises.
    """
    from malspark.core.config import REPORTER_AGENT_KEY
    from malspark.core.container import report_stage_budget
    from malspark.core.model_assignments import assignment_chain_for

    try:
        for assignment in assignment_chain_for(settings, REPORTER_AGENT_KEY, role="judge"):
            report_stage_budget(settings, assignment, probe=True)
    except Exception as exc:  # noqa: BLE001 — the reporter's own build says what broke
        logger.warning("follow-up: the reporter's window was not learned (%s).", type(exc).__name__)


# ── What the job has spent ───────────────────────────────────────────


def _ceiling_of(prepared: Any) -> float | None:
    """The job's spend ceiling under the settings the question is asked with, or ``None``."""
    llm = getattr(getattr(prepared, "settings", None), "llm", None)
    return getattr(llm, "max_spend_usd_per_job", None)


def _reporter_ceiling_set(prepared: Any) -> bool:
    """Whether the reporter has a ceiling of its own under the question's settings."""
    from malspark.core.config import REPORTER_AGENT_KEY

    agents = getattr(getattr(getattr(prepared, "settings", None), "llm", None), "agents", None)
    return any(
        str(key).lower() == REPORTER_AGENT_KEY
        and (
            getattr(entry, "max_spend_usd", None) is not None
            or getattr(entry, "max_unpriced_tokens", None) is not None
        )
        for key, entry in (agents or {}).items()
    )


# Said where the run's own charges are recorded nowhere in full any more.
RUN_SPEND_GONE = (
    "part or all of what the run itself spent is no longer recorded (usage events are past "
    "their retention and it ran without a spend ceiling), so the ceiling counted only what is"
)


def _figure(value: Any) -> float:
    return float(value) if isinstance(value, int | float) and not isinstance(value, bool) else 0.0


def _mean_calls(row: Any) -> list[tuple[dict[str, Any], int]]:
    """An agent's row of the run summary's token block as its mean call, per model, and how many.

    Each is a record as the ledger writes one, named as the report's calls are.
    """
    from malspark.core.config import REPORTER_AGENT_KEY
    from malspark.core.token_ledger import CALL_PARTS

    calls = int(_figure(row.get("llm_calls"))) if isinstance(row, Mapping) else 0
    models = row.get("models") if calls > 0 else None
    if not isinstance(models, Mapping):
        return []
    mean: dict[str, float] = {
        part: math.ceil(_figure(row[part]) / calls)
        for part in CALL_PARTS
        if part.endswith("_tokens") and _figure(row.get(part)) > 0
    }
    if row.get("cost_calls") == calls:
        mean["cost"] = _figure(row.get("cost")) / calls
    record = {"agent": REPORTER_AGENT_KEY, "call": "report section", "reported": True, **mean}
    return [
        ({**record, "model": str(model)}, int(_figure(made)))
        for model, made in models.items()
        if _figure(made) >= 1
    ]


def _unpriced_tokens(record: Mapping[str, Any]) -> int:
    """The tokens of one call no price was found for, by its report or its stated estimate."""
    counted = record if record.get("reported") else record.get("estimated")
    if not isinstance(counted, Mapping):
        return 0
    return int(_figure(counted.get("input_tokens")) + _figure(counted.get("output_tokens")))


def _reporter_of_the_run(block: Any, means: list[tuple[dict[str, Any], int]], meter: Any) -> Any:
    """What the run's own reporter calls spent, by the run summary: US dollars, unpriced tokens.

    The figure the run kept where the reporter had a ceiling in it; otherwise its
    mean call at today's prices, as many times as it was made.
    """
    from malspark.core.config import REPORTER_AGENT_KEY

    kept = block.get("agent_ceilings") if isinstance(block, Mapping) else None
    own = kept.get(REPORTER_AGENT_KEY) if isinstance(kept, Mapping) else None
    if isinstance(own, Mapping):
        return _figure(own.get("spent_usd")), int(_figure(own.get("unpriced_tokens")))
    usd, tokens = 0.0, 0
    for record, made in means:
        charged = meter.settle(record, record["model"], record["call"])
        if charged is None:
            tokens += made * _unpriced_tokens(record)
        else:
            usd += made * float(charged["priced_usd"])
    return usd, tokens


async def spent_so_far(db: Any, prepared: Prepared) -> JobSpend:
    """What the job has spent: its run and every follow-up asked of it before. Only reads.

    The charges on the job's ``model_usage`` events, which cover both while
    they are stored; past their retention, the run summary's figure and what
    each follow-up's row says it cost. Each of the two can only be short, so
    the larger one counts, for the job and for the reporter's own share. What a
    follow-up of a model with no price used is on the events alone.

    Where no answer of the reporter is on the events any more, its mean answer
    in the run summary is given in their place: a question is then asked to be
    worth that, not the reporter's whole output cap.
    """
    from malspark.analysis.run_summary import usage_totals
    from malspark.core.config import REPORTER_AGENT_KEY
    from malspark.core.spend import SpendMeter, hour_cache_models
    from malspark.pipeline.events import MODEL_USAGE
    from malspark.reporting.follow_up import FOLLOW_UP_CALL
    from sqlalchemy import func, select

    from app.models.follow_up import JobFollowUp
    from app.models.job_event import JobEvent
    from app.models.report import AnalysisReport

    # Read here and not through ``job_events.read_usage``, which answers a
    # failed read with no record: a spend nobody could read is not nothing.
    found = await db.execute(
        select(JobEvent.payload)
        .where(JobEvent.job_id == prepared.job_id, JobEvent.type == MODEL_USAGE)
        .order_by(JobEvent.seq)
    )
    records = [dict(payload) for payload in found.scalars().all() if isinstance(payload, dict)]
    prices = dict(prepared.settings.llm.model_prices or {})
    hour_writes = hour_cache_models(prepared.settings)

    def _meter() -> SpendMeter:
        return SpendMeter(None, prices, hour_writes=hour_writes)

    charged = usage_totals(records, _meter)
    by_events = float(charged["spend"]["spent_usd"])
    summary = (
        await db.execute(
            select(AnalysisReport.run_summary).where(AnalysisReport.id == prepared.report_id)
        )
    ).scalar_one_or_none()
    block = summary.get("spend") if isinstance(summary, dict) else None
    by_run = block.get("spent_usd") if isinstance(block, dict) else None
    if isinstance(by_run, bool) or not isinstance(by_run, int | float):
        by_run = None
    asked = (
        await db.execute(
            select(func.sum(JobFollowUp.spent_usd)).where(JobFollowUp.job_id == prepared.job_id)
        )
    ).scalar()
    # Whether every call the run summary counted is still on the event table.
    tokens = summary.get("tokens") if isinstance(summary, dict) else None
    made = tokens.get("llm_calls") if isinstance(tokens, dict) else None
    of_the_run = [record for record in records if record.get("call") != FOLLOW_UP_CALL]
    short = isinstance(made, int) and len(of_the_run) < made
    per_agent = tokens.get("per_agent") if isinstance(tokens, dict) else None
    means = _mean_calls((per_agent or {}).get(REPORTER_AGENT_KEY))
    own = [r for r in records if str(r.get("agent") or "").lower() == REPORTER_AGENT_KEY]
    priced = charged["spend"]["per_agent"].get(REPORTER_AGENT_KEY) or {}
    meter = _meter()
    unpriced = [
        r
        for r in own
        if "priced_usd" not in r and meter.price_of(str(r.get("model") or "")) is None
    ]
    # The run's events can be gone while a later question's are still stored.
    asked_tokens = sum(_unpriced_tokens(r) for r in unpriced if r.get("call") == FOLLOW_UP_CALL)
    run_usd, run_tokens = _reporter_of_the_run(block, means, meter)
    if not any(r.get("reported") and _figure(r.get("output_tokens")) > 0 for r in own):
        records = [*records, *(record for record, _ in means)]
    return JobSpend(
        usd=max(by_events, float(by_run or 0.0) + float(asked or 0.0)),
        reporter=(
            max(_figure(priced.get("spent_usd")), run_usd + float(asked or 0.0)),
            max(sum(map(_unpriced_tokens, unpriced)), run_tokens + asked_tokens),
        ),
        records=records,
        note=RUN_SPEND_GONE if short and by_run is None else "",
    )


# One lock per job and event loop, held while a question of it is asked under a
# ceiling; dropped with its last holder.
_ASKING: weakref.WeakKeyDictionary[
    asyncio.AbstractEventLoop, weakref.WeakValueDictionary[str, asyncio.Lock]
] = weakref.WeakKeyDictionary()


def _asking_lock(job_id: Any) -> asyncio.Lock:
    locks = _ASKING.setdefault(asyncio.get_running_loop(), weakref.WeakValueDictionary())
    lock = locks.get(str(job_id))
    if lock is None:
        lock = asyncio.Lock()
        locks[str(job_id)] = lock
    return lock


# How many questions under a ceiling one API process asks at the same time. Each
# holds a database connection for as long as its model answers; the next one waits
# before it opens anything.
ASKED_AT_ONCE = 4
_PLACES: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore] = (
    weakref.WeakKeyDictionary()
)


def _place() -> asyncio.Semaphore:
    return _PLACES.setdefault(asyncio.get_running_loop(), asyncio.Semaphore(ASKED_AT_ONCE))


# How long a question waits before it asks again for its job's lock, in seconds.
LOCK_ASKED_EVERY = 0.5
# How long opening the connection the lock is held on, asking for the lock and
# closing it may each take: a database that is silent holds no place longer.
LOCK_TIMEOUT = 15.0
# How much longer a driver may take to give up a connection once it is told to.
GIVE_UP_GRACE = 5.0


@asynccontextmanager
async def _held_to(seconds: float) -> AsyncIterator[None]:
    """End the body after ``seconds``, whatever the database answers.

    A bound cancels once, and the driver answers that by asking the server to
    stop and waiting for its reply. Where the server is silent only a second
    cancellation ends that wait, :data:`GIVE_UP_GRACE` later.
    """
    async with asyncio.timeout(seconds + GIVE_UP_GRACE), asyncio.timeout(seconds):
        yield


@asynccontextmanager
async def _across_processes(db: Any, job_id: Any) -> AsyncIterator[None]:
    """PostgreSQL's session lock on the job's questions; nothing on another database.

    Held on a connection of its own, never one of the routes' pool, that opens
    no transaction, since the model answers inside it. Where another process
    holds the lock it is asked for again every :data:`LOCK_ASKED_EVERY` seconds,
    and the connection holds no transaction and no snapshot in between; the
    waiters of several processes are served in no fixed order. A question whose
    lock cannot be taken is refused: asked without it, it could spend what
    another is spending. A database that does not answer is one it cannot be
    taken from, :data:`LOCK_TIMEOUT` seconds on.

    Closing the connection releases the lock, and so does losing it. A question
    whose connection is lost while its model answers (PostgreSQL restarted) is
    still answered, and one asked meanwhile counts the same remainder: the
    ceiling can then be passed by the cost of one question.
    """
    from sqlalchemy import text

    from app.database import unpooled_engine

    bind: Any = getattr(db, "bind", None)
    if getattr(getattr(bind, "dialect", None), "name", "") != "postgresql":
        yield
        return
    digest = hashlib.sha256(f"follow_up:{job_id}".encode()).digest()
    key = {"key": int.from_bytes(digest[:8], "big", signed=True)}
    attempt = text("SELECT pg_try_advisory_lock(:key)")
    engine = unpooled_engine(bind)
    conn: Any = None
    try:
        try:
            while True:
                # A scope that is cancelled cancels every wait inside it, the driver's
                # own closing too, and would leave the connection open behind it. So
                # only the wait between two attempts is left to it.
                with anyio.CancelScope(shield=True):
                    async with _held_to(LOCK_TIMEOUT):
                        if conn is None:
                            conn = await engine.connect()
                            await conn.execution_options(isolation_level="AUTOCOMMIT")
                        taken = (await conn.execute(attempt, key)).scalar()
                if taken:
                    break
                await asyncio.sleep(LOCK_ASKED_EVERY)
        except Exception as exc:  # noqa: BLE001 — whatever failed, the question is not counted
            logger.error("follow-up: the job's lock was not taken (%s).", type(exc).__name__)
            raise FollowUpRefused(
                503,
                "The question was not asked: under a spend ceiling a job's questions are asked "
                "one at a time, and the database connection that holds the job's place could not "
                f"be opened ({type(exc).__name__}). Ask it again later.",
            ) from None
        yield
    finally:
        with anyio.CancelScope(shield=True):
            try:
                async with _held_to(LOCK_TIMEOUT):
                    if conn is not None:
                        await conn.close()
            except Exception as exc:  # noqa: BLE001 — dropped, the connection lets the lock go too
                logger.warning("follow-up: the job's lock was dropped (%s).", type(exc).__name__)
            await engine.dispose()


@asynccontextmanager
async def one_at_a_time(db: Any, prepared: Any) -> AsyncIterator[None]:
    """Hold the job's questions for the body, and read what the job has spent; a ceiling's only.

    Under a spend ceiling, the job's or the reporter's own, two questions asked
    together would each be admitted against the same remainder, so a job's
    questions are asked one after another, each from what the one before it
    left, and at most :data:`ASKED_AT_ONCE` of them at the same time in this
    process, whatever their jobs. The transaction the reading opened is ended
    before the body. With no ceiling, a no-op.
    """
    if _ceiling_of(prepared) is None and not _reporter_ceiling_set(prepared):
        yield
        return
    # A job's own questions wait for one another first, so they take one place.
    async with _asking_lock(prepared.job_id), _place(), _across_processes(db, prepared.job_id):
        prepared.spent = await spent_so_far(db, prepared)
        await db.commit()
        yield


def _refused_for_spend(prepared: Prepared, refusal: tuple[str, float | None]) -> FollowUpRefused:
    """The question the ceiling refused: what was spent, the ceiling and what the question needs."""
    from malspark.core.spend import usd_said

    said, needs = refusal
    ceiling = float(_ceiling_of(prepared) or 0.0)
    spent = prepared.spent.usd if prepared.spent is not None else 0.0
    return FollowUpRefused(
        409,
        f"The question was not asked: the job and its earlier follow-ups have spent "
        f"{usd_said(spent)} USD of its spend ceiling of {usd_said(ceiling)} USD "
        f"(core.llm.max_spend_usd_per_job), which leaves {usd_said(max(0.0, ceiling - spent))} "
        "USD"
        + (f", and the question needs at least {usd_said(needs)} USD." if needs else f"; {said}."),
    )


def _charged_usd(usage: list[dict[str, Any]]) -> float | None:
    """What the question's calls were charged; ``None`` where none of them carries a charge."""
    charges = [
        float(record["priced_usd"])
        for record in usage
        if isinstance(record.get("priced_usd"), int | float)
    ]
    if charges:
        return sum(charges)
    return None if usage else 0.0


async def answer(prepared: Prepared, question: str) -> Answered:
    """Ask the reporter's model ``question`` of the stored run, once, and check the answer.

    The reporter is built as the report stage builds it, in a container of its
    own for the job's settings with the run's reporter model laid over them,
    and closed afterwards. A reporter that cannot be built (a mock job, a
    model no provider builds) leaves the question "not determinable from this
    run" with the reason. It is asked under the job's spend ceiling and the
    reporter's own, counted from ``prepared.spent``; a question no call of
    which was admitted raises :class:`FollowUpRefused`. Raises nothing else.
    """
    from malspark.core.config import REPORTER_AGENT_KEY
    from malspark.core.container import ServiceContainer
    from malspark.core.model_assignments import model_label_for
    from malspark.pipeline.events import MODEL_USAGE
    from malspark.reporting.follow_up import answer_follow_up

    prepared.usage = usage = []

    def _sink(event_type: str, data: dict[str, Any]) -> None:
        if event_type == MODEL_USAGE and isinstance(data, dict):
            usage.append(dict(data))

    notes = list(prepared.run.notes)
    if prepared.spent is not None and prepared.spent.note:
        notes.append(prepared.spent.note)
    model = model_label_for(prepared.settings, REPORTER_AGENT_KEY, role="judge")
    if not prepared.mock:
        await asyncio.to_thread(_learn_reporter_windows, prepared.settings)
    container = ServiceContainer(
        prepared.settings,
        mock=prepared.mock,
        event_sink=_sink,
        # A key of its own, so closing this container never touches the job's.
        job_id=f"follow-up-{uuid.uuid4().hex}",
        # The job's ceiling goes on counting, and no verdict or report is kept for.
        continues=(
            (spent.usd, spent.records, {REPORTER_AGENT_KEY: spent.reporter})
            if (spent := prepared.spent)
            else (0.0, (), {})
        ),
    )
    try:
        meter = container._token_ledger.spend
        stopped = meter.agent_refusal(REPORTER_AGENT_KEY)[0] if meter is not None else ""
        if stopped:
            raise FollowUpRefused(
                409, f"The question was not asked: with the job's earlier calls counted, {stopped}."
            )
        reporter = None
        facts = ""
        try:
            reporter = container.get_narrative_agent()
        except Exception as exc:  # noqa: BLE001 — the round says no model answered
            notes.append(f"the report model was unavailable ({type(exc).__name__})")
        if reporter is not None:
            model = str(getattr(reporter, "model_label", "") or model)
            try:
                from malspark.pipeline.nodes import pack_text

                # Off the loop: its bound is derived from the job's windows,
                # which may be asked of the model servers.
                facts = await asyncio.to_thread(
                    pack_text,
                    {"evidence_ledger": prepared.run.ledger},  # type: ignore[typeddict-item]
                    container,
                    for_reporter=True,
                )
            except Exception as exc:  # noqa: BLE001 — asked without the pack, and said
                notes.append(f"the triage pack could not be shown ({type(exc).__name__})")
        try:
            sizer = container.get_server_registry().answer_sizer()
        except Exception as exc:  # noqa: BLE001 — an entry read unsized is still read
            logger.debug("follow-up: no answer guardrail (%s).", type(exc).__name__)
            sizer = None
        done = await answer_follow_up(
            reporter, prepared.run, question, facts_block=facts, sizer=sizer
        )
        refused = meter.last_refusal() if meter is not None else None
        if refused is not None and not usage:
            raise _refused_for_spend(prepared, refused)
    finally:
        try:
            await container.aclose()
        except Exception as exc:  # noqa: BLE001 — teardown never costs the answer
            logger.warning("follow-up: closing the reporter failed (%s).", type(exc).__name__)
    for said in done.degradations:
        if said not in notes:
            notes.append(said)
    return Answered(answer=done.answers[0], model=model, usage=usage, notes=notes)


# How long one call to Redis for the event counter may take before the
# follow-up numbers its usage from the table instead: a short wait, as the
# enrichment's queue read has, since a Redis that cannot answer in this long is
# not one to hold a paid answer behind.
COUNTER_TIMEOUT = 5.0
# How long the record of an unstored answer's cost may take: it is written where
# no cancellation reaches it, and the question's place is held meanwhile.
USAGE_WRITE_TIMEOUT = 60.0
# ``store``'s default: take the usage numbers itself, before the job row is locked.
RESERVE = object()


async def reserve_seqs(
    job_id: uuid.UUID, count: int, *, redis_conn: Any = None, session_factory: Any = None
) -> int | None:
    """The first of ``count`` numbers taken from the job's event counter; ``None`` without Redis.

    The counter every publisher of the job's feed numbers from
    (``analysis_worker._next_seq``): continued from the table first when it
    has expired (``seed_seq_from_the_table``, the same ``NX`` seed), then
    advanced past the whole range at once, so a later publish (an enrichment,
    the worker's last batch) never takes one of these numbers. ``redis_conn``
    and ``session_factory`` default to the platform's. Never raises.
    """
    import redis.asyncio as aioredis

    from app.config import settings
    from app.database import async_session_factory
    from app.services.job_events import STREAM_TTL_SECONDS
    from app.worker.analysis_worker import _seq_key, seed_seq_from_the_table

    key = _seq_key(str(job_id))
    own = redis_conn is None
    conn = (
        aioredis.from_url(
            settings.redis_url,
            socket_timeout=COUNTER_TIMEOUT,
            socket_connect_timeout=COUNTER_TIMEOUT,
        )
        if own
        else redis_conn
    )
    try:
        await seed_seq_from_the_table(conn, session_factory or async_session_factory, str(job_id))
        last = int(await conn.incrby(key, count))
        try:
            await conn.expire(key, STREAM_TTL_SECONDS)
        except Exception as exc:  # noqa: BLE001 — a TTL never costs a number
            logger.debug("follow-up: the event counter's TTL was not refreshed (%s).", exc)
        return last - count + 1
    except Exception as exc:  # noqa: BLE001 — the caller numbers from the table instead
        logger.warning(
            "follow-up: the job's event counter could not be advanced (%s).", type(exc).__name__
        )
        return None
    finally:
        if own:
            try:
                await conn.aclose()
            except Exception as exc:  # noqa: BLE001 — closing never costs the answer
                logger.debug("follow-up: the Redis connection did not close (%s).", exc)


# Said on a follow-up whose usage was numbered from the table, Redis being away.
NUMBERED_FROM_THE_TABLE = (
    "the job's event counter could not be reached, so this follow-up's usage records were "
    "numbered after the job's last stored event; a later event published while the counter "
    "is behind may take one of their numbers and be dropped from the table"
)


async def _usage_events(
    db: Any, job_id: uuid.UUID, usage: list[dict[str, Any]], first: int | None
) -> str | None:
    """The follow-up's model calls as the job's ``model_usage`` events; a note when numbered late.

    Read by the job's usage endpoint as every call of the run is. ``first`` is
    the first number taken from the job's event counter (:func:`reserve_seqs`);
    ``None``, after the job's last stored event, under the job row the caller
    holds, and said.
    """
    if not usage:
        return None
    from malspark.pipeline.events import MODEL_USAGE
    from sqlalchemy import func, select

    from app.models.job_event import JobEvent
    from app.services import store_text
    from app.worker.analysis_worker import scrubbed

    note = None
    if first is None:
        last = (
            await db.execute(select(func.max(JobEvent.seq)).where(JobEvent.job_id == job_id))
        ).scalar()
        first, note = int(last or 0) + 1, NUMBERED_FROM_THE_TABLE
    now = datetime.now(UTC)
    for seq, record in enumerate(usage, first):
        payload, _replaced = store_text.storable({**scrubbed(record), "seq": seq})
        db.add(JobEvent(job_id=job_id, seq=seq, type=MODEL_USAGE, payload=payload, ts=now))
    return note


async def store(
    db: Any,
    prepared: Prepared,
    answered: Answered,
    question: str,
    *,
    user_id: Any = None,
    first: Any = RESERVE,
) -> Any:
    """Write the follow-up, its calls' usage and its chained audit row in ``db``'s transaction.

    ``first`` is the first usage number the caller took from the job's event
    counter (:func:`reserve_seqs`, ``None`` when it could not); by default it
    is taken here. Either way it is taken before the job row is locked, so no
    Redis call is made under the lock; a rollback after it leaves only a gap
    in the numbering. The job row is then locked, so follow-ups on one job
    are written one at a time. A report deleted while the question was being
    answered is refused (409): the answer named a report that is gone. Without
    the chain key the follow-up is written unchained, and its notes say why.
    Uncommitted: the caller commits.
    """
    from sqlalchemy import select

    from app.models.follow_up import JobFollowUp
    from app.models.job import AnalysisJob
    from app.models.report import AnalysisReport
    from app.services import audit_chain, ledger_chain, store_text

    if first is RESERVE:
        first = await reserve_seqs(prepared.job_id, len(answered.usage)) if answered.usage else None
    await db.execute(
        select(AnalysisJob.id).where(AnalysisJob.id == prepared.job_id).with_for_update()
    )
    report = await db.get(AnalysisReport, prepared.report_id)
    if report is None:
        raise FollowUpRefused(
            409,
            "The job's report was deleted while the follow-up question was being answered; "
            "its answer is not kept.",
        )
    asked = " ".join(str(question).split())
    shown = answered.answer.model_dump(mode="json")
    stored_answer, _ = store_text.storable(shown)
    notes, _ = store_text.storable(list(answered.notes))
    at = datetime.now(UTC)
    row = JobFollowUp(
        id=prepared.follow_up_id,
        job_id=prepared.job_id,
        report_id=prepared.report_id,
        asked_by=user_id,
        question=store_text.storable(asked)[0],
        outcome=str(answered.answer.outcome),
        answer=stored_answer,
        model=answered.model,
        model_source=prepared.model_source,
        report_sha256=prepared.report_sha256,
        notes=notes,
        spent_usd=_charged_usd(answered.usage),
        answered_at=at,
    )
    key, no_key = ledger_chain.platform_key_status()
    if key is not None:
        row.record = ledger_chain.follow_up_record(
            follow_up_id=row.id,
            report_id=prepared.report_id,
            report_sha256=prepared.report_sha256,
            seal_record=prepared.seal,
            last_amendment=prepared.last_amendment,
            answer_sha256=ledger_chain.follow_up_digest(
                {"question": row.question, "answer": stored_answer, "model": row.model}
            ),
            at=at,
            key=key,
        )
    else:
        row.notes = [*row.notes, f"this follow-up is not on the audit chain: {no_key}"]
    db.add(row)
    numbered = await _usage_events(db, prepared.job_id, answered.usage, first)
    if numbered is not None:
        row.notes = [*row.notes, numbered]
    await db.flush()
    if key is not None:
        landed = await audit_chain.append(
            db,
            action=audit_chain.REPORT_FOLLOW_UP,
            resource_type="job",
            resource_id=str(prepared.job_id),
            details={
                "report_id": str(prepared.report_id),
                "follow_up_id": str(row.id),
                "record": row.record,
            },
            key=key,
            user_id=user_id,
        )
        if landed is None:
            row.notes = [
                *row.notes,
                "this follow-up's audit row did not land (the audit write failed and is logged)",
            ]
    return row


async def keep_usage(
    db: Any, prepared: Prepared, usage: list[dict[str, Any]], first: Any = RESERVE
) -> None:
    """Record the calls of a question whose answer was not stored: the job paid for them.

    The failed transaction is rolled back first and the calls are written in
    one of their own. ``first`` is :func:`store`'s. Nothing is written for a
    job that is gone, or where the follow-up is stored after all: its commit
    landed, and its calls with it. The write is held to :data:`USAGE_WRITE_TIMEOUT`.
    A cost that could not be recorded is logged with its amount, and one whose
    commit was cut off as perhaps recorded; only a cancellation is raised, once
    that is said.
    """
    from sqlalchemy import select

    from app.models.follow_up import JobFollowUp
    from app.models.job import AnalysisJob

    committing = False
    try:
        async with _held_to(USAGE_WRITE_TIMEOUT):
            await db.rollback()
            if not usage:
                return
            if first is RESERVE:
                first = await reserve_seqs(prepared.job_id, len(usage))
            job = await db.execute(
                select(AnalysisJob.id).where(AnalysisJob.id == prepared.job_id).with_for_update()
            )
            if job.scalar_one_or_none() is not None:
                stored = await db.execute(
                    select(JobFollowUp.id).where(JobFollowUp.id == prepared.follow_up_id)
                )
                if stored.scalar_one_or_none() is None:
                    await _usage_events(db, prepared.job_id, usage, first)
                else:
                    logger.info("follow-up: the answer was stored, with the usage of its calls.")
            committing = True
            await db.commit()
    except asyncio.CancelledError as exc:
        _usage_lost(usage, exc, committing)
        raise
    except Exception as exc:  # noqa: BLE001 — the caller's own failure is the one to report
        _usage_lost(usage, exc, committing)
        with suppress(Exception):
            async with _held_to(USAGE_WRITE_TIMEOUT):
                await db.rollback()


def _usage_lost(usage: list[dict[str, Any]], exc: BaseException, committing: bool) -> None:
    """Log what the calls of an unstored answer cost, where ``exc`` kept it from the record.

    ``committing`` says that ``exc`` ended the commit itself, which may have landed.
    """
    from malspark.core.spend import usd_said

    charged = _charged_usd(usage)
    logger.error(
        "follow-up: the usage of an answer that was not stored, %s, %s (%s).",
        "at no known price" if charged is None else f"{usd_said(charged)} USD",
        "may not have been recorded" if committing else "was not recorded",
        type(exc).__name__,
    )


async def to_its_end(work: Coroutine[Any, Any, None]) -> None:
    """Run ``work`` to its end, whatever cancels the caller meanwhile.

    A question is stopped by a cancellation, and the record of what it cost is
    written after one: a second cancellation does not stop that. A cancelled
    scope cancels again at every turn of the event loop until its task has ended,
    so it is kept out while this waits.
    """
    task = asyncio.ensure_future(work)
    with anyio.CancelScope(shield=True):
        while not task.done():
            with suppress(asyncio.CancelledError):
                await asyncio.shield(task)


async def list_for(db: Any, job_id: uuid.UUID) -> list[Any]:
    """The job's follow-ups, oldest first."""
    from sqlalchemy import select

    from app.models.follow_up import JobFollowUp

    found = await db.execute(
        select(JobFollowUp)
        .where(JobFollowUp.job_id == job_id)
        .order_by(JobFollowUp.answered_at, JobFollowUp.id)
    )
    return list(found.scalars().all())


def as_mapping(row: Any) -> Mapping[str, Any]:
    """A follow-up row as the API serves it."""
    return {
        "id": row.id,
        "job_id": row.job_id,
        "report_id": row.report_id,
        "question": row.question,
        "outcome": row.outcome,
        "answer": row.answer,
        "model": row.model,
        "model_source": row.model_source,
        "report_sha256": row.report_sha256,
        "record": row.record,
        "notes": list(row.notes or []),
        "answered_at": row.answered_at,
    }
