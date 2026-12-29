"""Carrying out the further detonations agents asked for, between the steps of the graph.

An agent asks for a further detonation with ``request_detonation``
(``providers.detonation_requests``); the tool only records the request. This
module carries accepted requests out, deterministically, on the entry of the
next step of the graph that has an agent reading the sandbox: before that
step's own work, through the one path every detonation takes
(``MalsparkApp.detonate_further``, set on the container as ``detonator``).
The graph gains no node: the step a detonation runs on entry of is recorded
on the detonation's record (``step``), with its own start, end and duration,
and announced with events of its own (``detonation_started`` and
``detonation_finished``), so a reader can take the detonation's time out of
the stage it ran inside.

When a detonation's report comes back, the platform reads it as the triage
pack reads the job's first (:func:`platform_reads`): the sandbox views and
the section index, recorded as the pack's entries that state the detonation
and its launch, and returned with the step's update, so what it observed
reaches the report whether or not an agent reads it, its items' ids
(``d2/proc:84``) are known to every citation check, and a stored run holds
them.

A pending detonation is claimed under the job's lock by the step that
carries it out, and its record is kept from that moment, running; a step
that enters while it is in flight waits for it and reads its result, so one
request is never submitted twice.

A detonation made after an analyst that reads the sandbox had its own turn
would never be read by it. So, on the debate's first negotiation entry,
after any request still pending was carried out, each such analyst whose own
turn began before a detonation returned its report gets one further turn
(:func:`further_turns`): its answer in force is revised with the new
detonations named, through the revision call a debate round makes. The turn
is recorded (``container.further_turns``) and announced
(``further_turn_started`` and ``further_turn_finished``).

Before that, on the same entry, an analyst that holds the tool and reads the
sandbox is asked once more whether to ask for a further detonation
(:func:`ask_again`), where the job's launch had no arguments, no request is on
the record, and the claims of agents that answered after it was briefed name
options the file holds.

A job without a request, and without that question, runs exactly as it did: no
request is pending on any entry, so nothing here runs and nothing is recorded or announced. The
step currently running is held per context on each entry (:func:`current_step`),
which no output reads; the request tool reads it to say whether a step
reachable after it can still carry a request out (:func:`carrying_steps`).

A detonation is bounded by the job's time limit (``job_timeout``) and the
ceiling the tool already applied; one that fails or cannot run is recorded
with its reason, and never fails the run.
"""

from __future__ import annotations

import asyncio
import contextvars
import dataclasses
import functools
import re
import threading
import time
import typing
from dataclasses import dataclass
from typing import Any

from malspark.core.logger import logger
from malspark.pipeline.events import emit
from malspark.providers.detonation import AGENT_ORIGIN, DetonationRecord
from malspark.providers.detonation_requests import ACCEPTED, JOINED, REQUEST_KIND

DETONATION_STARTED = "detonation_started"
DETONATION_FINISHED = "detonation_finished"
FURTHER_TURN_STARTED = "further_turn_started"
FURTHER_TURN_FINISHED = "further_turn_finished"

# ---------------------------------------------------------------------------
# The steps of the run, and which of them read the sandbox
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Step:
    """One node of the graph, the stage it belongs to, and the agents it runs."""

    name: str
    stage: str
    kind: str
    agents: tuple[str, ...]
    parallel: bool = False
    # A debate's negotiation node (its revision node is the other).
    negotiation: bool = False


def steps_of(container: Any) -> list[Step]:
    """The graph's nodes in plan order (``pipeline.topology.plan``), each with its agents.

    An analysis node runs its agent; a debate's negotiation node runs its
    mediator, the verdict stage's agent, and its revision node the analysts
    (it is never where a detonation runs); the verdict and report nodes run
    their stage's agents. Barriers and the triage step run none.
    """
    from malspark.pipeline.topology import JOIN_SUFFIX, debate_nodes, plan

    try:
        profile = container.active_profile()
        reporting = bool(getattr(container.config.reporting, "enabled", True))
    except Exception:  # noqa: BLE001 — no profile read is no step known
        return []
    verdict_agents = tuple(
        agent for stage in profile.stages if stage.kind == "verdict" for agent in stage.agents
    )
    out: list[Step] = []
    for entry in plan(profile, reporting_enabled=reporting):
        stage = entry.stage
        parallel = stage.kind == "analysis" and stage.mode == "parallel"
        for node in entry.nodes:
            if node.endswith(JOIN_SUFFIX) or stage.kind == "triage":
                agents: tuple[str, ...] = ()
            elif stage.kind == "analysis":
                agents = tuple(a for a in stage.agents if node == f"{a}_analyst")
            elif stage.kind == "debate":
                negotiation, _revision = debate_nodes(profile, stage)
                agents = verdict_agents if node == negotiation else ()
            else:
                agents = tuple(stage.agents)
            out.append(
                Step(
                    node,
                    stage.key,
                    stage.kind,
                    agents,
                    parallel,
                    negotiation=stage.kind == "debate" and node == debate_nodes(profile, stage)[0],
                )
            )
    return out


def _stages_after(container: Any, key: str) -> set[str]:
    """The stages reachable from stage ``key`` in the graph (``depends_on``, the triage's roots)."""
    from malspark.pipeline.topology import adopted_roots, dependents

    try:
        profile = container.active_profile()
    except Exception:  # noqa: BLE001 — no profile read reaches nothing
        return set()
    triage, adopted = adopted_roots(list(profile.stages))
    reached: set[str] = set()
    todo = [key]
    while todo:
        here = todo.pop()
        onward = [s.key for s in dependents(profile, here)]
        if here == triage:
            onward += adopted
        for later in onward:
            if later not in reached:
                reached.add(later)
                todo.append(later)
    return reached


def _analysts_read(container: Any) -> bool:
    """Whether an analysis agent of the team reads the sandbox."""
    return any(
        reads_the_sandbox(container, agent)
        for step in steps_of(container)
        if step.kind == "analysis"
        for agent in step.agents
    )


def turns_ahead(container: Any) -> bool:
    """Whether the further turns are still to be given: no first negotiation has been entered."""
    return not getattr(container, "_further_turns_given", False)


def _carries(container: Any, step: Step) -> bool:
    """Whether a pending detonation is carried out on entry of ``step``.

    A step with an agent reading the sandbox; and a debate's negotiation
    while the further turns are still to be given and an analyst reads the
    sandbox, since a detonation carried out there is read in those turns.
    """
    if any(reads_the_sandbox(container, agent) for agent in step.agents):
        return True
    return step.negotiation and turns_ahead(container) and _analysts_read(container)


def carrying_steps(container: Any, current: str) -> list[Step]:
    """The steps reachable after ``current`` that carry a pending detonation out, in plan order.

    "After" is reachability in the graph: the steps of the stages that
    depend on ``current``'s stage, directly or through others; in a
    sequential analysis stage, its own later steps; a sibling of a parallel
    analysis stage runs beside ``current``, never after it. A revision's own
    debate negotiates again after it. An unknown ``current`` (no step noted)
    cannot be placed, and every carrying step of the run is answered.
    """
    steps = steps_of(container)
    at = next((i for i, step in enumerate(steps) if step.name == current), None)
    if at is None:
        candidates = steps
    else:
        here = steps[at]
        onward = _stages_after(container, here.stage)
        candidates = [
            step
            for index, step in enumerate(steps)
            if step.stage in onward
            or (step.stage == here.stage and index > at and not here.parallel)
        ]
        if here.kind == "debate" and not here.negotiation:
            # A revision: its debate's negotiation comes again after it.
            candidates = [s for s in steps if s.stage == here.stage and s.negotiation] + candidates
    return [step for step in candidates if _carries(container, step)]


def reads_the_sandbox(container: Any, agent: str) -> bool:
    """Whether ``agent`` reads the sandbox: by a tool of the sandbox source, or by its definition.

    An agent already built is read by its tools (an analyst may be handed
    the sandbox's item query by its class); one not built yet by whether its
    definition holds the sandbox source. An agent that holds them only for
    the rest of its own input reads what it was handed, as one handed the
    whole report does (``sandbox_input.for_the_input``). A profile that
    withholds the sandbox tools reads none.
    """
    try:
        profile = container.active_profile()
        if getattr(profile, "exclude_sandbox_tools", False):
            return False
    except Exception:  # noqa: BLE001 — no profile read withholds nothing
        pass
    cache = getattr(container, "_agent_cache", None)
    built = cache.get(agent) if isinstance(cache, dict) else None
    if built is not None:
        from malspark.agents.sandbox_input import only_for_the_input
        from malspark.agents.tool_pinning import declared_source_of

        if any(
            declared_source_of(t) == "sandbox" and not only_for_the_input(t)
            for t in getattr(built, "tools", None) or ()
        ):
            return True
    try:
        definition = container.config.agents.definitions.get(agent)
    except Exception:  # noqa: BLE001 — no definition read reads nothing
        return False
    return bool(definition) and any(ref.kind == "sandbox" for ref in definition.tools)


def later_reading_step(container: Any, current: str) -> str:
    """The first step after ``current`` that carries a pending detonation out; empty where none.

    :func:`carrying_steps`'s first.
    """
    found = carrying_steps(container, current)
    return found[0].name if found else ""


def further_turn_ahead(container: Any, current: str) -> bool:
    """Whether a further turn will still be given after ``current``: a first negotiation ahead."""
    return turns_ahead(container) and any(
        step.negotiation for step in carrying_steps(container, current)
    )


def given_further_turns(container: Any, agent: str) -> bool:
    """Whether ``agent`` is of the agents a further turn is given to (:func:`_readers_owed`).

    An agent of an analysis step that reads the sandbox; whether it is owed
    one also depends on its answer and on what it read, known only then.
    """
    return any(
        step.kind == "analysis" and agent in step.agents for step in steps_of(container)
    ) and reads_the_sandbox(container, agent)


# The step the code running now belongs to, set on each node's entry
# (:func:`on_entry`): per context, so steps running at once never overwrite
# each other's, and a tool call made inside a step reads its own.
_CURRENT_STEP: contextvars.ContextVar[str] = contextvars.ContextVar(
    "malspark_detonation_step", default=""
)


def current_step(container: Any) -> str:
    """The step the calling code runs in; the container's note where no step set one here."""
    return _CURRENT_STEP.get() or str(getattr(container, "current_step", "") or "")


# ---------------------------------------------------------------------------
# The executor
# ---------------------------------------------------------------------------


def _pending(container: Any) -> list[tuple[str, list[Any]]]:
    """Each accepted detonation not carried out yet, with every request it carries out."""
    made = {r.name for r in getattr(container, "detonations", None) or ()}
    out: dict[str, list[Any]] = {}
    for request in getattr(container, "detonation_requests", None) or ():
        if request.state == ACCEPTED and request.detonation not in made:
            out.setdefault(request.detonation, [])
    for request in getattr(container, "detonation_requests", None) or ():
        if request.state in (ACCEPTED, JOINED) and request.detonation in out:
            out[request.detonation].append(request)
    return list(out.items())


def _fill_entry_ids(requests: list[Any], state: Any) -> None:
    """The ledger entry of the call that filed each request, located in the run's ledger."""
    import json

    from malspark.core.declared_reading import kind_of

    wanted = {r.name: r for r in requests if not r.entry_id}
    if not wanted:
        return
    for row in (state or {}).get("evidence_ledger") or ():
        if not isinstance(row, dict) or kind_of(row) != REQUEST_KIND:
            continue
        structured = row.get("structured")
        if not isinstance(structured, dict):
            try:
                structured = json.loads(str(row.get("output") or ""))
            except (TypeError, ValueError):
                continue
        name = structured.get("request") if isinstance(structured, dict) else None
        if isinstance(name, str) and name in wanted:
            wanted[name].entry_id = str(row.get("id") or "")


def _seconds_left(container: Any, state: Any) -> float | None:
    """What the job's time limit leaves; ``None`` where it sets none."""
    limit = getattr(getattr(container, "config", None), "job_timeout", None)
    started = (state or {}).get("run_started_at")
    if not isinstance(limit, int | float) or not isinstance(started, int | float):
        return None
    return float(limit) - (time.time() - float(started))


def _needs_seconds(container: Any) -> float | None:
    """How long one detonation may take: the job's provider's own timeout, where it sets one."""
    sandbox = getattr(getattr(container, "config", None), "sandbox", None)
    block = getattr(sandbox, str(getattr(sandbox, "provider", "") or ""), None)
    timeout = getattr(block, "timeout_seconds", None)
    if isinstance(timeout, int | float) and not isinstance(timeout, bool):
        return float(timeout)
    return None


def too_little_time(container: Any, state: Any) -> str:
    """Why the job's time limit leaves no room for a detonation now; ``""`` where it does.

    The test :func:`_detonate` makes before it submits: what the limit leaves
    against the provider's own detonation time. A job with no time limit
    leaves room, and so does one with time left whose provider states no
    detonation time.
    """
    left, needs = _seconds_left(container, state), _needs_seconds(container)
    if left is None or (left > 0 and (needs is None or left >= needs)):
        return ""
    return f"the job's time limit leaves {max(0, int(left))} seconds" + (
        f", and a detonation may take {int(needs)}" if needs is not None else ""
    )


def _stage_of_step(container: Any, step: str) -> str:
    """The key of the stage ``step`` belongs to; empty where no step of the run is named so."""
    return next((s.stage for s in steps_of(container) if s.name == step), "")


def platform_reads(container: Any, record: DetonationRecord, step: str) -> list[dict[str, Any]]:
    """The reads the triage pack makes of the job's first detonation, made of ``record``'s report.

    The pack's own sandbox views (processes, network, signatures, dropped
    files, channels), the report's section index and, where the sandbox
    extracted something, what it extracted, each recorded as the pack's entry
    (agent ``pipeline``, so every agent may cite it and the report reads it as
    the pack's), its answer carrying the detonation, the launch and who asked
    (``DetonationRecord.stated``), and, for one made through a generated
    launcher, which tasks ran the sample with the arguments and the names the
    platform gave (``launch_facts``). Returned as ledger
    rows for the step's update, so a stored run holds them. ``[]`` for a
    detonation that returned no report.
    """
    from functools import partial

    from malspark.agents.evidence_recorder import EvidenceRecorder, result_text
    from malspark.analysis.extracted_items import TOOL as EXTRACTED_TOOL
    from malspark.analysis.extracted_items import read_extracted
    from malspark.analysis.launch_facts import launch_facts
    from malspark.analysis.sandbox_sections import SECTIONS_TOOL, section_index
    from malspark.pipeline.triage_pack import _SANDBOX_VIEWS, PACK_SOURCE, PIPELINE
    from malspark.providers.sandbox_tools import read_view
    from malspark.schemas.sandbox_document import ENTRY_READER_KEY

    report = record.report
    if not isinstance(report, dict):
        return []

    def _held(getter: str) -> Any:
        try:
            return getattr(container, getter)()
        except Exception:  # noqa: BLE001 — a container that holds none records without it
            return None

    recorder = EvidenceRecorder(
        PIPELINE,
        counter=_held("get_evidence_counter"),
        stage=_stage_of_step(container, step),
        sink=getattr(container, "event_sink", None),
        corpus=_held("get_evidence_corpus"),
        spill=_held("get_evidence_spill"),
    )
    stated = {**record.stated(), **launch_facts(record)}
    reads: list[tuple[str, Any]] = [
        # Each read with the detonation's own reader, as an agent's call of it is.
        *(
            (
                tool,
                partial(
                    read_view,
                    tool,
                    report,
                    record.normalised_by,
                    # Which signatures the launch asked for is read from the whole report.
                    **({"launched": stated} if tool == "sandbox_signatures" else {}),
                ),
            )
            for tool in _SANDBOX_VIEWS
        ),
        (SECTIONS_TOOL, partial(section_index, report, record.normalised_by, record.name)),
        (EXTRACTED_TOOL, partial(read_extracted, report, record.normalised_by, record.name)),
    ]
    for tool, call in reads:
        started, wall_clock = time.monotonic(), time.time()
        try:
            value = call()
        except Exception as exc:  # noqa: BLE001 — a failed read is an entry, never a crash
            value = {"error": f"{type(exc).__name__}: {exc}"}
        if value is None:
            # The report holds nothing of it: no entry, as in the pack.
            continue
        answer = {**stated, **value} if isinstance(value, dict) else value
        if tool == "sandbox_network" and record.normalised_by and isinstance(value, dict):
            answer[ENTRY_READER_KEY] = list(record.normalised_by)
        error = answer.get("error") if isinstance(answer, dict) else None
        recorder.record(
            tool=tool,
            args={"detonation": record.name},
            server=PIPELINE,
            source=PACK_SOURCE,
            output=result_text(answer),
            ok=not error,
            error=str(error) if error else None,
            started_at=wall_clock,
            duration_ms=int((time.monotonic() - started) * 1000),
        )
    return [entry.model_dump(mode="json") for entry in recorder.entries]


# One lock per container (``_claims``) guards the claim of a pending
# detonation: whose step carries it out, and which steps wait for it.
_CLAIM_LOCKS = threading.Lock()


def _claims(container: Any) -> tuple[threading.Lock, dict[str, threading.Event]]:
    """The job's claim lock, and its detonations in flight by name with the event their end sets."""
    with _CLAIM_LOCKS:
        lock = getattr(container, "_detonation_lock", None)
        if lock is None:
            lock = threading.Lock()
            container._detonation_lock = lock
        flight = getattr(container, "_detonations_in_flight", None)
        if flight is None:
            flight = {}
            container._detonations_in_flight = flight
    return lock, flight


def in_flight(container: Any) -> bool:
    """Whether a detonation of the job is being carried out now, by another step."""
    return bool(getattr(container, "_detonations_in_flight", None))


def _claim(
    container: Any, state: Any, step: str
) -> tuple[list[tuple[DetonationRecord, threading.Event]], list[tuple[str, threading.Event]]]:
    """Claim every pending detonation for ``step``, and name those another step is carrying out.

    Under the job's claim lock: each pending detonation's record is made and
    added to ``container.detonations`` at once, running, so no other step
    finds it pending; the claimant alone submits it. A detonation already in
    flight is waited for, never submitted again.
    """
    lock, flight = _claims(container)
    claimed: list[tuple[DetonationRecord, threading.Event]] = []
    with lock:
        waiting = list(flight.items())
        for name, requests in _pending(container):
            _fill_entry_ids(requests, state)
            record = DetonationRecord(
                ordinal=int(name[1:]),
                origin=AGENT_ORIGIN,
                arguments=requests[0].arguments,
                requested_by=[r.asker() for r in requests],
            )
            record.step = step
            record.running = True
            done = threading.Event()
            flight[name] = done
            container.detonations.append(record)
            claimed.append((record, done))
    return claimed, waiting


async def _unless_cancelled(container: Any, work: Any) -> None:
    """Await ``work`` until it ends, or until the job is cancelled, which stops it.

    The job's cancellation (``core.cancellation``) is watched beside it: a
    cancel ends the wait at once, ``work`` is cancelled with it, and
    ``JobCancelled`` is raised, so a detonation never outlives its job.
    """
    cancellation = getattr(container, "cancellation", None)
    if cancellation is None:
        await work
        return
    task = asyncio.ensure_future(work)
    stop = asyncio.Event()

    async def _watch() -> None:
        while not stop.is_set():
            if await asyncio.to_thread(cancellation.wait, 0.5):
                return

    watcher = asyncio.ensure_future(_watch())
    try:
        done, _ = await asyncio.wait({task, watcher}, return_when=asyncio.FIRST_COMPLETED)
    except BaseException:
        task.cancel()
        raise
    finally:
        stop.set()
        watcher.cancel()
    if task not in done:
        task.cancel()
        cancellation.check("while a further detonation was in flight")
    await task


async def _detonate(container: Any, state: Any, step: str, record: DetonationRecord) -> None:
    """Carry ``record`` out through the job's detonator, bounded by the job's time limit."""
    name = record.name
    askers = list(dict.fromkeys(str(a.get("agent") or "") for a in record.requested_by))
    emit(
        container.event_sink,
        DETONATION_STARTED,
        {"detonation": name, "step": step, "requested_by": [a for a in askers if a]},
    )
    record.started_at = time.time()
    began = time.monotonic()
    left, needs = _seconds_left(container, state), _needs_seconds(container)
    detonator = getattr(container, "detonator", None)
    try:
        if left is not None and (left <= 0 or (needs is not None and left < needs)):
            record.failure = (
                "not run: the job's time limit leaves "
                f"{max(0, int(left))} seconds, and a detonation may take "
                f"{int(needs or 0)}"
            )
        elif detonator is None:
            record.failure = "not run: this run has no way to submit the sample again"
        else:
            try:
                await _unless_cancelled(container, detonator(record))
            except Exception as exc:  # noqa: BLE001 — a failed detonation never fails the run
                logger.error("Further detonation %s failed: %s", name, type(exc).__name__)
                record.failure = record.failure or f"it failed: {type(exc).__name__}"
    except BaseException:
        # The job was cancelled while the detonation was in flight: its
        # record says so, and the cancellation goes on to stop the step.
        record.failure = record.failure or "the job was cancelled while it was in flight"
        raise
    finally:
        record.ended_at = time.time()
        record.duration_ms = int((time.monotonic() - began) * 1000)
        record.running = False
    logger.info(
        "Further detonation %s on entry of %s: %s in %d ms.",
        name,
        step,
        "reported" if record.reported else "no report",
        record.duration_ms,
    )
    emit(
        container.event_sink,
        DETONATION_FINISHED,
        {
            "detonation": name,
            "step": step,
            "reported": record.reported,
            "duration_ms": record.duration_ms,
            **({"failure": record.failure} if record.failure else {}),
        },
    )


def _release(container: Any, record: DetonationRecord, done: threading.Event) -> None:
    """Give up the claim on ``record`` and wake the steps waiting for it; again is nothing.

    A record released before its turn came is given back: it goes, and its
    requests are pending again, for a later step to carry out. Where the job
    was cancelled no step will, and the record stays and says it was not run.
    """
    if done.is_set():
        return
    cancellation = getattr(container, "cancellation", None)
    lock, flight = _claims(container)
    with lock:
        if record.running:
            record.running = False
            if cancellation is not None and cancellation.is_cancelled:
                record.failure = record.failure or "not run: the job was cancelled before its turn"
            else:
                container.detonations[:] = [r for r in container.detonations if r is not record]
        flight.pop(record.name, None)
    done.set()


async def _ended(container: Any, done: threading.Event) -> None:
    """Wait until another step's detonation ended, or the job is cancelled (``JobCancelled``)."""
    cancellation = getattr(container, "cancellation", None)
    while not await asyncio.to_thread(done.wait, 0.5):
        if cancellation is not None:
            cancellation.check("while waiting for a detonation another step carries out")


async def carry_out(
    container: Any,
    state: Any,
    step: str,
    entries: list[dict[str, Any]] | None = None,
    waited: list[DetonationRecord] | None = None,
) -> list[DetonationRecord]:
    """Carry out every accepted detonation still pending, on the entry of ``step``.

    Each is one record, added to ``container.detonations`` in order when it
    is claimed (:func:`_claim`), with the agents that asked, the step, and
    its own start, end and duration. A detonation the job's time limit leaves
    no room for, or that no detonator can make, is recorded with the reason;
    one that fails is recorded with its failure. Never raises for a
    detonation. The platform's reads of each report that came back
    (:func:`platform_reads`) are added to ``entries``. A detonation another
    step is carrying out is waited for, and added to ``waited`` once it
    ended; its claimant returns it and its reads, and one its claimant gave
    back is carried out here. Every claim is released when this ends, however
    it ends, so no other step waits for one nobody carries out.
    """
    claimed, waiting = _claim(container, state, step)
    made: list[DetonationRecord] = []
    try:
        for record, done in claimed:
            try:
                await _detonate(container, state, step, record)
                if record.reported:
                    record.platform_rows = platform_reads(container, record, step)
            finally:
                _release(container, record, done)
            made.append(record)
            if entries is not None:
                entries.extend(record.platform_rows)
    finally:
        for record, done in claimed:
            _release(container, record, done)
    given_back = False
    for name, done in waiting:
        await _ended(container, done)
        ended = next((r for r in container.detonations if r.name == name), None)
        if ended is None:
            given_back = True
        elif waited is not None:
            waited.append(ended)
    if given_back:
        made.extend(await carry_out(container, state, step, entries, waited))
    return made


# ---------------------------------------------------------------------------
# The further turn
# ---------------------------------------------------------------------------


def _readers_owed(container: Any, state: Any) -> dict[str, list[DetonationRecord]]:
    """Each analysis agent that reads the sandbox, ran, and has detonations it did not read."""
    reported = [r for r in getattr(container, "detonations", None) or () if r.ordinal > 1]
    reported = [r for r in reported if r.reported]
    if not reported:
        return {}
    answered = set((state or {}).get("reports") or {}) | set((state or {}).get("isr_reports") or {})
    owed: dict[str, list[DetonationRecord]] = {}
    for step in steps_of(container):
        if step.kind != "analysis":
            continue
        for agent in step.agents:
            if agent not in answered or not reads_the_sandbox(container, agent):
                continue
            seen = container.detonations_seen.get(agent, set())
            unread = [r for r in reported if r.name not in seen]
            if unread:
                owed[agent] = unread
    return owed


def _to_ask_again(container: Any, state: Any) -> dict[str, tuple[str, Any]]:
    """Each analyst the question about the job's launch is put to once more: its step, and
    its opening with the entries the others' claims naming the file's options cite.

    An analyst whose opening holds now (``own_question.launch_opening``), with
    a claim or a written answer in force, beside at least one such claim of an agent whose
    answer was not in the state it was briefed from. ``{}`` where none.
    """
    from malspark.agents.own_question import claims_naming, launch_opening
    from malspark.pipeline.triage_pack import pack_entries

    if any(
        r.state in (ACCEPTED, JOINED) for r in getattr(container, "detonation_requests", None) or ()
    ):
        return {}
    cache = getattr(container, "_agent_cache", None)
    answers = (state or {}).get("isr_reports") or {}
    out: dict[str, tuple[str, Any]] = {}
    rows = (state or {}).get("evidence_ledger") or []
    held = {str(row.get("id") or "") for row in rows if isinstance(row, dict)}
    pack: Any = None
    for step in steps_of(container):
        for name in step.agents if step.kind == "analysis" else ():
            agent = cache.get(name) if isinstance(cache, dict) else None
            mine = answers.get(name)
            if not (getattr(mine, "claims", None) or getattr(mine, "unparsed_answer", None)):
                continue
            if not callable(getattr(agent, "ask_after_the_others", None)):
                continue
            briefed = (getattr(agent, "run_state_source", None) or {}).get("isr_reports") or {}
            later = [other for other in answers if other != name and other not in briefed]
            if not later:
                continue
            if pack is None:
                pack = pack_entries(rows)
            opening = launch_opening(
                container, name, getattr(agent, "tools", None) or (), pack, state
            )
            claimed = claims_naming(answers, later, opening.texts, held) if opening else ()
            if opening and claimed:
                out[name] = (step.name, dataclasses.replace(opening, claimed=claimed))
    return out


async def _put_again(
    container: Any, state: Any, name: str, step: str, opening: Any
) -> tuple[str, list[dict[str, Any]]]:
    """Brief ``name`` and ask it once more: why it was not asked, and the turn's ledger rows."""
    from malspark.agents.own_question import INPUT_ABSENT
    from malspark.pipeline.nodes import _revision_input, brief_agent

    got = await asyncio.to_thread(_revision_input, state, container, name)
    if got.absent:
        return INPUT_ABSENT.format(why=got.absent), []
    agent = container.get_agent(name)
    brief_agent(agent, state, container)
    token = _CURRENT_STEP.set(step)
    try:
        await asyncio.to_thread(
            agent.ask_after_the_others, state["isr_reports"][name], got.text, opening
        )
    finally:
        _CURRENT_STEP.reset(token)
    return "", [entry.model_dump(mode="json") for entry in agent.drain_evidence_entries()]


async def ask_again(container: Any, state: Any) -> dict[str, Any]:
    """The question about the job's launch put once more, as an update of the state.

    Each analyst of :func:`_to_ask_again` is briefed with the state as it
    stands and asked over its answer in force
    (``BaseAnalyst.ask_after_the_others``), which stays as it is; the ledger
    entries, the spend and the record of the turn are returned. A request is
    filed as of the analyst's own step, so this entry carries it out. Once one
    is accepted no other analyst is asked. An analyst that was not asked, for
    whatever reason, has a row that says why (``own_question.not_put_again``);
    a failure leaves the run otherwise as it was.
    """
    from malspark.agents.own_question import OWN_QUESTION_RECORD, REQUEST_MADE, not_put_again
    from malspark.pipeline.events import describe_exception
    from malspark.pipeline.nodes import _budget_update

    update: dict[str, Any] = {}
    for name, (step, opening) in _to_ask_again(container, state).items():
        agent = container._agent_cache[name]
        ledger: list[dict[str, Any]] = []
        if _pending(container):
            why = REQUEST_MADE
        else:
            try:
                why, ledger = await _put_again(container, state, name, step, opening)
            except Exception as exc:  # noqa: BLE001 — a question that failed costs no answer
                why = describe_exception(exc)
                logger.warning("%s was not asked again (%s).", name, type(exc).__name__)
        own = _merge({"evidence_ledger": ledger} if ledger else {}, _budget_update(agent, name))
        rows = (own.get("budget_records") or {}).get(name) or []
        if why and not any(OWN_QUESTION_RECORD in row for row in rows):
            row = not_put_again(container, agent, name, opening, why)
            own = _merge(own, {"budget_records": {name: [row]}})
        update = _merge(update, own)
    return update


def _asker_words(asker: dict[str, Any]) -> str:
    """One asker as a further turn is told it: the agent, and the entries it cited."""
    cited = ", ".join(asker.get("cited_entries") or [])
    return f"{asker.get('agent') or 'an agent'}" + (f" citing {cited}" if cited else "")


def _directive(records: list[DetonationRecord]) -> str:
    """What a further turn is asked: the new detonations, each with who asked and why.

    How each was launched is worded as the run-state line words it: "launched
    with" only where the run records the launch as honoured
    (``detonation_requests.launch_words``); otherwise the text asked for and
    that it was submitted without it (``detonation_requests.asked_launch_words``).
    The heading reads the same records.
    """
    from malspark.providers.detonation_requests import (
        asked_launch_words,
        launch_honoured,
        launch_words,
    )

    lines = []
    for record in records:
        askers = ", ".join(_asker_words(a) for a in record.requested_by)
        reads = bool(getattr(record, "reported", False))
        if launch_honoured(record) or not getattr(record, "arguments", ""):
            launched = launch_words(record, reads=reads)
        else:
            # A further turn is given over detonations made, so each was submitted.
            launched = asked_launch_words(record, reads=reads)
        lines.append(f"- detonation {record.name}: {launched}, asked for by {askers or 'an agent'}")
    honoured = all(launch_honoured(record) for record in records)
    return (
        "Further detonations of the sample were made after your turn, "
        + ("with" if honoured else "asked for with")
        + " launch arguments an agent found:\n"
        + "\n".join(lines)
        + "\nRead them with the sandbox tools' detonation argument (the item ids of a "
        "later detonation are qualified by it, d2/proc:<pid>), and revise your answer "
        "with what they show. Say under which detonation each observation was made. "
        "Your answer keeps every claim you do not write again, as it is. A claim's number is "
        "its place among the claims of your original report, counted from 1: write a claim that "
        "changes under its own number (CLAIM <n>:) and a new one under a number after the last, "
        "and take out a claim the detonations refute with a line "
        "WITHDRAW CLAIM <n>: <reason>."
    )


# What marks a validation row a further turn made (:func:`mark_further_turn`).
FURTHER_TURN_KEY = "further_turn"
# What replaced an answer a further turn replaced, as the run record names it.
FURTHER_TURN_REPLACED = "further turn"


def mark_further_turn(update: dict[str, Any]) -> dict[str, Any]:
    """A further turn's validation update with each of its rows marked as the further turn's.

    The turn revises the analyst's first answer before the debate's first
    round, as round 0 does; each row it records (a finding, an answer no
    claim could be read from, a retry's dropped claim) carries
    ``further_turn: "true"`` (rows hold text), so a row keyed by round is never taken for one of the
    first answer's.
    """
    for row in update.get("validation_unparsed_answers") or ():
        if isinstance(row, dict):
            row[FURTHER_TURN_KEY] = "true"
    for rows in (update.get("validation_findings") or {}).values():
        for row in rows or ():
            if isinstance(row, dict):
                row[FURTHER_TURN_KEY] = "true"
    return update


def _merge(left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    """Two updates of the state as one, each key by its channel's own reducer."""
    from malspark.pipeline.state import AnalysisState

    hints = typing.get_type_hints(AnalysisState, include_extras=True)
    out = dict(left)
    for key, value in right.items():
        reducer = None
        hint = hints.get(key)
        if hint is not None and typing.get_origin(hint) is typing.Annotated:
            reducer = next((m for m in hint.__metadata__ if callable(m)), None)
        if reducer is not None and key in out:
            out[key] = reducer(out[key], value)
        else:
            out[key] = value
    return out


# What opens each sentence a further turn's merge records, so it is not taken
# for one of a debate round.
_AFTER_A_DETONATION = "After a further detonation: "


def merged_further_answer(name: str, in_force: Any, isr: Any, text: str) -> dict[str, Any]:
    """The state update of a further turn that decided something, merged into the answer in force.

    The turn is merged as a debate revision is (``revision_merge``): a claim
    it writes again replaces its predecessor, one it withdraws goes with its
    reason, and every other claim in force stays, marked as carried. No line
    of a mediation contests a claim here, so none is withdrawn by rule. The
    report in force is the turn's own text, or, where claims are carried, the
    claims that stand with what the turn wrote besides its own. A turn no
    claim could be read in leaves the answer in force but for what it
    withdraws. The same
    records are left as for a debate revision: the merge's sentences, each
    claim with the values the answer no longer states, and the row of a
    replaced answer whose claims were not all read.
    """
    from malspark.agents.base_agent import answer_in_force_text
    from malspark.pipeline.claim_drops import dropped_values, dropped_values_sentence
    from malspark.pipeline.nodes import revision_replacement_sentence
    from malspark.pipeline.revision_merge import (
        claims_left_unread_of,
        merge_revision,
        with_numbering_key,
    )
    from malspark.pipeline.validation import claims_unread_replaced_row

    report = str(getattr(isr, "report_in_force", "") or "") or text
    merge = merge_revision(in_force, isr, text, 0, claims_unread=claims_left_unread_of(isr))
    if merge.merged is not None:
        replaced = ""
        isr = merge.merged
        report = with_numbering_key(answer_in_force_text(text, ("", ()), isr), merge)
    else:
        replaced = revision_replacement_sentence(name, 0, in_force, isr)
    out: dict[str, Any] = {"revised_reports": {name: report}, "isr_reports": {name: isr}}
    said = [
        f"{_AFTER_A_DETONATION}{sentence}"
        for sentence in (replaced, *merge.sentences(name, 0))
        if sentence
    ]
    for sentence in said:
        logger.warning("%s", sentence)
    if said:
        out["revision_replacements"] = said
    rows = [
        {
            "agent": name,
            "round": 0,
            "claim": dropped.claim,
            "missing": list(dropped.missing),
            FURTHER_TURN_KEY: "true",
            "sentence": f"{_AFTER_A_DETONATION}{dropped_values_sentence(name, 0, dropped)}",
        }
        for dropped in dropped_values(in_force, isr, report)
    ]
    if rows:
        out["dropped_claims"] = rows
    unread = claims_unread_replaced_row(name, in_force, isr, FURTHER_TURN_REPLACED)
    if unread is not None:
        out["validation_unparsed_answers"] = [unread]
    return out


def _merged_outcome(name: str, in_force: Any, isr: Any, merged: dict[str, Any]) -> str:
    """What a further turn merged into the answer in force came to, for the run record."""
    from malspark.pipeline.validation import count_claim_blocks

    before = list(getattr(in_force, "claims", None) or [])
    if not before or list(getattr(isr, "claims", None) or []):
        return "revised"
    after = list(getattr(merged["isr_reports"][name], "claims", None) or [])
    gone = count_claim_blocks(before) - count_claim_blocks(after)
    stands = "no claim could be read in its answer; the answer in force stands"
    return f"{stands} but for {gone} claim(s) it withdrew" if gone else stands


async def further_turns(container: Any, state: Any, step: str) -> dict[str, Any]:
    """One further turn for each analyst owed one, as an update of the state; ``{}`` for none.

    The analyst revises its answer in force with the new detonations named
    (``BaseAnalyst.safe_revise_isr``, on the input its first turn read). An
    answer that decided something is merged into the one in force
    (:func:`merged_further_answer`); one that decided nothing leaves it
    standing. The ledger entries, spend and validation rows the turn made are
    carried as a revision round carries them, and so are the records of what
    the merge changed.
    Each turn is recorded on ``container.further_turns``.
    """
    from malspark.pipeline.nodes import (
        _budget_update,
        _merge_validation_update,
        _nudge_mode,
        _revision_input,
        _validation_update,
        brief_agent,
        revision_decided_nothing,
    )

    owed = _readers_owed(container, state)
    if not owed:
        return {}
    update: dict[str, Any] = {}
    reports = {
        **((state or {}).get("reports") or {}),
        **((state or {}).get("revised_reports") or {}),
    }
    for agent_name, records in owed.items():
        names = [r.name for r in records]
        emit(
            container.event_sink,
            FURTHER_TURN_STARTED,
            {"agent": agent_name, "detonations": names, "step": step},
        )
        began, started_at = time.monotonic(), time.time()
        outcome = "revised"
        try:
            got = await asyncio.to_thread(_revision_input, state, container, agent_name)
            if got.absent:
                outcome = f"not given: {got.absent}"
            else:
                agent = container.get_agent(agent_name)
                brief_agent(agent, state, container)
                # A further turn, not a negotiation round: the revision tells
                # the model so (``base_agent.further_turn_messages``).
                text, isr = await asyncio.to_thread(
                    functools.partial(agent.safe_revise_isr, further_turn=True),
                    got.text,
                    str(reports.get(agent_name, "") or ""),
                    {},
                    _directive(records),
                    0,
                )
                own: dict[str, Any] = {}
                ledger = [entry.model_dump(mode="json") for entry in agent.drain_evidence_entries()]
                if ledger:
                    own["evidence_ledger"] = ledger
                budget = _budget_update(agent, agent_name)
                if budget:
                    own.update(budget)
                validation: dict[str, Any] = {}
                _merge_validation_update(validation, _validation_update(agent, agent_name))
                own.update(mark_further_turn(validation))
                mode = _nudge_mode(agent)
                if mode:
                    own["nudge_retry_modes"] = {agent_name: mode}
                if not str(text or "").strip():
                    outcome = "no answer was written; the answer in force stands"
                elif revision_decided_nothing(isr):
                    outcome = "it decided nothing; the answer in force stands"
                else:
                    in_force = ((state or {}).get("isr_reports") or {}).get(agent_name)
                    merged = merged_further_answer(agent_name, in_force, isr, text)
                    outcome = _merged_outcome(agent_name, in_force, isr, merged)
                    own = _merge(own, merged)
                update = _merge(update, own)
        except Exception as exc:  # noqa: BLE001 — a failed turn leaves the answer in force
            logger.error("Further turn of %s failed: %s", agent_name, type(exc).__name__)
            outcome = f"it failed: {type(exc).__name__}; the answer in force stands"
        container.detonations_seen.setdefault(agent_name, set()).update(names)
        duration_ms = int((time.monotonic() - began) * 1000)
        container.further_turns.append(
            {
                "agent": agent_name,
                "detonations": names,
                "step": step,
                "outcome": outcome,
                "started_at": started_at,
                "ended_at": time.time(),
                "duration_ms": duration_ms,
            }
        )
        emit(
            container.event_sink,
            FURTHER_TURN_FINISHED,
            {
                "agent": agent_name,
                "detonations": names,
                "step": step,
                "outcome": outcome,
                "duration_ms": duration_ms,
            },
        )
    return update


# ---------------------------------------------------------------------------
# The entry of a step
# ---------------------------------------------------------------------------


def _note_seen(container: Any, agents: tuple[str, ...]) -> None:
    """The detonations with a report each agent's turn starting now can read."""
    held = {r.name for r in getattr(container, "detonations", None) or () if r.reported}
    for agent in agents:
        container.detonations_seen[agent] = set(held)


def _blocking(coroutine_of: Any) -> Any:
    """Run ``coroutine_of()`` to its end from synchronous code, in this thread's context.

    In a thread with no running loop it runs here; beside a running loop it
    runs on a thread of its own, the context copied, and this thread waits.
    """
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coroutine_of())
    context = contextvars.copy_context()
    result: list[Any] = []
    error: list[BaseException] = []

    def _run() -> None:
        try:
            result.append(context.run(asyncio.run, coroutine_of()))
        except BaseException as exc:  # noqa: BLE001 — handed back to the caller
            error.append(exc)

    worker = threading.Thread(target=_run, name="malspark-detonation")
    worker.start()
    worker.join()
    if error:
        raise error[0]
    return result[0] if result else None


def on_entry(
    container: Any,
    name: str,
    fn: Any,
    *,
    analysis_agents: tuple[str, ...] = (),
    reading_agents: tuple[str, ...] = (),
    first_negotiation: bool = False,
) -> Any:
    """``fn``, entered through the detonation steps that belong before it.

    On every entry: the step is held for the code it runs (:func:`current_step`)
    and noted on the container. Where the step has an agent reading the
    sandbox (``reading_agents``), or is a first negotiation still to give the
    further turns, and a request is pending or in flight, the pending
    detonations are carried out, or waited for, first (:func:`carry_out`).
    An analysis step notes what its agents can read. On the debate's first
    negotiation entry, after that, the further turns run (:func:`further_turns`)
    and the step's own work reads the state they updated; their update is
    returned with the step's. With nothing pending and no turn owed, ``fn``
    is called with the state it was given, as it always was.
    """

    def _wanted() -> bool:
        if not (_pending(container) or in_flight(container)):
            return False
        if any(reads_the_sandbox(container, agent) for agent in reading_agents):
            return True
        # A first negotiation still to give the further turns carries one out
        # for them, whether or not its mediator reads the sandbox.
        return first_negotiation and turns_ahead(container) and _analysts_read(container)

    async def _before(state: Any) -> tuple[dict[str, Any], dict[str, Any]]:
        """What the step returns beside its own update, and what it only reads."""
        entries: list[dict[str, Any]] = []
        waited: list[DetonationRecord] = []
        asked: dict[str, Any] = {}
        if first_negotiation and turns_ahead(container):
            asked = await ask_again(container, state)
            state = _merge(dict(state or {}), asked) if asked else state
        if _wanted():
            await carry_out(container, state, name, entries, waited)
        # The platform's reads of each detonation that came back go out with
        # the step's update, and the step's own work (and a further turn)
        # reads the state holding them. A detonation another step carried
        # out is read here and returned by that step alone.
        extra: dict[str, Any] = {"evidence_ledger": entries} if entries else {}
        rows = [row for record in waited for row in record.platform_rows]
        seen: dict[str, Any] = {"evidence_ledger": rows} if rows else {}
        if first_negotiation and not getattr(container, "_further_turns_given", False):
            container._further_turns_given = True
            read = _merge(_merge(dict(state or {}), seen), extra)
            extra = _merge(extra, await further_turns(container, read, name))
        return (_merge(asked, extra) if asked else extra), seen

    def _asks(state: Any) -> bool:
        if not first_negotiation or not turns_ahead(container):
            return False
        try:
            return bool(_to_ask_again(container, state))
        except Exception as exc:  # noqa: BLE001 — a question that cannot be read is not asked
            logger.warning("Whom to ask again could not be read (%s).", type(exc).__name__)
            return False

    def _owed(state: Any) -> bool:
        return (
            first_negotiation
            and not getattr(container, "_further_turns_given", False)
            and bool(_readers_owed(container, state))
        )

    def _read(state: Any, extra: dict[str, Any], seen: dict[str, Any]) -> Any:
        return _merge(_merge(dict(state), seen), extra) if (extra or seen) else state

    if asyncio.iscoroutinefunction(fn):

        @functools.wraps(fn)
        async def async_entry(state: Any, *args: Any, **kwargs: Any) -> Any:
            container.current_step = name
            token = _CURRENT_STEP.set(name)
            try:
                return await _async_entry(state, *args, **kwargs)
            finally:
                _CURRENT_STEP.reset(token)

        async def _async_entry(state: Any, *args: Any, **kwargs: Any) -> Any:
            if not (_wanted() or _owed(state) or _asks(state)):
                _note_seen(container, analysis_agents)
                return await fn(state, *args, **kwargs)
            extra, seen = await _before(state)
            _note_seen(container, analysis_agents)
            out = await fn(_read(state, extra, seen), *args, **kwargs)
            if not extra:
                return out
            return _merge(extra, out if isinstance(out, dict) else {})

        return async_entry

    @functools.wraps(fn)
    def sync_entry(state: Any, *args: Any, **kwargs: Any) -> Any:
        container.current_step = name
        token = _CURRENT_STEP.set(name)
        try:
            return _sync_entry(state, *args, **kwargs)
        finally:
            _CURRENT_STEP.reset(token)

    def _sync_entry(state: Any, *args: Any, **kwargs: Any) -> Any:
        if not (_wanted() or _owed(state) or _asks(state)):
            _note_seen(container, analysis_agents)
            return fn(state, *args, **kwargs)
        extra, seen = _blocking(lambda: _before(state))
        _note_seen(container, analysis_agents)
        out = fn(_read(state, extra, seen), *args, **kwargs)
        if not extra:
            return out
        return _merge(extra, out if isinstance(out, dict) else {})

    return sync_entry


# ---------------------------------------------------------------------------
# The run's limitations
# ---------------------------------------------------------------------------


# How each sentence of :func:`further_detonation_reasons` opens.
_FURTHER_REASON_RE = re.compile(r"further detonation (?:\S+ )?asked for by ")


def is_further_detonation_reason(reason: Any) -> bool:
    """Whether ``reason`` is one :func:`further_detonation_reasons` writes."""
    return _FURTHER_REASON_RE.match(str(reason or "")) is not None


def further_detonation_reasons(container: Any) -> list[str]:
    """Each further detonation an agent asked for that was not carried out, or returned nothing.

    A request refused because no later step could read it, because the
    ceiling was reached, or because the job's sandbox could not detonate with
    it; an accepted one still pending when the verdict began; a detonation
    that returned no report, with why. A request the agent wrote wrongly (no
    reason, no cited entries, not one command line) or that names a
    detonation already made is its own answer, not a limitation. They are the
    run's limitations, never a reason to call the verdict tentative: the
    job's own detonation is what the run was asked for.
    """
    from malspark.providers.detonation_requests import REFUSED

    out: list[str] = []
    for request in getattr(container, "detonation_requests", None) or ():
        who = f"{request.agent or 'an agent'} ({request.name})"
        answer = str(request.answer or "")
        if request.state == REFUSED and (
            answer.startswith("it cannot be run at this point")
            or answer.startswith("the job's ceiling")
            or answer.startswith("no further detonation can be made")
        ):
            out.append(f"further detonation asked for by {who} was not carried out: {answer}")
    made = {r.name: r for r in getattr(container, "detonations", None) or () if r.ordinal > 1}
    for name, _requests in _pending(container):
        askers = ", ".join(dict.fromkeys(r.agent for r in _requests if r.agent)) or "an agent"
        out.append(
            f"further detonation {name} asked for by {askers} was accepted and not carried out "
            "before the verdict"
        )
    for record in made.values():
        if record.reported:
            continue
        askers = ", ".join(
            dict.fromkeys(str(a.get("agent") or "") for a in record.requested_by if a.get("agent"))
        )
        out.append(
            f"further detonation {record.name} asked for by {askers or 'an agent'} returned "
            "no sandbox report" + (f": {record.failure}" if record.failure else "")
        )
    return list(dict.fromkeys(out))


def reset_detonation_state(container: Any) -> None:
    """Every per-job record of the further detonations on ``container``, back to a job's start.

    The detonations and requests themselves are set by the job's first
    detonation (``MalsparkApp._submit_the_sample``); with them go the further
    turns given and owed, what each agent's turn read, the step noted, and
    the detonations in flight.
    """
    container.further_turns = []
    container.detonations_seen = {}
    container.current_step = ""
    container._further_turns_given = False
    container._detonations_in_flight = {}


def later_sections(container: Any) -> dict[str, Any]:
    """Each later detonation's report read into sections, by its name: what a cited ``d2/…`` reads.

    A detonation that returned no report has none. ``{}`` for a job with only its own.
    """
    from malspark.analysis.sandbox_sections import Sections

    return {
        record.name: Sections(record.report, record.normalised_by, record.name)
        for record in getattr(container, "detonations", None) or ()
        if record.ordinal > 1 and record.reported
    }


def revised_after(container: Any) -> dict[str, frozenset[str]]:
    """Each further detonation the debate carried out, with the agents given a turn to read it.

    A turn given for the detonation, or an analyst's own turn that began after
    it (a second analysis step). Any other analyst's own turn was over by
    then, so its answer in force that no later round wrote again is older. One
    carried out on entry of an analysis step is left out: which claims
    were written before it is not known here.
    """
    debate = {step.name for step in steps_of(container) if step.negotiation}
    turns = getattr(container, "further_turns", None) or ()
    seen = getattr(container, "detonations_seen", None) or {}
    return {
        record.name: frozenset(
            [str(t.get("agent")) for t in turns if record.name in t.get("detonations", ())]
            + [agent for agent, names in seen.items() if record.name in names]
        )
        for record in getattr(container, "detonations", None) or ()
        if record.ordinal > 1 and record.reported and record.step in debate
    }


def recorded_detonations(container: Any, state: Any = None) -> dict[str, Any]:
    """What the run summary records of the job's further detonations; ``{}`` where none was asked.

    Every detonation (the job's own first, then each further one with who
    asked, at which step, citing what, and its start, end and duration),
    every request with its answer, and every further turn. A job in which no
    agent asked records nothing here, so its summary is the one it was. Each
    request's ledger entry is located in ``state``'s ledger, where given,
    whatever the tool answered it (accepted, joined, refused or too late).
    """
    requests = list(getattr(container, "detonation_requests", None) or ())
    if not requests:
        return {}
    _fill_entry_ids(requests, state)
    for record in getattr(container, "detonations", None) or ():
        for asker in record.requested_by:
            found = next((r for r in requests if r.name == asker.get("request")), None)
            if found is not None and found.entry_id and not asker.get("entry_id"):
                asker["entry_id"] = found.entry_id
    return {
        "detonations": [r.public() for r in getattr(container, "detonations", None) or ()],
        "detonation_requests": [r.public() for r in requests],
        "further_turns": [dict(t) for t in getattr(container, "further_turns", None) or ()],
    }
