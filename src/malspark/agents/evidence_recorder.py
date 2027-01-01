"""Write down every tool call an agent makes, and show the model its id.

The ReAct loop runs inside LangGraph's executor, so there is no seam between
"the model asked for a tool" and "the tool answered" that the agent itself can
stand in. Wrapping each tool is that seam: the wrapper starts a clock, calls
the tool it wrapped, and hands back the answer with the ledger id of the entry
it just wrote stamped on the front.

The stamp is the point. Without it a model can describe what a tool said but
cannot cite it, and the report is back to trusting prose. With it the model
sees ``[ev_0007]`` above the section table and can write ``evidence_ids:
["ev_0007"]`` next to the finding it drew from it, which is what makes a
report section checkable against the call that produced it.

Rebuilding the tool rather than mutating it, and never letting a wrapper cost
a tool call, follow ``agents.tool_pinning`` — the two wrappers compose, path
guard inside, recorder outside.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import math
import re
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from malspark.agents.answer_blocks import beside_left_out, beside_shown
from malspark.agents.mcp_client import structured_content_of
from malspark.agents.null_arguments import (
    NO_NULLS,
    CallNulls,
    as_written,
    current_call_nulls,
    current_call_repairs,
    not_sent_notice,
    noting_class,
    nulls_of_call,
    repaired_notice,
    rules_of,
    take_call_nulls,
)
from malspark.agents.run_evidence_corpus import beside_key
from malspark.agents.tool_fence import fenced
from malspark.core.exceptions import SampleNotOpened
from malspark.core.logger import logger
from malspark.core.undeclared_tools import entry_decompiles
from malspark.llm.context_window import NOTHING_BESIDE, Beside, CallAnswer, answering_for
from malspark.llm.stream_watch import watching
from malspark.pipeline.events import (
    EventSink,
    emit_tool_call_finished,
    emit_tool_call_started,
    remember_resolved_names,
    summarize_args,
    summarize_result,
)
from malspark.pipeline.validation import listed_function
from malspark.schemas.evidence import (
    EvidenceCounter,
    JobAnswers,
    LedgerEntry,
    ServerChanges,
    build_entry,
    holds_its_answer,
    not_shown_record,
    read_text,
    step_not_run,
)

if TYPE_CHECKING:
    from langchain_core.tools import BaseTool

    from malspark.agents.failed_call_notes import OfferedTool
    from malspark.agents.image_range import ImageRange
    from malspark.agents.listing_notes import ListingNotes, OfferedArguments


def _platforms_own_resolution(entry: Any) -> bool:
    """Whether ``entry`` is an API hash resolution the platform's own resolver answered.

    By its declared kind, from a source that declares ``platform_owned``. An
    entry with no stored facts (the legacy reading) recorded no source, so its
    source is the one the server it was made to names: the triage pack's for
    an entry the pack recorded (``triage_pack.PIPELINE``), else the tool
    server of that key; never a server's name compared to a list.
    """
    from malspark.core.declared_reading import declarations, kind_of, read_by_name
    from malspark.core.tool_declarations import PACK, SourceRef, ToolDeclarations

    if kind_of(entry) != "api_hash_resolution":
        return False
    if read_by_name(entry):
        from malspark.pipeline.triage_pack import PIPELINE

        server = str(getattr(entry, "server", "") or "")
        if not server:
            return False
        ref: SourceRef | None = PACK if server == PIPELINE else SourceRef("mcp", server)
    else:
        ref = ToolDeclarations.source_of(entry)
    held = declarations().source(ref) if ref is not None else None
    return bool(held is not None and held.platform_owned)


# The closers a repair may append, and nothing else. A repair that deleted a
# character, changed one or inserted one anywhere but the end would be this
# code deciding what the model meant.
_CLOSERS = {"{": "}", "[": "]"}
# A JSON number the text ends on, nothing after it, not even a line break
# (``\Z``, never ``$``): a run of its characters not following a letter
# (``true`` and ``false`` end on ``e``).
_OPEN_NUMBER = re.compile(r"[0-9+\-.eE]+\Z")


def platform_refusal(exc: BaseException) -> bool:
    """Whether ``exc`` is a refusal the platform composed, in words of its own.

    An ask the delegation layer would not make (``DelegationRefused``), an
    attached report the platform will not read (``AttachedReportRefused``)
    and a call stopped at the job's spend ceiling (``SpendCeilingStop``) are
    sentences the platform wrote from its own state; every other failure a
    tool call raises carries a third party's message.
    """
    from malspark.agents.delegation import DelegationRefused
    from malspark.core.spend import SpendCeilingStop
    from malspark.providers.errors import AttachedReportRefused

    return isinstance(exc, DelegationRefused | AttachedReportRefused | SpendCeilingStop)


def repair_arguments(text: str) -> dict[str, Any] | None:
    """One truncated tool call's arguments, closed off, or ``None``.

    A local model that runs out of generation mid-call emits arguments that
    stop in the middle: an unterminated string, an array with no ``]``, an
    object with no ``}``. langchain marks the call invalid, no tool runs and
    nothing answers it, so the loop ends on a turn that cost a step and
    produced nothing.

    The repair closes brackets and nothing else. Read the text once, tracking
    whether the cursor is inside a string and which brackets are open, and
    append the closers that are missing. Nothing is removed, nothing is
    substituted and nothing is inserted anywhere but the end.

    A number at the very end (nothing after it, not even whitespace) and a
    list left open are not repaired either: a number may have been cut short (``4198`` of ``4198400``) and a list may
    have had more items, and closing either hands the tool a value the model
    did not write.

    A value cut in the middle of a string is *not* repaired, and that is the
    rule this exists under: closing the quote would hand the tool an argument
    the model never finished writing — ``{"path": "/tmp/dropper.ex`` becomes a
    path that exists nowhere, and a ``strings`` pattern cut mid-token becomes
    a different search. The call is refused with the message it was already
    refused with, which is the honest answer to a call whose meaning is
    genuinely unknown. A trailing comma, a key with no value and a missing
    colon are refused the same way.
    """
    raw = str(text or "")
    if not raw.strip():
        return None
    stack: list[str] = []
    in_string = False
    escaped = False
    for char in raw:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char in _CLOSERS:
            stack.append(char)
        elif char in _CLOSERS.values() and stack and _CLOSERS[stack[-1]] == char:
            stack.pop()
    if in_string:
        # The model was still writing a value. Whatever it meant to type next
        # is not something this may guess.
        return None
    if "[" in stack:
        # A list left open was cut somewhere in its items: closing it would
        # hand the tool the items written so far as if they were all of them.
        return None
    cut_number = _OPEN_NUMBER.search(raw)
    if cut_number is not None and not raw[: cut_number.start()][-1:].isalpha():
        # A number at the very end may be one cut short: ``4198`` of
        # ``4198400`` closes into a valid call at the wrong address. One the
        # model followed with whitespace or a line break, it ended.
        return None
    tail = "".join(_CLOSERS[open_] for open_ in reversed(stack))
    if not tail:
        # Nothing was left open, so whatever is wrong with this call is not
        # something appending can fix.
        return None
    try:
        parsed = json.loads(raw + tail)
    except (ValueError, TypeError):
        return None
    return parsed if isinstance(parsed, dict) else None


class ArgumentRepairs:
    """The repairs made for one loop, so the ledger can say a call was one.

    The repair happens where the model's turn is read and the call happens a
    node later, with the arguments langchain filled the defaults into, so the
    two cannot be matched on the arguments as sent. They are matched on the
    arguments the repair produced being what the call carries: every key the
    repair wrote, with the value it wrote, present in the call.
    """

    def __init__(self) -> None:
        self._pending: list[tuple[str, dict[str, Any], str]] = []

    def note(self, tool: str, args: dict[str, Any], raw: str) -> None:
        self._pending.append((str(tool), dict(args), str(raw)))

    def take(self, tool: str, kwargs: dict[str, Any]) -> str | None:
        """The original text of the repaired call ``kwargs`` came from, once."""
        for index, (name, args, raw) in enumerate(self._pending):
            if name != tool:
                continue
            if all(key in kwargs and kwargs[key] == value for key, value in args.items()):
                self._pending.pop(index)
                return raw
        return None


def repair_invalid_tool_calls(message: Any, repairs: ArgumentRepairs) -> Any | None:
    """``message`` with its repairable calls made, or ``None`` when none were.

    The one seam between the model's turn and the tool node: langgraph runs
    the tools named by ``tool_calls`` and ignores ``invalid_tool_calls``
    entirely, so a call whose arguments never parsed is not refused anywhere —
    it simply never happens, and the loop ends holding a turn it paid for. A
    call this could close off is moved across; one it could not is left where
    it was, and the final-answer nudge drops it as it always has.
    """
    invalid = list(getattr(message, "invalid_tool_calls", None) or [])
    if not invalid:
        return None
    calls = list(getattr(message, "tool_calls", None) or [])
    still_invalid: list[Any] = []
    repaired_any = False
    for call in invalid:
        name = str(call.get("name") or "")
        args = repair_arguments(call.get("args")) if name else None
        if args is None:
            still_invalid.append(call)
            continue
        repairs.note(name, args, str(call.get("args") or ""))
        calls.append({"name": name, "args": args, "id": call.get("id"), "type": "tool_call"})
        repaired_any = True
        logger.warning(
            "tool call arguments for '%s' were truncated and were closed off to be read.", name
        )
    if not repaired_any:
        return None
    return message.model_copy(update={"tool_calls": calls, "invalid_tool_calls": still_invalid})


def result_text(value: Any) -> str:
    """A tool's return value as the text both the model and the ledger see.

    JSON rather than ``repr`` for a dict or a list: the in-process tools all
    return JSON-shaped data, and a Python repr of it is neither what the
    ledger can parse back into ``structured`` nor what a model reads best.
    """
    if isinstance(value, str):
        return value
    if isinstance(value, dict | list):
        from malspark.core.safe_json import dumps

        try:
            # Depth-safe: a value nested past the guard is written with a
            # marked placeholder there, never a raise (``core.safe_json``).
            return dumps(value, default=str)
        except (TypeError, ValueError):
            return str(value)
    return str(value)


# What a call that never answered is filed with: the loop that made it was
# ended (its time, a cancelled job) while the tool was still at work.
STOPPED_CALL_TEXT = (
    "The call was stopped before it answered: the loop that made it ended first. "
    "Nothing it returned was kept."
)


class EvidenceRecorder:
    """One agent's tool calls for one loop, in the order they happened.

    The same object is also the live feed of those calls. A ledger entry is
    written the moment a call answers, which is exactly when the console wants
    to draw the result, so the event goes out from here rather than from a
    second place that would have to be kept in step with it: one entry, one
    ``tool_call_finished``, always carrying the id the entry was filed under.
    The pack (``pipeline.triage_pack``) writes its steps through this same
    method and is fed out live for free.
    """

    def __init__(
        self,
        agent: str,
        *,
        counter: EvidenceCounter | None = None,
        stage: str = "analysis",
        sink: EventSink | None = None,
        corpus: Any = None,
        model: str = "",
        agent_role: str | None = None,
        agent_tab: str | None = None,
        spill: Any = None,
    ) -> None:
        self.agent = agent
        self.agent_tab = agent_tab or None
        # The role the agent's definition declares, written on every entry
        # (``LedgerEntry.agent_role``); ``None`` for the pack and an agent
        # running outside a container.
        self.agent_role = agent_role or None
        # The model whose turn the next calls answer: the agent's first model
        # until a turn says otherwise (``note_turn``). A fallback list stamps
        # every answer with the model that gave it, and the calls a turn asks
        # for are that model's.
        self.default_model = model
        self.model = model
        self.stage = stage
        # A recorder without a counter is an agent running outside a job — a
        # test, a script, the CLI. Its ids are still monotonic, they are just
        # monotonic within this loop rather than within a job.
        self.counter = counter if counter is not None else EvidenceCounter()
        self.entries: list[LedgerEntry] = []
        # Each entry by its id, kept beside the list so following a repeat to
        # its holder is one lookup per hop.
        self._by_id: dict[str, LedgerEntry] = {}
        # The narrowing arguments the tool that made each entry's answer
        # offered, by the entry's id: what a read-again answer's completeness
        # line names for the tool that made it, never looked up by a name.
        self._narrowing: dict[str, tuple[str, ...]] = {}
        # ``None`` outside a job, which makes every emit a no-op, exactly as
        # it does everywhere else in the pipeline.
        self.sink = sink
        # The run's own record of what its tools answered, kept in memory for
        # the length of the job. ``None`` outside a job, as the sink is. It is
        # written here rather than beside the stored entry because the byte
        # budget blanks the entry later, after the model has read it, and a
        # grounding check over what survived is a check over the wrong thing.
        self.corpus = corpus
        # The job's store for the parts of an answer an entry does not keep
        # whole (``schemas.evidence_spill``): given to every entry written
        # here, so a byte budget or a structure eviction that later takes a
        # part keeps it there first. ``None`` outside a job: nothing is kept.
        self.spill = spill
        # The run's ledger outside this loop (``agents.ledger_reads.LedgerReads``,
        # its ``holder`` and ``failed``), where the loop's ``read_evidence``
        # reads it too: a read of an entry another agent filed is filed as a
        # repeat of that entry, so no second citable id exists. ``None`` reads
        # this loop's entries alone.
        self.outside: Any = None
        # The calls that are running, each with what files it as stopped. A
        # call is filed once: by its answer, or by the end of the loop
        # (:meth:`close`), whichever takes it first.
        self._open: dict[int, Callable[[], Any]] = {}
        self._open_lock = threading.Lock()
        self._last_token = 0
        # How many calls were filed as stopped before they answered.
        self.stopped_calls = 0

    def open_call(self, file_as_stopped: Callable[[], Any]) -> int:
        """Note a call that starts running; the token its answer is filed under (:meth:`take_call`)."""
        with self._open_lock:
            self._last_token += 1
            self._open[self._last_token] = file_as_stopped
            return self._last_token

    def take_call(self, token: int, *, stopped: bool = False) -> bool:
        """Whether the call is still to be filed; the caller that is told so files it.

        False once the loop that made it was closed: its entry says it was
        stopped, the loop's entries are the job's already, and an answer that
        arrives after that has no conversation to enter.
        """
        with self._open_lock:
            taken = self._open.pop(token, None) is not None
            if taken and stopped:
                self.stopped_calls += 1
            return taken

    def close(self) -> int:
        """File every call still running as stopped; returns how many there were."""
        with self._open_lock:
            left = [self._open.pop(token) for token in sorted(self._open)]
            self.stopped_calls += len(left)
        for file_as_stopped in left:
            file_as_stopped()
        return len(left)

    def note_turn(self, message: Any) -> None:
        """The model that gave ``message`` asked for the calls that follow it. Never raises."""
        try:
            from malspark.llm.fallback import turn_model

            self.model = turn_model(message, self.default_model)[0]
        except Exception:  # noqa: BLE001 — a label is never worth a lost call
            self.model = self.default_model

    def call_started(
        self, *, tool: str, args: dict[str, Any] | None = None, server: str | None = None
    ) -> None:
        """Announce a call that is about to run. Never raises."""
        nulls = current_call_nulls(self)
        emit_tool_call_started(
            self.sink,
            stage=self.stage,
            agent=self.agent,
            tool=tool,
            server=server,
            args_summary=summarize_args(args),
            nulls_dropped=nulls.dropped,
            nulls_withheld=nulls.withheld,
        )

    def holder_of(self, entry_id: str) -> str:
        """The entry that holds the answer ``entry_id`` names: itself, or its repeat chain's end.

        So no repeat is ever filed as a repeat of a repeat, and no id a model
        is told to cite is one whose entry holds only a note.
        """
        by_id = self._by_id
        wanted, seen = str(entry_id or "").strip(), set()
        while wanted in by_id and by_id[wanted].repeated_of and wanted not in seen:
            seen.add(wanted)
            wanted = str(by_id[wanted].repeated_of)
        return wanted

    def filed(self, entry_id: str) -> bool:
        """Whether this loop filed an entry under this id."""
        return str(entry_id or "").strip() in self._by_id

    def entry_of(self, entry_id: str) -> LedgerEntry | None:
        """The entry this loop filed under this id, or ``None``."""
        return self._by_id.get(str(entry_id or "").strip())

    def cut_of(self, entry_id: str) -> int:
        """The characters the platform left out of the answer this entry holds (``platform_cut``)."""
        from malspark.schemas.answer_completeness import platform_cut

        entry = self._by_id.get(str(entry_id or "").strip())
        return platform_cut(entry) if entry is not None else 0

    def note_narrowing(self, entry_id: str, narrowing: Sequence[str]) -> None:
        """Remember the narrowing arguments the tool that answered this entry offered."""
        self._narrowing[str(entry_id or "").strip()] = tuple(narrowing)

    def narrowing_of(self, entry_id: str) -> tuple[str, ...]:
        """The narrowing arguments of the tool that made this entry's answer, as it offered them."""
        return self._narrowing.get(str(entry_id or "").strip(), ())

    def entry_failed(self, entry_id: str) -> bool:
        """Whether the entry with this id recorded a failure.

        Asked by the repeat guard, which points at an earlier entry and has to
        say what is in it: one live notice sent a model to ``[ev_0017]`` for
        "the result", and ``ev_0017`` was a call that had raised.
        """
        wanted = str(entry_id or "").strip()
        for entry in reversed(self.entries):
            if entry.id == wanted:
                return not entry.ok
        return False

    def record(
        self,
        *,
        tool: str,
        args: dict[str, Any] | None,
        server: str | None,
        output: str,
        ok: bool = True,
        error: str | None = None,
        started_at: float = 0.0,
        duration_ms: int = 0,
        waited_ms: int = 0,
        repeated_of: str | None = None,
        remediation: str | None = None,
        args_repaired: bool = False,
        args_raw: str | None = None,
        not_shown: int | None = None,
        cut: int | None = None,
        guard_answer: bool = False,
        ran: bool = True,
        source: str | None = None,
        declared_name: str | None = None,
        structured_content: dict[str, Any] | None = None,
        whole: str | None = None,
        whole_structure: dict[str, Any] | None = None,
        record_from: Sequence[str] = (),
        hints: Any = None,
        failure_note: Callable[[], str] | None = None,
        beside: Beside = NOTHING_BESIDE,
        entry_structure: dict[str, Any] | None = None,
    ) -> LedgerEntry:
        """Append one entry and return it, so the caller can quote its id.

        ``guard_answer`` files a call a guard answered with no tool run and no
        earlier entry behind the answer: its ``repeated_of`` is its own id
        (``schemas.evidence.is_guard_answer``). ``ran`` false files a call no
        tool ran, which only :meth:`record_repeat`,
        :meth:`record_guard_answer` and the read of an entry again by its id
        do (``schemas.evidence.call_state``).

        ``not_shown`` is the length of an answer the conversation had no room
        for: the entry is recorded as cut (``schemas.evidence.not_shown_record``)
        and ``output``, what the model was handed instead, is what the run's
        corpus remembers. ``cut`` is the characters the tool-output guardrail
        dropped from an answer it cut to fit: the entry keeps what the model
        read and is marked ``truncated`` with ``chars_dropped``. ``source`` is
        where the tool's declaration lives (``mcp:<key>``, ``provider:<id>``,
        ``sandbox``, ``pack``), as the caller knows it; it is never guessed
        later from the tool's name. ``declared_name`` is the name that source
        declares the tool under, given for a tool the request
        offered, the original name where it was renamed: the entry's facts are
        resolved by it, exactly. ``structured_content`` is the structured
        answer the tool's server returned beside its text (MCP
        ``structuredContent``), filed on the entry as returned.

        ``whole`` is the answer as the tool gave it before the guardrail, and
        ``whole_structure`` the structured answer its server returned beside
        it, whether or not it reached this call. Where the job has a store, an
        entry that does not hold them keeps a reference to them whole
        (``schemas.evidence_spill``): the answer when the guardrail cut it or
        the conversation had no room for it, the structure when the entry
        keeps none although it adds something to the text. A repeat keeps
        neither; the entry it names holds the answer. ``record_from`` are the
        texts a reputation lookup's record is read from where the guardrail
        cut its answer (``schemas.evidence.build_entry``). ``hints`` are the MCP
        hints the tool's own server gave it when it was attached, kept on the
        entry's facts record beside the declaration.

        ``failure_note`` is asked, only when the entry is a failure, for a
        sentence the platform adds to its remediation (an address outside the
        loaded image, ``agents.image_range``; another call that could answer,
        ``agents.failed_call_notes``), after the server's own
        remediation, which keeps the headline.

        ``beside`` is what the answer holds beside ``output``, its own text
        (``agents.answer_blocks``), as the model was shown it. The embedded
        text is filed in the entry's ``embedded_text``: the answer's own alone
        says whether the call failed and what it is as a structure. The lines
        naming the blocks no text can show are no part of the entry. The run's
        corpus holds both apart from the answer's own text.

        ``entry_structure`` is the structure kept in place of ``output``'s own
        where the model's copy went without a part of its rows
        (``CallAnswer.entry_structure``).

        A call with a ``null`` the tool boundary dropped or the transport
        withheld (``agents.null_arguments``) names each such field on
        ``args_nulls_dropped`` or ``args_nulls_withheld``; ``args`` are the
        call's arguments as validated, a withheld field never sent and
        recorded as its default. A call that named an argument its tool does
        not take keeps the arguments as the model wrote them on ``args_raw``,
        and so does one an argument of which the platform repaired
        (``agents.null_arguments.Repair``), whose ``args`` are the ones sent.
        """
        if repeated_of:
            repeated_of = self.holder_of(repeated_of)
        nulls = current_call_nulls(self)
        # Only those of this entry's own arguments: a call may file others.
        repairs = [
            r
            for r in current_call_repairs(self)
            if args and args.get(r.argument) in (r.given, r.sent)
        ]
        if repairs:
            args = {**(args or {}), **{r.argument: r.sent for r in repairs}}
            if args_raw is None:
                args_raw = nulls.written or as_written(nulls.given)
        entry_id, seq = self.counter.next_id()
        if guard_answer:
            repeated_of = entry_id
        entry = build_entry(
            entry_id=entry_id,
            seq=seq,
            agent=self.agent,
            tool=tool,
            args=args,
            server=server,
            output=output if not_shown is None else not_shown_record(not_shown),
            ok=ok,
            error=error,
            started_at=started_at,
            duration_ms=duration_ms,
            waited_ms=waited_ms,
            stage=self.stage,
            repeated_of=repeated_of,
            ran=ran,
            remediation=remediation,
            args_repaired=args_repaired or bool(repairs),
            args_raw=args_raw if args_raw is not None else nulls.written,
            args_nulls_dropped=nulls.dropped,
            args_nulls_withheld=nulls.withheld,
            model=self.model or None,
            not_shown=not_shown is not None,
            chars_dropped=int(cut or 0) if not_shown is None else 0,
            source=source,
            declared_name=declared_name,
            structured_content=structured_content,
            agent_role=self.agent_role,
            agent_tab=self.agent_tab,
            hints=hints,
            documents=beside.documents,
            documents_dropped=beside.dropped,
            record_from=record_from,
        )
        if failure_note is not None and not entry.ok and not repeated_of:
            note = failure_note()
            if note:
                entry.remediation = f"{entry.remediation}; {note}" if entry.remediation else note
        if entry_structure is not None and entry.structured is not None:
            entry.structured = entry_structure
        entry._spill = self.spill
        if self.spill is not None and not repeated_of:
            self._keep_whole(
                entry,
                output,
                whole,
                whole_structure,
                beside.whole,
                lost=not_shown is not None or bool(cut or beside.dropped or beside.unnamed),
            )
        self.entries.append(entry)
        self._by_id[entry.id] = entry
        # The function names a hash resolution read are names, and the event
        # and transcript scrub keeps them as written for the rest of the job.
        # Only this platform's own resolver answers them: an API hash
        # resolution (its declared kind) from a source the platform owns (the
        # pack, the analysis server). Another server's tool of that name is not.
        if entry.ok and not repeated_of and _platforms_own_resolution(entry):
            remember_resolved_names(output)
        # ``output``, the text the model was handed, and not ``entry.output``,
        # which the ledger has already trimmed and the byte budget may blank
        # to nothing. What the run saw is what a grounding check must search.
        # A repeat holds the note the guard wrote, not a tool's answer: the
        # answer is the earlier entry's, and the corpus already has it.
        if self.corpus is not None and not repeated_of:
            try:
                self.corpus.remember(entry.id, tool, output)
                if beside.shown():
                    self.corpus.remember(beside_key(entry.id), tool, beside.shown())
            except Exception:  # noqa: BLE001 — a record is never worth a lost call
                pass
        emit_tool_call_finished(
            self.sink,
            stage=self.stage,
            agent=self.agent,
            tool=tool,
            server=server,
            evidence_id=entry.id,
            # The entry's answer, not the caller's. Whether a call succeeded is
            # decided once, in ``build_entry``, which is the only place that
            # reads a *returned* structured error and turns it into a failure —
            # a caller that did not raise hands ``ok=True`` down and always
            # did. Reading the argument here published a green tick beside six
            # failed calls whose ledger rows said they had failed, and a reader
            # of the conversation could not see that anything had gone wrong.
            ok=entry.ok,
            duration_ms=duration_ms,
            # The entry's own output, which the ledger has already trimmed,
            # rather than the text the model reads: what goes to the console
            # is a headline, and the whole result is one ledger lookup away.
            # A failure travels as the remediation the tool offered and not as
            # its error text, which is the half that names hosts and paths.
            summary=summarize_result(
                entry.output, ok=entry.ok, remediation=entry.remediation or ""
            ),
            repeated_of=entry.repeated_of or "",
            not_run=step_not_run(entry),
        )
        return entry

    def _keep_whole(
        self,
        entry: LedgerEntry,
        output: str,
        whole: str | None,
        structure: dict[str, Any] | None,
        beside: str,
        *,
        lost: bool,
    ) -> None:
        """Keep the parts of the answer ``entry`` does not hold whole in the job's store.

        ``whole`` is the answer's own text where the guardrail cut it, and
        ``beside`` all that stood beside it, kept after it.
        """
        from malspark.schemas.evidence import _structured_beside, parse_structured
        from malspark.schemas.evidence_spill import ANSWER, STRUCTURED_CONTENT, spill_into

        text = whole if whole is not None else output
        if lost and (whole is not None or beside):
            spill_into(entry, self.spill, ANSWER, f"{text}\n{beside}" if beside else text)
        if structure and not entry.structured_from_server:
            if _structured_beside(structure, text, parse_structured(text)) is not None:
                spill_into(entry, self.spill, STRUCTURED_CONTENT, structure)

    def record_repeat(
        self,
        *,
        tool: str,
        args: dict[str, Any] | None,
        server: str | None,
        first: str,
        said: str,
        ok: bool = True,
        source: str | None = None,
        declared_name: str | None = None,
    ) -> LedgerEntry:
        """File a call the repeat guard answered without running, as a repeat of ``first``.

        The call was made, so it is written down and announced like any other:
        a chunk whose every call an earlier chunk had already answered left no
        entry and no event at all, and a reader of the ledger could not tell
        nine calls from none. ``repeated_of`` says which entry holds the
        answer, and ``said`` is the note the model was handed in its place;
        the entry states that no tool ran (``ran`` false).
        ``ok`` is false when the earlier entry is a failure. The model is never
        shown this entry's id: the answer it reads carries the earlier one,
        which is the one to cite.
        """
        self.call_started(tool=tool, args=args, server=server)
        return self.record(
            tool=tool,
            args=args,
            server=server,
            output=said,
            ok=ok,
            error=None if ok else said,
            started_at=time.time(),
            duration_ms=0,
            repeated_of=str(first),
            ran=False,
            source=source,
            declared_name=declared_name,
        )

    def record_guard_answer(
        self,
        *,
        tool: str,
        args: dict[str, Any] | None,
        server: str | None,
        said: str,
        source: str | None = None,
        declared_name: str | None = None,
    ) -> LedgerEntry:
        """File a call a guard answered without running any tool, as the guard's answer.

        Filed and announced as a repeat is, so a reader of the ledger sees that
        the model asked and what it was told (``said``, which is empty when not
        even a line fitted). No entry holds an answer to it: its
        ``repeated_of`` is its own id, which every reader of a repeat already
        leaves out of the tool results, the run's grounding corpus, the
        evidence byte budget and the citable texts (a chain that comes round
        to itself holds no answer, ``schemas.evidence.repeat_holders``). It is
        a failure, since nothing answered, and never a tool failure: the model
        is never shown its id. The entry states that no tool ran (``ran``
        false).
        """
        self.call_started(tool=tool, args=args, server=server)
        return self.record(
            tool=tool,
            args=args,
            server=server,
            output=said,
            ok=False,
            error=said or None,
            started_at=time.time(),
            duration_ms=0,
            guard_answer=True,
            ran=False,
            source=source,
            declared_name=declared_name,
        )


# An address written with its ``0x`` prefix, and a bare one: hex digits with
# at least one decimal digit and at least one hex letter among them.
_PREFIXED_ADDRESS = re.compile(r"\s*0[xX]([0-9a-fA-F]{1,16})\s*")
_BARE_ADDRESS = re.compile(r"\s*((?=[0-9a-fA-F]*\d)(?=[0-9]*[a-fA-F])[0-9a-fA-F]{1,16})\s*")
# The words of an argument's name, as ``named_as_address`` splits them.
_NAME_WORDS = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+")


def _address_spelling(name: str, value: Any, *, bare: bool = False) -> Any:
    """``value`` as a repeat is keyed by: an address as ``0x`` and its value, else as written.

    Only for an argument whose name says it takes an address in the binary,
    read from the name alone (``undeclared_tools.named_as_address``). A value
    written with ``0x`` is keyed by its value. A bare value is read as one only
    for a lookup (``bare``), only where it holds a decimal digit and a hex
    letter, and only for an argument whose name has no ``name`` word: a symbol
    such as ``add`` is no address, and a tool nobody declared may read bare
    digits in another base. Any other value is kept as written.
    """
    from malspark.core.undeclared_tools import named_as_address

    if not isinstance(value, str) or not named_as_address(name):
        return value
    found = _PREFIXED_ADDRESS.fullmatch(value)
    if found is None and bare and "name" not in _name_words(name):
        found = _BARE_ADDRESS.fullmatch(value)
    if found is None:
        return value
    return f"0x{int(found.group(1), 16):x}"


def _name_words(name: str) -> set[str]:
    return {word.lower() for word in _NAME_WORDS.findall(str(name or ""))}


# A bare address no reading can take for a decimal number or a short word:
# six hex digits or more, a decimal digit and a hex letter among them.
_PLAIN_BARE_ADDRESS = re.compile(r"\s*((?=[0-9a-fA-F]*\d)(?=[0-9]*[a-fA-F])[0-9a-fA-F]{6,16})\s*")


def _plain_address(value: Any) -> int | None:
    """``value`` as an address only where no other reading of it exists, else ``None``.

    ``0x`` and hex digits, or a bare spelling of six hex digits or more
    holding both a decimal digit and a hex letter. A name, a short bare
    spelling (``add1``), bare decimal digits and a number are no address: a
    number in a call may be a decimal address, an offset or an index.
    """
    if not isinstance(value, str):
        return None
    found = _PREFIXED_ADDRESS.fullmatch(value) or _PLAIN_BARE_ADDRESS.fullmatch(value)
    return int(found.group(1), 16) if found is not None else None


def _address_list(value: Any) -> list[int] | None:
    """The addresses an argument lists, when every item it holds is one; ``None`` otherwise.

    A list, a JSON list written as a string, or a string with commas between
    the addresses.
    """
    items: Any = value
    if isinstance(value, str):
        text = value.strip()
        if text.startswith("["):
            try:
                items = json.loads(text)
            except (ValueError, RecursionError):
                return None
        else:
            items = text.split(",")
    if not isinstance(items, list | tuple) or not items:
        return None
    found = [_plain_address(item) for item in items]
    return (
        None if any(address is None for address in found) else [a for a in found if a is not None]
    )


# The last line of a listing a tool cut short itself: it says so, or it ends
# in an ellipsis.
_CUT_SHORT_LINE = re.compile(r"trunc|partial|timed? ?out", re.IGNORECASE)
_ELLIPSES = ("...", "…")


def whole_code(text: str) -> bool:
    """Whether ``text`` reads as a code listing, whole.

    Pseudo-C or disassembly (``undeclared_tools.holds_code``,
    ``holds_bare_listing``) that says no failure, whose last line neither
    ends in an ellipsis or a cut mark (``undeclared_tools._STORAGE_CUT_MARKS``)
    nor says it was cut, timed out or is partial, and that, where it holds a
    brace, holds as many closing braces as opening ones and closes on its
    last line. An empty answer, prose, or an answer a tool or a guardrail cut
    short is not one: the call that gave it is worth making again. A brace in
    a string literal may unbalance a whole listing, which then is not held:
    a call made again costs less than an answer wrongly called whole.
    """
    from malspark.core.undeclared_tools import (
        _STORAGE_CUT_MARKS,
        holds_bare_listing,
        holds_code,
        prose_error,
    )

    said = str(text or "")
    lines = [line.strip() for line in said.splitlines() if line.strip()]
    if not lines or prose_error(said):
        return False
    last = lines[-1]
    if last.endswith((*_STORAGE_CUT_MARKS, *_ELLIPSES)) or _CUT_SHORT_LINE.search(last):
        return False
    if "{" in said or "}" in said:
        if said.count("{") != said.count("}") or not last.endswith("}"):
            return False
    return holds_code(said) or holds_bare_listing(said)


def _declared_arguments(facts: Any) -> Mapping[str, Any]:
    held = getattr(facts, "arguments", None)
    return held if isinstance(held, Mapping) else {}


def _roles_key(facts: Any, kwargs: Mapping[str, Any]) -> str:
    """The values a call gives its declared argument roles other than ``address``, as one key.

    A role given nothing (left out, or ``null``) is not in it, so two calls
    agree on a role exactly when both give the same value or neither gives one.
    """
    pairs = sorted(
        (str(role), json.dumps(kwargs[str(argument)], sort_keys=True, default=str))
        for role, argument in _declared_arguments(facts).items()
        if role != "address" and kwargs.get(str(argument)) is not None
    )
    return json.dumps(pairs)


def member_request(facts: Any, kwargs: Mapping[str, Any]) -> tuple[int, str] | None:
    """``(address, roles key)`` of a whole-function read an aggregate's member could answer.

    Only a call of a tool that declares it reads one whole function
    (``undeclared_tools.reads_a_whole_function``) and its ``address``
    argument, given a plain address (:func:`_plain_address`), whose every
    other argument is one of its declared roles or is given nothing: an
    argument nothing declares may change what the tool answers.
    """
    from malspark.core.undeclared_tools import reads_a_whole_function

    if not reads_a_whole_function(facts):
        return None
    declared = _declared_arguments(facts)
    argument = str(declared.get("address") or "")
    if not argument:
        return None
    address = _plain_address(kwargs.get(argument))
    if address is None:
        return None
    roles = {str(name) for name in declared.values()}
    if any(value is not None and name not in roles for name, value in kwargs.items()):
        return None
    return address, _roles_key(facts, kwargs)


class _Pairs(list):  # type: ignore[type-arg]
    """A JSON object's members in their order, duplicate keys and all."""


def aggregate_members(
    facts: Any, kwargs: Mapping[str, Any], text: str
) -> tuple[str, dict[int, str]] | None:
    """``(roles key, members)`` of an aggregate's answer keyed by function, else ``None``.

    Read by the declared shape alone: a tool that declares the tools it is the
    aggregate of (``ToolFacts.aggregate_of``), called with its declared roles
    and exactly one other argument, which lists addresses, whose answer is one
    whole JSON object every key of which is a plain address that list holds.
    Any other argument nothing declares (an ``image_base``) may change what
    the answer's keys mean, and nothing is read. Each member is that key's
    text exactly as the answer holds it, where it is a whole listing
    (:func:`whole_code`); an address two keys name, the same key twice or two
    spellings of it, is left out. Linear in the answer.
    """
    if not getattr(facts, "aggregate_of", None):
        return None
    declared = _declared_arguments(facts)
    if declared.get("address") and kwargs.get(str(declared["address"])) is not None:
        return None
    roles = {str(name) for name in declared.values()}
    others = [value for name, value in kwargs.items() if value is not None and name not in roles]
    if len(others) != 1:
        return None
    listed = _address_list(others[0])
    if listed is None:
        return None
    try:
        document = json.loads(text, object_pairs_hook=_Pairs)
    except (ValueError, TypeError, RecursionError):
        return None
    if not isinstance(document, _Pairs) or not document:
        return None
    asked = set(listed)
    read = [(_plain_address(key), value) for key, value in document]
    keyed = [(address, value) for address, value in read if address in asked]
    if len(keyed) != len(read):
        return None
    named: dict[int | None, int] = {}
    for address, _value in keyed:
        named[address] = named.get(address, 0) + 1
    members = {
        address: value
        for address, value in keyed
        if address is not None
        and named[address] == 1
        and isinstance(value, str)
        and whole_code(value)
    }
    return _roles_key(facts, kwargs), members


@dataclass
class _LastAnswer:
    """What a call answered when it was last asked, as :class:`RepeatGuard` compares it."""

    # The entry a later identical call is pointed at: of equal answers, the one
    # that holds most, and how many characters it holds (``math.inf``: all).
    entry_id: str
    held: float
    digest: str
    # The furthest end of the pages these equal answers showed, 0 for an answer
    # that is no page.
    end: int
    # How many times in a row the call has given this answer, and the entry of
    # the first of them. An answer served from an entry is not given again.
    in_a_row: int
    first_id: str
    settled: bool
    # The server's change mark when the call that gave it started, ``None``
    # for a call that may itself change state.
    mark: Any


@dataclass
class _LongRun:
    """The equal answers of one call that may be waited for, since the last new answer of any."""

    since: float
    answers: int = 0
    # The turn whose answer said that the next one ends the loop.
    warned_in: int | None = None


class RepeatGuard:
    """How often each ``(tool, arguments)`` pair has been asked for in one loop.

    A local model that likes an answer will ask for it again, and the live run
    has a static analyst calling ``identify_file`` with identical arguments ten
    times in a row -- ten steps of its budget, ten identical ledger entries,
    and the same bytes back through the context every time.

    One repeat is always run: a model re-reading a result it half-remembers is
    ordinary, and so is a retry after a transient failure. From the third on
    the call is answered with the entry that holds its last answer, but only
    where running it could tell nothing new (:meth:`answered_by`): the tool
    changes nothing, its last answer is settled, and no call that may change
    state ran on that server since. A pending answer, a failure and a call
    that may itself change state are asked again every time. Three equal
    answers in a row are told to the model as a fact (``unchanged_notice``).

    Telling it is not the same as steering it. A live static analyst called
    ``strings`` seventeen times with identical arguments — ten of them
    short-circuited here — because "the result is in [ev_0007]" answers where
    the answer is and not what to do instead. The second call, the one that is
    still served, is where the model is told, and both messages name the
    arguments of that tool it has not used.

    An answer served from an earlier entry, with no tool run (a held
    whole-function read, the agent's own earlier call, an identical call of
    the job), says that asking again with the same arguments runs the call
    once more, and what that repeats where the call is not known to be
    read-only (:func:`with_fresh_run`); the identical call after it does run
    (:meth:`takes_fresh_run`).
    Once per call per loop: the fresh run counts as a run, so the call after
    it is pointed at its answer as any other is.
    """

    # Identical calls run before one may be pointed at its last answer.
    SERVED = 2
    # The equal answers in a row the model is told of as a fact.
    UNCHANGED = 3
    # A stall limit, not a policy cap: the number of calls pointed at their
    # last answer — each one identical to a call already answered, same tool
    # and same arguments as ``_key`` writes them — after which the loop is
    # taken as stalled and ended, what was gathered synthesised as a spent
    # step budget would have it. So many calls that did run and gave a third
    # or later equal answer are the same stall (``stalled``), where the tool is
    # known to change nothing and the answer is finished (a number as its
    # status does not say so, :func:`may_be_waited_for`). Any other such call
    # may have done something or be waiting for its result, so it is counted
    # by itself (``_LongRun``) and ends the loop only when it is that call's
    # ``LONG_ENDS_AT``th equal answer, the platform's own longest wait for a
    # sandbox has passed since the first of them, and the model was told in an
    # earlier turn: a safety limit for a loop nothing else would end. A call
    # that differs in any argument or page never counts, and any new answer
    # starts every count again. ``WARNS_AT`` and ``LONG_WARNS_AT`` are the
    # first whose notice says the next ends the loop.
    #
    # Eight is a stall limit, not a measured optimum. No stored run has a
    # single refusal by this guard, so none comes near it; the most calls one
    # loop of a stored run had answered without a run was four, and a useful
    # distinct call still followed the fourth. It still ends both live loops
    # the guard was written from (16 of 19 steps on one ``pe_info``; 11
    # identical ``strings`` calls).
    ENDS_AT = 8
    WARNS_AT = ENDS_AT - 1
    LONG_ENDS_AT = 4 * ENDS_AT
    LONG_WARNS_AT = LONG_ENDS_AT - 1

    def __init__(
        self,
        *,
        wait_seconds: float | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        # ``None``: read from the settings when a call first needs it.
        self._wait_seconds = wait_seconds
        self._clock = clock
        # The turns of the loop so far (:meth:`turn_passed`).
        self._turn = 0
        self._long: dict[str, _LongRun] = {}
        self._long_over = False
        self._first: dict[str, str] = {}
        self._count: dict[str, int] = {}
        # Every repeat of the loop, served or refused: what a cap's reason
        # reports.
        self.served_repeats = 0
        # The ones that were not run since the last answer that was new: what
        # ends the loop (``ENDS_AT``).
        self.refused_repeats = 0
        # The calls of tools known to change nothing that ran and gave a third
        # or later equal, finished answer since the last answer that was new.
        self.stalled = 0
        # What each call last answered, by its key.
        self._last: dict[str, _LastAnswer] = {}
        # The calls earlier chunks of the same analysis made (``seed``), kept
        # apart so a replayed conversation forgets its own calls and not these.
        self._seeded: dict[str, str] = {}
        self._seeded_failures: set[str] = set()
        # The earlier calls whose result the run did not keep whole (the byte
        # budget blanked it): nothing recorded can answer them, so one ask is
        # run, as a failure's retry is.
        self._seeded_reruns: set[str] = set()
        # What each answered earlier call recorded, by entry id: the result a
        # later chunk's identical call is answered with.
        self._recorded: dict[str, str] = {}
        # The seeded calls this conversation has already been answered about:
        # the first answer is the first time this model hears of the earlier
        # call, and only asking again after it is a repeat.
        self._told: set[str] = set()
        # The listings each decompile answered with, by the key the answer
        # prints (``validation.listed_function``), with the entry that holds
        # each. The printed name only finds candidates: it is text the sample
        # can shape (a forged or a shared name), so a call is a repeat only
        # when its listing is the held one, or a prefix of it.
        self._functions: dict[tuple[str, Any], list[tuple[str, str]]] = {}
        # Where each seeded entry was made: an earlier chunk of this input
        # (``EARLIER_CHUNK``), an earlier round of this analysis
        # (``EARLIER_ROUND``) or an earlier loop of this round
        # (``EARLIER_TURN``), which is what its answer says.
        self._origins: dict[str, str] = {}
        # The server each seeded call was made on, by its key: a call on that
        # server that may change state makes the seed stale
        # (:meth:`forget_seeds`).
        self._seed_servers: dict[str, str] = {}
        # The characters the platform left out of each seeded answer
        # (``platform_cut``), which its replay states as its first showing did.
        self._cuts: dict[str, int] = {}
        # The answers this loop's calls hold whole, by the server that gave
        # them: a whole-function read's answer by its call's key, and each
        # member of an aggregate's answer by the tool it stands in for, its
        # address and the call's declared roles. A call one of them provably
        # covers is answered from the entry before any tool runs.
        # Each is kept with the server's change mark when its read started
        # (``ServerChanges``): one whose mark has moved since is not handed out.
        self._held: dict[str, dict[Any, tuple[str, str, str, Any]]] = {}
        # The calls an answer served from an earlier entry left a fresh run
        # owed to, by key: the next identical call runs the tool
        # (:meth:`takes_fresh_run`).
        self._fresh_owed: set[str] = set()
        # The calls that have had their fresh run in this loop. One per call:
        # the run counts as any run does, so serving and running cannot
        # alternate without end.
        self._fresh_given: set[str] = set()

    def _seeded_count(self, key: str) -> int:
        """Where a seeded call's count starts: one served retry for a failure or an unkept result."""
        entry = self._seeded.get(key)
        return 1 if entry in self._seeded_failures | self._seeded_reruns else self.SERVED

    def seed(
        self,
        tool: str,
        kwargs: dict[str, Any],
        entry_id: str,
        *,
        failed: bool = False,
        recorded: str | None = None,
        rerun: bool = False,
        origin: str = "",
        server: str = "",
        cut: int = 0,
    ) -> None:
        """A call an earlier chunk made: an identical one is answered from its entry, not run.

        A later chunk is a new conversation, and its loop re-ran the calls the
        earlier chunks had made. An answered call is seeded as already asked the
        served number of times, so the first identical call is answered without
        running: with the result its entry recorded when ``recorded`` is given
        (:meth:`recorded_answer`), and otherwise with ``repeat_notice`` naming
        the entry. A failed one (``failed``), and one whose result the run did
        not keep (``rerun``), is seeded as asked once, so one retry is served,
        as the guard serves any retry after a failure. No first touch counts
        toward the loop's repeats (:meth:`first_touch_of_seed`). ``origin`` is
        where the call was made (``EARLIER_CHUNK`` when not given,
        ``EARLIER_ROUND`` or ``EARLIER_TURN``), which the answer to an
        identical call says.
        """
        key = self._key(tool, kwargs)
        self._seeded.setdefault(key, str(entry_id))
        self._origins.setdefault(str(entry_id), origin or EARLIER_CHUNK)
        self._seed_servers.setdefault(key, str(server or ""))
        if failed:
            self._seeded_failures.add(str(entry_id))
        elif rerun:
            self._seeded_reruns.add(str(entry_id))
        elif recorded is not None:
            self._recorded.setdefault(str(entry_id), str(recorded))
            if cut:
                self._cuts.setdefault(str(entry_id), int(cut))
        self._first.setdefault(key, str(entry_id))
        self._count[key] = max(self._count.get(key, 0), self._seeded_count(key))

    def recorded_answer(self, tool: str, kwargs: dict[str, Any]) -> tuple[str, str] | None:
        """``(entry id, recorded result)`` for this conversation's first ask of an earlier call.

        Only for a call an earlier chunk made and answered, whose result was
        kept; the ask is marked as told, and it is not a repeat. ``None``
        otherwise, and for every later ask of it.
        """
        key = self._lookup_key(tool, kwargs)
        entry = self._seeded.get(key)
        if entry is None or entry not in self._recorded or key in self._told:
            return None
        self._told.add(key)
        return entry, self._recorded[entry]

    def recorded_cut(self, entry_id: str) -> int:
        """The characters the platform left out of a seeded answer when it was first shown."""
        return self._cuts.get(str(entry_id), 0)

    def first_touch_of_seed(self, tool: str, kwargs: dict[str, Any]) -> bool:
        """Whether this is the conversation's first ask of a seeded call; marks it asked.

        That ask is answered (refused with its entry, or a failure's one retry
        served) and not counted as a repeat: the model has not yet been told
        in this conversation. An ask after it counts as any repeat does.
        """
        key = self._lookup_key(tool, kwargs)
        if key not in self._seeded or key in self._told:
            return False
        self._told.add(key)
        return True

    def note_function(self, key: tuple[str, Any] | None, entry_id: str, listing: str) -> None:
        """Record that ``entry_id`` holds ``listing``, a listing of the function ``key`` names."""
        body = listing_body(listing)
        if key is None or not entry_id or not body:
            return
        self._functions.setdefault(key, []).append((str(entry_id), body))

    def function_entry(self, key: tuple[str, Any] | None, listing: str) -> str | None:
        """The entry whose listing already holds all of ``listing``, or ``None``.

        Content decides, never the name alone: the listing must be the held
        one, or the held one cut shorter. A listing under a name another entry
        printed that says anything else, or shows more, is new evidence.
        """
        body = listing_body(listing)
        if key is None or not body:
            return None
        for entry_id, held in self._functions.get(key, ()):
            if held.startswith(body):
                return entry_id
        return None

    def hold_answer(
        self, server: str, tool: str, kwargs: dict[str, Any], entry_id: str, text: str, mark: Any
    ) -> None:
        """Record that ``entry_id`` holds whole ``text``, a whole-function read's answer to this call.

        Keyed by the call exactly as it was written (:meth:`_key`): a bare
        spelling of an address is never answered from a ``0x`` call's entry.
        """
        held = self._held.setdefault(str(server or ""), {})
        held[("call", self._key(tool, kwargs))] = (str(entry_id), text, tool, mark)

    def hold_members(
        self,
        server: str,
        tool: str,
        covers: Sequence[str],
        roles: str,
        members: Mapping[int, str],
        entry_id: str,
        mark: Any,
    ) -> None:
        """Record that ``entry_id`` holds each of ``members`` whole, for each tool it ``covers``."""
        held = self._held.setdefault(str(server or ""), {})
        for name in covers:
            for address, text in members.items():
                held[("member", str(name), address, roles)] = (str(entry_id), text, tool, mark)

    def _still_held(self, server: str, key: Any, mark: Any) -> tuple[str, str, str] | None:
        held = self._held.get(str(server or ""), {})
        found = held.get(key)
        if found is None:
            return None
        if found[3] != mark:
            # Something may have changed the server since it was read.
            del held[key]
            return None
        return found[0], found[1], found[2]

    def held_answer(
        self, server: str, tool: str, kwargs: dict[str, Any], mark: Any
    ) -> tuple[str, str] | None:
        """``(entry id, text)`` of the whole answer an identical earlier call holds, or ``None``.

        ``mark`` is the server's change mark now: an answer held under another
        is stale.
        """
        found = self._still_held(server, ("call", self._key(tool, kwargs)), mark)
        return (found[0], found[1]) if found is not None else None

    def held_member(
        self, server: str, declared_name: str, address: int, roles: str, mark: Any
    ) -> tuple[str, str, str] | None:
        """``(entry id, text, its tool)`` of an aggregate's member that answers this read, or ``None``."""
        return self._still_held(server, ("member", str(declared_name), address, roles), mark)

    def forget_seeds(self, server: str) -> int:
        """Drop every seed made on ``server``: a call there may have changed it.

        Called after a call that is not read-only runs on ``server``. Its
        seeds' recorded answers may no longer be what the server would answer,
        so an identical call runs again, whether an earlier chunk, round or
        loop made it. ``""`` is the server of a call whose server is unknown,
        and drops only the seeds whose server is unknown too. Returns how many
        were dropped.
        """
        dropped = 0
        for key, held in list(self._seed_servers.items()):
            if held != str(server or ""):
                continue
            entry = self._seeded.pop(key, None)
            del self._seed_servers[key]
            if entry is None:
                continue
            # Its answer, told or not, is no longer what the server holds: the
            # next identical call runs and answers for the call from then on.
            if self._first.get(key) == entry:
                del self._first[key]
                self._count.pop(key, None)
            dropped += 1
        return dropped

    def origin_of(self, entry_id: str) -> str:
        """Where a seeded entry was made: ``EARLIER_CHUNK``, ``EARLIER_ROUND`` or ``EARLIER_TURN``."""
        return self._origins.get(str(entry_id), EARLIER_CHUNK)

    @staticmethod
    def _key(tool: str, kwargs: dict[str, Any], *, bare: bool = False) -> str:
        """The call, canonically: same arguments in any order are the same call.

        An argument named for an address in the binary
        (``undeclared_tools.named_as_address``) is keyed by its value where it
        is written with ``0x`` (:func:`_address_spelling`): ``0x1360BC03868``
        and ``0x1360bc03868`` are one call. ``bare`` also reads a bare spelling
        as its value, the key a lookup tries second (:meth:`_lookup_key`).
        Every other argument is keyed as written.
        """
        canonical = {
            name: _address_spelling(name, value, bare=bare) for name, value in kwargs.items()
        }
        try:
            arguments = json.dumps(canonical, sort_keys=True, default=str)
        except (TypeError, ValueError):
            arguments = repr(sorted(canonical.items()))
        return f"{tool}({arguments})"

    def _lookup_key(self, tool: str, kwargs: dict[str, Any]) -> str:
        """The key an ask is counted and answered under.

        Its own key, unless that names nothing yet and the ask spells an
        address bare that an earlier call wrote with ``0x``: then that call's
        key. Never the other way: a ``0x`` ask is not answered from a call
        made with the bare spelling.
        """
        key = self._key(tool, kwargs)
        if key in self._first or key in self._seeded:
            return key
        read = self._key(tool, kwargs, bare=True)
        if read != key and (read in self._first or read in self._seeded):
            return read
        return key

    def answered_by(self, tool: str, kwargs: dict[str, Any], mark: Any = None) -> str | None:
        """The entry this call is answered with instead of running, or ``None``: it runs.

        ``mark`` is the server's change mark now, ``None`` for a call that may
        itself change state or whose server's changes are not counted. A call
        this loop made is answered with the entry of its last answer from the
        third ask on, when that answer is settled and the mark has not moved
        since the call that gave it started. An answered call of an earlier
        loop is answered with its entry until this loop has run it.

        A query and nothing else. What counts a repeat is ``note_repeat``, from
        the wrapper, so the served branch and the pointed branch are counted in
        one place — counting here, where only one of them passes, produced a
        guard that could reach 1 per call and never its own threshold.
        """
        key = self._lookup_key(tool, kwargs)
        if self._count.get(key, 0) < self.SERVED:
            return None
        last = self._last.get(key)
        if last is None:
            return self._first.get(key) if key in self._seeded else None
        if mark is None or not last.settled or last.mark != mark:
            return None
        return last.entry_id

    def repeat_of(self, tool: str, kwargs: dict[str, Any]) -> str | None:
        """The entry of the last answer to a call that is about to run again, or ``None``.

        Asked before the call runs, so a second identical call sees the count
        of one the first left behind.
        """
        key = self._lookup_key(tool, kwargs)
        if not self._count.get(key, 0):
            return None
        last = self._last.get(key)
        return last.entry_id if last is not None else self._first.get(key)

    def equal_answers(self, tool: str, kwargs: dict[str, Any], text: str, end: int = 0) -> int:
        """How many times in a row this call has answered ``text``, this answer included.

        ``text`` is the answer as the tool gave it: what the conversation has
        room for differs from turn to turn. ``end`` is where a page of a stored
        answer ends (``tool_answer_clearing.same_page``): one that ends further
        than those before it shows something new.
        """
        last = self._last.get(self._lookup_key(tool, kwargs))
        if last is None or last.digest != _digest(text) or end > last.end:
            return 1
        return last.in_a_row + 1

    def first_of_the_equal(self, tool: str, kwargs: dict[str, Any]) -> str:
        """The entry of the first of the equal answers this call last gave in a row, or ``""``."""
        last = self._last.get(self._lookup_key(tool, kwargs))
        return last.first_id if last is not None else ""

    def note_repeat(self, *, refused: bool = False) -> None:
        """Count one repeated call; ``refused`` when it was not run.

        Every repeat is counted for the reason a cap gives. Only one that was
        not run counts toward the end here; a run counts there by its answer
        (:meth:`note`).
        """
        self.served_repeats += 1
        if refused:
            self.refused_repeats += 1

    def new_answer(self) -> None:
        """Start every count that ends a loop again: the model read an answer it did not have."""
        self.refused_repeats = 0
        self.stalled = 0
        self._long.clear()
        self._long_over = False

    def turn_passed(self) -> None:
        """Say that the loop goes on to its next turn: the model reads what it was told in this one."""
        self._turn += 1

    def may_run_fresh(self, tool: str, kwargs: dict[str, Any]) -> bool:
        """Whether an answer served to this call now leaves a fresh run open: once per loop."""
        return self._lookup_key(tool, kwargs) not in self._fresh_given

    def owe_fresh_run(self, tool: str, kwargs: dict[str, Any]) -> None:
        """Record that this call was served from an earlier entry: the next identical one runs."""
        key = self._lookup_key(tool, kwargs)
        if key not in self._fresh_given:
            self._fresh_owed.add(key)

    def takes_fresh_run(self, tool: str, kwargs: dict[str, Any]) -> bool:
        """Whether this call is the one a served answer left owed; marks the fresh run given.

        That call runs the tool whatever the guard and the held answers would
        say, and is recorded as a call that ran. It counts as a run
        (:meth:`note`), so the identical call after it is answered as it would
        be after any second run, and no call gets a second fresh run in the
        loop.
        """
        key = self._lookup_key(tool, kwargs)
        # Taken in one step, so of two identical calls of one turn run side by
        # side only one takes it.
        try:
            self._fresh_owed.remove(key)
        except KeyError:
            return False
        self._fresh_given.add(key)
        return True

    def ending_the_loop(self) -> bool:
        """Whether this loop has asked for what it already has often enough to be ended."""
        return (
            self.refused_repeats >= self.ENDS_AT or self.stalled >= self.ENDS_AT or self._long_over
        )

    def warning_of_the_end(self) -> bool:
        """Whether the next call that is pointed at its last answer ends the loop."""
        return self.refused_repeats >= self.WARNS_AT

    def warning_of_a_stall(self) -> bool:
        """Whether the next run of a tool known to change nothing that says nothing new ends it."""
        return self.stalled >= self.WARNS_AT

    def warning_of_a_long_stall(self, tool: str, kwargs: dict[str, Any]) -> bool:
        """Whether the next unchanged answer of this one call ends the loop, once a turn passed."""
        run = self._long.get(self._lookup_key(tool, kwargs))
        return run is not None and run.warned_in is not None

    def _note_a_long_run(self, key: str) -> None:
        """Count one more equal answer that may be waited for, and end or warn where it is time."""
        run = self._long.setdefault(key, _LongRun(self._clock()))
        run.answers += 1
        if run.answers < self.LONG_WARNS_AT:
            return
        if self._wait_seconds is None:
            from malspark.core.config import get_settings

            self._wait_seconds = get_settings().sandbox.longest_wait_seconds()
        if self._clock() - run.since < self._wait_seconds:
            return
        if run.warned_in is None:
            run.warned_in = self._turn
        elif run.answers >= self.LONG_ENDS_AT and run.warned_in < self._turn:
            self._long_over = True

    def note(
        self,
        tool: str,
        kwargs: dict[str, Any],
        entry_id: str,
        *,
        text: str = "",
        end: int = 0,
        held: float = math.inf,
        settled: bool = False,
        waited_for: bool = False,
        mark: Any = None,
        ran: bool = True,
        fresh: bool = False,
        reads_only: bool = False,
    ) -> None:
        """Record what the call answered, and the entry that holds it.

        ``text`` is the answer as the tool gave it, kept as its digest, ``end``
        where a page of a stored answer ends (:meth:`equal_answers`), and
        ``held`` how many characters of it the entry holds, ``math.inf`` where
        it holds all. ``settled`` says that a later identical call may be
        pointed at it, ``mark`` is its server's change mark when it started
        (:meth:`answered_by`), and ``waited_for`` says that the answer does not
        say the work is finished (:func:`may_be_waited_for`). ``ran`` is false
        for an answer served from an entry. ``reads_only`` says the tool is
        known to change nothing: its finished equal answers end the loop at
        ``ENDS_AT``, every other call by its own count and time
        (``LONG_ENDS_AT``). Any new answer starts the counts again
        (:meth:`new_answer`). Of a run of equal answers the first entry stays
        the one named until another holds more of the answer; ``fresh`` is a
        fresh run that answered, whose own entry is named from here on unless
        it holds less.
        """
        key = self._lookup_key(tool, kwargs)
        in_a_row = self.equal_answers(tool, kwargs, text, end)
        if in_a_row == 1:
            self.new_answer()
        first_id = entry_id
        last = self._last.get(key)
        if last is not None and in_a_row > 1:
            first_id, end = last.first_id, last.end
            if held < last.held or (held == last.held and not fresh):
                entry_id, held = last.entry_id, last.held
            in_a_row -= 0 if ran else 1
        self._count[key] = self._count.get(key, 0) + 1
        self._first.setdefault(key, entry_id)
        self._last[key] = _LastAnswer(
            entry_id, held, _digest(text), end, in_a_row, first_id, settled, mark
        )
        if ran and (waited_for or not reads_only):
            self._note_a_long_run(key)
        elif ran and in_a_row >= self.UNCHANGED:
            self.stalled += 1


def _digest(text: str) -> str:
    """What two answers are compared by: their text, but for a count of calls the platform adds."""
    from malspark.providers.server_guard import without_the_count

    said = without_the_count(str(text or ""))
    return hashlib.sha256(said.encode("utf-8", "replace")).hexdigest()


# A structured answer's fields that explain an outcome: a reason, an error or
# a message makes the answer one not to hand back later (the backend may have
# been unavailable then); a status is settled only with a word of completion.
_EXPLANATION_KEY_RE = re.compile(
    r"(?:^|_)(?:reason|error|errors|message|detail|details|warning)$", re.IGNORECASE
)
_STATUS_KEY_RE = re.compile(r"(?:^|_)status$", re.IGNORECASE)
_SETTLED_STATUS = frozenset(
    {"ok", "success", "succeeded", "complete", "completed", "done", "finished"}
)
# For an answer handed to another agent or round of the job (``deep``): a
# state, a phase or a stage is read as a status is, at every depth, and a lookup that found what it
# was asked about ("found") is settled; one that found nothing may still be
# waiting on the service, so it is not.
_DEEP_SETTLED_STATUS = _SETTLED_STATUS | {"found"}


# How far work has come, and the percentage a text says it by.
_PROGRESS_KEY_RE = re.compile(r"(?:progress|percent|percentage|pct)$", re.IGNORECASE)
_PERCENTAGE_RE = re.compile(r"\s{0,9}(\d{1,9}(?:\.\d{1,9})?)\s{0,9}%?\s{0,9}")


# The names of a share, which may be of anything, where none of them says it is of a progress.
_SHARE_KEY_RE = re.compile(r"(?:percent|percentage|pct)$", re.IGNORECASE)


def _part_way(key: Any, value: Any) -> bool:
    """Whether one field says work has not come to its end: a progress or percentage below 100."""
    if not _PROGRESS_KEY_RE.search(str(key)):
        return False
    if isinstance(value, str):
        said = _PERCENTAGE_RE.fullmatch(value)
        return said is not None and float(said.group(1)) < 100
    # ``in_progress`` is a yes or a no, and no number.
    return value is True or (type(value) in (int, float) and value < 100)


def _work_part_way(node: Mapping[Any, Any], *, listed: bool) -> bool:
    """Whether a structure's own fields say its work has not come to its end.

    A percentage is not read inside the items of a list (``listed``) nor
    beside a status that is a word of completion, where it is a share of
    something. A progress is read everywhere, but for one equal to 1 beside
    such a status: counted from 0 to 1 that is the whole of it. Any other one
    is in doubt, and so is part way.
    """
    completed = any(
        _PHASE_KEY_RE.search(str(key))
        and isinstance(value, str)
        and value.strip().lower() in _DEEP_SETTLED_STATUS
        for key, value in node.items()
    )
    for key, value in node.items():
        if not _part_way(key, value):
            continue
        if _SHARE_KEY_RE.search(str(key)) and "progress" not in str(key).lower():
            if not listed and not completed:
                return True
        elif not completed or not _exactly_one(value):
            return True
    return False


def _exactly_one(value: Any) -> bool:
    """Whether a progress is the number 1; ``in_progress`` is a yes, and "1%" a percentage."""
    if isinstance(value, str) and "%" not in value:
        return float(value) == 1
    return type(value) in (int, float) and value == 1


def _unsettling(key: Any, value: Any, status_key: re.Pattern[str], settled: frozenset[str]) -> bool:
    """Whether one field makes an answer unsettled: an explanation or a status."""
    if _EXPLANATION_KEY_RE.search(str(key)) and value:
        return True
    if status_key.search(str(key)) and value is not None:
        return not isinstance(value, str) or value.strip().lower() not in settled
    return False


def holds_a_settled_answer(entry: Any, *, deep: bool = False) -> bool:
    """Whether an entry's answer may be handed back for an identical call later: a settled one.

    Not for a call that failed (``ok`` false), an answer that only says the
    call failed (``undeclared_tools.prose_error``), a short text in words of
    waiting (:func:`awaits_its_answer`) or with a number as its status, or a structured answer that carries a
    reason, an error or a message, a status that is not a word of completion
    ("pending", "running"), or a progress below 100: what it answered then may
    not be what it answers now. An empty answer is settled when nothing explains
    it ("matches": [] alone, or beside a status "ok"). Anything in doubt is
    not.

    The top level is read, for an answer this agent's own loop, rounds and
    chunks hand back, where a state, a phase or a stage unsettles it by a
    number, as it does in a text. ``deep`` reads every depth, each of the three as a status, and
    takes "found" as settled, for an answer handed to any agent of the job
    (``_from_the_job``): a poll that wraps its status
    (``{"data": {"attributes": {"status": "queued"}}}``) is as unsettled as
    one that does not. Each part of the structure is read once.
    """
    from malspark.core.undeclared_tools import prose_error

    if not bool(getattr(entry, "ok", True)) or getattr(entry, "repeated_of", None):
        return False
    if prose_error(getattr(entry, "output", "") or ""):
        return False
    structured = getattr(entry, "structured", None)
    if not isinstance(structured, Mapping | list | tuple) and (
        awaits_its_answer(entry) or _a_number_as_status(getattr(entry, "output", "") or "")
    ):
        return False
    if not deep:
        if isinstance(structured, Mapping):
            if _work_part_way(structured, listed=False):
                return False
            for key, value in structured.items():
                if _unsettling(key, value, _STATUS_KEY_RE, _SETTLED_STATUS):
                    return False
                if _PHASE_KEY_RE.search(str(key)) and _a_number(value):
                    return False
        return True
    for node, listed in _structures(structured):
        if _work_part_way(node, listed=listed):
            return False
        for key, value in node.items():
            if _unsettling(key, value, _PHASE_KEY_RE, _DEEP_SETTLED_STATUS):
                return False
    return True


def _structures(whole: Any) -> Iterator[tuple[Mapping[Any, Any], bool]]:
    """Every mapping of a structure, each once, and whether it is inside the items of a list."""
    left: list[tuple[Any, bool]] = [(whole, False)]
    while left:
        node, listed = left.pop()
        if isinstance(node, list | tuple):
            left.extend((item, True) for item in node)
        elif isinstance(node, Mapping):
            yield node, listed
            left.extend(
                (value, listed)
                for value in node.values()
                if isinstance(value, Mapping | list | tuple)
            )


# A field that says whether the work is over ("done": false), and the words a
# short answer uses for work that is not. An answer in prose is read only up
# to this length: a longer one is content that may hold any of these words.
_OVER_KEY_RE = re.compile(
    r"(?:^|_)(?:done|ready|complete|completed|finished|available)$", re.IGNORECASE
)
_PHASE_KEY_RE = re.compile(r"(?:^|_)(?:status|state|phase|stage)$", re.IGNORECASE)
_PENDING_TEXT_RE = re.compile(
    r"\b(?:pending|queued|in progress|please wait|"
    r"still (?:running|processing|working|waiting|analy[sz]ing)|"
    r"not (?:yet )?(?:ready|finished|complete|completed|done|available)|"
    r"(?:try|check|ask|poll) again (?:later|in|soon|shortly)|retry (?:later|after|in))\b",
    re.IGNORECASE,
)
# The words such an answer opens with, the same field named in a sentence
# ("Status: running", "the state is queued"), and a percentage below 100.
_PENDING_OPENING_RE = re.compile(
    r"\W{0,9}(?:running|processing|submitted|submitting|started|starting|waiting|scanning|"
    r"analy[sz]ing|working|executing|loading|uploading|uploaded|preparing|initiali[sz]ing|"
    r"scheduled|accepted|enqueued)\b",
    re.IGNORECASE,
)
_PHASE_TEXT_RE = re.compile(
    r"(?:\b|_)(?:status|state|phase|stage)\b\W{0,9}?(?:[:=]|\bis\b)\W{0,9}(\w{1,40})",
    re.IGNORECASE,
)
_PART_WAY_TEXT_RE = re.compile(r"(?<![\d.])\d{1,2}(?:\.\d{1,9})?\s?(?:%|percent\b)", re.IGNORECASE)
# A value that is a number and nothing more: "200", but not "2 of 5".
_NUMBER_ALONE_RE = re.compile(
    r"-?(?:0x[0-9a-f]{1,40}|\d{1,40}(?:\.\d{1,40})?)(?!\.\d|[^\S\n]{0,9}[\w/%])", re.IGNORECASE
)
_PENDING_PROSE_CHARS = 600


def _says_pending(value: Any, *, failed: bool = False) -> bool:
    """Whether a short text says its work goes on; a failure (``failed``) by words of waiting alone.

    What a failure says of a status, a phase or a percentage is how it failed.
    """
    if not isinstance(value, str) or len(value) > _PENDING_PROSE_CHARS:
        return False
    if _PENDING_TEXT_RE.search(value):
        return True
    if failed:
        return False
    if _PENDING_OPENING_RE.match(value) or _PART_WAY_TEXT_RE.search(value):
        return True
    return any(
        said.group(1).lower() not in _DEEP_SETTLED_STATUS
        and not _NUMBER_ALONE_RE.match(value, said.start(1))
        for said in _PHASE_TEXT_RE.finditer(value)
    )


def _a_number_as_status(text: str) -> bool:
    """Whether a short text gives a number as its status, which says nothing of the work's end."""
    said = text.strip()
    return (
        len(said) <= _PENDING_PROSE_CHARS
        and any(
            _NUMBER_ALONE_RE.match(said, found.start(1)) for found in _PHASE_TEXT_RE.finditer(said)
        )
        and not whole_code(said)
    )


def _a_phase(key: Any, value: Any) -> bool:
    """Whether one field is a status or a phase that is neither a word of completion nor a number."""
    if not _PHASE_KEY_RE.search(str(key)) or not isinstance(value, str):
        return False
    said = value.strip().lower()
    return said not in _DEEP_SETTLED_STATUS and not _NUMBER_ALONE_RE.fullmatch(said)


def awaits_its_answer(entry: Any) -> bool:
    """Whether an entry's answer says the work asked for is not over yet.

    A status, a state or a phase that is neither a word of completion nor a
    number, a progress below 100 (:func:`_work_part_way`), a field that says
    the work is not done, or a short message in words of waiting, at any depth;
    for an answer that is not structured, the words alone, in a short one that
    is no code listing (:func:`whole_code`). In doubt it is: a finished answer
    taken for a pending one is run once more, and one taken the other way round
    leaves the agent without its result. A failure is pending only by its words
    ("retry later"), since the rest says what went wrong. Each part of the
    structure is read once.
    """
    ok = bool(getattr(entry, "ok", True))
    structured = getattr(entry, "structured", None)
    if not isinstance(structured, Mapping | list | tuple):
        said = str(getattr(entry, "output", "") or "").strip()
        return _says_pending(said, failed=not ok) and not whole_code(said)
    for node, listed in _structures(structured):
        if ok and _work_part_way(node, listed=listed):
            return True
        for key, value in node.items():
            if _EXPLANATION_KEY_RE.search(str(key)) and _says_pending(value, failed=not ok):
                return True
            if ok and _OVER_KEY_RE.search(str(key)) and value is False:
                return True
            if ok and _a_phase(key, value):
                return True
    return False


def may_be_waited_for(entry: Any, *, pending: bool) -> bool:
    """Whether an answer leaves open that the work goes on: a pending one, or a number as its status.

    ``pending`` is what :func:`awaits_its_answer` read of it, so a long answer
    is read for that once. A number says nothing of the work's end, so equal
    answers of either kind end a loop only at the long limit
    (``RepeatGuard.LONG_ENDS_AT``). A status is read where
    :func:`holds_a_settled_answer` reads one, at every depth. A failure is
    waited for only where it is pending.
    """
    if pending:
        return True
    if not bool(getattr(entry, "ok", True)):
        return False
    structured = getattr(entry, "structured", None)
    if not isinstance(structured, Mapping | list | tuple):
        return _a_number_as_status(str(getattr(entry, "output", "") or ""))
    return any(
        _PHASE_KEY_RE.search(str(key)) and _a_number(value)
        for node, _listed in _structures(structured)
        for key, value in node.items()
    )


def _a_number(value: Any) -> bool:
    """Whether a field's value is a number, or a text that is one and nothing more."""
    if isinstance(value, str):
        return _NUMBER_ALONE_RE.fullmatch(value.strip()) is not None
    return type(value) in (int, float)


def _with_its_whole_answer(
    entry: LedgerEntry, whole: str | None, structure: dict[str, Any] | None
) -> LedgerEntry:
    """``entry`` with the answer as the tool gave it, for what is judged of the answer and not shown.

    ``entry`` itself where it holds all of it: nothing was cut (``whole`` is
    ``None``) and its server returned no ``structure`` it lacks, one too large
    to be carried among them. Also where it is a repeat, whose answer another
    entry holds. The structure is the one an entry that holds everything would
    have: the text's own, else the server's.
    """
    if entry.repeated_of or (whole is None and (not structure or entry.structured is not None)):
        return entry
    whole = entry.output if whole is None else whole
    from malspark.schemas.evidence import _structured_beside, parse_structured

    parsed = parse_structured(whole)
    if parsed is None:
        parsed = _structured_beside(structure, whole, parsed)
    return entry.model_copy(update={"output": whole, "structured": parsed})


def _readings_of(
    entry: LedgerEntry, whole: str | None, structure: dict[str, Any] | None
) -> list[LedgerEntry]:
    """What a call answered, as each part of it that may say whether its work is over.

    The whole answer (:func:`_with_its_whole_answer`), and, where its text is
    JSON itself, the structure its server returned beside it where that says
    something else: the entry keeps the text's, and either may be the one that
    says the work goes on.
    """
    judged = _with_its_whole_answer(entry, whole, structure)
    if entry.repeated_of or not structure or judged.structured in (None, structure):
        return [judged]
    return [judged, judged.model_copy(update={"structured": dict(structure)})]


def settled_as_answered(entry: Any, counter: Any) -> bool:
    """:func:`holds_a_settled_answer` of a call an earlier loop made, read from its whole answer.

    What the job's ``counter`` noted when the call answered
    (``EvidenceCounter.unsettled``): an entry holds what the cut left, which
    may lack the row that says the work goes on. Without a note the entry
    itself is read.
    """
    if str(getattr(entry, "id", "") or "") in getattr(counter, "unsettled", ()):
        return False
    return holds_a_settled_answer(entry)


def entry_server(entry: Any) -> str:
    """The server a ledger entry's call was made on: its server key, else its source, else ``""``."""
    return str(getattr(entry, "server", None) or getattr(entry, "source", None) or "")


# Where a call a loop's guard was seeded with was made.
EARLIER_CHUNK = "chunk"
EARLIER_ROUND = "round"
# An earlier loop of this round: the question asked after a loop
# (``BaseAnalyst._answer_after_loop``) follows it in the same analysis.
EARLIER_TURN = "turn"


def seeded_repeat_guard(
    entries: Sequence[Any] | None,
    *,
    earlier_rounds: Sequence[Any] | None = None,
    earlier_turns: Sequence[Any] | None = None,
) -> RepeatGuard:
    """A loop's repeat guard, seeded with the calls earlier chunks made (``RepeatGuard.seed``).

    ``earlier_rounds`` are the calls this agent made in earlier rounds of the
    run (a revision's first answer and the revisions before it), seeded first
    and answered the same way: a revision that repeats an identical call reads
    the result its entry recorded, and no tool runs. ``earlier_turns`` are the
    calls this agent's loops made earlier in this round, seeded the same way
    for a question asked after them.

    An answered call is seeded with the result its entry recorded, which is
    what a later identical call is answered with. A call whose entry does not
    hold the answer the model read — the byte budget blanked it, a ceiling cut
    it, or the conversation had no room for it — has nothing recorded to
    answer with and is served once more. An answer the tool-output guardrail
    cut is held as the model read it, which a second call would hand back.
    """
    guard = RepeatGuard()
    seeds = [
        *((entry, EARLIER_ROUND) for entry in earlier_rounds or ()),
        *((entry, EARLIER_TURN) for entry in earlier_turns or ()),
        *((entry, EARLIER_CHUNK) for entry in entries or ()),
    ]
    for entry, origin in seeds:
        server = entry_server(entry)
        tool = str(getattr(entry, "tool", "") or "")
        entry_id = str(getattr(entry, "id", "") or "")
        args = getattr(entry, "args", None)
        if not (tool and entry_id and isinstance(args, dict)):
            continue
        # A repeat names the entry that answered it, which is seeded itself.
        if getattr(entry, "repeated_of", None):
            continue
        if not bool(getattr(entry, "ok", True)):
            guard.seed(tool, args, entry_id, failed=True, origin=origin, server=server)
            continue
        if not holds_its_answer(entry):
            guard.seed(tool, args, entry_id, rerun=True, origin=origin, server=server)
            continue
        output = str(getattr(entry, "output", "") or "")
        from malspark.schemas.answer_completeness import platform_cut

        guard.seed(
            tool,
            args,
            entry_id,
            recorded=read_text(entry),
            origin=origin,
            server=server,
            cut=platform_cut(entry),
        )
        if entry_decompiles(entry):
            guard.note_function(listed_function(output), entry_id, read_text(entry))
    return guard


# The marker both tool-output guardrails end a character cut with
# (``mcp_client.TRUNCATION_MARKER``, ``ghidra_http_client.TRUNCATION_MARKER``).
_CUT_MARKER = "\n\n[OUTPUT TRUNCATED]"


def listing_body(listing: str) -> str:
    """A listing without the guardrail's cut marker, so a cut copy is a prefix of the whole."""
    text = str(listing or "")
    return text[: -len(_CUT_MARKER)] if text.endswith(_CUT_MARKER) else text


def decompiles(tool: str, facts: Any = None) -> bool:
    """Whether a tool lists decompiled code, the way the decompiled-function list reads it.

    By the kind its declaration (``facts``) gives, else, for a tool that
    declares nothing, by its name (``core.undeclared_tools``).
    """
    from malspark.core.undeclared_tools import decompiles as by_declaration

    return by_declaration(facts, tool)


def _function_label(text: str, key: tuple[str, Any] | None) -> str:
    """The function's name as the listing prints it, for the notice."""
    from malspark.pipeline.validation import _listing_text, _signature_name

    printed = _signature_name(_listing_text(text))
    if printed:
        return printed
    return f"the function at {key[1]:#x}" if key and key[0] == "start" else "the same function"


# What every answer served from an earlier entry ends with while its fresh run
# is open (``RepeatGuard.takes_fresh_run``): one platform sentence, the same
# under every layer that serves, chosen by what the layers know of the call.
# A call known to change nothing (``tool_pinning.answers_again``) is only read
# again; any other call does again whatever it does.
FRESH_RUN_SENTENCE = "Asking again with the same arguments runs the call fresh, once."
FRESH_RUN_REPEATS_SENTENCE = (
    "Asking again with the same arguments runs the call again, once, "
    "and repeats whatever the call does."
)


def with_fresh_run(said: str, fresh: bool, *, reads_only: bool) -> str:
    """``said`` with the fresh-run sentence after it when the fresh run is open.

    :data:`FRESH_RUN_SENTENCE` for a call the layers know to be read-only
    (``reads_only``), :data:`FRESH_RUN_REPEATS_SENTENCE` for any other.
    """
    if not fresh:
        return said
    return f"{said} {FRESH_RUN_SENTENCE if reads_only else FRESH_RUN_REPEATS_SENTENCE}"


def held_answer_sentence(tool: str, entry_id: str) -> str:
    """The sentence under a whole-function read answered from an identical earlier call's entry."""
    return (
        f"This call to {tool} with these arguments was not run again: the text above is the "
        f"result an earlier call recorded in [{entry_id}], answered from the ledger. Cite "
        f"[{entry_id}] for it."
    )


def held_member_sentence(tool: str, entry_id: str, holder_tool: str, address: int) -> str:
    """The sentence under a whole-function read answered from an aggregate's member."""
    return (
        f"This call to {tool} was not run: the function at {address:#x} is held whole in "
        f"[{entry_id}], the answer of an earlier call to {holder_tool}, and the text above is "
        f"that function exactly as [{entry_id}] recorded it, answered from the ledger. Cite "
        f"[{entry_id}] for it."
    )


def job_answer_sentence(tool: str, entry_id: str, agent: str = "") -> str:
    """The sentence under a call answered from an identical earlier call of the job."""
    by = f" by {agent}" if agent else ""
    return (
        f"This call to {tool} with these arguments was not run again: an identical call{by} "
        f"earlier in this job answered it, and the text above is the result recorded in "
        f"[{entry_id}], answered from the ledger. Cite [{entry_id}] for it."
    )


def same_function_notice(name: str, entry_id: str) -> str:
    """What a decompile is told when its answer is a function an earlier entry already holds."""
    return (
        f"The answer above is {name} again, the function [{entry_id}] already holds: an "
        f"address inside a function is answered with the whole function. Cite [{entry_id}] "
        "for it."
    )


def earlier_chunk_answer(
    tool: str,
    entry_id: str,
    recorded: str,
    narrowing: Sequence[str] = (),
    *,
    origin: str = EARLIER_CHUNK,
    args: Mapping[str, Any] | None = None,
    cut: int = 0,
    charge: Callable[[str], str] | None = None,
    fresh: bool = False,
    reads_only: bool = True,
) -> str:
    """What a later chunk's call an earlier chunk made is answered with.

    The result as its entry recorded it, stamped with that entry's id the way
    a call's own answer is stamped, and one sentence saying where it came
    from. No tool runs. The call is filed as a repeat of that entry
    (``EvidenceRecorder.record_repeat``), whose id the model is not shown:
    the entry that holds the result is the one to cite. ``cut`` is the
    characters the platform left out of it when it was first shown, which its
    completeness line states again; ``charge`` charges that line to the
    conversation it enters. ``fresh`` says the identical call after it runs
    fresh, in the words ``reads_only`` chooses (:func:`with_fresh_run`).
    """
    # The notice the original answer carried when it was shortened, read off
    # the recorded text the same way (``_stamp``).
    shortened = shortened_notice(recorded, narrowing=narrowing)
    # And how complete the recorded answer is, read off it the same way, with
    # the cut its first showing stated.
    complete = completeness_notice(
        recorded, narrowing=narrowing, args=args, cut=cut, shortened=bool(shortened)
    )
    if charge is not None:
        complete = charge(complete)
    shown = fenced(entry_id, recorded)
    said = with_fresh_run(
        earlier_chunk_sentence(tool, entry_id, origin=origin), fresh, reads_only=reads_only
    )
    return f"[{entry_id}]\n{shown}{shortened}{complete}\n\n{said}"


def earlier_chunk_sentence(tool: str, entry_id: str, *, origin: str = EARLIER_CHUNK) -> str:
    """The sentence under an earlier chunk's (or round's) result, and the note its repeat keeps."""
    if origin == EARLIER_ROUND:
        return (
            f"This call to {tool} with these arguments was made in an earlier round of this "
            f"analysis and is not run again: the text above is the result recorded in "
            f"[{entry_id}]."
        )
    if origin == EARLIER_TURN:
        return (
            f"This call to {tool} with these arguments was made earlier in this analysis and "
            f"is not run again: the text above is the result recorded in [{entry_id}]."
        )
    return (
        f"This call to {tool} with these arguments was made in an earlier chunk of this "
        f"input and is not run again: the text above is the result recorded in [{entry_id}]."
    )


# What the model is told when its call ran on arguments that were closed off.
# It is on the result rather than only in the ledger, because the model is the
# one that can look at the answer and say the brackets were not what it meant.
def failure_notice(noted: Sequence[str]) -> str:
    """The platform's line beside a failed answer it has something to add to, else ``""``.

    ``noted`` holds the note the entry's remediation was given (an address
    outside the image, ``agents.image_range``; another call that could answer,
    ``agents.failed_call_notes``), asked only of a failed entry.
    """
    note = noted[-1] if noted else ""
    return f"\n\n[platform] {note}" if note else ""


REPAIRED_NOTICE = (
    "\n\nThe arguments for this call stopped in the middle and were closed off "
    "before it ran. Read the answer against what you meant to ask, and call it "
    "again with the whole arguments if it is not."
)


def shortened_notice(text: str, *, narrowing: Sequence[str] = ()) -> str:
    """What the model is told when its answer had to be shortened, or ``""``.

    On the result rather than only in the ledger, for the same reason the
    repaired-arguments notice is: the model is the one that can ask again for
    the part it did not get. The answer already carries the arithmetic under
    its own key; this says what that key is, that asking again the same way
    gets it shortened again, to the room there is then, and which of this
    tool's own arguments reach what was left out — a model that met a
    shortened answer three times re-issued the identical call each time.

    ``narrowing`` is read off the schema the tool offered, in
    ``output_shortening.narrowing_arguments``, and the guardrail that
    shortened the answer kept room for the sentence those same names produce.
    """
    from malspark.agents.output_shortening import (
        BOOKKEEPING_KEY,
        our_key_in,
        shortening_sentence,
    )

    if BOOKKEEPING_KEY not in text:
        return ""
    try:
        parsed = json.loads(text)
    except (ValueError, TypeError, RecursionError):
        return ""
    # Whichever key the map ended up under: a tool that owns the ordinary name
    # keeps it, and the sentence has to name the one the model will find.
    ours = our_key_in(parsed)
    if not ours:
        return ""
    return shortening_sentence(narrowing, key=ours)


def completeness_notice(
    text: str,
    *,
    narrowing: Sequence[str] = (),
    bounds: Sequence[str] = (),
    args: Mapping[str, Any] | None = None,
    cut: int = 0,
    shortened: bool = False,
    original: str | None = None,
) -> str:
    """The line under an answer known to be partial, or ``""`` (``schemas.answer_completeness``).

    Read off the answer as the model reads it, before any notice is appended:
    its own paging words and counts, the call's bounding arguments, and the
    characters the platform left out of it. An answer whose completeness
    cannot be read gets nothing. A reading that fails costs the call nothing
    and is logged. ``shortened`` says the platform shortened the answer as a
    document; the line is then read off the ``original`` when it is at hand,
    exactly as the guardrail measured the room it kept for it
    (``answer_completeness.shortened_line_room``).
    """
    from malspark.schemas.answer_completeness import completeness_line
    from malspark.schemas.evidence import parse_structured

    read = original if shortened and original is not None else text
    try:
        return completeness_line(
            parse_structured(read),
            narrowing=narrowing,
            bounds=() if shortened else bounds,
            args=args,
            cut=cut,
            text_chars=len(read),
            platform_shortened=shortened,
        )
    except Exception as exc:  # noqa: BLE001 — a notice is never worth a lost call
        logger.warning("completeness of a tool answer could not be read: %s", exc)
        return ""


# What both notices say on the call before the loop ends. One sentence, in one
# place, because the model reads it from whichever branch it lands in.
_ENDING_SENTENCE = (
    " One more call that is not run because it repeats one already answered ends this "
    "analysis and what you have gathered is written up as it stands."
)
# The same for a loop whose calls do run and bring nothing new, and for one
# call whose answer may be waited for.
_STALL_SENTENCE = (
    " One more unchanged answer to a repeated call ends this analysis and what you have "
    "gathered is written up as it stands."
)
_LONG_STALL_SENTENCE = (
    " One more unchanged answer to this call ends this analysis and what you have gathered "
    "is written up as it stands."
)


def _do_something_else(tool: str, narrowing: Sequence[str]) -> str:
    """The half of both notices that says what to do instead.

    The arguments are the ones the tool's own schema offers for narrowing or
    paging an answer — ``limit``, ``offset`` and ``pattern`` for ``strings`` —
    so the sentence names what this tool can actually be asked differently
    rather than a hint written for one tool and repeated at every other. The
    shortening notice reads the same list, so one tool has one answer to the
    question however the model arrives at it.
    """
    from malspark.agents.output_shortening import narrowing_arguments

    named = ", ".join(f"`{name}`" for name in narrowing_arguments(narrowing))
    if named:
        return f"narrow it with {named}, or call another tool."
    return "call it with different arguments, or call another tool."


def repeat_notice(
    tool: str,
    entry_id: str,
    narrowing: Sequence[str] = (),
    *,
    last_warning: bool = False,
    cut: bool = False,
) -> str:
    """What the model is told instead of the same answer a third time.

    Said only of a settled answer nothing on its server can have changed since
    (``RepeatGuard.answered_by``), and it says so: that is why the call was
    not run.

    No tool ran, so no id is handed out: the call is filed as a repeat of the
    entry named here (``EvidenceRecorder.record_repeat``), counted apart from
    the calls that ran, and the model cites the earlier entry. It was once
    recorded as a successful call — ``ok=true``, ``duration_ms=0`` — which
    inflated the report's count of calls made and gave the model a citable
    evidence id whose entry held no evidence.

    ``last_warning`` carries the same sentence the served notice carries, for
    the same reason: the call before the last one is where saying it can still
    change what the model does.

    It says what the model already has: the ledger id that holds the answer,
    and how to read it again and page through it where the conversation no
    longer shows it. ``cut`` says that entry holds a cut answer, which is
    finished and not complete.
    """
    state = "was finished, though it was cut to fit" if cut else "is complete"
    return (
        f"You already called {tool} with these arguments; the result is in [{entry_id}]. "
        f"It was not run again: that answer {state}, and no call that "
        "may change what the tool reads has run since. Do not call it again with these arguments; "
        f"{_do_something_else(tool, narrowing)}{_read_it_again(entry_id)}"
        f"{_ENDING_SENTENCE if last_warning else ''}"
    )


def unchanged_notice(
    tool: str,
    entry_id: str,
    times: int,
    narrowing: Sequence[str] = (),
    *,
    pending: bool = False,
    usual: str = "",
    last_warning: str = "",
) -> str:
    """The fact under a third or later equal answer in a row to one call that ran.

    ``times`` counts the answers, the one above included; ``entry_id`` holds
    the first of them. A ``pending`` one is sent nowhere else: asking again is
    how its answer is fetched, and ``usual`` says how long that took before in
    the run (:func:`usual_wait`). ``last_warning`` is the sentence of the one
    before the loop ends as stalled.
    """
    said = (
        f"{tool} with these arguments has given the same answer {times} times in a row, "
        f"the first in [{entry_id}]."
    )
    if pending:
        return f"{said}{usual}{last_warning}"
    return f"{said} For something new, {_do_something_else(tool, narrowing)}{last_warning}"


def _a_time(seconds: float) -> str:
    """``seconds`` as a reader says it: in seconds below two minutes, else in minutes."""
    if seconds < 120:
        whole = max(1, round(seconds))
        return f"{whole} second{'' if whole == 1 else 's'}"
    return f"{round(seconds / 60)} minutes"


def usual_wait(tool: str, took: Sequence[float], waited: float) -> str:
    """How long the finished waits for ``tool`` took in this run, and this one so far; or nothing.

    ``took`` is each finished wait in seconds, shortest first, the middle one
    said as the usual one. A fact and no advice: the call may be made again
    at any time.
    """
    if not took:
        return ""
    usual, longest = _a_time(took[(len(took) - 1) // 2]), _a_time(took[-1])
    if len(took) == 1:
        before = f"one call of {tool} that was pending had its finished answer {usual}"
        after = "after it was first made"
    else:
        before = f"{len(took)} calls of {tool} that were pending had their finished answer {usual}"
        after = "after they were first made" + (
            f", the longest {longest}" if longest != usual else ""
        )
    return f" Earlier in this run {before} {after}; this call was first made {_a_time(waited)} ago."


def _read_it_again(entry_id: str) -> str:
    """The sentence of a refusal that says where the answer is kept and how to page it."""
    from malspark.agents.tool_answer_clearing import READ_EVIDENCE_TOOL

    return (
        f" The ledger keeps it under {entry_id}: where this conversation shows it as "
        f"[cleared {entry_id}], call {READ_EVIDENCE_TOOL} with evidence_id {entry_id}, and "
        "pass offset and limit to page through a long answer."
    )


def served_repeat_notice(
    tool: str,
    entry_id: str,
    narrowing: Sequence[str] = (),
    *,
    last_warning: bool = False,
    failed: bool = False,
    fresh: bool = False,
    runs_again: bool = False,
    holds_less: bool = False,
) -> str:
    """The steering appended to the second identical call, which is still served.

    The answer is above it: this is a note, not a refusal. Said here because a
    model that is going to ask a third time has already decided to by the time
    the third call is made, and one turn earlier it still has a step to spend
    on something else.

    ``last_warning`` is the second such notice in one loop, where the sentence
    stops being advice: the next repeated call ends the loop and the analyst
    writes its answer from what it has. ``failed`` is the second call raising
    as the first did, where what is above is a failure and so is the entry it
    points at, and the sentence says so instead of calling it an answer.
    ``fresh`` is a second call answered from the ledger, whose next identical
    call still runs fresh once (:func:`with_fresh_run`): the pointer comes
    after that run. ``runs_again`` is a call the guard will run however often
    it is asked (``RepeatGuard.answered_by``), of which no refusal is
    announced. ``holds_less`` says the entry holds less of the answer than is
    shown above, each having been cut to the room there was.
    """
    what_happened = (
        f"This call to {tool} failed the same way before, in [{entry_id}]"
        if failed
        else (
            f"This is the second call to {tool} with these arguments and "
            + (
                f"it gave the same answer as in [{entry_id}], which holds less of it"
                if holds_less
                else f"the answer above is also in [{entry_id}]"
            )
        )
    )
    other = _do_something_else(tool, narrowing)
    if runs_again:
        return f"{what_happened}. For something new, {other}"
    refused = (
        "After that fresh run it will not be run while nothing changes on its server"
        if fresh
        else "A third will not be run while nothing changes on its server"
    )
    return f"{what_happened}. {refused}: {other}{_ENDING_SENTENCE if last_warning else ''}"


# The question a call is answered with when an argument's value is the name of
# its own parameter. A static analyst sent ``strings`` the pattern
# ``"\"pattern\""`` twice — the parameter's name, quoted — which searched for
# the word "pattern", matched eleven noise runs past the page it asked for, and
# spent two of its repeats on it. The call is not run and the argument is not
# rewritten: the model is asked for the value it meant.
SELF_NAMED_ARGUMENT_CODE = "tool.argument_names_its_parameter"

# The ways a value can be nothing but the name of its parameter: the name, or
# the name in the placeholder brackets a template or a schema example writes it
# in. One pair of quotes around the whole value is read off first, the way the
# tool servers read it.
_PLACEHOLDER_FORMS = ("{}", "<{}>", "{{{}}}", "${{{}}}", "[{}]")


def _names_its_parameter(name: str, value: Any) -> bool:
    from malspark.tools.arguments import unquoted

    if isinstance(value, list):
        return bool(value) and all(_names_its_parameter(name, item) for item in value)
    if not isinstance(value, str):
        return False
    read = unquoted(value).strip().lower()
    return any(read == form.format(name.lower()) for form in _PLACEHOLDER_FORMS)


def self_named_arguments(kwargs: dict[str, Any]) -> list[tuple[str, Any]]:
    """``(name, value)`` for each argument whose value is only its own parameter's name."""
    return [(name, value) for name, value in kwargs.items() if _names_its_parameter(name, value)]


def self_named_notice(tool: str, found: Sequence[tuple[str, Any]]) -> str:
    """What the model is told instead of an answer to a call that named its own parameters."""
    listed = "; ".join(f"`{name}` is {json.dumps(value)}" for name, value in found)
    return (
        f"{tool} was not run: {listed}, which is the name of the parameter itself and not a "
        "value for it. Call it again with the value you mean, or leave the argument out."
    )


def record_tools(
    tools: list[Any],
    recorder: EvidenceRecorder,
    repeats: RepeatGuard | None = None,
    repairs: ArgumentRepairs | None = None,
    context_budget: Any | None = None,
    on_question: Callable[[str], None] | None = None,
    image_range: Callable[[], ImageRange | None] | None = None,
    earlier: Callable[[], Sequence[Any]] | None = None,
    imports: Callable[[Any, str], str] | None = None,
    listings: ListingNotes | None = None,
) -> list[BaseTool]:
    """Every tool, each writing its call to ``recorder`` and stamping the id.

    ``on_question`` is told the code of every question a call is answered with
    instead of being run, so the run summary counts what the model was asked.
    ``image_range`` answers, when a call failed, the loaded image's range by
    the facts the run holds (``agents.image_range``): a failed call given an
    address outside it is told so. A failed call is told of the other tools of
    ``tools`` that could answer it (``agents.failed_call_notes``), read against
    this loop's entries and the agent's ``earlier`` ones. ``imports`` answers what
    stands beside an entry's answer, held to the sample's import table: the names
    in it the table does not list (``agents.import_names``). ``listings`` answers
    what the pack's function index states at the addresses a code listing names
    and of the address a call asks about (``agents.listing_notes``).
    """
    from malspark.agents.failed_call_notes import offered_tools

    offered = offered_tools(tools)
    return [
        _record_tool(
            tool,
            recorder,
            repeats,
            repairs,
            context_budget,
            on_question,
            image_range,
            offered,
            earlier,
            imports,
            listings,
        )
        for tool in tools
    ]


def _record_tool(
    tool: Any,
    recorder: EvidenceRecorder,
    repeats: RepeatGuard | None = None,
    repairs: ArgumentRepairs | None = None,
    context_budget: Any | None = None,
    on_question: Callable[[str], None] | None = None,
    image_range: Callable[[], ImageRange | None] | None = None,
    offered: Sequence[OfferedTool] = (),
    earlier: Callable[[], Sequence[Any]] | None = None,
    imports: Callable[[Any, str], str] | None = None,
    listings: ListingNotes | None = None,
) -> Any:
    """One tool, rebuilt so its result is recorded and stamped.

    Fail-safe in both directions: a tool this cannot rebuild faithfully is
    returned exactly as it was, and a tool that raises is recorded as a failed
    entry whose error text goes back to the model rather than being turned
    into an exception the loop has to survive. The one exception handed on
    after it is filed is :class:`SampleNotOpened`, which ends the loop.
    """
    from langchain_core.tools import StructuredTool

    from malspark.agents.output_shortening import bounding_arguments, narrowing_arguments
    from malspark.agents.server_names import (
        ServerNamedTool,
        given_at_default,
        server_names,
        to_server_names,
    )
    from malspark.agents.tool_pinning import (
        declared_facts_of,
        declared_name_of,
        declared_source_of,
        server_of,
    )
    from malspark.core.declared_reading import with_arguments_at_default

    func = getattr(tool, "func", None)
    coroutine = getattr(tool, "coroutine", None)
    args_schema = getattr(tool, "args_schema", None)
    if (func is None and coroutine is None) or args_schema is None:
        return tool

    name = str(getattr(tool, "name", "") or "unknown")
    server = server_of(tool) or None
    # Where the tool's declaration lives (``core.tool_declarations``), read
    # from the tool itself as it was built and written on every entry.
    source = declared_source_of(tool)
    # The name its server declares it under (the original, where the request
    # offers it renamed): the declaration is read by that name, never by taking
    # a prefix off the offered one.
    declared_name = declared_name_of(tool)
    # What the tool declares about itself, read once for every call it makes.
    facts = declared_facts_of(tool)
    # What its own MCP server said of it when it was attached, kept on each
    # entry beside the declaration (``core.declared_reading.with_hints``).
    from malspark.agents.tool_pinning import SERVER_HINTS_METADATA_KEY

    hints = (getattr(tool, "metadata", None) or {}).get(SERVER_HINTS_METADATA_KEY)
    # By the server's names (``agents.server_names``), as every call below is.
    accepted = server_names(args_schema)
    # What the tool does with a ``null`` (``agents.null_arguments``): when it
    # drops or withholds any, the boundary names each such field of a call.
    null_rules = rules_of(args_schema)
    # The boundary reads every call of a tool that has an argument model: it
    # also names the arguments the tool's schema does not name.
    notes_nulls = bool(null_rules) or bool(accepted) or hasattr(args_schema, "model_fields")

    # The arguments of this tool that reach a part its answer left out, read
    # off the same schema the model was offered. Per tool rather than per call:
    # what narrows an answer is a property of the tool, and every notice that
    # tells the model to ask differently names this one list — a model told to
    # narrow with one set of arguments on one turn and another set on the next
    # is being given two accounts of the same tool. The guardrail that shortens
    # an answer reserves room for the sentence naming exactly these.
    narrowing = narrowing_arguments(accepted)
    # Of those, the ones that bound how many rows come back: a call that passed
    # one and got a list exactly that long is told its page is full.
    bounds = bounding_arguments(accepted)
    # The read-again tool (``agents.tool_answer_clearing``): its answer is
    # another entry's, filed as a repeat of it.
    from malspark.agents.tool_answer_clearing import READS_EVIDENCE

    reads_evidence = bool((getattr(tool, "metadata", None) or {}).get(READS_EVIDENCE))
    # Whether the tool changes nothing and answers the same (``answers_again``).
    # The read-again tool reads the ledger and nothing else.
    from malspark.agents.tool_pinning import answers_again

    reads_only = reads_evidence or answers_again(tool)
    # What may be answered from the ledger before a call runs, by the tool's
    # declaration alone (``_from_the_ledger``): a call of a tool that reads one
    # whole function, and the tools whose calls an aggregate's answer stands in
    # for. Neither for a tool that may change state or that declares nothing.
    from malspark.core.undeclared_tools import reads_a_whole_function

    whole_read = reads_only and reads_a_whole_function(facts)
    covers = tuple(str(n) for n in getattr(facts, "aggregate_of", None) or ()) if reads_only else ()
    held_from = str(server or source or "")
    # What any agent of the job may have changed on each server
    # (``schemas.evidence.ServerChanges``), shared by every guard of the run.
    # A counter that keeps none cannot say what another agent changed: then
    # nothing is held and every read runs.
    shared = getattr(recorder.counter, "changes", None)
    changes = shared if isinstance(shared, ServerChanges) else None
    # Whether an identical call by any agent of the job, in any round, is
    # answered from the entry that holds its answer (``_from_the_job``): by its
    # server's hints, which a declaration may only veto
    # (``tool_pinning.answers_the_job_again``), never for the read-again tool,
    # whose answer is another entry's already. The answers
    # are the job's own (``schemas.evidence.JobAnswers``); a counter that
    # keeps none, or no change count, holds nothing and every call runs.
    from malspark.agents.tool_pinning import answers_the_job_again

    kept = getattr(recorder.counter, "answers", None)
    job = kept if isinstance(kept, JobAnswers) and changes is not None else None
    for_the_job = job is not None and not reads_evidence and answers_the_job_again(tool)
    # What the job keys a call by: the name its source declares the tool
    # under, so a tool offered renamed to one agent is the same tool.
    job_name = declared_name or name
    # The server handle the tool calls through, and whether that server
    # exposes no tool that may change it (``tool_pinning.server_handle_of``):
    # an answer is served to a call through another handle only then.
    from malspark.agents.tool_pinning import server_changes_nothing, server_handle_of

    handle = server_handle_of(tool)
    one_view = server_changes_nothing(tool)
    # Which calls an answer served from an earlier entry left a fresh run
    # owed to (``RepeatGuard.takes_fresh_run``): the loop's guard, or, for a
    # tool recorded without one, a guard of this tool's own that keeps only
    # that.
    fresh_runs = repeats if repeats is not None else RepeatGuard()
    # Whether a failed call is held against the loaded image's range: the tool
    # declares an address argument and that it does not run the sample's code.
    from malspark.agents.image_range import locates_in_image, out_of_image_note

    locates = image_range is not None and locates_in_image(facts)

    # What a failed call is told of the tools that could answer it.
    from malspark.agents.failed_call_notes import handed_out_note, other_readers_note
    from malspark.agents.import_names import answer_note

    itself = next((o for o in offered if o.name == name), None)
    schema_says: OfferedArguments | None = None
    if listings is not None:
        from malspark.agents.listing_notes import offered_arguments, offers_code

        beside_code = itself is not None and offers_code(offered, itself.source)
        schema_says = offered_arguments(args_schema, beside_code)

    def _outside(kwargs: dict[str, Any], said: str) -> str:
        if not locates or image_range is None:
            return ""
        return out_of_image_note(facts, kwargs, image_range())

    def _readers(kwargs: dict[str, Any], said: str) -> str:
        return other_readers_note(itself, offered, said) if itself is not None else ""

    def _handed_out(kwargs: dict[str, Any], said: str) -> str:
        if itself is None:
            return ""
        entries = [*(earlier() if earlier is not None else ()), *recorder.entries]
        return handed_out_note(itself, offered, kwargs, said, entries)

    def _notes(kwargs: dict[str, Any], said: str) -> list[str]:
        """What the platform adds to a failed call: each note that has something to say.

        Each is read on its own: one that cannot be read costs no other.
        """
        found: list[str] = []
        for read in (_outside, _readers, _handed_out):
            try:
                note = read(kwargs, said)
            except Exception as exc:  # noqa: BLE001 — a note is never worth a lost call
                logger.debug("a note on a failed '%s' was not read (%s).", name, exc)
                continue
            if note:
                found.append(note)
        return found

    def _beside_failure(kwargs: dict[str, Any], said: str, noted: list[str]) -> Callable[[], str]:
        """The failure note for this call (``EvidenceRecorder.record``), kept in ``noted``."""

        def _note() -> str:
            note = "; ".join(_notes(kwargs, said))
            noted.append(note)
            return note

        return _note

    def _beside_answer(entry: LedgerEntry, text: str) -> str:
        """What the platform says beside an answer's names and grades (``agents.import_names``)."""
        try:
            note = answer_note(text, None) if imports is None else imports(entry, text)
        except Exception as exc:  # noqa: BLE001 — a note is never worth a lost call
            logger.debug("the note beside '%s' was not read (%s).", name, exc)
            note = ""
        named = f"\n\n[platform] {note}" if note else ""
        return f"{named}{_beside_listing(entry, text)}"

    def _beside_listing(entry: Any, text: str) -> str:
        """What the function index states at the addresses a listing names or a call asks about.

        (``agents.listing_notes``.) A shorter note, and one without its lists of texts, where
        the conversation has not the room of a whole one, and none where it has no room for
        that either.
        """
        from malspark.agents.listing_notes import LISTS_SIZES, NOTE_SIZES
        from malspark.llm.context_window import ContextBudget

        if listings is None or entry is None:
            return ""
        room = context_budget if isinstance(context_budget, ContextBudget) else None
        try:
            limit = next(
                (n for n in NOTE_SIZES if room is None or room.room_for(n, recorder.agent)), 0
            )
            lists = next(
                n
                for n in LISTS_SIZES
                if not n or room is None or room.room_for(limit + n, recorder.agent)
            )
            note = listings.note(entry, text, limit, schema_says, lists) if limit else ""
        except Exception as exc:  # noqa: BLE001 — a note is never worth a lost call
            logger.debug("the note on the listing of '%s' was not read (%s).", name, exc)
            return ""
        return f"\n\n[platform] {note}" if note else ""

    def _charged(line: str, reserved: bool = False) -> str:
        """``line``, charged to this agent's conversation: it enters it beside the answer.

        Not where the guardrail kept the line's room for this call's answer
        (``reserved``, ``context_window.note_answer_line_room``): beside a text
        cut or a summary (``answer_completeness.cut_line_room``) or from a
        shortening's target (``answer_completeness.shortened_line_room``).
        """
        from malspark.llm.context_window import ContextBudget

        if line and not reserved and isinstance(context_budget, ContextBudget):
            context_budget.charge(len(line), recorder.agent)
        return line

    def _the_room_is_gone(kwargs: dict[str, Any]) -> str | None:
        """The line a call gets once this agent's conversation has no room left.

        The first answer that would not fit was met by the guardrail, which
        told the model so in a sentence and ended this agent's tool phase. From
        here the tool is **not run**: running it would spend a server's time on
        an answer with nowhere to go, and repeating the sentence would pay a
        few hundred characters a round to say a thing already said. What a
        model that asks anyway gets is one short charged line, and the
        run-state block carries the same fact every turn at no cumulative cost.

        The ask is filed as the guard's answer (``record_guard_answer``): no
        tool ran, and the entry holds no evidence a report could cite.
        """
        from malspark.llm.context_window import TOOL_PHASE_ENDED_NOTICE, ContextBudget

        if not isinstance(context_budget, ContextBudget):
            return None
        if not context_budget.out_of_room(recorder.agent):
            return None
        if not context_budget.room_for(len(TOOL_PHASE_ENDED_NOTICE), recorder.agent):
            # Not even a line fits. Handing one over anyway is how a loop that
            # had already stopped being given answers walked past the window a
            # word at a time.
            said = ""
        else:
            context_budget.charge(len(TOOL_PHASE_ENDED_NOTICE), recorder.agent)
            said = TOOL_PHASE_ENDED_NOTICE
        recorder.record_guard_answer(
            tool=name,
            args=kwargs,
            server=server,
            source=source,
            declared_name=declared_name,
            said=said,
        )
        return said

    # The self-named calls the model was asked about in this loop. The question
    # is put once: the same call after it is the model's answer that it meant
    # the word, and runs.
    asked_about: set[str] = set()

    def _names_its_own_parameter(kwargs: dict[str, Any]) -> str | None:
        """The question for a call whose argument is its own parameter's name, if it is one.

        Not run, and filed as the guard's answer (``record_guard_answer``): no
        tool ran and no earlier entry holds an answer to it, so the entry holds
        no evidence a report could cite. The model is told which argument and
        why, and the value is left exactly as it wrote it. Asked once: a
        sample may well hold the word, so the same call made again runs.
        """
        found = self_named_arguments(kwargs)
        if not found:
            return None
        key = RepeatGuard._key(name, kwargs)
        if key in asked_about:
            return None
        asked_about.add(key)
        logger.warning(
            "%s: %s was not run; its argument names its own parameter (%s).",
            recorder.agent,
            name,
            ", ".join(argument for argument, _value in found),
        )
        if on_question is not None:
            try:
                on_question(SELF_NAMED_ARGUMENT_CODE)
            except Exception as exc:  # noqa: BLE001 — a count never costs a call
                logger.debug("the question was not counted (%s).", exc)
        notice = self_named_notice(name, found)
        recorder.record_guard_answer(
            tool=name,
            args=kwargs,
            server=server,
            source=source,
            declared_name=declared_name,
            said=notice,
        )
        return notice

    def _mark_now() -> Any:
        """The server's change mark now, where an identical call may be pointed at its answer.

        ``None`` for a tool that may change state, or that nothing says is
        read-only: each of its calls may do or answer something else, so it
        runs. ``None`` too for the read-again tool: it is what brings back an
        answer the conversation no longer shows.
        """
        if changes is None or not reads_only or reads_evidence:
            return None
        return changes.mark(held_from)

    def _already_answered(kwargs: dict[str, Any]) -> str | None:
        """What a call is answered with that already has its answer (``RepeatGuard.answered_by``)."""
        if repeats is None:
            return None
        first = repeats.answered_by(name, kwargs, _mark_now())
        if first is None:
            return None
        # An earlier chunk's call, asked for the first time in this
        # conversation: answered with the result that call recorded, not run
        # and not a repeat.
        recorded = repeats.recorded_answer(name, kwargs)
        if recorded is not None:
            repeats.new_answer()
            earlier, _text = recorded
            fresh = repeats.may_run_fresh(name, kwargs)
            filed = recorder.record_repeat(
                tool=name,
                args=kwargs,
                server=server,
                source=source,
                declared_name=declared_name,
                first=earlier,
                said=with_fresh_run(
                    earlier_chunk_sentence(name, earlier, origin=repeats.origin_of(earlier)),
                    fresh,
                    reads_only=reads_only,
                ),
            )
            repeats.owe_fresh_run(name, kwargs)
            # Charged whole: this answer went through no guardrail now.
            answer = earlier_chunk_answer(
                name,
                *recorded,
                narrowing,
                origin=repeats.origin_of(earlier),
                args=kwargs,
                cut=repeats.recorded_cut(earlier),
                charge=_charged,
                fresh=fresh,
                reads_only=reads_only,
            )
            return f"{answer}{_charged(_beside_listing(filed, _text))}"
        if not repeats.first_touch_of_seed(name, kwargs):
            repeats.note_repeat(refused=True)
        notice = repeat_notice(
            name,
            first,
            narrowing,
            last_warning=repeats.warning_of_the_end(),
            cut=bool(recorder.cut_of(first) or repeats.recorded_cut(first)),
        )
        # Filed as a repeat of the entry that holds the answer, and the model
        # is handed the notice with no id of its own: an id here would be one
        # a report could cite for evidence that does not exist.
        recorder.record_repeat(
            tool=name,
            args=kwargs,
            server=server,
            source=source,
            declared_name=declared_name,
            first=first,
            said=notice,
        )
        return notice

    def _note(
        kwargs: dict[str, Any],
        entry_id: str,
        text: str,
        *,
        entry: LedgerEntry | None = None,
        end: int = 0,
        held: float = math.inf,
        mark: Any = None,
        fresh: bool = False,
        pending: bool = False,
        waited_for: bool = False,
    ) -> None:
        """Tell the guard what the call answered, however it turned out.

        A call that raised is a call. Counting only the ones that returned left
        a tool that throws on the same arguments — an unreachable server, a
        path the sidecar will never read — free to be re-run for the whole step
        budget with nobody told. ``entry`` is the call's own, with its answer
        as the tool gave it (:func:`_with_its_whole_answer`), ``None`` for an
        answer served from an earlier one, which is settled or it would not
        have been served. ``text`` is the answer as the tool gave it
        (:func:`_as_given`), ``end`` where a page of it ends and ``held`` how
        much of it was shown and is in the entry: nothing of one the
        conversation had no room for, which the model never read, so it is not
        pointed at.
        ``fresh`` is a fresh run that answered (``RepeatGuard.note``),
        ``pending`` and ``waited_for`` what the caller read of the answer
        (:func:`awaits_its_answer`, :func:`may_be_waited_for`).
        """
        if repeats is None:
            return
        # An answer filed as a repeat holds only a note; the listing it
        # repeats is the settled answer.
        repeat = entry is not None and entry.repeated_of is not None
        settled = not pending and (
            entry is None or repeat or holds_a_settled_answer(entry, deep=True)
        )
        repeats.note(
            name,
            kwargs,
            entry_id,
            text=text,
            end=end,
            held=held,
            settled=held > 0 and settled,
            waited_for=waited_for,
            mark=None if reads_evidence else mark,
            ran=entry is not None,
            fresh=fresh,
            reads_only=reads_only,
        )
        # A call that may change its server's state makes every earlier
        # loop's answer from that server stale.
        if entry is not None and not reads_only:
            repeats.forget_seeds(server or source or "")

    def _from_the_ledger(kwargs: dict[str, Any]) -> str | None:
        """The answer a whole-function read gets from an entry that provably holds it, if one does.

        Two entries do: an identical earlier call of this tool, and an earlier
        call of a tool on the same server that declares itself the aggregate of
        this one (``ToolFacts.aggregate_of``) and whose answer holds this
        address's function as a member, under the same declared roles
        (``member_request``, ``aggregate_members``). Each holds the answer
        whole: the call answered, settled, uncut and unshortened, and no call
        that may change state, by this agent or any other, started or ended on
        the server since its read started (``ServerChanges``). No
        tool runs. The model reads the held text exactly as the entry recorded
        it, stamped with that entry's id and told it came from an earlier
        call; the call is filed as a repeat of that entry and counted as an
        identical call that ran is. Where the conversation has no room for the
        text, the tool runs and its guardrail decides, as for any call.
        """
        if repeats is None or not whole_read or changes is None:
            return None
        mark = changes.mark(held_from)
        found = repeats.held_answer(held_from, name, kwargs, mark)
        if found is not None:
            holder, text = found
            said = held_answer_sentence(name, holder)
        else:
            request = member_request(facts, kwargs)
            member = (
                repeats.held_member(held_from, declared_name, *request, mark) if request else None
            )
            if request is None or member is None:
                return None
            holder, text, holder_tool = member
            # A member is a whole answer to this call only where nothing in it
            # reads as partial to this call's own arguments.
            if shortened_notice(text, narrowing=narrowing) or completeness_notice(
                text, narrowing=narrowing, bounds=bounds, args=kwargs
            ):
                return None
            said = held_member_sentence(name, holder, holder_tool, request[0])
        if not recorder.filed(holder) or recorder.entry_failed(holder):
            return None
        fresh = repeats.may_run_fresh(name, kwargs)
        said = with_fresh_run(said, fresh, reads_only=reads_only)
        shown = f"[{holder}]\n{fenced(holder, text)}\n\n{said}"
        from malspark.llm.context_window import ContextBudget

        if isinstance(context_budget, ContextBudget) and not context_budget.room_for(
            len(shown), recorder.agent
        ):
            return None
        repeated = _served_again(kwargs)
        filed = recorder.record_repeat(
            tool=name,
            args=kwargs,
            server=server,
            source=source,
            declared_name=declared_name,
            first=holder,
            said=said,
        )
        times = _times_given(kwargs, text)
        _note(kwargs, holder, text, mark=_mark_now())
        repeats.owe_fresh_run(name, kwargs)
        # Charged whole: this answer went through no guardrail now.
        answer = _charged(f"{shown}{_steering(kwargs, repeated, times, fresh=fresh)}")
        return f"{answer}{_charged(_beside_listing(filed, text))}"

    def _from_the_job(kwargs: dict[str, Any]) -> str | None:
        """The answer an identical call of the job already holds, from its entry, if one does.

        For a tool that answers an identical call of the job the same
        (``for_the_job``): an earlier call of any agent of the job, in any
        round, with the same arguments on the same server, whose entry holds
        the answer whole (answered, settled, uncut, unshortened and not
        partial to its own arguments), and, for a whole-function read, a call
        of a tool on the same server whose declaration names this one among
        those it aggregates (``ToolFacts.aggregate_of``) and whose answer
        holds this address's function whole. Not once a call that may change
        state, by any agent, started or ended on the server since the read
        started (``ServerChanges``). No tool runs: the model reads the held
        text exactly as the entry recorded it, stamped with that entry's id
        and told it is that entry's answer; the call is filed as a repeat of
        that entry and counted by this loop's guard as an identical call that
        ran is. Where the conversation has no room for the text, the tool runs
        and its guardrail decides, as for any call.
        """
        if not for_the_job or job is None or changes is None:
            return None
        mark = changes.mark(held_from)
        found = job.held(held_from, ("call", RepeatGuard._key(job_name, kwargs)), mark)
        if found is not None:
            holder, text, _holder_tool, holder_agent, holder_handle, holder_quiet = found
            said = job_answer_sentence(name, holder, holder_agent)
        else:
            request = member_request(facts, kwargs) if whole_read else None
            member = job.held(held_from, ("member", job_name, *request), mark) if request else None
            if request is None or member is None:
                return None
            holder, text, holder_tool, _holder_agent, holder_handle, holder_quiet = member
            # A member is a whole answer to this call only where nothing in it
            # reads as partial to this call's own arguments.
            if shortened_notice(text, narrowing=narrowing) or completeness_notice(
                text, narrowing=narrowing, bounds=bounds, args=kwargs
            ):
                return None
            said = held_member_sentence(name, holder, holder_tool, request[0])
        # Another handle of the server is another session of it (a per-loop
        # replica), whose state may differ from the one that read the answer:
        # served across handles only by a server that changes nothing at all,
        # as both the handle that read it and the one asking say.
        if holder_handle != handle and not (one_view and holder_quiet):
            return None
        fresh = fresh_runs.may_run_fresh(name, kwargs)
        said = with_fresh_run(said, fresh, reads_only=reads_only)
        shown = f"[{holder}]\n{fenced(holder, text)}\n\n{said}"
        from malspark.llm.context_window import ContextBudget

        if isinstance(context_budget, ContextBudget) and not context_budget.room_for(
            len(shown), recorder.agent
        ):
            return None
        repeated = _served_again(kwargs)
        filed = recorder.record_repeat(
            tool=name,
            args=kwargs,
            server=server,
            source=source,
            declared_name=declared_name,
            first=holder,
            said=said,
        )
        times = _times_given(kwargs, text)
        _note(kwargs, holder, text, mark=_mark_now())
        fresh_runs.owe_fresh_run(name, kwargs)
        # Charged whole: this answer went through no guardrail now.
        answer = _charged(f"{shown}{_steering(kwargs, repeated, times, fresh=fresh)}")
        return f"{answer}{_charged(_beside_listing(filed, text))}"

    def _hold(
        kwargs: dict[str, Any],
        entry: LedgerEntry,
        text: str,
        *,
        partial: bool,
        not_shown: int | None,
        cut: int | None,
        whole: str | None,
        mark: Any,
    ) -> None:
        """Keep the answer this call's entry holds whole, for a later read it provably covers.

        Only an answer the model read whole and the entry holds byte for byte:
        settled (``holds_a_settled_answer``), no repeat, nothing cut,
        shortened or left out, no line under it saying it is partial, and,
        for a whole-function read, a listing (:func:`whole_code`). ``mark`` is
        the server's change mark when the read started: a call that may change
        state, by any agent, that started or ended while it ran leaves nothing
        held. Held for this loop's guard (a whole-function read, an
        aggregate's members) and, for a tool that answers the job the same,
        for every agent of the job (``_from_the_job``).
        """
        from malspark.schemas.answer_completeness import platform_cut

        in_loop = repeats is not None and (whole_read or covers)
        if not (in_loop or for_the_job) or mark is None or changes is None:
            return
        if changes.mark(held_from) != mark:
            return
        if partial or not_shown is not None or cut or whole is not None:
            return
        if entry.repeated_of or entry.truncated or platform_cut(entry) or entry.output != text:
            return
        # Settled as this loop reads it (the top level), and, for any agent
        # of the job, at every depth (``holds_a_settled_answer``).
        in_loop = in_loop and holds_a_settled_answer(entry)
        to_the_job = for_the_job and job is not None and holds_a_settled_answer(entry, deep=True)
        # An empty or prose answer to a whole-function read is one a retry
        # may well better (a live run's first decompile answered nothing and
        # its identical second call the function): only a listing is held.
        listing = whole_read and whole_code(text)
        if in_loop and listing and repeats is not None:
            repeats.hold_answer(held_from, name, kwargs, entry.id, text, mark)
        if to_the_job and job is not None and (listing or not whole_read):
            job.hold(
                held_from,
                ("call", RepeatGuard._key(job_name, kwargs)),
                entry.id,
                text,
                name,
                recorder.agent,
                mark,
                handle=handle,
                quiet=one_view,
            )
        if covers and (in_loop or to_the_job):
            read = aggregate_members(facts, kwargs, text)
            if read is not None:
                roles, members = read
                if in_loop and repeats is not None:
                    repeats.hold_members(held_from, name, covers, roles, members, entry.id, mark)
                if to_the_job and job is not None:
                    for member in covers:
                        for address, body in members.items():
                            job.hold(
                                held_from,
                                ("member", member, address, roles),
                                entry.id,
                                body,
                                name,
                                recorder.agent,
                                mark,
                                handle=handle,
                                quiet=one_view,
                            )

    def _starting() -> Any:
        """Note a call that is about to run on the job's change count; a read's mark, else ``None``.

        A call that may change state is counted as it starts and again as it
        ends (:func:`_ending`), so a read that ran beside it, by this agent or
        any other of the job, is never held whole (``_hold``) nor pointed at
        (``RepeatGuard.answered_by``). With no shared count nothing is noted
        and no read gets a mark.
        """
        if changes is None:
            return None
        if not reads_only:
            changes.bump(held_from)
            return None
        return changes.mark(held_from)

    def _ending() -> None:
        if changes is not None and not reads_only:
            changes.bump(held_from)

    def _served_again(kwargs: dict[str, Any]) -> str | None:
        """The entry of the last answer to a call that is served again, counted as a repeat.

        Asked before the call runs, so it sees the count the previous identical
        call left behind, and before the outcome is known, so a repeat that
        raises counts the same as one that returns: a tool that throws on the
        same arguments is the one case the guard exists for.
        """
        if repeats is None:
            return None
        repeated = repeats.repeat_of(name, kwargs)
        if repeated is not None:
            # An earlier chunk's failure, retried for the first time in this
            # conversation: served as a first call, with no steering.
            if repeats.first_touch_of_seed(name, kwargs):
                return None
            repeats.note_repeat()
        return repeated

    def _times_given(kwargs: dict[str, Any], text: str, end: int = 0) -> int:
        """How many times in a row the call has now answered ``text``; asked before :func:`_note`."""
        return repeats.equal_answers(name, kwargs, text, end) if repeats is not None else 1

    def _as_given(text: str, whole: str | None) -> str:
        """The answer as the tool gave it, which is what two answers are compared by.

        ``text`` is what the room of the conversation left of it. The room
        shrinks with every turn, so one answer is cut shorter each time.
        """
        return whole if whole is not None else text

    def _held(text: str, cut: int | None, not_shown: int | None = None) -> float:
        """How much of the answer its entry holds: all of it (``math.inf``), or what a cut left."""
        if not_shown is not None:
            return 0
        return len(text) if cut else math.inf

    def _steering(
        kwargs: dict[str, Any],
        repeated: str | None,
        times: int,
        *,
        failed: bool = False,
        fresh: bool = False,
        pending: bool = False,
        usual: str = "",
        waited_for: bool = False,
    ) -> str:
        """What is appended to an answer given before, and nothing to one that is new.

        Appended to what the model reads, not to the ledger: the entry records
        what the tool said, and the tool did not say this. Asked after the call
        was noted. ``times`` is how many times in a row the call has given this
        answer, ``fresh`` an answer from the ledger whose fresh run is open.
        A ``pending`` answer is steered nowhere: its call is to be made again,
        and it is told only how long that took before in this run (``usual``)
        and of the end its loop comes to. ``waited_for`` says
        which of the two limits that end is (:func:`may_be_waited_for`).
        """
        if repeats is None:
            return ""
        if times >= RepeatGuard.UNCHANGED:
            ends = ""
            if reads_only and not waited_for:
                ends = _STALL_SENTENCE if repeats.warning_of_a_stall() else ""
            elif repeats.warning_of_a_long_stall(name, kwargs):
                ends = _LONG_STALL_SENTENCE
            notice = unchanged_notice(
                name,
                repeats.first_of_the_equal(name, kwargs),
                times,
                narrowing,
                pending=pending,
                usual=usual,
                last_warning=ends,
            )
            return f"\n\n{notice}"
        if repeated is None or times < RepeatGuard.SERVED or pending:
            return ""
        notice = served_repeat_notice(
            name,
            repeated,
            narrowing,
            last_warning=repeats.warning_of_the_end(),
            failed=failed,
            fresh=fresh,
            runs_again=not fresh and repeats.answered_by(name, kwargs, _mark_now()) is None,
            # Another entry is named from here on only where it holds more.
            holds_less=repeats.repeat_of(name, kwargs) != repeated,
        )
        return f"\n\n{notice}"

    def _usual_wait(
        kwargs: dict[str, Any], started: float, *, pending: bool, finished: bool
    ) -> str:
        """Note a pending or finished answer; for a pending one, how long such calls took so far."""
        waits = getattr(recorder.counter, "waits", None)
        if waits is None:
            return ""
        tool, call = (server or source or "", declared_name or name), RepeatGuard._key(name, kwargs)
        if finished:
            waits.finished(tool, call, time.monotonic())
        if not pending:
            return ""
        since = waits.pending(tool, call, started)
        return usual_wait(name, waits.took(tool), time.monotonic() - since)

    def _takes_fresh_run(kwargs: dict[str, Any]) -> bool:
        """Whether this call is the fresh run an answer served from an earlier entry left owed.

        It runs past every layer that would answer it from the ledger and is
        recorded as a call that ran. It is a repeat of the loop, never a
        refused one: the refusals that end a loop are counted as before.
        """
        if not fresh_runs.takes_fresh_run(name, kwargs):
            return False
        if repeats is not None:
            repeats.note_repeat()
        return True

    def _was_repaired(kwargs: dict[str, Any]) -> str | None:
        """The arguments as the model wrote them, when this call was closed off."""
        if repairs is None:
            return None
        # Known by the arguments as they were closed off, before a number
        # among them was read without its quotes.
        given = {r.argument: r.given for r in current_call_nulls(recorder).repaired}
        return repairs.take(name, {**kwargs, **given})

    def _read_again(
        kwargs: dict[str, Any],
        started: float,
        wall_clock: float,
        text: str,
        repeated: str | None,
        cut: int | None,
        whole: str | None,
    ) -> str | None:
        """A read-again answer, filed and shown as a repeat of the entry it reads; ``None`` if unfiled.

        The way a repeated decompilation is filed: the entry is a repeat of
        the one that holds the answer, keeping only a note, so the ledger, the
        byte budget and the run's corpus hold the answer once and no second
        citable id exists; the model reads the answer under the original id.
        """
        from malspark.agents.tool_answer_clearing import read_again_note, same_page

        wanted = str(kwargs.get("evidence_id") or "").strip().lower()
        holder = recorder.holder_of(wanted)
        failed = recorder.entry_failed(holder)
        if not recorder.filed(holder):
            # An entry of the run's ledger outside this loop, where it reads one.
            outside = recorder.outside
            holder = str(outside.holder(wanted) or "") if outside is not None else ""
            if not holder:
                return None
            failed = bool(outside.failed(holder))
        entry = recorder.record(
            tool=name,
            args=kwargs,
            server=server,
            source=source,
            declared_name=declared_name,
            hints=hints,
            output=read_again_note(holder),
            ok=not failed,
            started_at=wall_clock,
            duration_ms=int((time.monotonic() - started) * 1000),
            repeated_of=holder,
            # No outside tool ran: the answer is the entry's it reads.
            ran=False,
            cut=cut,
        )
        paged = bool(kwargs.get("offset") or kwargs.get("limit"))
        given, end = _as_given(text, whole), 0
        if paged:
            given, end = same_page(given, text)
        times = _times_given(kwargs, given, end)
        _note(kwargs, holder, given, entry=entry, end=end, held=_held(text, cut))
        # A page read past what the entry stored is read by the model and by no
        # corpus entry yet: kept under its own key, so a value on it is found.
        if recorder.corpus is not None and paged:
            recorder.corpus.remember(
                f"{holder}@{kwargs.get('offset') or 0}+{kwargs.get('limit') or ''}", name, text
            )
        shortened = shortened_notice(text, narrowing=narrowing)
        # How complete the held answer is: the cut its first showing stated or
        # the cut this read made, whichever is more, and the paging arguments
        # of the tool that made it. Charged whole: the room this read's own
        # guardrail kept was for a line naming no argument.
        # An entry of the run's ledger outside this loop is its row there: its
        # cut and its arguments are that row's, and the tool that made it
        # offered this loop no narrowing.
        held = recorder.entry_of(holder)
        held_cut = recorder.cut_of(holder)
        outside_row = False
        if held is None and recorder.outside is not None:
            from malspark.schemas.answer_completeness import platform_cut

            held = recorder.outside.row(holder)
            held_cut = platform_cut(held) if held is not None else 0
            outside_row = held is not None
        held_args = held.get("args") if isinstance(held, Mapping) else getattr(held, "args", None)
        held_narrowing = recorder.narrowing_of(holder)
        if outside_row:
            # The row is read through this tool, so the line names its paging.
            from malspark.agents.tool_answer_clearing import read_evidence_narrowing

            held_narrowing = read_evidence_narrowing()
        complete = _charged(
            completeness_notice(
                text,
                # A page states its own cut only: the held answer's cut and its
                # tool's paging arguments are not what the page is.
                narrowing=() if paged else held_narrowing,
                args=None if paged or not isinstance(held_args, Mapping) else held_args,
                cut=int(cut or 0) if paged else max(held_cut, int(cut or 0)),
                shortened=bool(shortened),
            )
        )
        # What stood beside a listing was cleared with it.
        beside = "" if failed else _charged(_beside_listing(held, text))
        return f"[{holder}]\n{fenced(holder, text)}{shortened}{complete}{beside}" + _steering(
            kwargs, repeated, times, failed=failed
        )

    def _stamp(
        kwargs: dict[str, Any],
        started: float,
        wall_clock: float,
        value: Any,
        repeated: str | None,
        not_shown: int | None = None,
        cut: int | None = None,
        whole: str | None = None,
        whole_structure: dict[str, Any] | None = None,
        line_room: bool = False,
        waited_ms: int = 0,
        mark: Any = None,
        fresh: bool = False,
        beside: Beside = NOTHING_BESIDE,
        entry_structure: dict[str, Any] | None = None,
    ) -> str:
        text = result_text(value)
        raw = _was_repaired(kwargs)
        if reads_evidence and not_shown is None:
            read = _read_again(kwargs, started, wall_clock, text, repeated, cut, whole)
            if read is not None:
                return read
        # The function a decompile answered with, and the entry that already
        # holds it: a call given an address inside a function an earlier call
        # read is answered with that same function, and is a repeat of it
        # whatever address it was given; a served identical call whose listing
        # the holder holds is one too. Content decides (``function_entry``).
        # Not for an answer the conversation had no room for, nor for a fresh
        # run, which is recorded as the call that ran, nor where embedded text
        # was left out: no entry can be seen to hold that.
        filed = f"{text}\n{beside.documents}" if beside.documents else text
        function = (
            listed_function(text)
            if repeats is not None and decompiles(name, facts) and not_shown is None
            else None
        )
        holder = (
            repeats.function_entry(function, filed)
            if repeats is not None and not fresh and not beside.dropped
            else None
        )
        holder = recorder.holder_of(holder) if holder else None
        given = _as_given(text, whole)
        if beside.whole:
            # Two answers are equal only where what stands beside them is too.
            given = f"{given}\n{beside.whole}"
        times = _times_given(kwargs, given)
        same = ""
        if holder:
            same = (
                served_repeat_notice(
                    name,
                    holder,
                    narrowing,
                    last_warning=repeats.warning_of_the_end(),
                    runs_again=_mark_now() is None or mark != _mark_now(),
                )
                if repeated is not None and repeats is not None and times == RepeatGuard.SERVED
                else same_function_notice(_function_label(text, function), holder)
            )
        noted: list[str] = []
        entry = recorder.record(
            tool=name,
            args=kwargs,
            server=server,
            source=source,
            declared_name=declared_name,
            hints=hints,
            failure_note=_beside_failure(kwargs, text, noted),
            # A repeat keeps the note, not a second copy of the listing the
            # entry it names already holds.
            output=same or text,
            started_at=wall_clock,
            duration_ms=int((time.monotonic() - started) * 1000),
            waited_ms=waited_ms,
            repeated_of=holder,
            args_repaired=raw is not None,
            args_raw=raw,
            not_shown=not_shown,
            cut=cut,
            structured_content=None if same else structured_content_of(value),
            whole=whole,
            whole_structure=whole_structure,
            beside=NOTHING_BESIDE if same else beside,
            entry_structure=None if same else entry_structure,
        )
        # What the model left out is filled with the default its tool's listing
        # states: only here, where the listing is at hand, can the entry say so.
        entry.facts = with_arguments_at_default(entry.facts, given_at_default(args_schema, kwargs))
        # The rest of the answer, inside the room its own text left of the
        # call's limit, and what of it did not fit.
        under = beside_shown(holder or entry.id, beside) + _charged(beside_left_out(beside))
        # Kept by the entry's id, so a read-again answer of it names this
        # tool's paging arguments, not its own.
        recorder.note_narrowing(entry.id, narrowing)
        # Whether the answer is pending or finished is read from all of it: the
        # entry holds what the cut left, which may lack the row that says so.
        # Read once, for the guard and for the notice.
        readings = _readings_of(entry, whole, whole_structure)
        # A repeat holds only a note, which says nothing of the work.
        pending = not entry.repeated_of and any(awaits_its_answer(read) for read in readings)
        waited_for = not entry.repeated_of and any(
            may_be_waited_for(read, pending=pending) for read in readings
        )
        # The part that leaves the answer unsettled, else the answer.
        judged = next(
            (r for r in readings if not holds_a_settled_answer(r, deep=True)), readings[0]
        )
        if pending or not (
            entry.repeated_of or all(holds_a_settled_answer(read) for read in readings)
        ):
            recorder.counter.unsettled.add(entry.id)
        usual = _usual_wait(
            kwargs, started, pending=pending and entry.ok, finished=entry.ok and not waited_for
        )
        # A repeat is noted under the entry that holds its answer, so a later
        # served or refused identical call names that entry, never the repeat.
        _note(
            kwargs,
            entry.repeated_of or entry.id,
            given,
            entry=judged,
            held=_held(filed, cut or beside.dropped, not_shown),
            mark=mark,
            fresh=fresh and entry.ok,
            pending=pending,
            waited_for=waited_for,
        )
        if same:
            # Still handed the answer: the earlier listing may be gone from
            # what the window keeps of this conversation. It is stamped with
            # the entry that holds the function, which is the one to cite.
            shortened = shortened_notice(text, narrowing=narrowing)
            complete = _charged(
                completeness_notice(
                    text,
                    narrowing=narrowing,
                    bounds=bounds,
                    args=kwargs,
                    cut=int(cut or 0),
                    shortened=bool(shortened),
                    original=whole,
                ),
                line_room,
            )
            repaired = REPAIRED_NOTICE if raw is not None else ""
            unchanged = _steering(kwargs, None, times)
            return (
                f"[{holder}]\n{fenced(str(holder), text)}{repaired}{shortened}{complete}{under}"
                f"{_charged(_beside_answer(entry, text))}\n\n{same}{unchanged}"
            )
        if repeats is not None and entry.ok and function is not None:
            repeats.note_function(function, entry.id, filed)
        # Read off the answer itself, before any notice is appended to it: a
        # notice is prose and prose does not parse.
        shortened = shortened_notice(text, narrowing=narrowing)
        # How complete the answer is known to be (``schemas.answer_completeness``):
        # its own paging words, the call's bounding arguments, and the cut the
        # platform made, which the entry holds as the coverage record reads it.
        from malspark.schemas.answer_completeness import platform_cut

        partial = completeness_notice(
            text,
            narrowing=narrowing,
            bounds=bounds,
            args=kwargs,
            # What was left out beside the text is said for itself.
            cut=platform_cut(entry) - beside.dropped,
            shortened=bool(shortened),
            original=whole,
        )
        complete = _charged(partial, line_room)
        _hold(
            kwargs,
            judged,
            text,
            partial=bool(shortened or partial or beside.whole),
            not_shown=not_shown,
            cut=cut,
            whole=whole,
            mark=mark,
        )
        # The answer as the one view shows it (``agents.tool_fence``): a text
        # answer inside a fence its content cannot close, a JSON one with its
        # raw breaks escaped; the platform's own notices stand outside it.
        # A failed one may still have asked about an address the index knows.
        named = ""
        if not_shown is None:
            named = _beside_answer(entry, text) if entry.ok else _beside_listing(entry, text)
        text = fenced(entry.id, text)
        if raw is not None:
            text = f"{text}{REPAIRED_NOTICE}"
        text = f"{text}{shortened}{complete}{under}{_charged(named)}"
        text = f"{text}{_charged(failure_notice(noted))}"
        # ``text``, not ``entry.output``: the ledger trims what it stores, and
        # what the model reads is not the ledger's business. The size of a tool
        # result in a prompt is decided where it has always been decided —
        # ``llm.max_tool_output_chars`` and the summariser guardrail the MCP
        # toolkit applies before the tool ever returns — and a second, silent
        # cut here would make raising that setting do nothing.
        # ``failed=not entry.ok``: a tool that answers with an error twice is
        # repeating a failure, and the notice that calls it an answer reads as
        # if the model already has what it asked for.
        # Nothing is said beside an answer there was no room to show.
        if not_shown is not None:
            return f"[{entry.id}]\n{text}"
        said = _steering(
            kwargs,
            repeated,
            times,
            failed=not entry.ok,
            pending=pending,
            usual=usual,
            waited_for=waited_for,
        )
        return f"[{entry.id}]\n{text}{said}"

    def _stamp_error(
        kwargs: dict[str, Any],
        started: float,
        wall_clock: float,
        exc: Exception,
        repeated: str | None,
        sent: dict[str, Any] | None = None,
        waited_ms: int = 0,
    ) -> str:
        message = f"{type(exc).__name__}: {exc}"
        if sent is None:
            # A failure that says what the call was actually sent with (a
            # path the platform held it to) is recorded with those arguments.
            carried = getattr(exc, "sent_args", None)
            sent = carried if isinstance(carried, dict) else None
        raw = _was_repaired(kwargs)
        noted: list[str] = []
        entry = recorder.record(
            tool=name,
            args=sent if sent is not None else kwargs,
            server=server,
            source=source,
            declared_name=declared_name,
            hints=hints,
            failure_note=_beside_failure(kwargs, message, noted),
            output=message,
            ok=False,
            error=message,
            started_at=wall_clock,
            duration_ms=int((time.monotonic() - started) * 1000),
            waited_ms=waited_ms,
            args_repaired=raw is not None,
            args_raw=raw,
        )
        times = _times_given(kwargs, message)
        pending = awaits_its_answer(entry)
        waited_for = may_be_waited_for(entry, pending=pending)
        _note(kwargs, entry.id, message, entry=entry, pending=pending, waited_for=waited_for)
        said_before = _steering(
            kwargs,
            repeated,
            times,
            failed=True,
            pending=pending,
            waited_for=waited_for,
        )
        # The failure's type is the platform's word; a third party's message
        # may repeat what the call was given or what the sample holds, so it
        # is shown as a tool answer is (``agents.tool_fence``), never as a line
        # of the platform's own. A refusal the platform composed is its own
        # sentence and stays as written (``platform_refusal``).
        outside = _charged(failure_notice(noted)) + _charged(_beside_listing(entry, message))
        if platform_refusal(exc):
            return f"[{entry.id}] tool call failed: {message}{outside}{said_before}"
        said = str(exc)
        shown = f"\n{fenced(entry.id, said)}" if said.strip() else ""
        return f"[{entry.id}] tool call failed: {type(exc).__name__}{shown}{outside}{said_before}"

    def _stopped(
        kwargs: dict[str, Any],
        started: float,
        wall_clock: float,
        exc: SampleNotOpened,
        repeated: str | None,
        waited_ms: int = 0,
    ) -> str:
        """File a call that met an unopenable sample, and end this loop if it is this agent's.

        The entry is a failed call with the provider's sentence, as any raised
        call is. Then the exception goes on and ends this agent's loop — unless
        it already ended another agent's: an ask of an agent whose sample did
        not open is a failed ask for the agent that asked, which carries on.
        The entry records the arguments the call was actually sent with when
        the platform held them to its own path, not the ones the model wrote.
        """
        stamped = _stamp_error(
            kwargs, started, wall_clock, exc, repeated, sent=exc.sent_args, waited_ms=waited_ms
        )
        if exc.stopped_agent in (None, recorder.agent):
            exc.stopped_agent = recorder.agent
            raise exc
        return stamped

    def _file_as_stopped(
        kwargs: dict[str, Any], started: float, wall_clock: float, nulls: Any
    ) -> None:
        """File a call that was stopped before it answered: the loop it belonged to is over."""
        with nulls_of_call(recorder, nulls):
            recorder.record(
                tool=name,
                args=kwargs,
                server=server,
                source=source,
                declared_name=declared_name,
                hints=hints,
                output=STOPPED_CALL_TEXT,
                ok=False,
                error=STOPPED_CALL_TEXT,
                started_at=wall_clock,
                duration_ms=int((time.monotonic() - started) * 1000),
            )

    def _answered_too_late(token: int) -> bool:
        """Whether the loop closed while the call ran: its entry is filed, its answer has no reader."""
        if recorder.take_call(token):
            return False
        logger.info(
            "%s: %s answered after its loop had ended; it is filed as stopped.",
            recorder.agent,
            name,
        )
        return True

    def _with_what_was_not_sent(answer: str, nulls: CallNulls) -> str:
        """``answer``, and under it the call's arguments that were repaired or not sent.

        On every answer, one served from an entry included: whichever it is, it
        answers the call as it was sent. Nothing under an empty one, which says
        that not even a line fits.
        """
        repaired = repaired_notice(current_call_repairs(recorder))
        if repaired and answer:
            answer = f"{answer}{_charged(repaired)}"
        if not nulls.unsent or not answer:
            return answer
        return f"{answer}{_charged(not_sent_notice(name, nulls.unsent, accepted))}"

    def _began(issued: float, answer: CallAnswer | None) -> tuple[float, int]:
        """The moment the call started running, and how long it waited for it.

        ``issued`` is when the wrapper was entered; a call queued behind a
        server's slot began later, and the transport says when
        (``CallAnswer.began``). The call's duration runs from that moment, so
        a tool that waited is not charged for the tool it waited behind; the
        wait is its own figure. A call nothing queued began when it was issued.
        """
        began = getattr(answer, "began", None)
        if began is None or began < issued:
            return issued, 0
        return began, int((began - issued) * 1000)

    wrapped_func = None
    wrapped_coroutine = None
    if func is not None:

        def wrapped_func(**kwargs: Any) -> str:  # noqa: F811
            nulls = take_call_nulls(kwargs, null_rules) if notes_nulls else NO_NULLS
            # What is recorded, cited and keyed for a repeat is what is sent.
            kwargs = to_server_names(args_schema, kwargs)
            with nulls_of_call(recorder, nulls):
                return _with_what_was_not_sent(_recorded_func(kwargs), nulls)

        def _recorded_func(kwargs: dict[str, Any]) -> str:
            # The guards first. A call the repeat guard answers is filed and
            # announced as a repeat of the entry that holds its answer
            # (``record_repeat``); a call another guard answers is filed and
            # announced as the guard's answer (``record_guard_answer``). Each
            # files its own start and finish, so the console never holds a
            # bubble open for a call that never ran.
            ended = _the_room_is_gone(kwargs)
            if ended is not None:
                return ended
            question = _names_its_own_parameter(kwargs)
            if question is not None:
                return question
            # The call a served answer left owed runs, whatever would answer it.
            fresh = _takes_fresh_run(kwargs)
            answered = (
                None
                if fresh
                else _already_answered(kwargs) or _from_the_ledger(kwargs) or _from_the_job(kwargs)
            )
            if answered is not None:
                return answered
            recorder.call_started(tool=name, args=kwargs, server=server)
            # Two clocks: the wall clock says when the call happened and
            # correlates with a log line, the monotonic one measures how long
            # it took and cannot go backwards.
            started, wall_clock = time.monotonic(), time.time()
            repeated = None if fresh else _served_again(kwargs)
            call_answer: CallAnswer | None = None
            mark = _starting()
            nulls = current_call_nulls(recorder)
            token = recorder.open_call(lambda: _file_as_stopped(kwargs, started, wall_clock, nulls))
            taken = False
            try:
                # Outside the analyst's repeated-claims watch: a model a tool
                # calls (a summariser, another agent asked) is not the
                # analyst's answer (``BaseAnalyst._claims_watched``).
                with answering_for(recorder.agent) as call_answer, watching(None):
                    value = func(**kwargs)
                taken = True
                if _answered_too_late(token):
                    return STOPPED_CALL_TEXT
                ran, waited = _began(started, call_answer)
                return _stamp(
                    kwargs,
                    ran,
                    wall_clock,
                    value,
                    repeated,
                    call_answer.not_shown,
                    call_answer.cut,
                    call_answer.whole,
                    call_answer.structure,
                    call_answer.line_room,
                    waited_ms=waited,
                    mark=mark,
                    fresh=fresh,
                    beside=call_answer.beside,
                    entry_structure=call_answer.entry_structure,
                )
            except SampleNotOpened as exc:
                if not taken and _answered_too_late(token):
                    return STOPPED_CALL_TEXT
                ran, waited = _began(started, call_answer)
                return _stopped(kwargs, ran, wall_clock, exc, repeated, waited)
            except Exception as exc:  # noqa: BLE001 — a failed call is evidence
                if not taken and _answered_too_late(token):
                    return STOPPED_CALL_TEXT
                ran, waited = _began(started, call_answer)
                return _stamp_error(kwargs, ran, wall_clock, exc, repeated, waited_ms=waited)
            finally:
                _ending()

    if coroutine is not None:

        async def wrapped_coroutine(**kwargs: Any) -> str:  # noqa: F811
            nulls = take_call_nulls(kwargs, null_rules) if notes_nulls else NO_NULLS
            # What is recorded, cited and keyed for a repeat is what is sent.
            kwargs = to_server_names(args_schema, kwargs)
            with nulls_of_call(recorder, nulls):
                return _with_what_was_not_sent(await _recorded_coroutine(kwargs), nulls)

        async def _recorded_coroutine(kwargs: dict[str, Any]) -> str:
            ended = _the_room_is_gone(kwargs)
            if ended is not None:
                return ended
            question = _names_its_own_parameter(kwargs)
            if question is not None:
                return question
            # The call a served answer left owed runs, whatever would answer it.
            fresh = _takes_fresh_run(kwargs)
            answered = (
                None
                if fresh
                else _already_answered(kwargs) or _from_the_ledger(kwargs) or _from_the_job(kwargs)
            )
            if answered is not None:
                return answered
            recorder.call_started(tool=name, args=kwargs, server=server)
            started, wall_clock = time.monotonic(), time.time()
            repeated = None if fresh else _served_again(kwargs)
            call_answer: CallAnswer | None = None
            mark = _starting()
            nulls = current_call_nulls(recorder)
            token = recorder.open_call(lambda: _file_as_stopped(kwargs, started, wall_clock, nulls))
            taken = False
            try:
                # Named for the length of the call so the guardrail — two
                # layers down, behind a toolkit every agent of the job shares —
                # charges this answer to the conversation it is entering. The
                # name survives the ``asyncio.to_thread`` both tool paths hand
                # the guardrail to, because that copies the context.
                with answering_for(recorder.agent) as call_answer, watching(None):
                    value = await coroutine(**kwargs)
                taken = True
                if _answered_too_late(token):
                    return STOPPED_CALL_TEXT
                ran, waited = _began(started, call_answer)
                return _stamp(
                    kwargs,
                    ran,
                    wall_clock,
                    value,
                    repeated,
                    call_answer.not_shown,
                    call_answer.cut,
                    call_answer.whole,
                    call_answer.structure,
                    call_answer.line_room,
                    waited_ms=waited,
                    mark=mark,
                    fresh=fresh,
                    beside=call_answer.beside,
                    entry_structure=call_answer.entry_structure,
                )
            except asyncio.CancelledError:
                # The loop is over and the call with it. It was made, so it is
                # filed, and the cancellation goes on to what asked for it.
                if recorder.take_call(token, stopped=True):
                    _file_as_stopped(kwargs, started, wall_clock, nulls)
                raise
            except SampleNotOpened as exc:
                if not taken and _answered_too_late(token):
                    return STOPPED_CALL_TEXT
                ran, waited = _began(started, call_answer)
                return _stopped(kwargs, ran, wall_clock, exc, repeated, waited)
            except Exception as exc:  # noqa: BLE001 — a failed call is evidence
                if not taken and _answered_too_late(token):
                    return STOPPED_CALL_TEXT
                ran, waited = _began(started, call_answer)
                return _stamp_error(kwargs, ran, wall_clock, exc, repeated, waited_ms=waited)
            finally:
                _ending()

    try:
        # The tool's own class where it opts in (``keeps_named_args``): a tool
        # that keeps to the arguments a call named keeps doing so in the recorder.
        # Any other is offered each argument under its server's own name
        # (``agents.server_names``), as the tool it wraps was.
        builder = (
            type(tool)
            if isinstance(tool, StructuredTool) and getattr(tool, "keeps_named_args", False)
            else ServerNamedTool
        )
        if notes_nulls:
            builder = noting_class(builder)
        return builder.from_function(
            func=wrapped_func,
            coroutine=wrapped_coroutine,
            name=name,
            description=getattr(tool, "description", ""),
            args_schema=args_schema,
            infer_schema=False,
            metadata=getattr(tool, "metadata", None),
        )
    except Exception as exc:  # noqa: BLE001 — the ledger never costs a tool
        logger.warning("evidence recorder skipped for tool '%s': %s", name, exc)
        return tool
