"""An agent's ordered model list, tried in order only when a provider fails.

A local model server that times out or drops a connection used to end an
analyst's work: the model was the only one the agent had. An agent entry may
now name the models it falls back to, and :class:`FallbackChatModel` is the
one model object that holds them.

What moves a turn to the next model is a **provider failure** and nothing
else: the connection was refused or dropped, the request timed out, the server
answered 5xx or 429, it does not have the model, or it refused the request and
said so as an error. Those are facts about the provider, and another provider
may not share them.

What never moves a turn is the content of an answer. A well-formed answer the
platform's validation rejects goes back, with the feedback, to the model that
wrote it — the validation loop does that and this class is not in its way,
because it only ever sees an exception. Asking another model instead would be
the platform choosing a different answer, which is the override this platform
does not make.

Every answer says which model gave it: ``response_metadata`` carries
``malspark_model`` on every turn and ``malspark_fallback`` — the reason in words —
on the turn the list moved. The loop reads both into the ledger entry, the
conversation event and the run summary.
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import threading
import time
from collections.abc import Iterator
from contextvars import ContextVar
from typing import Any

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_core.utils.function_calling import convert_to_openai_tool
from pydantic import ConfigDict, Field, PrivateAttr

from malspark.core.logger import logger
from malspark.core.lost_connection import (
    BACK,
    IN_VAIN,
    STOPPED,
    ConnectionWait,
    lost_connection,
    wait_here,
    wait_on_the_loop,
)
from malspark.llm.transient import (
    IN_A_LIST,
    IN_A_LIST_AGAIN,
    MODEL_LIST_TAG,
    connection_wait,
    list_waits,
    note_address,
    note_reached,
    note_time_lost,
    note_waited_out,
    recorder_of,
    refused_repeat,
    time_lost,
)

# The keys an answer carries about the model that gave it: its label, the
# reason the list moved, and its place in the list (0 the first model).
MODEL_KEY = "malspark_model"
FALLBACK_KEY = "malspark_fallback"
POSITION_KEY = "malspark_model_position"
# The keyword a loop's binding carries a turn's spend admission under
# (``core.spend.Admission``); popped before any model is called.
ADMISSION_KEY = "malspark_admission"

# The statuses that describe the provider rather than the request: the server
# is failing (5xx), it is not serving now (408, 429), it does not have what
# was asked for (404), or it refused the caller (401, 403) or the caller's
# account (402). Every other 4xx is about the request itself and would fail
# the same way on any model.
_PROVIDER_STATUSES: dict[int, str] = {
    401: "the provider refused the credential (HTTP 401)",
    402: "the provider asks for payment (HTTP 402)",
    403: "the provider refused the request (HTTP 403)",
    404: "the provider does not serve this model (HTTP 404)",
    408: "the provider timed out (HTTP 408)",
    429: "the provider is rate limiting (HTTP 429)",
}

# Class names a provider SDK or its transport raises for a connection that
# never answered. Matched by name because four SDKs raise four hierarchies.
_CONNECTION_NAMES = frozenset(
    {
        "APIConnectionError",
        "ConnectError",
        "ConnectTimeout",
        "RemoteProtocolError",
        "ReadError",
        "WriteError",
    }
)
_TIMEOUT_NAMES = frozenset(
    {"APITimeoutError", "ReadTimeout", "WriteTimeout", "PoolTimeout", "TimeoutException"}
)

# What a provider says when it refuses on content grounds and reports that as
# an error rather than as an answer, alone or as whole words of a gateway's own
# code (``content_filter_violation``).
_REFUSED_CONTENT = re.compile(
    r"(?<![a-z0-9])(?:content_filter(?:ed)?|content_policy|safety|refusal)(?![a-z0-9])"
)
# The words of a code that is about the request's settings, whatever they set
# (``invalid_safety_settings``): the request is at fault, not its content.
_ABOUT_THE_REQUEST = re.compile(
    r"(?<![a-z0-9])(?:invalid|malformed|missing|unknown|unsupported|settings?|config|"
    r"configuration|parameters?)(?![a-z0-9])"
)

# The content blocks that hold a model's reasoning rather than its answer. Each
# provider writes its own, and only the provider that wrote one can read it.
_REASONING_BLOCKS = frozenset({"thinking", "redacted_thinking", "reasoning", "reasoning_content"})


# The packages whose exceptions carry an HTTP status a provider answered with:
# every registered adapter's SDK packages (``provider_base.provider_error_packages``)
# and the transport they share. An integer ``.code`` on anything else says
# nothing about a provider: a library's own error code, an errno, a
# validator's number.
_TRANSPORT_PACKAGES = frozenset({"httpx"})


def _status_of(exc: BaseException) -> int | None:
    # The whole class line: LangChain raises its own subclasses of the SDK's
    # errors (a 503 from ``ChatOpenAI`` is ``langchain_openai``'s
    # ``OpenAIAPIError``), whose own module names no provider.
    packages = {(klass.__module__ or "").split(".", 1)[0] for klass in type(exc).__mro__}
    from malspark.llm.provider_base import provider_error_packages

    if not packages & (provider_error_packages() | _TRANSPORT_PACKAGES):
        return None
    candidates: list[Any] = [getattr(exc, "status_code", None), getattr(exc, "code", None)]
    response = getattr(exc, "response", None)
    candidates.append(getattr(response, "status_code", None))
    for value in candidates:
        if isinstance(value, int) and not isinstance(value, bool) and 100 <= value <= 599:
            return value
    return None


def _one(exc: BaseException) -> str | None:
    """The provider failure ``exc`` is, in words, or ``None``."""
    name = type(exc).__name__
    if isinstance(exc, ModelStalled):
        return str(exc)
    if name in _TIMEOUT_NAMES or isinstance(exc, TimeoutError):
        return "the provider timed out"
    from malspark.llm.transient import (
        STREAM_ERROR_KIND,
        _error_types,
        out_of_credit,
        transient_failure,
    )

    # An error the provider sent inside a stream that had begun is the provider
    # failing, as a 5xx is.
    if transient_failure(exc) == STREAM_ERROR_KIND:
        return "the provider failed inside its answer"
    status = _status_of(exc)
    if status is not None and out_of_credit(exc):
        # Read before the status: providers say it with 400, 402, 403 and 429.
        said = "the credit or quota at the provider is used up"
        return f"{said} (HTTP {status})" if status >= 400 else said
    if status is not None:
        if status >= 500:
            return f"the provider failed (HTTP {status})"
        if status in _PROVIDER_STATUSES:
            return _PROVIDER_STATUSES[status]
        if status in (400, 422):
            if any(
                _REFUSED_CONTENT.search(code) and not _ABOUT_THE_REQUEST.search(code)
                for code in _error_types(exc)
            ):
                return f"the provider refused the request as an error (HTTP {status})"
        return None
    if name in _CONNECTION_NAMES or isinstance(exc, ConnectionError):
        return "the provider could not be reached"
    # Ollama's client says a missing model in words and a 404 status; a
    # version without the status still says the words.
    if name == "ResponseError" and "not found" in str(exc).lower():
        return "the provider does not serve this model"
    return None


def provider_failure(exc: BaseException) -> str | None:
    """Why ``exc`` is a provider failure, in words, or ``None`` when it is not one.

    The explicit cause chain (``raise … from …``) is read too, a few links
    deep: a provider SDK wraps its transport's error that way, and the
    transport's error is the one that says what happened. The implicit
    context is not: an error raised *while handling* a provider failure — a
    parse error in an ``except`` block — is that error, not the provider's.
    Never raises; an exception it cannot read is not a provider failure, so it
    reaches the caller exactly as it did before.
    """
    seen: set[int] = set()
    current: BaseException | None = exc
    for _ in range(4):
        if current is None or id(current) in seen:
            break
        seen.add(id(current))
        try:
            reason = _one(current)
        except Exception:  # noqa: BLE001 — unreadable is not a provider failure
            reason = None
        if reason:
            return reason
        current = current.__cause__
    return None


# The longest ``Retry-After`` a provider may ask the same model to wait before
# the list moves on: a provider saying "in two seconds" about a model that is
# otherwise fine is answered by waiting two seconds, not by another model. The
# last model has no other to move to and may wait as long as its loop allows
# (``transient.longest_wait``).
MAX_RETRY_AFTER_SECONDS = 30


class ModelStalled(TimeoutError):
    """A model on a list that did not answer within its turn deadline."""


def _retries_spent(exc: BaseException) -> bool:
    """Whether the model already asked again after ``exc`` (``malspark.llm.transient``).

    Its ``Retry-After`` was honoured there; waiting on the same model once more
    would be a second retry policy, so the list moves on.
    """
    from malspark.llm.transient import RETRIED_ATTRIBUTE

    return bool(getattr(exc, RETRIED_ATTRIBUTE, False))


def _retries_given_up(exc: BaseException) -> list[str]:
    from malspark.llm.transient import retries_given_up

    return retries_given_up(exc)


def _behind(raised: Exception, waited: Exception | None, moved: bool) -> Exception:
    """The failure to read: ``raised``, or the one a repeat the spend ceiling refused stood for.

    ``waited`` is the failure the same model was to be asked again after, which
    then carries the refusal (``transient.refused_repeat``); ``moved`` is whether
    a model before this one was asked. An agent's own ceiling is its loop's to
    read and is never taken for one.
    """
    from malspark.core.spend import AgentCeilingStop, SpendCeilingStop

    if not isinstance(raised, SpendCeilingStop):
        return raised
    raised.sent = raised.sent or moved or waited is not None
    if waited is None or isinstance(raised, AgentCeilingStop):
        return raised
    from malspark.llm.transient import note_refused_repeat

    note_refused_repeat(waited, raised)
    return waited


def _carry_retries(exc: BaseException, retried: list[str]) -> None:
    """Every model's given-up retries on the error the list raises at its end."""
    if not retried:
        return
    # Written by its name (``transient.RETRIES_ATTRIBUTE``), never a computed one.
    with contextlib.suppress(Exception):
        exc.malspark_retries = list(retried)  # type: ignore[attr-defined]


def retry_after_seconds(
    exc: BaseException, longest: float = MAX_RETRY_AFTER_SECONDS
) -> float | None:
    """The provider's own ``Retry-After`` when it is at most ``longest`` seconds, else ``None``.

    Both forms RFC 9110 allows: delta-seconds, and an HTTP-date, which several
    hosted providers send on 429 and 503.
    """
    headers = getattr(getattr(exc, "response", None), "headers", None)
    if headers is None:
        return None
    try:
        raw = str(headers.get("retry-after") or "").strip()
    except (TypeError, ValueError, AttributeError):
        return None
    if not raw:
        return None
    try:
        seconds = float(raw)
    except ValueError:
        from datetime import UTC, datetime
        from email.utils import parsedate_to_datetime

        try:
            when = parsedate_to_datetime(raw)
        except (TypeError, ValueError):
            return None
        if when.tzinfo is None:
            when = when.replace(tzinfo=UTC)
        seconds = (when - datetime.now(UTC)).total_seconds()
    if 0 < seconds <= longest:
        return seconds
    return None


def _duration(seconds: float) -> str:
    """A deadline as a reader reads it: milliseconds under a second, seconds above."""
    if seconds < 1:
        return f"{seconds * 1000:.0f} ms"
    return f"{seconds:.1f}".removesuffix(".0") + " s"


# The shortest a turn deadline measured against what is left of a loop gets:
# one second, so a model near the end of a loop is still given a turn to
# answer in rather than none.
MIN_TURN_DEADLINE_SECONDS = 1.0

# A loop clock one task keeps for itself on a list several tasks call at once
# (the report composer's sections): ``[list id, ends, share, whole-loop
# deadline]``. A list, so a clock that grows reaches the call already waiting
# on it, which runs in a copy of the task's context.
_TASK_LOOP: ContextVar[list[Any] | None] = ContextVar("malspark_fallback_task_loop", default=None)


class FallbackChatModel(BaseChatModel):
    """An agent's models, the next one asked only when the one before failed as a provider.

    **Sticky for the loop.** Once a model has failed as a provider and a later
    one has answered, the one that answered keeps answering for the rest of
    the agent's loop: a first model that stalls costs one turn deadline, not
    one per turn (forty steps at a five-minute stall is more than three hours
    of waiting no budget allows). :meth:`restart` — called where a loop
    starts — hands the next loop back to the first model. The switch is
    failure-driven only, and it is recorded once, on the turn it happened.

    **A turn deadline for every model but the last.** ``turn_deadline``
    seconds, shorter than the agent's loop budget, so a model that stops
    answering raises :class:`ModelStalled` inside this object — a provider
    failure — instead of being cancelled with the whole loop. The last model
    has nothing to fall back to and is bounded by the loop as a lone model is.

    **A short Retry-After is honoured.** A 429 or 503 that asks for at most
    thirty seconds is waited out on the same model once before the list moves
    on. The last model, which nothing follows, waits as long as the provider
    asks where the loop's own clock allows it.

    **A lost connection is waited out by the list as a whole**, after every
    model on it was asked (:class:`_Asking`).

    **Reasoning stays with its writer.** A model is sent the history without
    the reasoning blocks another provider's model wrote, which it cannot read;
    the history itself keeps them.

    Tools are bound per model at call time rather than once here, because each
    provider formats a tool its own way; what the loop binds is the
    OpenAI-shaped list every provider's own ``bind_tools`` reads.
    """

    model_config = ConfigDict(arbitrary_types_allowed=True)

    models: list[Any] = Field(default_factory=list)
    labels: list[str] = Field(default_factory=list)
    agent: str = ""
    turn_deadline: float = 0.0
    # Says on its runs that it asks other models (``transient.MODEL_LIST_TAG``).
    tags: list[str] | None = Field(default_factory=lambda: [MODEL_LIST_TAG], exclude=True)

    _start: int = PrivateAttr(default=0)
    _lock: Any = PrivateAttr(default_factory=threading.Lock)
    # The loop this list is in: when it ends on the monotonic clock, and the
    # share of what is left of it one turn may take. ``None`` outside a loop,
    # where ``turn_deadline`` is the fixed deadline the list was built with.
    _loop_ends: float | None = PrivateAttr(default=None)
    _share: float = PrivateAttr(default=0.0)

    @property
    def _llm_type(self) -> str:
        return "malspark-fallback"

    @property
    def _identifying_params(self) -> dict[str, Any]:
        return {"agent": self.agent, "models": list(self.labels)}

    @property
    def answering(self) -> int:
        """The index of the model a turn starts at now."""
        with self._lock:
            return self._start

    def restart(self) -> None:
        """Start the next turn at the first model again — a new loop, a new stage."""
        with self._lock:
            self._start = 0

    @contextlib.contextmanager
    def _attempt(
        self, index: int, admission: Any, call: dict[str, Any], again: bool = False
    ) -> Iterator[dict[str, Any]]:
        """The spend ceiling's admission of one attempt after the call's first.

        ``admission`` is the call's own (``core.spend.Admission``): the kind it
        was admitted as, its prompt and its slot. The attempt is admitted again
        under that slot, at this model's own price and output cap, replacing the
        reservation of the model that failed; the caller's release frees it.
        Yields the keywords the attempt is made with: the call's own, with the
        output cap this model is held to where the ceiling holds it, and the
        admission for a model that asks again by itself. The first model was
        admitted by the caller, unless it is asked ``again`` after a wait; a call
        with no admission, one whose
        reservation is gone, or a model with no built output cap is made as it
        is. Raises :class:`malspark.core.spend.SpendCeilingStop` when the attempt
        is not to be made.
        """
        model = self.models[index]
        # Every model of a list is built at the list's one cap.
        from malspark.llm.context_window import built_output_cap
        from malspark.llm.transient import takes_admission

        cap = built_output_cap(model) or built_output_cap(self)
        if admission is not None and takes_admission(model):
            call = {**call, ADMISSION_KEY: admission}
        if (index == 0 and not again) or admission is None or cap is None or not admission.held():
            yield call
            return
        from malspark.core.spend import call_deadline_of
        from malspark.llm.context_window import accepts_output_bound, output_bound_kwargs
        from malspark.llm.generation_rate import model_name_of

        held = admission.meter.admit(
            kind=admission.kind,
            model=model_name_of(model),
            prompt_chars=admission.prompt_chars,
            cap_tokens=int(cap.tokens),
            slot=admission.slot,
            holdable=accepts_output_bound(model),
            deadline_s=call_deadline_of(model),
            attempt=True,
        )
        if held is None:
            yield call
            return
        bound = output_bound_kwargs(model, int(held))
        yield {
            **call,
            **{
                k: min(int(call[k]), v) if isinstance(call.get(k), int) else v
                for k, v in bound.items()
            },
        }

    def _stick(self, index: int) -> None:
        with self._lock:
            self._start = max(self._start, index)

    def bind_tools(self, tools: Any, **kwargs: Any) -> Any:
        """Bind tools as the loop does, in the shape every provider's binder reads."""
        formatted = [convert_to_openai_tool(tool) for tool in tools]
        return self.bind(tools=formatted, **kwargs)

    @staticmethod
    def _split(kwargs: dict[str, Any]) -> tuple[Any, dict[str, Any], dict[str, Any]]:
        call = dict(kwargs)
        call.pop(ADMISSION_KEY, None)
        tools = call.pop("tools", None)
        tool_kwargs: dict[str, Any] = {}
        for key in ("tool_choice", "parallel_tool_calls", "strict"):
            if key in call:
                tool_kwargs[key] = call.pop(key)
        return tools, tool_kwargs, call

    @staticmethod
    def _runnable(model: Any, tools: Any, tool_kwargs: dict[str, Any]) -> Any:
        if tools:
            return model.bind_tools(tools, **tool_kwargs)
        return model

    def leave_loop(self) -> None:
        """No loop clock: no turn deadline but a model's own request timeout.

        For a loop with no time limit. A share of nothing is no deadline, so a
        model that stops answering is ended at its whole-call deadline — the
        request's sized timeout, which Malspark enforces over the whole call
        (``generation_rate.call_deadline``) — and that is a provider failure the
        list moves on from. A deadline left over from an earlier loop with a
        clock does not carry into this one.
        """
        with self._lock:
            self._loop_ends = None
            self._share = 0.0
        self.turn_deadline = 0.0

    def enter_loop(self, loop_seconds: float, share: float) -> None:
        """Measure every turn's deadline against a loop of ``loop_seconds`` starting now."""
        with self._lock:
            self._loop_ends = time.monotonic() + float(loop_seconds)
            self._share = float(share)
        self.turn_deadline = float(loop_seconds) * float(share)

    def enter_task_loop(self, loop_seconds: float, share: float) -> None:
        """Measure this task's turns against its own loop of ``loop_seconds`` starting now.

        For a list several tasks call at once, each with a clock of its own:
        another task's longer loop never stretches this task's turn deadline
        past its own wait, and this task's shorter one never cuts another's.
        Called again in the same task, the clock is moved, and a call already
        waiting on it reads the new one.
        """
        ends = time.monotonic() + float(loop_seconds)
        clock = _TASK_LOOP.get()
        if clock is not None and clock[0] == id(self):
            clock[1:] = [ends, float(share), float(loop_seconds) * float(share)]
            return
        _TASK_LOOP.set([id(self), ends, float(share), float(loop_seconds) * float(share)])

    def _deadline(self, index: int) -> float | None:
        """This turn's deadline, or ``None`` for the last model on the list.

        Inside a loop it is the share of what is *left* of the loop, worked
        out now: a first model that stalls late in a loop is still replaced
        before the loop's own clock cancels it, which a share of the whole
        budget fixed at the start could not do past the loop's midpoint. It
        never falls below :data:`MIN_TURN_DEADLINE_SECONDS` (or the share of
        the whole loop, for a loop shorter than that), because a deadline of
        nothing would move every turn at the end of a loop to the next model.
        What a lost connection took of a clock that moves by it is left too.
        """
        if index + 1 >= len(self.models):
            return None
        own = _TASK_LOOP.get()
        if own is not None and own[0] == id(self) and own[2] > 0:
            _owner, ends, share, whole = own
            floor = min(MIN_TURN_DEADLINE_SECONDS, whole)
            return float(max(floor, share * max(0.0, ends + time_lost() - time.monotonic())))
        with self._lock:
            ends, share = self._loop_ends, self._share
        if ends is not None and share > 0:
            floor = min(MIN_TURN_DEADLINE_SECONDS, self.turn_deadline)
            return max(floor, share * max(0.0, ends + time_lost() - time.monotonic()))
        if self.turn_deadline > 0:
            return self.turn_deadline
        return None

    def _label(self, index: int) -> str:
        return self.labels[index] if index < len(self.labels) else f"model {index + 1}"

    def _readable_by(self, index: int, messages: Any) -> Any:
        """``messages`` as the model at ``index`` can read them.

        The same object where every reasoning block in it is that model's own
        provider's. An answer that names no model is taken for the first
        model's, which answers until the list moves.
        """
        asked = _provider_named(self._label(index))
        if not asked or not isinstance(messages, list):
            return messages
        sent = [
            _without_foreign_reasoning(message, asked, self._label(0))
            if isinstance(message, AIMessage)
            else message
            for message in messages
        ]
        if all(new is old for new, old in zip(sent, messages, strict=True)):
            return messages
        return sent

    def _pause(self, index: int, exc: BaseException, waited: bool) -> float | None:
        """How long the same model is waited for after ``exc``, or ``None`` to move on."""
        from malspark.llm.transient import (
            announce_long_wait,
            longest_wait,
            out_of_credit,
            recorder_of,
        )

        if waited or _retries_spent(exc) or out_of_credit(exc):
            return None
        last = index + 1 >= len(self.models)
        pause = retry_after_seconds(exc, longest_wait() if last else MAX_RETRY_AFTER_SECONDS)
        if pause is not None:
            why = provider_failure(exc) or "the provider failed"
            announce_long_wait(recorder_of(self.models[index]), pause, pause, why)
        return pause

    def _failed(self, index: int, exc: BaseException) -> str:
        """Log one provider failure and return the sentence the answer will carry."""
        reason = provider_failure(exc) or "the provider failed"
        logger.warning(
            "%s: %s failed (%s: %s); %s.",
            self.agent or "agent",
            self._label(index),
            type(exc).__name__,
            reason,
            "trying the next model" if index + 1 < len(self.models) else "no model is left to try",
        )
        return f"{self._label(index)}: {reason}"

    def _stamp(
        self, message: Any, index: int, failures: list[str], retried: list[str] | None = None
    ) -> ChatResult:
        if not isinstance(message, BaseMessage):
            message = AIMessage(content=str(getattr(message, "content", message)))
        metadata = dict(getattr(message, "response_metadata", None) or {})
        if retried:
            # The retries a model before this one gave up after, where no
            # recorder of the job took them: carried by the answer that came.
            from malspark.llm.transient import RETRIES_KEY

            metadata[RETRIES_KEY] = [*retried, *list(metadata.get(RETRIES_KEY) or [])]
        metadata[MODEL_KEY] = self._label(index) if index < len(self.labels) else ""
        metadata[POSITION_KEY] = index
        if failures:
            metadata[FALLBACK_KEY] = (
                "; ".join(failures)
                + f"; answered by {metadata[MODEL_KEY]}, which answers the rest of this loop"
            )
            self._stick(index)
        message.response_metadata = metadata
        return ChatResult(generations=[ChatGeneration(message=message)])

    def _stalled(self, index: int, deadline: float) -> ModelStalled:
        # The label is added once, by ``_failed``, in front of this reason.
        return ModelStalled(f"did not answer within its turn deadline of {_duration(deadline)}")

    def _ask_sync(
        self, index: int, runnable: Any, messages: Any, stop: Any, call: Any, how: str = IN_A_LIST
    ) -> Any:
        deadline = self._deadline(index)
        if deadline is None:
            return runnable.invoke(messages, stop=stop, **call)
        # A daemon thread, because a blocking call cannot be cancelled: the one
        # left behind ends at its provider's own request timeout, and as a
        # daemon it does not hold up the process's exit while it does — a
        # pool's worker is joined at interpreter exit, which let one stalled
        # model delay a worker's graceful shutdown by up to that timeout.
        #
        # The request it leaves behind is still billed: an answer that arrives
        # once the turn has given up on it is charged to the job's spend
        # ceiling as its provider reported it (``transient.charge_abandoned``);
        # one that fails is charged as any failed attempt is.
        outcome: dict[str, Any] = {}
        done = threading.Event()
        settled = threading.Lock()
        given_up: list[bool] = []
        model = self.models[index]

        def _run() -> None:
            try:
                # The thread starts with no context of the caller's.
                with list_waits(how):
                    answer = runnable.invoke(messages, stop=stop, **call)
            except BaseException as exc:  # noqa: BLE001 — handed back to the caller
                with settled:
                    outcome["error"] = exc
            else:
                with settled:
                    outcome["answer"] = answer
                    abandoned = bool(given_up)
                if abandoned:
                    from malspark.llm.transient import charge_abandoned

                    charge_abandoned(model, answer, messages)
            finally:
                done.set()

        threading.Thread(target=_run, name=f"model-turn:{self._label(index)}", daemon=True).start()
        if not done.wait(timeout=deadline):
            with settled:
                # An outcome that landed as the wait ended is the turn's own.
                if not outcome:
                    given_up.append(True)
            if given_up:
                raise self._stalled(index, deadline)
        if "error" in outcome:
            raise outcome["error"]
        return outcome["answer"]

    async def _ask_async(
        self, index: int, runnable: Any, messages: Any, stop: Any, call: Any
    ) -> Any:
        deadline = self._deadline(index)
        if deadline is None:
            return await runnable.ainvoke(messages, stop=stop, **call)
        from malspark.llm.transient import short_waits_only

        limit = asyncio.timeout(deadline)
        try:
            # The next model is nearer than a long wait for this one.
            with short_waits_only():
                async with limit:
                    return await runnable.ainvoke(messages, stop=stop, **call)
        except TimeoutError as exc:
            if not limit.expired():
                # Another limit inside the call ended it, not the turn deadline.
                raise
            raise self._stalled(index, deadline) from exc

    def _generate(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        run_manager: Any = None,
        **kwargs: Any,
    ) -> ChatResult:
        return self._generate_in_order(messages, stop, **kwargs)

    def _generate_in_order(
        self, messages: list[BaseMessage], stop: list[str] | None, **kwargs: Any
    ) -> ChatResult:
        admission = _admission_of(kwargs)
        tools, tool_kwargs, call = self._split(kwargs)
        asking = _Asking(self)
        try:
            while asking.index < len(self.models):
                index = asking.index
                runnable = self._runnable(self.models[index], tools, tool_kwargs)
                try:
                    with self._attempt(index, admission, call, asking.again) as attempt_call:
                        readable = self._readable_by(index, messages)
                        with list_waits(asking.how):
                            answer = self._ask_sync(
                                index, runnable, readable, stop, attempt_call, asking.how
                            )
                except Exception as raised:
                    pause = asking.failed(raised)
                    if pause and asking.waiting:
                        wait_here(pause)
                    elif pause:
                        time.sleep(pause)
                    continue
                asking.over(BACK)
                return self._stamp(answer, index, asking.before(index), asking.retried)
        finally:
            asking.close()
        raise RuntimeError(f"{self.agent or 'agent'} has no model to call")

    async def ainvoke(self, *args: Any, **kwargs: Any) -> Any:
        """LangChain's, with a cancel of the job during a wait raised as the cancel.

        It reads what a call was ended by as a failed answer, and fails itself
        over one that is no error of a model.
        """
        from malspark.core.cancellation import current

        try:
            return await super().ainvoke(*args, **kwargs)
        except Exception:
            job = current()
            if job is not None:
                job.check("while a model was asked")
            raise

    async def _agenerate(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        run_manager: Any = None,
        **kwargs: Any,
    ) -> ChatResult:
        return await self._agenerate_in_order(messages, stop, **kwargs)

    async def _agenerate_in_order(
        self, messages: list[BaseMessage], stop: list[str] | None, **kwargs: Any
    ) -> ChatResult:
        admission = _admission_of(kwargs)
        tools, tool_kwargs, call = self._split(kwargs)
        asking = _Asking(self)
        try:
            while asking.index < len(self.models):
                index = asking.index
                runnable = self._runnable(self.models[index], tools, tool_kwargs)
                try:
                    with self._attempt(index, admission, call, asking.again) as attempt_call:
                        readable = self._readable_by(index, messages)
                        with list_waits(asking.how):
                            answer = await self._ask_async(
                                index, runnable, readable, stop, attempt_call
                            )
                except Exception as raised:
                    pause = asking.failed(raised)
                    if pause and asking.waiting:
                        await wait_on_the_loop(pause)
                    elif pause:
                        await asyncio.sleep(pause)
                    continue
                asking.over(BACK)
                return self._stamp(answer, index, asking.before(index), asking.retried)
        finally:
            asking.close()
        raise RuntimeError(f"{self.agent or 'agent'} has no model to call")


class _Asking:
    """Where one call is in its list: the model asked now, and what the ones before it failed of.

    **A lost connection is waited out by the list, once every model was asked.**
    Another provider behind the same dead line is no help, and one that is
    reachable, a server on this machine above all, answers at once: so no model
    waits by itself. Where the list came to its end and a model's connection was
    gone, the list waits (``core.lost_connection``) and asks the models whose
    connection it was again, in the list's own order. A model that failed for
    another reason has said so and is not asked again.
    """

    def __init__(self, models: FallbackChatModel) -> None:
        self._list = models
        self.index = models.answering
        self.retried: list[str] = []
        self._failures: dict[int, str] = {}
        # The failure the model at ``index`` is asked again after.
        self._waited: Exception | None = None
        # The models to ask after the one at ``index``, and those of this round
        # whose connection was gone, with the failure of each.
        self._next = list(range(self.index + 1, len(models.models)))
        self._gone: dict[int, tuple[str, Exception]] = {}
        self._behind_round: dict[int, Exception] = {}
        self._line: ConnectionWait | None = None
        self._asked_at = time.monotonic()

    @property
    def again(self) -> bool:
        """Whether the model at ``index`` was asked before in this call."""
        return self._waited is not None

    @property
    def waiting(self) -> bool:
        return self._line is not None and self._line.under_way

    @property
    def how(self) -> str:
        return IN_A_LIST_AGAIN if self.waiting else IN_A_LIST

    def over(self, outcome: str) -> None:
        if self._line is not None:
            self._line.over(outcome)

    def close(self) -> None:
        """The call is over; a wait still under way was ended from outside."""
        if self._line is not None:
            self._line.close(STOPPED)

    def before(self, index: int) -> list[str]:
        """The failures of the models before ``index``, in order."""
        return [said for at, said in sorted(self._failures.items()) if at < index]

    def failed(self, raised: Exception) -> float:
        """What to wait, in seconds, before the model at ``index`` is asked; ``index`` moved on.

        Raises the failure the call ends with where no model is left to ask.
        """
        recorder, since = recorder_of(self._list.models[self.index]), self._asked_at
        pause: float | None = None
        try:
            pause = self._next_after(raised)
        finally:
            if lost_connection(raised) is not None:
                note_time_lost(recorder, since, pause)
            else:
                note_reached()
            self._asked_at = time.monotonic() + (pause or 0.0)
        return pause

    def _next_after(self, raised: Exception) -> float:
        models = self._list
        exc = _behind(raised, self._waited, bool(self._failures))
        if provider_failure(exc) is None:
            raise raised
        lost = None if refused_repeat(exc) is not None else lost_connection(exc)
        if self.waiting and lost is None and refused_repeat(exc) is None:
            # Something answered: the line is there again.
            self.over(BACK)
        pause = models._pause(self.index, exc, self._waited is not None)
        if pause is not None:
            self._waited = exc
            return pause
        if lost is not None:
            self._gone[self.index] = (lost, exc)
        if not (self.waiting and lost is not None):
            self._failures[self.index] = models._failed(self.index, exc)
            self.retried.extend(_retries_given_up(exc))
        if self._next:
            self._to(self._next.pop(0))
            return 0.0
        pause = self._wait_out()
        if pause is not None:
            return pause
        if self._line is not None and self._line.tries:
            note_waited_out(exc)
        _carry_retries(exc, self.retried)
        if exc is raised:
            raise raised
        raise exc from exc.__cause__

    def _to(self, index: int) -> None:
        self.index = index
        self._waited = self._behind_round.get(index)

    def _wait_out(self) -> float | None:
        """The pause before the models whose connection was gone are asked again, or ``None``."""
        if not self._gone:
            return None
        gone = [recorder_of(self._list.models[index]) for index in sorted(self._gone)]
        if self._line is None:
            # One address that is waited for is enough: all are asked again.
            waits = map(connection_wait, gone)
            self._line = next((wait for wait in waits if wait is not None), None)
        if self._line is None:
            return None
        pause = self._line.pause(self._gone[min(self._gone)][0])
        if pause is None:
            if self._line.used_up:
                for recorder in gone:
                    note_address(recorder, IN_VAIN)
            return None
        self._behind_round = {index: exc for index, (_lost, exc) in self._gone.items()}
        order, self._gone = sorted(self._gone), {}
        self._next = order[1:]
        self._to(order[0])
        return pause


def _provider_named(label: str) -> str:
    """The provider a ``provider/model`` label names, or ``""``."""
    provider, slash, _model = label.partition("/")
    return provider.strip().lower() if slash else ""


def _without_foreign_reasoning(message: AIMessage, asked: str, unnamed: str) -> AIMessage:
    """``message`` without its reasoning blocks where another provider's model wrote it.

    ``unnamed`` is the label an answer that names no model is taken to carry.
    """
    content = message.content
    if not isinstance(content, list):
        return message
    kept = [
        block
        for block in content
        if not (isinstance(block, dict) and block.get("type") in _REASONING_BLOCKS)
    ]
    if len(kept) == len(content):
        return message
    writer = _provider_named(str(message.response_metadata.get(MODEL_KEY) or "") or unnamed)
    if not writer or writer == asked:
        return message
    return message.model_copy(update={"content": kept or ""})


def _admission_of(kwargs: dict[str, Any]) -> Any:
    """The admission of the call: its binding's, else the one of the task making it."""
    from malspark.core.spend import current_admission

    return kwargs.get(ADMISSION_KEY) or current_admission()


def restart_models(
    model: Any, *, loop_seconds: float | None = None, share: float | None = None
) -> None:
    """Start a loop on a model list: its first model again, and a deadline for this loop.

    ``loop_seconds`` is the budget *this* loop runs under — the one the loop
    itself read, a caller's ask ceiling included — and each turn's deadline is
    then a share of what is left of it at that turn, so a stall is replaced
    before the limit that would otherwise cancel it. An
    agent asked for help runs under the ask's clock, which can be far shorter
    than its own; a deadline fixed from its own budget let the ask cancel the
    stall before the list ever moved. A no-op for any other model.

    ``None`` is a loop with no time limit: no turn deadline is set, and a
    stalled model is ended at its whole-call deadline
    (``generation_rate.call_deadline``), which the list reads as a provider
    failure and moves on from.

    For any model, a lone one too, the loop's clock is also what a provider's
    long ``Retry-After`` is measured against (``transient.longest_wait``).
    """
    from malspark.llm.transient import note_loop_clock

    note_loop_clock(loop_seconds)
    if not isinstance(model, FallbackChatModel):
        return
    model.restart()
    if loop_seconds is None or loop_seconds <= 0:
        # A loop with no time limit: no share of a clock to take.
        model.leave_loop()
        return
    if share is None:
        share = _configured_share()
    if share > 0:
        model.enter_loop(float(loop_seconds), float(share))


def _configured_share() -> float:
    try:
        from malspark.core.config import get_settings

        return float(get_settings().llm.fallback_turn_share)
    except Exception as exc:  # noqa: BLE001 — the shipped share, when settings are unreadable
        logger.debug("fallback turn share not read (%s).", exc)
        return 0.5


def turn_share_seconds(cfg: Any, agent: str) -> float:
    """The deadline a model list is built with: ``llm.fallback_turn_share`` of the agent's budget.

    The budget is read the way the loop reads it — the agent's own
    definition, then the per-agent override map, then the deployment's
    default — and none of them set is no deadline (``0.0``). The reporter,
    which runs no loop, takes a share of
    ``reporting.composer_per_section_timeout``, the limit each of its calls
    runs under. Every loop start resets it to a share of the budget that loop
    actually has (:func:`restart_models`).
    """
    try:
        share = float(getattr(cfg.llm, "fallback_turn_share", 0.5))
        if agent == "reporter":
            # The reporter runs no loop: what bounds each of its calls is the
            # composer's per-section timeout, which the narrative round sits
            # inside as well.
            section = getattr(getattr(cfg, "reporting", None), "composer_per_section_timeout", 0)
            return float(section) * share if section and share > 0 else 0.0
        definitions = getattr(getattr(cfg, "agents", None), "definitions", None) or {}
        definition = definitions.get(agent) if isinstance(definitions, dict) else None
        own = getattr(definition, "timeout_seconds", None)
        overrides = getattr(cfg, "react_agent_timeout_overrides", {}) or {}
        budget = own or overrides.get(agent) or getattr(cfg, "react_agent_timeout", None)
        # No time limit anywhere is no deadline: a stalled model is ended at
        # its whole-call deadline (``generation_rate.call_deadline``).
        return max(1.0, float(budget) * share) if budget and share > 0 else 0.0
    except Exception as exc:  # noqa: BLE001 — no deadline is the lone-model behaviour
        logger.debug("fallback turn deadline not read (%s).", exc)
        return 0.0


def turn_position(message: Any) -> int:
    """The place in its agent's list of the model that gave one answer; 0 for a lone model."""
    metadata = getattr(message, "response_metadata", None)
    held = metadata.get(POSITION_KEY) if isinstance(metadata, dict) else None
    return held if isinstance(held, int) and not isinstance(held, bool) and held >= 0 else 0


def turn_model(message: Any, default: str = "") -> tuple[str, str]:
    """``(model label, fallback reason)`` for one answer.

    The reason is ``""`` on a turn the agent's first model gave.
    """
    metadata = getattr(message, "response_metadata", None)
    if not isinstance(metadata, dict):
        return default, ""
    return str(metadata.get(MODEL_KEY) or default), str(metadata.get(FALLBACK_KEY) or "")
