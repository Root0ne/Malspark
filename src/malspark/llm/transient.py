"""One retry policy for a provider saying "not now", on every model call.

A provider that answers 500, 503, 529 or 429, drops the connection, or ends a
stream with an ``overloaded_error`` event is describing its own state for a
second or two. The judge, the mediator and the reporting layer already asked
again (``retry_on_connection_error``); an analyst's own calls did not, and one
5xx on its first turn lost the whole analyst. This module is that one policy,
used in two places:

* :func:`retry_on_connection_error`, which wraps a whole call where the caller
  writes it (the judge, the mediator, the composer), and
* :func:`with_transient_retries`, which gives a provider's chat class the same
  retry on ``invoke`` and ``ainvoke``, so every call made through the model —
  an analyst's tool loop turns, its validation retry, its drops question, its
  revision — is asked again the same way.

The two never stack: a call already inside the policy (a judge call the
wrapper is retrying) is made once by the model, and the wrapper decides.

What is retried is narrow on purpose. A transport failure, the statuses a
provider uses to say "not now" (:data:`RETRYABLE_STATUSES`), and an error the
provider sent inside a stream that names its own overload or failure. A
refusal — 401, 402, 403, 404, 422 and the rest of the 400 family — is answered
once, because asking again cannot change it. A stall surfaces as
``TimeoutError`` (``ModelCallDeadline``) and is never retried here: that is
the anti-storm purpose ``max_retries=0`` on the provider SDKs exists for.

A retry of a call the spend ceiling admitted is admitted again under the same
reservation before it is sent: what the failed attempt cost is no longer there
to spend. Where the rest does not pay for it, the failure is the answer, and it
carries the refusal (:func:`refused_repeat`), so a caller that ends well at the
ceiling ends the same way.

A lost connection is waited out. Where the connection itself is gone
(``core.lost_connection``), the attempts above are over in seconds and the
connection is back in minutes: a call of a job then goes on asking at growing
pauses, for ``llm.connection_wait_seconds`` in all, never past the clock it runs
under and no longer than its job. The job's events say when that begins and how
it ended. A model list waits as a whole, after every model on it was asked
(``llm.fallback``). Nothing is waited for before the job has reached a model's
address, nor again for one a whole wait was in vain for until it answers
(``TokenLedger.waited_for``): a job whose address is wrong fails as fast as it
did, a wrong one beside a right one costs it one wait (or a loop's own shorter
clock, each time), and a line that is down for good does not cost every call one.

A retry repeats one model request and nothing else. No tool runs inside a
model request, so no tool call and no ledger entry is made twice.
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import math
import random
import time
from collections.abc import Awaitable, Callable, Iterator
from typing import TYPE_CHECKING, Any

from langchain_core.callbacks import BaseCallbackHandler
from langchain_core.tracers.context import register_configure_hook

from malspark.core.context_reset import reset_in_own_context
from malspark.core.logger import logger
from malspark.core.lost_connection import (
    ANSWERED,
    BACK,
    CONNECTED,
    IN_VAIN,
    NOTICED_AFTER_SECONDS,
    STOPPED,
    ConnectionWait,
    connection_made,
    lost_connection,
    wait_here,
    wait_on_the_loop,
)

if TYPE_CHECKING:
    from malspark.core.spend import SpendCeilingStop

# The statuses that mean "not now" rather than "no". A provider answering any
# of these is describing its own state, and a second attempt a couple of
# seconds later is the difference between a thin run and a lost one. Every
# other 4xx is a refusal about the request itself and is answered once. 529 is
# Anthropic's "overloaded".
RETRYABLE_STATUSES: frozenset[int] = frozenset({408, 409, 429, 500, 502, 503, 504, 529})

# The error types a provider names inside a stream (or a body) for its own
# state: overloaded, failing, rate limiting. Anthropic sends these as an
# ``error`` event after the stream began, on a response whose status was 200.
TRANSIENT_ERROR_TYPES: frozenset[str] = frozenset(
    {
        "overloaded_error",
        "api_error",
        "rate_limit_error",
        "timeout_error",
        "server_error",
        "internal_server_error",
        "service_unavailable",
        "service_unavailable_error",
    }
)

# The longest delay a provider's ``Retry-After`` may impose on us where nothing
# says how long the calling loop still has. Beyond it the caller's own budget
# may be the shorter answer, so the backoff below is used instead. A loop whose
# clock is known waits as long as that clock allows (:func:`longest_wait`).
MAX_RETRY_AFTER_SECONDS = 30

# How many times a call is made in all: the number the mediator's retry has
# always used.
DEFAULT_ATTEMPTS = 3

# Where an answer that needed a retry says so: one line per failed attempt.
# The token ledger reads it into the run summary.
RETRIES_KEY = "malspark_retries"

# What an error the provider sent inside a stream that had begun is called.
STREAM_ERROR_KIND = "error event in the stream"

# Set on an exception the policy gave up on after asking again: a model list
# reads it and moves on rather than waiting on the same model once more.
RETRIED_ATTRIBUTE = "malspark_retries_spent"

# Set on an exception whose repeat the spend ceiling refused: a policy around
# the model lets it go up as well.
NOT_REPEATED_ATTRIBUTE = "malspark_not_repeated"

# Beside it, the refusal itself (``core.spend.SpendCeilingStop``), read by
# :func:`refused_repeat`.
REFUSED_REPEAT_ATTRIBUTE = "malspark_refused_repeat"

# Set on an exception of a lost connection that was waited out in vain: a policy
# around the call that waited does not wait again.
WAITED_OUT_ATTRIBUTE = "malspark_waited_out"

# Set on an exception that left a model's own call (:class:`_FailedCalls`).
CALL_FAILED_ATTRIBUTE = "malspark_call_failed"

# The tag of a model that only asks other models: an error of its own code left
# no provider's call, and one of a model it asked is noted there.
MODEL_LIST_TAG = "malspark:model-list"

# The provider SDKs whose exceptions carry a status or a body this module reads
# are the ones the registered adapters declare, less those whose own client
# retries (``provider_base.transient_error_packages``).

# Set while a call runs inside the policy, so a model call nested in it is made
# once and the policy around it decides.
_INSIDE: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "malspark_inside_transient_retry", default=False
)

# The failure the request being made now repeats, ``None`` for a first attempt.
_REPEATING: contextvars.ContextVar[BaseException | None] = contextvars.ContextVar(
    "malspark_transient_repeating", default=None
)

# When the loop the running code is in ends, on the monotonic clock
# (:func:`note_loop_clock`): infinity for a loop with no time limit, ``None``
# where no loop said.
_LOOP_ENDS: contextvars.ContextVar[float | None] = contextvars.ContextVar(
    "malspark_transient_loop_ends", default=None
)


# When the wait the running code's model call is in ends, on the monotonic clock
# (:func:`answered_by`), and the loop clock that stood where it began; ``None``
# where nothing said.
_CALL_ENDS: contextvars.ContextVar[tuple[Callable[[], float], float | None] | None] = (
    contextvars.ContextVar("malspark_transient_call_ends", default=None)
)

# How a model list has its models treat a lost connection, which the list waits
# out itself: ``"asked"`` is the usual attempts and no wait, ``"asked again"``
# one attempt, made because the list waited. ``""`` for a call of no list.
IN_A_LIST = "asked"
IN_A_LIST_AGAIN = "asked again"
_LIST_WAITS: contextvars.ContextVar[str] = contextvars.ContextVar(
    "malspark_transient_list_waits", default=""
)


class TimeLost:
    """What a connection that was gone took of the calls under one clock, in seconds.

    For a clock that holds the model's own time (``reporting.round_clock``): the
    tries that failed and the pauses between them are not the model's. ``most``
    is the limit of a call's wait, 0 where it has none. A try made after a loss
    may fail as the one before it did, which shows after
    :data:`NOTICED_AFTER_SECONDS` at the latest: so much is counted until it ended.
    """

    def __init__(self) -> None:
        self.most = 0.0
        self._sum = 0.0
        self._until = 0.0  # counted up to here: a list and its models both tell
        self._trying_again = False

    def seconds(self) -> float:
        again = NOTICED_AFTER_SECONDS if self._trying_again else 0.0
        return min(self.most, self._sum + again)

    def lost(self, since: float, pause: float | None) -> None:
        """The try made at ``since`` was lost; the next is after ``pause``, ``None`` for none."""
        ends = time.monotonic() + (pause or 0.0)
        self._sum += max(0.0, ends - max(since, self._until))
        self._until = max(self._until, ends)
        self._trying_again = pause is not None

    def reached(self) -> None:
        """Something answered: from here on the time is the model's."""
        self._trying_again = False


_TIME_LOST: contextvars.ContextVar[TimeLost | None] = contextvars.ContextVar(
    "malspark_transient_time_lost", default=None
)


@contextlib.contextmanager
def answered_by(ends: Callable[[], float] | None, lost: TimeLost | None = None) -> Iterator[None]:
    """No wait for a lost connection inside the block outlasts ``ends()``, a monotonic time.

    ``lost`` is told what such a connection took of the calls inside.
    """
    token = _CALL_ENDS.set(None if ends is None else (ends, _LOOP_ENDS.get()))
    counting = _TIME_LOST.set(lost)
    try:
        yield
    finally:
        reset_in_own_context(_TIME_LOST, counting)
        reset_in_own_context(_CALL_ENDS, token)


def time_lost() -> float:
    """The seconds the clock the running call is under was moved by so far."""
    lost = _TIME_LOST.get()
    return 0.0 if lost is None else lost.seconds()


def note_time_lost(recorder: RetryRecorder | None, since: float, pause: float | None) -> None:
    """Tell the clock the running call is under of a lost try (:meth:`TimeLost.lost`)."""
    lost = _TIME_LOST.get()
    if lost is not None:
        lost.most = _patience(recorder)
        lost.lost(since, pause)


def note_reached() -> None:
    """Tell the clock the running call is under that something answered."""
    lost = _TIME_LOST.get()
    if lost is not None:
        lost.reached()


async def answered_within(awaitable: Awaitable[Any], seconds: float | None) -> Any:
    """``asyncio.wait_for``, with the calls inside told when it ends (:func:`answered_by`)."""
    if seconds is None:
        return await awaitable
    ends = time.monotonic() + float(seconds)
    with answered_by(lambda: ends):
        return await asyncio.wait_for(awaitable, timeout=float(seconds))


@contextlib.contextmanager
def list_waits(how: str) -> Iterator[None]:
    """Leave a lost connection inside the block to the model list that asks."""
    token = _LIST_WAITS.set(how)
    try:
        yield
    finally:
        reset_in_own_context(_LIST_WAITS, token)


def _clock_ends() -> float | None:
    """When the clock the running call is under ends, or ``None`` where none was said.

    A call with a wait of its own is under that one, and under a loop's too
    where the loop started inside it.
    """
    call, loop = _CALL_ENDS.get(), _LOOP_ENDS.get()
    if call is None:
        return loop
    ends, before = call
    return ends() if loop is None or loop == before else min(ends(), loop)


def _patience(recorder: RetryRecorder | None) -> float:
    """How long a call ``recorder`` follows waits for a lost connection, 0 for not at all."""
    limit = getattr(getattr(recorder, "ledger", None), "connection_wait_s", 0.0)
    return float(limit) if isinstance(limit, int | float) and limit > 0 else 0.0


def connection_patience(model: Any) -> float:
    """How long a call of ``model``, or of a list of models, waits for a lost connection."""
    from malspark.llm.generation_rate import _fallback_list

    return max((_patience(recorder_of(one)) for one in _fallback_list(model) or [model]), default=0)


def connection_wait(recorder: RetryRecorder | None) -> ConnectionWait | None:
    """The patience a call has with a lost connection, or ``None`` where it has none.

    A call no job's ledger follows has none: nobody would be told of the wait.
    Nor has one to an address that is not waited for (``TokenLedger.waited_for``).
    """
    limit = _patience(recorder)
    if recorder is None or limit <= 0 or not recorder.ledger.waited_for(recorder.address):
        return None
    told = recorder.ledger.told_of_a_wait(agent=recorder.agent, model=recorder.model)
    return ConnectionWait(limit, told=told, ends=_clock_ends)


def note_address(recorder: RetryRecorder | None, what: str) -> None:
    """Keep for the job what a call learned of the address of ``recorder``'s model."""
    note = getattr(getattr(recorder, "ledger", None), "note_address", None)
    if recorder is not None and callable(note):
        note(recorder.address, what)


def note_loop_clock(seconds: float | None) -> None:
    """The loop starting now ends in ``seconds``, or has no time limit when ``None``.

    Kept in the context of the task or thread that starts the loop, and carried
    from there to the task its turns run in (:func:`carrying_loop_clock`).
    """
    limited = seconds is not None and seconds > 0
    _LOOP_ENDS.set(time.monotonic() + float(seconds or 0.0) if limited else math.inf)


def loop_clock() -> float | None:
    """When the loop the running code is in ends, for :func:`carrying_loop_clock`."""
    return _LOOP_ENDS.get()


@contextlib.contextmanager
def carrying_loop_clock(ends: float | None) -> Iterator[None]:
    """Make ``ends`` (:func:`loop_clock`) the clock of the calls made inside the block."""
    token = _LOOP_ENDS.set(ends)
    try:
        yield
    finally:
        reset_in_own_context(_LOOP_ENDS, token)


def short_waits_only() -> contextlib.AbstractContextManager[None]:
    """Hold every wait inside to :data:`MAX_RETRY_AFTER_SECONDS`, whatever the loop has left."""
    return carrying_loop_clock(None)


def longest_wait() -> float:
    """The longest wait a provider may ask for now, in seconds.

    What is left of the running loop, never under
    :data:`MAX_RETRY_AFTER_SECONDS`. In a loop with no time limit it is the
    time one request may stay silent (``PROVIDER_REQUEST_TIMEOUT_SECONDS``).
    """
    ends = _LOOP_ENDS.get()
    if ends is None:
        return float(MAX_RETRY_AFTER_SECONDS)
    from malspark.llm.registry import PROVIDER_REQUEST_TIMEOUT_SECONDS

    left = PROVIDER_REQUEST_TIMEOUT_SECONDS if math.isinf(ends) else ends - time.monotonic()
    return max(float(MAX_RETRY_AFTER_SECONDS), float(left))


def _fits(seconds: float) -> bool:
    """Whether a wait of ``seconds``, lengthened as :func:`_wait_for` may, can be waited out."""
    if seconds <= 0:
        return False
    return (
        seconds <= MAX_RETRY_AFTER_SECONDS or seconds * (1.0 + RETRY_AFTER_JITTER) < longest_wait()
    )


def _from_a_provider(exc: BaseException) -> bool:
    """Whether ``exc`` is a provider SDK's error, or a class built on one.

    LangChain raises its own subclasses of the SDK's errors (a 503 from
    ``ChatOpenAI`` is ``langchain_openai``'s ``OpenAIAPIError``), so the whole
    class line is read, not the class's own module.
    """
    from malspark.llm.provider_base import transient_error_packages

    packages = transient_error_packages()
    return any(package in packages for package, _name in _class_names(exc))


def _named(names: set[tuple[str, str]], class_name: str) -> bool:
    """Whether a provider SDK's class called ``class_name`` is in ``names``."""
    from malspark.llm.provider_base import transient_error_packages

    return any((package, class_name) in names for package in transient_error_packages())


def _class_names(exc: BaseException) -> set[tuple[str, str]]:
    return {
        ((klass.__module__ or "").split(".", 1)[0], klass.__name__) for klass in type(exc).__mro__
    }


def _status(exc: BaseException) -> int | None:
    if not _from_a_provider(exc):
        return None
    for value in (
        getattr(exc, "status_code", None),
        getattr(getattr(exc, "response", None), "status_code", None),
    ):
        if isinstance(value, int) and not isinstance(value, bool) and 100 <= value <= 599:
            return value
    return None


def _error_types(exc: BaseException) -> set[str]:
    """The error type and code a provider wrote in the body of ``exc``, lower-cased."""
    found: set[str] = set()
    body = getattr(exc, "body", None)
    layers = [body]
    if isinstance(body, dict):
        layers.append(body.get("error"))
    for layer in layers:
        if isinstance(layer, dict):
            for key in ("type", "code"):
                value = layer.get(key)
                if isinstance(value, str) and value:
                    found.add(value.strip().lower())
    for attribute in ("type", "code"):
        value = getattr(exc, attribute, None)
        if isinstance(value, str) and value:
            found.add(value.strip().lower())
    return found


# What a provider calls an account that cannot pay for another call: an error
# type or code, or, where the type is a plain bad request, the sentence.
_OUT_OF_CREDIT_TYPES: frozenset[str] = frozenset(
    {
        "billing_error",
        "billing_hard_limit_reached",
        "billing_not_active",
        "insufficient_balance",
        "insufficient_quota",
    }
)
_OUT_OF_CREDIT_WORDS = ("credit balance is too low", "insufficient balance")


def out_of_credit(exc: BaseException) -> bool:
    """Whether the provider says the account cannot pay for another call. Never raises.

    Asking the same model again cannot change it; a model of another provider
    is paid for elsewhere. The message is read for a yes or a no alone.
    """
    try:
        if _error_types(exc) & _OUT_OF_CREDIT_TYPES:
            return True
        body = getattr(exc, "body", None)
        layers = [body, body.get("error")] if isinstance(body, dict) else []
        said = [layer.get("message") for layer in layers if isinstance(layer, dict)]
        return any(
            words in text.lower()
            for text in said
            if isinstance(text, str)
            for words in _OUT_OF_CREDIT_WORDS
        )
    except Exception:  # noqa: BLE001 — unreadable says nothing about an account
        return False


def _transport_failure(exc: BaseException) -> bool:
    from malspark.llm.generation_rate import _transport_failure as transport_failure

    return transport_failure(exc)


def _a_stall(exc: BaseException) -> bool:
    """Whether ``exc`` is a request that went silent until a timeout ended it.

    ``TimeoutError`` (``ModelCallDeadline`` among them), and the SDKs' own
    timeout classes, which both SDKs derive from ``APIConnectionError`` and
    LangChain derives again (``langchain_openai``'s ``OpenAITimeoutError``):
    asking a stalled request again is the storm ``max_retries=0`` prevents.
    """
    if isinstance(exc, TimeoutError):
        return True
    names = _class_names(exc)
    if _named(names, "APITimeoutError"):
        return True
    from malspark.llm.generation_rate import _transport_read_timeout

    return _transport_read_timeout(exc)


def transient_failure(exc: BaseException) -> str | None:
    """What transient provider failure ``exc`` is, in a few words, or ``None``.

    Never raises: an exception it cannot read is not transient, so it reaches
    the caller exactly as it did before.
    """
    try:
        if lost_connection(exc) is not None:
            return "connection error"
        if _a_stall(exc):
            return None
        # A server saying the request did not fit its window (some llama.cpp
        # builds answer it as 500): asking again cannot fit it, and the loop's
        # own window handling is what reads it.
        from malspark.llm.context_window import window_full_error

        if window_full_error(exc):
            return None
        names = _class_names(exc)
        if _named(names, "APIConnectionError"):
            return "connection error"
        # An account that cannot pay is answered 429 by some providers; the
        # quota is not back in a few seconds, as a rate limit is.
        if _from_a_provider(exc) and out_of_credit(exc):
            return None
        status = _status(exc)
        # The provider's own word on this answer, as the Anthropic SDK read it.
        told = should_retry_header(exc) if _from_a_provider(exc) else None
        if told is False:
            return None
        if status is not None and (status in RETRYABLE_STATUSES or told):
            return f"HTTP {status}"
        if status is not None and status >= 400:
            # A refusal about the request: asking again cannot change it.
            return None
        if _from_a_provider(exc) and _error_types(exc) & TRANSIENT_ERROR_TYPES:
            # A stream that began and then carried the provider's own error:
            # its status is the stream's own 200, and the body says what
            # happened.
            return STREAM_ERROR_KIND
        if status is not None:
            return None
        if _transport_failure(exc):
            return "connection error"
    except Exception:  # noqa: BLE001 — unreadable is not transient
        return None
    return None


def note_refused_repeat(exc: BaseException, refusal: BaseException) -> None:
    """Mark ``exc`` as the failure whose repeat the spend ceiling refused. Never raises."""
    # Written by their names (``RETRIED_ATTRIBUTE``, ``NOT_REPEATED_ATTRIBUTE``,
    # ``REFUSED_REPEAT_ATTRIBUTE``), never computed ones.
    with contextlib.suppress(Exception):
        exc.malspark_retries_spent = True  # type: ignore[attr-defined]
        exc.malspark_not_repeated = True  # type: ignore[attr-defined]
        exc.malspark_refused_repeat = refusal  # type: ignore[attr-defined]


def refused_repeat(exc: BaseException) -> SpendCeilingStop | None:
    """The spend ceiling's refusal to repeat the request that failed as ``exc``, or ``None``."""
    from malspark.core.spend import SpendCeilingStop

    refusal = getattr(exc, REFUSED_REPEAT_ATTRIBUTE, None)
    return refusal if isinstance(refusal, SpendCeilingStop) else None


def not_repeated(exc: BaseException) -> str:
    """The clause that names the ceiling's refusal to repeat ``exc``'s request, or ""."""
    refusal = refused_repeat(exc)
    return f", {NOT_REPEATED}: {refusal}" if refusal else ""


class _FailedCalls(BaseCallbackHandler):
    """Notes each error that left a model's own call, for :func:`answer_lost`.

    LangChain tells it of what the client of any provider raised, and of nothing
    else: a callback that refuses the call, its admission and what is made of the
    reply afterwards lie outside. The retry loops are no such place, as a ledger
    read and the sizing of its next turn run inside them too.
    """

    run_inline = True
    ignore_chat_model = True
    ignore_chain = True
    ignore_agent = True
    ignore_retriever = True
    ignore_retry = True
    ignore_custom_event = True

    def on_llm_error(
        self, error: BaseException, *, tags: list[str] | None = None, **kwargs: Any
    ) -> None:
        if MODEL_LIST_TAG not in (tags or ()):
            # Written by its name (``CALL_FAILED_ATTRIBUTE``), never a computed one.
            with contextlib.suppress(Exception):
                error.malspark_call_failed = True  # type: ignore[attr-defined]


# On every model call of the process, whichever adapter built the model. It
# keeps nothing of a call, so one serves them all.
_NOTES_FAILED_CALLS = _FailedCalls()
_FAILED_CALLS: contextvars.ContextVar[_FailedCalls | None] = contextvars.ContextVar(
    "malspark_failed_calls", default=_NOTES_FAILED_CALLS
)
register_configure_hook(_FAILED_CALLS, inheritable=False)


# How :func:`answer_lost` opens the ceiling's sentence after a failure it did not repeat.
NOT_REPEATED = "and it was not repeated"


class NoTimeLeft(TimeoutError):
    """A request that was not sent, because too little of its round's time was left for it."""


class EmptyReply(Exception):
    """A reply that came and holds no answer (``answer_text.says_nothing``)."""


_EMPTY_REPLY = "the model's reply to it was empty"

# Where LangChain looks for the message of a reply that holds none (no choice in
# its list, a stream that ended before its first piece), and what it raises there.
_LOOKS_FOR_THE_MESSAGE: dict[str, type[Exception]] = {
    "invoke": IndexError,
    "ainvoke": IndexError,
    "generate_from_stream": ValueError,
}


def _held_no_message(exc: BaseException) -> bool:
    """Whether ``exc`` is LangChain's own, for a reply with no message in it.

    Read from the function that raised it: the class is one any code raises, and
    the lookup in ``ainvoke`` lies after the call, where no callback is told of it.
    """
    raised = exc.__traceback__
    while raised is not None and raised.tb_next is not None:
        raised = raised.tb_next
    if raised is None:
        return False
    frame = raised.tb_frame
    kind = _LOOKS_FOR_THE_MESSAGE.get(frame.f_code.co_name)
    return (
        kind is not None
        and type(exc) is kind
        and frame.f_globals.get("__name__") == "langchain_core.language_models.chat_models"
    )


def answer_held(reply: Any) -> Any:
    """``reply``, the answer to a correction; :class:`EmptyReply` where it holds none.

    One the model refused, or that ran out of tokens before its first word, says so.
    """
    from malspark.core.truncation_ledger import hit_length_cap, refusal_of
    from malspark.llm.answer_text import says_nothing

    if not says_nothing(reply):
        return reply
    refused = refusal_of(reply)
    if refused is not None:
        raise EmptyReply(f"the model refused to answer it ({refused})")
    raise EmptyReply(
        "the model's reply to it was cut at the token limit with no text written"
        if hit_length_cap(reply)
        else _EMPTY_REPLY
    )


# The statuses with which a provider calls the request itself malformed.
_MALFORMED_STATUSES: frozenset[int] = frozenset({400, 422})


# The packages whose errors are Python's own or this program's.
_OWN_PACKAGES = frozenset({"builtins", "asyncio", "concurrent", "malspark"})


def _left_a_call(exc: BaseException) -> bool:
    """Whether ``exc`` left a model's own call, or is an error of a client that makes them."""
    from malspark.llm.fallback import _TRANSPORT_PACKAGES
    from malspark.llm.provider_base import provider_error_packages

    packages = provider_error_packages() | _TRANSPORT_PACKAGES
    return bool(getattr(exc, CALL_FAILED_ATTRIBUTE, False)) or any(
        package in packages for package, _name in _class_names(exc)
    )


def _failure_said(exc: BaseException) -> str:
    """The failure on the provider's side ``exc`` is, for a reader of the report, or "".

    Read as a model list reads one (``fallback.provider_failure``), a refusal of
    the content included. "" for a request the provider calls malformed, and for
    an error that is no provider's and did not leave a model's own call.
    """
    from malspark.llm.context_window import window_full_error
    from malspark.llm.fallback import _status_of, provider_failure
    from malspark.llm.provider_base import provider_error_packages

    try:
        # A provider's client wraps its own error, a few explicit causes deep.
        chain: list[BaseException] = []
        link: BaseException | None = exc
        while link is not None and link not in chain and len(chain) < 4:
            chain.append(link)
            link = link.__cause__
        if any(window_full_error(one) for one in chain):
            return (
                "the correction is longer than the request that was answered, and does not fit "
                "the model's context window"
            )
        if isinstance(exc, ConnectionError) and not any(_left_a_call(one) for one in chain):
            # A connection this program holds elsewhere: a store, a tool server.
            return ""
        failed = provider_failure(exc)
        statuses = [status for one in chain if (status := _status_of(one)) is not None]
        if not failed and _MALFORMED_STATUSES.intersection(statuses):
            return ""
        if transient_failure(exc) == "connection error":
            return "the connection to the model was lost"
        if _a_stall(exc):
            return "the model did not answer in time"
        if failed:
            return failed
        refused = next((status for status in statuses if status >= 400), None)
        if refused is not None:
            return f"the provider refused the request (HTTP {refused})"
        if any(package in provider_error_packages() for package, _name in _class_names(exc)):
            return f"the model's client reported an error ({type(exc).__name__})"
    except Exception as unread:  # noqa: BLE001 — what the call's own note says still holds
        logger.debug("A failure could not be read (%s).", type(unread).__name__)
    if getattr(exc, CALL_FAILED_ATTRIBUTE, False):
        # Never its message: it can quote the reply.
        return f"the call to the model failed before an answer could be read ({type(exc).__name__})"
    return ""


def answer_lost(exc: BaseException) -> tuple[str, bool] | None:
    """Why a correction brought no answer, for a reader of the report, and whether it was sent.

    For whatever ended it on the way: the spend ceiling, the round's clock, a
    full context window, any failure of the provider or of its account, a refusal
    of the content, a reply that could not be read or that is empty. ``None`` for
    the three that are the caller's to see: a cancellation, an error of this program
    outside the model call, and a request the provider calls malformed (HTTP 400 or
    422 that names neither a full window, nor the account, nor a refusal of the
    content).
    """
    from malspark.core.spend import SpendCeilingStop

    if _cancelled(exc):
        return None
    if isinstance(exc, SpendCeilingStop):
        return str(exc), exc.sent
    if isinstance(exc, NoTimeLeft):
        return str(exc), False
    if isinstance(exc, EmptyReply):
        return str(exc), True
    if _held_no_message(exc):
        return _EMPTY_REPLY, True
    said = _failure_said(exc) if isinstance(exc, Exception) else ""
    if not said:
        return None
    return f"{said}{not_repeated(exc)}", True


def provider_fault(exc: BaseException) -> str:
    """One bounded line about a provider failure, safe to put in a log.

    The class and, for a status error, the status. Deliberately not the body:
    a provider that quotes the offending request back has quoted a credential
    back, and this line is written to a log file that outlives the run.
    """
    note_a_window_that_moved(exc)
    status = getattr(exc, "status_code", None)
    return f"{type(exc).__name__}" + (f" {status}" if status else "")


def fault_for_log(exc: BaseException) -> str:
    """What a failed round's log line says of ``exc``, never in a provider's own words.

    A provider, or a gateway before it, can quote the request back, credential
    included, and an error of this program can quote that one. So a message is
    kept only where every error it came from is Python's own or this program's
    and none left a model's call; otherwise each is named by its class and, for
    a status error, the status (:func:`provider_fault`). A deadline of this
    program keeps its sentence unless it repeats one of the others.
    """
    links: list[BaseException] = []
    waiting = [exc]
    while waiting and len(links) < 8:
        link = waiting.pop(0)
        if any(link is seen for seen in links):
            continue
        links.append(link)
        before = link.__cause__ or link.__context__
        waiting += [*([before] if before is not None else ()), *getattr(link, "exceptions", ())]
    ours = [(type(link).__module__ or "").split(".", 1)[0] in _OWN_PACKAGES for link in links]
    own = not waiting and all(
        mine and not getattr(link, CALL_FAILED_ATTRIBUTE, False)
        for link, mine in zip(links, ours, strict=True)
    )
    said = []
    for link, mine in zip(links, ours, strict=True):
        text = str(link).strip()
        others = [words for one in links if one is not link and (words := str(one).strip())]
        deadline = isinstance(link, TimeoutError) and type(link) is not TimeoutError and mine
        if not own and (not deadline or any(words in text for words in others)):
            text = ""
        said.append(f"{type(link).__name__}: {text}" if text else provider_fault(link))
    return " <- ".join(said)


def note_a_window_that_moved(exc: BaseException) -> None:
    """Retire the learned windows when a server says a request did not fit.

    The learned window is believed for a while, so a server restarted with a
    smaller one is sized against the figure it used to serve — and the room
    check cannot catch that, because the room check measures against the
    believed window. The server itself says so the first time a request
    overflows, and that sentence is the only free correction there is.

    The message is read here and nowhere else it could leak: what is taken
    from it is a yes or a no, and nothing of it is logged or stored.
    """
    from malspark.llm.context_window import note_provider_error

    with contextlib.suppress(Exception):
        note_provider_error(str(exc))


def cause_chain(exc: BaseException, limit: int = 4) -> str:
    """``exc``'s causes, innermost last, as one line.

    ``str(APIConnectionError)`` is the words "Connection error." whatever
    produced it: a refused socket, a TLS failure, and an httpx pool being used
    from an event loop other than the one it was opened on all read the same.
    The last of those is a bug in this process rather than a blip on the wire,
    and the chain is where the difference is, so the chain is what gets logged.
    """
    parts: list[str] = []
    seen: set[int] = {id(exc)}
    cause: BaseException | None = exc.__cause__ or exc.__context__
    while cause is not None and len(parts) < limit and id(cause) not in seen:
        parts.append(repr(cause))
        seen.add(id(cause))
        cause = cause.__cause__ or cause.__context__
    return " <- ".join(parts) if parts else "no cause recorded"


def retry_after(exc: BaseException, default: int) -> int:
    """The provider's own ``Retry-After``, when it sent a usable one.

    Both forms RFC 9110 allows: delta-seconds, and an HTTP-date, which several
    hosted providers send on 429 and 503. A wait longer than the running loop
    allows (:func:`longest_wait`) is no usable one: the default is the answer.
    """
    headers = getattr(getattr(exc, "response", None), "headers", None)
    raw = ""
    if headers is not None:
        with contextlib.suppress(Exception):
            raw = str(headers.get("retry-after") or "").strip()
    if not raw:
        return default
    try:
        seconds = int(float(raw))
    except (TypeError, ValueError, OverflowError):
        seconds = _seconds_until(raw)
    if _fits(seconds):
        return seconds
    return default


def _seconds_until(http_date: str) -> int:
    """An HTTP-date as seconds from now, or ``0`` when it is not one."""
    from datetime import UTC, datetime
    from email.utils import parsedate_to_datetime

    try:
        when = parsedate_to_datetime(http_date)
    except (TypeError, ValueError):
        return 0
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return int((when - datetime.now(UTC)).total_seconds())


# The most a provider's own wait is lengthened by, as a share of it: enough
# that analysts told the same wait by one provider do not all ask again in the
# same instant, never so much that the wait is shorter than it asked.
RETRY_AFTER_JITTER = 0.1


def _header(exc: BaseException, name: str) -> str:
    headers = getattr(getattr(exc, "response", None), "headers", None)
    if headers is None:
        return ""
    with contextlib.suppress(Exception):
        return str(headers.get(name) or "").strip()
    return ""


def asked_wait(exc: BaseException) -> float | None:
    """The wait the provider asked for, in seconds, or ``None`` when it asked for none usable.

    ``retry-after-ms`` first, as the Anthropic SDK read it, then
    ``Retry-After`` (:func:`retry_after`). A wait the running loop does not
    allow (:func:`longest_wait`) is no usable answer.
    """
    raw = _header(exc, "retry-after-ms")
    if raw:
        try:
            seconds = float(raw) / 1000.0
        except ValueError:
            seconds = 0.0
        if _fits(seconds):
            return seconds
    asked = retry_after(exc, 0)
    return float(asked) if asked else None


def should_retry_header(exc: BaseException) -> bool | None:
    """The provider's ``x-should-retry`` answer, as the Anthropic SDK read it, or ``None``."""
    raw = _header(exc, "x-should-retry").lower()
    if raw == "true":
        return True
    if raw == "false":
        return False
    return None


def _wait_for(exc: BaseException, attempt: int) -> float:
    """The delay before the next attempt: the provider's own wait, else jittered backoff.

    The provider's wait is honoured and lengthened by up to
    :data:`RETRY_AFTER_JITTER` of itself, never shortened. The backoff is 1 s
    then 2 s, each drawn from half to one and a half times itself, so analysts
    that failed together do not ask again together.
    """
    asked = asked_wait(exc)
    if asked is not None:
        return asked * (1.0 + RETRY_AFTER_JITTER * random.random())  # noqa: S311 — spacing
    backoff = float(2**attempt)
    return backoff * (0.5 + random.random())  # noqa: S311 — spacing, not security


def announce_long_wait(
    recorder: RetryRecorder | None, asked: float | None, wait: float, kind: str
) -> None:
    """Tell who follows the run that a call waits ``wait`` seconds, where that is long.

    A provider that asked for more than :data:`MAX_RETRY_AFTER_SECONDS` leaves
    an agent silent for minutes. A shorter wait is a line of the log alone.
    """
    if recorder is not None and asked is not None and asked > MAX_RETRY_AFTER_SECONDS:
        recorder.waiting(wait, f"{kind}: the provider asked for this wait")


def _stamp(result: Any, retried: list[str]) -> Any:
    """``result`` with the failed attempts written on the answer that followed them."""
    if not retried:
        return result
    message = result.get("raw") if isinstance(result, dict) else result
    metadata = getattr(message, "response_metadata", None)
    if isinstance(metadata, dict):
        with contextlib.suppress(Exception):
            metadata[RETRIES_KEY] = [*list(metadata.get(RETRIES_KEY) or []), *retried]
    return result


def retries_of(message: Any) -> list[str]:
    """The failed attempts an answer says came before it, one line each."""
    metadata = getattr(message, "response_metadata", None)
    if not isinstance(metadata, dict):
        return []
    rows = metadata.get(RETRIES_KEY)
    return [str(row) for row in rows] if isinstance(rows, list) else []


class RetryRecorder(BaseCallbackHandler):
    """Where one model's failed attempts are written for the run: the job's token ledger.

    Attached to a model's callbacks where the job builds it
    (:func:`attach_retry_recorder`), so every retry of that model is a row the
    moment it is decided — whether the call is then answered, handed to the
    next model of a list, or lost — and every failed attempt is charged to the
    spend ceiling as the provider bills it. It takes no part in the call's
    own callbacks.
    """

    ignore_llm = True
    ignore_chat_model = True
    ignore_chain = True
    ignore_agent = True
    ignore_retriever = True
    ignore_retry = True
    ignore_custom_event = True

    def __init__(self, ledger: Any, agent: str, model: str, address: str = "") -> None:
        super().__init__()
        self.ledger = ledger
        self.agent = agent
        self.model = model
        # What the model's connections go to, whichever model is asked there.
        self.address = address or model
        # The agent's own ceiling on the same model (``llm.agent_ceiling``),
        # where it sets one: a billed failed attempt counts toward it too.
        self.ceiling: Any = None

    def retried(self, reason: str) -> None:
        """One retry, as a row of the run summary's Provider Retries."""
        add = getattr(self.ledger, "add_retry", None)
        if callable(add):
            with contextlib.suppress(Exception):
                add(agent=self.agent, model=self.model, reason=reason)

    def waiting(self, seconds: float, reason: str) -> None:
        """One long wait before the same model is asked again, told to who follows the run."""
        tell = getattr(self.ledger, "tell_wait", None)
        if callable(tell):
            with contextlib.suppress(Exception):
                tell(agent=self.agent, model=self.model, seconds=seconds, reason=reason)

    def charge_failed(self, exc: BaseException, prompt: Any) -> None:
        """Charge one failed attempt to the spend ceiling as the provider bills it.

        A failure before any piece of the answer arrived (a 5xx, a refused
        connection) generated nothing and is charged nothing, except a request
        cancelled from outside: whether it was sent before it was cancelled is
        not detectable here, so it is charged the prompt as a labelled
        estimate (``CANCELLED_ATTEMPT_ESTIMATE``) that may overstate when it
        was cancelled before it left. A failure after
        pieces streamed is charged the usage the error carries where it carries
        one, and otherwise a stated estimate: the prompt at
        ``CHARS_PER_TOKEN`` characters a token, priced with the share of the
        model's input this job measured read from the cache (as uncached input,
        said to overstate, where none is measured), and the pieces that
        streamed as output.

        A stream whose provider reported the call's prompt usage before the
        answer began (Anthropic's ``message_start``: input, cache reads and
        writes) is charged that usage as reported, and its output as the
        closing usage stated it where one arrived; otherwise the output is
        estimated from the characters that streamed, at ``CHARS_PER_TOKEN``,
        and only the output is stated as estimated (``estimated_part``). A
        stream that reported nothing and streamed nothing is charged nothing.
        """
        with contextlib.suppress(Exception):
            usage = _usage_carried(exc)
            if usage is not None:
                self._charge(usage, None)
                return
            if self._charge_streamed(exc):
                return
            pieces = int(getattr(exc, PIECES_ATTRIBUTE, 0) or 0)
            from malspark.core.spend import AT_CACHED_SHARE
            from malspark.llm.context_window import tokens_for_chars

            if pieces <= 0:
                # A request cancelled from outside was sent, and its provider
                # bills the prompt it read; any other failure before a piece
                # arrived (a refused connection, a 5xx) read nothing.
                if _cancelled(exc):
                    self._charge(
                        None,
                        {
                            "input_tokens": tokens_for_chars(_prompt_chars(prompt)),
                            "output_tokens": 0,
                            "source": CANCELLED_ATTEMPT_ESTIMATE,
                            AT_CACHED_SHARE: True,
                        },
                    )
                return

            estimate = {
                "input_tokens": tokens_for_chars(_prompt_chars(prompt)),
                "output_tokens": pieces,
                "source": FAILED_ATTEMPT_ESTIMATE,
                # A long conversation reads most of its prompt from the cache:
                # priced at the share the job measured, where it measured one.
                AT_CACHED_SHARE: True,
            }
            self._charge(None, estimate)

    def _charge_streamed(self, exc: BaseException) -> bool:
        """Charge a failed stream by the usage its provider reported; whether it reported any."""
        from types import SimpleNamespace

        from malspark.core.spend import OUTPUT_ESTIMATED
        from malspark.core.token_ledger import turn_usage
        from malspark.llm.context_window import tokens_for_chars
        from malspark.llm.generation_rate import STREAM_USAGE_ATTRIBUTE

        streamed = getattr(exc, STREAM_USAGE_ATTRIBUTE, None)
        if not isinstance(streamed, dict) or not isinstance(streamed.get("prompt"), dict):
            return False
        reported = turn_usage(
            SimpleNamespace(usage_metadata=streamed["prompt"], response_metadata={})
        )
        if reported is None:
            return False
        reported.pop("output_tokens", None)
        reported.pop("reasoning_tokens", None)
        output = streamed.get("output_tokens")
        if isinstance(output, int) and output > 0:
            self._charge({**reported, "output_tokens": output}, None)
            return True
        chars = int(streamed.get("output_chars") or 0)
        pieces = int(getattr(exc, PIECES_ATTRIBUTE, 0) or 0)
        estimated_output = tokens_for_chars(chars) if chars > 0 else pieces
        if estimated_output <= 0:
            # Nothing of the answer arrived: the prompt as reported, no output.
            self._charge({**reported, "output_tokens": 0}, None)
            return True
        self._charge(
            reported,
            {
                "output_tokens": estimated_output,
                "source": FAILED_STREAM_OUTPUT_ESTIMATE,
                OUTPUT_ESTIMATED: True,
            },
        )
        return True

    def _charge(
        self,
        usage: dict[str, int] | None,
        estimated: dict[str, Any] | None,
        *,
        noted: bool = False,
    ) -> None:
        """Settle one failed attempt, through the ledger so its record is kept with the calls.

        ``noted`` says the agent's own ceiling counted the call already.
        """
        if self.ceiling is not None and not noted:
            with contextlib.suppress(Exception):
                self.ceiling.note(usage, estimated)
        charge = getattr(self.ledger, "charge_failed_attempt", None)
        if callable(charge):
            charge(
                usage,
                agent=self.agent,
                model=self.model,
                call=FAILED_ATTEMPT_CALL,
                estimated=estimated,
            )
            return
        settle = getattr(getattr(self.ledger, "spend", None), "settle", None)
        if callable(settle):
            settle(usage, self.model, FAILED_ATTEMPT_CALL, estimated=estimated)


# How a cancelled request that streamed nothing is charged: the prompt it sent.
CANCELLED_ATTEMPT_ESTIMATE = (
    "estimated: the request was cancelled before any of its answer arrived; "
    "its prompt may have been billed"
)


def _cancelled(exc: BaseException) -> bool:
    """Whether ``exc`` is a cancellation from outside the request."""
    import asyncio
    from concurrent.futures import CancelledError

    return isinstance(exc, asyncio.CancelledError | CancelledError)


# What the spend meter names a failed attempt's charge, and how its estimate
# is stated.
FAILED_ATTEMPT_CALL = "failed attempt"
FAILED_ATTEMPT_ESTIMATE = (
    "estimated: the attempt failed after its answer began, before the provider reported usage"
)
FAILED_STREAM_OUTPUT_ESTIMATE = (
    "output estimated from the characters that streamed: the stream broke before the provider "
    "reported its output; its input and cache figures are the provider's"
)

# Set on an exception a model call raised after some of its answer streamed:
# how many generated pieces arrived (``generation_rate``).
PIECES_ATTRIBUTE = "malspark_pieces"

# Set on an exception the policy gave up on, where no recorder took the rows:
# the retries made before it, one line each, for whoever records the loss.
RETRIES_ATTRIBUTE = "malspark_retries"


def _usage_carried(exc: BaseException) -> dict[str, int] | None:
    """The usage a provider put on its error, where it put one."""
    body = getattr(exc, "body", None)
    for layer in (body, body.get("error") if isinstance(body, dict) else None):
        usage = layer.get("usage") if isinstance(layer, dict) else None
        if isinstance(usage, dict) and ("input_tokens" in usage or "output_tokens" in usage):
            return {
                "input_tokens": max(0, int(usage.get("input_tokens") or 0)),
                "output_tokens": max(0, int(usage.get("output_tokens") or 0)),
            }
    return None


def _prompt_chars(prompt: Any) -> int:
    from malspark.llm.generation_rate import _content_chars

    to_messages = getattr(prompt, "to_messages", None)
    if callable(to_messages):
        prompt = to_messages()
    return _content_chars(prompt)


def recorder_of(model: Any) -> RetryRecorder | None:
    """The recorder attached to ``model``'s callbacks, or ``None``."""
    callbacks = getattr(model, "callbacks", None)
    if not isinstance(callbacks, list):
        return None
    return next((cb for cb in callbacks if isinstance(cb, RetryRecorder)), None)


def attach_retry_recorder(llm: Any, ledger: Any, agent: str) -> Any:
    """Add a :class:`RetryRecorder` for ``agent`` to ``llm``'s callbacks, once; returns ``llm``.

    A model list gets one per model, each filed under the model it records.
    Never raises: a model that takes no callbacks keeps its retries on the
    answers that follow them.
    """
    if ledger is None or llm is None:
        return llm
    from malspark.llm.generation_rate import _endpoint_of, _fallback_list, model_name_of

    models = _fallback_list(llm)
    if models is not None:
        for inner in models:
            attach_retry_recorder(inner, ledger, agent)
        return llm
    try:
        existing = list(getattr(llm, "callbacks", None) or [])
        if any(isinstance(cb, RetryRecorder) for cb in existing):
            return llm
        # Models of one class that name no address ask the one its library knows.
        address = _endpoint_of(llm) or type(llm).__name__
        recorder = RetryRecorder(ledger, agent, model_name_of(llm), address)
        object.__setattr__(llm, "callbacks", [*existing, recorder])
    except Exception:  # noqa: BLE001 — recording must never break a model
        return llm
    return llm


def carry_retry_recorder(source: Any, target: Any) -> Any:
    """Attach ``source``'s recorder to ``target`` as well, when it has one; returns ``target``.

    For a model rebuilt in place of another (the llama.cpp self-heal), as the
    rate meter is carried (``generation_rate.carry_rate_meter``).
    """
    recorder = recorder_of(source)
    if recorder is None:
        return target
    return attach_retry_recorder(target, recorder.ledger, recorder.agent)


# The recorders of the models a policy around them asked, set while it runs:
# the policy writes its retries through the model that failed.
_ASKED: contextvars.ContextVar[list[RetryRecorder] | None] = contextvars.ContextVar(
    "malspark_transient_asked", default=None
)


class _Attempts:
    """The bookkeeping one retried call shares between its sync and async forms."""

    def __init__(
        self, attempts: int, what: str, log: Any, recorder: RetryRecorder | None = None
    ) -> None:
        self.attempts = max(1, int(attempts))
        self.what = what
        self.emit = log or logger
        self.recorder = recorder
        self.asked: list[RetryRecorder] = []
        # The retries no recorder took, carried by the answer or the error.
        self.retried: list[str] = []
        self.attempt = 0
        self.line: ConnectionWait | None = None
        self._asked_at = time.monotonic()

    @property
    def waiting(self) -> bool:
        """Whether the next attempt is made because a lost connection is waited out."""
        return self.line is not None and self.line.under_way

    def answered(self) -> None:
        """The call was answered: the connection is there."""
        if self.line is not None:
            self.line.over(BACK)
        note_reached()

    def close(self) -> None:
        """The call is over; a wait still under way was ended from outside."""
        if self.line is not None:
            self.line.close(STOPPED)

    def _wait_out(self, exc: BaseException, lost: str) -> float | None:
        """The pause before a lost connection is tried again, ``None`` where none is made."""
        if _LIST_WAITS.get():
            return None
        if self.line is None:
            self.line = connection_wait(self._writer())
        if self.line is None:
            return None
        pause = self.line.pause(lost)
        if pause is None:
            if self.line.tries:
                note_waited_out(exc)
            if self.line.used_up:
                note_address(self._writer(), IN_VAIN)
        return pause

    def _writer(self) -> RetryRecorder | None:
        return self.recorder or (self.asked[-1] if self.asked else None)

    def _record(self, line: str) -> None:
        recorder = self._writer()
        if recorder is not None:
            recorder.retried(line)
        else:
            self.retried.append(line)

    def failed(self, exc: BaseException) -> float | None:
        """The delay before the next attempt, or ``None`` when ``exc`` is to be raised."""
        wait = self._next(exc)
        if lost_connection(exc) is not None:
            note_time_lost(self._writer(), self._asked_at, wait)
        else:
            note_reached()
        self._asked_at = time.monotonic() + (wait or 0.0)
        return wait

    def _next(self, exc: BaseException) -> float | None:
        if getattr(exc, WAITED_OUT_ATTRIBUTE, False):
            return None
        lost = lost_connection(exc)
        if lost is not None and not getattr(exc, NOT_REPEATED_ATTRIBUTE, False):
            if _LIST_WAITS.get() == IN_A_LIST_AGAIN:
                return None
            if self.waiting:
                pause = self._wait_out(exc, lost)
                if pause is not None:
                    return pause
                self.attempt = self.attempts - 1
        repeated = self.attempt > 0 or self.waiting
        if self.waiting and refused_repeat(exc) is None and not _refused_by_a_ceiling(exc):
            # Something answered: what it said has the attempts of its own.
            if self.line is not None:
                self.line.over(BACK)
            self.attempt = 0
        attempt = self.attempt
        if repeated:
            from malspark.core.spend import SpendCeilingStop

            # A ceiling met at the repeat: the attempt before it was sent and billed.
            if isinstance(exc, SpendCeilingStop):
                exc.sent = True
        kind = transient_failure(exc)
        if kind is None:
            return None
        if getattr(exc, NOT_REPEATED_ATTRIBUTE, False):
            if self.retried:
                with contextlib.suppress(Exception):
                    exc.malspark_retries = list(self.retried)  # type: ignore[attr-defined]
            return None
        # The cause chain tells a dropped socket from a pool used on the wrong
        # loop, and it is worth having for a transport failure. A status error
        # or a stream's error event has no such ambiguity, and its chain can
        # carry the provider's own body — where a credential quoted back would
        # be — so those lines say what happened and stop.
        cause_clause = ""
        cause_args: tuple[str, ...] = ()
        if kind == "connection error":
            cause_clause, cause_args = " (caused by %s)", (cause_chain(exc),)
        if attempt >= self.attempts - 1:
            pause = self._wait_out(exc, lost) if lost is not None else None
            if pause is not None:
                return pause
            # Written by their names (``RETRIED_ATTRIBUTE``, ``RETRIES_ATTRIBUTE``),
            # never computed ones.
            if self.attempts > 1:
                with contextlib.suppress(Exception):
                    exc.malspark_retries_spent = True  # type: ignore[attr-defined]
            if self.retried:
                with contextlib.suppress(Exception):
                    exc.malspark_retries = list(self.retried)  # type: ignore[attr-defined]
            self.emit.error(
                "%s: %s after %d attempts: %r" + cause_clause,
                self.what,
                kind,
                self.attempts,
                provider_fault(exc),
                *cause_args,
            )
            return None
        wait = _wait_for(exc, attempt)
        self.emit.warning(
            "%s: %s (attempt %d/%d): %r" + cause_clause + " — retrying in %.1fs.",
            self.what,
            kind,
            attempt + 1,
            self.attempts,
            provider_fault(exc),
            *cause_args,
            wait,
        )
        self._record(f"{self.what}: {kind} (attempt {attempt + 1} of {self.attempts})")
        announce_long_wait(self._writer(), asked_wait(exc), wait, kind)
        self.attempt += 1
        return wait


def note_waited_out(exc: BaseException) -> None:
    """Mark ``exc`` as the failure of a connection that was waited for in vain. Never raises."""
    # Written by its name (``WAITED_OUT_ATTRIBUTE``), never a computed one.
    with contextlib.suppress(Exception):
        exc.malspark_waited_out = True  # type: ignore[attr-defined]


def _refused_by_a_ceiling(exc: BaseException) -> bool:
    from malspark.core.spend import SpendCeilingStop

    return isinstance(exc, SpendCeilingStop)


async def retry_on_connection_error(
    make_awaitable: Callable[[], Awaitable[Any]],
    *,
    attempts: int = DEFAULT_ATTEMPTS,
    what: str = "LLM call",
    log: Any = None,
    recorder: RetryRecorder | None = None,
) -> Any:
    """Await ``make_awaitable()``, asking again only after a transient provider failure.

    Backoff is 1 s then 2 s with jitter, or the provider's own wait
    (:func:`asked_wait`) lengthened a little. Takes a *factory* rather than an
    awaitable because a coroutine cannot be awaited twice. Each retry is a row
    of the run summary, written through ``recorder`` or the recorder of the
    model that failed; where neither exists the answer that followed carries
    them under :data:`RETRIES_KEY`, and an error given up on under
    :data:`RETRIES_ATTRIBUTE`.
    """
    state = _Attempts(attempts, what, log, recorder)
    token = _INSIDE.set(True)
    asked = _ASKED.set(state.asked)
    repeating = _REPEATING.set(None)
    try:
        while True:
            try:
                answer = await make_awaitable()
            except Exception as exc:
                wait = state.failed(exc)
                if wait is None:
                    raise
                _REPEATING.set(exc)
                if state.waiting:
                    await wait_on_the_loop(wait)
                else:
                    await asyncio.sleep(wait)
            else:
                state.answered()
                return _stamp(answer, state.retried)
    finally:
        state.close()
        _REPEATING.reset(repeating)
        _ASKED.reset(asked)
        _INSIDE.reset(token)


def retry_on_connection_error_sync(
    make_call: Callable[[], Any],
    *,
    attempts: int = DEFAULT_ATTEMPTS,
    what: str = "LLM call",
    log: Any = None,
    recorder: RetryRecorder | None = None,
) -> Any:
    """:func:`retry_on_connection_error` for a blocking call."""
    state = _Attempts(attempts, what, log, recorder)
    token = _INSIDE.set(True)
    asked = _ASKED.set(state.asked)
    repeating = _REPEATING.set(None)
    try:
        while True:
            try:
                answer = make_call()
            except Exception as exc:
                wait = state.failed(exc)
                if wait is None:
                    raise
                _REPEATING.set(exc)
                if state.waiting:
                    wait_here(wait)
                else:
                    time.sleep(wait)
            else:
                state.answered()
                return _stamp(answer, state.retried)
    finally:
        state.close()
        _REPEATING.reset(repeating)
        _ASKED.reset(asked)
        _INSIDE.reset(token)


_RETRYING_CLASSES: dict[type, type] = {}


# The name of the call the running code is making, set by its caller
# (:func:`as_call`): what a retry's log line and run-summary row call it.
_CALL_LABEL: contextvars.ContextVar[str] = contextvars.ContextVar(
    "malspark_transient_call_label", default=""
)


async def as_call(label: str, awaitable: Awaitable[Any]) -> Any:
    """Await ``awaitable`` as the call ``label`` names, for its retries' lines and rows.

    The name reaches the model's own retry through the context, not the
    request: nothing sent changes, and a model list's models read it too.
    """
    token = _CALL_LABEL.set(str(label))
    try:
        return await awaitable
    finally:
        _CALL_LABEL.reset(token)


def _what(model: Any) -> str:
    name = getattr(model, "model_name", None) or getattr(model, "model", None) or ""
    label = _CALL_LABEL.get() or "model call"
    return f"{label} ({name})" if name else label


# How an abandoned answer that reported no usage is charged.
ABANDONED_ANSWER_ESTIMATE = (
    "estimated: the answer arrived after its turn had given up on it, and reported no usage"
)


def _answer_chars(answer: Any) -> int:
    """The characters an answer carries: its text, and the arguments of the tool calls it made.

    A structured request answered by calling its schema's tool leaves the text
    empty and the answer in the call's arguments.
    """
    import json

    from malspark.llm.generation_rate import _content_chars

    total = _content_chars([answer])
    for call in list(getattr(answer, "tool_calls", None) or []):
        args = call.get("args") if isinstance(call, dict) else getattr(call, "args", None)
        if args:
            total += len(json.dumps(args, ensure_ascii=False, default=str))
    for call in list(getattr(answer, "invalid_tool_calls", None) or []):
        sent = call.get("args") if isinstance(call, dict) else None
        if isinstance(sent, str):
            total += len(sent)
    return total


def charge_abandoned(model: Any, answer: Any, prompt: Any) -> None:
    """Charge an answer ``model`` billed that nobody received. Never raises.

    A blocking request cannot be cancelled: one its turn gave up on runs to
    its end, and the provider bills it. Charged to the spend ceiling as a
    failed attempt of ``model``: the usage the answer reported, and where it
    reported none, its prompt and its text at ``CHARS_PER_TOKEN`` characters
    a token, stated as estimated.
    """
    recorder = recorder_of(model)
    if recorder is None:
        return
    with contextlib.suppress(Exception):
        from malspark.core.token_ledger import turn_usage

        usage = turn_usage(answer)
        if usage is not None:
            # The agent's own ceiling counted the call as it ended (``AgentCeiling``).
            recorder._charge(usage, None, noted=True)
            return
        from malspark.core.spend import AT_CACHED_SHARE
        from malspark.llm.context_window import tokens_for_chars
        from malspark.llm.stream_watch import estimated_usage

        recorder._charge(
            None,
            {
                "input_tokens": tokens_for_chars(_prompt_chars(prompt)),
                "output_tokens": tokens_for_chars(_answer_chars(answer)),
                "source": ABANDONED_ANSWER_ESTIMATE,
                AT_CACHED_SHARE: True,
            },
            noted=estimated_usage(answer) is not None,
        )


def _admission_of(call: dict[str, Any]) -> Any:
    """The spend admission of one call, taken off its keywords: nothing of it is sent."""
    from malspark.core.spend import current_admission
    from malspark.llm.fallback import ADMISSION_KEY

    return call.pop(ADMISSION_KEY, None) or current_admission()


def _failed_once(model: Any, exc: BaseException, prompt: Any) -> None:
    """One failed request of ``model``: charged as billed, and named to a policy around it."""
    recorder = recorder_of(model)
    if recorder is None:
        return
    if _status(exc) is not None:
        note_address(recorder, ANSWERED)
    elif connection_made(exc):
        note_address(recorder, CONNECTED)
    recorder.charge_failed(exc, prompt)
    asked = _ASKED.get()
    if asked is not None and recorder not in asked:
        asked.append(recorder)


def takes_admission(model: Any) -> bool:
    """Whether a call of ``model`` may be handed its spend admission by name.

    A model whose class this policy wraps reads it off the call and never sends
    it (``fallback.ADMISSION_KEY``).
    """
    wrapped = set(_RETRYING_CLASSES.values())
    return any(klass in wrapped for klass in type(model).__mro__)


def _admitted_again(model: Any, admission: Any, call: dict[str, Any]) -> dict[str, Any]:
    """The keywords one request of ``model`` is sent with, a repeat admitted by the ceiling first.

    ``admission`` is the call's own (``core.spend.Admission``). A first attempt
    was admitted by its caller, and a call nobody admitted is made as it is. A
    repeat takes the call's slot again, held to the output cap that what is left
    pays for. It never waits for the calls in flight: its own reservation still
    stands, so only what the failed attempt cost can be missing. Refused, the
    failure it was to repeat is raised.
    """
    behind = _REPEATING.get()
    if behind is None or admission is None or not admission.held():
        return call
    from malspark.core.spend import SpendCeilingStop, call_deadline_of
    from malspark.llm.context_window import (
        accepts_output_bound,
        built_output_cap,
        output_bound_kwargs,
    )
    from malspark.llm.generation_rate import model_name_of

    built = built_output_cap(model)
    field = next(iter(output_bound_kwargs(model, 1)), "")
    caps = [call.get(field), built.tokens if built is not None else None]
    try:
        held = admission.meter.admit(
            kind=admission.kind,
            model=model_name_of(model),
            prompt_chars=admission.prompt_chars,
            cap_tokens=min((cap for cap in caps if isinstance(cap, int) and cap > 0), default=0),
            slot=admission.slot,
            holdable=accepts_output_bound(model),
            deadline_s=call_deadline_of(model),
            wait_s=0.0,
            attempt=True,
        )
    except SpendCeilingStop as refused:
        logger.warning("%s: not asked again: %s", _what(model), refused)
        note_refused_repeat(behind, refused)
    else:
        return call if held is None or not field else {**call, field: int(held)}
    # Raised here, not where the refusal is handled: its own cause stays as it was.
    raise behind


def with_transient_retries(chat_class: Any) -> Any:
    """``chat_class`` asking again, by :func:`retry_on_connection_error`, after a transient failure.

    ``invoke`` and ``ainvoke`` are what every caller reaches — langgraph's tool
    loop through the bound model, a structured-output chain, a model list
    asking one of its models — so the retry sits there and a whole request is
    made again, never a part of one. A call made inside the policy already is
    made once. Every failed request is charged as the provider bills it, one
    cancelled from outside (a fallback's turn deadline, the spend cap, the
    operator's cancel) included: the pieces it streamed are on its error. Every
    repeat is admitted by the spend ceiling again (:func:`_admitted_again`).
    Anything that is not a class is returned as it is.
    """
    if not isinstance(chat_class, type):
        return chat_class
    cached = _RETRYING_CLASSES.get(chat_class)
    if cached is not None:
        return cached
    base: Any = chat_class

    async def ainvoke(self: Any, input: Any, config: Any = None, **kwargs: Any) -> Any:  # noqa: A002
        admission = _admission_of(kwargs)

        async def _once() -> Any:
            call = _admitted_again(self, admission, kwargs)
            try:
                answer = await base.ainvoke(self, input, config, **call)
            except BaseException as exc:  # a call cancelled from outside was billed too
                _failed_once(self, exc, input)
                raise
            note_address(recorder_of(self), ANSWERED)
            return answer

        if _INSIDE.get():
            return await _once()
        return await retry_on_connection_error(_once, what=_what(self), recorder=recorder_of(self))

    def invoke(self: Any, input: Any, config: Any = None, **kwargs: Any) -> Any:  # noqa: A002
        admission = _admission_of(kwargs)

        def _once() -> Any:
            call = _admitted_again(self, admission, kwargs)
            try:
                answer = base.invoke(self, input, config, **call)
            except BaseException as exc:  # an interrupted call was billed too
                _failed_once(self, exc, input)
                raise
            note_address(recorder_of(self), ANSWERED)
            return answer

        if _INSIDE.get():
            return _once()
        return retry_on_connection_error_sync(_once, what=_what(self), recorder=recorder_of(self))

    retrying = type(chat_class.__name__, (chat_class,), {"ainvoke": ainvoke, "invoke": invoke})
    # Named where it is made, so a log line or a repr says whose class it is.
    retrying.__module__ = __name__
    retrying.__qualname__ = chat_class.__qualname__
    _RETRYING_CLASSES[chat_class] = retrying
    return retrying


def retries_given_up(exc: BaseException | None) -> list[str]:
    """The retries an error given up on carries (:data:`RETRIES_ATTRIBUTE`), its causes read too."""
    seen: set[int] = set()
    current = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        rows = getattr(current, RETRIES_ATTRIBUTE, None)
        if isinstance(rows, list) and rows:
            return [str(row) for row in rows]
        current = current.__cause__ or current.__context__
    return []
