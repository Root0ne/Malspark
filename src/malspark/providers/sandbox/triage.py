"""Hatching Triage cloud sandbox behind the provider contract.

Triage detonates on Hatching's own cloud VMs and hands back two report
shapes per run: one overview (``overview.json``) for the whole sample, and
one behavioural report (``report_triage.json``) per task. Submission is a
multipart POST, completion is polled rather than pushed, and the sandbox
publishes no per-API-call log — ``UNAVAILABLE`` on this provider says exactly
that, so a rendered report never reads like a clean sample by omission.

Endpoints verified against https://tria.ge/docs/cloud-api/ on 2026-09-04.
The docs root itself returns HTTP 403 to an automated fetch; every path below
and the terminal-status set were instead confirmed against the indexed
content of the "Samples", "Overview Report", "Resources" and "Conventions"
sub-pages, which were reachable. What was actually confirmed:

- ``POST /samples`` — sample submission (the "Samples" page); multipart
  field names ``file``, ``_json``, ``kind`` (``"file"``/``"url"``/``"fetch"``/
  ``"import"``), ``target``, ``interactive``, ``password``, ``profiles``
  (an array of ``{"profile": ..., "pick": ...}`` mappings), ``user_tags``,
  ``defaults.timeout``, ``defaults.network``.
- ``GET /samples/{sampleID}`` — status; quoted exactly by the "Samples" page,
  whose Sample Object definition enumerates the status progression pending,
  static_analysis, scheduled, running, processing, then the two terminal
  states reported and failed.
- ``GET /samples/{sampleID}/overview.json`` — quoted exactly by the
  "Overview Report" page.
- ``GET /samples/{sampleID}/{taskID}/report_triage.json`` — quoted exactly by
  the "Samples" page; returns ``404 REPORT_NOT_AVAILABLE`` before the task
  reaches "reported".
- ``GET /samples/{sampleID}/{taskID}/dump.pcap`` — quoted in full, including
  the ``https://tria.ge/api/v0`` base, alongside its documented ``.pcapng``
  sibling — this is also what confirms the base URL already configured on
  ``SandboxTriageConfig.base_url``.
- ``GET /resources`` — "List all resources available" (the "Resources"
  page); the cheapest authenticated read this API documents, used below for
  the connection test the same way CAPE2 uses ``tasks/view/1/``.
- Auth: ``Authorization: Bearer <apikey>``, quoted exactly by the
  "Conventions" page.

None of the five path constants or the terminal-status set needed correcting
against the brief. No rate-limit, 429 or Retry-After section was reachable in
any of the pages above; the backoff and Retry-After handling in
``wait_for_completion`` is therefore defensive engineering, not a documented
contract, and is called out as such here rather than implied to be spec'd.

A first pass at ``report_triage.json``'s ``network`` shape (flat
``requests``/``flows`` arrays with CAPE-like fields) turned out to be wrong —
found during review, not confirmed against anything. The "Dynamic Report"
docs page, reached the same way as the pages above, gives the real shape:
``network.flows[]`` carries the endpoint as one combined ``"host:port"``
string (no separate port field) plus per-flow ``proto``/``country``/
``as_num``/``as_org``; ``network.requests[]`` is a discriminated union —
``domain_req``/``domain_resp`` for a DNS lookup, ``web_req``/``web_resp`` for
an HTTP request — never a flat DNS/HTTP row. A live task report (``version``
0.3.1) writes each part on a row of its own instead, as ``dns_request``/
``dns_response`` and ``http_request``/``http_response`` naming the flow and
the exchange's index; the reader reads both. ``triage_overview_to_sandbox_report``
(``schemas/sandbox_report.py``) maps both into the shapes
``network_extractor``/``network_parser`` actually read, not Triage's own
field names.

Launch arguments: the submission API documents no field that hands the
sample a command line or names a DLL export. Read on 2026-11-13 from the
"Submitting samples" page (``/docs/cloud-api/submit/``, fields ``kind``,
``file``, ``interactive``, ``password``, ``profiles`` with ``profile`` and
``pick``, ``url``, ``target``, ``user_tags``, ``defaults.timeout``,
``defaults.network``, ``defaults.geolocation``) and the "Profiles" page
(``/docs/cloud-api/profiles/``: ``id``, ``name``, ``tags``, ``network``,
``geolocation``, ``timeout``). ``password`` decrypts an archive and ``pick``
selects a file inside one; neither passes arguments. So a job's launch
arguments are carried by a generated launcher (``providers.launcher``): the
archive of the sample and a PowerShell script is submitted and the script is
picked. With ``sandbox.triage.launcher_for_arguments`` off the provider
declares it cannot pass them, and the job's request is recorded as not honoured.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import socket
import threading
import time
import uuid
from collections import Counter, deque
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar
from urllib.parse import quote

import httpx

from malspark.core.logger import logger
from malspark.core.lost_connection import (
    ANSWERED,
    BACK,
    CONNECTED,
    GIVEN_UP,
    IN_VAIN,
    STOPPED,
    ConnectionWait,
    connection_made,
    lost_connection,
)
from malspark.providers.base import ProviderProbe, SandboxCapabilities, SandboxProvider
from malspark.providers.errors import PACKET_CAPTURE, ArtefactFetchFailed, ProviderError
from malspark.providers.launcher import (
    BuiltLauncher,
    LauncherRefused,
    LauncherSupport,
    build_for_submission,
)
from malspark.providers.registry import register_sandbox_provider
from malspark.providers.sandbox.limits import ResponseTooLarge, read_capped, stream_to_file_capped
from malspark.providers.sandbox.readers import required_reader, run_facts_of
from malspark.providers.submission import (
    SECOND_SUBMISSION_NOTE,
    mask_submitted,
    reraise_masked,
    without_token,
)

# The registered report reader (``providers.sandbox.readers``) this provider's
# reports are read by.
_READER = "triage"
# The submission field that names the archive member to run, and the name the
# archive is uploaded under (neutral: nothing of the sample).
_PICKED_BY = "the submission's profiles[].pick (a member path relative to the archive root)"
_ARCHIVE_NAME = "submission.zip"

if TYPE_CHECKING:
    from contextlib import AbstractContextManager

    from malspark.core.config import SandboxTriageConfig, Settings
    from malspark.providers.submission import SubmissionOptions
    from malspark.schemas.sandbox_report import SandboxRun

# The five calls this provider makes, as named constants so a documentation
# change is a one-line edit. Verified against https://tria.ge/docs/cloud-api/
# on 2026-09-04 (see the module docstring for exactly what was reachable and
# how each constant was confirmed).
SUBMIT_PATH = "/samples"  # POST, multipart: file + _json
OWNED_SAMPLES_PATH = "/samples"  # GET ?subset=owned, the caller's own submissions
STATUS_PATH = "/samples/{sample_id}"  # GET, status "reported" is terminal
OVERVIEW_PATH = "/samples/{sample_id}/overview.json"  # GET
TASK_REPORT_PATH = "/samples/{sample_id}/{task}/report_triage.json"  # GET
PCAP_PATH = "/samples/{sample_id}/{task}/dump.pcap"  # GET, streamed
TERMINAL_STATUSES = frozenset({"reported", "failed"})

# The read used by both connection tests (this provider's own ``probe`` and
# the settings UI's ``probe_triage``): "List all resources available", the
# cheapest authenticated GET this API documents — the same role CAPE2's
# ``/apiv2/tasks/view/1/`` plays for that provider.
RESOURCES_PATH = "/resources"

_BACKOFF_FACTOR = 1.5
_MAX_INTERVAL_SECONDS = 60.0

# The statuses a gateway answers a submission with in the service's place: they
# do not say whether the service took the file.
_GATEWAY_STATUSES = frozenset({502, 503, 504})
# A submission answered with one of them, or not at all, is reconciled against
# the caller's own recent samples before anything is posted a second time.
_RECONCILE_LIMIT = 20
# How much earlier than the post a submission may be dated, on the sandbox's own
# clock, and still be taken for the one just posted.
_RECONCILE_CLOCK_SECONDS = 30.0
_SUBMIT_RETRY_DELAY_SECONDS = 2.0
# The newest sample ids this process's posts were answered with or reconciled
# to, whichever job made them: a dropped post is never one of these.
_ANSWERED_SAMPLES: deque[str] = deque(maxlen=1024)
# How many submissions of a file, by its digest, this process has in flight: one
# whose sample id is not known yet may be the listed sample a dropped post finds.
_IN_FLIGHT: Counter[str] = Counter()
_POSTS_LOCK = threading.Lock()

# How much of a task's name the sentence that says its report was lost shows.
_TASK_NAME_SHOWN = 64

_SAFE_PATH_COMPONENT_RE = re.compile(r"[^A-Za-z0-9_.-]+")


@contextmanager
def _in_flight(sha256: str) -> Iterator[None]:
    """Count a submission of the file with ``sha256`` until its sample id is known or it failed."""
    with _POSTS_LOCK:
        _IN_FLIGHT[sha256] += 1
    try:
        yield
    finally:
        with _POSTS_LOCK:
            _IN_FLIGHT[sha256] -= 1
            if not _IN_FLIGHT[sha256]:
                del _IN_FLIGHT[sha256]


def _answered(sample_id: str) -> None:
    """Keep ``sample_id`` as one a post of this process was answered with."""
    with _POSTS_LOCK:
        _ANSWERED_SAMPLES.append(sample_id)


def _safe_path_component(value: str) -> str:
    """Keep only characters safe in a filename.

    M12 (final review): ``task_id`` comes from Triage's own submit response
    and is interpolated into a destination path (a URL takes it through
    :func:`url_path_segment`). The trust boundary is the operator's
    own configured Triage instance, so the exposure is small, but a
    ``Path(...).name``-style guard costs nothing. A value that sanitises to
    nothing (empty, or e.g. all ``..``/``/``) falls back to a fresh uuid
    rather than producing an empty or traversal-prone path segment.
    """
    cleaned = _SAFE_PATH_COMPONENT_RE.sub("_", value).strip("._")
    return cleaned or uuid.uuid4().hex


def task_report_name(task: str) -> str:
    """A behavioural task's report as a sentence of the platform's names it.

    The task's name is the sandbox's text, so it is cleaned and bounded.
    """
    return f"behavioural task report {_safe_path_component(task)[:_TASK_NAME_SHOWN]}"


def url_path_segment(task_id: str) -> str:
    """A task id as one URL path segment: percent-encoded, never rewritten.

    The id is the sandbox's own word for the task, so any character it uses is
    sent as itself. ``.`` and ``..`` are path steps whatever their encoding,
    and an empty id addresses the collection; none of them names a task.
    """
    if task_id in ("", ".", ".."):
        raise ProviderError(f"the sandbox's task id {task_id!r} cannot be addressed")
    return quote(task_id, safe="")


def _parse_retry_after(value: str, now: float) -> float | None:
    """RFC 9110 permits delta-seconds or an HTTP-date; a server may send either.

    Returns seconds to wait, or ``None`` when the header is present but
    unparseable in both forms (the caller falls back to its own backoff
    rather than raising, and than crashing the poll loop on a header from a
    third party this provider does not control).
    """
    try:
        return float(value)
    except ValueError:
        pass
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if when.tzinfo is None:
        # RFC 9110 HTTP-dates are always GMT; treat a naive value as such
        # rather than comparing it against a UTC "now" as if it were local.
        when = when.replace(tzinfo=UTC)
    return (when - datetime.now(UTC)).total_seconds()


# A status poll that failed in transit (a timeout, a dropped connection, a body
# that would not decode) says nothing about the task: it is the sandbox busy or
# briefly unreachable, waited out like a 429 until the poll's own deadline. A
# running detonation is never thrown away over one of them.
POLL_TRANSPORT_ERRORS: tuple[type[Exception], ...] = (httpx.TransportError, httpx.DecodingError)


def poll_failure(response: httpx.Response) -> str | None:
    """Why a status answer is the sandbox's trouble rather than a verdict, or ``None``.

    A 5xx is the server failing to answer, not an answer about the task; a 4xx
    stays a verdict (a refused token or an unknown task will be the same in
    twenty minutes), and so do 501 and 505, which say the request can never be
    served (``loaders.sandbox_client.PERMANENT_SERVER_STATUSES``). 429 and 503
    are not read here: they have their own ``Retry-After`` branch.
    """
    from malspark.loaders.sandbox_client import PERMANENT_SERVER_STATUSES

    status = response.status_code
    if status >= 500 and status not in PERMANENT_SERVER_STATUSES:
        return f"HTTP {response.status_code}"
    return None


def wait_after_poll_failure(
    sleep: Any, now: Any, interval: float, deadline: float, what: str, error: str
) -> float:
    """Wait the current backoff, clamped to the deadline; the next interval.

    ``error`` is logged, and the caller keeps it for the deadline's message.
    """
    logger.warning("%s: status poll failed transiently (%s); retrying.", what, error)
    clamped = min(interval, _MAX_INTERVAL_SECONDS, deadline - now())
    if clamped > 0:
        sleep(clamped)
    return min(interval * _BACKOFF_FACTOR, _MAX_INTERVAL_SECONDS)


class PollConnection:
    """A status poll's patience with a connection that is gone, for every provider's poll.

    The poll waits out a failed answer by its own backoff until its deadline.
    A connection that failed :data:`ARTEFACT_FETCH_ATTEMPTS` times in a row is
    waited out as a model call's is (``core.lost_connection``). The time from
    the last answer to the next one is not the sandbox's, the tries that failed
    included: :attr:`deadline`, the poll's own, moves by it, and the job's does
    (:meth:`FetchBudget.give_back`), by the wait's limit at most. Outside a job
    (:func:`fetch_budget`) nothing is waited out and nothing moves.
    """

    def __init__(
        self, what: str, deadline: float, during: str = "while its status was polled"
    ) -> None:
        self.deadline = deadline
        self._what = what
        self._during = during
        self._budget = _FETCH_BUDGET.get()
        self._wait = self._budget.patience() if self._budget is not None else None
        self._failed = 0
        self._since = self._budget.now() if self._budget is not None else 0.0

    def _give_back(self) -> None:
        """Move the deadlines by the time since the last answer, or since this was last done."""
        if self._budget is None or self._wait is None:
            return
        now = self._budget.now()
        given, self._since = self._wait.gives_back(now - self._since), now
        self.deadline += given
        self._budget.give_back(given)

    def waited_out(self, exc: BaseException) -> bool:
        """Whether ``exc`` was waited out; ``False`` where the poll's own backoff applies."""
        lost = lost_connection(exc)
        if lost is None:
            # Something was reached and failed another way.
            self.answered(CONNECTED)
        if self._budget is None or self._wait is None or lost is None:
            return False
        self._failed += 1
        self._give_back()
        tried = self._failed >= ARTEFACT_FETCH_ATTEMPTS
        pause = self._budget.pause(self._wait, lost) if tried else None
        if pause is None:
            return False
        self._budget.sleep(pause)
        self._give_back()
        if self._budget.cancelled():
            self._wait.over(STOPPED)
            raise ProviderError(f"{self._what}: the job was cancelled {self._during}")
        return True

    def reached(self) -> None:
        """End a wait under way, noting nothing of the address: the caller has."""
        if self._wait is not None:
            self._wait.over(BACK)

    def answered(self, what: str = ANSWERED) -> None:
        """The sandbox answered something, or was reached: the connection is there."""
        if self._failed:
            self._give_back()
        self._failed = 0
        if self._budget is not None:
            self._since = self._budget.now()
            self._budget.note(what)
        if self._wait is not None:
            self._wait.over(BACK)


def poll_deadline_error(what: str, budget: float, last_error: str) -> ProviderError:
    """The deadline's failure, naming the last transient poll error when there was one."""
    suffix = f" Last poll error: {last_error}" if last_error else ""
    return ProviderError(f"{what} did not complete within {budget:.0f}s.{suffix}")


# How many times an artefact fetch is tried in all: the count the platform's
# transient-retry policy gives a model call (``llm.transient.DEFAULT_ATTEMPTS``).
# The waits between tries are the status poll's: its interval, backed off 1.5x
# to 60 s, or a ``Retry-After`` the sandbox sent, clamped the same way.
ARTEFACT_FETCH_ATTEMPTS = 3

# The size below which a fetched capture holds nothing: the libpcap/pcapng
# global header alone is 24 bytes.
CAPTURE_MIN_BYTES = 24


@dataclass
class FetchBudget:
    """What bounds a job's artefact fetch beyond its attempt count.

    ``deadline`` is on ``now``'s clock (the job's sandbox deadline), and moves by
    what a lost connection took (:meth:`give_back`), for every call the same
    budget bounds; ``sleep`` waits between tries and returns early once
    ``cancelled()`` holds.
    ``track(stop)`` registers a try in flight, whose ``stop`` the job's cancel
    calls, and returns its unregister (``core.cancellation.Cancellation.track``).
    """

    deadline: float
    now: Callable[[], float] = time.monotonic
    sleep: Callable[[float], Any] = time.sleep
    cancelled: Callable[[], bool] = lambda: False
    track: Callable[[Callable[[], None]], Callable[[], None]] = lambda _stop: lambda: None
    # The patience with a connection that is gone (``core.lost_connection``), a
    # new one per call, or ``None`` for none.
    connection: Callable[[], ConnectionWait | None] = lambda: None
    # Told what a call learned of the sandbox's address (``TokenLedger.note_address``).
    note: Callable[[str], None] = lambda _what: None
    _waits: list[ConnectionWait] = field(default_factory=list, init=False, repr=False)

    def give_back(self, seconds: float) -> None:
        """Move the deadline by ``seconds`` in which the sandbox could not be reached."""
        self.deadline += seconds

    def patience(self) -> ConnectionWait | None:
        """:attr:`connection` for one call, closed with the block at the latest (:meth:`close`)."""
        wait = self.connection()
        if wait is not None:
            self._waits.append(wait)
        return wait

    def pause(self, wait: ConnectionWait, lost: str) -> float | None:
        """``wait``'s next pause; ``None`` once it was in vain, which is noted."""
        pause = wait.pause(lost)
        if wait.used_up:
            self.note(IN_VAIN)
        return pause

    def close(self) -> None:
        """End every wait still under way, however the call it was made in ended, and tell it."""
        while self._waits:
            self._waits.pop().close(STOPPED if self.cancelled() else GIVEN_UP)

    def stop_cause(self, *, retry: bool) -> str:
        """Why no further try is made, or ``""``: the job was cancelled, or a retry is late."""
        if self.cancelled():
            return "cancelled"
        if retry and self.now() >= self.deadline:
            return "deadline"
        return ""


# The budget of the fetch running in this context; ``None`` outside a job.
_FETCH_BUDGET: ContextVar[FetchBudget | None] = ContextVar("malspark_fetch_budget", default=None)


def _note_of_the_address(what: str) -> None:
    """Tell the job around this call, where there is one, what it learned of the address."""
    budget = _FETCH_BUDGET.get()
    if budget is not None:
        budget.note(what)


@contextmanager
def fetch_budget(budget: FetchBudget) -> Iterator[None]:
    """Bound every status poll and artefact fetch made inside the block by ``budget``."""
    token = _FETCH_BUDGET.set(budget)
    try:
        yield
    finally:
        _FETCH_BUDGET.reset(token)
        budget.close()


def stop_if_cancelled(artefact: str) -> None:
    """Raise ``ArtefactFetchFailed(artefact, "cancelled")`` once the job is cancelled.

    Called before a provider makes the directory an artefact goes in: a cancel
    that arrived during an earlier request must not recreate the job's capture
    directory after its staging was torn down.
    """
    budget = _FETCH_BUDGET.get()
    if budget is not None and budget.cancelled():
        logger.warning("%s not fetched (cancelled).", artefact)
        raise ArtefactFetchFailed(artefact, "cancelled")


def _transports(client: Any) -> list[Any]:
    """The client's own transport and every proxy mount's, the ones a request may go through."""
    mounts = getattr(client, "_mounts", None)
    held = [getattr(client, "_transport", None)]
    if isinstance(mounts, dict):
        held += list(mounts.values())
    return [transport for transport in held if transport is not None]


def _shut_down(sock: Any) -> None:
    """Shut ``sock`` down both ways, which wakes a thread blocked on it; never raises."""
    with suppress(Exception):
        sock.shutdown(socket.SHUT_RDWR)


def abort_requests(client: Any) -> None:
    """End every request ``client`` has in flight on a pooled connection; never raises.

    Closing the client is not enough: its pool closes a socket without shutting
    it down, and a thread blocked reading that socket waits out its timeout
    (up to 120 s on CAPE). The socket of each connection pooled by the client's
    transport and by every proxy mount is shut down instead, which wakes the
    read, before headers or in the body alike. A connection still opening has
    no socket here yet; :class:`_TryInFlight` holds those. A transport without
    such a pool (a test's mock) has nothing to end.
    """
    try:
        for transport in _transports(client):
            pool = getattr(transport, "_pool", None)
            for connection in list(getattr(pool, "connections", None) or ()):
                # A proxied connection wraps the one that holds the stream.
                held, stream = connection, None
                for _ in range(4):
                    stream = getattr(held, "_network_stream", None)
                    held = getattr(held, "_connection", None)
                    if stream is not None or held is None:
                        break
                if stream is not None:
                    _shut_down(stream.get_extra_info("socket"))
    except Exception as exc:  # noqa: BLE001 — the cancel goes on; the try ends at its timeout
        logger.debug("an artefact request in flight could not be ended (%s).", type(exc).__name__)


class _TryInFlight:
    """One artefact try's sockets, so the job's cancel reaches a connection still opening.

    A connection opened during the try registers its socket here as soon as it
    is connected (:class:`_TrackedBackend`), before any TLS handshake, proxy
    tunnel or request on it; a duplicate of the descriptor is held, which
    outlives the TLS wrap and shuts down the same socket. ``stop`` (the job's
    cancel) shuts down every one held, every one registered after it, and the
    client's pooled connections (:func:`abort_requests`).
    """

    def __init__(self, client: Any) -> None:
        self._client = client
        self._lock = threading.Lock()
        self._held: list[socket.socket] = []
        self._stopped = False

    def hold(self, sock: Any) -> None:
        try:
            dup = sock.dup()
        except Exception:  # noqa: BLE001 — not a socket (a test's stream): nothing to hold
            return
        with self._lock:
            stopped = self._stopped
            if not stopped:
                self._held.append(dup)
        if stopped:
            _shut_down(dup)
            dup.close()

    # The shutdowns and the closes are made under the lock (a shutdown does not
    # block): a dup closed while a stop shut it down could free its descriptor
    # for an unrelated socket the stop would then reach.
    def stop(self) -> None:
        with self._lock:
            self._stopped = True
            for sock in self._held:
                _shut_down(sock)
        abort_requests(self._client)

    def close(self) -> None:
        with self._lock:
            held, self._held = self._held, []
            for sock in held:
                with suppress(OSError):
                    sock.close()


# The artefact try running in this context; ``None`` outside one.
_TRY_IN_FLIGHT: ContextVar[_TryInFlight | None] = ContextVar("malspark_try_in_flight", default=None)


class _TrackedBackend:
    """A pool's network backend that registers each new socket with the try in flight.

    The three calls httpx's connection pool makes of its backend, each passed
    to the one it wraps.
    """

    def __init__(self, inner: Any) -> None:
        self._inner = inner

    def _held(self, stream: Any) -> Any:
        running = _TRY_IN_FLIGHT.get()
        if running is not None:
            with suppress(Exception):
                running.hold(stream.get_extra_info("socket"))
        return stream

    def connect_tcp(self, *args: Any, **kwargs: Any) -> Any:
        return self._held(self._inner.connect_tcp(*args, **kwargs))

    def connect_unix_socket(self, *args: Any, **kwargs: Any) -> Any:
        return self._held(self._inner.connect_unix_socket(*args, **kwargs))

    def sleep(self, seconds: float) -> None:
        self._inner.sleep(seconds)


def _track_connections(client: Any) -> None:
    """Have every pool of ``client`` open its connections through :class:`_TrackedBackend`.

    Its own transport's and each proxy mount's. Idempotent; a transport
    without such a pool is left as it is.
    """
    with suppress(Exception):
        for transport in _transports(client):
            pool = getattr(transport, "_pool", None)
            backend = getattr(pool, "_network_backend", None)
            if hasattr(backend, "connect_tcp") and not isinstance(backend, _TrackedBackend):
                pool._network_backend = _TrackedBackend(backend)  # type: ignore[union-attr]


class ArtefactAttemptFailed(Exception):
    """One try at an artefact that failed, in words the provider composed.

    ``transient`` says whether asking again can change the answer (a 5xx other
    than 501/505, a 429, a dropped transport); ``retry_after`` is the wait the
    sandbox asked for, in seconds, where it asked for one. ``error`` is what a
    caller that has no answer without the body raises once no try is left.
    """

    error: Exception | None = None

    def __init__(self, cause: str, *, transient: bool, retry_after: float | None = None) -> None:
        super().__init__(cause)
        self.cause = cause
        self.transient = transient
        self.retry_after = retry_after


def status_failure(response: httpx.Response, step: str = "") -> ArtefactAttemptFailed:
    """An HTTP error answer to an artefact request, as one failed try."""
    status = response.status_code
    transient = status == 429 or poll_failure(response) is not None
    header = response.headers.get("Retry-After") if transient else None
    retry_after = _parse_retry_after(header, time.time()) if header else None
    cause = f"{step} HTTP {status}" if step else f"HTTP {status}"
    return ArtefactAttemptFailed(cause, transient=transient, retry_after=retry_after)


def with_fetch_retries(
    attempt: Callable[[], Any],
    *,
    artefact: str,
    what: str,
    sleep: Callable[[float], Any],
    interval: float,
    step: str = "",
    client: httpx.Client | None = None,
) -> Any:
    """``attempt()``'s answer, asked again after a transient failure; never silent.

    A try that raises :class:`ArtefactAttemptFailed` or a transport error and
    is transient is tried again, up to :data:`ARTEFACT_FETCH_ATTEMPTS` in all;
    any other exception is final at once. Each failure is logged with its
    status or the exception's type (never a URL or the exception's text, which
    may carry one), and the last raises :class:`ArtefactFetchFailed`, which
    names the artefact lost and why.

    Under a :class:`FetchBudget` (:func:`fetch_budget`, set by the job) its
    sleep replaces ``sleep``, each wait is clamped to what remains of its
    deadline, a retry past the deadline stops with the cause ``deadline``, and
    a cancelled job neither sleeps nor tries again (``cancelled``): a thread
    the job abandoned must not write a capture after its staging is gone.
    While a try runs, the job's cancel ends the requests ``client`` has in
    flight (:func:`abort_requests`), and a try that fails once the job is
    cancelled is said as ``cancelled``, never as the error the cancel caused.
    A connection that is gone after the last try is waited out
    (:attr:`FetchBudget.connection`), and the time it was gone, the tries that
    failed included, is not the sandbox's: the deadline moves by it.
    """
    budget = _FETCH_BUDGET.get()
    patience = budget.patience() if budget is not None else None
    try:
        return _with_fetch_retries(
            attempt,
            artefact=artefact,
            what=what,
            sleep=sleep if budget is None else budget.sleep,
            interval=interval,
            step=step,
            client=client,
            budget=budget,
            patience=patience,
        )
    finally:
        # A wait still under way here was ended by the job, or by an error.
        if patience is not None and budget is not None:
            patience.close(STOPPED if budget.cancelled() else GIVEN_UP)


def _with_fetch_retries(
    attempt: Callable[[], Any],
    *,
    artefact: str,
    what: str,
    sleep: Callable[[float], Any],
    interval: float,
    step: str,
    client: httpx.Client | None,
    budget: FetchBudget | None,
    patience: ConnectionWait | None,
) -> Any:
    """:func:`with_fetch_retries` under ``budget``, a lost connection waited out by ``patience``."""
    wait = float(interval)
    tried = 0
    lost: str | None = None
    since = budget.now() if budget is not None else 0.0

    def _give_back() -> None:
        nonlocal since
        if budget is not None and patience is not None:
            now = budget.now()
            budget.give_back(patience.gives_back(now - since))
            since = now

    while True:
        tried += 1
        if lost is not None:
            _give_back()
        lost = None
        since = budget.now() if budget is not None else 0.0
        stop = budget.stop_cause(retry=tried > 1) if budget is not None else ""
        if stop:
            logger.warning("%s: %s not fetched (%s).", what, artefact, stop)
            raise ArtefactFetchFailed(artefact, stop)
        in_flight = untrack = token = None
        if budget is not None and client is not None:
            _track_connections(client)
            in_flight = _TryInFlight(client)
            token = _TRY_IN_FLIGHT.set(in_flight)
            untrack = budget.track(in_flight.stop)
        try:
            if budget is not None and budget.cancelled():
                # Cancelled since the check above, before anything was asked.
                failure = ArtefactAttemptFailed("before the try", transient=False)
            else:
                answer = attempt()
                if budget is not None:
                    budget.note(ANSWERED)
                if patience is not None:
                    patience.over(BACK)
                return answer
        except ArtefactAttemptFailed as exc:
            failure = exc
            if budget is not None:
                budget.note(ANSWERED)
        except Exception as exc:  # noqa: BLE001 — named by its type, never re-raised raw
            label = f"{step} {type(exc).__name__}" if step else type(exc).__name__
            failure = ArtefactAttemptFailed(label, transient=isinstance(exc, POLL_TRANSPORT_ERRORS))
            lost = lost_connection(exc) if failure.transient else None
        finally:
            if untrack is not None:
                untrack()
            if token is not None:
                _TRY_IN_FLIGHT.reset(token)
            if in_flight is not None:
                in_flight.close()
        if budget is not None and budget.cancelled():
            logger.warning(
                "%s: %s not fetched (cancelled; the try in flight ended %s).",
                what,
                artefact,
                failure.cause,
            )
            raise ArtefactFetchFailed(artefact, "cancelled")
        if patience is not None and budget is not None:
            if lost is not None:
                _give_back()
            if lost is None and patience.under_way:
                # The sandbox answered: what it said has the tries of its own.
                patience.over(BACK)
                tried = 1
            elif lost is not None and tried >= ARTEFACT_FETCH_ATTEMPTS:
                pause = budget.pause(patience, lost)
                if pause is not None:
                    sleep(pause)
                    continue
        if not failure.transient or tried >= ARTEFACT_FETCH_ATTEMPTS:
            logger.warning(
                "%s: %s not fetched (%s) after %d attempt%s.",
                what,
                artefact,
                failure.cause,
                tried,
                "" if tried == 1 else "s",
            )
            raise ArtefactFetchFailed(artefact, failure.cause) from None
        stop = budget.stop_cause(retry=True) if budget is not None else ""
        if stop:
            logger.warning("%s: %s not fetched (%s, then %s).", what, artefact, failure.cause, stop)
            raise ArtefactFetchFailed(artefact, stop)
        logger.warning(
            "%s: %s fetch attempt %d failed transiently (%s); retrying.",
            what,
            artefact,
            tried,
            failure.cause,
        )
        asked = failure.retry_after
        delay = min(asked if asked is not None and asked > 0 else wait, _MAX_INTERVAL_SECONDS)
        if budget is not None:
            delay = min(delay, budget.deadline - budget.now())
        if delay > 0:
            sleep(delay)
        wait = min(wait * _BACKOFF_FACTOR, _MAX_INTERVAL_SECONDS)


class _SubmitUnanswered(ProviderError):
    """A post of the sample whose outcome is not known: no answer, or a gateway's own.

    ``what`` is why, for the log, and ``retry_after`` the wait the answer asked
    for, in seconds, where it asked for one. ``sent`` is false where no
    connection was made, so that the file cannot have been taken.
    """

    def __init__(
        self, message: str, what: str, *, retry_after: float | None = None, sent: bool = True
    ) -> None:
        super().__init__(message)
        self.what = what
        self.retry_after = retry_after
        self.sent = sent


def never_connected(exc: BaseException) -> bool:
    """Whether the request that failed with ``exc`` had no connection, so nothing of it was sent."""
    return isinstance(exc, httpx.ConnectError | httpx.ConnectTimeout) or (
        isinstance(exc, _SubmitUnanswered) and not exc.sent
    )


def post_until_connected(
    post: Callable[[], Any], *, what: str, sleep: Callable[[float], Any]
) -> Any:
    """``post()``'s answer, for every provider's submission.

    A post no connection was made for sent nothing, so it cannot have made a
    task and is made again: :data:`ARTEFACT_FETCH_ATTEMPTS` times in all, and
    where the connection is gone it is waited out as a status poll's is
    (:class:`PollConnection`). Any other failure is raised at once, and so is
    the last one. Under a :class:`FetchBudget` the job's cancel ends a wait,
    and no post follows it.
    """
    budget = _FETCH_BUDGET.get()
    unposted = "and the file is not posted again"
    connection = PollConnection(what, math.inf, during=unposted)
    delay = _SUBMIT_RETRY_DELAY_SECONDS
    tries = 0
    try:
        while True:
            tries += 1
            try:
                return post()
            except Exception as exc:
                if not never_connected(exc):
                    raise
                if lost_connection(exc) is not None and connection.waited_out(exc):
                    continue
                if tries >= ARTEFACT_FETCH_ATTEMPTS:
                    raise
                logger.warning(
                    "%s: no connection was made, so nothing was sent; it is posted again.", what
                )
                (budget.sleep if budget is not None else sleep)(delay)
                delay = min(delay * _BACKOFF_FACTOR, _MAX_INTERVAL_SECONDS)
                if budget is not None and budget.cancelled():
                    raise ProviderError(f"{what}: the job was cancelled {unposted}") from None
    finally:
        connection.reached()


def wait_to_post_again(lost: Exception, *, what: str, sleep: Callable[[float], Any]) -> None:
    """The pause after a post that was sent and not answered; raises once the job is cancelled."""
    logger.warning("%s: the post was not answered (%s).", what, type(lost).__name__)
    if connection_made(lost):
        _note_of_the_address(CONNECTED)
    budget = _FETCH_BUDGET.get()
    (budget.sleep if budget is not None else sleep)(_SUBMIT_RETRY_DELAY_SECONDS)
    stop_a_cancelled_post(what)


def stop_a_cancelled_post(what: str) -> None:
    """Raise once the job is cancelled: a file that was sent is not posted again for it."""
    budget = _FETCH_BUDGET.get()
    if budget is not None and budget.cancelled():
        raise ProviderError(f"{what}: the job was cancelled, and the file is not posted again")


def clock_ahead(response: httpx.Response, now: datetime) -> timedelta:
    """How far the sandbox's clock runs ahead of ``now``, by the answer's ``Date`` header.

    A cache's answer adds the seconds it is old (``Age``). Negative where
    the clock runs behind; zero where either header cannot be read or no
    ``Date`` is given. A proxy that writes a ``Date`` of its own cannot be
    told from the sandbox: one whose clock runs ahead can cost one more
    detonation.
    """
    try:
        said = parsedate_to_datetime(response.headers.get("Date") or "")
        age = int(response.headers.get("Age", "0"))
        if age < 0:
            return timedelta()
        there = (said if said.tzinfo else said.replace(tzinfo=UTC)) + timedelta(seconds=age)
    except (TypeError, ValueError, OverflowError):
        return timedelta()
    return there - now


def fetch_report(
    attempt: Callable[[], Any],
    *,
    what: str,
    sleep: Callable[[float], Any],
    interval: float,
    client: httpx.Client | None = None,
) -> Any:
    """``attempt()``'s answer, a detonation's main report, retried as an artefact is.

    Under the same bounds (:func:`with_fetch_retries`), but a report has no
    run without it: once no try is left, what the last one failed with is
    raised in its own words (:attr:`ArtefactAttemptFailed.error`, else the
    exception itself).
    """
    last: list[Exception] = []

    def once() -> Any:
        try:
            return attempt()
        except Exception as exc:
            last[:] = [getattr(exc, "error", None) or exc]
            raise

    try:
        return with_fetch_retries(
            once,
            artefact="sandbox report",
            what=what,
            sleep=sleep,
            interval=interval,
            client=client,
        )
    except ArtefactFetchFailed as lost:
        if lost.cause == "cancelled" or not last:
            raise
        raise last[0] from None


def fetch_artefact(
    request: Callable[[], AbstractContextManager[httpx.Response]],
    keep: Callable[[httpx.Response], bool],
    out: Path,
    *,
    artefact: str,
    what: str,
    sleep: Callable[[float], Any],
    interval: float,
    min_bytes: int = CAPTURE_MIN_BYTES,
    client: httpx.Client | None = None,
) -> str | None:
    """Stream one artefact to ``out``; its path, or ``None`` where none is offered.

    ``request()`` opens the streamed answer and ``keep(response)`` writes it to
    ``out``, returning ``False`` where the answer says there is no artefact
    after all. A 404 is the sandbox offering none, as is ``keep``'s ``False``;
    every other failure is retried by :func:`with_fetch_retries` and, when it
    persists, raises :class:`ArtefactFetchFailed`. A file under ``min_bytes``
    raises it too, with its size as the cause. Whatever is left of a failed or
    empty fetch is removed: half a capture is a file of somebody's traffic
    nobody will read. ``client`` is the one ``request()`` asks with, whose
    request in flight the job's cancel ends.
    """

    def once() -> bool:
        try:
            with request() as response:
                if response.status_code == 404:
                    return False
                if response.status_code >= 400:
                    raise status_failure(response)
                return keep(response)
        except BaseException:
            out.unlink(missing_ok=True)
            raise

    fetched = with_fetch_retries(
        once, artefact=artefact, what=what, sleep=sleep, interval=interval, client=client
    )
    budget = _FETCH_BUDGET.get()
    if fetched and budget is not None and budget.cancelled():
        # A body that ends at the connection's close reads to its end once the
        # cancel shuts the socket down: what was written is half a capture.
        out.unlink(missing_ok=True)
        logger.warning("%s: %s not fetched (cancelled while it was read).", what, artefact)
        raise ArtefactFetchFailed(artefact, "cancelled")
    if not fetched:
        logger.info("%s: the sandbox offers no %s.", what, artefact)
        out.unlink(missing_ok=True)
        return None
    size = out.stat().st_size if out.exists() else 0
    if size < min_bytes:
        out.unlink(missing_ok=True)
        logger.warning("%s: %s fetched empty (%d bytes).", what, artefact, size)
        raise ArtefactFetchFailed(artefact, f"{size} bytes", empty=True)
    return str(out)


@register_sandbox_provider("triage")
class TriageSandboxProvider(SandboxProvider):
    """Hatching Triage cloud sandbox: submit, poll, fetch, all over REST.

    Triage never publishes a per-API-call log, so there is no ``apistats``,
    ``calls``, registry timeline or generic-event stream to map, and a file
    sample gets no screenshot either (the "Dynamic Report" docs page lists
    Triage's own top-level report fields — Version/Sample/Task/Errors/
    Analysis/Processes/Signatures/Network/Debug/Dumped/Extracted — and none
    of them is a screenshot). ``UNAVAILABLE`` names all five, by the
    platform's own section ids (``schemas.sandbox_report.SECTION_IDS``), rather
    than leaving them silently empty, which would read exactly like a clean
    sample.
    """

    # What the console calls this provider and says about it, and its test's label.
    choice_label = "Hatching Triage"
    guide_leaves = (
        "api_token",
        "base_url",
        "profile",
        "fetch_pcap",
        "poll_interval_seconds",
        "timeout_seconds",
    )
    choice_order = 3
    title = "Hatching Triage"
    description = "Triage runs the sample in its cloud and returns the report it produced."
    probe_label = "Test Triage connection"
    settings_intro = "The API token is stored on the server and never shown again."
    # The behavioural task reports are fetched beside the overview (``fetch``).
    FETCHES_TASK_REPORTS = True

    UNAVAILABLE: ClassVar[tuple[str, ...]] = (
        "apistats",
        "api_calls",
        "registry",
        "events",
        "screenshots",
    )

    def __init__(self, cfg: SandboxTriageConfig) -> None:
        self._cfg = cfg
        self._http: httpx.Client | None = None
        # Instance attributes, not module functions, so a test can drive the
        # clock and the sleeps without patching the stdlib.
        self._sleep = time.sleep
        self._now = time.monotonic
        self._now_utc = lambda: datetime.now(UTC)
        # The sample ids this provider's own posts were answered with: only
        # such a submission carried the analysis time this provider asks.
        self._posted: set[str] = set()
        # What the job's record says of a sample's submission, by its id.
        self._submission_notes: dict[str, str] = {}
        # The task each fetched capture is of, and how many the sample had.
        self._capture_of: dict[str, dict[str, Any]] = {}

    @classmethod
    def from_settings(cls, cfg: Settings) -> TriageSandboxProvider:
        return cls(cfg.sandbox.triage)

    @property
    def capabilities(self) -> SandboxCapabilities:
        return SandboxCapabilities(
            can_submit=True,
            can_poll=True,
            can_fetch_report=True,
            can_fetch_pcap=bool(self._cfg.fetch_pcap),
            provides_tools=False,
            report_format=_READER,
            degrade_on_failure=True,
            # No command-line field in the submission API, but a script picked
            # from an archive runs: arguments go through a generated launcher.
            launcher=(
                LauncherSupport(script_types=("ps1",), picked_by=_PICKED_BY)
                if self._cfg.launcher_for_arguments
                else None
            ),
        )

    def _require_token(self) -> str:
        token = self._cfg.api_token.get_secret_value()
        if not token:
            raise ProviderError(
                "Hatching Triage requires an API token; set sandbox.triage.api_token."
            )
        return token

    def _auth_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._require_token()}"}

    def _redact(self, text: str) -> str:
        """``text`` without the API token, which an answer may echo back."""
        return without_token(text, self._cfg.api_token.get_secret_value(), "Bearer")

    def _get_http(self) -> httpx.Client:
        if self._http is None:
            self._http = httpx.Client(
                base_url=self._cfg.base_url,
                headers=self._auth_headers(),
                timeout=60.0,
            )
        return self._http

    def _raise_for_status(
        self,
        response: httpx.Response,
        operation: str,
        sent: str = "",
        mask: Callable[[str], str] | None = None,
    ) -> None:
        """A refusal as Triage worded it: its ``error`` and ``message`` fields, else its body.

        The token and what ``mask`` withholds are taken out of the whole text
        before it is cut, so neither survives as the start of a cut one.

        ``sent`` names what this platform chose to send, where an operator's
        setting shaped the request, so a refusal of it points at the setting.
        """
        if response.status_code < 400:
            return

        def withheld(said: str) -> str:
            return self._redact(mask(said) if mask else said)

        text = withheld(response.text)
        said = text[:200]
        try:
            body = response.json()
        except ValueError:
            body = None
        if isinstance(body, dict):
            words = [str(body[key]) for key in ("error", "message") if body.get(key)]
            if words:
                joined = ": ".join(words)
                said = withheld(joined)[:400]
        raise ProviderError(
            f"Triage {operation} failed (HTTP {response.status_code}): {said}"
            + (f" (sent {sent})" if sent else "")
        )

    def _submit_settings_said(self, payload: dict[str, Any]) -> str:
        """The operator's settings the submission carries, for a refusal to name: the
        analysis time under each field the path taken sends it in."""
        seconds = self._cfg.analysis_seconds
        if seconds is None:
            return ""
        fields = ["defaults.timeout"]
        entry = (payload.get("profiles") or [{}])[0]
        if isinstance(entry.get("profile"), dict):
            fields.insert(0, "profiles[0].profile.timeout")
        said = " and ".join(f"{field}={seconds}" for field in fields)
        return f"{said} from sandbox.triage.analysis_seconds"

    def _profile_for(self, path: Path) -> str:
        """The VM profile this sample's format asks for, else the plain default.

        ``profile_by_format`` is keyed by detected file type with ``"*"`` as
        its fallback, and ``profile`` is the fallback behind that — so an
        operator who never touches the map keeps the profile they configured.
        """
        from malspark.providers.sandbox.formats import detect_sample_format, option_for_format

        file_type, _platform = detect_sample_format(path)
        return option_for_format(self._cfg.profile_by_format, file_type, self._cfg.profile)

    def submission_address(self) -> str | None:
        """The host the submission reaches: ``SUBMIT_PATH`` on the base URL."""
        from malspark.providers.base import requested_host

        return requested_host(self._cfg.base_url, SUBMIT_PATH)

    def _submission_json(self, path: Path, built: BuiltLauncher | None) -> dict[str, Any]:
        """The submission's JSON part: the sample's own profile, the launcher's pick and
        the analysis time where the path taken reads it.

        An archive is picked by the launcher's member name (``profiles[].pick``,
        relative to the archive root). How long the VM runs the sample is the
        operator's, or nothing is sent and Triage's own default applies. A
        submission that names a ``profiles`` entry is not run for
        ``defaults.timeout`` but for a ``timeout`` in a profile object embedded
        in that entry (checked live on the launcher path, 2026-11-15), so with
        no profile configured the launcher's entry embeds the time, and
        ``defaults`` is kept beside it. An entry that names a configured profile
        cannot also embed one: the stored profile's own time applies there and
        the request is sent as before (not checked live).
        """
        payload: dict[str, Any] = {"kind": "file", "interactive": False}
        profile = self._profile_for(path)
        seconds = self._cfg.analysis_seconds
        if built is not None:
            pick: dict[str, Any] = {"pick": str(built.record["launcher_member"])}
            if profile:
                pick = {"profile": profile, **pick}
            elif seconds is not None:
                pick["profile"] = {"timeout": int(seconds)}
            payload["profiles"] = [pick]
        elif profile:
            payload["profiles"] = [{"profile": profile, "pick": "default"}]
        if seconds is not None:
            payload["defaults"] = {"timeout": int(seconds)}
        return payload

    def _post_sample(
        self, path: Path, headers: dict[str, str], built: BuiltLauncher | None = None
    ) -> httpx.Response:
        """The submission: the sample, or the archive of a launcher built for it."""
        payload = self._submission_json(path, built)
        if built is not None:
            return self._get_http().post(
                SUBMIT_PATH,
                files={
                    "file": (_ARCHIVE_NAME, built.archive, "application/zip"),
                    "_json": (None, json.dumps(payload), "application/json"),
                },
                headers=headers,
            )
        with open(path, "rb") as fh:
            return self._get_http().post(
                SUBMIT_PATH,
                files={
                    "file": (path.name, fh, "application/octet-stream"),
                    "_json": (None, json.dumps(payload), "application/json"),
                },
                headers=headers,
            )

    @staticmethod
    def _sha256_of(path: Path) -> str:
        digest = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    @staticmethod
    def _submitted_at(entry: dict[str, Any]) -> datetime | None:
        """Parse a sample's own timestamp, whichever of the two fields carries it."""
        raw = str(entry.get("submitted") or entry.get("created") or "")
        if not raw:
            return None
        try:
            when = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            return None
        return when if when.tzinfo else when.replace(tzinfo=UTC)

    def _owned_samples(self, headers: dict[str, str]) -> tuple[httpx.Response, list[Any]]:
        """The account's newest samples as listed, with the answer that listed them.

        Asked again after a transient failure as an artefact is
        (:func:`with_fetch_retries`); one that lasts raises
        :class:`ArtefactFetchFailed`, never an empty list.
        """
        http = self._get_http()

        def once() -> tuple[httpx.Response, list[Any]]:
            response = http.get(
                OWNED_SAMPLES_PATH,
                params={"subset": "owned", "limit": _RECONCILE_LIMIT},
                headers={**headers, "Cache-Control": "no-cache"},
            )
            if response.status_code >= 400:
                raise status_failure(response)
            try:
                body = response.json()
            except ValueError:
                body = None
            # ``"data": null`` is a list written as holding nothing.
            rows = body.get("data", "") if isinstance(body, dict) else ""
            if rows is None:
                rows = []
            if not isinstance(rows, list):
                raise ArtefactAttemptFailed("no list of samples", transient=False)
            return response, rows

        listed: tuple[httpx.Response, list[Any]] = with_fetch_retries(
            once,
            artefact="list of owned samples",
            what="Triage submission",
            sleep=self._sleep,
            interval=float(self._cfg.poll_interval_seconds),
            client=http,
        )
        return listed

    def _find_owned_sample_since(
        self, sha256: str, headers: dict[str, str], posted_at: datetime
    ) -> str | None:
        """The id of this operator's one sample with ``sha256`` that this post can have made.

        A match counts that was submitted at or after ``posted_at`` (less
        :data:`_RECONCILE_CLOCK_SECONDS`), as the sandbox's own clock reads it
        (:meth:`_clock_ahead`), and that no other post was answered with.
        Answers ``None`` for anything uncertain — more than one such match, one
        with no readable time that no post was answered with, another post of
        the same file in flight in this process — because a wrong id here would
        attach a run to another detonation of the same file, made with other
        options; one detonation more costs less. A listing that could not be
        read says nothing of the post and raises (:meth:`_owned_samples`).

        What stays undetectable: a single match that another process or the
        operator submitted after ``posted_at``, or that an earlier dropped post
        of this one left behind then, while this post made none.
        """
        response, rows = self._owned_samples(headers)
        # Read after the listing: a post that ended since has left its id.
        with _POSTS_LOCK:
            if _IN_FLIGHT[sha256] > 1:
                return None
            answered = frozenset(_ANSWERED_SAMPLES)
        earliest = (
            posted_at + self._clock_ahead(response) - timedelta(seconds=_RECONCILE_CLOCK_SECONDS)
        )
        candidates: set[str] = set()
        for row in rows:
            if not isinstance(row, dict) or not row.get("id"):
                continue
            if str(row.get("sha256") or "").lower() != sha256.lower():
                continue
            if str(row["id"]) in answered:
                continue
            when = self._submitted_at(row)
            if when is None:
                return None
            if when >= earliest:
                candidates.add(str(row["id"]))
        return candidates.pop() if len(candidates) == 1 else None

    def _clock_ahead(self, response: httpx.Response) -> timedelta:
        """How far the sandbox's clock runs ahead of this one (:func:`clock_ahead`)."""
        return clock_ahead(response, self._now_utc())

    def _launcher_for(self, path: Path, options: SubmissionOptions | None) -> BuiltLauncher | None:
        """The launcher archive of a submission that carries arguments; ``None`` without.

        The archive built when the run asked (``SubmissionOptions.launcher``), so
        the one sent is the one recorded; built here only for a caller that
        carried none.
        """
        arguments = options.launch_arguments if options is not None else ""
        support = self.capabilities.launcher
        if not arguments or support is None:
            return None
        carried = options.launcher if options is not None else None
        if isinstance(carried, BuiltLauncher):
            return carried
        try:
            return build_for_submission(support, path, arguments)
        except LauncherRefused as exc:
            raise ProviderError(
                f"Triage submit: no launcher could carry the arguments: {exc}"
            ) from exc

    def submit(self, sample_path: str | Path, *, options: SubmissionOptions | None = None) -> str:
        # Launch arguments (``options``) have no field in this API: with the
        # launcher setting on they are carried by a generated launcher in an
        # archive that is submitted in place of the bare sample, and the run
        # hands them only then.
        # Checked before the file is opened or any request is built: a
        # missing token is a configuration error, not something worth
        # burning a filesystem check or a connection on first.
        headers = self._auth_headers()
        path = Path(sample_path)
        built = self._launcher_for(path, options)
        sha256 = str(built.record["archive_sha256"]) if built else self._sha256_of(path)
        try:
            with _in_flight(sha256):
                return self._submit_built(path, headers, built, options, sha256)
        except Exception as exc:  # noqa: BLE001 — re-raised, masked where it holds the arguments
            reraise_masked(exc, options, str(built.record["launcher_text"]) if built else "")

    @staticmethod
    def _masking(
        options: SubmissionOptions | None, built: BuiltLauncher | None
    ) -> Callable[[str], str] | None:
        """What withholds the submitted arguments and launcher text from an answer's text."""
        arguments = options.launch_arguments if options is not None else ""
        if not arguments:
            return None
        text = str(built.record["launcher_text"]) if built else ""
        return lambda said: mask_submitted(said, arguments, text)

    def _submit_built(
        self,
        path: Path,
        headers: dict[str, str],
        built: BuiltLauncher | None,
        options: SubmissionOptions | None,
        sha256: str,
    ) -> str:
        """The sample id of one submission of the file, sent at most twice.

        A post no connection was made for cannot have made a sample: nothing is
        looked up for it, and it is made again (:func:`post_until_connected`).
        A post nothing answered for (:class:`_SubmitUnanswered`) can have been
        accepted in full, so its sample is looked up first: one found is gone
        on with and leaves no orphan behind. Where there is none the file is
        posted once more, and the job's record says that a second sample may
        exist (:meth:`submission_note`), since the first can be listed only
        later; where the lookup of a file that may have been sent failed, or the
        job was cancelled, it is not. Any other failure is left exactly as it
        is: a 401 or a 400 means the request itself was refused.
        """
        posted_at = self._now_utc()

        def first_post() -> str:
            nonlocal posted_at
            posted_at = self._now_utc()
            return self._post_once(path, headers, built, options)

        try:
            return str(post_until_connected(first_post, what="Triage submit", sleep=self._sleep))
        except _SubmitUnanswered as exc:
            if not exc.sent:
                raise
            first = exc
        existing = self._sample_of_the_unanswered(first, sha256, headers, posted_at)
        if existing:
            return existing
        self._stop_a_cancelled_submit(first)
        try:
            return self._one_of_two(self._post_once(path, headers, built, options))
        except _SubmitUnanswered as exc:
            second = _SubmitUnanswered(
                f"{first}; posted once more: {exc}",
                exc.what,
                retry_after=exc.retry_after,
            )
            second.__cause__ = exc
        existing = self._sample_of_the_unanswered(second, sha256, headers, posted_at)
        if existing:
            return self._one_of_two(existing)
        raise second

    def _one_of_two(self, sample_id: str) -> str:
        """``sample_id``, noted as one beside which another sample of the file may exist."""
        self._submission_notes[sample_id] = SECOND_SUBMISSION_NOTE
        return sample_id

    def submission_note(self, task_id: str) -> str:
        """That a second sample of the file may exist, where it was posted a second time."""
        return self._submission_notes.get(str(task_id), "")

    def _post_once(
        self,
        path: Path,
        headers: dict[str, str],
        built: BuiltLauncher | None,
        options: SubmissionOptions | None,
    ) -> str:
        """The sample id one post is answered with; :class:`_SubmitUnanswered` where none says."""
        try:
            response = self._post_sample(path, headers, built)
        except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
            raise _SubmitUnanswered(
                f"Triage submit failed: the service could not be reached ({exc})",
                str(exc),
                sent=False,
            ) from exc
        except httpx.TransportError as exc:
            if connection_made(exc):
                _note_of_the_address(CONNECTED)
            raise _SubmitUnanswered(f"Triage submit failed: {exc}", str(exc)) from exc
        _note_of_the_address(ANSWERED)
        try:
            self._raise_for_status(
                response,
                "submit",
                self._submit_settings_said(self._submission_json(path, built)),
                mask=self._masking(options, built),
            )
        except ProviderError as exc:
            if response.status_code not in _GATEWAY_STATUSES:
                raise
            failure = status_failure(response)
            raise _SubmitUnanswered(
                str(exc), failure.cause, retry_after=failure.retry_after
            ) from exc
        data = response.json()
        sample_id = data.get("id")
        if not sample_id:
            raise ProviderError("Unexpected Triage submit response: no sample id returned.")
        self._posted.add(str(sample_id))
        _answered(str(sample_id))
        return str(sample_id)

    def _sample_of_the_unanswered(
        self, lost: _SubmitUnanswered, sha256: str, headers: dict[str, str], posted_at: datetime
    ) -> str | None:
        """The sample the post behind ``lost`` made, or ``None`` where none is known to be it.

        Looked up after a wait (:meth:`_wait_after`), so that a sample listed a
        little late is found. Raises where the samples could not be listed:
        whether the file was taken is then not known, and posting it again
        could detonate it twice.
        """
        logger.warning("Triage: submit was not answered (%s); reconciling.", lost.what)
        self._wait_after(lost)
        try:
            existing = self._find_owned_sample_since(sha256, headers, posted_at)
        except ArtefactFetchFailed as exc:
            raise ProviderError(
                f"{lost}; the account's samples could not be listed ({exc.cause}), so whether "
                "Triage took the file is unknown, and it is not posted again"
            ) from exc
        if existing:
            _answered(existing)
            logger.info("Triage: the unanswered submission is sample %s; reusing it.", existing)
        return existing

    def _wait_after(self, lost: _SubmitUnanswered) -> None:
        """Wait after an unanswered post, as long as a ``Retry-After`` asks within the poll's cap.

        Under a :class:`FetchBudget` the job's cancel ends the wait, and raises.
        """
        budget = _FETCH_BUDGET.get()
        asked = lost.retry_after
        delay = _SUBMIT_RETRY_DELAY_SECONDS
        if asked is not None and asked > delay:
            delay = min(asked, _MAX_INTERVAL_SECONDS)
        (budget.sleep if budget is not None else self._sleep)(delay)
        self._stop_a_cancelled_submit(lost)

    @staticmethod
    def _stop_a_cancelled_submit(lost: _SubmitUnanswered) -> None:
        """Raise once the job is cancelled: no post follows the one behind ``lost``."""
        budget = _FETCH_BUDGET.get()
        if budget is not None and budget.cancelled():
            raise ProviderError(
                f"{lost}; the job was cancelled, and the file is not posted again"
            ) from lost

    def wait_for_completion(
        self,
        task_id: str,
        timeout_seconds: int | None = None,
        poll_interval_seconds: int | None = None,
    ) -> str:
        headers = self._auth_headers()
        interval = float(poll_interval_seconds or self._cfg.poll_interval_seconds)
        budget = float(
            timeout_seconds if timeout_seconds is not None else self._cfg.timeout_seconds
        )
        http = self._get_http()
        url = STATUS_PATH.format(sample_id=url_path_segment(str(task_id)))
        what = f"Triage task {task_id}"
        last_error = ""
        connection = PollConnection(what, self._now() + budget)
        while True:
            # Checked at the top of every iteration, including the rate-limit
            # branch below: a server that keeps answering 429/503 past the
            # deadline must still raise rather than loop forever.
            if self._now() >= connection.deadline:
                raise poll_deadline_error(what, budget, last_error)
            try:
                response = http.get(url, headers=headers)
            except POLL_TRANSPORT_ERRORS as exc:
                last_error = f"{type(exc).__name__}: {exc}"
                if connection.waited_out(exc):
                    continue
                interval = wait_after_poll_failure(
                    self._sleep, self._now, interval, connection.deadline, what, last_error
                )
                continue
            connection.answered()
            if response.status_code in (429, 503):
                # "Come back later" — no documented rate limit was reachable
                # (see the module docstring), so a Retry-After header is
                # honoured when present and the ordinary backoff otherwise.
                # The header may be delta-seconds or an HTTP-date (RFC 9110);
                # either way the wait is clamped to what remains of this
                # call's own deadline, since the top-of-loop check above
                # cannot interrupt a sleep already in progress — a server
                # answering e.g. "Retry-After: 86400" must not park this
                # call for a day.
                retry_after = response.headers.get("Retry-After")
                parsed = _parse_retry_after(retry_after, self._now()) if retry_after else None
                # A sustained ``Retry-After: 0`` (or a negative/expired
                # HTTP-date) must not spin the loop: floor the wait at the
                # current backoff interval whenever the header does not ask
                # for a positive wait, the same as when it is absent.
                honoured = parsed is not None and parsed > 0
                wait_seconds: float = parsed if parsed is not None and honoured else interval
                remaining = connection.deadline - self._now()
                clamped = min(wait_seconds, _MAX_INTERVAL_SECONDS, remaining)
                if clamped > 0:
                    self._sleep(clamped)
                if not honoured:
                    interval = min(interval * _BACKOFF_FACTOR, _MAX_INTERVAL_SECONDS)
                continue
            failure = poll_failure(response)
            if failure is None:
                self._raise_for_status(response, "status check")
                try:
                    payload = response.json()
                except ValueError as exc:
                    failure = f"an unparsable status body ({exc})"
                else:
                    if not isinstance(payload, dict):
                        failure = f"a status body that is a {type(payload).__name__}"
            if failure is not None:
                last_error = failure
                interval = wait_after_poll_failure(
                    self._sleep, self._now, interval, connection.deadline, what, last_error
                )
                continue
            status = str(payload.get("status") or "")
            if status in TERMINAL_STATUSES:
                return status
            self._sleep(interval)
            interval = min(interval * _BACKOFF_FACTOR, _MAX_INTERVAL_SECONDS)

    @staticmethod
    def _behavioral_task_names(overview: dict[str, Any]) -> list[str]:
        """Names of every behavioural task in an overview, in listed order.

        The one place this is worked out, shared by ``fetch`` (which needs
        every behavioural task's report) and ``fetch_pcap`` (which needs the
        first one's capture) — so a sample whose first task isn't literally
        named ``"behavioral1"``, or that ran several, is handled the same way
        in both places instead of one of them guessing.

        The live API returns ``tasks`` as a dict keyed by task id while the
        documented shape is a list; both are read here, keeping the order the
        overview listed them in.
        """
        tasks = overview.get("tasks")
        if isinstance(tasks, dict):
            listed: list[Any] = list(tasks.values())
        elif isinstance(tasks, list):
            listed = list(tasks)
        else:
            listed = []
        names: list[str] = []
        for one_task in listed:
            if not isinstance(one_task, dict) or one_task.get("kind") != "behavioral":
                continue
            name = str(one_task.get("name") or "")
            if name:
                names.append(name)
        return names

    def _json_capped(
        self,
        http: httpx.Client,
        url: str,
        headers: dict[str, str],
        operation: str,
        *,
        absent_on_404: bool = False,
        part: tuple[str, list[dict[str, Any]]] | None = None,
    ) -> Any:
        """One JSON body, streamed and refused past the cap; one try of a retried fetch.

        ``absent_on_404`` is for a behavioural task that never reached
        "reported": Triage answers 404 for the report it does not have, and
        the answer is ``None``. Every other refusal is a failed try
        (:class:`ArtefactAttemptFailed`) carrying the refusal as Triage worded
        it. ``part``, a name and a list, has the body as read appended to the
        list under that name (``report_part``).
        """
        with http.stream("GET", url, headers=headers) as response:
            if response.status_code == 404 and absent_on_404:
                return None
            if response.status_code >= 400:
                response.read()
                failure = status_failure(response)
                try:
                    self._raise_for_status(response, operation)
                except ProviderError as exc:
                    failure.error = exc
                raise failure
            body = read_capped(response, what=f"The Triage {operation.split()[0]} body")
        from malspark.core.safe_json import loads

        try:
            # Read at any nesting depth (``core.safe_json``).
            read = loads(body)
        except ValueError as exc:
            raise ProviderError(f"Triage {operation} did not return valid JSON.") from exc
        if not isinstance(read, dict):
            raise ProviderError(f"Triage {operation} did not return a JSON object.")
        if part is not None:
            from malspark.loaders.sandbox_client import report_part

            part[1].append(report_part(part[0], body))
        return read

    def _task_report(
        self,
        http: httpx.Client,
        headers: dict[str, str],
        sample_id: str,
        name: str,
        parts: list[dict[str, Any]],
    ) -> Any:
        """One behavioural task's report; ``None`` where Triage has none for the task.

        A report Triage has and did not hand over, once the tries are spent,
        raises :class:`ArtefactFetchFailed` naming the task: the run goes on
        with the other tasks and says which one it did not read.
        """

        def once() -> Any:
            try:
                return self._json_capped(
                    http,
                    TASK_REPORT_PATH.format(
                        sample_id=url_path_segment(sample_id), task=url_path_segment(name)
                    ),
                    headers,
                    "task report fetch",
                    absent_on_404=True,
                    part=(name, parts),
                )
            except ResponseTooLarge as exc:
                raise ArtefactAttemptFailed("larger than is read", transient=False) from exc
            except ProviderError as exc:
                raise ArtefactAttemptFailed("no usable JSON", transient=False) from exc

        return with_fetch_retries(
            once,
            artefact=task_report_name(name),
            what=f"Triage sample {sample_id}",
            sleep=self._sleep,
            interval=float(self._cfg.poll_interval_seconds),
            client=http,
        )

    def fetch(self, task_id: str) -> SandboxRun:
        from malspark.schemas.sandbox_report import SandboxRun

        headers = self._auth_headers()
        http = self._get_http()
        # Streamed and capped rather than fetched whole: an overview
        # and its behavioural reports are the bodies Triage legitimately sends
        # by the hundreds of megabytes, and their size is the remote end's
        # choice alone.
        # Each body as read, named as Triage names it: the overview, and each
        # behavioural task's report by the task's name.
        parts: list[dict[str, Any]] = []
        sample = url_path_segment(str(task_id))
        overview = fetch_report(
            lambda: self._json_capped(
                http,
                OVERVIEW_PATH.format(sample_id=sample),
                headers,
                "overview fetch",
                part=("overview", parts),
            ),
            what=f"Triage sample {task_id}",
            sleep=self._sleep,
            interval=float(self._cfg.poll_interval_seconds),
            client=http,
        )

        task_reports: dict[str, dict[str, Any]] = {}
        lost: list[dict[str, str]] = []
        for name in self._behavioral_task_names(overview):
            try:
                report = self._task_report(http, headers, str(task_id), name, parts)
            except ArtefactFetchFailed as exc:
                if exc.cause == "cancelled":
                    raise
                lost.append(exc.record())
                continue
            if report is not None:
                task_reports[name] = report

        reader = required_reader(_READER)
        report = reader.read(
            overview,
            provider=self.id,
            task_id=str(task_id),
            task_reports=task_reports,
            unread=lost,
        )
        return SandboxRun(
            task_id=str(task_id),
            sample_sha256=report.target.sha256,
            sample_name=report.target.name,
            status="reported",
            report=report,
            raw=overview,
            report_parts=parts,
            # Read while the task reports are in hand: the run keeps the overview alone.
            run_facts=run_facts_of(reader, overview, task_reports=task_reports),
        )

    def detonation_facts(self, run: SandboxRun) -> dict[str, Any] | None:
        """The overview's and the task reports' facts, and each of them as fetched.

        Triage ran the sample. The analysis time asked is the one the
        submission carried (``sandbox.triage.analysis_seconds``, sent where the
        path taken reads it: ``_submission_json``), stated only for a sample this
        provider posted itself; none is stated where the submission carried
        none and Triage's own default applied, nor for a sample the account
        already held (a dropped answer reconciled, or a report fetched by id),
        whose submission another call made.
        """
        from malspark.providers.detonation import report_facts

        facts = report_facts(run, detonated=True)
        posted = str(getattr(run, "task_id", "")) in self._posted
        if posted and self._cfg.analysis_seconds is not None:
            facts["requested_seconds"] = int(self._cfg.analysis_seconds)
        return facts

    def fetch_pcap(self, task_id: str, dest_dir: str | Path) -> str | None:
        if not self._cfg.fetch_pcap:
            return None
        headers = self._auth_headers()
        http = self._get_http()
        what = f"Triage sample {task_id}"
        interval = float(self._cfg.poll_interval_seconds)
        sample = url_path_segment(str(task_id))

        # The overview names the task whose capture this is. Read again here
        # rather than kept from ``fetch``; a failure to read it loses the
        # capture as surely as a failed download does, and is said the same way.
        def overview() -> Any:
            response = http.get(OVERVIEW_PATH.format(sample_id=sample), headers=headers)
            if response.status_code >= 400:
                raise status_failure(response, "overview")
            try:
                return response.json()
            except ValueError:
                # A body cut short in transit reads the same as one that is not
                # JSON; asking again is what tells them apart.
                raise ArtefactAttemptFailed("overview JSONDecodeError", transient=True) from None

        names = self._behavioral_task_names(
            with_fetch_retries(
                overview,
                artefact=PACKET_CAPTURE,
                what=what,
                sleep=self._sleep,
                interval=interval,
                step="overview",
                client=http,
            )
        )
        if not names:
            logger.info("Triage: sample %s has no behavioural task; no PCAP to fetch.", task_id)
            return None

        # A cancel that arrived during the overview request leaves no
        # directory behind it.
        stop_if_cancelled(PACKET_CAPTURE)
        dest = Path(dest_dir)
        dest.mkdir(parents=True, exist_ok=True)
        safe_task_id = _safe_path_component(str(task_id))
        out = dest / f"triage_{safe_task_id}.pcap"
        url = PCAP_PATH.format(sample_id=sample, task=url_path_segment(names[0]))

        def keep(response: httpx.Response) -> bool:
            # A capture past the cap fails this fetch rather than filling the disk.
            stream_to_file_capped(response, out, what="The Triage capture")
            return True

        # One capture is fetched, the first behavioural task's: said with it.
        self._capture_of[str(task_id)] = {"task": names[0], "tasks": len(names)}

        # Never a hard failure of the run: the network analyst falls back to
        # the structured ``network`` block alone, and the run says what it lost
        # (``ArtefactFetchFailed``). What is left of a capture nobody will read
        # goes with the answer (``fetch_artefact``).
        return fetch_artefact(
            lambda: http.stream("GET", url, headers=headers),
            keep,
            out,
            artefact=PACKET_CAPTURE,
            what=what,
            sleep=self._sleep,
            interval=interval,
            client=http,
        )

    def capture_of(self, task_id: str) -> dict[str, Any] | None:
        """The behavioural task whose capture was fetched, and how many there were."""
        return self._capture_of.get(str(task_id))

    async def probe(self) -> ProviderProbe:
        """List resources: the cheapest documented call that exercises URL and token."""
        t0 = time.perf_counter()
        try:
            token = self._require_token()
        except ProviderError as exc:
            return ProviderProbe(ok=False, detail=str(exc))
        headers = {"Authorization": f"Bearer {token}"}
        url = f"{self._cfg.base_url.rstrip('/')}{RESOURCES_PATH}"
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                response = await client.get(url, headers=headers)
        except httpx.HTTPError as exc:
            from malspark.core.settings_overrides import redact_url

            return ProviderProbe(
                ok=False,
                detail=redact_url(f"{type(exc).__name__}: {exc}"),
                latency_ms=int((time.perf_counter() - t0) * 1000),
            )
        return ProviderProbe(
            ok=response.status_code < 400,
            detail=f"HTTP {response.status_code}",
            latency_ms=int((time.perf_counter() - t0) * 1000),
        )

    def close(self) -> None:
        """Release the REST connection pool, if one was ever built. Never raises."""
        client, self._http = self._http, None
        if client is not None:
            with suppress(Exception):
                client.close()
