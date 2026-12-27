"""A connection that is gone: how it is recognised, noticed and waited out.

One rule for everything the platform asks over a network, the model providers
and the hosted sandboxes alike:

* :func:`lost_connection` says whether a failure is the connection's own: a
  name not resolved, no route, a connection refused, reset or not made in time,
  or sent data nobody acknowledged. An answer of any kind, an HTTP status
  included, a server that was reached and went silent, and a certificate that
  was refused are none of it.
* :func:`hold_connections` sets, on an HTTP client, the socket options under
  which a dead connection is noticed within :data:`NOTICED_AFTER_SECONDS`.
* :class:`ConnectionWait` waits for the connection to come back, at growing
  pauses, up to a stated limit, and tells who follows the run when the wait
  begins and when it ends.

**One's own servers.** A server on this machine has no line that could be lost,
so nothing is waited out for it. On a private address or a name only a local
resolver answers (``core.host_locality``), a refused connection or a name that
does not resolve is a server that is not running, which waiting does not start;
a missing route or a connection not made in time is waited out as elsewhere.
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import ipaddress
import random
import socket
import ssl
import sys
import time
from collections.abc import Callable, Iterator
from typing import Any

from malspark.core.host_locality import LOCAL, host_locality, host_of, normal_host
from malspark.core.logger import logger

# How long sent data may stay unacknowledged, or a silent peer unanswering,
# before the connection is given up.
NOTICED_AFTER_SECONDS = 120
# When an idle connection is first probed, how often after that, and how many
# probes in a row may stay unanswered.
KEEPALIVE_IDLE_SECONDS = 60
KEEPALIVE_INTERVAL_SECONDS = 10
KEEPALIVE_PROBES = 3

# The pauses between two tries of a connection that is gone: the first, what
# each next one grows by, and the longest.
FIRST_PAUSE_SECONDS = 5.0
PAUSE_GROWTH = 1.5
LONGEST_PAUSE_SECONDS = 60.0
# The most a pause is lengthened by, as a share of it, so callers that lost the
# connection together do not all ask again together.
PAUSE_JITTER = 0.1

# How a wait ended.
BACK = "back"
GIVEN_UP = "given up"
STOPPED = "stopped"

_TRANSPORT_PACKAGES = frozenset({"httpx", "httpx2", "httpcore", "httpcore2"})
# Windows' own numbers beside the portable ones: an error raised by its event
# loop carries them as they are.
_TIMED_OUT = frozenset({errno.ETIMEDOUT, 10060})
_NO_ROUTE = frozenset(
    {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ENETDOWN, errno.EHOSTDOWN, 10050, 10051, 10065}
)
_REFUSED = "the connection was refused"
_NO_NAME = "the host's name was not resolved"


def _links(exc: BaseException) -> Iterator[BaseException]:
    """``exc`` and what is behind it, the members of a group of errors included.

    A client that hides its transport's error (``raise ... from None``) still
    carries it as the context; any other context is an error of its own.
    """
    waiting, seen = [exc], set[int]()
    while waiting and len(seen) < 32:
        link = waiting.pop(0)
        if id(link) in seen:
            continue
        seen.add(id(link))
        yield link
        if isinstance(link, BaseExceptionGroup):
            waiting.extend(link.exceptions)
        behind = link.__context__ if link.__suppress_context__ else None
        behind = link.__cause__ or behind
        if behind is not None:
            waiting.append(behind)


def _transport_class(link: BaseException, name: str) -> bool:
    return any(
        klass.__name__ == name and (klass.__module__ or "").split(".", 1)[0] in _TRANSPORT_PACKAGES
        for klass in type(link).__mro__
    )


def unacknowledged(exc: BaseException) -> bool:
    """Whether the system gave the connection up because nothing answered on it.

    A timeout with the system's own number: one a client set for itself has none.
    """
    return any(isinstance(link, OSError) and link.errno in _TIMED_OUT for link in _links(exc))


def _asked_host(links: list[BaseException]) -> str:
    """The host the failed request was for, or ``""`` where the error does not say."""
    for link in links:
        with contextlib.suppress(Exception):  # httpx raises where no request was attached
            host = host_of(str(link.request.url))  # type: ignore[attr-defined]
            if host:
                return host
    return ""


def on_this_machine(host: str) -> bool:
    """Whether ``host`` as written is this machine itself."""
    name = normal_host(host)
    if name in ("localhost", "localhost.localdomain") or name.endswith(".localhost"):
        return True
    try:
        address = ipaddress.ip_address(name.strip("[]"))
    except ValueError:
        return False
    return address.is_loopback or address.is_unspecified


def _what_failed(links: list[BaseException]) -> str | None:
    """What of the connection failed, in a few words, or ``None`` where something else did."""
    if any(
        isinstance(link, ssl.SSLError) and not isinstance(link, ssl.SSLEOFError) for link in links
    ):
        # The other side answered, and was not who it should be.
        return None
    if any(isinstance(link, socket.gaierror) for link in links):
        return _NO_NAME
    connecting = any(
        _transport_class(link, "ConnectError") or _transport_class(link, "ConnectTimeout")
        for link in links
    )
    numbers = {link.errno for link in links if isinstance(link, OSError)}
    if numbers & _NO_ROUTE:
        return "there was no route to the host"
    if connecting and (
        numbers & _TIMED_OUT or any(_transport_class(link, "ConnectTimeout") for link in links)
    ):
        return "the connection was not made in time"
    if any(isinstance(link, ConnectionRefusedError) for link in links):
        return _REFUSED
    if numbers & _TIMED_OUT:
        return "nothing sent on the connection was acknowledged"
    if any(
        isinstance(link, ConnectionResetError | ConnectionAbortedError | BrokenPipeError)
        for link in links
    ):
        return "the connection was reset"
    if connecting:
        return "the connection could not be made"
    if any(_transport_class(link, "NetworkError") for link in links):
        return "the connection broke"
    return None


def lost_connection(exc: BaseException) -> str | None:
    """What was lost of the connection behind ``exc``, where waiting can bring it back.

    ``None`` for every other failure, and for one of one's own servers that
    waiting does not mend (the module's docstring). Never raises.
    """
    try:
        links = list(_links(exc))
        what = _what_failed(links)
        if what is None:
            return None
        host = _asked_host(links)
        if on_this_machine(host):
            return None
        if what in (_REFUSED, _NO_NAME) and host_locality(host) == LOCAL:
            return None
        return what
    except Exception:  # noqa: BLE001 — unreadable is no lost connection
        return None


# --------------------------------------------------------------------------
# Noticing it
# --------------------------------------------------------------------------

SocketOption = tuple[int, int, int]


def socket_options(address: Any = None) -> tuple[SocketOption, ...]:
    """The options a connection to ``address`` is held under, those this system offers.

    Keepalive, which ends an idle connection whose peer is gone. It is silent
    while sent data waits to be acknowledged, and the system goes on sending
    that for a quarter of an hour; ``TCP_USER_TIMEOUT`` is what ends it. That
    option also ends a connection whose peer is alive and reads nothing for as
    long, which a busy server of one's own may do and a hosted service does
    not: it is set for an address beyond this network alone (``None`` is a
    client's own hosted address). Neither ends a call that is merely slow: the
    peer's system acknowledges what it is sent, whatever the program does.
    """
    tcp = socket.IPPROTO_TCP
    wanted: list[tuple[int, int | None, int]] = [(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)]
    idle = getattr(socket, "TCP_KEEPIDLE", None)
    if idle is None and sys.platform == "darwin":
        idle = getattr(socket, "TCP_KEEPALIVE", 0x10)
    wanted += [
        (tcp, idle, KEEPALIVE_IDLE_SECONDS),
        (tcp, getattr(socket, "TCP_KEEPINTVL", None), KEEPALIVE_INTERVAL_SECONDS),
        (tcp, getattr(socket, "TCP_KEEPCNT", None), KEEPALIVE_PROBES),
    ]
    if host_locality(host_of(address)) != LOCAL:
        wanted.append(
            (tcp, getattr(socket, "TCP_USER_TIMEOUT", None), NOTICED_AFTER_SECONDS * 1000)
        )
    return _accepted([(level, name, value) for level, name, value in wanted if name is not None])


def _accepted(options: list[SocketOption]) -> tuple[SocketOption, ...]:
    """The options this system takes: one it knows and refuses would end every connection."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            kept = []
            for option in options:
                with contextlib.suppress(OSError):
                    probe.setsockopt(*option)
                    kept.append(option)
            return tuple(kept)
    except Exception:  # noqa: BLE001 — no socket to try them on: the client's own stand
        return ()


def hold_connections(client: Any, address: Any = None) -> Any:
    """Have every connection ``client`` opens from now on carry :func:`socket_options`.

    ``client`` is an httpx (or httpx2) client, sync or async; returned as it
    is otherwise: its own transport and each proxy's are kept, so a proxy read
    from the environment still applies, and an option it set itself is
    overridden only where one of these names it. Never raises.
    """
    try:
        options = socket_options(address)
        mounts = getattr(client, "_mounts", None)
        held = [getattr(client, "_transport", None)]
        if isinstance(mounts, dict):
            held += list(mounts.values())
        for transport in held:
            pool = getattr(transport, "_pool", None)
            if pool is None or not hasattr(pool, "_socket_options"):
                continue
            named = {option[:2] for option in options}
            own = [one for one in pool._socket_options or () if tuple(one[:2]) not in named]
            pool._socket_options = [*own, *options]
    except Exception as exc:  # noqa: BLE001 — a client laid out another way keeps its own options
        logger.debug("socket options were not set on %s (%s).", type(client).__name__, exc)
    return client


# --------------------------------------------------------------------------
# Waiting it out
# --------------------------------------------------------------------------


class ConnectionWait:
    """One call's patience with a connection that is gone: ``limit`` seconds in all.

    The caller asks again after each pause (:meth:`pause`) and says how the
    wait ended (:meth:`over`). ``ends`` answers when the clock the call runs
    under ends, on ``now``'s clock, or ``None``: a try that could not begin
    before it is not waited for. ``told`` receives ``began(reason, limit)`` and
    ``over(outcome, seconds, tries)`` once each per wait. A call that loses the
    connection again after it came back has what is left of the limit.
    """

    def __init__(
        self,
        limit: float,
        *,
        told: Any = None,
        ends: Callable[[], float | None] = lambda: None,
        now: Callable[[], float] = time.monotonic,
    ) -> None:
        self.limit = max(0.0, float(limit))
        self._told = told
        self._ends = ends
        self._now = now
        self._spent = 0.0  # by the waits before the one under way
        self._began: float | None = None
        self._paused = 0.0
        self._next = FIRST_PAUSE_SECONDS
        self.tries = 0

    @property
    def under_way(self) -> bool:
        return self._began is not None

    def _seconds(self) -> float:
        """How long the wait under way has lasted; its pauses at least, whatever the clock says."""
        return 0.0 if self._began is None else max(self._paused, self._now() - self._began)

    def pause(self, reason: str) -> float | None:
        """The seconds to wait before the next try, or ``None`` once no more is waited.

        The first begins the wait and tells it.
        """
        left = self.limit - self._spent - self._seconds()
        pause = min(self._next * (1.0 + PAUSE_JITTER * random.random()), left)  # noqa: S311 — spacing
        ends = self._ends()
        if pause <= 0 or (ends is not None and pause >= ends - self._now()):
            self.over(GIVEN_UP)
            return None
        if self._began is None:
            self._began, self._paused, self.tries = self._now(), 0.0, 0
            self._tell("began", reason, left)
            logger.warning(
                "the connection is gone (%s); waiting up to %.0f s for it to come back.",
                reason,
                left,
            )
        self._paused += pause
        self._next = min(self._next * PAUSE_GROWTH, LONGEST_PAUSE_SECONDS)
        self.tries += 1
        return pause

    def over(self, outcome: str) -> None:
        """End the wait under way, if there is one, as ``outcome``, and tell it once."""
        if self._began is None:
            return
        seconds = self._seconds()
        self._spent += seconds
        self._began, self._next = None, FIRST_PAUSE_SECONDS
        logger.warning(
            "the wait for the connection ended after %.0f s and %d tries: %s.",
            seconds,
            self.tries,
            outcome,
        )
        self._tell("over", outcome, seconds, self.tries)

    def _tell(self, what: str, *said: Any) -> None:
        with contextlib.suppress(Exception):  # telling never ends a call
            if self._told is not None:
                getattr(self._told, what)(*said)


def wait_here(seconds: float) -> None:
    """Block for ``seconds``; a cancel of the job ends it at once and is raised."""
    from malspark.core.cancellation import current

    job = current()
    if job is None:
        time.sleep(seconds)
    elif job.wait(seconds):
        job.check("while waiting for a lost connection")


async def wait_on_the_loop(seconds: float) -> None:
    """:func:`wait_here` without blocking the event loop."""
    from malspark.core.cancellation import current

    job = current()
    if job is None:
        await asyncio.sleep(seconds)
        return
    loop = asyncio.get_running_loop()
    cancelled = asyncio.Event()

    def _wake() -> None:
        loop.call_soon_threadsafe(cancelled.set)

    forget = job.track(_wake)
    try:
        with contextlib.suppress(TimeoutError):
            async with asyncio.timeout(seconds):
                await cancelled.wait()
    finally:
        forget()
    job.check("while waiting for a lost connection")
