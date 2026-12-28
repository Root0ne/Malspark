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

**An address that may be wrong.** Whether a call of a job waits at all is for its
ledger to say (``TokenLedger.waited_for``), by what the job's calls learned of
the address: that it answered, that a connection to it was made
(:func:`connection_made`), or that a whole wait for it was in vain.
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import ipaddress
import math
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

# How many waits of one call are told as each begins. A later one is told once it
# has lasted this long, or this share of the limit where that is longer; the
# shorter ones are told together when the call ends.
TOLD_ONE_BY_ONE = 3
TOLD_WHEN_LONGER_SECONDS = 60.0
TOLD_WHEN_LONGER_SHARE = 1 / 30

# How a wait ended.
BACK = "back"
GIVEN_UP = "given up"
STOPPED = "stopped"

# What a call learned of an address: something there answered, an HTTP status
# included; a connection to it was made and broke before that; a whole wait for
# it was in vain.
ANSWERED = "answered"
CONNECTED = "connected"
IN_VAIN = "in vain"

_TRANSPORT_PACKAGES = frozenset({"httpx", "httpx2", "httpcore", "httpcore2"})
# Windows' own numbers beside the portable ones: an error raised by its event
# loop carries them as they are.
_TIMED_OUT = frozenset({errno.ETIMEDOUT, 10060})
_NO_ROUTE = frozenset(
    {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ENETDOWN, errno.EHOSTDOWN, 10050, 10051, 10065}
)
_REFUSED = "the connection was refused"
_NO_NAME = "the host's name was not resolved"
_UNACKNOWLEDGED = "nothing sent on the connection was acknowledged"
_RESET = "the connection was reset"
_BROKE = "the connection broke"
# The transport's failures of a request that had its connection.
_ON_A_CONNECTION = (
    "ReadError",
    "WriteError",
    "CloseError",
    "ReadTimeout",
    "WriteTimeout",
    "RemoteProtocolError",
)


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


def _connecting(links: list[BaseException]) -> bool:
    """Whether the transport failed to make a connection."""
    return any(
        _transport_class(link, "ConnectError") or _transport_class(link, "ConnectTimeout")
        for link in links
    )


def connection_made(exc: BaseException) -> bool:
    """Whether the request that failed with ``exc`` had its connection. Never raises."""
    try:
        links = list(_links(exc))
        if _connecting(links):
            return False
        return _what_failed(links) in (_UNACKNOWLEDGED, _RESET, _BROKE) or any(
            _transport_class(link, name) for link in links for name in _ON_A_CONNECTION
        )
    except Exception:  # noqa: BLE001 — unreadable says nothing of a connection
        return False


def _what_failed(links: list[BaseException]) -> str | None:
    """What of the connection failed, in a few words, or ``None`` where something else did."""
    if any(
        isinstance(link, ssl.SSLError) and not isinstance(link, ssl.SSLEOFError) for link in links
    ):
        # The other side answered, and was not who it should be.
        return None
    if any(isinstance(link, socket.gaierror) for link in links):
        return _NO_NAME
    connecting = _connecting(links)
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
        return _UNACKNOWLEDGED
    if any(
        isinstance(link, ConnectionResetError | ConnectionAbortedError | BrokenPipeError)
        for link in links
    ):
        return _RESET
    if connecting:
        return "the connection could not be made"
    if any(_transport_class(link, "NetworkError") for link in links):
        return _BROKE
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


class _HeldBackend:
    """A connection pool's network backend, with ``options`` on every TCP connection it makes.

    The one place every connection comes through: a pool hands its own socket
    options to a direct connection and not to one it makes to a proxy.
    """

    def __init__(self, backend: Any, options: tuple[SocketOption, ...]) -> None:
        self._backend = backend
        self._options = options

    def connect_tcp(self, *args: Any, **kwargs: Any) -> Any:
        """The backend's own answer: a stream, or the coroutine that makes one."""
        named = {option[:2] for option in self._options}
        own = [one for one in kwargs.get("socket_options") or () if tuple(one[:2]) not in named]
        kwargs["socket_options"] = [*own, *self._options]
        return self._backend.connect_tcp(*args, **kwargs)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._backend, name)


def hold_connections(
    client: Any,
    address: Any = None,
    *,
    proxy_named: bool = False,
    local_network_direct: bool = False,
) -> Any:
    """Have every connection ``client`` opens from now on carry :func:`socket_options`.

    ``client`` is an httpx (or httpx2) client, sync or async; returned as it
    is otherwise: its own transport and each proxy's are kept, so a proxy read
    from the environment still applies, and the connection to it is held too.
    One exception: an ``address`` on this machine (:func:`on_this_machine`) is
    asked past the environment's proxy. ``local_network_direct`` widens it to
    every address ``core.host_locality`` calls local; without it such a server
    is asked through the proxy, which may be the only way to it.
    ``proxy_named`` says the client was given a proxy of its own, which holds
    for every address. An option the client set itself is overridden only where
    one of these names it. Never raises; a client laid out another way is told
    of once.
    """
    try:
        options = socket_options(address)
        mounts = getattr(client, "_mounts", None)
        if isinstance(mounts, dict) and mounts and not proxy_named:
            host = host_of(address)
            if on_this_machine(host) or (local_network_direct and host_locality(host) == LOCAL):
                client._mounts = mounts = _excepted_from_the_proxy(mounts, host)
        held = [getattr(client, "_transport", None)]
        if isinstance(mounts, dict):
            # ``None`` is an address the environment excepts from its proxy.
            held += [transport for transport in mounts.values() if transport is not None]
        for transport in held:
            pool = getattr(transport, "_pool", None)
            backend = getattr(pool, "_network_backend", None)
            if backend is None:
                _not_held(client, transport)
                continue
            if isinstance(backend, _HeldBackend):
                backend = backend._backend
            pool._network_backend = _HeldBackend(backend, options)  # type: ignore[union-attr]
    except Exception as exc:  # noqa: BLE001 — a client laid out another way keeps its own options
        _not_held(client, exc)
    return client


def _excepted_from_the_proxy(mounts: dict[Any, Any], host: str) -> dict[Any, Any]:
    """``mounts`` with ``host`` excepted from the proxy.

    Written as the client writes a host of ``NO_PROXY``, for that host alone: a
    redirect to another one goes where the environment says.
    """
    pattern = type(next(iter(mounts)))
    excepted = pattern(f"all://[{host}]" if ":" in host else f"all://{host}")
    # The most specific pattern first, the order the client reads them in.
    return dict(sorted({**mounts, excepted: None}.items()))


_NOT_HELD: set[str] = set()


def _not_held(client: Any, found: Any) -> None:
    """Say once per kind of client that its connections keep the options it gives them."""
    kind = f"{type(client).__name__} with {type(found).__name__}"
    if kind in _NOT_HELD:
        return
    _NOT_HELD.add(kind)
    logger.warning(
        "the connections of an HTTP client (%s) keep the socket options it gives them, so one "
        "that is dead may be noticed late: the client's layout is not the one expected.",
        kind,
    )


# --------------------------------------------------------------------------
# Waiting it out
# --------------------------------------------------------------------------


class ConnectionWait:
    """One call's patience with a connection that is gone: ``limit`` seconds in all.

    The caller asks again after each pause (:meth:`pause`) and says how the
    wait ended (:meth:`over`). ``ends`` answers when the clock the call runs
    under ends, on ``now``'s clock, or ``None``: a try that could not begin
    before it is not waited for. A call that loses the connection again after it
    came back has what is left of the limit.

    ``told`` receives ``began(reason, most)``, with the most seconds this wait
    can take, and ``over(outcome, seconds, tries)`` once each per wait. After
    :data:`TOLD_ONE_BY_ONE` of them only a long one is, and the short ones after
    those are told together by :meth:`close`:
    ``together(reason, outcome, seconds, tries, waits)``.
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
        self._given_back = 0.0
        self._waits = 0
        self._said = False  # whether the wait under way was told
        # The short waits not told one by one: how many, their seconds and tries,
        # what the last was for and how it ended.
        self._short: tuple[int, float, int, str, str] = (0, 0.0, 0, "", "")
        self._reason = ""
        self.tries = 0
        # Whether the whole limit is over, and not only the clock the call runs under.
        self.used_up = False

    @property
    def under_way(self) -> bool:
        return self._began is not None

    def _seconds(self) -> float:
        """How long the wait under way has lasted; its pauses at least, whatever the clock says."""
        return 0.0 if self._began is None else max(self._paused, self._now() - self._began)

    def gives_back(self, seconds: float) -> float:
        """Of ``seconds`` the connection was gone, those a clock beside the call gets back.

        All of them, the tries that failed included, until ``limit`` is reached.
        """
        given = max(0.0, min(seconds, self.limit - self._given_back))
        self._given_back += given
        return given

    def pause(self, reason: str) -> float | None:
        """The seconds to wait before the next try, or ``None`` once no more is waited.

        The first begins the wait.
        """
        left = self.limit - self._spent - self._seconds()
        pause = min(self._next * (1.0 + PAUSE_JITTER * random.random()), left)  # noqa: S311 — spacing
        ends = self._ends()
        room = math.inf if ends is None else ends - self._now()
        if pause >= room > FIRST_PAUSE_SECONDS:
            # The clock ends inside the next pause: a try is still made before it does.
            pause = room / 2
        self.used_up = pause <= 0
        if self.used_up or pause >= room:
            self.over(GIVEN_UP)
            return None
        if self._began is None:
            self._began, self._paused, self.tries = self._now(), 0.0, 0
            self._waits += 1
            self._said, self._reason = False, reason
        long = max(TOLD_WHEN_LONGER_SECONDS, TOLD_WHEN_LONGER_SHARE * self.limit)
        if not self._said and (self._waits <= TOLD_ONE_BY_ONE or self._seconds() + pause >= long):
            self._said = True
            most = min(left, room)
            self._tell("began", reason, most)
            logger.warning(
                "the connection is gone (%s); waiting up to %.0f s for it to come back.",
                reason,
                most,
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
        if not self._said:
            waits, waited, tries, _reason, _outcome = self._short
            self._short = (
                waits + 1,
                waited + seconds,
                tries + self.tries,
                self._reason,
                outcome,
            )
            return
        logger.warning(
            "the wait for the connection ended after %.0f s and %d tries: %s.",
            seconds,
            self.tries,
            outcome,
        )
        self._tell("over", outcome, seconds, self.tries)

    def close(self, outcome: str) -> None:
        """End the call: a wait still under way as ``outcome``, and the short ones told."""
        self.over(outcome)
        (waits, seconds, tries, reason, ended), self._short = self._short, (0, 0.0, 0, "", "")
        if waits:
            logger.warning(
                "%d more short waits for the connection took %.0f s and %d tries.",
                waits,
                seconds,
                tries,
            )
            self._tell("together", reason, ended, seconds, tries, waits)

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
