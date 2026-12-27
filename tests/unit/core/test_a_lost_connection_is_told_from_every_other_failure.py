"""What is a lost connection, and what a wait for one is.

Waiting mends a line that is down. It does not mend a server that answered, one
that is silent, a certificate that was refused, or a server of one's own that is
not running, and none of these is waited for.
"""

from __future__ import annotations

import errno
import socket
import ssl
from typing import Any

import httpx
import openai
import pytest

from malspark.core.lost_connection import (
    BACK,
    GIVEN_UP,
    LONGEST_PAUSE_SECONDS,
    PAUSE_JITTER,
    STOPPED,
    ConnectionWait,
    connection_made,
    lost_connection,
)

HOSTED = "https://models.example.com/v1"
LOOPBACK = "http://127.0.0.1:8080/v1"
PRIVATE = "http://192.168.1.20:11434/api/chat"
SERVICE = "http://ollama:11434/api/chat"


def _behind(cause: BaseException | None, url: str, kind: type = httpx.ConnectError) -> Exception:
    """``cause`` as an SDK hands it on: its own error, from the transport's, from the system's."""
    request = httpx.Request("POST", url)
    carried = kind("failed", request=request)
    carried.__cause__ = cause
    outer = openai.APIConnectionError(request=request)
    outer.__cause__ = carried
    return outer


UNRESOLVED = socket.gaierror(socket.EAI_NONAME, "Name or service not known")
NO_ROUTE = OSError(errno.ENETUNREACH, "Network is unreachable")
REFUSED = ConnectionRefusedError(errno.ECONNREFUSED, "Connection refused")
RESET = ConnectionResetError(errno.ECONNRESET, "Connection reset by peer")
TIMED_OUT = TimeoutError(errno.ETIMEDOUT, "Connection timed out")


@pytest.mark.parametrize(
    ("exc", "words"),
    [
        (_behind(UNRESOLVED, HOSTED), "not resolved"),
        (_behind(NO_ROUTE, HOSTED), "no route"),
        (_behind(REFUSED, HOSTED), "refused"),
        (_behind(RESET, HOSTED, httpx.ReadError), "reset"),
        (_behind(TIMED_OUT, HOSTED), "not made in time"),
        (_behind(None, HOSTED, httpx.ConnectTimeout), "not made in time"),
        (_behind(TIMED_OUT, HOSTED, httpx.ReadError), "acknowledged"),
        # A blocking client words the system's own limit as a read timeout.
        (_behind(TIMED_OUT, HOSTED, httpx.ReadTimeout), "acknowledged"),
        (_behind(ExceptionGroup("several", [REFUSED, NO_ROUTE]), HOSTED), "no route"),
        (_behind(NO_ROUTE, PRIVATE), "no route"),
        (_behind(TIMED_OUT, PRIVATE), "not made in time"),
    ],
)
def test_a_failure_of_the_connection_is_named(exc: Exception, words: str) -> None:
    assert words in (lost_connection(exc) or "")


def _status(code: int) -> Exception:
    response = httpx.Response(code, request=httpx.Request("POST", HOSTED))
    return openai.APIStatusError("no", response=response, body=None)


@pytest.mark.parametrize(
    "exc",
    [
        _status(503),
        _status(401),
        TimeoutError("the call's own limit"),
        _behind(TimeoutError("timed out"), HOSTED, httpx.ReadTimeout),
        _behind(None, HOSTED, httpx.RemoteProtocolError),
        _behind(ssl.SSLCertVerificationError("self-signed certificate"), HOSTED),
        _behind(RuntimeError("bound to a different event loop"), HOSTED, httpx.PoolTimeout),
        openai.APIConnectionError(request=httpx.Request("POST", HOSTED)),
        ValueError("an answer that does not parse"),
    ],
)
def test_no_other_failure_is_one(exc: Exception) -> None:
    assert lost_connection(exc) is None


@pytest.mark.parametrize(
    ("exc", "made"),
    [
        (_behind(RESET, HOSTED, httpx.ReadError), True),
        (_behind(None, HOSTED, httpx.WriteError), True),
        (_behind(TIMED_OUT, HOSTED, httpx.ReadTimeout), True),
        (_behind(None, HOSTED, httpx.ReadTimeout), True),
        (_behind(None, HOSTED, httpx.RemoteProtocolError), True),
        (RESET, True),
        (_behind(RESET, HOSTED), False),
        (_behind(REFUSED, HOSTED), False),
        (_behind(UNRESOLVED, HOSTED), False),
        (_behind(NO_ROUTE, HOSTED), False),
        (_behind(None, HOSTED, httpx.ConnectTimeout), False),
        (_behind(None, HOSTED, httpx.PoolTimeout), False),
        (_behind(None, HOSTED, httpx.ProxyError), False),
        (REFUSED, False),
        (_status(503), False),
        (ValueError("an answer that does not parse"), False),
    ],
)
def test_a_connection_that_broke_is_told_from_one_never_made(exc: Exception, made: bool) -> None:
    assert connection_made(exc) is made


@pytest.mark.parametrize("cause", [REFUSED, RESET, TIMED_OUT, NO_ROUTE])
@pytest.mark.parametrize("url", [LOOPBACK, "http://localhost:11434", "http://[::1]:11434"])
def test_a_server_on_this_machine_has_no_line_to_lose(cause: Exception, url: str) -> None:
    assert lost_connection(_behind(cause, url)) is None


@pytest.mark.parametrize("url", [PRIVATE, SERVICE, "http://host.docker.internal:11434"])
@pytest.mark.parametrize("cause", [REFUSED, UNRESOLVED])
def test_a_server_of_the_network_that_is_not_running_is_not_waited_for(
    cause: Exception, url: str
) -> None:
    assert lost_connection(_behind(cause, url)) is None


def test_a_cause_the_client_hid_is_read_and_an_error_of_its_own_is_not() -> None:
    def _raised(hide: bool) -> Exception:
        try:
            try:
                raise _behind(REFUSED, HOSTED)
            except openai.APIConnectionError:
                if hide:
                    raise ConnectionError("Failed to connect") from None
                raise ValueError("while it was handled")  # noqa: B904 — the context is the point
        except (ConnectionError, ValueError) as exc:
            return exc

    assert lost_connection(_raised(True))
    assert lost_connection(_raised(False)) is None


# --------------------------------------------------------------------------
# The wait
# --------------------------------------------------------------------------


class _Told:
    def __init__(self) -> None:
        self.lines: list[tuple[Any, ...]] = []

    def began(self, reason: str, limit: float) -> None:
        self.lines.append(("began", reason, limit))

    def over(self, outcome: str, seconds: float, tries: int) -> None:
        self.lines.append(("over", outcome, round(seconds), tries))


class _Clock:
    now = 100.0

    def __call__(self) -> float:
        return self.now


def _run(wait: ConnectionWait, clock: _Clock, most: int = 1000) -> list[float]:
    pauses: list[float] = []
    while len(pauses) < most and (pause := wait.pause("no route")) is not None:
        pauses.append(pause)
        clock.now += pause
    return pauses


def test_the_pauses_grow_to_a_minute_and_add_up_to_the_limit() -> None:
    clock, told = _Clock(), _Told()
    pauses = _run(ConnectionWait(1800, told=told, now=clock), clock)
    assert sum(pauses) == pytest.approx(1800)
    assert pauses[0] < pauses[2] < pauses[5]
    assert max(pauses) <= LONGEST_PAUSE_SECONDS * (1 + PAUSE_JITTER)
    assert told.lines == [
        ("began", "no route", 1800.0),
        ("over", GIVEN_UP, 1800, len(pauses)),
    ]


def test_a_clock_that_stands_still_ends_it_too() -> None:
    wait = ConnectionWait(60, now=lambda: 0.0)
    assert sum(_run(wait, _Clock())) == pytest.approx(60)


def test_a_try_that_would_begin_after_the_loop_s_end_is_not_waited_for() -> None:
    clock, told = _Clock(), _Told()
    pauses = _run(ConnectionWait(1800, told=told, ends=lambda: 130.0, now=clock), clock)
    assert pauses and 100.0 + sum(pauses) < 130.0
    assert told.lines[-1][:2] == ("over", GIVEN_UP)
    untold = _Told()
    assert ConnectionWait(1800, told=untold, ends=lambda: 101.0, now=clock).pause("x") is None
    assert untold.lines == []


def test_the_limit_is_one_for_the_whole_call() -> None:
    clock, told = _Clock(), _Told()
    wait = ConnectionWait(100, told=told, now=clock)
    first = _run(wait, clock, most=3)
    wait.over(BACK)
    wait.over(BACK)
    second = _run(wait, clock)
    assert sum(first) + sum(second) == pytest.approx(100)
    assert [line[:2] for line in told.lines if line[0] == "over"] == [
        ("over", BACK),
        ("over", GIVEN_UP),
    ]


def test_no_limit_is_no_wait_and_a_listener_that_fails_ends_nothing() -> None:
    assert ConnectionWait(0).pause("x") is None

    class _Broken:
        def began(self, *_said: Any) -> None:
            raise RuntimeError("the feed is gone")

        over = began

    wait = ConnectionWait(100, told=_Broken())
    assert wait.pause("x")
    wait.over(STOPPED)
