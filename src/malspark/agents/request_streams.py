"""The requests of one streamable-HTTP connection, each of which can be ended by its id.

Over streamable HTTP every request travels in a POST of its own and its answer
comes back on that POST's response. The client library keeps the response open
when its caller stops waiting, and a server that keeps no session between
POSTs has nothing to match a cancel notice to: the notice arrives in another
POST. What such a server does notice is that the request's own connection
closed, and it cancels the request's work then, which is what ends the program
the tool started (``services/cli-sidecar``). A server that gave the connection
a session is told by the notice, and its requests are left as they are.

:class:`EndableRequests` makes the HTTP client the library sends with, and
:meth:`EndableRequests.end` closes one request's connection. The request ends
the way a connection that broke does, inside the library's own reading task,
so the session and every other request on it go on.

What a server notices: a request ended here, a client that closed, and a
client process that was killed (its sockets close with it). What it cannot
notice is a machine or a network path that disappears without closing the
connection; there only the server's own limit (``TOOL_TIMEOUT_SECONDS``) ends
the program.
"""

from __future__ import annotations

import functools
import json
from collections.abc import AsyncIterator, Callable
from typing import Any

import anyio
import httpx

_ENDED = "the caller stopped waiting for this request"


class _Request:
    """One POST that carries a request: whether it was ended, and what it is waiting in."""

    def __init__(self) -> None:
        self.ended = False
        self._waiting: anyio.CancelScope | None = None

    def end(self) -> None:
        self.ended = True
        if self._waiting is not None:
            self._waiting.cancel()

    def waiting(self) -> anyio.CancelScope:
        """The scope of the next wait on the network; already cancelled for an ended request."""
        self._waiting = anyio.CancelScope()
        if self.ended:
            self._waiting.cancel()
        return self._waiting


class _EndableStream(httpx.AsyncByteStream):
    """A response's bytes as they arrive, until the request is ended."""

    def __init__(self, inner: Any, request: _Request, closed: Callable[[], None]) -> None:
        self._inner = inner
        self._request = request
        self._closed = closed

    async def __aiter__(self) -> AsyncIterator[bytes]:
        chunks = aiter(self._inner)
        while True:
            chunk = b""
            with self._request.waiting():
                try:
                    chunk = await anext(chunks)
                except StopAsyncIteration:
                    return
            if self._request.ended:
                # Read as a broken connection: the library's reader closes the
                # response, and with it the connection.
                raise httpx.ReadError(_ENDED)
            yield chunk

    async def aclose(self) -> None:
        self._closed()
        await self._inner.aclose()


def _request_id(request: httpx.Request) -> Any:
    """The JSON-RPC id of the request a POST carries; ``None`` for anything else it sends."""
    if request.method != "POST":
        return None
    try:
        message = json.loads(request.content)
    except (ValueError, RecursionError, httpx.RequestNotRead):
        return None
    if not isinstance(message, dict) or "method" not in message:
        return None
    found = message.get("id")
    return found if isinstance(found, (int, str)) else None


class _Client(httpx.AsyncClient):
    """The HTTP client of one connection, which notes the request each POST carries."""

    def __init__(self, requests: EndableRequests, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._requests = requests

    async def send(self, request: httpx.Request, **kwargs: Any) -> httpx.Response:
        request_id = _request_id(request)
        if request_id is None:
            return await super().send(request, **kwargs)
        held = self._requests.begin(request_id)
        response: httpx.Response | None = None
        with held.waiting():
            response = await super().send(request, **kwargs)
        if response is None:
            # Ended before the server answered: its connection is closed. An
            # error here would end the library's whole connection, so the
            # request is answered as one that gives no answer.
            return httpx.Response(202, request=request)
        if isinstance(response.stream, httpx.AsyncByteStream):
            response.stream = _EndableStream(
                response.stream, held, functools.partial(self._requests.closed, request_id)
            )
        return response


class EndableRequests:
    """The requests of one connection by their JSON-RPC ids."""

    def __init__(self) -> None:
        self._sent: dict[Any, _Request] = {}
        # The library's own word for the session the server keeps, once it has
        # connected: its id, or ``None`` for a server that keeps none.
        self.session_id: Callable[[], str | None] = lambda: None

    def begin(self, request_id: Any) -> _Request:
        """The request ``request_id``, sent now; one already ended is ended from its start."""
        held = self._sent.get(request_id)
        if held is None:
            held = self._sent[request_id] = _Request()
        return held

    def end(self, request_id: Any) -> None:
        """Close the connection of the request ``request_id``. Never raises, safe to repeat.

        Only where the server keeps no session. One that keeps one is told by
        the cancel notice, and the library would ask it for the rest of a
        stream that broke, on a request nobody waits for.
        """
        if self.session_id() is None:
            self.begin(request_id).end()

    def closed(self, request_id: Any) -> None:
        """Let go of a request whose response is closed; one that was ended stays ended."""
        held = self._sent.get(request_id)
        if held is not None and not held.ended:
            del self._sent[request_id]

    def client(
        self,
        headers: dict[str, str] | None = None,
        timeout: httpx.Timeout | None = None,
        auth: httpx.Auth | None = None,
    ) -> httpx.AsyncClient:
        """The client the library sends this connection's requests with.

        The library's own client in everything but the note of each request;
        the library names the time limits of every connection it opens.
        """
        given: dict[str, Any] = {}
        if timeout is not None:
            given["timeout"] = timeout
        if headers is not None:
            given["headers"] = headers
        if auth is not None:
            given["auth"] = auth
        return _Client(self, **given)
