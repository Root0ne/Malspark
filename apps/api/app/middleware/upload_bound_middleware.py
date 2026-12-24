"""Every request body's size bound, held while the body is read.

FastAPI reads a whole JSON body into memory before it resolves a route's
dependencies, the credential among them, so a body nobody bounds is memory any
anonymous caller chooses. Every request's body is therefore held here to a
bound: the operator's ``request_body_max_bytes``, or the larger one a route
declares with :func:`body_bound` (the settings routes, which carry whole
settings documents).

An upload is held to its own bound. A route that takes an ``UploadFile`` gets
the file only after Starlette has parsed the whole multipart body, and that
parse spools the file to disk. A cap checked inside the route therefore comes
after the disk has already taken whatever the client chose to send. This
middleware holds the route's own bound at the door: a ``Content-Length`` above
it is refused before the body is read, and a body that keeps coming past it
(chunked, or a length that lied) is cut off at the first chunk over it. Either
way the answer is the 413 the route itself gives.

That bound is the route's, never one of this module's: a route declares the
reader of its operator setting with :func:`upload_bound`. A body on such a
route that is not multipart is refused with 415 unread: an upload route takes
one file, and a urlencoded form would otherwise be parsed whole into memory.
A request that brings no body has nothing to refuse and goes on to the route,
whose credential check answers it.
The middleware sits inside logging, the rate limiter and CORS, so its refusals
carry their headers and the bound's settings read comes after the limiter;
none of those layers reads a body. The body may run a little past
the file's bound by the multipart framing around it (boundaries and part
headers), so the cut-off allows ``MULTIPART_FRAMING_BYTES`` over it; the route
still holds the file itself to the exact bound.
"""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from typing import Any

from fastapi import routing as fastapi_routing
from starlette.routing import Match
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.logging_config import get_logger

logger = get_logger("middleware.upload_bound")

# The attribute a route's endpoint carries its bound reader under.
UPLOAD_BOUND_ATTR = "__malspark_upload_bound__"

# The attribute a route's endpoint carries a larger bound on its body under.
BODY_BOUND_ATTR = "__malspark_body_bound__"
# The operator setting that bounds every other body.
BODY_BOUND_SETTING = "request_body_max_bytes"

# What a multipart body carries around its one file: the boundary lines and the
# part's headers (a 255-character filename among them). Slack over the route's
# bound, not a bound of its own.
MULTIPART_FRAMING_BYTES = 64 * 1024

BoundReader = Callable[[], Awaitable[int]]


def upload_bound(reader: BoundReader) -> Callable[[Any], Any]:
    """Declare the bound reader of an upload route's endpoint (``reader() -> bytes``)."""

    def mark(endpoint: Any) -> Any:
        setattr(endpoint, UPLOAD_BOUND_ATTR, reader)
        return endpoint

    return mark


def body_bound(reader: BoundReader) -> Callable[[Any], Any]:
    """Declare the reader of a route's own bound on a body that is not an upload.

    The larger of it and ``request_body_max_bytes`` holds, so an operator who
    raises the setting raises every route's.
    """

    def mark(endpoint: Any) -> Any:
        setattr(endpoint, BODY_BOUND_ATTR, reader)
        return endpoint

    return mark


def body_too_large_detail(bound: int) -> str:
    """The 413's sentence for a body that is not an upload: the bound, and what sets it."""
    return f"Request body too large. Maximum: {bound} bytes ({BODY_BOUND_SETTING})"


def too_large_detail(bound: int, what: str = "File") -> str:
    """The 413's sentence, the one the upload routes use."""
    return f"{what} too large. Maximum: {bound // (1024 * 1024)} MB"


class _BodyTooLarge(Exception):
    """The body passed the route's bound; raised out of ``receive``."""


def _is_multipart(scope: Scope) -> bool:
    for name, value in scope.get("headers") or ():
        if name == b"content-type":
            return bytes(value).split(b";", 1)[0].strip().lower() == b"multipart/form-data"
    return False


def _content_length(scope: Scope) -> int | None:
    for name, value in scope.get("headers") or ():
        if name == b"content-length":
            try:
                return int(value)
            except ValueError:
                return None
    return None


def _brings_a_body(scope: Scope) -> bool:
    """Whether the request's headers announce a body: a length that is not zero, or a coding."""
    return any(
        name == b"transfer-encoding" or (name == b"content-length" and bytes(value).strip() != b"0")
        for name, value in scope.get("headers") or ()
    )


# The routes of the routers an app includes are held behind the include, not in
# the app's own list; a FastAPI that lists them flat has no reader for it.
_every_route = getattr(fastapi_routing, "iter_route_contexts", iter)


def _endpoint(scope: Scope) -> Any | None:
    """The endpoint this request reaches, if any."""
    app = scope.get("app")
    router = getattr(app, "router", None)
    for route in _every_route(getattr(router, "routes", ())):
        try:
            match, _ = route.matches(scope)
        except Exception:  # noqa: BLE001 — a route that cannot match is not this one
            continue
        if match == Match.FULL:
            return getattr(route, "endpoint", None)
    return None


async def _body_bound(endpoint: Any | None) -> int:
    """The bound on a body that is not an upload, never none.

    ``runtime_config`` answers the shipped default when the settings cannot be read.
    """
    from app.runtime_config import runtime_config

    bound = int(await runtime_config.get(BODY_BOUND_SETTING))
    reader: BoundReader | None = getattr(endpoint, BODY_BOUND_ATTR, None)
    return bound if reader is None else max(bound, int(await reader()))


async def _refuse_shape(send: Send) -> None:
    await _answer(send, 415, "An upload is sent as multipart/form-data.")


async def _answer(send: Send, status: int, detail: str) -> None:
    body = json.dumps({"detail": detail}).encode()
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode()),
                (b"connection", b"close"),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


class UploadBoundMiddleware:
    """Hold every request's body to its bound while it is read (pure ASGI)."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        endpoint = _endpoint(scope)
        reader: BoundReader | None = getattr(endpoint, UPLOAD_BOUND_ATTR, None)
        if reader is None:
            await self._bounded_body(scope, receive, send, endpoint)
            return
        if not _is_multipart(scope):
            # An upload route takes one multipart file. Any other body (a
            # urlencoded form is parsed whole into memory, before the route's
            # dependencies run) is refused unread, so no body passes the bound
            # by arriving in another shape. One that announces none goes on, and
            # what it sends all the same is held to the bound of any other body.
            if _brings_a_body(scope):
                await _refuse_shape(send)
            else:
                await self._bounded_body(scope, receive, send, endpoint)
            return
        try:
            bound = int(await reader())
        except Exception as exc:  # noqa: BLE001 — a bound that cannot be read is not no bound
            logger.warning(
                "Upload bound could not be read (%s); the body is held to %s.",
                type(exc).__name__,
                BODY_BOUND_SETTING,
            )
            await self._bounded_body(scope, receive, send, endpoint)
            return
        declared = _content_length(scope)
        allowed = bound + MULTIPART_FRAMING_BYTES
        if declared is not None and declared > allowed:
            await _answer(send, 413, too_large_detail(bound))
            return

        async def _known() -> tuple[int, str]:
            return allowed, too_large_detail(bound)

        await self._counted(scope, receive, send, _known)

    async def _bounded_body(
        self, scope: Scope, receive: Receive, send: Send, endpoint: Any | None
    ) -> None:
        """Run the app with the body held to the request's own bound.

        The bound is read when there is a body to hold to it: at the door for a
        declared length, else at the first bytes. A request without a body, the
        liveness probe among them, reads no setting here.
        """

        async def _limit() -> tuple[int, str]:
            bound = await _body_bound(endpoint)
            return bound, body_too_large_detail(bound)

        declared = _content_length(scope)
        if declared:
            allowed, detail = await _limit()
            if declared > allowed:
                await _answer(send, 413, detail)
                return
        await self._counted(scope, receive, send, _limit)

    async def _counted(
        self,
        scope: Scope,
        receive: Receive,
        send: Send,
        limit: Callable[[], Awaitable[tuple[int, str]]],
    ) -> None:
        """Run the app, cutting the body off at the first chunk past ``limit``'s bound.

        ``limit`` answers the bytes allowed and the 413's sentence.
        """
        received = 0
        held: tuple[int, str] | None = None
        exceeded: str | None = None
        answered = False

        async def bounded_receive() -> Message:
            nonlocal received, held, exceeded
            message = await receive()
            if message["type"] == "http.request" and message.get("body"):
                received += len(message["body"])
                if held is None:
                    held = await limit()
                if received > held[0]:
                    exceeded = held[1]
                    raise _BodyTooLarge
            return message

        async def guarded_send(message: Message) -> None:
            nonlocal answered
            if exceeded is not None:
                # Whatever the app answers to a body cut off mid-parse (a 400
                # for a form it could not read), the reason is the bound.
                if not answered:
                    answered = True
                    await _answer(send, 413, exceeded)
                return
            await send(message)

        try:
            await self.app(scope, bounded_receive, guarded_send)
        except Exception:
            if exceeded is None:
                raise
        if exceeded is not None and not answered:
            await _answer(send, 413, exceeded)
