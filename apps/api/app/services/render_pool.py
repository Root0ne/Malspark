"""Where the API renders a report: off the event loop, a bounded number at a time.

Rendering is CPU work that grows with the report, seconds of it for one with
thousands of network values, and on the event loop every other request waits for
it. It runs here in threads of its own, ``RENDER_SLOTS`` of them, rather than in
the loop's shared pool, which object-store and settings work use too: exports
asked for at once queue behind each other and never take those threads.

A request past the slots waits its turn, in the order asked, however many wait. It
holds the stored document it asked for and nothing else: no thread, no database
connection (``ReportService._render`` gives it back first) and no model of the
report, which is built in the slot. A request that is cancelled, or whose client
leaves, while it waits is never rendered. A render that has begun cannot be
stopped, no thread can: its slot is free as soon as it returns, never before, so no
more than ``RENDER_SLOTS`` ever run.
"""

from __future__ import annotations

import asyncio
import contextvars
from collections.abc import Awaitable, Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from fastapi import HTTPException

RENDER_SLOTS = 2

_POOL = ThreadPoolExecutor(max_workers=RENDER_SLOTS, thread_name_prefix="report-render")


class ClientLeft(HTTPException):
    """The client closed its connection before its render was done; nobody reads the answer."""

    def __init__(self) -> None:
        super().__init__(status_code=499, detail="The client closed the request.")


async def run_render[T](
    render: Callable[[], T], client_left: Callable[[], Awaitable[object]] | None = None
) -> T:
    """``render()`` in a render slot, under a copy of the caller's context.

    ``client_left`` returns once the client has gone. The render is then given up,
    and :class:`ClientLeft` raised: it never starts if it was still waiting.
    """
    context = contextvars.copy_context()
    # Handed over through ``held``: the pool keeps an entry given up until its turn
    # comes, and what it would have rendered is let go of at once.
    held: list[Callable[[], T]] = [lambda: context.run(render)]
    work = asyncio.get_running_loop().run_in_executor(_POOL, lambda: held.pop()())
    leaving = asyncio.ensure_future(client_left()) if client_left is not None else None
    try:
        if leaving is not None:
            either: set[asyncio.Future[Any]] = {work, leaving}
            await asyncio.wait(either, return_when=asyncio.FIRST_COMPLETED)
            # A watch that failed says nothing about the client.
            if not work.done() and not leaving.cancelled() and leaving.exception() is None:
                raise ClientLeft
        return await work
    finally:
        # Takes a render that has not started out of the queue; one that has goes on.
        work.cancel()
        held.clear()
        if leaving is not None:
            leaving.cancel()
