"""The one task that opens a connection to a tool server, keeps it and closes it.

The client library's transports and its session hold cancel scopes that belong
to the task that entered them: a scope that ends cancels that task, and only
that task may leave it. A connection opened in a caller's own task therefore
ties the two together. The server's end would cancel the caller, and a close
asked from anywhere else would leave the scope open.

So each connection has a task of its own, which enters its contexts, waits for
the word to close and leaves them again. Everybody else only talks to it:
:meth:`ConnectionOwner.open` and :meth:`ConnectionOwner.close` may be called
from any task, and a connection that ends by itself ends its owner alone.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from contextlib import AsyncExitStack
from typing import Any

from malspark.core.logger import logger

# The owners at work. A loop holds its tasks weakly, and a connection its
# holder let go of without closing it must still be closed when the loop ends.
_OWNERS: set[asyncio.Task[None]] = set()


class ConnectionOwner:
    """One connection and the task that owns it, from its opening to its close."""

    def __init__(self, connect: Callable[[AsyncExitStack], Awaitable[Any]], name: str) -> None:
        # Enters the connection's contexts on the stack it is given and
        # returns what its opener asked for.
        self._connect = connect
        self._name = name
        self._task: asyncio.Task[None] | None = None
        self._closing = asyncio.Event()
        # ``(value, None)`` once connected; ``(None, failure)`` once a
        # connection that did not open has left nothing behind.
        self._outcome: asyncio.Future[tuple[Any, BaseException | None]] | None = None
        # Whether the connection is over, closed or ended by the other side.
        self.ended = False

    async def open(self) -> Any:
        """Open the connection and return what ``connect`` returned, or raise what it raised.

        A transport that dies while it connects cancels its owner, and that
        cancellation is what is raised here, as any other failure is. A caller
        cancelled while it waits takes the connection with it: nothing of it is
        left when the cancellation goes on.
        """
        self._outcome = asyncio.get_running_loop().create_future()
        self._task = asyncio.create_task(self._own(), name=f"mcp-connection-{self._name}")
        _OWNERS.add(self._task)
        self._task.add_done_callback(_OWNERS.discard)
        # An owner cancelled before its first step settles nothing itself.
        self._task.add_done_callback(lambda _t: self._settle(None, asyncio.CancelledError()))
        try:
            value, failure = await asyncio.shield(self._outcome)
        except asyncio.CancelledError:
            # One already unwinding is left to it, as in ``close``.
            if not self.ended:
                self._task.cancel()
            await asyncio.wait({self._task})
            raise
        if failure is not None:
            if self._closing.is_set() and isinstance(failure, asyncio.CancelledError):
                raise ConnectionError("the connection was closed while it was opened")
            raise failure
        return value

    async def _own(self) -> None:
        stack = AsyncExitStack()
        failure: BaseException | None = None
        try:
            value = await self._connect(stack)
            self._settle(value, None)
            await self._closing.wait()
        except BaseException as exc:  # noqa: BLE001 — handed to the opener, or the connection's end
            failure = exc
        self.ended = True
        try:
            await stack.aclose()
        except BaseException as exc:  # noqa: BLE001 — a close must not propagate
            logger.warning("MCP cleanup failed (%s, non-fatal): %s", type(exc).__name__, exc or "—")
        finally:
            self._settle(None, failure)

    def _settle(self, value: Any, failure: BaseException | None) -> None:
        if self._outcome is not None and not self._outcome.done():
            self._outcome.set_result((value, failure))

    async def close(self) -> None:
        """Have the owner close the connection and wait until it has. Safe to repeat.

        A caller that stops waiting leaves the owner to finish: a close cut
        short in the middle would leave a server's process running. Asked from
        another loop it is carried out on the owner's; a loop that has ended
        ended its owner with it.
        """
        task = self._task
        if task is None or task.done():
            return
        loop = task.get_loop()
        if loop is not asyncio.get_running_loop():
            if loop.is_running():
                await asyncio.wrap_future(asyncio.run_coroutine_threadsafe(self.close(), loop))
            return
        self._closing.set()
        # Cancelled only while it still connects: a cancel that lands in the
        # unwinding cuts the end of the server's process short.
        if not self.ended and self._outcome is not None and not self._outcome.done():
            task.cancel()
        await asyncio.wait({task})
