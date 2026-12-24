"""A stdio MCP server closed from another task than the one that opened it is gone.

A registry closes a toolkit in a task of its own on the loop that opened it.
The connection is closed by the task that owns it (``agents.connection_owner``)
whoever asks: the stdio transport closes the server's stdin, waits, and
terminates a server that does not exit, and nothing is left running. These open
a stub stdio server, close it from a different task, and look for its process;
a close that went right has nothing to say in the log.
"""

from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from mcp import StdioServerParameters

from malspark.agents import connection_owner, mcp_client
from malspark.agents.mcp_client import MCPLangChainToolkit
from tests.unit._process_table import running

SERVER = """
import os, sys, time
from pathlib import Path
Path(sys.argv[1]).write_text(str(os.getpid()))
from mcp.server.fastmcp import FastMCP
app = FastMCP("stub")

@app.tool()
def ping() -> str:
    return "pong"

app.run()
if len(sys.argv) > 2:
    # A server that does not exit when its stdin closes.
    time.sleep(60)
"""


def _running(pid: int) -> bool:
    return running(pid)


@pytest.mark.parametrize("stubborn", [False, True], ids=["exits_on_eof", "ignores_eof"])
def test_the_server_process_is_gone_after_a_close_from_another_task(
    tmp_path: Path, stubborn: bool
) -> None:
    script = tmp_path / "server.py"
    script.write_text(SERVER, encoding="utf-8")
    pidfile = tmp_path / "pid"
    args = [str(script), str(pidfile), *(["stubborn"] if stubborn else [])]
    toolkit = MCPLangChainToolkit(StdioServerParameters(command=sys.executable, args=args))
    log = MagicMock()

    async def _run() -> tuple[int, bool, list[str]]:
        await asyncio.create_task(toolkit.initialize())
        pid = int(pidfile.read_text())
        before = _running(pid)
        with (
            patch.object(mcp_client, "logger", log),
            patch.object(connection_owner, "logger", log),
        ):
            await asyncio.create_task(toolkit.cleanup())
        left = [
            t.get_coro().__qualname__
            for t in asyncio.all_tasks()
            if t is not asyncio.current_task()
        ]
        return pid, before, left

    pid, before, left = asyncio.run(_run())
    try:
        assert [tool.name for tool in toolkit.get_tools()] == ["ping"]
        assert before is True
        assert _running(pid) is False
        assert left == []
        log.info.assert_not_called()
        log.warning.assert_not_called()
    finally:
        if _running(pid):
            os.kill(pid, 9)
