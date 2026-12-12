"""A sidecar bound beyond loopback answers the name the worker reaches it by.

FastMCP's default (loopback) host turns on the SDK's DNS rebinding guard with
only loopback names allowed, which refused ``http://analysis-mcp:8098/mcp``
with 421. Beyond loopback the bearer token is required, so the Host check is
off there; on loopback it stays as the SDK sets it.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP
from starlette.testclient import TestClient

SIDECAR = Path(__file__).resolve().parents[3] / "services" / "cli-sidecar" / "cli_sidecar.py"


def _load() -> Any:
    spec = importlib.util.spec_from_file_location("cli_sidecar", SIDECAR)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["cli_sidecar"] = module
    spec.loader.exec_module(module)
    return module


sidecar = _load()

_INIT = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "test", "version": "0"},
    },
}
_HEADERS = {"Accept": "application/json, text/event-stream", "Host": "analysis-mcp:8098"}


def _status(bind: str) -> int:
    mcp = FastMCP("HostCheck", stateless_http=True)
    sidecar.open_host_check(mcp, bind)
    with TestClient(mcp.streamable_http_app()) as client:
        return client.post("/mcp", json=_INIT, headers=_HEADERS).status_code


def test_beyond_loopback_the_service_name_is_answered() -> None:
    assert _status("0.0.0.0") == 200


def test_on_loopback_the_sdk_guard_stays() -> None:
    assert _status("127.0.0.1") == 421
