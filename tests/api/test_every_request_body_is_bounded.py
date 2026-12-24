"""No request body is read past a bound, whoever sent it and however it is framed.

FastAPI reads a JSON body whole before it resolves the route's credential, so
the bound is held while the body arrives: a declared length over it is refused
unread, a chunked body or a length that lied is cut off at the first chunk past
it. The bound is ``request_body_max_bytes``, or the larger one a route declares;
an upload route keeps its own.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.routing import iter_route_contexts
from fastapi.testclient import TestClient

from app.middleware import upload_bound_middleware as bounds
from app.runtime_config import API_DEFAULTS, runtime_config
from app.services.mapping_preview import PREVIEW_MAX_BYTES

DEFAULT = 1024 * 1024
SETTINGS_BODY = 8 * 1024 * 1024
CHUNK = b"A" * (64 * 1024)


@pytest.fixture
def stored(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """The settings as the API reads them, without a database."""
    values: dict[str, Any] = {**API_DEFAULTS, "rate_limit_enabled": False}
    reads: list[str] = []

    async def _get(name: str) -> Any:
        reads.append(name)
        return values[name]

    monkeypatch.setattr(runtime_config, "get", _get)
    values["reads"] = reads
    return values


@pytest.fixture
def app(stored: dict[str, Any]) -> FastAPI:
    from app.main import create_app

    return create_app()


def _send(app: Any, method: str, path: str, chunks: int, *headers: tuple[bytes, bytes]) -> Any:
    """Send ``chunks`` chunks to ``path``; the status, the detail and how many were read."""
    taken = 0
    sent: list[dict[str, Any]] = []

    async def _receive() -> dict[str, Any]:
        nonlocal taken
        if taken >= chunks:
            return {"type": "http.disconnect"}
        taken += 1
        return {"type": "http.request", "body": CHUNK, "more_body": taken < chunks}

    async def _collect(message: dict[str, Any]) -> None:
        sent.append(message)

    typed = any(name == b"content-type" for name, _value in headers)
    kind = [] if typed else [(b"content-type", b"application/json")]
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "root_path": "",
        "query_string": b"",
        "headers": [(b"host", b"testserver"), *kind, *headers],
        "client": ("198.51.100.1", 1),
        "server": ("testserver", 80),
    }
    asyncio.run(app(scope, _receive, _collect))
    status = next(m["status"] for m in sent if m["type"] == "http.response.start")
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return status, json.loads(body)["detail"], taken


@pytest.mark.parametrize("path", ["/api/v1/auth/login", "/api/v1/auth/register", "/api/v1/jobs"])
def test_a_streamed_body_is_cut_off_before_the_caller_is_known(app: FastAPI, path: str) -> None:
    status, detail, read = _send(app, "POST", path, chunks=200)

    assert status == 413
    assert detail == f"Request body too large. Maximum: {DEFAULT} bytes (request_body_max_bytes)"
    assert read == DEFAULT // len(CHUNK) + 1


def test_a_declared_length_over_the_bound_is_refused_unread(app: FastAPI) -> None:
    length = (b"content-length", str(DEFAULT + 1).encode())
    status, _detail, read = _send(app, "POST", "/api/v1/auth/login", 200, length)
    assert (status, read) == (413, 0)


def test_a_length_that_understates_the_body_does_not_open_the_bound(app: FastAPI) -> None:
    status, _detail, read = _send(app, "POST", "/api/v1/auth/login", 200, (b"content-length", b"9"))
    assert status == 413
    assert read == DEFAULT // len(CHUNK) + 1


def test_a_body_within_the_bound_reaches_the_route(app: FastAPI) -> None:
    answer = TestClient(app).post("/api/v1/auth/login", json={"email": "x" * 1000})
    assert answer.status_code == 422


def test_the_operators_setting_is_the_bound(app: FastAPI, stored: dict[str, Any]) -> None:
    stored["request_body_max_bytes"] = 2 * len(CHUNK)
    status, detail, read = _send(app, "POST", "/api/v1/auth/login", 200)
    assert (status, read) == (413, 3)
    assert str(2 * len(CHUNK)) in detail


def test_a_request_without_a_body_reads_no_bound(app: FastAPI, stored: dict[str, Any]) -> None:
    """The liveness probe depends on nothing."""
    assert TestClient(app).get("/health").status_code == 200
    assert "request_body_max_bytes" not in stored["reads"]


def _routes_with_a_body(app: FastAPI) -> dict[str, Any]:
    return {
        f"{method} {route.path}": route
        for route in iter_route_contexts(app.routes)
        if getattr(route, "endpoint", None) is not None
        for method in sorted(getattr(route, "methods", None) or ())
        if method not in ("GET", "HEAD", "OPTIONS")
    }


LARGER = {
    "PATCH /api/v1/settings": SETTINGS_BODY,
    "POST /api/v1/settings/import": SETTINGS_BODY,
    "POST /api/v1/settings/lint-teams": SETTINGS_BODY,
    "POST /api/v1/settings/test/agent": SETTINGS_BODY,
    "POST /api/v1/settings/test/mcp": SETTINGS_BODY,
    "POST /api/v1/settings/test/{probe}": SETTINGS_BODY,
    "POST /api/v1/settings/sandbox-rest/preview": PREVIEW_MAX_BYTES,
}
UPLOADS = {
    "POST /api/v1/samples/upload",
    "POST /api/v1/samples/{sample_id}/sandbox-reports",
}


def test_every_route_is_held_to_the_default_or_to_the_bound_it_declares(
    app: FastAPI, stored: dict[str, Any]
) -> None:
    routes = _routes_with_a_body(app)
    assert set(LARGER) | UPLOADS <= set(routes)
    uploads = {name for name, r in routes.items() if hasattr(r.endpoint, bounds.UPLOAD_BOUND_ATTR)}
    assert uploads == UPLOADS
    held = {
        name: asyncio.run(bounds._body_bound(route.endpoint))
        for name, route in routes.items()
        if name not in UPLOADS
    }
    assert held == {name: LARGER.get(name, DEFAULT) for name in held}
    # A raised setting raises the routes that declare a smaller bound with it.
    stored["request_body_max_bytes"] = 32 * 1024 * 1024
    raised = asyncio.run(bounds._body_bound(routes["PATCH /api/v1/settings"].endpoint))
    assert raised == 32 * 1024 * 1024


def test_a_settings_import_takes_more_than_the_default(app: FastAPI) -> None:
    within = SETTINGS_BODY // len(CHUNK)
    status, _detail, read = _send(app, "POST", "/api/v1/settings/import", within)
    assert read == within and status != 413
    status, detail, read = _send(app, "POST", "/api/v1/settings/import", 4 * within)
    assert (status, read) == (413, within + 1)
    assert str(SETTINGS_BODY) in detail


def test_an_upload_to_the_assembled_app_is_held_to_its_own_bound(
    app: FastAPI, stored: dict[str, Any]
) -> None:
    """The upload routes are reached through included routers, as the server reaches them."""
    stored["upload_max_bytes"] = 2 * DEFAULT
    form = (b"content-type", b"multipart/form-data; boundary=x")
    length = (b"content-length", str(4 * DEFAULT).encode())
    status, detail, read = _send(app, "POST", "/api/v1/samples/upload", 64, form, length)
    assert (status, detail, read) == (413, "File too large. Maximum: 2 MB", 0)


@pytest.mark.asyncio
async def test_a_report_bound_that_cannot_be_read_is_the_shipped_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.api.v1 import sandbox_reports
    from malspark.core.config import SandboxConfig

    async def _down(_db: Any) -> int:
        raise ConnectionError("refused")

    monkeypatch.setattr(sandbox_reports, "_max_report_bytes", _down)
    shipped = SandboxConfig().upload.max_report_bytes
    assert await sandbox_reports._report_upload_max_bytes() == shipped
