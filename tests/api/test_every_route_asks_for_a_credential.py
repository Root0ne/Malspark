"""Every route of the app asks who is calling, but the ones named here.

The app is the one ``create_app()`` builds, with its own dependencies: each
route it serves is called with no credential and must refuse with 401 (a
WebSocket closes with 4401) before it reads anything else of the request. A
route that is meant to be public is added to :data:`PUBLIC` by hand.
"""

from __future__ import annotations

import re
import uuid
from typing import Any

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.config import settings
from app.main import create_app
from tests.app_database import WEBSOCKET, point_the_app_at, served_routes, sqlite_factory

PUBLIC = {
    # Liveness and readiness, for a probe that holds no credential.
    ("GET", "/health"),
    ("GET", "/healthz"),
    # What makes, renews and ends a session.
    ("POST", "/api/v1/auth/register"),
    ("POST", "/api/v1/auth/login"),
    ("POST", "/api/v1/auth/refresh"),
    ("POST", "/api/v1/auth/logout"),
    # Says less to a caller it does not know (``optional_current_user``).
    ("GET", "/api/v1/system/status"),
}

# The API's own documentation, served under ``debug`` alone.
DEBUG_ONLY = {
    ("GET", "/docs"),
    ("GET", "/docs/oauth2-redirect"),
    ("GET", "/redoc"),
    ("GET", "/openapi.json"),
}


def _app(monkeypatch: pytest.MonkeyPatch, *, debug: bool) -> Any:
    point_the_app_at(monkeypatch, sqlite_factory())
    monkeypatch.setattr(settings, "debug", debug)
    return create_app()


@pytest.mark.parametrize("debug", [False, True])
def test_every_route_but_the_public_ones_refuses_a_caller_without_a_credential(
    monkeypatch: pytest.MonkeyPatch, debug: bool
) -> None:
    app = _app(monkeypatch, debug=debug)
    client = TestClient(app)
    guarded = served_routes(app) - PUBLIC - DEBUG_ONLY
    assert len(guarded) > 50, "the walk no longer reads the app's routes"

    answered: dict[tuple[str, str], Any] = {}
    for method, path in sorted(guarded):
        url = re.sub(r"\{[^}]+\}", str(uuid.uuid4()), path)
        if method != WEBSOCKET:
            answered[method, path] = client.request(method, url).status_code
            continue
        with pytest.raises(WebSocketDisconnect) as closed, client.websocket_connect(url) as ws:
            ws.receive_text()
        answered[method, path] = {4401: 401}.get(closed.value.code, closed.value.code)
    assert {route: said for route, said in answered.items() if said != 401} == {}


@pytest.mark.parametrize("path", ["/samples/upload", "/samples/{id}/sandbox-reports"])
def test_an_upload_route_refuses_a_body_it_will_not_read_before_it_asks(
    monkeypatch: pytest.MonkeyPatch, path: str
) -> None:
    client = TestClient(_app(monkeypatch, debug=False))
    url = "/api/v1" + path.replace("{id}", str(uuid.uuid4()))
    assert client.post(url, data={"file": "A" * 64}).status_code == 415
    assert client.post(url).status_code == 401
    assert client.post(url, files={"file": ("a.bin", b"A" * 64)}).status_code == 401


def test_the_documentation_is_served_under_debug_alone(monkeypatch: pytest.MonkeyPatch) -> None:
    assert not served_routes(_app(monkeypatch, debug=False)) & DEBUG_ONLY


def test_each_public_route_is_one_the_app_serves(monkeypatch: pytest.MonkeyPatch) -> None:
    assert served_routes(_app(monkeypatch, debug=True)) >= PUBLIC | DEBUG_ONLY
