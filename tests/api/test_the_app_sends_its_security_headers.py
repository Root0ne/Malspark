"""The app ``create_app()`` builds sends the security headers on every kind of answer.

``test_csp_headers.py`` holds the middleware's policies on an app of its own;
this holds that the served app carries the middleware, with ``debug`` on and
off. HSTS is sent outside ``debug`` alone: a browser told it on a plain-HTTP
development host would refuse that host from then on.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.config import settings
from app.main import create_app
from tests.app_database import point_the_app_at, sqlite_factory

HEADERS = {
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "geolocation=(), microphone=(), camera=()",
}
HSTS = "strict-transport-security"


@pytest.mark.parametrize("debug", [False, True])
@pytest.mark.parametrize(
    ("path", "status"),
    [("/health", 200), ("/api/v1/reports", 401), ("/nothing-is-served-here", 404)],
)
def test_every_answer_carries_the_security_headers(
    monkeypatch: pytest.MonkeyPatch, debug: bool, path: str, status: int
) -> None:
    point_the_app_at(monkeypatch, sqlite_factory())
    monkeypatch.setattr(settings, "debug", debug)

    answer = TestClient(create_app()).get(path)

    assert answer.status_code == status
    assert {name: answer.headers.get(name) for name in HEADERS} == HEADERS
    policy = answer.headers["content-security-policy"]
    assert "default-src 'self'" in policy and "frame-ancestors 'none'" in policy
    if debug:
        assert HSTS not in answer.headers
    else:
        assert answer.headers[HSTS] == "max-age=31536000; includeSubDomains"
