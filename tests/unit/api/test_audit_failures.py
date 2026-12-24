import logging
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from starlette.datastructures import Headers

from app import observability
from app.api.v1 import auth as auth_module
from app.middleware import rate_limit_middleware
from app.services import audit as audit_module


class _BrokenFactory:
    def __call__(self):
        return self

    async def __aenter__(self):
        raise RuntimeError("db down")

    async def __aexit__(self, *exc):
        return False


@pytest.mark.asyncio
async def test_auth_audit_failure_is_an_error_and_is_counted(monkeypatch, caplog):
    monkeypatch.setattr(audit_module, "async_session_factory", _BrokenFactory())
    before = observability.counters.audit_write_failures
    with caplog.at_level(logging.ERROR, logger="malspark.api.audit"):
        await auth_module._audit(None, None, "auth.login.success", request=None)
    assert observability.counters.audit_write_failures == before + 1
    errors = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert errors and "auth.login.success" in errors[0].getMessage()
    assert "RuntimeError" in errors[0].getMessage()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "trusted",
    [
        AsyncMock(side_effect=KeyError("trusted_proxy_ips")),
        AsyncMock(return_value=["not a network 7f3a"]),
        AsyncMock(return_value=5),
    ],
    ids=["unreadable", "not a network", "not a list"],
)
async def test_a_row_whose_address_cannot_be_resolved_is_written_without_one(
    monkeypatch, caplog, trusted
):
    rows = []

    class _Session:
        async def __aenter__(self):
            return MagicMock(add=rows.append, commit=AsyncMock())

        async def __aexit__(self, *exc):
            return False

    monkeypatch.setattr(audit_module, "async_session_factory", _Session)
    monkeypatch.setattr(rate_limit_middleware.runtime_config, "get", trusted)
    request = SimpleNamespace(client=SimpleNamespace(host="10.0.0.2"), headers=Headers({}))
    before = observability.counters.audit_write_failures
    with caplog.at_level(logging.WARNING, logger="malspark.api.audit"):
        await audit_module.record("sample.upload", resource_type="sample", request=request)

    (row,) = rows
    assert (row.action, row.ip_address) == ("sample.upload", None)
    assert observability.counters.audit_write_failures == before
    (said,) = [r.getMessage() for r in caplog.records if r.name == "malspark.api.audit"]
    assert said.endswith("Error") and "7f3a" not in said and "trusted_proxy_ips" not in said
