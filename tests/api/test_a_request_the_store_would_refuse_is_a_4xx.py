"""What a caller sends that cannot be stored or read is refused by name, never a 500.

* A name, a job's config and an API key's name hold no character PostgreSQL
  refuses, and a profile's name fits its column.
* JSON may carry a lone surrogate, which no answer in UTF-8 can repeat: as a
  password, an address or a name it is refused like any other wrong value.
* A refusal that repeats what was sent is JSON whatever was sent.
* An uploaded sandbox report whose JSON the interpreter will not read is a 400.
* The memory purge takes a signed-in session, as every other deletion of memory.
* An audit row names the caller's address, not a trusted proxy's.
"""

from __future__ import annotations

import io
import json
import uuid
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.testclient import TestClient
from pydantic import BaseModel, ValidationError
from starlette.datastructures import Headers, UploadFile

from app.api.v1 import auth, sandbox_reports, system
from app.auth.throttle import Attempt
from app.database import get_db
from app.deps import SESSION_ONLY_DETAIL, require_admin
from app.middleware import rate_limit_middleware
from app.schemas.audit import APIKeyCreateRequest
from app.schemas.auth import UserRegisterRequest, UserUpdateRequest
from app.schemas.job import JobCreateRequest
from app.services import audit
from tests.credential_shapes import password, prefixed_key

SECRET = password()


@pytest.mark.parametrize("refused", ["a\x00b", "a\ud800b"])
def test_text_the_database_refuses_is_refused_by_the_schema(refused: str) -> None:
    sample = uuid.uuid4()
    for build in (
        lambda: UserRegisterRequest(email="a@example.com", password=SECRET, full_name=refused),
        lambda: UserUpdateRequest(full_name=refused),
        lambda: APIKeyCreateRequest(name=refused, current_password=SECRET),
        lambda: JobCreateRequest(sample_id=sample, config={"questions": [refused]}),
        lambda: JobCreateRequest(sample_id=sample, config={"other": {"deep": [{refused: 1}]}}),
    ):
        with pytest.raises(ValidationError):
            build()
    assert JobCreateRequest(sample_id=sample, config={"questions": ["a\nb"]}).config


@pytest.mark.parametrize(
    ("route", "field", "status"),
    [
        ("login", "password", 401),
        ("login", "email", 422),
        ("register", "password", 422),
        ("register", "email", 422),
        ("register", "full_name", 422),
    ],
)
def test_a_lone_surrogate_in_a_request_is_the_client_s_error(
    monkeypatch: pytest.MonkeyPatch, route: str, field: str, status: int
) -> None:
    from app import main

    app = FastAPI()
    app.include_router(auth.router, prefix="/api/v1")
    app.add_exception_handler(
        RequestValidationError, main.app.exception_handlers[RequestValidationError]
    )
    nobody = MagicMock()
    nobody.scalar_one_or_none.return_value = None
    db = MagicMock(execute=AsyncMock(return_value=nobody), commit=AsyncMock())
    app.dependency_overrides[get_db] = lambda: db
    monkeypatch.setattr(auth, "request_client_ip", AsyncMock(return_value="198.51.100.1"))
    monkeypatch.setattr(auth, "reserve_login_attempt", AsyncMock(return_value=Attempt.RESERVED))
    monkeypatch.setattr(auth.audit, "record", AsyncMock())

    body = {"email": "a@example.com", "password": SECRET, "full_name": "A"}
    body[field] = "\ud800" * 12
    answer = TestClient(app).post(
        f"/api/v1/auth/{route}",
        content=json.dumps(body),
        headers={"Content-Type": "application/json"},
    )
    assert answer.status_code == status, answer.text
    if status == 422:
        assert [error["loc"] for error in answer.json()["detail"]] == [["body", field]]


class _Wanted(BaseModel):
    name: str


@pytest.mark.parametrize("number", ["NaN", "Infinity", "-Infinity"])
def test_a_refusal_is_json_whatever_number_it_refuses(number: str) -> None:
    from app import main

    app = FastAPI()
    app.add_exception_handler(
        RequestValidationError, main.app.exception_handlers[RequestValidationError]
    )

    @app.post("/t")
    async def _take(body: _Wanted) -> None:
        return None

    answer = TestClient(app).post(
        "/t", content=f'{{"name": {number}}}', headers={"Content-Type": "application/json"}
    )
    assert answer.status_code == 422

    def _no_json(constant: str) -> Any:
        raise AssertionError(f"{constant} is no JSON")

    (error,) = json.loads(answer.text, parse_constant=_no_json)["detail"]
    assert error["loc"] == ["body", "name"] and error["msg"] and "input" not in error


def test_a_profile_name_fits_its_column() -> None:
    assert UserUpdateRequest(full_name="n" * 255).full_name
    with pytest.raises(ValidationError):
        UserUpdateRequest(full_name="n" * 256)


@pytest.mark.asyncio
@pytest.mark.parametrize("body", [b'{"a": ' + b"9" * 5000 + b"}", b"\xff\xfe", b"{"])
async def test_a_report_the_interpreter_will_not_read_is_a_400(
    monkeypatch: pytest.MonkeyPatch, body: bytes
) -> None:
    monkeypatch.setattr(sandbox_reports, "_max_report_bytes", AsyncMock(return_value=1 << 20))
    with pytest.raises(HTTPException) as refused:
        await sandbox_reports._read_payload(UploadFile(io.BytesIO(body)), MagicMock())
    assert refused.value.status_code == 400


def test_an_admin_s_api_key_does_not_purge_the_memory(monkeypatch: pytest.MonkeyPatch) -> None:
    built = AsyncMock()
    monkeypatch.setattr(system, "_build_memory_store", built)
    app = FastAPI()
    app.include_router(system.router, prefix="/api/v1")
    app.dependency_overrides[require_admin] = lambda: MagicMock(id=uuid.uuid4())
    app.dependency_overrides[get_db] = lambda: MagicMock()
    answer = TestClient(app).post(
        "/api/v1/system/ltm/purge",
        json={"dry_run": False},
        headers={"X-API-Key": prefixed_key("mk_")},
    )
    assert answer.status_code == 403
    assert answer.json()["detail"] == SESSION_ONLY_DETAIL
    built.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("line", "recorded"),
    [
        ("203.0.113.9", "203.0.113.9"),
        ("203.0.113.9:52814", "203.0.113.9"),
        ("unknown", "10.0.0.2"),
        (None, "10.0.0.2"),
    ],
)
async def test_an_audit_row_names_the_client_behind_a_trusted_proxy(
    monkeypatch: pytest.MonkeyPatch, line: str | None, recorded: str
) -> None:
    async def _get(name: str) -> Any:
        return ["10.0.0.0/8"] if name == "trusted_proxy_ips" else None

    monkeypatch.setattr(rate_limit_middleware.runtime_config, "get", _get)
    rows: list[Any] = []

    class _Session:
        async def __aenter__(self) -> Any:
            return MagicMock(add=rows.append, commit=AsyncMock(), flush=AsyncMock())

        async def __aexit__(self, *_exc: object) -> None:
            return None

    monkeypatch.setattr(audit, "async_session_factory", _Session)
    request = SimpleNamespace(
        client=SimpleNamespace(host="10.0.0.2"),
        headers=Headers({"x-forwarded-for": line} if line else {}),
    )
    await audit.record("t", resource_type="t", request=request)  # type: ignore[arg-type]
    assert [str(row.ip_address) for row in rows] == [recorded]
