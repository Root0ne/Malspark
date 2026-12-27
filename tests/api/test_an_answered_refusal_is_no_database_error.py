"""A 404 or a 409 a route raises rolls its session back and is no error in the log."""

from __future__ import annotations

from typing import Annotated, Any

import pytest
from fastapi import Depends, FastAPI, HTTPException
from fastapi.testclient import TestClient

from app import database

_Db = Annotated[Any, Depends(database.get_db)]


class _Session:
    def __init__(self) -> None:
        self.did: list[str] = []

    async def __aenter__(self) -> _Session:
        return self

    async def __aexit__(self, *_: Any) -> None:
        return None

    async def commit(self) -> None:
        self.did.append("commit")

    async def rollback(self) -> None:
        self.did.append("rollback")

    async def close(self) -> None:
        self.did.append("close")


@pytest.fixture
def asked(monkeypatch: pytest.MonkeyPatch) -> tuple[TestClient, _Session, list[str]]:
    session = _Session()
    logged: list[str] = []
    monkeypatch.setattr(database, "async_session_factory", lambda: session)
    monkeypatch.setattr(database.logger, "error", lambda message, **_: logged.append(message))
    app = FastAPI()

    @app.get("/{answer}")
    async def _route(answer: str, db: _Db, count: int = 0) -> str:
        if answer == "broken":
            raise RuntimeError("the connection is closed")
        if answer.isdigit():
            raise HTTPException(status_code=int(answer), detail="no")
        return answer

    return TestClient(app, raise_server_exceptions=False), session, logged


@pytest.mark.parametrize(
    ("path", "code"), [("/404", 404), ("/409", 409), ("/well?count=many", 422)]
)
def test_a_refusal_is_rolled_back_and_not_logged(asked: Any, path: str, code: int) -> None:
    client, session, logged = asked
    assert client.get(path).status_code == code
    assert session.did == ["rollback", "close"]
    assert logged == []


def test_a_failure_is_still_logged_as_one(asked: Any) -> None:
    client, session, logged = asked
    assert client.get("/broken").status_code == 500
    assert session.did == ["rollback", "close"]
    assert logged == ["Database session error, rolling back: the connection is closed"]


def test_an_answer_is_committed(asked: Any) -> None:
    client, session, logged = asked
    assert client.get("/well").status_code == 200
    assert (session.did, logged) == (["commit", "close"], [])
