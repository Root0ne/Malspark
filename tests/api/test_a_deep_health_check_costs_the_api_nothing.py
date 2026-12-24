"""The deep health check as a readiness probe reads it, and what it costs the API.

* A dependency the API cannot work without answers 503 and is named; the bare
  form does no I/O and stays a 200.
* A probe whose dependency never answers holds a thread of the check's own,
  never one the API's other blocking work runs in.
* A failure is answered with its kind; its text, which names an address, goes
  to the log.
* Migrations run at start leave the API's loggers and its log handler alone.
"""

from __future__ import annotations

import asyncio
import logging
import threading
import time
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest

import app.main as main_mod
from app.services import object_store


async def _get(path: str) -> httpx.Response:
    transport = httpx.ASGITransport(app=main_mod.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        return await client.get(path)


@pytest.mark.asyncio
@pytest.mark.parametrize("down", ["database", "redis"])
async def test_a_required_dependency_that_is_down_is_a_503_that_names_it(
    monkeypatch: pytest.MonkeyPatch, down: str
) -> None:
    components = {name: {"ok": name != down, "error": None} for name in ("database", "redis")}
    monkeypatch.setattr(main_mod, "_probe_components", AsyncMock(return_value=components))
    answer = await _get("/health?deep=true")
    assert answer.status_code == 503
    assert answer.json()["status"] == "degraded"
    assert answer.json()["unavailable"] == [down]
    for bare in ("/health", "/healthz"):
        alive = await _get(bare)
        assert alive.status_code == 200 and alive.json()["status"] == "healthy"
    assert main_mod._probe_components.await_count == 1


@pytest.mark.asyncio
async def test_probes_that_hang_leave_the_api_s_threads_free(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    release = threading.Event()
    held: list[str] = []

    def _hangs() -> None:
        held.append(threading.current_thread().name)
        release.wait(30)

    async def _ok() -> None:
        return None

    monkeypatch.setattr(object_store, "probe", _hangs)
    for name in ("_probe_database", "_probe_redis", "_probe_memory"):
        monkeypatch.setattr(main_mod, name, _ok)
    monkeypatch.setattr(main_mod, "_PROBE_TIMEOUT_SECONDS", 0.2)
    try:
        # More checks than the default pool of any machine has threads.
        checks = await asyncio.gather(*(main_mod._probe_components() for _ in range(80)))
        assert all(c["minio"]["ok"] is False for c in checks)
        started = time.monotonic()
        await asyncio.wait_for(asyncio.to_thread(lambda: None), 5)
        assert time.monotonic() - started < 5
        assert 0 < len(held) < 80
        assert all(name.startswith("health-probe") for name in held)
    finally:
        release.set()


@pytest.mark.asyncio
async def test_a_store_that_hangs_leaves_the_api_s_threads_free() -> None:
    release = threading.Event()
    calls = [
        asyncio.ensure_future(object_store.in_thread(release.wait, 30))
        for _ in range(object_store.STORE_THREADS * 10)
    ]
    try:
        await asyncio.sleep(0.05)
        await asyncio.wait_for(asyncio.to_thread(lambda: None), 5)
    finally:
        release.set()
        await asyncio.gather(*calls)


def test_a_memory_failure_answers_its_kind_and_logs_its_text(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level("WARNING"):
        answer = main_mod._memory_failure("qdrant", RuntimeError("no answer at http://q.internal"))
    assert answer == {"ok": False, "error": "RuntimeError", "backend": "qdrant"}
    assert "q.internal" in caplog.text


def _run_env(**attributes: Any) -> None:
    """The migrations' environment as an upgrade runs it, with no step to apply."""
    from pathlib import Path

    from alembic.config import Config
    from alembic.runtime.environment import EnvironmentContext
    from alembic.script import ScriptDirectory

    api = Path(main_mod.__file__).resolve().parents[1]
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "alembic"))
    config.attributes.update(attributes)
    script = ScriptDirectory.from_config(config)
    with EnvironmentContext(config, script, fn=lambda *_a: [], as_sql=True):
        script.run_env()


@pytest.fixture
def _logging_restored() -> Any:
    root = logging.getLogger()
    handlers, level = list(root.handlers), root.level
    disabled = {
        name: log.disabled
        for name, log in logging.root.manager.loggerDict.items()
        if isinstance(log, logging.Logger)
    }
    yield
    root.handlers[:] = handlers
    root.setLevel(level)
    for name, was in disabled.items():
        logging.getLogger(name).disabled = was


def test_migrations_at_start_leave_the_api_s_logging_alone(_logging_restored: Any) -> None:
    root = logging.getLogger()
    before = (list(root.handlers), root.level)
    _run_env(configure_logger=False)
    assert (list(root.handlers), root.level) == before
    assert not object_store.logger.disabled


def test_the_migrations_command_line_still_logs_and_silences_no_logger(
    _logging_restored: Any,
) -> None:
    _run_env()
    assert logging.getLogger("alembic").isEnabledFor(logging.INFO)
    assert not object_store.logger.disabled


@pytest.mark.asyncio
async def test_the_start_asks_the_migrations_to_keep_its_logging() -> None:
    import ast
    import inspect

    tree = ast.parse(inspect.getsource(main_mod.lifespan))
    (made,) = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "Config"
    ]
    asked = {k.arg: ast.literal_eval(k.value) for k in made.keywords}
    assert asked == {"attributes": {"configure_logger": False}}
