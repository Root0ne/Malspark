"""Tracing follows each job's setting, and the environment the process started with is kept.

The tracing library reads the process environment, which outlives a job. A
job with ``langchain_tracing_v2`` on sets the variables; the next job with it
off puts them back as they were, and never clears what the operator's own
environment set. An environment that traces with the setting off is warned
about, and read as tracing by the run's disclosure block.
"""

from __future__ import annotations

import logging
import os
import sys
import threading
from collections.abc import Iterator
from typing import Any

import pytest

from malspark.core import tracing
from malspark.core.tracing import apply_tracing_setting, tracing_in_environment


@pytest.fixture(autouse=True)
def _nothing_saved() -> Iterator[None]:
    tracing.forget_saved_environment()
    yield
    tracing.forget_saved_environment()


def test_a_job_with_the_setting_off_undoes_what_an_earlier_job_set() -> None:
    environ: dict[str, str] = {"PATH": "/bin"}

    first = apply_tracing_setting(True, project="malspark", api_key="k", environ=environ)
    assert first is True
    assert environ["LANGCHAIN_TRACING_V2"] == "true"
    assert environ["LANGCHAIN_PROJECT"] == "malspark"

    second = apply_tracing_setting(False, environ=environ)

    assert second is False
    assert environ == {"PATH": "/bin"}
    assert tracing_in_environment(environ) is False


def test_two_jobs_on_then_one_off_puts_back_what_the_environment_held_first() -> None:
    environ = {"LANGCHAIN_PROJECT": "operators-own"}

    apply_tracing_setting(True, project="first", environ=environ)
    apply_tracing_setting(True, project="second", environ=environ)
    apply_tracing_setting(False, environ=environ)

    assert environ == {"LANGCHAIN_PROJECT": "operators-own"}


def test_a_job_without_a_key_does_not_trace_with_an_earlier_job_s() -> None:
    environ = {"PATH": "/bin"}

    apply_tracing_setting(True, project="first", api_key="k1", environ=environ)
    apply_tracing_setting(True, environ=environ)

    assert environ == {"PATH": "/bin", "LANGCHAIN_TRACING_V2": "true"}


def test_a_job_without_a_key_traces_with_the_environment_s_own() -> None:
    held = {"LANGCHAIN_API_KEY": "operators-own", "LANGCHAIN_PROJECT": "theirs"}
    environ = dict(held)

    apply_tracing_setting(True, project="first", api_key="k1", environ=environ)
    apply_tracing_setting(True, environ=environ)

    assert {name: environ[name] for name in held} == held


def test_the_operators_own_tracing_is_never_cleared_and_is_warned_about(
    caplog: pytest.LogCaptureFixture,
) -> None:
    environ = {"LANGSMITH_TRACING": "true"}

    with caplog.at_level(logging.WARNING):
        traced = apply_tracing_setting(False, environ=environ)

    assert traced is True
    assert environ == {"LANGSMITH_TRACING": "true"}
    assert any("tracing is on through the process environment" in r.message for r in caplog.records)


@pytest.mark.parametrize(
    ("environ", "traced"),
    [
        ({}, False),
        ({"LANGCHAIN_TRACING_V2": "true"}, True),
        ({"LANGSMITH_TRACING_V2": "true"}, True),
        ({"LANGSMITH_TRACING": "true"}, True),
        ({"LANGCHAIN_TRACING": "true"}, True),
        # The first non-empty variable decides, the V2 names before the others.
        ({"LANGSMITH_TRACING_V2": "false", "LANGCHAIN_TRACING_V2": "true"}, False),
        ({"LANGSMITH_TRACING_V2": " ", "LANGCHAIN_TRACING_V2": "true"}, True),
        ({"LANGCHAIN_TRACING_V2": "false", "LANGSMITH_TRACING": "true"}, False),
        ({"LANGCHAIN_TRACING_V2": "True"}, False),
    ],
)
def test_the_environment_is_read_as_the_tracing_library_reads_it(
    environ: dict[str, str], traced: bool
) -> None:
    assert tracing_in_environment(environ) is traced


def test_the_reading_agrees_with_the_library(monkeypatch: pytest.MonkeyPatch) -> None:
    from langsmith import utils

    for name in (*tracing.TRACING_V2_NAMES, *tracing.TRACING_NAMES):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("LANGCHAIN_TRACING", "true")
    utils.get_env_var.cache_clear()
    try:
        assert tracing_in_environment() is (utils.tracing_is_enabled() is True)
    finally:
        utils.get_env_var.cache_clear()


@pytest.fixture
def library(monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    """The tracing library as a process starts with it: nothing read, no client, nothing sent."""
    from langsmith import client, run_trees, utils

    for name in (
        *tracing.TRACING_V2_NAMES,
        *tracing.TRACING_NAMES,
        *tracing.PLATFORM_NAMES,
        *tracing.KEY_NAMES,
        *tracing.ADDRESS_NAMES,
        "LANGSMITH_PROJECT",
    ):
        # Set before it is unset: what was absent is then taken away again after the
        # test, whatever the platform wrote there in between.
        monkeypatch.setenv(name, "")
        monkeypatch.delenv(name)
    monkeypatch.setenv("LANGSMITH_ENDPOINT", "http://127.0.0.1:9")
    monkeypatch.setattr(run_trees, "_CLIENT", None)
    # The thread that asks the service what it takes, and sends to it, never starts its work.
    monkeypatch.setattr(client, "_tracing_control_thread_func", lambda *_args: None)

    cached = (utils.get_env_var, utils.get_tracer_project)

    def _forget() -> None:
        for reading in cached:
            reading.cache_clear()

    _forget()
    yield run_trees
    # Before the environment is put back, so a later test reads it afresh.
    _forget()


def _traced_as() -> tuple[str | None, str]:
    """The key and the project the library itself would send a call under."""
    from langchain_core.tracers.langchain import LangChainTracer

    tracer = LangChainTracer()
    return tracer.client.api_key, tracer.project_name


def test_the_library_sends_each_job_under_that_job_s_key_and_project(library: Any) -> None:
    first, second = "k" * 8, "m" * 8

    apply_tracing_setting(True, project="one", api_key=first)
    assert _traced_as() == (first, "one")

    apply_tracing_setting(True)
    assert _traced_as() == (None, "default")

    apply_tracing_setting(True, project="two", api_key=second)
    assert _traced_as() == (second, "two")


def test_the_library_keeps_its_client_while_the_key_and_the_address_stand(library: Any) -> None:
    apply_tracing_setting(True, project="one", api_key="k" * 8)
    _traced_as()
    held = library._CLIENT

    apply_tracing_setting(True, project="two", api_key="k" * 8)

    assert _traced_as() == ("k" * 8, "two")
    assert library._CLIENT is held


def test_another_address_takes_another_client(
    library: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    apply_tracing_setting(True, api_key="k" * 8)
    _traced_as()
    held = library._CLIENT
    monkeypatch.setenv("LANGSMITH_ENDPOINT", "http://127.0.0.1:19")

    apply_tracing_setting(True, api_key="k" * 8)

    _traced_as()
    assert library._CLIENT is not held
    assert library._CLIENT.api_url == "http://127.0.0.1:19"


class _Held:
    """A client that still has something to send, and is as slow as it is let."""

    def __init__(self, error: Exception | None = None) -> None:
        self.let, self.sent = threading.Event(), threading.Event()
        self._error = error

    def flush(self, timeout: float | None = None) -> None:
        self.let.wait(30)
        self.sent.set()
        if self._error is not None:
            raise self._error


@pytest.mark.parametrize("error", [None, OSError("the service is away")])
def test_a_dropped_client_sends_what_it_holds_and_the_job_does_not_wait(
    library: Any, error: Exception | None
) -> None:
    apply_tracing_setting(True, api_key="k" * 8)
    held = _Held(error)
    library._CLIENT = held

    apply_tracing_setting(True, api_key="m" * 8)

    assert library._CLIENT is None
    assert not held.sent.is_set()
    held.let.set()
    assert held.sent.wait(30)


def test_a_library_without_these_names_still_leaves_the_environment_right(
    library: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from langsmith import utils

    apply_tracing_setting(True, api_key="k" * 8)
    library._CLIENT = object()  # A client that knows no flush.
    monkeypatch.delattr(library, "configure")
    monkeypatch.setattr(utils, "get_env_var", lambda *_args, **_options: None)

    assert apply_tracing_setting(True, api_key="m" * 8) is True
    assert library._CLIENT is None

    monkeypatch.delattr(library, "_CLIENT")
    monkeypatch.delattr(utils, "get_tracer_project")
    assert apply_tracing_setting(True, api_key="n" * 8) is True
    assert not hasattr(library, "_CLIENT")

    for name in ("langsmith", "langsmith.utils", "langsmith.run_trees"):
        monkeypatch.setitem(sys.modules, name, None)
    assert apply_tracing_setting(False) is False


def test_the_container_switches_tracing_through_the_one_place(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from types import SimpleNamespace

    from malspark.core.container import ServiceContainer

    calls: list[tuple[bool, dict[str, str]]] = []

    def _applied(enabled: bool, **kwargs: str) -> bool:
        calls.append((enabled, kwargs))
        return enabled

    monkeypatch.setattr(tracing, "apply_tracing_setting", _applied)
    on = SimpleNamespace(
        config=SimpleNamespace(
            langchain_tracing_v2=True, langchain_project="p", langchain_api_key=None
        )
    )
    off = SimpleNamespace(config=SimpleNamespace(langchain_tracing_v2=False))

    ServiceContainer._configure_langsmith(on)  # type: ignore[arg-type]
    ServiceContainer._configure_langsmith(off)  # type: ignore[arg-type]

    assert calls == [(True, {"project": "p", "api_key": ""}), (False, {})]


def test_a_test_that_leaves_tracing_on_fails_and_the_next_one_is_not_traced() -> None:
    from langsmith import utils
    from tests.conftest import pytest_runtest_teardown

    ending = pytest_runtest_teardown()
    next(ending)
    os.environ.update({"LANGCHAIN_TRACING_V2": "true", "LANGCHAIN_PROJECT": "left"})
    for reading in (utils.get_env_var, utils.get_tracer_project):
        reading.cache_clear()
    assert (utils.tracing_is_enabled(), utils.get_tracer_project()) == (True, "left")

    with pytest.raises(pytest.fail.Exception, match="LANGCHAIN_PROJECT, LANGCHAIN_TRACING_V2"):
        ending.send(None)

    assert not tracing_in_environment()
    assert (utils.tracing_is_enabled(), utils.get_tracer_project()) == (False, "default")
