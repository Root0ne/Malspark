"""A detonation outlives a connection that is gone for some minutes.

The status poll, the report and the downloads of every sandbox wait for the
connection as a model call does (``core.lost_connection``): up to the job's one
limit, told once when it begins and once when it ended, and ended by a cancel.
The time the connection was gone is not taken off the sandbox's own.
"""

from __future__ import annotations

import socket
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from pydantic import SecretStr

from malspark.core.config import Settings
from malspark.core.lost_connection import ConnectionWait
from malspark.core.token_ledger import SANDBOX_WAITER, TokenLedger
from malspark.loaders.cape2_client import CAPEv2Client
from malspark.providers.errors import ArtefactFetchFailed, ProviderError
from malspark.providers.sandbox import triage
from malspark.providers.sandbox.rest import RestSandboxProvider
from malspark.providers.sandbox.triage import (
    FetchBudget,
    TriageSandboxProvider,
    fetch_budget,
    with_fetch_retries,
)

Handler = Callable[[httpx.Request], httpx.Response]


class _Job:
    """A job's clock, its cancel and its ledger; a sleep moves the clock alone."""

    def __init__(self, limit: float = 1800, cancel_after: int = 0) -> None:
        self.now = 0.0
        self.slept: list[float] = []
        self.cancel_after = cancel_after
        self.ledger = TokenLedger()
        self.limit = limit
        self.told: list[dict[str, Any]] = []
        self.ledger.on_wait = self.told.append
        self.ledger.on_wait_over = self.told.append

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds

    def cancelled(self) -> bool:
        return bool(self.cancel_after) and len(self.slept) >= self.cancel_after

    def budget(self, deadline: float) -> FetchBudget:
        return FetchBudget(
            deadline=deadline,
            now=lambda: self.now,
            sleep=self.sleep,
            cancelled=self.cancelled,
            connection=lambda: ConnectionWait(
                self.limit,
                told=self.ledger.told_of_a_wait(agent=SANDBOX_WAITER),
                now=lambda: self.now,
            ),
        )


def _triage(handler: Handler, job: _Job, monkeypatch: pytest.MonkeyPatch) -> Any:
    cfg = Settings(_env_file=None)
    cfg.sandbox.triage.api_token = SecretStr("not-a-real-token")
    provider: Any = TriageSandboxProvider.from_settings(cfg)
    base = cfg.sandbox.triage.base_url
    provider._http = httpx.Client(base_url=base, transport=httpx.MockTransport(handler))
    provider._sleep, provider._now = job.sleep, lambda: job.now
    return provider


def _rest(handler: Handler, job: _Job, monkeypatch: pytest.MonkeyPatch) -> Any:
    cfg = Settings(_env_file=None)
    cfg.sandbox.rest.base_url = "https://xyz.example/api"
    provider: Any = RestSandboxProvider.from_settings(cfg)
    provider._http = httpx.Client(
        base_url="https://xyz.example/api", transport=httpx.MockTransport(handler)
    )
    provider._sleep, provider._now = job.sleep, lambda: job.now
    return provider


def _cape(handler: Handler, job: _Job, monkeypatch: pytest.MonkeyPatch) -> Any:
    from malspark.loaders import cape2_client

    class _Time:
        monotonic = staticmethod(lambda: job.now)
        sleep = staticmethod(job.sleep)

    monkeypatch.setattr(cape2_client, "time", _Time)
    client: Any = CAPEv2Client(base_url="https://cape.example", api_token="t")
    client._http = httpx.Client(
        base_url="https://cape.example", transport=httpx.MockTransport(handler)
    )
    return client


PROVIDERS = [
    pytest.param(_triage, id="triage"),
    pytest.param(_rest, id="rest"),
    pytest.param(_cape, id="cape"),
]


def _gone(request: httpx.Request) -> httpx.Response:
    raise httpx.ConnectError("failed", request=request) from socket.gaierror(-3, "not now")


def _reported(_request: httpx.Request) -> httpx.Response:
    said = {"id": "1", "status": "reported", "data": {"status": "reported"}, "error": False}
    return httpx.Response(200, json=said)


def _gone_until(job: _Job, back: float) -> Handler:
    return lambda request: (_gone if job.now < back else _reported)(request)


@pytest.mark.parametrize("build", PROVIDERS)
def test_a_poll_whose_time_ran_out_while_the_line_was_down_goes_on(
    build: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    job = _Job()
    provider = build(_gone_until(job, 1500), job, monkeypatch)
    with fetch_budget(job.budget(600)):
        said = provider.wait_for_completion("1", timeout_seconds=600, poll_interval_seconds=5)
    assert said == "reported"
    began, over = job.told
    assert (began["agent"], over["agent"]) == ("sandbox", "sandbox")
    assert "not resolved" in began["reason"]
    assert over["outcome"] == "back" and 1400 < over["waited_s"] < 1600


@pytest.mark.parametrize("build", PROVIDERS)
def test_a_poll_gives_up_at_the_limit_and_its_own_time(
    build: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    job = _Job(limit=300)
    provider = build(_gone, job, monkeypatch)
    with fetch_budget(job.budget(600)), pytest.raises(Exception, match="did not complete"):
        provider.wait_for_completion("1", timeout_seconds=600, poll_interval_seconds=5)
    assert 850 <= job.now <= 960
    assert [row.get("outcome") for row in job.told] == [None, "given up"]


@pytest.mark.parametrize("build", PROVIDERS)
def test_a_cancel_ends_a_poll_s_wait(build: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    job = _Job(cancel_after=4)
    provider = build(_gone, job, monkeypatch)
    with fetch_budget(job.budget(600)), pytest.raises(Exception, match="cancelled") as raised:
        provider.wait_for_completion("1", timeout_seconds=600, poll_interval_seconds=5)
    assert isinstance(raised.value, ProviderError)
    assert len(job.slept) == 4
    assert job.told[-1]["outcome"] == "stopped"


@pytest.mark.parametrize("build", PROVIDERS)
def test_a_blip_is_told_to_nobody(build: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    job = _Job()
    provider = build(_gone_until(job, 6), job, monkeypatch)
    with fetch_budget(job.budget(600)):
        assert provider.wait_for_completion("1", timeout_seconds=600, poll_interval_seconds=5)
    assert job.told == []


# --------------------------------------------------------------------------
# The report and the downloads
# --------------------------------------------------------------------------


def _fetch(job: _Job, attempt: Callable[[], Any], deadline: float = 100) -> Any:
    with fetch_budget(job.budget(deadline)):
        return with_fetch_retries(
            attempt, artefact="report", what="task 1", sleep=job.sleep, interval=2
        )


def _request() -> httpx.Request:
    return httpx.Request("GET", "https://sandbox.example/report")


def test_a_download_waits_past_its_tries_and_its_deadline() -> None:
    job = _Job()

    def _attempt() -> str:
        if job.now < 900:
            _gone(_request())
        return "report"

    assert _fetch(job, _attempt) == "report"
    assert [row.get("outcome") for row in job.told] == [None, "back"]


def test_what_the_sandbox_says_once_it_is_back_has_its_own_tries() -> None:
    job = _Job()
    busy = iter([503, 503])

    def _attempt() -> str:
        if job.now < 50:
            _gone(_request())
        if (status := next(busy, None)) is not None:
            raise triage.status_failure(httpx.Response(status))
        return "report"

    assert _fetch(job, _attempt) == "report"


@pytest.mark.parametrize(
    ("limit", "cancel_after", "cause", "outcome"),
    [(60, 0, "ConnectError", "given up"), (1800, 5, "cancelled", "stopped")],
)
def test_a_download_s_wait_ends_at_the_limit_or_a_cancel(
    limit: float, cancel_after: int, cause: str, outcome: str
) -> None:
    job = _Job(limit=limit, cancel_after=cancel_after)
    with pytest.raises(ArtefactFetchFailed) as raised:
        _fetch(job, lambda: _gone(_request()))
    assert raised.value.cause == cause
    assert job.told[-1]["outcome"] == outcome


def test_a_sandbox_that_is_not_running_is_not_waited_for() -> None:
    job = _Job()

    def _attempt() -> None:
        request = httpx.Request("GET", "http://192.168.1.30:8000/apiv2")
        raise httpx.ConnectError("failed", request=request) from ConnectionRefusedError(111, "no")

    with pytest.raises(ArtefactFetchFailed):
        _fetch(job, _attempt)
    assert job.told == []


def test_the_job_bounds_its_poll_and_its_fetches_alike() -> None:
    from malspark.app import MalsparkApp

    app = MalsparkApp(Settings())
    seen: list[ConnectionWait | None] = []

    class _Provider:
        def wait_for_completion(self, _task: str, **_budget: Any) -> str:
            held = triage._FETCH_BUDGET.get()
            assert held is not None
            seen.append(held.connection())
            return "reported"

    assert app._poll_status(_Provider(), "1", {}, 5.0) == "reported"
    assert seen[0] is not None and seen[0].limit == 1800
    app.container.get_token_ledger().connection_wait_s = 0
    app._poll_status(_Provider(), "1", {}, 5.0)
    assert seen[1] is None
