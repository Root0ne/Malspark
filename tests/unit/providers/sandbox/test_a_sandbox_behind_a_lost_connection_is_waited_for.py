"""A detonation outlives a connection that is gone for some minutes.

The status poll, the report and the downloads of every sandbox wait for the
connection as a model call does (``core.lost_connection``): up to the job's one
limit, told once when it begins and once when it ended, and ended by a cancel.
The time the connection was gone is not taken off the sandbox's own.
"""

from __future__ import annotations

import math
import socket
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import SecretStr

from malspark.core.config import Settings
from malspark.core.lost_connection import ANSWERED, CONNECTED, IN_VAIN, ConnectionWait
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
        # What was noted of the sandbox's address, each change of it.
        self.noted: list[str] = []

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
            note=self._note,
        )

    def _note(self, what: str) -> None:
        if self.noted[-1:] != [what]:
            self.noted.append(what)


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
        def submit(self, _path: str) -> str:
            return "1"

        def wait_for_completion(self, _task: str, **_budget: Any) -> str:
            held = triage._FETCH_BUDGET.get()
            assert held is not None
            seen.append(held.connection())
            return "reported"

    assert app._submit_sample(_Provider(), "sample.bin", None) == "1"
    assert app._poll_status(_Provider(), "1", {}, app._fetch_bounds(5.0)) == "reported"
    assert seen[0] is not None and seen[0].limit == 1800
    app.container.get_token_ledger().connection_wait_s = 0
    app._poll_status(_Provider(), "1", {}, app._fetch_bounds(5.0))
    assert seen[1] is None


# --------------------------------------------------------------------------
# Which sandbox is waited for: one that was reached in the job
# --------------------------------------------------------------------------


class _Line:
    """A sandbox behind a line that is up or down, asked by a job for submissions."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        from malspark.app import MalsparkApp

        self.app = MalsparkApp(Settings())
        self.ledger = self.app.container.get_token_ledger()
        self.slept: list[float] = []
        self.back_after = math.inf
        self.breaks_a_post = self.breaks_all = False
        monkeypatch.setattr(self.app.container.cancellation, "wait", self.slept.append)
        self.provider = _triage(self._answer, _Job(), monkeypatch)
        self.path = tmp_path / "sample.bin"
        self.path.write_bytes(b"MZ")
        self.up = True

    def _answer(self, request: httpx.Request) -> httpx.Response:
        if self.breaks_all:
            raise httpx.ReadError("broken", request=request) from ConnectionResetError()
        if request.method == "POST" and self.breaks_a_post:
            self.breaks_a_post = False
            raise httpx.WriteError("broken", request=request) from ConnectionResetError()
        if not self.up and sum(self.slept) < self.back_after:
            return _gone(request)
        return httpx.Response(200, json={"id": "s1", "data": []})

    def waits(self) -> list[dict[str, Any]]:
        return list(self.ledger.snapshot().get("connection_waits", []))

    def submit(self) -> tuple[bool, float]:
        """Whether the sample was taken, and how long the job slept for it."""
        self.slept.clear()
        try:
            return self.app._submit_sample(self.provider, str(self.path), None) == "s1", sum(
                self.slept
            )
        except ProviderError:
            return False, sum(self.slept)


def test_a_sandbox_never_reached_has_the_usual_tries_alone(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    line = _Line(monkeypatch, tmp_path)
    line.up = False
    taken, slept = line.submit()
    assert not taken and slept < 60
    assert line.waits() == []


def test_one_a_post_was_sent_to_is_waited_for(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    line = _Line(monkeypatch, tmp_path)
    line.up, line.breaks_a_post, line.back_after = False, True, 600
    taken, slept = line.submit()
    assert taken and 600 <= slept < 700
    assert [row["outcome"] for row in line.waits()] == ["back"]


def test_one_that_takes_every_connection_and_answers_none_is_waited_for_once(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    line = _Line(monkeypatch, tmp_path)
    line.breaks_all = True
    (first, long), (second, short) = line.submit(), line.submit()
    assert not first and long >= 1800
    assert not second and short < 60


def test_what_a_model_answered_says_nothing_of_the_sandbox(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    line = _Line(monkeypatch, tmp_path)
    line.up = False
    line.ledger.note_address("https://models.example.com", ANSWERED)
    taken, slept = line.submit()
    assert not taken and slept < 60


@pytest.mark.parametrize(
    ("status", "noted"), [(401, [ANSWERED]), (503, [ANSWERED]), (None, [CONNECTED])]
)
def test_what_a_first_post_met_is_noted(
    status: int | None, noted: list[str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    job = _Job()

    def _answer(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return _gone(request)
        if status is None:
            raise httpx.WriteError("broken", request=request) from ConnectionResetError()
        return httpx.Response(status, json={})

    provider = _triage(_answer, job, monkeypatch)
    (path := tmp_path / "sample.bin").write_bytes(b"MZ")
    budget = job.budget(math.inf)
    budget.connection = lambda: None
    with fetch_budget(budget), pytest.raises(ProviderError):
        provider.submit(path)
    assert job.noted == noted


def test_one_that_answered_is_waited_for_and_not_again_after_a_whole_wait_in_vain(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    line = _Line(monkeypatch, tmp_path)
    assert line.submit() == (True, 0)
    line.up = False
    for _down in range(2):
        taken, slept = line.submit()
        assert not taken and slept >= 1800
        taken, slept = line.submit()
        assert not taken and slept < 60
        line.up = True
        assert line.submit() == (True, 0)
        line.up = False
    assert [row["outcome"] for row in line.waits()] == ["given up"] * 2


@pytest.mark.parametrize("build", PROVIDERS)
def test_a_poll_answered_after_a_whole_wait_in_vain_is_waited_for_again(
    build: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    job = _Job(limit=300)
    provider = build(_down(job, 100, 500, 1), job, monkeypatch)
    with fetch_budget(job.budget(900)):
        said = provider.wait_for_completion("1", timeout_seconds=900, poll_interval_seconds=5)
    assert said == "reported"
    assert [row.get("outcome") for row in job.told] == [None, "given up"]
    assert job.noted == [ANSWERED, IN_VAIN, ANSWERED]


@pytest.mark.parametrize("build", PROVIDERS)
def test_a_poll_whose_connections_only_break_was_not_answered(
    build: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    job = _Job(limit=60)

    def _answer(request: httpx.Request) -> httpx.Response:
        if job.now < 600:
            return _gone(request)
        raise httpx.ReadTimeout("silent", request=request)

    provider = build(_answer, job, monkeypatch)
    with fetch_budget(job.budget(900)), pytest.raises(Exception, match="did not complete"):
        provider.wait_for_completion("1", timeout_seconds=900, poll_interval_seconds=5)
    assert job.noted == [IN_VAIN, CONNECTED]


def test_a_download_that_was_refused_was_answered() -> None:
    job = _Job(limit=60)

    def _refused() -> None:
        raise triage.status_failure(httpx.Response(404))

    for attempt in (lambda: _gone(_request()), _refused):
        with pytest.raises(ArtefactFetchFailed):
            _fetch(job, attempt, 1e9)
    assert job.noted == [IN_VAIN, ANSWERED]


# --------------------------------------------------------------------------
# The whole time the line was down is given back, the failing tries included
# --------------------------------------------------------------------------

OUTAGES = [pytest.param(minutes * 60, id=f"{minutes} min") for minutes in (5, 10, 20, 27)]
# What a try costs before it fails: refused at once, a name asked for in vain, a client's own limit.
COSTS = [pytest.param(cost, id=f"{cost:g} s a try") for cost in (0.1, 20.0, 60.0)]
BEGAN = 300.0


def _down(job: _Job, began: float, seconds: float, cost: float) -> Handler:
    def _answer(request: httpx.Request) -> httpx.Response:
        if job.now < began:
            return httpx.Response(200, json={"status": "running", "data": {"status": "running"}})
        if job.now >= began + seconds:
            return _reported(request)
        job.now += cost
        return _gone(request)

    return _answer


@pytest.mark.parametrize("cost", COSTS)
@pytest.mark.parametrize("outage", OUTAGES)
@pytest.mark.parametrize("build", PROVIDERS)
def test_a_poll_outlasts_an_outage_whatever_a_try_costs(
    build: Any, outage: float, cost: float, monkeypatch: pytest.MonkeyPatch
) -> None:
    job = _Job()
    provider = build(_down(job, BEGAN, outage, cost), job, monkeypatch)
    with fetch_budget(job.budget(900)):
        said = provider.wait_for_completion("1", timeout_seconds=900, poll_interval_seconds=5)
    assert said == "reported"
    assert [row.get("outcome") for row in job.told] == [None, "back"]


@pytest.mark.parametrize("cost", COSTS)
@pytest.mark.parametrize("outage", OUTAGES)
def test_a_download_outlasts_an_outage_whatever_a_try_costs(outage: float, cost: float) -> None:
    job = _Job()
    job.now = BEGAN
    refusals = iter([503, 503])

    def _attempt() -> str:
        if job.now < BEGAN + outage:
            job.now += cost
            _gone(_request())
        if (status := next(refusals, None)) is not None:
            raise triage.status_failure(httpx.Response(status))
        return "report"

    with fetch_budget(budget := job.budget(900)):
        fetched = [
            with_fetch_retries(
                _attempt, artefact="report", what="task 1", sleep=job.sleep, interval=2
            )
            for _ in range(2)
        ]
    assert fetched == ["report"] * 2
    assert budget.deadline >= 900 + outage, "the next fetch has what the outage took"


@pytest.mark.parametrize("build", PROVIDERS)
def test_no_more_than_the_limit_is_given_back(build: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    job = _Job(limit=300)
    provider = build(_down(job, 100, 1e9, 60), job, monkeypatch)
    with fetch_budget(job.budget(600)), pytest.raises(Exception, match="did not complete"):
        provider.wait_for_completion("1", timeout_seconds=600, poll_interval_seconds=5)
    assert job.now <= 600 + 300 + 60


@pytest.mark.parametrize("build", PROVIDERS)
def test_a_wait_the_poll_ended_in_is_told_and_the_next_one_too(
    build: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    job = _Job()

    def _breaks(request: httpx.Request) -> httpx.Response:
        if job.now > 100:
            raise KeyboardInterrupt
        return _gone(request)

    provider = build(_breaks, job, monkeypatch)
    with pytest.raises(KeyboardInterrupt), fetch_budget(job.budget(600)):
        provider.wait_for_completion("1", timeout_seconds=600, poll_interval_seconds=5)
    assert [row.get("outcome") for row in job.told] == [None, "given up"]

    back = job.now + 200
    assert _fetch(job, lambda: "report" if job.now >= back else _gone(_request()), 1e9) == "report"
    assert [row.get("outcome") for row in job.told] == [None, "given up", None, "back"]
    assert len(job.ledger.snapshot()["connection_waits"]) == 2


@pytest.mark.parametrize("minutes", [5, 10, 20, 27])
def test_what_the_poll_waited_is_the_fetches_too(
    minutes: int, tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An outage in the poll, one in the report's fetch and one in the capture's."""
    import asyncio
    from types import SimpleNamespace

    from malspark import app as app_module
    from malspark.core import lost_connection
    from malspark.pipeline.nodes import artefact_fetch_reasons
    from tests.unit.test_sandbox_container import _stub_run, _StubProvider

    sample = tmp_path / "s.exe"
    sample.write_bytes(b"payload")
    job = _Job()
    clock = SimpleNamespace(monotonic=lambda: job.now, sleep=job.sleep)
    monkeypatch.setattr(app_module, "time", clock)
    now: Any = lost_connection.ConnectionWait.__init__.__kwdefaults__
    monkeypatch.setitem(now, "now", clock.monotonic)
    poll = _rest(_down(job, 100, minutes * 60, 20), job, monkeypatch)
    lost: dict[str, float] = {}

    def _fetched(what: str, seconds: float, answer: Any) -> Any:
        back = lost.setdefault(what, job.now + seconds)

        def _attempt() -> Any:
            if job.now < back:
                job.now += 20
                _gone(_request())
            return answer

        return with_fetch_retries(
            _attempt, artefact=what, what="task 1", sleep=job.sleep, interval=2
        )

    provider: Any = _StubProvider(can_fetch_pcap=True)
    provider.wait_for_completion = lambda _task, **_budget: poll.wait_for_completion(
        "1", timeout_seconds=300, poll_interval_seconds=5
    )
    provider.fetch = lambda task: _fetched("report", minutes * 60, _stub_run(task))
    provider.fetch_pcap = lambda _task, _dir: _fetched("packet capture", minutes * 60, None)

    app = app_module.MalsparkApp(mock=True)
    app.container.mock = False
    app.container._sandbox_provider_cache = provider
    monkeypatch.setattr(app.container.cancellation, "wait", job.sleep)
    report = asyncio.run(app._submit_to_sandbox(str(sample)))
    assert report is not None, "the detonation was lost"
    assert set(lost) == {"report", "packet capture"}
    assert artefact_fetch_reasons(app.container) == []
