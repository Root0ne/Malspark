"""A post whose connection broke is settled where the sandbox can say, and told where it cannot.

CAPE lists its tasks of a file, so the one the post made is gone on with; a
generic REST sandbox names no such call, so the file is posted once more and the
job's record says that a second task may exist. Offline, on a mocked transport;
synthetic bytes only.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from malspark.analysis.run_environment import _detonation_row
from malspark.core.config import Settings
from malspark.core.lost_connection import ConnectionWait
from malspark.loaders.cape2_client import CAPEv2Client, _in_some_zone
from malspark.loaders.sandbox_client import SandboxError
from malspark.providers.detonation import DetonationRecord
from malspark.providers.errors import ProviderError
from malspark.providers.sandbox.rest import RestSandboxProvider
from malspark.providers.sandbox.triage import (
    ARTEFACT_FETCH_ATTEMPTS,
    FetchBudget,
    fetch_budget,
)
from malspark.providers.submission import SECOND_SUBMISSION_NOTE

DROPPED = httpx.RemoteProtocolError("dropped")
SLOW = httpx.ReadTimeout("slow")
REFUSED = httpx.ConnectError("refused")


class _Service:
    """Each post and each look-up answered in turn, the last answer for good."""

    def __init__(self, posts: list[Any], lookups: list[Any] | None = None) -> None:
        self._answers = {"POST": posts, "GET": lookups or [404]}
        self.asked: list[str] = []
        self.slept: list[float] = []
        self.http = httpx.Client(
            base_url="http://sandbox.example", transport=httpx.MockTransport(self._answer)
        )

    def _answer(self, request: httpx.Request) -> httpx.Response:
        self.asked.append(request.method)
        held = self._answers[request.method]
        answer = held.pop(0) if len(held) > 1 else held[0]
        if callable(answer):
            answer = answer()
        if isinstance(answer, Exception):
            raise answer
        return (
            httpx.Response(answer) if isinstance(answer, int) else httpx.Response(200, json=answer)
        )


def _cape(service: _Service, name: str) -> CAPEv2Client:
    client = CAPEv2Client(base_url=f"http://{name}.example", api_token="t")
    client._http = service.http
    client._sleep = service.slept.append
    return client


def _rest(service: _Service) -> RestSandboxProvider:
    cfg = Settings(_env_file=None)
    cfg.sandbox.rest.base_url = "http://sandbox.example"
    cfg.sandbox.rest.submit.path = "/submit"
    cfg.sandbox.rest.submit.task_id_path = "$.id"
    provider = RestSandboxProvider.from_settings(cfg)
    provider._http = service.http
    provider._sleep = service.slept.append
    return provider


@pytest.fixture
def sample(tmp_path: Path) -> Path:
    path = tmp_path / "sample.exe"
    path.write_bytes(b"MZ" + b"\0" * 64)
    return path


def _tasks(*made: tuple[int, timedelta]) -> Callable[[], dict[str, Any]]:
    """CAPE's tasks of the file, each with how far from now (in UTC) its time reads."""

    def answer() -> dict[str, Any]:
        now = datetime.now(UTC)
        rows = [
            {"id": i, "added_on": (now + apart).strftime("%Y-%m-%d %H:%M:%S")} for i, apart in made
        ]
        return {"error": False, "data": rows}

    return answer


def _posted(task_id: int) -> dict[str, Any]:
    return {"error": False, "data": {"task_ids": [task_id]}}


NOW = timedelta()
# Longer ago than any zone reads a time apart.
LONG_AGO = timedelta(days=-2)


class TestCape:
    @pytest.mark.parametrize("lost", [DROPPED, SLOW], ids=["dropped", "slow"])
    def test_the_task_the_post_made_is_gone_on_with(self, sample: Path, lost: Exception) -> None:
        service = _Service([lost], [_tasks((7, LONG_AGO), (8, NOW))])
        client = _cape(service, f"taken-{type(lost).__name__}")
        assert client.submit(sample) == "8"
        assert service.asked == ["POST", "GET"] and service.slept == [2.0]
        assert client.submission_note("8") == ""

    @pytest.mark.parametrize("listed", [_tasks(), _tasks((7, LONG_AGO)), {"data": ""}])
    def test_a_file_it_did_not_take_is_posted_once_more(self, sample: Path, listed: Any) -> None:
        service = _Service([DROPPED, _posted(9)], [listed])
        client = _cape(service, "not-taken")
        assert client.submit(sample) == "9"
        assert service.asked == ["POST", "GET", "POST"]
        assert client.submission_note("9") == ""

    @pytest.mark.parametrize(
        "listed",
        [
            # The time of a zone that is neither UTC nor this machine's.
            _tasks((7, timedelta(hours=-9, minutes=-30))),
            _tasks((7, NOW), (8, NOW)),
            {"data": [{"id": 7, "added_on": None}]},
        ],
        ids=["another zone", "two", "no time"],
    )
    def test_where_it_is_not_settled_the_record_says_so(self, sample: Path, listed: Any) -> None:
        service = _Service([DROPPED, _posted(9)], [listed])
        client = _cape(service, "not-settled")
        assert client.submit(sample) == "9"
        assert service.asked == ["POST", "GET", "POST"]
        assert client.submission_note("9") == SECOND_SUBMISSION_NOTE

    def test_a_task_another_post_was_answered_with_is_not_taken(self, sample: Path) -> None:
        service = _Service([_posted(5), DROPPED, _posted(6)], [_tasks((5, NOW))])
        client = _cape(service, "answered")
        assert client.submit(sample) == "5"
        assert client.submit(sample) == "6"

    @pytest.mark.parametrize(
        ("listed", "tries"),
        [
            ({"error": True, "error_value": "Task Search API is Disabled"}, 1),
            (403, 1),
            (502, ARTEFACT_FETCH_ATTEMPTS),
        ],
    )
    def test_where_the_tasks_cannot_be_listed_nothing_is_posted_again(
        self, sample: Path, listed: Any, tries: int
    ) -> None:
        service = _Service([DROPPED], [listed])
        with pytest.raises(SandboxError, match="is unknown, and it is not posted again"):
            _cape(service, "not-listed").submit(sample)
        assert service.asked == ["POST", *["GET"] * tries]

    def test_the_task_the_second_post_made_is_gone_on_with(self, sample: Path) -> None:
        service = _Service([DROPPED], [_tasks(), _tasks((8, NOW))])
        assert _cape(service, "second").submit(sample) == "8"
        assert service.asked == ["POST", "GET", "POST", "GET"]

    def test_no_lookup_follows_a_post_that_was_not_sent(self, sample: Path) -> None:
        service = _Service([REFUSED, _posted(9)], [_tasks((8, NOW))])
        assert _cape(service, "refused").submit(sample) == "9"
        assert service.asked == ["POST", "POST"]


class TestRest:
    def test_the_file_is_posted_once_more_and_the_record_says_so(self, sample: Path) -> None:
        service = _Service([DROPPED, {"id": "b"}])
        provider = _rest(service)
        assert provider.submit(sample) == "b"
        assert service.asked == ["POST", "POST"] and service.slept == [2.0]
        assert provider.submission_note("b") == SECOND_SUBMISSION_NOTE

    def test_a_post_that_was_answered_is_said_nothing_of(self, sample: Path) -> None:
        provider = _rest(_Service([{"id": "a"}]))
        assert provider.submit(sample) == "a"
        assert provider.submission_note("a") == ""

    def test_one_not_sent_is_made_again_with_nothing_to_say(self, sample: Path) -> None:
        service = _Service([REFUSED, {"id": "a"}])
        provider = _rest(service)
        assert provider.submit(sample) == "a"
        assert provider.submission_note("a") == ""

    def test_one_not_answered_in_time_is_not_repeated(self, sample: Path) -> None:
        service = _Service([SLOW])
        with pytest.raises(httpx.ReadTimeout):
            _rest(service).submit(sample)
        assert service.asked == ["POST"]

    def test_twice_says_that_it_is_unknown(self, sample: Path) -> None:
        service = _Service([DROPPED])
        with pytest.raises(ProviderError, match="whether the sandbox took the file is unknown"):
            _rest(service).submit(sample)
        assert service.asked == ["POST", "POST"]


@pytest.mark.parametrize("build", [_rest, lambda service: _cape(service, "waited-for")])
def test_a_line_that_is_down_is_waited_out_before_the_post(build: Any, sample: Path) -> None:
    answer = {"id": "a", "task_id": "a"}
    service = _Service([*[httpx.ConnectTimeout("no line")] * 9, answer])
    clock = SimpleNamespace(now=0.0)

    def sleep(seconds: float) -> None:
        clock.now += seconds

    budget = FetchBudget(
        deadline=float("inf"),
        now=lambda: clock.now,
        sleep=sleep,
        connection=lambda: ConnectionWait(3600, now=lambda: clock.now),
    )
    with fetch_budget(budget):
        assert build(service).submit(sample) == "a"
    assert service.asked == ["POST"] * 10


@pytest.mark.parametrize(
    ("hours", "fits"), [(0, True), (14, True), (-14, True), (5.75, True), (15, False), (0.1, False)]
)
def test_a_time_with_no_zone_fits_in_the_zones_there_are(hours: float, fits: bool) -> None:
    at = datetime(2026, 1, 2, 12, 0, 0)  # noqa: DTZ001 — a time without its zone
    slack = timedelta(seconds=30)
    assert _in_some_zone(at + timedelta(hours=hours), at - slack, at + slack) is fits


def test_the_run_s_record_carries_the_note_only_where_there_is_one() -> None:
    record = DetonationRecord(provider="rest", task_id="b", submission_note=SECOND_SUBMISSION_NOTE)
    assert _detonation_row(record)["submission_note"] == SECOND_SUBMISSION_NOTE
    assert "submission_note" not in _detonation_row(DetonationRecord(provider="rest", task_id="b"))
