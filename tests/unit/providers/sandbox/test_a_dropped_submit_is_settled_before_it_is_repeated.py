"""A post whose connection broke is settled where the sandbox can say, and told where it cannot.

CAPE lists its tasks of a file, each with the free text its post carried, so the
one the post made is known by the random mark it gives back and gone on with; a
generic REST sandbox names no such call. Where no task is known to be the
post's the file is posted once more and the job's record says that a second task
may exist. Offline, on a mocked transport; synthetic bytes only.
"""

from __future__ import annotations

import re
import uuid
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
from malspark.loaders import cape2_client
from malspark.loaders.cape2_client import CAPEv2Client, _in_some_zone
from malspark.loaders.sandbox_client import SandboxError
from malspark.providers.detonation import DetonationRecord
from malspark.providers.errors import ProviderError
from malspark.providers.sandbox.rest import RestSandboxProvider
from malspark.providers.sandbox.triage import (
    ARTEFACT_FETCH_ATTEMPTS,
    FetchBudget,
    _in_flight,
    fetch_budget,
)
from malspark.providers.submission import SECOND_SUBMISSION_NOTE, TASK_BY_FORM_NOTE

DROPPED = httpx.RemoteProtocolError("dropped")
SLOW = httpx.ReadTimeout("slow")
REFUSED = httpx.ConnectError("refused")


Form = dict[str, str]


def _form_of(request: httpx.Request) -> Form:
    """The form fields a post carries beside the file."""
    parts = re.findall(rb'name="([^"]+)"\r\n\r\n(.*?)\r\n--', request.read(), re.DOTALL)
    return {name.decode(): value.decode() for name, value in parts}


class _Service:
    """Each post and each look-up answered in turn, the last answer for good.

    An answer that is a function is given the form of the last post.
    """

    def __init__(self, posts: list[Any], lookups: list[Any] | None = None) -> None:
        self._answers = {"POST": posts, "GET": lookups or [404]}
        self.asked: list[str] = []
        self.sent: list[Form] = []
        self.slept: list[float] = []
        self.http = httpx.Client(
            base_url="http://sandbox.example", transport=httpx.MockTransport(self._answer)
        )

    def _answer(self, request: httpx.Request) -> httpx.Response:
        self.asked.append(request.method)
        if request.method == "POST":
            self.sent.append(_form_of(request))
        held = self._answers[request.method]
        answer = held.pop(0) if len(held) > 1 else held[0]
        if callable(answer):
            answer = answer(self.sent[-1])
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


def _added(apart: timedelta) -> str:
    """The time ``apart`` from now, in UTC, as CAPE writes a task's."""
    return (datetime.now(UTC) + apart).strftime("%Y-%m-%d %H:%M:%S")


def _tasks(*made: tuple[int, timedelta]) -> Callable[[Form], dict[str, Any]]:
    """Tasks of the file that state their time alone, each so far from now (in UTC)."""

    def answer(_sent: Form) -> dict[str, Any]:
        return {"error": False, "data": [{"id": i, "added_on": _added(apart)} for i, apart in made]}

    return answer


def _row(task_id: int, sent: Form, **other: Any) -> dict[str, Any]:
    """The task a post of the form ``sent`` makes now, as CAPE lists it, but for ``other``."""
    return {
        "id": task_id,
        "added_on": _added(NOW),
        "package": sent.get("package"),
        "platform": sent.get("platform"),
        "machine": sent.get("machine"),
        "options": sent.get("options", ""),
        "timeout": int(sent.get("timeout", 0)),
        "priority": int(sent.get("priority", 1)),
        "memory": sent.get("memory") == "1",
        "tags": [tag for tag in sent.get("tags", "").split(",") if tag],
        "custom": sent.get("custom", ""),
        **other,
    }


def _silent(row: dict[str, Any]) -> dict[str, Any]:
    """``row`` as a CAPE that gives no ``custom`` back lists it."""
    return {key: value for key, value in row.items() if key != "custom"}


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
        # The task states no text of the post's: another worker's reads the same.
        assert client.submission_note("8") == TASK_BY_FORM_NOTE

    @pytest.mark.parametrize("listed", [_tasks(), _tasks((7, LONG_AGO)), {"data": ""}])
    def test_a_file_it_did_not_take_is_posted_once_more(self, sample: Path, listed: Any) -> None:
        service = _Service([SLOW, _posted(9)], [listed])
        client = _cape(service, "not-taken")
        assert client.submit(sample) == "9"
        assert service.asked == ["POST", "GET", "POST"]
        # CAPE may still be at work on the first, and list its task later.
        assert client.submission_note("9") == SECOND_SUBMISSION_NOTE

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
        service = _Service([DROPPED], [_tasks(), lambda sent: {"data": [_row(8, sent)]}])
        client = _cape(service, "second")
        assert client.submit(sample) == "8"
        assert service.asked == ["POST", "GET", "POST", "GET"]
        assert client.submission_note("8") == SECOND_SUBMISSION_NOTE

    def test_the_second_post_s_task_known_by_its_form_alone_is_noted_as_that(
        self, sample: Path
    ) -> None:
        listed = [_tasks(), lambda sent: {"data": [_silent(_row(8, sent))]}]
        client = _cape(_Service([DROPPED], listed), "second-by-form")
        assert client.submit(sample) == "8"
        assert client.submission_note("8") == f"{SECOND_SUBMISSION_NOTE}; {TASK_BY_FORM_NOTE}"

    def test_a_task_added_while_the_tasks_were_listed_is_the_post_s(
        self, sample: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        clock = SimpleNamespace(apart=NOW)

        class _Clock(datetime):
            @classmethod
            def now(cls, tz: Any = None) -> datetime:
                return datetime.now(tz) + clock.apart

        def listed(_sent: Form) -> dict[str, Any]:
            clock.apart = timedelta(minutes=2)
            return {"data": [{"id": 8, "added_on": _added(clock.apart)}]}

        monkeypatch.setattr(cape2_client, "datetime", _Clock)
        service = _Service([DROPPED, _posted(9)], [listed])
        assert _cape(service, "slow-to-list").submit(sample) == "8"

    def test_a_job_cancelled_while_the_tasks_are_listed_posts_nothing_again(
        self, sample: Path
    ) -> None:
        service = _Service([DROPPED, _posted(9)], [_tasks()])
        budget = FetchBudget(
            deadline=float("inf"),
            sleep=service.slept.append,
            cancelled=lambda: "GET" in service.asked,
        )
        cancelled = "the job was cancelled, and the file is not posted again"
        with fetch_budget(budget), pytest.raises(SandboxError, match=cancelled):
            _cape(service, "cancelled").submit(sample)
        assert service.asked == ["POST", "GET"]

    def test_no_lookup_follows_a_post_that_was_not_sent(self, sample: Path) -> None:
        service = _Service([REFUSED, _posted(9)], [_tasks((8, NOW))])
        assert _cape(service, "refused").submit(sample) == "9"
        assert service.asked == ["POST", "POST"]


class TestTheTaskIsKnownToBeThePosts:
    """One that may be another post's is not taken: the file is posted again, and that is said."""

    FORM: dict[str, Any] = {"package": "exe", "options": "arguments=/mine", "timeout": 300}

    def _taken(
        self, sample: Path, listed: Any, *, note: str = TASK_BY_FORM_NOTE, **form: Any
    ) -> str | None:
        """The listed task the submission goes on with, noted as known by its form alone but
        for ``note``; ``None`` where it posts again."""
        service = _Service([SLOW, _posted(99)], [listed])
        client = _cape(service, uuid.uuid4().hex)
        task = client.submit(sample, **(form or self.FORM))
        assert service.asked == ["POST", "GET", *(["POST"] if task == "99" else [])]
        assert client.submission_note(task) == (SECOND_SUBMISSION_NOTE if task == "99" else note)
        return None if task == "99" else task

    @pytest.mark.parametrize("custom", ["absent", None, "", "another post's"])
    def test_a_task_of_another_form_is_not_taken(self, sample: Path, custom: str | None) -> None:
        def listed(_sent: Form) -> dict[str, Any]:
            other = _row(7, {}, package="dll", options="arguments=/other", timeout=30)
            return {"data": [_silent(other) if custom == "absent" else {**other, "custom": custom}]}

        assert self._taken(sample, listed) is None

    @pytest.mark.parametrize("custom", [None, "", "00000000-0000-4000-8000-000000000007"])
    def test_nor_is_one_of_the_same_form_that_another_post_made(
        self, sample: Path, custom: str | None
    ) -> None:
        listed = [lambda sent: {"data": [_row(7, sent, custom=custom)]}]
        assert self._taken(sample, listed[0]) is None

    def test_the_one_that_gives_the_mark_back_is_whatever_became_of_its_form(
        self, sample: Path
    ) -> None:
        """CAPE picks a package's variant, names an export and tags the architecture itself."""

        def listed(sent: Form) -> dict[str, Any]:
            made = _row(
                8,
                sent,
                added_on=_added(timedelta(hours=-9, minutes=-30)),
                package="regsvr",
                options=f"{sent['options']},function=Run",
                machine="win10-1",
                tags=["x64"],
            )
            return {"data": [_row(9, sent, custom=""), made, _row(7, sent, custom="lab")]}

        assert self._taken(sample, listed, note="") == "8"

    def test_of_several_one_post_made_the_first_is(self, sample: Path) -> None:
        listed = [lambda sent: {"data": [_row(i, sent) for i in (10, 9, 8)]}]
        assert self._taken(sample, listed[0], note="") == "8"

    def test_the_mark_is_random_and_one_submission_s(self, sample: Path) -> None:
        service = _Service([DROPPED, _posted(1), _posted(2)], [_tasks()])
        client = _cape(service, "marked")
        assert [client.submit(sample), client.submit(sample)] == ["1", "2"]
        first, again, other = (form["custom"] for form in service.sent)
        assert first == again != other
        for mark in (first, other):
            assert str(uuid.UUID(mark)) == mark and uuid.UUID(mark).version == 4

    WHOLE: dict[str, Any] = {
        "package": "exe",
        "platform": "windows",
        "machine": "win10-1",
        "tags": "x64,office",
        "options": "free=yes,arguments=/mine",
        "timeout": 300,
        "extra_fields": {"memory": "1", "priority": "2"},
    }

    @pytest.mark.parametrize("same", [{}, {"options": "arguments=/mine,free=yes"}])
    def test_where_the_tasks_give_no_mark_back_every_field_a_task_states_must_agree(
        self, sample: Path, same: dict[str, Any]
    ) -> None:
        listed = [lambda sent: {"data": [_silent(_row(8, sent, **same))]}]
        assert self._taken(sample, listed[0], **self.WHOLE) == "8"

    @pytest.mark.parametrize(
        "other",
        [
            {"package": "dll"},
            {"platform": "linux"},
            {"machine": "win7-1"},
            {"machine": None},
            {"timeout": 30},
            {"priority": 1},
            {"memory": False},
            {"tags": ["x86", "office"]},
            {"tags": ["x64"]},
            {"options": "free=yes,arguments=/other"},
            {"options": "arguments=/mine"},
            {"options": "free=yes,arguments=/mine,route=tor"},
        ],
        ids=str,
    )
    def test_one_that_states_another_value_is_not_the_post_s(
        self, sample: Path, other: dict[str, Any]
    ) -> None:
        listed = [lambda sent: {"data": [_silent(_row(7, sent, **other))]}]
        assert self._taken(sample, listed[0], **self.WHOLE) is None

    def test_nor_is_one_run_with_options_where_none_were_sent(self, sample: Path) -> None:
        listed = [lambda sent: {"data": [_silent(_row(7, sent, options="arguments=/other"))]}]
        assert self._taken(sample, listed[0], package="exe") is None

    def test_one_of_another_form_leaves_the_post_s_own_the_only_one(self, sample: Path) -> None:
        def listed(sent: Form) -> dict[str, Any]:
            return {"data": [_silent(_row(9, sent, timeout=30)), _silent(_row(8, sent))]}

        assert self._taken(sample, listed) == "8"

    def test_a_mark_the_operator_s_options_set_is_sent_as_it_is(self, sample: Path) -> None:
        """It is one field more to agree, and names no post: the time must fit too."""

        def listed(sent: Form) -> dict[str, Any]:
            assert sent["custom"] == "lab"
            return {"data": [_row(7, sent, custom=""), _row(8, sent), _row(6, sent, added_on=OLD)]}

        OLD = _added(LONG_AGO)
        own = {"extra_fields": {"custom": "lab"}}
        assert self._taken(sample, listed, **own) == "8"
        two = [lambda sent: {"data": [_row(7, sent), _row(8, sent)]}]
        assert self._taken(sample, two[0], **own) is None

    @pytest.mark.parametrize(("marked", "taken"), [(True, "8"), (False, None)])
    def test_beside_another_post_of_the_file_only_the_mark_tells(
        self, sample: Path, marked: bool, taken: str | None
    ) -> None:
        import hashlib

        def listed(sent: Form) -> dict[str, Any]:
            row = _row(8, sent)
            return {"data": [row if marked else _silent(row)]}

        service = _Service([SLOW, _posted(99)], [listed])
        client = _cape(service, f"beside-{marked}")
        digest = hashlib.sha256(sample.read_bytes()).hexdigest()
        with _in_flight(f"{client._base_url}#{digest}"):
            assert client.submit(sample) == (taken or "99")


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
