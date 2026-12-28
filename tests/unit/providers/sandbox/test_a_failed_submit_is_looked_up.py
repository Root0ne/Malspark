"""A submission Triage did not answer for is looked up before the file is posted again.

A dropped connection and a gateway's 502, 503 or 504 do not say whether the
file was taken. The account's own samples do: the one this post made is gone on
with, and where there is none the file is posted once more. Where they cannot
be listed nothing is posted again. Offline, on a mocked transport; synthetic
bytes only.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import SecretStr

from malspark.core.config import Settings
from malspark.providers.errors import ProviderError
from malspark.providers.sandbox.triage import (
    ARTEFACT_FETCH_ATTEMPTS,
    FetchBudget,
    TriageSandboxProvider,
    fetch_budget,
)
from malspark.providers.submission import SECOND_SUBMISSION_NOTE

POSTED = datetime(2026, 9, 7, 15, 15, 0, tzinfo=UTC)
BYTES = b"MZ" + b"\0" * 64
SHA = hashlib.sha256(BYTES).hexdigest()
DROPPED = httpx.RemoteProtocolError("dropped")
NONE_LISTED: dict[str, Any] = {"data": []}
UNKNOWN = "whether Triage took the file is unknown, and it is not posted again"


def _listed(*ids: str) -> dict[str, Any]:
    """An owned-samples answer holding one sample of the file per id, each made just now."""
    when = (POSTED + timedelta(seconds=5)).isoformat()
    return {"data": [{"id": i, "sha256": SHA, "submitted": when} for i in ids]}


class _Triage:
    """The service: each post and each listing answered in turn, the last answer for good."""

    def __init__(self, posts: list[Any], listings: list[Any]) -> None:
        self._answers = {"POST": posts, "GET": listings}
        self.asked: list[str] = []
        self.slept: list[float] = []
        cfg = Settings(_env_file=None)
        cfg.sandbox.triage.api_token = SecretStr("not-a-real-token")
        self.provider = TriageSandboxProvider.from_settings(cfg)
        self.provider._http = httpx.Client(
            base_url=cfg.sandbox.triage.base_url, transport=httpx.MockTransport(self._answer)
        )
        self.provider._sleep = self.slept.append
        self.provider._now_utc = lambda: POSTED  # type: ignore[method-assign]

    def _answer(self, request: httpx.Request) -> httpx.Response:
        self.asked.append(request.method)
        held = self._answers[request.method]
        answer = held.pop(0) if len(held) > 1 else held[0]
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, httpx.Response):
            return answer
        if isinstance(answer, int):
            return httpx.Response(answer, text="<html>bad gateway</html>")
        return httpx.Response(200, json=answer)


def _sample(tmp_path: Path) -> Path:
    path = tmp_path / "sample.exe"
    path.write_bytes(BYTES)
    return path


class TestAGatewayError:
    @pytest.mark.parametrize("status", [502, 503, 504])
    def test_the_sample_it_took_is_gone_on_with(self, tmp_path: Path, status: int) -> None:
        service = _Triage([status], [_listed(f"taken-behind-{status}")])
        assert service.provider.submit(_sample(tmp_path)) == f"taken-behind-{status}"
        assert service.asked == ["POST", "GET"]
        assert service.slept == [2.0]
        assert service.provider.submission_note(f"taken-behind-{status}") == ""

    def test_a_sample_listed_a_little_late_is_found(self, tmp_path: Path) -> None:
        service = _Triage([502], [NONE_LISTED])
        listings = service._answers["GET"]

        def listed_by_now(_seconds: float) -> None:
            listings[:] = [_listed("listed-after-the-wait")]

        service.provider._sleep = listed_by_now
        assert service.provider.submit(_sample(tmp_path)) == "listed-after-the-wait"
        assert service.asked.count("POST") == 1

    @pytest.mark.parametrize("status", [502, 503, 504])
    def test_a_file_it_did_not_take_is_posted_once_more(self, tmp_path: Path, status: int) -> None:
        service = _Triage([status, {"id": f"second-after-{status}"}], [NONE_LISTED])
        assert service.provider.submit(_sample(tmp_path)) == f"second-after-{status}"
        assert service.asked == ["POST", "GET", "POST"]
        assert service.slept == [2.0]
        # The first may still be listed later.
        noted = service.provider.submission_note(f"second-after-{status}")
        assert noted == SECOND_SUBMISSION_NOTE

    def test_twice_ends_the_submission(self, tmp_path: Path) -> None:
        service = _Triage([502, 504], [NONE_LISTED])
        with pytest.raises(ProviderError) as failed:
            service.provider.submit(_sample(tmp_path))
        assert service.asked == ["POST", "GET", "POST", "GET"]
        said = str(failed.value)
        assert "HTTP 502" in said and "posted once more" in said and "HTTP 504" in said

    def test_the_sample_the_second_post_made_is_gone_on_with(self, tmp_path: Path) -> None:
        service = _Triage([502], [NONE_LISTED, _listed("taken-the-second-time")])
        assert service.provider.submit(_sample(tmp_path)) == "taken-the-second-time"
        assert service.asked == ["POST", "GET", "POST", "GET"]
        noted = service.provider.submission_note("taken-the-second-time")
        assert noted == SECOND_SUBMISSION_NOTE

    @pytest.mark.parametrize(("asked", "waited"), [("7", 7.0), ("0", 2.0), ("86400", 60.0)])
    def test_the_wait_it_asks_for_is_kept(self, tmp_path: Path, asked: str, waited: float) -> None:
        busy = httpx.Response(503, headers={"Retry-After": asked})
        service = _Triage([busy, {"id": f"after-a-wait-of-{asked}"}], [NONE_LISTED])
        service.provider.submit(_sample(tmp_path))
        assert service.slept == [waited]

    @pytest.mark.parametrize("status", [400, 401, 404, 429, 500, 501])
    def test_any_other_error_is_final_at_once(self, tmp_path: Path, status: int) -> None:
        service = _Triage([status], [NONE_LISTED])
        with pytest.raises(ProviderError, match=rf"submit failed \(HTTP {status}\)"):
            service.provider.submit(_sample(tmp_path))
        assert service.asked == ["POST"]

    def test_a_refusal_of_the_second_post_is_said_as_it_is(self, tmp_path: Path) -> None:
        service = _Triage([502, 401], [NONE_LISTED])
        with pytest.raises(ProviderError, match=r"^Triage submit failed \(HTTP 401\)"):
            service.provider.submit(_sample(tmp_path))
        assert service.asked == ["POST", "GET", "POST"]


@pytest.mark.parametrize("first", [502, DROPPED], ids=["gateway", "dropped"])
class TestALookupThatFails:
    @pytest.mark.parametrize(
        ("listing", "cause", "tries"),
        [
            (502, "HTTP 502", ARTEFACT_FETCH_ATTEMPTS),
            (httpx.ReadTimeout("slow"), "ReadTimeout", ARTEFACT_FETCH_ATTEMPTS),
            (403, "HTTP 403", 1),
            ({"samples": []}, "no list of samples", 1),
            ([1], "no list of samples", 1),
            (httpx.Response(200, text="<html>"), "no list of samples", 1),
        ],
    )
    def test_nothing_is_posted_again(
        self,
        tmp_path: Path,
        caplog: pytest.LogCaptureFixture,
        first: Any,
        listing: Any,
        cause: str,
        tries: int,
    ) -> None:
        caplog.set_level(logging.WARNING)
        service = _Triage([first, {"id": "never-asked-for"}], [listing])
        with pytest.raises(ProviderError) as failed:
            service.provider.submit(_sample(tmp_path))
        assert service.asked == ["POST", *["GET"] * tries]
        assert str(failed.value).startswith("Triage submit failed")
        assert f"could not be listed ({cause}), so {UNKNOWN}" in str(failed.value)
        assert f"list of owned samples not fetched ({cause})" in caplog.text

    def test_one_that_passes_is_asked_again(self, tmp_path: Path, first: Any) -> None:
        name = f"listed-the-second-time-{type(first).__name__}"
        service = _Triage([first], [502, _listed(name)])
        assert service.provider.submit(_sample(tmp_path)) == name
        assert service.asked == ["POST", "GET", "GET"]

    def test_an_empty_answer_is_none(self, tmp_path: Path, first: Any) -> None:
        service = _Triage([first, {"id": "posted-again"}], [{"data": None}])
        assert service.provider.submit(_sample(tmp_path)) == "posted-again"


REFUSED = [httpx.ConnectError("refused"), httpx.ConnectTimeout("no route")]


@pytest.mark.parametrize("refused", REFUSED, ids=["refused", "timeout"])
class TestAConnectionNeverMade:
    """The file was not sent, so no sample is its: nothing is looked up, and it is posted again."""

    def test_a_sample_of_the_same_file_is_not_taken_for_it(
        self, tmp_path: Path, refused: Exception
    ) -> None:
        name = f"reached-the-second-time-{type(refused).__name__}"
        service = _Triage([refused, {"id": name}], [_listed("another-process-s")])
        assert service.provider.submit(_sample(tmp_path)) == name
        assert service.asked == ["POST", "POST"]
        assert service.provider.submission_note(name) == ""

    def test_never_says_the_service_was_not_reached(
        self, tmp_path: Path, refused: Exception
    ) -> None:
        service = _Triage([refused], [refused])
        with pytest.raises(ProviderError) as failed:
            service.provider.submit(_sample(tmp_path))
        assert service.asked == ["POST"] * ARTEFACT_FETCH_ATTEMPTS
        assert "the service could not be reached" in str(failed.value)
        assert "unknown" not in str(failed.value)

    def test_after_a_post_that_was_sent_it_is_unknown(
        self, tmp_path: Path, refused: Exception
    ) -> None:
        service = _Triage([502, refused], [NONE_LISTED, refused])
        with pytest.raises(ProviderError, match=UNKNOWN):
            service.provider.submit(_sample(tmp_path))
        assert service.asked.count("POST") == 2

    def test_a_cancel_in_the_wait_posts_nothing(self, tmp_path: Path, refused: Exception) -> None:
        service = _Triage([refused], [refused])
        slept: list[float] = []
        budget = FetchBudget(
            deadline=float("inf"), sleep=slept.append, cancelled=lambda: len(slept) > 1
        )
        with fetch_budget(budget), pytest.raises(ProviderError, match="the job was cancelled"):
            service.provider.submit(_sample(tmp_path))
        assert service.asked == ["POST", "POST"]


class TestACancel:
    def _cancelled_in_wait(self, service: _Triage, tmp_path: Path, wait: int) -> str:
        held: list[float] = []
        budget = FetchBudget(
            deadline=float("inf"), sleep=held.append, cancelled=lambda: len(held) >= wait
        )
        with fetch_budget(budget), pytest.raises(ProviderError) as failed:
            service.provider.submit(_sample(tmp_path))
        assert len(held) == wait and service.slept == []
        return str(failed.value)

    def test_while_waiting_to_post_again_posts_nothing(self, tmp_path: Path) -> None:
        service = _Triage([502], [NONE_LISTED])
        said = self._cancelled_in_wait(service, tmp_path, 1)
        assert service.asked == ["POST"]
        assert said.endswith("the job was cancelled, and the file is not posted again")

    def test_while_waiting_to_list_again_posts_nothing(self, tmp_path: Path) -> None:
        service = _Triage([502], [502])
        said = self._cancelled_in_wait(service, tmp_path, 2)
        assert service.asked == ["POST", "GET"]
        assert f"(cancelled), so {UNKNOWN}" in said

    def test_the_job_s_cancel_at_the_listing_posts_nothing(self, tmp_path: Path) -> None:
        from tests.unit.pipeline.test_a_sandbox_naming_another_target_is_told import _app

        service = _Triage([502], [NONE_LISTED])
        app = _app(service.provider)
        answer = service._answer

        def cancel_at_the_listing(request: httpx.Request) -> httpx.Response:
            answered = answer(request)
            if request.method == "GET":
                app.container.cancellation.cancel("stopped")
            return answered

        service.provider._http = httpx.Client(
            base_url="https://triage.example", transport=httpx.MockTransport(cancel_at_the_listing)
        )
        assert asyncio.run(app._submit_to_sandbox(str(_sample(tmp_path)))) is None
        assert service.asked == ["POST", "GET"]
        assert service.slept == []
