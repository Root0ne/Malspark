"""What ties a run to its own detonation: the id as the sandbox wrote it, and this post.

A task id is percent-encoded into a request and never rewritten; an answer
that names no id is a refusal, in the sandbox's words; and a post whose answer
was dropped is matched only to a submission made after it. No answer quoted in
a failure carries the credential, whole or cut.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import SecretStr

from malspark.core.config import Settings
from malspark.loaders.cape2_client import CAPEv2Client
from malspark.loaders.sandbox_client import SandboxError
from malspark.providers.errors import ProviderError
from malspark.providers.sandbox.rest import RestSandboxProvider
from malspark.providers.sandbox.triage import TriageSandboxProvider, url_path_segment
from tests.credential_shapes import lowercase_body


def _rest(handler: Any, token: str = "") -> RestSandboxProvider:
    cfg = Settings(_env_file=None)
    cfg.sandbox.provider = "rest"
    cfg.sandbox.rest.base_url = "https://xyz.example"
    if token:
        cfg.sandbox.rest.auth.token = SecretStr(token)
    provider = RestSandboxProvider.from_settings(cfg)
    provider._http = httpx.Client(
        base_url="https://xyz.example", transport=httpx.MockTransport(handler)
    )
    provider._sleep = lambda _s: None
    return provider


def _triage(handler: Any, token: str = "not-a-real-token") -> TriageSandboxProvider:
    cfg = Settings(_env_file=None)
    cfg.sandbox.triage.api_token = SecretStr(token)
    provider = TriageSandboxProvider.from_settings(cfg)
    provider._http = httpx.Client(
        base_url=cfg.sandbox.triage.base_url, transport=httpx.MockTransport(handler)
    )
    provider._sleep = lambda _s: None
    return provider


def _sample(tmp_path: Path) -> tuple[Path, str]:
    path = tmp_path / "sample.exe"
    path.write_bytes(b"MZ" + b"\0" * 64)
    return path, hashlib.sha256(path.read_bytes()).hexdigest()


class TestTheTaskId:
    @pytest.mark.parametrize(
        ("task_id", "sent"),
        [
            ("NjY0MTI6MTcwMA==", b"NjY0MTI6MTcwMA%3D%3D"),
            ("abc:100", b"abc%3A100"),
            ("_x_", b"_x_"),
            ("../../etc", b"..%2F..%2Fetc"),
            ("260901-abc", b"260901-abc"),
        ],
    )
    def test_it_is_encoded_and_not_rewritten(self, task_id: str, sent: bytes) -> None:
        asked: list[bytes] = []

        def handler(request: httpx.Request) -> httpx.Response:
            asked.append(request.url.raw_path)
            return httpx.Response(200, json={"status": "reported", "state": "reported"})

        provider = _rest(handler)
        provider.fetch(task_id)
        assert any(sent in path for path in asked), asked

    @pytest.mark.parametrize("task_id", ["", ".", ".."])
    def test_a_path_step_names_no_task(self, task_id: str) -> None:
        with pytest.raises(ProviderError, match="cannot be addressed"):
            url_path_segment(task_id)

    @pytest.mark.parametrize("value", [None, "", "  "])
    def test_an_answer_without_one_is_the_sandbox_s_refusal(
        self, tmp_path: Path, value: Any
    ) -> None:
        path, _sha = _sample(tmp_path)
        token = lowercase_body(32)
        answer = {"id": value, "error": "quota used up", "seen": token}
        provider = _rest(lambda _r: httpx.Response(200, json=answer), token)
        with pytest.raises(ProviderError, match="quota used up") as failed:
            provider.submit(path)
        assert token not in str(failed.value)


class TestADroppedPost:
    POSTED = datetime(2026, 9, 7, 15, 15, 0, tzinfo=UTC)

    def _submit(self, tmp_path: Path, listed: list[tuple[str, datetime]]) -> tuple[str, int]:
        path, sha = _sample(tmp_path)
        posts: list[int] = []

        def handler(request: httpx.Request) -> httpx.Response:
            if request.method == "POST":
                posts.append(1)
                if len(posts) == 1:
                    raise httpx.RemoteProtocolError("dropped", request=request)
                return httpx.Response(200, json={"id": "posted-again"})
            rows = [{"id": i, "sha256": sha, "submitted": w.isoformat()} for i, w in listed]
            return httpx.Response(200, json={"data": rows})

        provider = _triage(handler)
        provider._now_utc = lambda: self.POSTED  # type: ignore[method-assign]
        return provider.submit(path), len(posts)

    def test_a_submission_made_before_it_is_another_one(self, tmp_path: Path) -> None:
        earlier = ("another-job-s", self.POSTED - timedelta(minutes=8))
        assert self._submit(tmp_path, [earlier]) == ("posted-again", 2)

    def test_the_one_made_after_it_is_taken_once(self, tmp_path: Path) -> None:
        after = ("this-post-s-own", self.POSTED + timedelta(seconds=20))
        assert self._submit(tmp_path, [after]) == ("this-post-s-own", 1)
        # Held by a job now: the next dropped post of the same file is not it.
        assert self._submit(tmp_path, [after]) == ("posted-again", 2)


class TestAQuotedAnswer:
    """The credential is taken out before the text is cut, wherever the cut falls."""

    @pytest.mark.parametrize("before", range(160, 201, 8))
    def test_no_start_of_the_token_is_left(self, before: int) -> None:
        token = lowercase_body(40)
        body = "." * before + token + " tail"

        def refuse(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(403, text=body)

        said: list[str] = []
        for provider in (_rest(refuse, token), _triage(refuse, token)):
            with pytest.raises(ProviderError) as failed:
                provider.fetch("7")
            said.append(str(failed.value))
        cape = CAPEv2Client(base_url="http://cape.invalid", api_token=token)
        cape._http = httpx.Client(
            base_url="http://cape.invalid", transport=httpx.MockTransport(refuse)
        )
        with pytest.raises(SandboxError) as failed_cape:
            cape.fetch_report("7")
        said.append(str(failed_cape.value))
        with pytest.raises(SandboxError) as failed_poll:
            cape.wait_for_completion("7", timeout_seconds=5, poll_interval_seconds=1)
        said.append(str(failed_poll.value))
        with pytest.raises(SandboxError) as refused:
            cape.raise_for_envelope({"error": True, "error_value": body}, "x", cape._withheld())
        said.append(str(refused.value))
        for text in said:
            assert token[:6] not in text, text
