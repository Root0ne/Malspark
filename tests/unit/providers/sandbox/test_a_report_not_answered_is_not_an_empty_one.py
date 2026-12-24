"""A report the sandbox holds and did not hand over is asked again, then stated as lost.

The main report is retried as the packet capture is, inside the job's sandbox
deadline. A behavioural task's report is left out silently only where the
sandbox answers that it has none; any other failure that lasts is a stated
degradation naming the task, and the lists only that task could have filled
are unavailable, never empty.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import SecretStr

from malspark.analysis.sandbox_sections import Sections, listed_unavailable
from malspark.core.config import Settings
from malspark.loaders.cape2_client import CAPEv2Client
from malspark.loaders.sandbox_client import SandboxError
from malspark.providers.errors import ArtefactFetchFailed, ProviderError
from malspark.providers.sandbox.rest import RestSandboxProvider
from malspark.providers.sandbox.triage import FetchBudget, TriageSandboxProvider, fetch_budget
from malspark.providers.sandbox_tools import sandbox_network
from malspark.schemas.sandbox_document import sandbox_document
from malspark.schemas.sandbox_report import reader_of

FIX = Path(__file__).resolve().parents[3] / "fixtures" / "sandbox"
TASK = json.loads((FIX / "triage_report_behavioral1.json").read_text())
OVERVIEW = {
    "sample": {"id": "s1", "sha256": "a" * 64},
    "tasks": [
        {"name": "behavioral1", "kind": "behavioral"},
        {"name": "behavioral2", "kind": "behavioral"},
    ],
}


def _triage(answers: dict[str, list[Any]], seen: list[str] | None = None) -> TriageSandboxProvider:
    """A provider whose reports answer ``answers`` in turn, the last one for good."""
    cfg = Settings(_env_file=None)
    cfg.sandbox.triage.api_token = SecretStr("not-a-real-token")

    def handler(request: httpx.Request) -> httpx.Response:
        name = request.url.path.split("/samples/s1/")[-1].split("/")[0]
        if seen is not None:
            seen.append(name)
        held = answers[name]
        answer = held.pop(0) if len(held) > 1 else held[0]
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, int):
            return httpx.Response(answer, json={"error": "NOT_NOW"})
        return httpx.Response(200, json=answer)

    provider = TriageSandboxProvider.from_settings(cfg)
    provider._http = httpx.Client(
        base_url=cfg.sandbox.triage.base_url, transport=httpx.MockTransport(handler)
    )
    provider._sleep = lambda _s: None
    return provider


class TestATaskReport:
    @pytest.mark.parametrize("first", [429, 500, 502, 503, httpx.ReadTimeout("slow")])
    def test_a_transient_failure_is_asked_again(self, first: Any) -> None:
        run = _triage(
            {"overview.json": [OVERVIEW], "behavioral1": [TASK], "behavioral2": [first, TASK]}
        ).fetch("s1")
        assert run.report.unread == []
        assert len(run.report.processes) == 2 * len(TASK["processes"])

    @pytest.mark.parametrize(
        ("answer", "cause"),
        [(503, "HTTP 503"), (401, "HTTP 401"), ([1], "no usable JSON")],
    )
    def test_a_lasting_failure_is_stated_and_names_the_task(self, answer: Any, cause: str) -> None:
        run = _triage(
            {"overview.json": [OVERVIEW], "behavioral1": [TASK], "behavioral2": [answer]}
        ).fetch("s1")
        assert run.status == "reported"
        assert [row["reason"] for row in run.report.unread] == [
            f"behavioural task report behavioral2 not fetched ({cause})"
        ]
        # What the other task saw is kept, and its lists are not denied.
        assert len(run.report.processes) == len(TASK["processes"])
        assert "processes" not in run.report.unavailable

    def test_the_lists_only_the_lost_task_could_fill_are_unavailable(self) -> None:
        run = _triage(
            {"overview.json": [OVERVIEW], "behavioral1": [{"task": {}}], "behavioral2": [503]}
        ).fetch("s1")
        assert {"processes", "dropped_files", "dns", "http", "tcp"} <= set(run.report.unavailable)
        document, by = sandbox_document(run.report), reader_of(run.report)
        sections = Sections(document, by).sections
        assert listed_unavailable(sections["processes"].no)
        # The two lists no Triage report fills stay as they were.
        assert {part.kind for part in sections["network"].parts} == {"icmp", "tls"}
        assert "dns" not in sandbox_network(document, normalised_by=by)

    def test_a_task_with_no_report_is_left_out_as_before(self) -> None:
        seen: list[str] = []
        run = _triage(
            {"overview.json": [OVERVIEW], "behavioral1": [TASK], "behavioral2": [404]}, seen
        ).fetch("s1")
        assert run.report.unread == []
        assert "processes" not in run.report.unavailable
        assert seen.count("behavioral2") == 1

    def test_a_cancelled_job_is_not_a_lost_report(self) -> None:
        provider = _triage(
            {"overview.json": [OVERVIEW], "behavioral1": [TASK], "behavioral2": [TASK]}
        )
        with (
            fetch_budget(FetchBudget(deadline=1e9, now=lambda: 0.0, cancelled=lambda: True)),
            pytest.raises(ArtefactFetchFailed, match="cancelled"),
        ):
            provider.fetch("s1")

    def test_no_wait_passes_the_deadline(self) -> None:
        clock = [0.0]
        slept: list[float] = []

        def sleep(seconds: float) -> None:
            slept.append(seconds)
            clock[0] += seconds

        provider = _triage(
            {"overview.json": [OVERVIEW], "behavioral1": [503], "behavioral2": [TASK]}
        )
        with fetch_budget(FetchBudget(deadline=4.0, now=lambda: clock[0], sleep=sleep)):
            run = provider.fetch("s1")
        assert sum(slept) <= 4.0
        assert run.report.unread[0]["reason"].endswith("(deadline)")
        # A report not asked for yet is still asked for once.
        assert run.report.processes


def _rest(answers: list[Any]) -> RestSandboxProvider:
    cfg = Settings(_env_file=None)
    cfg.sandbox.provider = "rest"
    cfg.sandbox.rest.base_url = "https://xyz.example/api"

    def handler(request: httpx.Request) -> httpx.Response:
        answer = answers.pop(0) if len(answers) > 1 else answers[0]
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, int):
            return httpx.Response(answer, text="busy")
        return httpx.Response(200, json=answer)

    provider = RestSandboxProvider.from_settings(cfg)
    provider._http = httpx.Client(
        base_url="https://xyz.example/api", transport=httpx.MockTransport(handler)
    )
    provider._sleep = lambda _s: None
    return provider


def _cape(answers: list[Any]) -> CAPEv2Client:
    def handler(request: httpx.Request) -> httpx.Response:
        answer = answers.pop(0) if len(answers) > 1 else answers[0]
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, int):
            return httpx.Response(answer, text="busy")
        return httpx.Response(200, json=answer)

    client = CAPEv2Client(base_url="http://cape.invalid", api_token="t")
    client._http = httpx.Client(
        base_url="http://cape.invalid", transport=httpx.MockTransport(handler)
    )
    client._sleep = lambda _s: None
    return client


class TestTheMainReport:
    @pytest.mark.parametrize("first", [429, 502, 503, httpx.ReadTimeout("slow")])
    def test_a_transient_failure_is_asked_again(self, first: Any) -> None:
        assert _cape([first, {"info": {"id": 7}}]).fetch_report("7").report["info"] == {"id": 7}
        assert _rest([first, {"a": 1}]).fetch("7").raw == {"a": 1}
        answers = {"overview.json": [first, {**OVERVIEW, "tasks": []}]}
        assert _triage(answers).fetch("s1").raw["sample"]["id"] == "s1"

    def test_a_lasting_failure_keeps_the_sandbox_s_own_words(self) -> None:
        with pytest.raises(SandboxError, match=r"fetch_report failed \(HTTP 502\): busy"):
            _cape([502]).fetch_report("7")
        with pytest.raises(SandboxError, match="Report request failed: slow"):
            _cape([httpx.ReadTimeout("slow")]).fetch_report("7")
        with pytest.raises(ProviderError, match=r"report fetch failed \(HTTP 502\): busy"):
            _rest([502]).fetch("7")
        with pytest.raises(ProviderError, match=r"overview fetch failed \(HTTP 503\): NOT_NOW"):
            _triage({"overview.json": [503]}).fetch("s1")

    def test_a_refusal_is_not_asked_again(self) -> None:
        answers: list[Any] = [403, {"info": {}}]
        with pytest.raises(SandboxError, match="HTTP 403"):
            _cape(answers).fetch_report("7")
        assert len(answers) == 1

    def test_a_passed_deadline_ends_it_with_the_failure_met(self) -> None:
        provider = _rest([502])
        with (
            fetch_budget(FetchBudget(deadline=0.0, now=lambda: 1.0, sleep=lambda _s: None)),
            pytest.raises(ProviderError, match="HTTP 502"),
        ):
            provider.fetch("7")
