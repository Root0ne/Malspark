"""Once its job is cancelled the triage pack starts no further step, and no step waits in vain.

The pack asks before each step and before each call one makes. A step that
claimed a detonation releases every claim when it ends, however it ends: one it
never started is another step's to take, or says it was not run where the job
was cancelled, and a step waiting for it stops with the job.
"""

from __future__ import annotations

import asyncio
import threading
from pathlib import Path
from typing import Any

import pytest

from malspark.core import config as config_module
from malspark.core.cancellation import Cancellation, JobCancelled, bound
from malspark.pipeline import detonations as dt
from malspark.providers.detonation import DetonationRecord
from malspark.providers.detonation_requests import ACCEPTED, DetonationRequest
from tests.unit.pipeline.test_a_later_detonation_is_read_by_the_platform import (
    container_with_a_pending_request,
)
from tests.unit.pipeline.test_a_server_s_tools_are_pack_steps_by_their_declared_kind import (
    SERVERS,
    _Calls,
    _pack,
    _settings,
)


class TestThePack:
    @pytest.fixture
    def settings(self, monkeypatch: pytest.MonkeyPatch) -> Any:
        settings = _settings(*SERVERS)
        monkeypatch.setattr(config_module, "_settings_instance", settings)
        return settings

    def test_no_step_starts_after_the_cancel(self, tmp_path: Path, settings: Any) -> None:
        job = Cancellation()

        class _CancelsFirst(_Calls):
            def __call__(self, *args: Any) -> Any:
                answer = super().__call__(*args)
                job.cancel("the operator cancelled the job")
                return answer

        calls = _CancelsFirst()
        with bound(job), pytest.raises(JobCancelled):
            _pack(tmp_path, settings, calls)
        assert len(calls.asked) == 1
        assert job.stopped_at.startswith("before the triage pack's step ")

    def test_a_job_that_goes_on_runs_every_step(self, tmp_path: Path, settings: Any) -> None:
        calls = _Calls()
        with bound(Cancellation()):
            _pack(tmp_path, settings, calls)
        assert len(calls.asked) > 1


def _with_two_requests() -> Any:
    container = container_with_a_pending_request()
    container.detonation_requests.append(
        DetonationRequest(
            number=2,
            agent="reversing",
            stage="analysis",
            arguments="-other",
            reason="a switch",
            cited_entries=["ev_0001"],
            state=ACCEPTED,
            detonation="d3",
        )
    )
    container.cancellation = Cancellation()
    return container


class TestAClaimedDetonation:
    def test_one_never_started_is_released_and_says_so(self) -> None:
        container = _with_two_requests()

        async def _cancelled(record: DetonationRecord) -> None:
            container.cancellation.cancel("the operator cancelled the job")
            await asyncio.sleep(60)

        container.detonator = _cancelled
        with pytest.raises(JobCancelled):
            asyncio.run(dt.carry_out(container, {}, "judge"))
        second, third = container.detonations[1:]
        assert second.failure == "the job was cancelled while it was in flight"
        assert third.name == "d3" and third.running is False
        assert third.failure.startswith("not run: ")
        assert dt.in_flight(container) is False

    def _reads_fail_once(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The first step to read a detonation that came back fails on it."""
        reads, failed = dt.platform_reads, []

        def once(*args: Any) -> Any:
            if not failed:
                failed.append(True)
                raise RuntimeError("the reads failed")
            return reads(*args)

        monkeypatch.setattr(dt, "platform_reads", once)

    def test_one_whose_step_failed_is_a_later_step_s_to_carry_out(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        container = _with_two_requests()
        self._reads_fail_once(monkeypatch)

        with pytest.raises(RuntimeError):
            asyncio.run(dt.carry_out(container, {}, "dynamic_analyst"))
        assert [record.name for record in container.detonations[1:]] == ["d2"]
        assert dt.in_flight(container) is False
        (said,) = dt.further_detonation_reasons(container)
        assert "d3" in said and "was accepted and not carried out" in said

        made = asyncio.run(dt.carry_out(container, {}, "judge"))
        assert [(record.name, record.step) for record in made] == [("d3", "judge")]
        assert made[0].reported and dt.further_detonation_reasons(container) == []

    def test_a_step_that_waited_for_one_given_back_carries_it_out(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        container = _with_two_requests()
        self._reads_fail_once(monkeypatch)

        async def both() -> Any:
            waited: list[DetonationRecord] = []
            failing = asyncio.ensure_future(dt.carry_out(container, {}, "dynamic_analyst"))
            await asyncio.sleep(0)
            made = await dt.carry_out(container, {}, "judge", None, waited)
            with pytest.raises(RuntimeError):
                await failing
            return made, waited

        made, waited = asyncio.run(asyncio.wait_for(both(), 30))
        assert [record.name for record in waited] == ["d2"]
        assert [(record.name, record.step) for record in made] == [("d3", "judge")]

    def test_a_step_waiting_for_another_s_stops_with_the_job(self) -> None:
        container = _with_two_requests()
        # Another step holds both claims and never gives them back.
        claimed, waiting = dt._claim(container, {}, "dynamic_analyst")
        assert [record.name for record, _done in claimed] == ["d2", "d3"] and waiting == []
        threading.Timer(0.3, container.cancellation.cancel, args=("cancelled",)).start()

        async def waits() -> None:
            await asyncio.wait_for(dt.carry_out(container, {}, "judge"), 10)

        try:
            with pytest.raises(JobCancelled):
                asyncio.run(waits())
        finally:
            for _record, done in claimed:
                done.set()
