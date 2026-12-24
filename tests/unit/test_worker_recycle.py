"""The worker must release what it borrowed, and leave when it gets too big.

Two independent guarantees, both added after a live session in which the host
hard-locked and a later analysis crawled for 25 minutes against a full swap:

* **Teardown.** ``run_analysis`` closes the app in a ``finally``, so the MCP
  toolkits and their subprocesses are released whether the job succeeded,
  failed, or returned early because the user cancelled it. The early-return
  path is the one worth pinning — it is easy to write a teardown that only
  covers the two obvious exits.
* **Recycle.** ``after_job_end`` exits the process when RSS is past its
  ceiling. It has to fire only above the threshold, and it must hold the
  worker's one slot until the stop reaches it, so no further job starts.
"""

from __future__ import annotations

import asyncio
import os
import signal
from unittest.mock import patch

import pytest

from app.worker import analysis_worker


class TestRecycleFiresOnlyWhenBloated:
    @pytest.mark.asyncio
    async def test_a_small_worker_is_left_alone(self) -> None:
        with (
            patch("malspark.core.memprobe.rss_mb", return_value=1200.0),
            patch("os.kill") as kill,
        ):
            await analysis_worker._recycle_if_bloated({})
        kill.assert_not_called()

    @pytest.mark.asyncio
    async def test_a_bloated_worker_signals_itself_and_keeps_its_slot(self) -> None:
        """The hook does not return until arq's stop cancels it, and then not as cancelled.

        arq gives the slot back once this returns, and it may already be
        waiting for it with the next job.
        """
        with (
            patch("malspark.core.memprobe.rss_mb", return_value=9001.0),
            patch("os.kill") as kill,
        ):
            hook = asyncio.create_task(analysis_worker._recycle_if_bloated({}))
            await asyncio.wait({hook}, timeout=0.05)
            assert not hook.done(), "the slot is held until the worker is stopped"
            hook.cancel()
            await asyncio.wait({hook}, timeout=5)

        # SIGTERM, not SIGKILL: arq's handler runs on_shutdown, which closes the
        # database engine and the Redis pool.
        kill.assert_called_once_with(os.getpid(), signal.SIGTERM)
        # arq gathers its jobs before on_shutdown; a cancelled one would skip it.
        assert hook.done() and not hook.cancelled()

    @pytest.mark.asyncio
    async def test_an_unread_rss_says_once_that_the_ceiling_is_not_applied(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """No reading is not a small worker: the ceiling that cannot be held is said."""
        import logging
        import threading

        monkeypatch.setattr(analysis_worker, "_RSS_UNREAD_SAID", threading.Event())
        with (
            patch("malspark.core.memprobe.rss_mb", return_value=None),
            patch("os.kill") as kill,
            caplog.at_level(logging.WARNING),
        ):
            await analysis_worker._recycle_if_bloated({})
            await analysis_worker._recycle_if_bloated({})

        kill.assert_not_called()
        said = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
        expected = analysis_worker.RSS_CEILING_NOT_APPLIED.format(
            limit=analysis_worker._RSS_RESTART_MB
        )
        assert said == [expected]
        assert "is not applied" in said[0]

    def test_the_threshold_comes_from_the_environment(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Sized for a 30 GB host that also runs a 15 GB model. A bigger box
        should raise it with an env var, not a patch."""
        import importlib

        monkeypatch.setenv("WORKER_RSS_RESTART_MB", "12345")
        reloaded = importlib.reload(analysis_worker)
        try:
            assert reloaded._RSS_RESTART_MB == 12345.0
        finally:
            monkeypatch.delenv("WORKER_RSS_RESTART_MB", raising=False)
            importlib.reload(analysis_worker)

    def test_the_hook_is_actually_wired_into_arq(self) -> None:
        """arq reads hooks off WorkerSettings by name; a rename silently
        disables this, and nothing else would notice."""
        import inspect

        from arq.worker import Worker

        assert analysis_worker.WorkerSettings.after_job_end is analysis_worker._recycle_if_bloated
        assert "after_job_end" in inspect.signature(Worker.__init__).parameters, (
            "arq no longer accepts after_job_end — the recycle backstop is dead"
        )

    def test_max_jobs_is_documented_as_concurrency(self) -> None:
        """It reads like a recycle counter and is not one. The comment is the
        only thing stopping the next reader from 'fixing' the leak with it."""
        import inspect

        source = inspect.getsource(analysis_worker.WorkerSettings)
        assert "CONCURRENCY" in source
