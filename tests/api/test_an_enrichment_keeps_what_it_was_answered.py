"""An enrichment that is stopped, or whose store meets an outage, keeps the answers it has."""

from __future__ import annotations

import asyncio
import copy
import uuid
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.worker import enrich_worker, lasting_store
from app.worker.enrich_worker import enrich_threat_intel

ANSWER = {"source": "intel", "malicious": 3}


class _Row:
    """The stored report as the database holds it: what a commit wrote, and nothing else."""

    def __init__(self, **network: Any) -> None:
        self.stored = {"network": network}
        self.commits = 0


class _Db:
    """Sessions over one :class:`_Row`; ``failures`` maps a commit's number to how it fails."""

    def __init__(self, row: _Row, failures: dict[int, tuple[Exception, bool]] | None = None):
        self.row = row
        self.failures = failures or {}
        self.sessions = 0

    def __call__(self) -> Any:
        self.sessions += 1
        report = MagicMock()
        report.id = uuid.uuid4()
        report.job_id = uuid.uuid4()
        report.malware_report = copy.deepcopy(self.row.stored)
        report.run_summary = None
        report.mitre_techniques = None
        report.ledger_seal = None
        changed: list[bool] = []

        async def _get(*_: Any, **kwargs: Any) -> Any:
            if kwargs.get("with_for_update"):
                changed.append(True)
            return report

        async def _commit() -> None:
            if not changed:
                return
            self.row.commits += 1
            failure, landed = self.failures.get(self.row.commits, (None, True))
            if landed:
                self.row.stored = copy.deepcopy(report.malware_report)
            if failure is not None:
                raise failure

        db = MagicMock()
        db.get = AsyncMock(side_effect=_get)
        db.commit = AsyncMock(side_effect=_commit)
        db.flush = AsyncMock()
        session = AsyncMock()
        session.__aenter__.return_value = db
        session.__aexit__.return_value = False
        return session


async def _enrich(db: _Db, lookups: Any, *, pause: float = 0.0) -> dict[str, Any]:
    values = {
        "enrichment_enabled": True,
        "enrichment_max_lookups": 25,
        "enrichment_sources": {},
        "enrichment_reputation_servers": False,
    }
    with (
        patch("malspark.enrichment.enrich_malware_report", new=AsyncMock(side_effect=lookups)),
        patch.object(
            enrich_worker.runtime_config, "get", AsyncMock(side_effect=lambda name: values[name])
        ),
        patch.object(enrich_worker.runtime_config, "get_secret", AsyncMock(return_value="")),
        patch.object(enrich_worker, "_get_memory_store", AsyncMock(return_value=None)),
        patch.object(enrich_worker, "_job_owner", AsyncMock(return_value=None)),
        patch.object(lasting_store, "STORE_RETRY_PAUSES", (pause,)),
    ):
        return await enrich_threat_intel(
            {"redis": AsyncMock(), "db_session": db}, str(uuid.uuid4())
        )


async def _answers_one(payload: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
    (await kwargs["on_ask"]("intel", "api.intel.example", "domain", ""))(True)
    payload["network"]["domains"][0]["reputation"] = dict(ANSWER)
    return payload


def _two_domains() -> _Row:
    return _Row(domains=[{"fqdn": "one.example"}, {"fqdn": "two.example"}], ips=[])


@pytest.mark.parametrize("ends", [asyncio.CancelledError, RuntimeError])
@pytest.mark.asyncio
async def test_a_stopped_enrichment_keeps_the_answers_it_received(ends: Any) -> None:
    row = _two_domains()
    row.stored["enrichment_not_asked"] = [
        {"kind": "domain", "value": "one.example", "questions": ["reputation"], "cap": 0},
        {"kind": "domain", "value": "two.example", "questions": ["reputation"], "cap": 0},
    ]

    async def _stops(payload: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        await _answers_one(payload, **kwargs)
        raise ends()

    if ends is asyncio.CancelledError:
        with pytest.raises(asyncio.CancelledError):
            await _enrich(_Db(row), _stops)
    else:
        assert (await _enrich(_Db(row), _stops))["status"] == "error"

    first, second = row.stored["network"]["domains"]
    assert first["reputation"] == ANSWER
    assert "reputation" not in second
    # What an earlier enrichment left unasked is still said, but for what is answered now.
    assert [r["value"] for r in row.stored["enrichment_not_asked"]] == ["two.example"]


@pytest.mark.asyncio
async def test_a_stopped_enrichment_keeps_that_a_source_has_answered_since() -> None:
    row = _two_domains()
    row.stored["network"]["domains"][0].update(
        reputation=dict(ANSWER), reputation_not_answered=["second"]
    )

    async def _second_answers(payload: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        (await kwargs["on_ask"]("second", "api.second.example", "domain", ""))(True)
        # Its record says less than the one held, which stays; it owes no answer.
        payload["network"]["domains"][0].pop("reputation_not_answered")
        raise RuntimeError

    assert (await _enrich(_Db(row), _second_answers))["status"] == "error"
    first = row.stored["network"]["domains"][0]
    assert first["reputation"] == ANSWER
    assert "reputation_not_answered" not in first


@pytest.mark.asyncio
async def test_a_short_outage_does_not_cost_the_answers() -> None:
    row = _two_domains()
    # The first commit marks the disclosure; the second is the answers'.
    db = _Db(row, {2: (ConnectionRefusedError("away"), False)})
    assert (await _enrich(db, _answers_one))["status"] == "ok"
    assert row.stored["network"]["domains"][0]["reputation"] == ANSWER
    assert row.commits == 3


@pytest.mark.asyncio
async def test_answers_whose_commit_landed_are_not_written_twice() -> None:
    row = _two_domains()
    db = _Db(row, {2: (ConnectionResetError("away"), True)})
    assert (await _enrich(db, _answers_one))["status"] == "ok"
    assert row.stored["network"]["domains"][0]["reputation"] == ANSWER
    assert row.commits == 2


@pytest.mark.asyncio
async def test_a_shutdown_while_the_answers_are_stored_waits_for_them() -> None:
    row = _two_domains()
    write = enrich_worker.write_under_lock
    storing = asyncio.Event()

    async def _slow(*args: Any, **kwargs: Any) -> bool:
        if kwargs.get("kind", "enrichment") == "enrichment":
            storing.set()
            await asyncio.sleep(0.1)
        return await write(*args, **kwargs)

    with patch.object(enrich_worker, "write_under_lock", new=_slow):
        task = asyncio.create_task(_enrich(_Db(row), _answers_one))
        await storing.wait()
        task.cancel()
        await asyncio.wait({task}, timeout=30)
    assert row.stored["network"]["domains"][0]["reputation"] == ANSWER


@pytest.mark.parametrize("ends", ["answered", "stopped"])
@pytest.mark.asyncio
async def test_a_shutdown_in_a_pause_stores_the_answers_when_the_database_is_back(
    ends: str,
) -> None:
    row = _two_domains()
    db = _Db(row, {2: (ConnectionRefusedError("away"), False)})

    async def _fails(payload: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        await _answers_one(payload, **kwargs)
        raise RuntimeError

    task = asyncio.create_task(
        _enrich(db, _answers_one if ends == "answered" else _fails, pause=30.0)
    )
    while row.commits < 2 and not task.done():
        await asyncio.sleep(0.01)
    await asyncio.sleep(0.05)
    task.cancel()
    await asyncio.wait({task}, timeout=8)
    assert row.stored["network"]["domains"][0]["reputation"] == ANSWER


# ── the long-term memory it reads ───────────────────────────────────


@pytest.fixture
def _no_cached_store() -> Any:
    enrich_worker._memory_store = None
    yield
    enrich_worker._memory_store = None


async def _memory(build: Any, collection: str = "one") -> Any:
    from malspark.core.config import Settings

    core = Settings(_env_file=None, memory={"backend": "qdrant", "qdrant_collection": collection})
    with (
        patch.object(enrich_worker.runtime_config, "core", AsyncMock(return_value=core)),
        patch.object(enrich_worker.runtime_config, "stored_value", AsyncMock(return_value=[])),
        patch("malspark.memory.store_factory.build_memory_store", new=build),
    ):
        return await enrich_worker._get_memory_store()


@pytest.mark.asyncio
async def test_a_store_that_could_not_be_built_is_tried_again(_no_cached_store: Any) -> None:
    store = object()
    build = MagicMock(side_effect=[ConnectionError("away"), store])
    assert await _memory(build) is None
    assert await _memory(build) is store
    assert await _memory(build) is store
    assert build.call_count == 2, "a store that was built is kept"


@pytest.mark.asyncio
async def test_changed_memory_settings_are_read_by_the_next_enrichment(
    _no_cached_store: Any,
) -> None:
    build = MagicMock(side_effect=["first", "second"])
    assert await _memory(build, "one") == "first"
    assert await _memory(build, "two") == "second"
