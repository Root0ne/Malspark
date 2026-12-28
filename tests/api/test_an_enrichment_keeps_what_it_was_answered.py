"""An enrichment that is stopped, or whose store meets an outage, keeps the answers it has."""

from __future__ import annotations

import asyncio
import copy
import sys
import uuid
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from app.services.enrichment_tools import ServerToolCaller
from app.worker import enrich_worker, lasting_store
from app.worker.enrich_worker import enrich_threat_intel
from malspark.core.config import MCPServerConfig
from malspark.enrichment.declared import EnrichmentSource, ReadySource, SourceAsker, tell_listener
from malspark.enrichment.orchestrator import enrich_malware_report as _enrich_malware_report

ANSWER = {"source": "intel", "malicious": 3}
_ask_rest = SourceAsker._ask_rest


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


async def _enrich(db: _Db, lookups: Any, *, pause: float = 0.0, cap: int = 25) -> dict[str, Any]:
    values = {
        "enrichment_enabled": True,
        "enrichment_max_lookups": cap,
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


# ── stopped between two questions, or after the last ────────────────

FIRST, SECOND = "8.8.8.8", "9.9.9.9"


def _source(key: str, order: int) -> ReadySource:
    block = {
        "kinds": ["ip"],
        "order": order,
        "requests": {"ip": {"url": f"https://{key}.example/{{value}}"}},
        "record": [{"name": "malicious", "path": "/malicious", "read": "count"}],
        "malicious_when": [{"field": "malicious", "at_least": 1}],
        "rate_limit_seconds": 0.0,
    }
    return ReadySource(key=key, source=EnrichmentSource.model_validate(block))


def _address(value: str, **over: Any) -> dict[str, Any]:
    return {"address": value, "source": "sandbox", "asn": "AS1", "geo": "US", **over}


def _unasked(value: str, *questions: str) -> dict[str, Any]:
    return {"kind": "ip", "value": value, "questions": list(questions), "cap": 1}


async def _real_lookups(payload: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
    return await _enrich_malware_report(payload, **kwargs)


async def _refuses_a(asker: SourceAsker, ready: ReadySource, kind: str, value: str) -> Any:
    return None if ready.key == "a" else await _ask_rest(asker, ready, kind, value)


async def _stopped_while_asked(
    row: _Row, hangs: tuple[str, str], cap: int = 1, **said: Any
) -> None:
    """Run the real lookups over ``row``; stop them while ``hangs``, a source and value, is asked.

    ``said`` is what each other source answers: a status, or a record.
    """
    asked = asyncio.Event()

    async def _wire(request: httpx.Request) -> httpx.Response:
        key = request.url.host.split(".")[0]
        if (key, request.url.path.strip("/")) == hangs:
            asked.set()
            await asyncio.Event().wait()
        answer = said[key]
        return (
            httpx.Response(answer) if isinstance(answer, int) else httpx.Response(200, json=answer)
        )

    client = httpx.AsyncClient(transport=httpx.MockTransport(_wire))

    async def _lookups(payload: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        return await _real_lookups(payload, http_client=client, **kwargs)

    sources = [_source("a", 1), _source("b", 2)]
    async with client:
        with patch(
            "app.services.enrichment_sources.ready_sources", AsyncMock(return_value=sources)
        ):
            task = asyncio.create_task(_enrich(_Db(row), _lookups, cap=cap))
            await asyncio.wait_for(asked.wait(), 10)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task


@pytest.mark.asyncio
async def test_a_stop_between_two_sources_keeps_that_the_first_has_answered() -> None:
    held = {"source": "c", "malicious": 0}
    row = _Row(
        domains=[],
        ips=[_address(FIRST, reputation=held, reputation_not_answered=["a", "b"])],
    )
    await _stopped_while_asked(row, ("b", FIRST), a={"malicious": 3})
    [ip] = row.stored["network"]["ips"]
    assert ip["reputation"]["source"] == "a" and ip["is_suspicious"] is True
    assert ip["reputation_not_answered"] == ["b"], "the one being asked still owes its answer"


@pytest.mark.parametrize(
    ("answer", "name"), [(500, "reputation_not_answered"), (404, "reputation_no_record")]
)
@pytest.mark.asyncio
async def test_a_stop_between_two_sources_keeps_what_the_first_said_without_a_record(
    answer: int, name: str
) -> None:
    row = _Row(domains=[], ips=[_address(FIRST)])
    await _stopped_while_asked(row, ("b", FIRST), a=answer)
    [ip] = row.stored["network"]["ips"]
    said = {key: ip[key] for key in ip if key.startswith("reputation")}
    assert said == {name: ["a"]}


@pytest.mark.parametrize("answer", [{"malicious": 3}, 500], ids=["a record", "silent again"])
@pytest.mark.asyncio
async def test_a_value_asked_before_the_stop_is_not_said_to_be_left_out_by_the_cap(
    answer: Any,
) -> None:
    held = {"source": "c", "malicious": 0}
    row = _Row(
        domains=[],
        ips=[
            _address(FIRST, reputation=held, reputation_not_answered=["a", "b"]),
            _address(SECOND, reputation=held, reputation_not_answered=["a", "b"]),
        ],
    )
    row.stored["enrichment_not_asked"] = [
        _unasked(FIRST, "reputation"),
        _unasked(SECOND, "reputation"),
    ]
    await _stopped_while_asked(row, ("b", FIRST), a=answer)
    assert row.stored["enrichment_not_asked"] == [_unasked(SECOND, "reputation")]


@pytest.mark.asyncio
async def test_a_network_asked_without_an_answer_is_not_said_to_be_left_out_by_the_cap() -> None:
    row = _Row(domains=[], ips=[_address(FIRST, asn=None), _address(SECOND, asn=None)])
    row.stored["enrichment_not_asked"] = [
        _unasked(FIRST, "reputation", "asn"),
        _unasked(SECOND, "reputation", "asn"),
    ]

    async def _silent(whois: Any, address: str) -> None:
        await tell_listener(whois._on_ask, "registry", "rdap.example", "ip", "")

    with patch("malspark.enrichment.orchestrator.WhoisClient.asn_lookup", new=_silent):
        await _stopped_while_asked(row, ("a", SECOND), cap=2, a={"malicious": 0})
    # The second address was being asked about its reputation, not yet its network.
    assert row.stored["enrichment_not_asked"] == [_unasked(SECOND, "asn")]


@pytest.mark.asyncio
async def test_a_question_in_flight_at_the_stop_is_not_said_to_be_left_out_by_the_cap() -> None:
    row = _Row(domains=[], ips=[_address(FIRST, asn=None), _address(SECOND)])
    row.stored["enrichment_not_asked"] = [
        _unasked(FIRST, "reputation", "asn"),
        _unasked(SECOND, "reputation"),
    ]
    sent = asyncio.Event()

    async def _hangs(whois: Any, address: str) -> None:
        await tell_listener(whois._on_ask, "registry", "rdap.example", "ip", "")
        sent.set()
        await asyncio.Event().wait()

    with (
        patch("malspark.enrichment.orchestrator.WhoisClient.asn_lookup", new=_hangs),
        patch("app.services.enrichment_sources.ready_sources", AsyncMock(return_value=[])),
    ):
        task = asyncio.create_task(_enrich(_Db(row), _real_lookups))
        await asyncio.wait_for(sent.wait(), 10)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    # No source is asked here, so both reputations are still unasked.
    assert row.stored["enrichment_not_asked"] == [
        _unasked(FIRST, "reputation"),
        _unasked(SECOND, "reputation"),
    ]


@pytest.mark.asyncio
async def test_a_source_that_could_not_be_reached_was_not_left_out_by_the_cap() -> None:
    row = _Row(domains=[], ips=[_address(FIRST), _address(SECOND)])
    row.stored["enrichment_not_asked"] = [
        _unasked(FIRST, "reputation"),
        _unasked(SECOND, "reputation"),
    ]
    # Its request leaves the host it declares, so nothing is sent; it did not answer.
    with patch.object(SourceAsker, "_ask_rest", new=_refuses_a):
        await _stopped_while_asked(row, ("b", FIRST))
    [first, _] = row.stored["network"]["ips"]
    assert first["reputation_not_answered"] == ["a"]
    assert row.stored["enrichment_not_asked"] == [_unasked(SECOND, "reputation")]


class _Tools:
    """The tool servers of one enrichment, whose close does not end by itself."""

    def __init__(self) -> None:
        self.closing = asyncio.Event()
        self.closed_by: Any = None

    def servers(self) -> dict[str, Any]:
        return {}

    def withheld_rows(self) -> list[dict[str, str]]:
        return []

    def arguments(self, server: str, tool: str) -> dict[str, str]:
        return {}

    async def aclose(self) -> None:
        self.closed_by = asyncio.current_task()
        self.closing.set()
        await asyncio.Event().wait()


@pytest.mark.asyncio
async def test_a_shutdown_while_the_tool_servers_close_keeps_the_answers() -> None:
    row, tools = _two_domains(), _Tools()
    with (
        patch("app.services.enrichment_sources.asks_a_server", return_value=True),
        patch("app.services.enrichment_sources.ready_sources", AsyncMock(return_value=[])),
        patch("app.services.enrichment_tools.ServerToolCaller", return_value=tools),
        patch.object(enrich_worker.runtime_config, "core", AsyncMock(return_value=None)),
    ):
        task = asyncio.create_task(_enrich(_Db(row), _answers_one))
        await asyncio.wait_for(tools.closing.wait(), 10)
        task.cancel()
        await asyncio.wait({task}, timeout=10)
    assert row.stored["network"]["domains"][0]["reputation"] == ANSWER
    assert task.result()["status"] == "ok", "a finished enrichment ends as one"
    # A server's connection is closed by the task that opened it: closing it from
    # another one cancels the job.
    assert tools.closed_by is task


@pytest.mark.asyncio
async def test_an_event_that_is_never_published_is_logged_with_its_reason() -> None:
    async def _never(*args: Any) -> None:
        await asyncio.Event().wait()

    row = _two_domains()
    with (
        patch.object(enrich_worker, "ENRICH_CLOSE_GRACE", 0.05),
        patch("app.worker.analysis_worker._publish_event", _never),
        patch.object(enrich_worker.logger, "warning") as warned,
    ):
        await _enrich(_Db(row), _answers_one)
    said = [call.args[0] % call.args[1:] for call in warned.call_args_list]
    assert [line for line in said if "publish failed (TimeoutError" in line]


# A tool server that writes a line no reader can decode once ``argv[1]`` exists,
# then says so in ``argv[2]``.
BREAKING_SERVER = """
import sys, threading, time
from pathlib import Path
from mcp.server.fastmcp import FastMCP
app = FastMCP("stub")

@app.tool()
def lookup(addr: str) -> str:
    return '{"score": 70}'

def breaks():
    while not Path(sys.argv[1]).exists():
        time.sleep(0.01)
    sys.stdout.buffer.write(b"\\xff\\xfe\\n")
    sys.stdout.buffer.flush()
    Path(sys.argv[2]).touch()

threading.Thread(target=breaks, daemon=True).start()
app.run()
"""


def _breaking(tmp_path: Path, *names: str) -> tuple[Any, Path, Path]:
    """Settings of one server per name, and the files that break the first and say it broke."""
    script, go, broken = tmp_path / "server.py", tmp_path / "go", tmp_path / "broken"
    script.write_text(BREAKING_SERVER, encoding="utf-8")
    servers = {}
    for name in names:
        breaks = str(go) if name == names[0] else str(tmp_path / "never")
        servers[name] = MCPServerConfig.model_validate(
            {
                "enabled": True,
                "command": sys.executable,
                "args": [str(script), breaks, str(broken)],
                "roles": ["reputation"],
            }
        )
    return SimpleNamespace(mcp=SimpleNamespace(servers=servers)), go, broken


@pytest.mark.asyncio
async def test_a_connection_that_fails_between_two_questions_does_not_cost_the_first_answer(
    tmp_path: Path,
) -> None:
    names = ("intel", "second")
    core, go, broken = _breaking(tmp_path, *names)
    row = _two_domains()

    async def _asks_them(payload: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        for name in names:
            assert "70" in str(await kwargs["tool_caller"](name, "lookup", {"addr": FIRST}))
        await _answers_one(payload, **kwargs)
        go.touch()
        while not broken.exists():
            await asyncio.sleep(0.01)
        # The next question's turn, which the failure of the first server does not end.
        await asyncio.sleep(1)
        assert "70" in str(await kwargs["tool_caller"]("second", "lookup", {"addr": SECOND}))
        return payload

    with (
        patch("app.services.enrichment_sources.asks_a_server", return_value=True),
        patch("app.services.enrichment_sources.ready_sources", AsyncMock(return_value=[])),
        patch.object(enrich_worker.runtime_config, "core", AsyncMock(return_value=core)),
    ):
        task = asyncio.create_task(_enrich(_Db(row), _asks_them))
        done, _ = await asyncio.wait({task}, timeout=60)
    assert done and task.result()["status"] == "ok"
    assert row.stored["network"]["domains"][0].get("reputation") == ANSWER


@pytest.mark.parametrize("during", ["store", "close"])
@pytest.mark.asyncio
async def test_a_connection_that_fails_after_the_answers_does_not_cost_them(
    tmp_path: Path, during: str
) -> None:
    core, go, broken = _breaking(tmp_path, "intel")
    row = _two_domains()
    write, close = enrich_worker.write_under_lock, ServerToolCaller.aclose
    attached: list[bool] = []

    async def _asks_it(payload: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        assert "70" in str(await kwargs["tool_caller"]("intel", "lookup", {"addr": FIRST}))
        attached.append(True)
        return await _answers_one(payload, **kwargs)

    async def _store(*args: Any, **kwargs: Any) -> bool:
        if during == "store" and kwargs.get("kind", "enrichment") == "enrichment" and attached:
            # With the connection still open its failure arrives here.
            go.touch()
            while not broken.exists():
                await asyncio.sleep(0.01)
            await asyncio.sleep(1)
        return await write(*args, **kwargs)

    async def _close(tools: Any) -> None:
        if during == "close":
            go.touch()
            try:
                await asyncio.wait_for(asyncio.Event().wait(), 30)
            except asyncio.CancelledError:
                pass  # the failed connection's, told to the task that opened it
        await close(tools)
        attached.clear()

    with (
        patch("app.services.enrichment_sources.asks_a_server", return_value=True),
        patch("app.services.enrichment_sources.ready_sources", AsyncMock(return_value=[])),
        patch.object(enrich_worker.runtime_config, "core", AsyncMock(return_value=core)),
        patch.object(enrich_worker, "ENRICH_CLOSE_GRACE", 60.0),
        patch.object(enrich_worker, "write_under_lock", new=_store),
        patch.object(ServerToolCaller, "aclose", new=_close),
    ):
        task = asyncio.create_task(_enrich(_Db(row), _asks_it))
        done, _ = await asyncio.wait({task}, timeout=60)
    assert done
    assert row.stored["network"]["domains"][0].get("reputation") == ANSWER
    assert not task.cancelled() and task.result()["status"] == "ok"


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
