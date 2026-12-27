"""A server source is asked through the server's own handle, only where it declares reputation."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest

from app.services.enrichment_tools import ServerToolCaller
from malspark.core.config import MCPServerConfig


class _Tool:
    def __init__(self, name: str) -> None:
        self.name = name
        self.calls: list[dict[str, Any]] = []

    async def ainvoke(self, args: dict[str, Any]) -> str:
        self.calls.append(args)
        return '{"score": 70}'


# The tools the stub host withholds, with the manifest's reason.
WITHHELD: dict[str, str] = {
    "withheld_lookup": "server.intelsrv.withheld_lookup_unavailable(INTEL_KEY is not configured)"
}


class _Handle:
    made: list[_Handle] = []

    def __init__(self, name: str, config: Any) -> None:
        self.name, self.config = name, config
        self.tool = _Tool("lookup_address")
        self.opened: list[str] = []
        self.closed = False
        _Handle.made.append(self)

    async def aopen(self, job_id: str) -> None:
        self.opened.append(job_id)

    def tools(self) -> list[_Tool]:
        return [self.tool]

    def withheld_reason(self, name: str) -> str | None:
        return WITHHELD.get(name)

    async def aclose(self) -> None:
        self.closed = True


def _settings(**servers: MCPServerConfig) -> Any:
    return SimpleNamespace(mcp=SimpleNamespace(servers=servers))


def _server(**over: Any) -> MCPServerConfig:
    fields: dict[str, Any] = {
        "enabled": True,
        "command": "intel",
        "roles": ["reputation"],
        "tool_facts": {
            "lookup_address": {"kind": "indicator_reputation", "arguments": {"ip": "addr"}}
        },
    }
    fields.update(over)
    return MCPServerConfig.model_validate(fields)


@pytest.mark.asyncio
async def test_it_attaches_once_calls_the_named_tool_and_closes() -> None:
    _Handle.made = []
    caller = ServerToolCaller(_settings(intelsrv=_server()), job_key="enrich-1")
    assert caller.arguments("intelsrv", "lookup_address") == {"ip": "addr"}
    with patch("malspark.providers.servers.ServerHandle", _Handle):
        first = await caller("intelsrv", "lookup_address", {"addr": "8.8.4.4"})
        await caller("intelsrv", "lookup_address", {"addr": "8.8.8.8"})
        missing = await caller("intelsrv", "nothing_here", {})
        await caller.aclose()
    (handle,) = _Handle.made
    assert handle.opened == ["enrich-1"]
    assert handle.tool.calls == [{"addr": "8.8.4.4"}, {"addr": "8.8.8.8"}]
    assert first == '{"score": 70}' and missing is None
    assert handle.closed


@pytest.mark.asyncio
@pytest.mark.parametrize("over", [{"roles": ["decompiler"]}, {"enabled": False}])
async def test_a_server_that_is_off_or_not_a_reputation_server_is_not_asked(
    over: dict[str, Any],
) -> None:
    _Handle.made = []
    caller = ServerToolCaller(_settings(intelsrv=_server(**over)), job_key="enrich-1")
    with patch("malspark.providers.servers.ServerHandle", _Handle):
        assert await caller("intelsrv", "lookup_address", {"addr": "8.8.4.4"}) is None
        assert await caller("absent", "lookup_address", {}) is None
    assert _Handle.made == []


@pytest.mark.parametrize(
    ("over", "down", "named"),
    [
        ({}, True, ["intelsrv"]),
        ({"enabled": False}, False, None),
        ({"tool_facts": {}}, False, None),
    ],
)
@pytest.mark.asyncio
async def test_a_server_that_does_not_attach_did_not_answer(
    over: dict[str, Any], down: bool, named: list[str] | None
) -> None:
    from malspark.enrichment.declared import EnrichmentSource, ReadySource
    from malspark.enrichment.orchestrator import enrich_malware_report

    class _Down(_Handle):
        async def aopen(self, job_id: str) -> None:
            raise ConnectionError("refused")

    _Handle.made = []
    caller = ServerToolCaller(_settings(intelsrv=_server(**over)), job_key="enrich-1")
    block = {"kinds": ["ip"], "server": "intelsrv"}
    ready = ReadySource(key="intelsrv", source=EnrichmentSource.model_validate(block))
    rows = [{"address": a, "asn": "AS1", "geo": "US"} for a in ("8.8.4.4", "8.8.8.8")]
    with patch("malspark.providers.servers.ServerHandle", _Down if down else _Handle):
        await enrich_malware_report(
            {"network": {"domains": [], "ips": rows}}, sources=[ready], tool_caller=caller
        )
        await caller.aclose()
    assert [row.get("reputation_not_answered") for row in rows] == [named, named]
    assert len(_Handle.made) <= 1, "a server that did not attach is not tried for every row"


@pytest.mark.parametrize(("roles", "down"), [(["decompiler"], False), (["reputation"], True)])
@pytest.mark.asyncio
async def test_a_source_that_names_its_tool_is_not_asked_of_a_server_without_the_role(
    roles: list[str], down: bool
) -> None:
    from malspark.analysis.disclosure import disclosure_lines, with_enrichment_asked
    from malspark.enrichment.declared import EnrichmentSource, ReadySource
    from malspark.enrichment.orchestrator import enrich_malware_report

    class _Down(_Handle):
        async def aopen(self, job_id: str) -> None:
            raise ConnectionError("refused")

    caller = ServerToolCaller(_settings(intelsrv=_server(roles=roles)), job_key="enrich-1")
    block = {
        "kinds": ["ip"],
        "server": "intelsrv",
        "tool": "lookup_address",
        "arguments": {"ip": "addr"},
        "record": [{"name": "malicious", "path": "/malicious", "read": "count"}],
    }
    ready = ReadySource(key="intel", source=EnrichmentSource.model_validate(block))
    row = {"address": "8.8.4.4", "asn": "AS1", "geo": "US"}
    told: list[str] = []

    def on_ask(source: str, *_question: str) -> Any:
        told.append(source)
        return lambda *_how: None

    with patch("malspark.providers.servers.ServerHandle", _Down):
        await enrich_malware_report(
            {"network": {"domains": [], "ips": [row]}},
            sources=[ready],
            tool_caller=caller,
            on_ask=on_ask,
        )
    held = caller.withheld_rows()
    if down:
        assert (row.get("reputation_not_answered"), told, held) == (["intel"], ["intel"], [])
        return
    assert not {"reputation_not_answered", "reputation_no_record"} & set(row) and told == []
    record = with_enrichment_asked(
        {"models": [], "enrichment": {"may_reach": []}}, [], withheld=held
    )
    [line] = [line for line in disclosure_lines(record) if "was not asked" in line]
    assert "lookup_address" in line and "does not hold the reputation role" in line


@pytest.mark.asyncio
async def test_a_withheld_tool_is_recorded_with_its_reason_and_said_in_the_disclosure() -> None:
    from malspark.analysis.disclosure import disclosure_lines, with_enrichment_asked

    _Handle.made = []
    caller = ServerToolCaller(_settings(intelsrv=_server()), job_key="enrich-1")
    with patch("malspark.providers.servers.ServerHandle", _Handle):
        reason = await caller.withheld_reason("intelsrv", "withheld_lookup")
        assert reason == WITHHELD["withheld_lookup"]
        assert await caller.withheld_reason("intelsrv", "lookup_address") is None
        assert await caller("intelsrv", "withheld_lookup", {"addr": "8.8.4.4"}) is None
        assert await caller("intelsrv", "nothing_here", {}) is None
        await caller.aclose()

    rows = caller.withheld_rows()
    assert rows == [
        {"server": "intelsrv", "tool": "withheld_lookup", "reason": WITHHELD["withheld_lookup"]}
    ]
    record = with_enrichment_asked(
        {"models": [], "enrichment": {"may_reach": []}}, [], withheld=rows
    )
    assert record["enrichment"]["withheld"] == rows
    again = with_enrichment_asked(record, [], withheld=rows)
    assert again["enrichment"]["withheld"] == rows, "a re-run adds no duplicate"
    lines = [line for line in disclosure_lines(again) if "was not asked" in line]
    assert len(lines) == 1 and "INTEL_KEY is not configured" in lines[0]
    assert "withheld" not in with_enrichment_asked({}, [])["enrichment"]


@pytest.mark.asyncio
async def test_a_server_that_does_not_close_leaves_the_others_closed() -> None:
    _Handle.made = []
    caller = ServerToolCaller(_settings(slow=_server(), quick=_server()), job_key="enrich-1")
    with patch("malspark.providers.servers.ServerHandle", _Handle):
        await caller("slow", "lookup_address", {"addr": "8.8.4.4"})
        await caller("quick", "lookup_address", {"addr": "8.8.4.4"})
    slow, quick = _Handle.made
    with (
        patch.object(slow, "aclose", new=asyncio.Event().wait),
        pytest.raises(TimeoutError),
    ):
        await asyncio.wait_for(caller.aclose(), 0.05)
    assert quick.closed
