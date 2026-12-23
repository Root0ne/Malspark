"""A source that did not answer is named on the row, and the row stays open for it.

A source says one of three things: a record, that it holds none, or nothing.
The third used to be read as the second, so a rate limit or an outage at the
first source let the next one's "not malicious" close the row for good.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any
from unittest.mock import patch

import httpx
import pytest

from app.worker.enrich_worker import enrichment_laid_over
from malspark.enrichment import declared
from malspark.enrichment.declared import EnrichmentSource, ReadySource, SourceAsker
from malspark.enrichment.orchestrator import enrich_malware_report
from malspark.enrichment.whois_client import WhoisClient, _find_first_autnum, _is_public_ip
from malspark.reporting.models import MalwareReport, NetworkIP
from malspark.reporting.renderers.markdown import _reputations
from malspark.tools.errors import TOOL_FAILED, tool_error

PUBLIC = "8.8.8.8"


def _source(key: str, *, order: int = 1, pace: float = 0.0) -> ReadySource:
    block = {
        "kinds": ["ip", "domain"],
        "order": order,
        "requests": {
            kind: {"url": f"https://{key}.example/{kind}/{{value}}"} for kind in ("ip", "domain")
        },
        "record": [{"name": "malicious", "path": "/malicious", "read": "count"}],
        "malicious_when": [{"field": "malicious", "at_least": 1}],
        "rate_limit_seconds": pace,
    }
    return ReadySource(key=key, source=EnrichmentSource.model_validate(block))


class _Wire:
    """Answers by host: a count, a status, or a transport failure. RDAP answers 404."""

    def __init__(self, **answers: Any) -> None:
        self.answers = answers
        self.asked: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        host = request.url.host.split(".")[0]
        self.asked.append(host)
        answer = self.answers.get(host, 404)
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, httpx.Response):
            return answer
        if isinstance(answer, int):
            return httpx.Response(answer)
        return httpx.Response(200, json=answer)


async def _enrich(report: dict[str, Any], wire: _Wire, *sources: ReadySource, cap: int = 25) -> Any:
    async with httpx.AsyncClient(transport=httpx.MockTransport(wire)) as http:
        return await enrich_malware_report(
            report, sources=sources, http_client=http, max_lookups_per_kind=cap
        )


def _row(**over: Any) -> dict[str, Any]:
    return {"address": PUBLIC, "source": "sandbox", "asn": "AS1", "geo": "US", **over}


def _report(*rows: dict[str, Any]) -> dict[str, Any]:
    return {"network": {"domains": [], "ips": list(rows)}}


@pytest.mark.parametrize(
    "silence",
    [
        429,
        503,
        httpx.ConnectError("no route"),
        httpx.Response(200, text="<html>maintenance</html>"),
        httpx.Response(302, headers={"location": "https://elsewhere.example/"}),
    ],
)
@pytest.mark.asyncio
async def test_the_row_names_the_source_and_is_asked_again(silence: Any) -> None:
    first, second = _source("first"), _source("second", order=2)
    report = _report(_row())
    await _enrich(report, _Wire(first=silence, second={"malicious": 0}), first, second)

    [row] = report["network"]["ips"]
    assert row["reputation"]["malicious_verdict"] is False
    assert row["reputation_not_answered"] == ["first"]

    wire = _Wire(first={"malicious": 3}, second={"malicious": 0})
    await _enrich(report, wire, first, second)
    assert wire.asked == ["first"], "only the source that owes an answer is asked"
    assert row["reputation"]["source"] == "first" and row["is_suspicious"] is True
    assert "reputation_not_answered" not in row

    again = _Wire()
    await _enrich(report, again, first, second)
    assert again.asked == [], "a settled row is not asked again"


@pytest.mark.asyncio
async def test_a_source_that_holds_no_record_has_answered() -> None:
    first, second = _source("first"), _source("second", order=2)
    report = _report(_row())
    await _enrich(report, _Wire(first=404, second={"malicious": 0}), first, second)
    assert "reputation_not_answered" not in report["network"]["ips"][0]


@pytest.mark.asyncio
async def test_no_answer_at_all_is_stated_on_a_row_without_a_record() -> None:
    first = _source("first")
    report = _report(_row())
    await _enrich(report, _Wire(first=500), first)
    [row] = report["network"]["ips"]
    assert row.get("reputation") is None and row["reputation_not_answered"] == ["first"]
    await _enrich(report, _Wire(first=404), first)
    assert "reputation_not_answered" not in row


@pytest.mark.asyncio
async def test_a_later_answer_never_clears_a_malicious_record() -> None:
    first, second = _source("first"), _source("second", order=2)
    report = _report(_row())
    await _enrich(report, _Wire(first=500, second={"malicious": 4}), first, second)
    await _enrich(report, _Wire(first={"malicious": 0}), first, second)
    [row] = report["network"]["ips"]
    assert row["reputation"]["source"] == "second"
    assert "reputation_not_answered" not in row, "it has answered"


@pytest.mark.asyncio
async def test_a_source_no_longer_in_force_stays_named_and_is_not_asked() -> None:
    row = _row(
        reputation={"source": "second", "malicious": 0},
        reputation_not_answered=["first", "third"],
    )
    wire = _Wire(third={"malicious": 0})
    await _enrich(_report(row), wire, _source("third"))
    assert wire.asked == ["third"] and row["reputation_not_answered"] == ["first"]


@pytest.mark.asyncio
async def test_a_tool_that_failed_did_not_answer_and_a_withheld_one_was_not_asked() -> None:
    block = {
        "kinds": ["ip"],
        "server": "intel",
        "tool": "lookup",
        "arguments": {"ip": "address"},
        "record": [{"name": "malicious", "path": "/malicious", "read": "count"}],
    }
    ready = ReadySource(key="intel", source=EnrichmentSource.model_validate(block))

    class _Caller:
        withheld: str | None = None

        async def withheld_reason(self, _server: str, _tool: str) -> str | None:
            return self.withheld

        async def __call__(self, _server: str, _tool: str, _args: dict[str, Any]) -> Any:
            return json.dumps(tool_error(TOOL_FAILED, "429", tool="lookup"))

    caller = _Caller()
    async with httpx.AsyncClient() as http:
        asker = SourceAsker(http, tool_caller=caller)
        assert (await asker.answer(ready, "ip", PUBLIC)).state == "not_answered"
        caller.withheld = "no key here"
        assert (await asker.answer(ready, "ip", PUBLIC)).state == "not_asked"
        assert (await asker.answer(ready, "ip", "not an address")).state == "not_asked"


def test_the_report_s_cell_names_the_source_beside_the_other_s_figure() -> None:
    report = MalwareReport.model_validate(
        {
            "identity": {"hashes": {"sha256": "a" * 64}},
            "network": {
                "ips": [
                    {
                        "address": PUBLIC,
                        "reputation": {"source": "second", "malicious": 0},
                        "reputation_not_answered": ["first"],
                    },
                    {"address": "1.1.1.1", "reputation_not_answered": ["first"]},
                ]
            },
        }
    )
    cells = _reputations(report)
    assert cells[PUBLIC].startswith("second: malicious 0")
    assert cells[PUBLIC].endswith("; first did not answer")
    assert cells["1.1.1.1"] == "first did not answer"


def test_a_row_every_source_answered_about_is_stored_as_before() -> None:
    dumped = NetworkIP(address=PUBLIC).model_dump()
    assert "reputation_not_answered" not in dumped and "asn_asked" not in dumped


def test_the_stored_row_takes_what_a_silent_source_said_since() -> None:
    clean = {"source": "second", "malicious": 0}
    stored = _report(_row(reputation=clean, reputation_not_answered=["first"]))
    answered = _report(_row(reputation={"source": "first", "malicious": 2}))
    [row] = enrichment_laid_over(stored, answered)["network"]["ips"]
    assert row["reputation"]["source"] == "first" and "reputation_not_answered" not in row

    # The other way round: a settled row is not opened again by a job that found less.
    [row] = enrichment_laid_over(answered, stored)["network"]["ips"]
    assert row["reputation"]["source"] == "first" and "reputation_not_answered" not in row

    empty = _report(_row(reputation_not_answered=["first"]))
    [row] = enrichment_laid_over(_report(_row()), empty)["network"]["ips"]
    assert row["reputation_not_answered"] == ["first"]
    [row] = enrichment_laid_over(stored, empty)["network"]["ips"]
    assert row["reputation"] == clean, "a record is never taken away"


@pytest.mark.asyncio
async def test_two_enrichments_of_one_process_share_a_source_s_pace() -> None:
    ready = _source("paced", pace=0.05)
    running, most = 0, 0
    slept: list[float] = []
    real_sleep = asyncio.sleep

    async def sleep(seconds: float) -> None:
        nonlocal running, most
        slept.append(seconds)
        running += 1
        most = max(most, running)
        await real_sleep(0)
        await real_sleep(0)
        running -= 1

    with patch.object(declared.asyncio, "sleep", sleep):
        await asyncio.gather(
            *(_enrich(_report(_row()), _Wire(paced={"malicious": 0}), ready) for _ in range(3))
        )
    assert slept == [0.05] * 3 and most == 1


# ---------------------------------------------------------------- what is asked at all


@pytest.mark.parametrize(
    "address", ["100.64.0.1", "64:ff9b::a00:1", "::ffff:10.0.0.1", "10.0.0.1", "fe80::1"]
)
def test_an_address_the_platform_calls_local_is_never_asked_outside(address: str) -> None:
    assert not _is_public_ip(address)


@pytest.mark.asyncio
async def test_a_row_without_a_record_comes_before_one_lacking_only_network_facts() -> None:
    known = {"source": "first", "malicious": 0}
    report = _report(
        _row(address="1.1.1.1", reputation=known, asn=None),
        _row(address="9.9.9.9", reputation=known, reputation_not_answered=["first"]),
        _row(address=PUBLIC),
    )
    with patch.object(WhoisClient, "has_geography", return_value=True):
        await _enrich(report, _Wire(first={"malicious": 0}), _source("first"), cap=1)
    assert report["network"]["ips"][2]["reputation"]["source"] == "first"
    left = [(row["value"], row["questions"]) for row in report["enrichment_not_asked"]]
    assert left == [("9.9.9.9", ["reputation"]), ("1.1.1.1", ["asn"])]


@pytest.mark.asyncio
async def test_a_missing_geography_database_holds_no_place() -> None:
    known = {"source": "first", "malicious": 0}
    report = _report(
        _row(address="1.1.1.1", reputation=known, geo=None), _row(geo=None), _row(geo=None)
    )
    with patch.object(WhoisClient, "has_geography", return_value=False):
        await _enrich(report, _Wire(first={"malicious": 0}), _source("first"), cap=1)
    [left] = report["enrichment_not_asked"]
    assert left["value"] == PUBLIC and left["questions"] == ["reputation"]


# ---------------------------------------------------------------- the registry question


def test_the_registry_s_own_origin_field_names_the_as() -> None:
    entity = {"entities": [{"handle": "AS64500"}]}
    assert _find_first_autnum({"arin_originas0_originautnums": [15169]}) == "15169"
    assert _find_first_autnum({"arin_originas0_originautnums": [], **entity}) == "64500"
    for odd in (None, "15169", [True], [0], ["AS1"], {}):
        assert _find_first_autnum({"arin_originas0_originautnums": odd, **entity}) == "64500"


@pytest.mark.parametrize(
    ("answer", "settled", "asked_once"),
    [
        ({"name": "NET"}, [(True,)], True),
        (404, [(True,)], True),
        (httpx.Response(302, headers={"location": "https://x.example"}), [(True,)], True),
        (429, [(False, True)], False),
        (503, [(False, True)], False),
        (httpx.ConnectError("no route"), [(False,)], False),
    ],
)
@pytest.mark.asyncio
async def test_the_registry_question_is_settled_by_its_status_and_asked_once(
    answer: Any, settled: list[tuple[bool, ...]], asked_once: bool
) -> None:
    told: list[tuple[bool, ...]] = []

    def on_ask(*_question: str) -> Any:
        return lambda *how: told.append(how)

    report = _report(_row(asn=None))
    wire = _Wire(rdap=answer)
    with patch("malspark.enrichment.whois_client.ipwhois_available", return_value=False):
        async with httpx.AsyncClient(transport=httpx.MockTransport(wire)) as http:
            for _enrichment in range(2):
                await enrich_malware_report(report, http_client=http, on_ask=on_ask)
    [row] = report["network"]["ips"]
    assert told == settled * (1 if asked_once else 2)
    assert row.get("asn_asked", False) is asked_once and not row.get("asn")
