"""What a sandbox's report leaves open is said, not read as an absence or as a fact.

An address it lists as contacted without a flow, a time without a unit, a
family only one of its tasks names, and a signature's value with no word of
what was done with it.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.extractors.attribution import build_family_attribution
from malspark.pipeline.triage_pack import _indicator, _sandbox_network
from malspark.providers.sandbox.readers import required_reader
from malspark.providers.sandbox_tools import (
    INDICATOR_ACT_NOT_STATED,
    sandbox_network,
    sandbox_processes,
    sandbox_signatures,
)
from malspark.schemas.sandbox_document import sandbox_document

READ_BY = ("triage", "triage", "tasks")
FLOWED, LISTED = "192.0.2.10", "198.51.100.7"


def _document(
    network: dict[str, Any] | None = None, overview: dict[str, Any] | None = None, **task: Any
) -> dict[str, Any]:
    report = required_reader("triage").read(
        {"sample": {"id": "s", "target": "a.exe"}, **(overview or {})},
        provider="triage",
        task_reports={"behavioral1": {"processes": [], "network": network or {}, **task}},
    )
    return sandbox_document(report)


class TestAnAddressWithoutAFlow:
    NETWORK = {
        "flows": [{"id": 1, "dst": f"{FLOWED}:443", "proto": "tcp", "procid": 5}],
        "ips": {
            FLOWED: {"cc": "DE", "asn": "AS64500"},
            LISTED: {"cc": "US", "asn": "AS64501"},
            "no address": {"cc": "US"},
        },
    }

    def test_it_is_a_host_that_says_so_with_its_country_and_as(self) -> None:
        answer = sandbox_network(_document(self.NETWORK), normalised_by=READ_BY)
        hosts = {row["ip"]: row for row in answer["hosts"]}
        assert hosts == {
            FLOWED: {"ip": FLOWED, "asn": "64500", "country_name": "DE"},
            LISTED: {
                "ip": LISTED,
                "asn": "64501",
                "country_name": "US",
                "tasks": ["behavioral1"],
                "listed_without_flow": True,
            },
        }
        assert "which process did is not stated" in answer["hosts_statement"]

    def test_what_a_flow_states_of_its_address_is_kept(self) -> None:
        network = {
            "flows": [{"dst": f"{FLOWED}:443", "proto": "tcp", "country": "FR", "as_num": 7}],
            "ips": {FLOWED: {"cc": "DE", "asn": "AS64500"}},
        }
        (host,) = sandbox_network(_document(network), normalised_by=READ_BY)["hosts"]
        assert (host["country_name"], host["asn"]) == ("FR", "7")

    def test_a_view_whose_every_host_has_a_flow_says_nothing_of_it(self) -> None:
        network = {"flows": self.NETWORK["flows"]}
        assert "hosts_statement" not in sandbox_network(_document(network), normalised_by=READ_BY)

    def test_no_row_is_not_said_as_no_contact(self) -> None:
        said = _sandbox_network({"dns": [], "tcp": []})
        assert "need not hold every contact" in said


@pytest.mark.parametrize(
    ("started", "said"),
    [(421, True), ("421.5", True), ("2026-01-02T03:04:05Z", False), (None, False)],
)
def test_a_bare_time_says_its_unit_is_not_stated(started: Any, said: bool) -> None:
    process = {"procid": 5, "image": "C:\\a.exe", "started": started}
    answer = sandbox_processes(_document(processes=[process]), normalised_by=READ_BY)
    assert answer.get("times_unit") == (
        "unit not stated by the sandbox: first_seen" if said else None
    )


def _family(tasks: Any, **overview: Any) -> Any:
    document = _document(
        overview={"analysis": {"family": ["invented"], "score": 9}, "tasks": tasks, **overview}
    )
    return build_family_attribution(judge_family=None, sandbox_report=document), document["cti"]


class TestTheFallbackFamilyNamesItsTask:
    TASKS = {
        "s-static1": {"name": "static1", "kind": "static", "score": 9},
        "s-behavioral1": {"name": "behavioral1", "kind": "behavioral", "score": 1},
    }

    def test_by_what_was_extracted_with_it(self) -> None:
        extracted = [{"tasks": ["static1"], "config": {"family": "Invented"}}]
        attribution, cti = _family(self.TASKS, extracted=extracted)
        assert attribution.family == "invented"
        assert attribution.family_note == "from the sandbox's task static1 (static)"
        assert cti["from_tasks"]["score"] == ["static1 (static)"]

    def test_a_family_no_task_states_says_that(self) -> None:
        attribution, _cti = _family(self.TASKS)
        assert "does not say which of its tasks" in str(attribution.family_note)

    def test_a_report_that_lists_no_task_says_nothing(self) -> None:
        attribution, cti = _family(None)
        assert attribution.family_note is None
        assert "from_tasks" not in cti


def test_a_value_alone_says_neither_written_nor_opened() -> None:
    bare = {"procid": 5, "ioc": "\\REGISTRY\\MACHINE\\SOFTWARE\\Invented"}
    told = {**bare, "description": "Key opened"}
    signatures = [{"name": "one", "indicators": [bare, told]}]
    document = _document(
        overview={"signatures": signatures}, processes=[{"procid": 5, "image": "C:\\a.exe"}]
    )
    rows = sandbox_signatures(document, normalised_by=READ_BY)["indicators"]
    acts = {row.get("description"): row.get("act") for row in rows}
    assert acts == {None: INDICATOR_ACT_NOT_STATED, "Key opened": None}
    assert [INDICATOR_ACT_NOT_STATED in _indicator(row) for row in rows] == [
        "description" not in row for row in rows
    ]
