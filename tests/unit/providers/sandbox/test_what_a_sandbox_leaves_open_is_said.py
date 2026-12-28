"""What a sandbox's report leaves open is said, not read as an absence or as a fact.

An address it lists as contacted without a flow, a time without a unit, a
family only one of its tasks names, and a signature's value with no word of
what was done with it.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.extractors.attribution import build_family_attribution
from malspark.pipeline.triage_pack import _indicators_suffix, _sandbox_network
from malspark.providers.sandbox.readers import required_reader
from malspark.providers.sandbox_tools import (
    INDICATOR_KEYS,
    sandbox_items,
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

    @pytest.mark.parametrize(
        "flow",
        [
            {"dst": LISTED, "proto": "icmp", "procid": 5},
            {"dst": LISTED, "procid": 5},
            {"dst": f"{LISTED}:4500", "proto": "esp", "procid": 5},
        ],
        ids=["icmp", "no protocol", "another protocol"],
    )
    def test_a_flow_of_any_protocol_or_none_reaches_it(self, flow: dict[str, Any]) -> None:
        network = {"flows": [flow], "ips": {LISTED: {"cc": "US"}}}
        answer = sandbox_network(_document(network), normalised_by=READ_BY)
        assert answer["hosts"] == [{"ip": LISTED, "country_name": "US"}]
        assert "hosts_statement" not in answer

    @pytest.mark.parametrize(
        "listed", ["2001:db8::abcd", "2001:DB8:0::ABCD", "[2001:db8::abcd]:53"]
    )
    def test_an_address_in_two_spellings_is_one_host(self, listed: str) -> None:
        flow = {"dst": "[2001:db8::ABCD]:53", "proto": "udp", "procid": 5}
        network = {"flows": [flow], "ips": {listed: {"cc": "US"}}}
        answer = sandbox_network(_document(network), normalised_by=READ_BY)
        assert answer["hosts"] == [{"ip": "2001:db8::ABCD", "country_name": "US"}]
        assert "hosts_statement" not in answer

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


class TestWhatWasDoneWithAValue:
    """Said once per answer, where the reader declares that the description alone tells it."""

    KEY = "\\REGISTRY\\MACHINE\\SOFTWARE\\Invented"
    BARE = [{"procid": 5, "ioc": KEY}, {"procid": 5, "ioc": "C:\\invented.txt"}]
    TOLD = {"procid": 5, "ioc": KEY, "description": "Key opened"}
    SAID = (
        "an indicator with `ioc` and no description does not say whether it was written or opened"
    )

    @staticmethod
    def _of(*indicators: dict[str, Any]) -> dict[str, Any]:
        return _document(
            overview={"signatures": [{"name": "one", "indicators": list(indicators)}]},
            processes=[{"procid": 5, "image": "C:\\a.exe"}],
        )

    def _answers(self, *indicators: dict[str, Any]) -> list[dict[str, Any]]:
        document = self._of(*indicators)
        return [
            sandbox_signatures(document, normalised_by=READ_BY),
            sandbox_signatures(document, normalised_by=READ_BY, signature="one"),
            sandbox_items(document, "signatures", normalised_by=READ_BY),
        ]

    def test_it_is_said_once_in_each_answer_and_on_no_row(self) -> None:
        for answer in self._answers(*self.BARE, self.TOLD):
            assert answer["indicators_statement"] == self.SAID
            assert json.dumps(answer).count(self.SAID) == 1
            (listed,) = [
                holder["indicators"]
                for holder in (answer, *answer.get("items", []))
                if "indicators" in holder
            ]
            assert len(listed) == 3
            assert all(set(row) <= set(INDICATOR_KEYS) for row in listed)

    def test_a_described_value_and_a_number_that_was_acted_on_by_nobody_say_nothing(self) -> None:
        for answer in self._answers(self.TOLD, {"procid": 5, "yara_rule": "invented"}):
            assert "indicators_statement" not in answer

    def test_the_pack_s_line_says_it_once_after_them_and_shows_as_many(self) -> None:
        answer, *_ = self._answers(*self.BARE, self.TOLD)
        mute = {key: held for key, held in answer.items() if key != "indicators_statement"}
        whole = _indicators_suffix(answer, None)
        assert whole == f"{_indicators_suffix(mute, None)}; {self.SAID}"
        for room in range(len(whole) + 1):
            said = _indicators_suffix(answer, room)
            assert len(said) <= room
            assert said.removesuffix(f"; {self.SAID}") == _indicators_suffix(mute, room)
        # Where none of those shown needs it, it is not there.
        told = {**answer, "indicators": [answer["indicators"][-1]]}
        assert self.SAID not in _indicators_suffix(told, None)
