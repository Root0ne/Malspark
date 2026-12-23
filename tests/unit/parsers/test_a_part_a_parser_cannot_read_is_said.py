"""A part in a form the parsers do not know, or that the report names unavailable, is said.

A sandbox writes ``null`` for a block it did not fill, and an upload may hold
rows of any form. Neither stops the summary, and neither reads as no traffic.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.parsers.dynamic_parser import DynamicParser
from malspark.parsers.network_parser import NetworkParser, unavailable_network

KINDS = ("dns", "http", "tcp", "udp", "hosts", "domains")


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("value", [None, "text", 7, {"a": 1}, ["x"], [None, 3]])
def test_no_form_of_a_network_block_stops_either_parser(kind: str, value: Any) -> None:
    network = {kind: value, "dns" if kind != "dns" else "http": [{"request": "a.example"}]}
    NetworkParser().parse(network)
    DynamicParser().parse({"network": network})


def test_a_row_and_a_block_that_cannot_be_read_are_counted_beside_what_was() -> None:
    network = {
        "http": ["x", {"host": "a.example", "uri": "/p"}],
        "tcp": "refused",
        "hosts": None,
    }
    for text in (
        NetworkParser().parse(network),
        DynamicParser().parse({"network": network}),
    ):
        assert "a.example" in text and "/p" in text
        assert "http: 1 of 2 rows not read" in text
        assert "tcp: not read, a str where a list is expected" in text
        assert "hosts" not in text.split("Not read")[1], "null is a block the sandbox left out"


def test_a_generic_event_or_statistic_in_another_form_does_not_stop_the_summary() -> None:
    text = DynamicParser().parse(
        {
            "behavior": {
                "generic": ["x", {"category": "persistence", "description": "run key"}],
                "apistats": {"7": "many", "8": {"CreateRemoteThread": 2}},
            }
        }
    )
    assert "run key" in text and "CreateRemoteThread" in text
    assert "1 of 2 rows not read" in text
    assert "behavior.apistats: 1 of 2 entries not read" in text


@pytest.mark.parametrize("empty", [None, {}, [], {"7": None}, {"7": {}}])
def test_statistics_in_no_known_form_are_said_and_empty_ones_are_not(empty: Any) -> None:
    generic = [{"category": "persistence", "description": "run key"}]
    text = DynamicParser().parse({"behavior": {"generic": generic, "apistats": ["CreateFile"]}})
    assert "behavior.apistats: not read, a list where an object is expected" in text
    assert "Not read" not in DynamicParser().parse(
        {"behavior": {"generic": generic, "apistats": empty}}
    )


def test_a_summary_of_readable_blocks_says_nothing_of_the_kind() -> None:
    network = {"http": [{"host": "a.example"}], "hosts": ["203.0.113.7"], "domains": ["b.example"]}
    assert "Not read" not in NetworkParser().parse(network)
    assert "Not read" not in DynamicParser().parse({"network": network})


def test_an_unavailable_part_is_not_reported_as_zero_events() -> None:
    text = DynamicParser().parse({"behavior": {}, "network": {}, "unavailable": ["dns"]})
    assert "ZERO OBSERVED EVENTS" not in text
    assert "NO EVENT IN THE PARTS THE REPORT PROVIDES" in text
    assert "network.dns" in text.split("The others")[0]


def test_the_network_slice_names_the_parts_the_sandbox_did_not_give() -> None:
    report = {"network": {"dns": [], "http": [{"host": "a"}]}, "unavailable": ["dns", "http"]}
    said = unavailable_network(report)
    assert "- dns: the report names it unavailable" in said
    assert "http" not in said, "a part with rows is shown by its rows"
    assert unavailable_network({"network": {}}) == ""
