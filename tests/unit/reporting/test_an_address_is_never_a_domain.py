"""An address is published as an address, wherever a domain field holds it.

A sandbox's HTTP table names the host a request went to, an address as readily
as a name. The projection reads such a host as the address it is, a stored
report's domain row naming one is read the same way, and the publish rule
answers no address as a domain: an address waits for a flow of the sample's
tree or for the judge, and a domain object holding one matches nothing.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.extractors.network_extractor import address_as_a_host
from malspark.reporting.builder import build_consolidated_iocs
from malspark.reporting.ledger_projection import network_from_ledger
from malspark.reporting.misp import build_misp_attributes
from malspark.reporting.models import (
    FileHashes,
    JudgeIndicator,
    MalwareReport,
    NetworkIOCs,
    SampleIdentity,
)
from malspark.reporting.renderers.stix_renderer import (
    ExtendedSTIXRenderer,
    exported_indicator_values,
    pattern_problem,
    publish_answer,
    publishes,
)
from malspark.schemas.evidence import build_entry

SHA256 = "a" * 64
GUEST_NETWORK = "192.168.56.1"
REMOTE = "185.220.101.5"


def _network(**view: Any) -> NetworkIOCs:
    entry = build_entry(
        entry_id="ev_0001",
        seq=1,
        agent="dynamic",
        tool="sandbox_network",
        args={},
        server=None,
        output=json.dumps(view),
    )
    network = network_from_ledger([entry])
    assert network is not None
    return network


def _report(network: NetworkIOCs, **over: Any) -> MalwareReport:
    return MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256=SHA256), file_name="sample.exe"),
        verdict="Malware",
        overall_confidence=0.9,
        network=network,
        **over,
    )


def _patterns(report: MalwareReport) -> list[str]:
    report.consolidated_iocs = build_consolidated_iocs(report)
    return [str(getattr(o, "pattern", "")) for o in ExtendedSTIXRenderer().render(report).objects]


@pytest.mark.parametrize(
    ("host", "address"),
    [
        (REMOTE, REMOTE),
        (f"{REMOTE}:8080", REMOTE),
        ("[2001:DB8:0::1]:443", "2001:db8::1"),
        ("2001:DB8:0::1", "2001:db8::1"),
        ("evil-c2.com", ""),
        ("evil-c2.com:8080", ""),
        ("1.2.3", ""),
        # The one number a client reads as an IPv4 address, in each base.
        ("3118228741", REMOTE),
        ("0xB9DC6505", REMOTE),
        ("027167062405", REMOTE),
        ("3118228741:8080", REMOTE),
        # A number no address is written as.
        ("3271", ""),
        ("99999999999", ""),
        ("", ""),
    ],
)
def test_a_host_is_read_as_the_address_it_is(host: str, address: str) -> None:
    assert address_as_a_host(host) == address


@pytest.mark.parametrize("host", [GUEST_NETWORK, REMOTE, f"{REMOTE}:8080"])
def test_a_request_to_an_address_makes_an_address_row_and_no_domain(host: str) -> None:
    network = _network(http=[{"host": host, "uri": "/agent/status"}])

    assert network.domains == []
    assert [row.address for row in network.ips] == [address_as_a_host(host)]


def test_a_request_s_port_is_no_part_of_the_name() -> None:
    network = _network(http=[{"host": "c2.example7731.com:8080", "uri": "/gate"}])
    report = _report(network)
    patterns = _patterns(report)

    assert [row.fqdn for row in network.domains] == ["c2.example7731.com"]
    assert "[domain-name:value = 'c2.example7731.com']" in patterns
    assert publishes(publish_answer("domain", "c2.example7731.com:8080", "sandbox"))
    assert not publishes(publish_answer("domain", "c2.example7731.com:x", "sandbox"))


def test_an_address_no_process_is_named_for_waits_on_every_surface() -> None:
    report = _report(_network(http=[{"host": GUEST_NETWORK, "uri": "/agent/status"}]))

    patterns = _patterns(report)
    rows = {row.value: row for row in report.consolidated_iocs}

    assert rows[GUEST_NETWORK].kind == "ip"
    assert not publishes(rows[GUEST_NETWORK].published)
    assert not [p for p in patterns if GUEST_NETWORK in p]
    assert not [
        a
        for a in build_misp_attributes(report, report.consolidated_iocs, owner="o")
        if GUEST_NETWORK in a["value"]
    ]


def test_an_address_the_sample_s_tree_requested_is_published_as_an_address() -> None:
    report = _report(
        _network(
            http=[
                {
                    "host": REMOTE,
                    "uri": "/gate",
                    "sample_process_tree": True,
                }
            ]
        )
    )

    patterns = _patterns(report)

    assert f"[ipv4-addr:value = '{REMOTE}']" in patterns
    assert not [p for p in patterns if "domain-name" in p]


class TestAStoredDomainRowNamingAnAddress:
    def test_it_becomes_the_address_s_row(self) -> None:
        network = NetworkIOCs.model_validate(
            {"domains": [{"fqdn": REMOTE, "source": "sandbox"}, {"fqdn": "evil-c2.com"}]}
        )

        assert [row.fqdn for row in network.domains] == ["evil-c2.com"]
        assert [(row.address, row.source) for row in network.ips] == [(REMOTE, "sandbox")]
        assert not [p for p in _patterns(_report(network)) if "domain-name:value = '185" in p]

    def test_the_address_s_own_row_stands(self) -> None:
        network = NetworkIOCs.model_validate(
            {
                "domains": [{"fqdn": REMOTE, "source": "sandbox"}],
                "ips": [{"address": REMOTE, "source": "sandbox", "sample_process_tree": True}],
            }
        )

        assert network.domains == []
        assert [row.sample_process_tree for row in network.ips] == [True]

    def test_the_processes_it_names_stay_with_it(self) -> None:
        network = NetworkIOCs.model_validate(
            {
                "domains": [
                    {
                        "fqdn": REMOTE,
                        "source": "sandbox",
                        "sample_process_tree": False,
                        "made_by": {"outside": ["agent.exe (procid 9)"]},
                    }
                ]
            }
        )

        (row,) = network.ips
        assert row.sample_process_tree is False
        assert row.outside_processes == ["agent.exe (procid 9)"]


class TestTheRule:
    def test_it_answers_no_address_as_a_domain(self) -> None:
        answer = publish_answer("domain", REMOTE, "sandbox")

        assert answer == (
            "no: the publish rule found that it fails the host test: "
            f'"{REMOTE}" is an address, not a domain name'
        )

    def test_a_judge_s_domain_pattern_on_an_address_names_the_address(self) -> None:
        pattern = f"[domain-name:value = '{REMOTE}']"

        (value,) = exported_indicator_values(
            {"objects": [{"type": "indicator", "pattern": pattern}]}
        )

        assert (value.kind, value.value) == ("ip", REMOTE)
        problem = pattern_problem(pattern)
        assert problem is not None and "is an address, not a domain name" in problem[1]

    def test_the_judge_s_keep_of_it_publishes_the_address_as_one(self) -> None:
        network = _network(
            udp=[{"dst": REMOTE, "sample_process_tree": True}],
        )
        report = _report(network, judge_indicators=[JudgeIndicator(kind="ip", value=REMOTE)])

        assert f"[ipv4-addr:value = '{REMOTE}']" in _patterns(report)
