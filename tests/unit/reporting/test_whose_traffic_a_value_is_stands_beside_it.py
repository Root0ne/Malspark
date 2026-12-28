"""Whose traffic an observed value is stands beside it wherever the value is given.

The writers of the sections on endpoints are given each name, address and request with whose
it is. A record that names a process and leaves open whose it is keeps that process beside
the open state, and the publish rule reads nothing of it. A TLS fingerprint names no process,
and a run whose every request is another process's recorded no channel of the sample.
Every value here is made up for the test.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.reporting.composer import _bundle_text
from malspark.reporting.evidence_bundles import NO_TRAFFIC_RECORDED, TRAFFIC_MAKERS_FACT, bundle_for
from malspark.reporting.ledger_projection import (
    NamedProcess,
    Viewed,
    _MakerTally,
    network_from_ledger,
)
from malspark.reporting.models import (
    FileHashes,
    MalwareReport,
    NamedBeside,
    NetworkDomain,
    NetworkIOCs,
    NetworkIP,
    NetworkURL,
    SampleIdentity,
    TrafficMakers,
    UnplacedTraffic,
)
from malspark.reporting.renderers.layout import ANALYST, BUNDLE
from malspark.reporting.renderers.markdown import MarkdownRenderer, _endpoint
from malspark.reporting.renderers.stix_renderer import (
    NO_INDICATOR_ADDRESS,
    publish_answer,
    request_made_by,
)
from malspark.schemas.evidence import LedgerEntry
from tests.linear_cost import assert_scales

OWN = {"platform_process": "4", "process": "s.exe", "sample_process_tree": True}
OTHER = {"platform_process": "8", "process": "host.exe", "sample_process_tree": False}
OPEN = {"platform_process": "9", "process": "open.exe"}


def _network(*requests: dict[str, Any]) -> NetworkIOCs:
    entry = LedgerEntry(
        id="ev_0001",
        tool="sandbox_network",
        agent="pipeline",
        structured={"http": list(requests), "dns": [], "tcp": [], "udp": []},
    )
    found = network_from_ledger([entry])
    assert found is not None
    return found


def _request(maker: dict[str, Any], host: str = "a.example.org") -> dict[str, Any]:
    return {"host": host, "url": f"http://{host}/x", "method": "GET", **maker}


def _report(network: NetworkIOCs) -> MalwareReport:
    return MalwareReport(
        verdict="Malware",
        identity=SampleIdentity(hashes=FileHashes(sha256="ab" * 32), file_name="s.exe"),
        network=network,
    )


class TestANamedProcessStaysBesideAnOpenState:
    def test_a_process_whose_side_is_not_stated_is_named(self) -> None:
        network = _network(_request(OPEN))
        for row in (network.urls[0], network.domains[0]):
            assert row.sample_process_tree is None and row.made_by is None
        for name in (network.urls[0].url, network.domains[0].fqdn):
            assert network.named_beside[name].processes == ["open.exe (procid 9)"]
        assert request_made_by(_report(network), network.urls[0]) == (
            None,
            "not established; its records name open.exe (procid 9), which does not settle "
            "whose it is",
        )

    def test_one_record_naming_a_process_and_one_naming_none(self) -> None:
        network = _network(_request(OTHER), _request({}))

        assert network.urls[0].made_by is None and network.urls[0].sample_process_tree is None
        assert network.named_beside[network.urls[0].url].processes == ["host.exe (procid 8)"]

    def test_a_settled_row_says_nothing_more(self) -> None:
        for maker in (OWN, OTHER):
            assert _network(_request(maker)).named_beside == {}
        network = _network(_request(OWN), _request(OPEN))
        assert network.urls[0].sample_process_tree is True and network.named_beside == {}

    def test_a_row_naming_no_process_dumps_as_before(self) -> None:
        assert "named_beside" not in _network(_request({})).model_dump()

    def test_the_publish_rule_reads_nothing_of_it(self) -> None:
        url = NetworkURL(url="http://a.example.org/x", source="sandbox")
        named = {url.url: NamedBeside(processes=["open.exe (procid 9)"])}

        assert self._decision(NetworkIOCs(urls=[url])) == self._decision(
            NetworkIOCs(urls=[url], named_beside=named)
        )

    @staticmethod
    def _decision(network: NetworkIOCs) -> Any:
        from malspark.reporting.builder import build_consolidated_iocs

        report = _report(network)
        return [(ioc.value, ioc.model_dump()) for ioc in build_consolidated_iocs(report)]

    def test_many_records_are_read_in_linear_time(self) -> None:
        def reading(size: int) -> Any:
            rows = [_request({**OPEN, "platform_process": str(n + 10)}) for n in range(size)]
            return lambda: _network(*rows)

        assert_scales(reading, 200)

    @pytest.mark.parametrize("in_part", [False, True])
    def test_many_names_of_one_address_many_processes_reached(self, in_part: bool) -> None:
        def reading(size: int) -> Any:
            address = self._address(size)
            for named in self._processes(size):
                address.add_unplaced(named, "")
            return lambda: [_MakerTally().take(address, 16, in_part=in_part) for _ in range(size)]

        assert_scales(reading, 1000)
        name = _MakerTally()
        name.take(self._address(40), 16, in_part=in_part)
        assert len(name.beside) == 16 and name.more

    @staticmethod
    def _processes(count: int) -> list[NamedProcess]:
        row = {"process": "open.exe"}
        return [NamedProcess.of(row, str(n + 1), Viewed()) for n in range(count)]

    def _address(self, processes: int) -> _MakerTally:
        address = _MakerTally()
        for named in self._processes(processes):
            address.beside.add(named)
        return address


class TestAWriterIsToldWhoseTrafficEachValueIs:
    NETWORK = NetworkIOCs(
        urls=[
            NetworkURL(url="http://own.example.org/a", source="sandbox", sample_process_tree=True),
            NetworkURL(url="http://text.example.org/b", source="strings"),
        ],
        domains=[
            NetworkDomain(fqdn="open.example.org", source="sandbox"),
            NetworkDomain(fqdn="unsaid.example.org"),
        ],
        ips=[
            NetworkIP(
                address="198.51.100.7",
                source="sandbox",
                sample_process_tree=False,
                outside_processes=["host.exe (procid 8)"],
            )
        ],
    )

    def test_each_value_stands_under_its_maker(self) -> None:
        for section in ("command_and_control", "communications", "configuration"):
            bundle = bundle_for(section, _report(self.NETWORK), None, None)

            assert bundle["facts"][TRAFFIC_MAKERS_FACT] == {
                "the sample's process tree": ["http://own.example.org/a"],
                NO_TRAFFIC_RECORDED: ["http://text.example.org/b"],
                "not established": ["open.example.org"],
                "a process outside the sample's process tree (host.exe (procid 8))": [
                    "198.51.100.7"
                ],
            }
            assert f"- {TRAFFIC_MAKERS_FACT}: " in _bundle_text(section, bundle)

    def test_a_run_with_no_value_has_no_such_line(self) -> None:
        bundle = bundle_for("configuration", _report(NetworkIOCs()), None, None)

        assert TRAFFIC_MAKERS_FACT not in _bundle_text("configuration", bundle)


class TestTheReportSaysWhoseConnections:
    CLOSING = "No command-and-control channel of the sample was recorded in this run"

    @staticmethod
    def _render(network: NetworkIOCs) -> str:
        return MarkdownRenderer(layout=ANALYST).render(_report(network))

    def test_a_tls_fingerprint_names_no_process(self) -> None:
        network = NetworkIOCs(ja3_fingerprints=["e" * 32])
        said = "TLS fingerprints of connections whose process the record does not name"

        assert said in self._render(network)
        assert said in MarkdownRenderer(layout=BUNDLE).render(_report(network))

    def test_requests_of_others_alone_are_no_channel_of_the_sample(self) -> None:
        assert self.CLOSING in self._render(_network(_request(OTHER)))

    def test_with_traffic_of_the_sample_nothing_is_said(self) -> None:
        assert self.CLOSING not in self._render(_network(_request(OWN)))
        assert self.CLOSING not in self._render(_network(_request({})))
        reached = _network(_request(OTHER))
        reached.ips.append(
            NetworkIP(address="198.51.100.9", source="sandbox", sample_process_tree=True)
        )
        assert self.CLOSING not in self._render(reached)

    def test_a_request_whose_maker_is_open_leaves_it_unsaid(self) -> None:
        for maker in ({}, OPEN):
            mixed = _network(_request(OTHER), _request(maker, "b.example.org"))
            assert self.CLOSING not in self._render(mixed)
        view = UnplacedTraffic(processes=["host.exe (procid 8)"], views=["d1"])
        part = NetworkURL(url="http://b.example.org/x", source="sandbox", unplaced=view)
        assert self.CLOSING not in self._render(NetworkIOCs(urls=[part]))
        disputed = NetworkURL(
            url="http://b.example.org/x",
            source="sandbox",
            sample_process_tree=False,
            made_by=TrafficMakers(disputed=["host.exe (procid 8)"]),
        )
        assert self.CLOSING not in self._render(NetworkIOCs(urls=[disputed]))

    def test_a_process_the_sample_acted_on_leaves_it_unsaid(self) -> None:
        acting = [{"platform_process": "4", "process": "s.exe", "signature": "injection"}]
        found = _network(
            _request(OTHER), _request({**OTHER, "acted_on_by": acting}, "b.example.org")
        )

        assert "acting on: s.exe (procid 4)" in self._render(found)
        assert self.CLOSING not in self._render(found)

        named = "open.exe (procid 9), which the sandbox records a process of the sample's tree "
        beside = _network(_request(OTHER))
        assert self.CLOSING in self._render(beside)
        beside.named_beside["q.example.org"] = NamedBeside(
            processes=[f"{named}acting on: s.exe (procid 4)"]
        )
        assert self.CLOSING not in self._render(beside)

    def test_an_address_whose_maker_is_not_stated_leaves_it_unsaid(self) -> None:
        for said, stated in (
            ({}, False),
            ({"launcher_unsettled_processes": ["host.exe (procid 7)"]}, False),
            ({"unlisted_processes": ["procid 7"]}, True),
            ({"sample_process_tree": False}, True),
        ):
            network = _network(_request(OTHER))
            network.ips.append(NetworkIP(address="198.51.100.9", source="sandbox", **said))
            assert (self.CLOSING in self._render(network)) is stated


def test_an_address_that_is_no_indicator_is_said_so_in_one_wording() -> None:
    assert _endpoint("10.0.0.5:22") == f"`10[.]0[.]0[.]5:22` ({NO_INDICATOR_ADDRESS})"
    assert publish_answer("ip", "10.0.0.5", "strings").endswith(NO_INDICATOR_ADDRESS)
