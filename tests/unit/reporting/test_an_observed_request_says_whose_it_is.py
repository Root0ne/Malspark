"""A request the sandbox observed is listed with whose it is.

A detonation records every request of its guest, and the operating system makes
its own beside the sample's. Listed under command and control without a word on
who made them, a certificate check of the guest reads as the sample's traffic.
The line above the table says whose the requests are where one answer holds for
all of them; where it does not, each row says who made it, or that the records
do not settle it. The sample's own come first, so a long list of others leaves
none of them out.

A request is said to be the sample's only where a record of that request says
so. That the sample's process tree reached the address it went to is said as
what it is: another process of the guest may have reached it too.

Every value is synthetic.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import pytest

from malspark.reporting.ledger_projection import network_from_ledger
from malspark.reporting.models import (
    FileHashes,
    MalwareReport,
    NetworkIOCs,
    NetworkIP,
    NetworkURL,
    SampleIdentity,
    TrafficMakers,
    UnplacedTraffic,
)
from malspark.reporting.renderers import MarkdownRenderer, stix_renderer
from malspark.reporting.renderers.layout import ANALYST, BUNDLE, FULL
from malspark.reporting.renderers.markdown import _observed_requests
from malspark.reporting.renderers.stix_renderer import publish_answer, sandbox_row_kwargs
from malspark.schemas.evidence import build_entry
from malspark.schemas.sandbox_report import (
    FLOW_PROCESS_KEY,
    LINEAGE_KEY,
    LINEAGE_LAUNCHER,
    LINEAGE_LAUNCHER_UNSETTLED,
    PROCESS_UNLISTED_KEY,
    SAMPLE_TREE_KEY,
    TRAFFIC_PROCESS_KEY,
)

LAYOUTS = (ANALYST, BUNDLE, FULL)
OWN = {"sample_process_tree": True}
OUTSIDE = {
    "sample_process_tree": False,
    "made_by": TrafficMakers(outside=["updater.exe (procid 12)"]),
}
UNLISTED = {
    "sample_process_tree": False,
    "made_by": TrafficMakers(unlisted=["procid 45", "procid 47"]),
}
UNPLACED = {"unplaced": UnplacedTraffic(processes=["procid 46"], views=[""])}
ADDRESS = "203.0.113.7"
# One the publish rule asks about: the range of the other is reserved for documentation.
PUBLIC_ADDRESS = "45.77.10.30"
# A row of a sandbox's network view, by the process it names.
BY_THE_SAMPLE = {TRAFFIC_PROCESS_KEY: "86", SAMPLE_TREE_KEY: True}
BY_THE_UPDATER = {
    TRAFFIC_PROCESS_KEY: "12",
    SAMPLE_TREE_KEY: False,
    FLOW_PROCESS_KEY: "updater.exe",
}
BY_THE_LAUNCHER = {**BY_THE_UPDATER, LINEAGE_KEY: LINEAGE_LAUNCHER, FLOW_PROCESS_KEY: "start.exe"}
BY_AN_UNLISTED = {TRAFFIC_PROCESS_KEY: "45", PROCESS_UNLISTED_KEY: True}
# A process the record names without saying whose it is.
BY_A_HOST_NOT_SETTLED = {
    TRAFFIC_PROCESS_KEY: "86",
    LINEAGE_KEY: LINEAGE_LAUNCHER_UNSETTLED,
    FLOW_PROCESS_KEY: "wscript.exe",
}
BY_A_NUMBER_ALONE = {TRAFFIC_PROCESS_KEY: "86"}
REACHED = "not established; the sample's process tree reached its address"


def _beside(named: str) -> str:
    return f"not established; its records name {named}, which does not settle whose it is"


def _request(name: str, **facts: Any) -> NetworkURL:
    return NetworkURL(
        url=f"http://{name}/x", method="GET", user_agent="Agent/1.0", source="sandbox", **facts
    )


def _report(network: NetworkIOCs) -> MalwareReport:
    return MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="c" * 64)),
        verdict="Malware",
        generated_at=datetime(2026, 10, 1, 12, 0, tzinfo=UTC),
        network=network,
    )


def _recorded(
    requests: list[dict[str, Any]],
    flows: list[dict[str, Any]],
    *,
    address: str = ADDRESS,
    **marks: Any,
) -> MalwareReport:
    """The report of a run whose sandbox recorded these requests and flows to the address."""
    view = {
        "http": [{"host": address, "method": "GET", "port": 80, **row} for row in requests],
        "tcp": [{"dst": address, **row} for row in flows],
        **marks,
    }
    entry = build_entry(
        entry_id="ev_0001",
        seq=1,
        agent="dynamic",
        tool="sandbox_network",
        args={},
        server=None,
        output=json.dumps(view),
    )
    return _report(network_from_ledger([entry]))


def _listed(
    layout: str, *requests: NetworkURL, ips: tuple[NetworkIP, ...] = ()
) -> tuple[str, list[list[str]], str]:
    return _table(layout, _report(NetworkIOCs(urls=list(requests), ips=list(ips))))


def _table(layout: str, report: MalwareReport) -> tuple[str, list[list[str]], str]:
    """The line above the requests' table, its rows as cells, and the line after it."""
    lines = MarkdownRenderer(layout=layout).render(report).splitlines()
    lead = "Requests" if layout == ANALYST else "_Observed in sandbox:_ requests"
    (at,) = [i for i, line in enumerate(lines) if line.startswith(lead)]
    rows = []
    end = at + 2
    while lines[end].startswith("|"):
        rows.append([cell.strip() for cell in re.split(r"(?<!\\)\|", lines[end])[1:-1]])
        end += 1
    # The mark of the entry every row was read in stands before the colon.
    line = re.sub(r"\[\[\d+\]\]\([^)]*\)(?=:$)", "", lines[at])
    return line, rows, lines[end + 1]


def _said(layout: str, whose: str) -> str:
    if layout == ANALYST:
        return " ".join(filter(None, ("Requests", whose, "_(observed)_:")))
    return " ".join(filter(None, ("_Observed in sandbox:_ requests", whose)))


@pytest.mark.parametrize("layout", LAYOUTS)
class TestOneAnswerForAllOfThem:
    def test_the_sample_s_own(self, layout: str) -> None:
        line, rows, _after = _listed(layout, _request("a.example", **OWN))

        assert line == _said(layout, "of the sample's process tree")
        assert "Made by" not in rows[0]
        assert len(rows) == 3

    def test_requests_whose_row_states_nothing(self, layout: str) -> None:
        # As a report stored before a row kept whose it is holds them.
        line, rows, _after = _listed(layout, _request("a.example"), _request("b.example"))

        assert line == _said(layout, "whose attribution is not established")
        assert "Made by" not in rows[0]

    @pytest.mark.parametrize(
        ("facts", "named"),
        [
            ({}, ""),
            (BY_A_HOST_NOT_SETTLED, "wscript.exe (procid 86)"),
            (BY_A_NUMBER_ALONE, "procid 86"),
        ],
        ids=["no-process", "a-script-host-naming-the-launcher", "a-number-alone"],
    )
    def test_requests_whose_records_do_not_settle_it(
        self, layout: str, facts: dict[str, Any], named: str
    ) -> None:
        report = _recorded([{"uri": "/a", **facts}], [{"dport": 80, **facts}])
        line, rows, _after = _table(layout, report)

        assert line == _said(layout, "whose attribution is not established")
        assert ("Made by" in rows[0]) is bool(named)
        # The process the record names stands beside the open state.
        assert not named or rows[2][-1] == _beside(named)

    def test_one_of_two_records_that_names_no_process(self, layout: str) -> None:
        report = _recorded([{"uri": "/a", **BY_THE_UPDATER}, {"uri": "/a"}], [])
        line, rows, _after = _table(layout, report)

        assert line == _said(layout, "whose attribution is not established")
        assert len(rows) == 3

    def test_none_of_the_sample_s(self, layout: str) -> None:
        line, rows, _after = _listed(
            layout,
            _request("a.example", **OUTSIDE),
            _request("b.example", **UNLISTED),
            _request("c.example", **UNPLACED),
        )

        assert line == _said(layout, "that no record places in the sample's process tree")
        assert rows[0][-1] == "Made by"
        assert [row[-1] for row in rows[2:]] == [
            "a process outside the sample's process tree (updater.exe (procid 12))",
            "processes the report does not list (procid 45, procid 47)",
            "a process that could not be placed, as only part of the network view was read "
            "(procid 46)",
        ]

    def test_a_row_that_says_no_more_than_that_it_is_another_s(self, layout: str) -> None:
        line, rows, _after = _listed(layout, _request("a.example", sample_process_tree=False))

        assert line == _said(layout, "that no record places in the sample's process tree")
        assert rows[2][-1] == "not established"


@pytest.mark.parametrize("layout", LAYOUTS)
class TestADifferentAnswerForEach:
    def test_each_row_says_it_and_the_sample_s_come_first(self, layout: str) -> None:
        line, rows, _after = _listed(
            layout,
            _request("a.example", **UNLISTED),
            _request("b.example"),
            _request("c.example", **OWN),
        )

        assert line == _said(layout, "")
        assert [(row[1], row[-1]) for row in rows[2:]] == [
            ("`hxxp://c[.]example/x`", "the sample's process tree"),
            ("`hxxp://b[.]example/x`", "not established"),
            (
                "`hxxp://a[.]example/x`",
                "processes the report does not list (procid 45, procid 47)",
            ),
        ]

    def test_a_long_list_of_others_leaves_none_of_the_sample_s_out(self, layout: str) -> None:
        others = [_request(f"o{n}.example", **UNLISTED) for n in range(25)]
        _line, rows, after = _listed(layout, *others, _request("own.example", **OWN))

        assert rows[2][1] == "`hxxp://own[.]example/x`"
        assert len(rows) == 2 + 20
        assert after.startswith("_6 more requests not shown here")

    def test_a_process_s_name_stays_in_its_cell(self, layout: str) -> None:
        makers = TrafficMakers(outside=["a|b*c* <i>.exe (procid 9)"])
        _line, rows, _after = _listed(
            layout, _request("a.example", sample_process_tree=False, made_by=makers)
        )

        assert len(rows[2]) == len(rows[0])
        assert r"a\|b\*c\* \<i\>.exe" in rows[2][-1]


@pytest.mark.parametrize("layout", LAYOUTS)
class TestARequestToAnAddress:
    """What reached its address is a fact of the address, and never says who made the request."""

    def test_a_flow_of_the_sample_s_to_the_address_does_not_make_it_the_sample_s(
        self, layout: str
    ) -> None:
        report = _recorded(
            [{"uri": "/a"}], [{"dport": 443, **BY_THE_SAMPLE}, {"dport": 80, **BY_THE_UPDATER}]
        )
        (address,) = report.network.ips
        line, rows, _after = _table(layout, report)

        assert address.sample_process_tree is True
        assert line == _said(layout, "whose attribution is not established")
        assert rows[0][-1] == "Made by"
        assert [row[-1] for row in rows[2:]] == [REACHED]

    def test_another_request_of_the_sample_s_does_not_make_it_the_sample_s(
        self, layout: str
    ) -> None:
        report = _recorded([{"uri": "/b"}, {"uri": "/a", **BY_THE_SAMPLE}], [])
        line, rows, _after = _table(layout, report)

        assert line == _said(layout, "")
        assert [(row[1], row[-1]) for row in rows[2:]] == [
            ("`hxxp://203[.]0[.]113[.]7/a`", "the sample's process tree"),
            ("`hxxp://203[.]0[.]113[.]7/b`", REACHED),
        ]

    def test_its_own_record_comes_first(self, layout: str) -> None:
        report = _recorded([{"uri": "/a", **BY_THE_UPDATER}], [{"dport": 443, **BY_THE_SAMPLE}])
        line, rows, _after = _table(layout, report)

        assert line == _said(layout, "that no record places in the sample's process tree")
        assert (
            rows[2][-1] == "a process outside the sample's process tree (updater.exe (procid 12))"
        )

    def test_a_row_that_says_it_is_another_s_is_not_answered_by_its_address(
        self, layout: str
    ) -> None:
        reached = NetworkIP(address=ADDRESS, source="sandbox", sample_process_tree=True)
        line, rows, _after = _listed(
            layout, _request(ADDRESS, sample_process_tree=False), ips=(reached,)
        )

        assert line == _said(layout, "that no record places in the sample's process tree")
        assert rows[2][-1] == "not established"

    @pytest.mark.parametrize(
        "ips",
        [
            (NetworkIP(address=ADDRESS, source="sandbox", sample_process_tree=False),),
            (NetworkIP(address=ADDRESS, source="sandbox"),),
            (NetworkIP(address=ADDRESS, source="strings", sample_process_tree=True),),
            (),
        ],
        ids=["another-s", "unattributed", "read-in-the-file", "no-row"],
    )
    def test_an_address_the_sample_is_not_recorded_to_reach_says_nothing_of_it(
        self, layout: str, ips: tuple[NetworkIP, ...]
    ) -> None:
        line, rows, _after = _listed(layout, _request(ADDRESS), ips=ips)

        assert line == _said(layout, "whose attribution is not established")
        assert "Made by" not in rows[0]

    def test_those_whose_address_the_sample_reached_stand_before_the_rest(
        self, layout: str
    ) -> None:
        reached = NetworkIP(address=ADDRESS, source="sandbox", sample_process_tree=True)
        others = [_request(f"o{n}.example") for n in range(25)]
        _line, rows, _after = _listed(layout, *others, _request(ADDRESS), ips=(reached,))

        assert [row[-1] for row in rows[2:5]] == [REACHED, "not established", "not established"]


class TestTheProcessesOfAnotherLineage:
    """Each kind a sandbox's record can name, read from the record and said in its cell."""

    @pytest.mark.parametrize(
        ("facts", "said"),
        [
            (
                BY_THE_UPDATER,
                "a process outside the sample's process tree (updater.exe (procid 12))",
            ),
            (BY_THE_LAUNCHER, "the launcher's process (start.exe (procid 12))"),
            (BY_AN_UNLISTED, "a process the report does not list (procid 45)"),
        ],
        ids=["outside", "launcher", "unlisted"],
    )
    def test_the_cell_names_the_process_the_record_names(
        self, facts: dict[str, Any], said: str
    ) -> None:
        _line, rows, _after = _table(ANALYST, _recorded([{"uri": "/a", **facts}], []))

        assert rows[2][-1] == said

    def test_processes_of_two_kinds_and_more_than_are_named(self) -> None:
        makers = TrafficMakers(launcher=["start.exe (procid 3)"], disputed=["procid 9"], more=True)
        _line, rows, _after = _listed(
            ANALYST, _request("a.example", sample_process_tree=False, made_by=makers)
        )

        assert rows[2][-1] == (
            "the launcher's process (start.exe (procid 3)) and a process whose lineage the "
            "report's two facts dispute (procid 9) (and further processes)"
        )

    def test_a_process_only_a_part_of_a_view_names(self) -> None:
        report = _recorded([{"uri": "/a", **BY_AN_UNLISTED}], [], next_offset=1, http_total=2)
        _line, rows, _after = _table(ANALYST, report)

        assert rows[2][-1] == (
            "a process that could not be placed, as only part of the network view was read "
            "(procid 45)"
        )

    def test_a_process_of_a_part_no_detonation_is_kept_for(self) -> None:
        unplaced = UnplacedTraffic(processes=["procid 46"])
        _line, rows, _after = _listed(ANALYST, _request("a.example", unplaced=unplaced))

        assert rows[2][-1] == (
            "a process that could not be placed, as only part of the network view was read "
            "(procid 46)"
        )

    def test_a_placed_process_beside_one_that_was_not(self) -> None:
        unplaced = UnplacedTraffic(
            processes=["procid 46", "procid 48"],
            views=["later"],
            placed=TrafficMakers(outside=["updater.exe (procid 12)"]),
            more=True,
        )
        _line, rows, _after = _listed(ANALYST, _request("a.example", unplaced=unplaced))

        assert rows[2][-1] == (
            "a process outside the sample's process tree (updater.exe (procid 12)) and "
            "processes that could not be placed, as only part of detonation later's network view "
            "was read (procid 46, procid 48) (and further processes)"
        )

    @pytest.mark.parametrize("facts", [OUTSIDE, UNLISTED], ids=["outside", "unlisted"])
    def test_the_indicator_s_answer_names_the_same_processes(self, facts: dict[str, Any]) -> None:
        request = _request("relay.example.net", **facts)
        report = _report(NetworkIOCs(urls=[request]))
        _line, rows, _after = _table(ANALYST, report)
        answer = publish_answer(
            "url", request.url, "sandbox", None, **sandbox_row_kwargs(report, "url", request.url)
        )

        assert answer.startswith("no: ")
        assert rows[2][-1] in answer

    @pytest.mark.parametrize(
        ("facts", "said"),
        [
            (
                BY_A_HOST_NOT_SETTLED,
                "whose attribution is not established (wscript.exe (procid 86))",
            ),
            (BY_A_NUMBER_ALONE, "did not place the process a flow to it names by id"),
        ],
        ids=["a-script-host-naming-the-launcher", "a-number-alone"],
    )
    def test_the_indicator_s_answer_settles_no_more_than_the_table(
        self, facts: dict[str, Any], said: str
    ) -> None:
        report = _recorded(
            [{"uri": "/a", **facts}], [{"dport": 80, **facts}], address=PUBLIC_ADDRESS
        )
        (request,) = report.network.urls
        line, rows, _after = _table(ANALYST, report)

        assert line == _said(ANALYST, "whose attribution is not established")
        (named,) = report.network.named_beside[request.url].processes
        assert rows[2][-1] == _beside(named)
        for kind, value in (("url", request.url), ("ip", PUBLIC_ADDRESS)):
            answer = publish_answer(
                kind, value, "sandbox", None, **sandbox_row_kwargs(report, kind, value)
            )
            assert answer.startswith("no: ")
            assert said in answer
            assert "outside the sample's process tree" not in answer

    @pytest.mark.parametrize(
        "name",
        ["http://a.example/x.exe", "203.0.113.9.exe", "one\ntwo.exe", "[a](http://b.example).exe"],
        ids=["url", "address", "line-break", "link"],
    )
    def test_a_name_the_guest_chose_stays_text_in_its_cell(self, name: str) -> None:
        makers = TrafficMakers(outside=[f"{name} (procid 9)"])
        _line, rows, _after = _listed(
            ANALYST, _request("a.example", sample_process_tree=False, made_by=makers)
        )

        assert len(rows) == 3
        assert len(rows[2]) == len(rows[0])
        assert "http://" not in rows[2][-1]
        assert re.search(r"(?<!\\)\]\(", rows[2][-1]) is None


def test_the_report_s_lookup_is_built_once_for_the_table(monkeypatch: pytest.MonkeyPatch) -> None:
    built: list[str] = []
    memo = stix_renderer._memo

    def counted(report: Any, name: str, build: Callable[[], Any]) -> Any:
        def _build() -> Any:
            built.append(name)
            return build()

        return memo(report, name, _build)

    monkeypatch.setattr(stix_renderer, "_memo", counted)
    report = _report(NetworkIOCs(urls=[_request(f"203.0.113.{n}") for n in range(1, 60)]))
    _observed_requests(report, str, status=True)

    assert built == ["network_index"]
