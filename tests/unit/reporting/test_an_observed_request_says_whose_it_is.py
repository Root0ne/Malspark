"""A request the sandbox observed is listed with whose it is.

A detonation records every request of its guest, and the operating system makes
its own beside the sample's. Listed under command and control without a word on
who made them, a certificate check of the guest reads as the sample's traffic.
The line above the table says whose the requests are where one answer holds for
all of them; where it does not, each row names the process that made it. The
sample's own come first, so a long list of others leaves none of them out.

Every value is synthetic.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

import pytest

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
from malspark.reporting.renderers import MarkdownRenderer
from malspark.reporting.renderers.layout import ANALYST, BUNDLE, FULL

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


def _request(name: str, **facts: Any) -> NetworkURL:
    return NetworkURL(
        url=f"http://{name}/x", method="GET", user_agent="Agent/1.0", source="sandbox", **facts
    )


def _listed(
    layout: str, *requests: NetworkURL, ips: tuple[NetworkIP, ...] = ()
) -> tuple[str, list[list[str]], str]:
    """The line above the requests' table, its rows as cells, and the line after it."""
    report = MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="c" * 64)),
        verdict="Malware",
        generated_at=datetime(2026, 10, 1, 12, 0, tzinfo=UTC),
        network=NetworkIOCs(urls=list(requests), ips=list(ips)),
    )
    lines = MarkdownRenderer(layout=layout).render(report).splitlines()
    lead = "Requests" if layout == ANALYST else "_Observed in sandbox:_ requests"
    (at,) = [i for i, line in enumerate(lines) if line.startswith(lead)]
    rows = []
    end = at + 2
    while lines[end].startswith("|"):
        rows.append([cell.strip() for cell in re.split(r"(?<!\\)\|", lines[end])[1:-1]])
        end += 1
    return lines[at], rows, lines[end + 1]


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

    def test_requests_that_state_no_process(self, layout: str) -> None:
        # The records name none, or the report was stored before a row kept it.
        line, rows, _after = _listed(layout, _request("a.example"), _request("b.example"))

        assert line == _said(layout, "whose process is not stated")
        assert "Made by" not in rows[0]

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
            "a process the report does not list (procid 45, procid 47)",
            "the publish rule read only part of the network view and did not place the process "
            "the requests to it name by id (procid 46)",
        ]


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
            ("`hxxp://b[.]example/x`", "not stated"),
            (
                "`hxxp://a[.]example/x`",
                "a process the report does not list (procid 45, procid 47)",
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
    """Whose it is where its own record names no process is what the publish rule reads: its
    address's flows."""

    def test_the_sample_s_address_makes_it_the_sample_s(self, layout: str) -> None:
        reached = NetworkIP(address=ADDRESS, source="sandbox", sample_process_tree=True)
        line, rows, _after = _listed(layout, _request(ADDRESS), ips=(reached,))

        assert line == _said(layout, "")
        assert rows[2][-1] == "the sample's process tree, by the flows to its address"

    def test_its_own_record_comes_first(self, layout: str) -> None:
        reached = NetworkIP(address=ADDRESS, source="sandbox", sample_process_tree=True)
        line, rows, _after = _listed(layout, _request(ADDRESS, **OUTSIDE), ips=(reached,))

        assert line == _said(layout, "that no record places in the sample's process tree")
        assert rows[2][-1].startswith("a process outside the sample's process tree")

    def test_another_s_address_says_nothing_of_it(self, layout: str) -> None:
        reached = NetworkIP(address=ADDRESS, source="sandbox", sample_process_tree=False)
        line, _rows, _after = _listed(layout, _request(ADDRESS), ips=(reached,))

        assert line == _said(layout, "whose process is not stated")
