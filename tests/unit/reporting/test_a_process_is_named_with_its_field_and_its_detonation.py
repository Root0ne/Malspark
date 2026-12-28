"""A process a network row names is said by its own field, in its own detonation, and counted.

Two detonations number their processes apart, so an id alone names one only
where the run read one detonation. An id is written under the field the
report states it under. One process is named once however its rows spell its
image, and a sentence on several processes speaks of several. The rows are made up.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.pipeline.triage_pack import PACK_SOURCE, PIPELINE
from malspark.reporting.builder import _process_tree_words
from malspark.reporting.ledger_projection import (
    NamedProcess,
    Viewed,
    _MakerTally,
    _programs_named,
    network_from_ledger,
    traffic_maker,
)
from malspark.reporting.models import (
    FlowProcess,
    FlowReading,
    NetworkIP,
    NetworkURL,
    TrafficMakers,
    UnplacedTraffic,
)
from malspark.reporting.renderers.stix_renderer import (
    address_flow_reason,
    address_made_by,
    name_made_by_reason,
    request_made_by,
)
from malspark.schemas.evidence import LedgerEntry, build_entry
from tests.linear_cost import assert_scales

ADDRESS = "203.0.113.9"
HOST = "asked.example"


def _facts(number: int, **more: Any) -> dict[str, Any]:
    return {"procid": number, "platform_process": str(number), "process_not_listed": True, **more}


def _view(number: int, rows: dict[str, Any], detonation: str = "") -> LedgerEntry:
    """The platform's own read of one detonation's network view."""
    stated = {"detonation": detonation, "launched_with": "-x"} if detonation else {}
    return build_entry(
        entry_id=f"ev_{number:04d}",
        seq=number,
        agent=PIPELINE,
        tool="sandbox_network",
        args={"detonation": detonation} if detonation else {},
        server=PIPELINE,
        source=PACK_SOURCE,
        output=json.dumps({**stated, **rows}),
    )


def _rows(number: int, **more: Any) -> dict[str, Any]:
    return {
        "tcp": [{"dst": ADDRESS, "dport": 443, **_facts(number, **more)}],
        "http": [{"host": HOST, "uri": "/a", **_facts(number, **more)}],
    }


def _network(*views: LedgerEntry) -> Any:
    network = network_from_ledger(list(views))
    assert network is not None
    return network


class TestTheDetonation:
    def test_ids_of_two_detonations_each_name_theirs(self) -> None:
        network = _network(_view(1, _rows(47)), _view(2, _rows(46), "d2"))
        (request,) = network.urls
        assert request.made_by.unlisted == [
            "procid 47 in detonation d1",
            "procid 46 in detonation d2",
        ]
        (address,) = network.ips
        assert address.unlisted_processes == request.made_by.unlisted

    def test_one_number_in_two_detonations_is_two_processes(self) -> None:
        network = _network(_view(1, _rows(47)), _view(2, _rows(47), "d2"))
        assert len(network.urls[0].made_by.unlisted) == 2

    def test_a_listed_process_keeps_its_image(self) -> None:
        listed = {"process_not_listed": False, "sample_process_tree": False, "process": "svc.exe"}
        network = _network(_view(1, _rows(4, **listed)), _view(2, _rows(5, **listed), "d2"))
        assert network.ips[0].outside_processes == [
            "svc.exe (procid 4 in detonation d1)",
            "svc.exe (procid 5 in detonation d2)",
        ]

    def test_a_run_of_one_detonation_names_none(self) -> None:
        network = _network(_view(1, _rows(47)))
        assert network.urls[0].made_by.unlisted == ["procid 47"]


class TestTheField:
    @pytest.mark.parametrize(
        ("row", "named"),
        [
            ({"procid": 47, "pid": 1300, "platform_process": "47"}, "procid 47"),
            ({"pid": 1300, "platform_process": "1300"}, "pid 1300"),
            ({"platform_process": "9"}, "procid 9"),
        ],
    )
    def test_an_id_is_said_under_the_field_that_holds_it(
        self, row: dict[str, Any], named: str
    ) -> None:
        assert traffic_maker({**row, "process_not_listed": True}) == ("unlisted", named)
        outside = {**row, "sample_process_tree": False, "process": "svc.exe"}
        assert traffic_maker(outside) == ("outside", f"svc.exe ({named})")


class TestTheProgramsOfOneProcess:
    @pytest.mark.parametrize(
        ("images", "named"),
        [
            (["svc.exe"], "svc.exe"),
            (["svc.exe", "SVC.EXE"], "svc.exe"),
            (["svc.exe", "C:\\Windows\\svc.exe"], "C:\\Windows\\svc.exe"),
            (["C:\\Windows\\svc.exe", "c:/windows/SVC.exe", "svc.exe"], "C:\\Windows\\svc.exe"),
            (["sh", "curl"], "sh or curl"),
            (["curl", "sh", "curl"], "curl or sh"),
            (["sh", "curl", "/bin/sh"], "/bin/sh or curl"),
            (["svc.exe", "C:\\a\\svc.exe", "C:\\b\\svc.exe"], "C:\\a\\svc.exe or C:\\b\\svc.exe"),
            (["a", "b", "c"], "a or b or c"),
            (["a", "b", "c", "d"], "a or b or c or 1 more"),
            (["a", "b", "/x/c", "d", "c", "e"], "a or b or /x/c or 2 more"),
            ([], ""),
        ],
    )
    def test_each_program_is_named_once_in_its_fuller_spelling(
        self, images: list[str], named: str
    ) -> None:
        assert _programs_named(images) == named


PATH = "C:\\Windows\\System32\\svc.exe"
OUTSIDE = {"process_not_listed": False, "sample_process_tree": False}


def _made(*rows: dict[str, Any]) -> dict[str, Any]:
    """One view with a flow and a request of the process each of ``rows`` states."""
    facts = [_facts(**{"number": 4, **row}) for row in rows]
    return {
        "tcp": [{"dst": ADDRESS, "dport": 443, **held} for held in facts],
        "http": [{"host": HOST, "uri": "/a", **held} for held in facts],
    }


class TestOneProcessIsOne:
    @pytest.mark.parametrize(
        ("images", "named"),
        [
            (["svc.exe", PATH], f"{PATH} (procid 4)"),
            ([PATH, "svc.exe"], f"{PATH} (procid 4)"),
            (["svc.exe", "SvC.exe"], "svc.exe (procid 4)"),
            # A process that starts another program in its place keeps its number.
            (["sh", "curl", "sh"], "sh or curl (procid 4)"),
            (["sh", "", "curl"], "sh or curl (procid 4)"),
            (["", "sh", "SH", "curl"], "sh or curl (procid 4)"),
            (["sh", "curl", "nc", "id"], "sh or curl or nc or 1 more (procid 4)"),
        ],
    )
    def test_two_spellings_of_one_process(self, images: list[str], named: str) -> None:
        rows = [{**OUTSIDE, **({"process": image} if image else {})} for image in images]
        network = _network(_view(1, _made(*rows)))
        (request,), (address,) = network.urls, network.ips
        assert request.made_by.outside == address.outside_processes == [named]
        words = f"a process outside the sample's process tree ({named})"
        assert request_made_by(None, request)[1] == words == address_made_by(address)
        assert words in address_flow_reason(address)
        assert _process_tree_words(address) == f"reached by {words}"

    def test_the_flows_left_unplaced_name_each_program(self) -> None:
        # The address's reading names a process with its programs as the lists do.
        rows = [{"process_not_listed": False, "process": image} for image in ("sh", "curl")]
        (address,) = _network(_view(1, _made(*rows))).ips
        (process,) = address.flow_reading.processes
        assert process.image == "sh or curl"
        assert "sh or curl procid 4" in address_flow_reason(address)

    def test_more_programs_than_are_kept_are_not_counted_as_all(self) -> None:
        rows = [{**OUTSIDE, "process": f"p{n}"} for n in range(40)]
        (request,), (address,) = (net := _network(_view(1, _made(*rows)))).urls, net.ips
        (named,) = request.made_by.outside
        assert named == "p0 or p1 or p2 or at least 14 more (procid 4)"
        assert address.outside_processes == [named]
        assert address.flow_reading.processes[0].image == "p0 or p1 or p2 or at least 14 more"

    def test_a_row_without_an_image_takes_another_row_s(self) -> None:
        network = _network(_view(1, _made({}, {"process": "a.exe"}, {})))
        (request,), (address,) = network.urls, network.ips
        assert request.made_by.unlisted == address.unlisted_processes == ["a.exe (procid 4)"]
        assert request_made_by(None, request)[1] == (
            "a process the report does not list (a.exe (procid 4))"
        )

    def test_two_processes_of_one_image_are_two(self) -> None:
        rows = [{**OUTSIDE, "process": "svc.exe", "number": n} for n in (4, 5)]
        (request,) = _network(_view(1, _made(*rows))).urls
        assert request_made_by(None, request)[1] == (
            "processes outside the sample's process tree (svc.exe (procid 4), svc.exe (procid 5))"
        )

    def test_one_number_in_two_detonations_is_two(self) -> None:
        first, second = {**OUTSIDE, "process": "svc.exe"}, {**OUTSIDE, "process": PATH}
        network = _network(_view(1, _made(first)), _view(2, _made(second), "d2"))
        assert network.urls[0].made_by.outside == [
            "svc.exe (procid 4 in detonation d1)",
            f"{PATH} (procid 4 in detonation d2)",
        ]

    def test_one_number_in_two_tasks_is_two(self) -> None:
        rows = [{"platform_task": task} for task in ("one", "two", "one")]
        (request,) = _network(_view(1, _made(*rows))).urls
        assert request.made_by.unlisted == ["procid 4 of task one", "procid 4 of task two"]

    def test_a_process_named_beside_an_open_state_is_one(self) -> None:
        open_state = {"process_not_listed": False}
        rows = [{**open_state, "process": image} for image in ("svc.exe", PATH)]
        network = _network(_view(1, _made(*rows, open_state)))
        left = network.named_beside[network.urls[0].url]
        assert left.processes == [f"{PATH} (procid 4)"]

    def test_a_process_of_a_part_that_was_not_placed_is_one(self) -> None:
        tally = _MakerTally()
        for image in ("svc.exe", PATH, ""):
            tally.add_unplaced(NamedProcess.of({"process": image}, "4", Viewed("d2", "d2")), "d2")
        row = NetworkURL(url=f"http://{HOST}/a", source="sandbox")
        tally.state(row)
        assert row.unplaced.processes == [f"{PATH} (procid 4 in detonation d2)"]
        assert request_made_by(None, row)[1].startswith("a process that could not be placed")

    def test_many_spellings_are_read_in_linear_time(self) -> None:
        def reading(size: int) -> Any:
            rows = [{**OUTSIDE, "process": f"C:\\{n}\\svc.exe"} for n in range(size)]
            view = _view(1, _made(*rows))
            return lambda: _network(view)

        assert_scales(reading, 200)


OTHER = "203.0.113.10"


def _flow(address: str, task: str = "", **more: Any) -> dict[str, Any]:
    stated = {"platform_task": task} if task else {}
    return {"dst": address, "dport": 443, **_facts(46), **stated, **more}


def _asked(*flows: dict[str, Any], http: tuple[dict[str, Any], ...] = ()) -> dict[str, Any]:
    """One view in which the name resolved to both addresses, with its flows and its requests."""
    answers = [{"data": address} for address in (ADDRESS, OTHER)]
    return {
        "dns": [{"request": HOST, "type": "A", "answers": answers}],
        "http": [{"host": HOST, "uri": "/a", **row} for row in http],
        "tcp": list(flows),
    }


def _name(*views: LedgerEntry) -> tuple[Any, str]:
    (domain,) = _network(*views).domains
    return domain.made_by, name_made_by_reason(domain.made_by)


ONE_UNLISTED = "a process the report does not list"


class TestANameSAddresses:
    def test_one_number_in_two_tasks_is_a_part_of_each(self) -> None:
        requests = tuple({**_facts(46), "platform_task": task} for task in ("one", "two"))
        view = _asked(_flow(ADDRESS, "one"), _flow(OTHER, "two"), http=requests)
        makers, said = _name(_view(1, view))
        both = ["procid 46 of task one", "procid 46 of task two"]
        assert makers.unlisted == both
        assert [(part.source, part.addresses, part.unlisted) for part in makers.sources] == [
            ("requests", [], both),
            ("flows", [ADDRESS], both[:1]),
            ("flows", [OTHER], both[1:]),
        ]
        assert said == (
            "the publish rule counted its requests as made by processes the report does not list "
            f"({both[0]}, {both[1]}) and the flows to {ADDRESS} (an address it resolved to) as "
            f"made by {ONE_UNLISTED} ({both[0]}) and the flows to {OTHER} (an address it "
            f"resolved to) as made by {ONE_UNLISTED} ({both[1]})"
        )

    def test_every_part_names_the_task_where_the_whole_list_does(self) -> None:
        # The requests alone name one task's process: the flows of the other make it two.
        view = _asked(_flow(ADDRESS, "two"), http=({**_facts(46), "platform_task": "one"},))
        makers, _said = _name(_view(1, view))
        assert [part.unlisted for part in makers.sources] == [
            ["procid 46 of task one"],
            ["procid 46 of task two"],
        ]

    def test_one_number_in_two_detonations_is_a_part_of_each(self) -> None:
        views = _view(1, _asked(_flow(ADDRESS))), _view(2, _asked(_flow(OTHER)), "d2")
        makers, _said = _name(*views)
        assert [(part.addresses, part.unlisted) for part in makers.sources] == [
            ([ADDRESS], ["procid 46 in detonation d1"]),
            ([OTHER], ["procid 46 in detonation d2"]),
        ]

    @pytest.mark.parametrize("task", ["", "one"])
    def test_one_process_of_both_addresses_is_one_part(self, task: str) -> None:
        # Also where one address's flow gives no image: one process, written one way.
        flows = _flow(ADDRESS, task, process="a.exe"), _flow(OTHER, task)
        makers, said = _name(_view(1, _asked(*flows)))
        (part,) = makers.sources
        assert (part.addresses, part.unlisted) == ([ADDRESS, OTHER], ["a.exe (procid 46)"])
        assert f"the flows to 2 addresses it resolved to ({ADDRESS}, {OTHER}) as made by" in said

    def test_the_same_processes_in_another_order_are_one_part(self) -> None:
        tasks = ((ADDRESS, "one"), (ADDRESS, "two"), (OTHER, "two"), (OTHER, "one"))
        makers, _said = _name(_view(1, _asked(*(_flow(*one) for one in tasks))))
        (part,) = makers.sources
        assert part.addresses == [ADDRESS, OTHER]
        assert part.unlisted == ["procid 46 of task one", "procid 46 of task two"]

    def test_one_address_made_by_both_is_a_part_of_its_own(self) -> None:
        flows = _flow(ADDRESS, "one"), _flow(ADDRESS, "two"), _flow(OTHER, "one")
        makers, _said = _name(_view(1, _asked(*flows)))
        assert [(part.addresses, part.unlisted) for part in makers.sources] == [
            ([ADDRESS], ["procid 46 of task one", "procid 46 of task two"]),
            ([OTHER], ["procid 46 of task one"]),
        ]


class TestTheNumber:
    def _request(self, **made: Any) -> str:
        row = NetworkURL(
            url=f"http://{HOST}/a",
            source="sandbox",
            sample_process_tree=False,
            made_by=TrafficMakers(**made),
        )
        return request_made_by(None, row)[1]

    def test_one_process_is_a_process_and_two_are_processes(self) -> None:
        assert self._request(unlisted=["procid 4"]) == (
            "a process the report does not list (procid 4)"
        )
        assert self._request(unlisted=["procid 4", "procid 5"], outside=["svc.exe (procid 6)"]) == (
            "a process outside the sample's process tree (svc.exe (procid 6)) and processes the "
            "report does not list (procid 4, procid 5)"
        )

    def test_processes_of_a_part_that_were_not_placed(self) -> None:
        row = NetworkURL(
            url=f"http://{HOST}/a",
            source="sandbox",
            unplaced=UnplacedTraffic(processes=["procid 4", "procid 5"], views=["d2"]),
        )
        assert request_made_by(None, row)[1].startswith("processes that could not be placed")

    def test_an_address_s_sentences(self) -> None:
        row = NetworkIP(
            address=ADDRESS,
            source="sandbox",
            sample_process_tree=False,
            outside_processes=["a.exe (procid 4)", "b.exe (procid 5)"],
        )
        words = "processes outside the sample's process tree (a.exe (procid 4), b.exe (procid 5))"
        assert address_made_by(row) == words
        assert words in address_flow_reason(row)
        assert _process_tree_words(row) == f"reached by {words}"

    def test_the_processes_of_a_reading(self) -> None:
        processes = [
            FlowProcess(ids=[("procid", str(n))], kind="unlisted", flows=1) for n in (4, 5)
        ]
        row = NetworkIP(
            address=ADDRESS, source="sandbox", flow_reading=FlowReading(processes=processes)
        )
        assert "made by processes the report does not list (procid 4 and procid 5)" in (
            address_flow_reason(row)
        )
