"""A process's id and its parent's are read under every name a sandbox writes them.

A report that keeps its source's arrangement names them ``process_id`` and
``parent_id``: the process view, the neutral report and the registry view give
each process the id the report states, as they do for the form's own names.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.providers.sandbox.readers import required_reader
from malspark.providers.sandbox_tools import sandbox_processes, sandbox_registry_ops
from malspark.reporting.ledger_projection import dynamic_from_ledger
from malspark.schemas.sandbox_document import PROCESS_PARENT_KEYS, sandbox_document, stated_id
from malspark.schemas.sandbox_report import cape_report_to_sandbox_report
from tests.unit._ledger_helpers import ledger_from_sandbox

_KEY = "HKEY_CURRENT_USER\\Software\\Invented"


def _report(own: str, parent: str) -> dict[str, Any]:
    call = {
        "api": "RegSetValueExW",
        "status": True,
        "arguments": [
            {"name": "FullName", "value": _KEY},
            {"name": "ValueName", "value": "Name"},
            {"name": "Buffer", "value": "x"},
        ],
    }
    return {
        "target": {"file": {"name": "invented.exe", "sha256": "ab" * 32}},
        "behavior": {
            "processes": [
                {own: 1000, parent: 900, "process_name": "invented.exe", "calls": []},
                {own: 1004, parent: 1000, "process_name": "cmd.exe", "calls": [call]},
            ]
        },
    }


NAMES = [("pid", "ppid"), ("process_id", "parent_id")]


@pytest.mark.parametrize(("own", "parent"), NAMES)
class TestEveryPlaceReadsTheReportsIds:
    def test_the_process_view_states_each_id_and_parent(self, own: str, parent: str) -> None:
        rows = sandbox_processes(_report(own, parent))["processes"]
        assert [(row["pid"], row["ppid"]) for row in rows] == [(1000, 900), (1004, 1000)]
        assert [row["sample_process_tree"] for row in rows] == [True, True]

    def test_the_neutral_report_keeps_the_parent_links(self, own: str, parent: str) -> None:
        report = cape_report_to_sandbox_report(
            _report(own, parent), provider="any", source_format="cape2"
        )
        assert [(p.pid, p.ppid) for p in report.processes] == [(1000, 900), (1004, 1000)]

    def test_a_registry_row_names_the_process_that_wrote_it(self, own: str, parent: str) -> None:
        rows = sandbox_registry_ops(_report(own, parent))["registry"]
        assert [(row["key"], row["pids"]) for row in rows] == [(_KEY, ["1004"])]


def test_the_first_name_that_holds_an_id_is_read() -> None:
    assert stated_id({"pid": None, "process_id": 7}) == 7
    assert stated_id({"pid": 5, "process_id": 7}) == 5
    assert stated_id({"ppid": 0, "parent_id": "12"}, PROCESS_PARENT_KEYS) == "12"


def test_no_id_is_what_the_row_holds_or_none() -> None:
    assert stated_id({"pid": 0}) == 0
    assert stated_id({"name": "x.exe"}) is None


def _opens(*names: str) -> list[dict[str, Any]]:
    return [
        {"api": "RegOpenKeyExW", "arguments": [{"name": "FullName", "value": f"{_KEY}\\{name}"}]}
        for name in names
    ]


def _row_pids(answer: dict[str, Any]) -> list[tuple[str, list[str] | None]]:
    """Each row's key below the made-up one, with the processes it names, if it names any."""
    return [(row["key"].removeprefix(_KEY), row.get("pids")) for row in answer["registry"]]


class TestAKeyOnlyRead:
    """The processes behind the rows that only read or open a key, beside the rows and on them."""

    def test_one_process_behind_every_such_row_is_named_beside_them_alone(self) -> None:
        report = _report("process_id", "parent_id")
        report["behavior"]["processes"][0]["calls"] = _opens("a", "b", "c")
        answer = sandbox_registry_ops(report)
        assert _row_pids(answer) == [("\\a", None), ("\\b", None), ("\\c", None), ("", ["1004"])]
        assert (answer["rows_read_only"], answer["read_by"]) == (3, {"1000": 3})
        assert "read_by_total" not in answer

    @pytest.mark.parametrize(("own", "parent"), NAMES)
    def test_of_several_each_row_names_its_own(self, own: str, parent: str) -> None:
        report = _report(own, parent)
        first, second = report["behavior"]["processes"]
        first["calls"], second["calls"] = _opens("a", "both"), _opens("b", "both")
        answer = sandbox_registry_ops(report)
        assert _row_pids(answer) == [
            ("\\a", ["1000"]),
            ("\\both", ["1000", "1004"]),
            ("\\b", ["1004"]),
        ]
        assert (answer["rows_read_only"], answer["read_by"]) == (3, {"1000": 2, "1004": 2})

    @pytest.mark.parametrize("read", ["cape2", "cuckoo"])
    @pytest.mark.parametrize(("own", "parent"), NAMES)
    def test_so_it_is_in_every_reader_s_report(self, read: str, own: str, parent: str) -> None:
        report = _report(own, parent)
        first, second = report["behavior"]["processes"]
        first["calls"], second["calls"] = _opens("a"), _opens("b")
        document = sandbox_document(required_reader(read).read(report, provider="any"))
        answer = sandbox_registry_ops(document, normalised_by=(read, read))
        assert _row_pids(answer) == [("\\a", ["1000"]), ("\\b", ["1004"])]

    def test_a_row_whose_process_the_report_lost_is_told_from_the_one_reader_s(self) -> None:
        report = _report("process_id", "parent_id")
        report["behavior"]["processes"] = [
            {"process_id": 1000, "calls": _opens("a")},
            {"process_name": "lost.exe", "calls": _opens("b")},
        ]
        answer = sandbox_registry_ops(report)
        assert _row_pids(answer) == [("\\a", ["1000"]), ("\\b", None)]
        assert (answer["rows_read_only"], answer["read_by"]) == (2, {"1000": 1})

    def test_where_no_process_is_known_nothing_is_said_of_them(self) -> None:
        answer = sandbox_registry_ops({"behavior": {"processes": [{"calls": _opens("a")}]}})
        assert _row_pids(answer) == [("\\a", None)]
        assert not {"rows_read_only", "read_by", "read_by_total"} & set(answer)

    def test_the_busiest_are_named_and_all_counted(self) -> None:
        processes = [{"process_id": 100 + n, "calls": _opens("a")} for n in range(12)]
        answer = sandbox_registry_ops({"behavior": {"processes": processes}})
        assert len(answer["read_by"]) == 10 and answer["read_by_total"] == 12
        assert _row_pids(answer) == [("\\a", [str(100 + n) for n in range(12)])]

    @pytest.mark.parametrize(("own", "parent"), NAMES)
    @pytest.mark.parametrize("second", [[], _opens("b")], ids=["one reads", "two read"])
    def test_the_report_s_rows_name_their_processes(
        self, own: str, parent: str, second: list[dict[str, Any]]
    ) -> None:
        report = _report(own, parent)
        writes = report["behavior"]["processes"][1]["calls"]
        report["behavior"]["processes"][0]["calls"] = _opens("a")
        report["behavior"]["processes"][1]["calls"] = [*second, *writes]
        dynamic = dynamic_from_ledger(ledger_from_sandbox(report))
        assert dynamic is not None
        assert [(mod.operation, mod.pids) for mod in dynamic.registry_mods] == [
            ("query", ["1000"]),
            *[("query", ["1004"]) for _ in second],
            ("modify", ["1004"]),
        ]
