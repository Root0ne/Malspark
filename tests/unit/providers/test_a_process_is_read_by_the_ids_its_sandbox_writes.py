"""A process's id and its parent's are read under every name a sandbox writes them.

A report that keeps its source's arrangement names them ``process_id`` and
``parent_id``: the process view, the neutral report and the registry view give
each process the id the report states, as they do for the form's own names.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.providers.sandbox_tools import sandbox_processes, sandbox_registry_ops
from malspark.schemas.sandbox_document import PROCESS_PARENT_KEYS, stated_id
from malspark.schemas.sandbox_report import cape_report_to_sandbox_report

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


def test_a_row_that_only_reads_is_counted_by_its_process_beside_the_rows() -> None:
    report = _report("process_id", "parent_id")
    reads = [
        {"api": "RegOpenKeyExW", "arguments": [{"name": "FullName", "value": f"{_KEY}\\{n}"}]}
        for n in range(3)
    ]
    report["behavior"]["processes"][0]["calls"] = reads
    answer = sandbox_registry_ops(report)
    assert answer["total"] == 4
    assert [row["operation"] for row in answer["registry"] if "pids" in row] == ["modify"]
    assert (answer["rows_read_only"], answer["read_by"]) == (3, {"1000": 3})
    assert "read_by_total" not in answer


def test_the_busiest_readers_are_named_and_all_counted() -> None:
    call = {"api": "RegOpenKeyExW", "arguments": [{"name": "FullName", "value": _KEY}]}
    processes = [{"process_id": 100 + n, "calls": [call]} for n in range(12)]
    answer = sandbox_registry_ops({"behavior": {"processes": processes}})
    assert len(answer["read_by"]) == 10 and answer["read_by_total"] == 12
