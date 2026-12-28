"""A field or part a sandbox wrote as another kind of value is not read, and is said so.

One such value costs no other field, row or view, and never reads as zero or
as an empty list. A key that is not there, or that holds nothing, stays what it
is: the sandbox wrote none.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.providers.sandbox.readers import required_reader
from malspark.providers.sandbox_tools import (
    sandbox_api_calls,
    sandbox_dropped_files,
    sandbox_mutexes,
    sandbox_network,
    sandbox_processes,
    sandbox_registry_ops,
    sandbox_services_and_tasks,
    sandbox_signatures,
)
from malspark.schemas.sandbox_document import sandbox_document
from malspark.schemas.sandbox_report import SandboxReport

WRONG = [5, True, "x", {"a": 1}, json.loads("1e999")]
# What a view adds where calls of the report were not read.
UNREAD_WORDS = {"counts_statement", "calls_statement", "rows_statement", "read_in_part"}
TASK = {
    "processes": [{"procid": 1, "pid": 84, "image": "a.exe"}],
    "dumped": [{"name": "b.bin"}],
    "network": {
        "flows": [{"id": 1, "proto": "tcp", "dst": "192.0.2.7:443"}],
        "requests": [{"flow": 1, "domain_req": {"questions": [{"name": "c2.example.net"}]}}],
    },
}


def _read(task: dict[str, Any], unread: tuple[dict[str, str], ...] = ()) -> SandboxReport:
    return required_reader("triage").read(
        {"sample": {"id": "s"}},
        provider="triage",
        task_id="s",
        task_reports={"behavioral1": task},
        unread=list(unread),
    )


def _with(part: str, value: Any) -> dict[str, Any]:
    if part in ("flows", "requests"):
        return {**TASK, "network": {**TASK["network"], part: value}}  # type: ignore[dict-item]
    return {**TASK, part: value}


class TestAPartOfATaskReport:
    @pytest.mark.parametrize("value", WRONG)
    @pytest.mark.parametrize(
        ("part", "missing"),
        [
            ("processes", {"processes"}),
            ("dumped", {"dropped_files"}),
            ("flows", {"tcp", "udp", "hosts"}),
            ("requests", {"dns", "domains", "http"}),
            ("network", {"tcp", "udp", "hosts", "dns", "domains", "http"}),
        ],
    )
    def test_it_is_named_and_what_only_it_fills_is_unavailable(
        self, part: str, missing: set[str], value: Any
    ) -> None:
        if part == "network" and isinstance(value, dict):
            value = []  # a mapping is what a network block is
        whole, report = _read(TASK), _read(_with(part, value))
        assert whole.unread == []
        assert set(report.unavailable) - set(whole.unavailable) == missing
        (record,) = report.unread
        assert record["artefact"] == f"{part} of behavioural task report behavioral1"
        assert record["reason"].startswith(record["artefact"] + " not read")

    @pytest.mark.parametrize("value", [None, [], "absent"])
    def test_a_part_that_holds_nothing_is_none(self, value: Any) -> None:
        task = {k: v for k, v in TASK.items() if k != "dumped"}
        report = _read(task if value == "absent" else {**task, "dumped": value})
        assert report.unread == []
        assert "dropped_files" not in report.unavailable

    def test_a_list_another_task_filled_is_not_unavailable(self) -> None:
        report = required_reader("triage").read(
            {"sample": {"id": "s"}},
            provider="triage",
            task_id="s",
            task_reports={"behavioral1": TASK, "behavioral2": {"processes": 5}},
        )
        assert "processes" not in report.unavailable
        assert len(report.unread) == 1

    def test_it_stands_beside_a_task_that_was_not_fetched(self) -> None:
        lost = {"artefact": "a", "reason": "a not fetched (HTTP 502)", "statement": "a"}
        report = _read(_with("processes", 5), (lost,))
        assert [row["reason"] for row in report.unread][-1] == lost["reason"]
        assert len(report.unread) == 2
        assert len(report.unavailable) == len(set(report.unavailable))

    def test_the_views_say_the_part_is_not_known(self) -> None:
        document = sandbox_document(_read({"processes": 5, "dumped": "x", "network": 1}))
        assert sandbox_processes(document)["absent"] == ["processes"]
        assert sandbox_dropped_files(document)["absent"] == ["dropped_files"]
        assert {"network.dns", "network.tcp"} <= set(sandbox_network(document)["absent"])


class TestAListOfTheOverview:
    """The lists the overview fills, and the ``extracted`` rows a task adds to them."""

    ROW = {"name": "row"}

    def _read(self, overview: dict[str, Any], **task: Any) -> SandboxReport:
        return required_reader("triage").read(
            {"sample": {"id": "s"}, **overview},
            provider="triage",
            task_id="s",
            task_reports={"behavioral1": task} if task else {},
        )

    @pytest.mark.parametrize("value", WRONG)
    @pytest.mark.parametrize("part", ["signatures", "extracted"])
    def test_another_kind_of_value_is_named(self, part: str, value: Any) -> None:
        report = self._read({part: value})
        assert [row["reason"] for row in report.unread] == [
            f"{part} of the overview not read: the report holds another kind of value in its place"
        ]
        assert part in report.unavailable

    @pytest.mark.parametrize("value", WRONG)
    def test_so_is_a_task_s(self, value: Any) -> None:
        report = self._read({"extracted": [self.ROW]}, extracted=value)
        (record,) = report.unread
        assert record["artefact"] == "extracted of behavioural task report behavioral1"
        # The overview filled the list: what it holds is known.
        assert report.extracted == [self.ROW]
        assert "extracted" not in report.unavailable

    @pytest.mark.parametrize("part", ["signatures", "extracted"])
    def test_rows_that_are_no_object_are_counted(self, part: str) -> None:
        report = self._read({part: [self.ROW, "x", 5]})
        assert len(getattr(report, part)) == 1
        assert [row["reason"] for row in report.unread] == [
            f"{part} of the overview: 2 of 3 rows not read (not an object)"
        ]
        assert part not in report.unavailable

    @pytest.mark.parametrize("part", ["signatures", "extracted"])
    def test_a_null_row_is_no_row(self, part: str) -> None:
        for rows in ([self.ROW, None], [None]):
            report = self._read({part: rows})
            assert report.unread == []
            assert part not in report.unavailable
        (record,) = self._read({part: [self.ROW, None, "text"]}).unread
        assert record["reason"].endswith(": 1 of 2 rows not read (not an object)")

    def test_a_list_with_no_row_read_is_unavailable(self) -> None:
        report = self._read({}, extracted=["x"])
        (record,) = report.unread
        assert record["reason"] == (
            "extracted of behavioural task report behavioral1: 1 of 1 rows not read (not an object)"
        )
        assert "extracted" in report.unavailable

    @pytest.mark.parametrize("value", [None, []])
    def test_one_that_holds_nothing_is_none(self, value: Any) -> None:
        report = self._read({"signatures": value, "extracted": value}, extracted=value)
        assert report.unread == []
        assert not {"signatures", "extracted"} & set(report.unavailable)


class TestOneFieldOfARow:
    @pytest.mark.parametrize("value", WRONG)
    def test_a_process_s_calls(self, value: Any) -> None:
        report = {"behavior": {"processes": [{"pid": 84, "name": "a.exe", "calls": value}]}}
        (row,) = sandbox_processes(report)["processes"]
        assert (row["pid"], row["name"], row["absent"]) == (84, "a.exe", ["calls"])
        assert "call_count" not in row

    def test_a_process_with_no_calls_has_none(self) -> None:
        report = {"behavior": {"processes": [{"pid": 84}, {"pid": 85, "calls": None}]}}
        for row in sandbox_processes(report)["processes"]:
            assert row["call_count"] == 0 and "absent" not in row

    @pytest.mark.parametrize("value", WRONG)
    @pytest.mark.parametrize(
        "view",
        [sandbox_api_calls, sandbox_registry_ops, sandbox_mutexes, sandbox_services_and_tasks],
    )
    def test_the_other_processes_calls_are_read(self, view: Any, value: Any) -> None:
        made = {"api": "NtCreateMutant", "arguments": {"MutexName": "m"}}
        processes = [{"pid": 84, "calls": value}, {"pid": 85, "calls": [made]}]
        # The commands run are held too: the calls alone state none, which would be said.
        behavior = {"processes": processes, "summary": {"executed_commands": []}}
        answer = view({"behavior": behavior})
        assert "absent" not in answer and "error" not in answer
        if view is sandbox_api_calls:
            assert [row["api"] for row in answer["apis"]] == ["NtCreateMutant"]
            assert "at least" in answer["counts_statement"]
        else:
            assert "1 of 2 processes" in answer["calls_statement"]
            assert answer["read_in_part"]

    @pytest.mark.parametrize(
        "view",
        [sandbox_api_calls, sandbox_registry_ops, sandbox_mutexes, sandbox_services_and_tasks],
    )
    def test_calls_that_were_all_read_need_no_word(self, view: Any) -> None:
        processes = [{"pid": 84, "calls": []}, {"pid": 85}, {"pid": 86, "calls": None}]
        answer = view({"behavior": {"processes": processes}})
        assert not UNREAD_WORDS & set(answer)

    @pytest.mark.parametrize(
        "view",
        [sandbox_api_calls, sandbox_registry_ops, sandbox_mutexes, sandbox_services_and_tasks],
    )
    def test_a_flat_list_the_views_read_instead_leaves_nothing_unread(self, view: Any) -> None:
        flat = [{"pid": 84, "api": "NtCreateMutant", "arguments": {"MutexName": "m"}}]
        document = {"behavior": {"processes": [{"pid": 84, "calls": "x"}], "calls": flat}}
        assert not UNREAD_WORDS & set(view(document))

    @pytest.mark.parametrize("stated_under", ["84", "A.exe"])
    def test_counts_the_sandbox_states_itself_are_no_floor(self, stated_under: str) -> None:
        made = {"api": "B", "arguments": {}}
        processes = [
            {"pid": 84, "name": "a.exe", "calls": "x"},
            {"pid": 85, "name": "b.exe", "calls": [made]},
        ]
        stats = {stated_under: {"A": 3}, "85": {"B": 1}}
        answer = sandbox_api_calls({"behavior": {"processes": processes, "apistats": stats}})
        assert {row["api"]: row["count"] for row in answer["apis"]} == {"A": 3, "B": 1}
        assert not UNREAD_WORDS & set(answer)

    @pytest.mark.parametrize("asked", [None, "84"])
    @pytest.mark.parametrize("stats", [{"85": {"B": 1}}, {"84": 5}, {"84": {"A": "x"}}, {"84": {}}])
    def test_statistics_that_do_not_state_the_process_leave_a_floor(
        self, stats: dict[str, Any], asked: str | None
    ) -> None:
        processes = [{"pid": 84, "calls": "x"}, {"pid": 85, "calls": [{"api": "B"}]}]
        report = {"behavior": {"processes": processes, "apistats": stats}}
        answer = sandbox_api_calls(report, process=asked)
        assert "at least" in answer["counts_statement"]
        assert answer["read_in_part"] == ["calls"]

    @pytest.mark.parametrize(
        ("asked", "in_part"),
        [("85", False), ("b.exe", False), ("84", True), ("A.EXE", True), (None, True)],
    )
    def test_only_the_asked_process_s_calls_count(self, asked: str | None, in_part: bool) -> None:
        processes = [
            {"pid": 84, "name": "a.exe", "calls": "x"},
            {"pid": 85, "name": "b.exe", "calls": [{"api": "B"}]},
        ]
        answer = sandbox_api_calls({"behavior": {"processes": processes}}, process=asked)
        assert bool(UNREAD_WORDS & set(answer)) is in_part

    @pytest.mark.parametrize("value", WRONG)
    def test_a_signature_s_references(self, value: Any) -> None:
        listed = [{"name": "s", "references": value}, {"name": "t", "references": ["r"]}]
        first, second = sandbox_signatures({"signatures": listed})["signatures"]
        assert (first["name"], first["absent"]) == ("s", ["references"])
        assert "references" not in first
        assert second["references"] == ["r"] and "absent" not in second
