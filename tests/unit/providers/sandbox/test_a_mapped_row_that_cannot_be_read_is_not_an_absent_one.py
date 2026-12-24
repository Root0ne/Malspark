"""What a mapping matched and could not read is stated, and never read as nothing observed.

A call is joined to its process on the id as the sandbox wrote it; one whose
id is unreadable, unknown or shared by several processes is left unplaced and
counted. A channel whose matched rows were all refused is not read.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from malspark.analysis.sandbox_sections import section_index
from malspark.core.config import RestMappingConfig
from malspark.pipeline.nodes import artefact_fetch_reasons
from malspark.providers.sandbox.rest_mapping import MappingResult, apply_mapping, compile_mapping
from malspark.providers.sandbox_tools import (
    read_view,
    sandbox_api_calls,
    sandbox_dropped_files,
    sandbox_mutexes,
    sandbox_network,
    sandbox_processes,
    sandbox_registry_ops,
    sandbox_services_and_tasks,
    sandbox_signatures,
)
from malspark.schemas.sandbox_document import CALLS_NOT_COUNTED_KEY, sandbox_document
from tests.linear_cost import assert_scales

# The reader of a mapped report, as the run hands it to every view.
READER = ("rest", "generic")


def _mapped(payload: dict[str, Any], **paths: Any) -> MappingResult:
    return apply_mapping(
        compile_mapping(RestMappingConfig(**paths)), payload, provider="rest", task_id="7"
    )


def _run(processes: list[Any], calls: list[Any]) -> MappingResult:
    rows = [{"pid": pid, "name": name} for pid, name in processes]
    made = [{"pid": pid, "api": api} for pid, api in calls]
    return _mapped({"p": rows, "c": made}, processes="$.p[*]", calls="$.c[*]")


def _placed(result: MappingResult) -> list[tuple[str, list[str]]]:
    return [(p.name, [c["api"] for c in p.calls]) for p in result.report.processes]


class TestACallIsJoinedOnItsProcessId:
    def test_a_textual_id_is_an_id(self) -> None:
        result = _run(
            [("proc_1", "evil.exe"), ("proc_2", "svchost.exe")], [("proc_1", "WriteProcessMemory")]
        )
        assert _placed(result) == [("evil.exe", ["WriteProcessMemory"]), ("svchost.exe", [])]
        assert result.report.unread == []
        answer = sandbox_api_calls(sandbox_document(result.report), process="evil.exe")
        assert [(r["api"], r["count"], r["processes"]) for r in answer["apis"]] == [
            ("WriteProcessMemory", 1, ["evil.exe"])
        ]

    def test_a_number_and_its_text_are_one_id(self) -> None:
        result = _run([(16, "a.exe")], [("16", "X"), ("0x10", "Y")])
        assert _placed(result) == [("a.exe", ["X", "Y"])]

    @pytest.mark.parametrize(
        ("processes", "pid"),
        [
            ([(4, "a.exe"), (4, "b.exe")], 4),
            ([(4, "a.exe")], 5),
            ([(4, "a.exe")], True),
            ([(4, "a.exe")], {"id": 4}),
        ],
    )
    def test_an_id_that_names_no_one_process_places_no_call(
        self, processes: list[Any], pid: Any
    ) -> None:
        result = _run([*processes, (9, "c.exe")], [(pid, "X"), (9, "Y")])
        assert _placed(result)[-1] == ("c.exe", ["Y"])
        assert all(not calls for _name, calls in _placed(result)[:-1])
        stats = result.stats["calls"]
        assert (stats.matched, stats.kept, stats.dropped) == (2, 1, 1)
        assert "1 of 2 API calls" in result.report.unread[0]["reason"]
        # A count of what was placed is a floor, and the view says so.
        document = sandbox_document(result.report)
        assert document[CALLS_NOT_COUNTED_KEY] is True
        assert "at least" in sandbox_api_calls(document)["counts_statement"]

    def test_calls_of_which_none_was_placed_are_unavailable(self) -> None:
        result = _run([(4, "a.exe")], [(5, "X")])
        assert {"api_calls", "apistats"} <= set(result.report.unavailable)

    def test_the_join_is_linear(self) -> None:
        def build(size: int) -> tuple[list[Any], list[Any]]:
            return [(f"p{i}", "x") for i in range(size)], [(f"p{i}", "A") for i in range(size)]

        assert_scales(build, 1_000, lambda rows: _run(*rows))


class TestAChannelWhoseRowsWereAllRefused:
    def test_it_is_not_read_and_its_count_is_stated(self) -> None:
        result = _mapped({"d": [{"query": "a.test"}, {"query": "b.test"}]}, dns="$.d[*]")
        assert "dns" in result.report.unavailable
        assert [row["reason"] for row in result.report.unread] == [
            "sandbox channel dns not read: its mapping path matched 2 rows and none holds "
            "the fields the channel needs"
        ]

    @pytest.mark.parametrize("payload", [{"d": []}, {}, {"d": [None]}])
    def test_a_channel_the_sandbox_left_empty_is_empty(self, payload: dict[str, Any]) -> None:
        result = _mapped(payload, dns="$.d[*]")
        assert "dns" not in result.report.unavailable
        assert result.report.unread == []

    def test_a_channel_read_in_part_is_read(self) -> None:
        result = _mapped({"d": [{"query": "a.test"}, {"request": "b.test"}]}, dns="$.d[*]")
        assert "dns" not in result.report.unavailable
        assert [row["reason"] for row in result.report.unread] == [
            "sandbox channel dns read in part: 1 of 2 rows were not read, as they do not hold "
            "the fields the channel needs"
        ]

    def test_the_rows_a_sandbox_left_empty_are_not_counted_as_unread(self) -> None:
        result = _mapped({"d": [None, {"request": "b.test"}]}, dns="$.d[*]")
        assert result.report.unread == []

    def test_the_run_states_the_part_that_was_not_read(self) -> None:
        rows = [{"pid": 4, "name": "a.exe"}, "x", "y", "z"]
        report = _mapped({"p": rows}, processes="$.p[*]").report
        (reason,) = artefact_fetch_reasons(SimpleNamespace(artefact_fetch_failures=report.unread))
        assert "channel processes read in part: 3 of 4 rows were not read" in reason

    def test_counts_of_calls_read_in_part_are_a_floor(self) -> None:
        calls = [{"pid": 4, "api": "X"}, "unreadable"]
        result = _mapped(
            {"p": [{"pid": 4, "name": "a.exe"}], "c": calls}, processes="$.p[*]", calls="$.c[*]"
        )
        assert "api_calls" not in result.report.unavailable
        document = sandbox_document(result.report)
        assert "at least" in sandbox_api_calls(document)["counts_statement"]


class TestAChannelReadInPartIsSaidInItsOwnView:
    @pytest.mark.parametrize(
        ("channel", "good", "view"),
        [
            ("processes", {"pid": 4, "name": "a.exe"}, sandbox_processes),
            ("signatures", {"name": "s"}, sandbox_signatures),
            ("dns", {"request": "a.example.test"}, sandbox_network),
            ("tcp", {"dst": "192.0.2.1"}, sandbox_network),
            ("dropped_files", {"name": "a.txt"}, sandbox_dropped_files),
            ("registry", "HKCU\\Software\\K", sandbox_registry_ops),
        ],
    )
    def test_the_view_names_how_many_rows_were_not_read(
        self, channel: str, good: Any, view: Any
    ) -> None:
        document = sandbox_document(
            _mapped({"r": [good, 5, 6]}, **{channel: "$.r[*]"}).report,
        )
        answer = view(document)
        said = answer["rows_statement"]
        assert f"2 of 3 `{channel}` rows" in said and "not read" in said
        assert [part.removeprefix("network.") for part in answer["read_in_part"]] == [channel]
        whole = sandbox_document(_mapped({"r": [good]}, **{channel: "$.r[*]"}).report)
        assert not {"rows_statement", "read_in_part"} & set(view(whole))
        assert _sections_in_part(whole) == []

    @pytest.mark.parametrize(
        ("channel", "good", "sections"),
        [
            ("processes", {"pid": 4, "name": "a.exe"}, ["processes"]),
            ("signatures", {"name": "s"}, ["signatures"]),
            ("dns", {"request": "a.example.test"}, ["network"]),
            ("domains", "a.example.test", ["network"]),
            ("dropped_files", {"name": "a.txt"}, ["dropped"]),
            ("registry", "HKCU\\Software\\K", ["registry"]),
        ],
    )
    def test_the_section_index_says_it_too(
        self, channel: str, good: Any, sections: list[str]
    ) -> None:
        report = _mapped({"r": [good, 5]}, **{channel: "$.r[*]"}).report
        assert _sections_in_part(sandbox_document(report)) == sections

    @pytest.mark.parametrize(
        "view",
        [sandbox_api_calls, sandbox_registry_ops, sandbox_mutexes, sandbox_services_and_tasks],
    )
    def test_calls_not_read_are_said_in_every_view_read_out_of_the_calls(self, view: Any) -> None:
        payload = {"p": [{"pid": 4, "name": "a.exe"}], "c": [{"pid": 4, "api": "X"}, 5]}
        result = _mapped(payload, processes="$.p[*]", calls="$.c[*]")
        assert "1 of 2 `calls` rows" in view(sandbox_document(result.report))["rows_statement"]

    def test_a_view_of_another_channel_says_nothing_of_it(self) -> None:
        payload = {"p": [{"pid": 4, "name": "a.exe"}], "d": [{"request": "a.example.test"}, 5]}
        document = sandbox_document(_mapped(payload, processes="$.p[*]", dns="$.d[*]").report)
        assert not {"rows_statement", "read_in_part"} & set(sandbox_processes(document))


# Calls of which one could not be read, and of which one names no process.
@pytest.mark.parametrize("lost", [5, {"pid": 99, "api": "CreateMutexA"}])
class TestCallsLeftOutOfTheProcesses:
    def _document(self, lost: Any, **more: Any) -> dict[str, Any]:
        calls = [{"pid": 4, "api": "X"}, lost]
        payload = {"p": [{"pid": 4, "name": "a.exe"}], "c": calls, "r": more.pop("r", [])}
        return sandbox_document(_mapped(payload, processes="$.p[*]", calls="$.c[*]", **more).report)

    @pytest.mark.parametrize(
        ("view", "parts"),
        [
            ("sandbox_registry_ops", ["registry"]),
            ("sandbox_mutexes", ["summary.mutexes"]),
            (
                "sandbox_services_and_tasks",
                ["summary.created_services", "summary.started_services"],
            ),
        ],
    )
    def test_a_view_read_out_of_the_calls_says_so(
        self, view: str, parts: list[str], lost: Any
    ) -> None:
        answer = read_view(view, self._document(lost), READER)
        assert "not the same as none" in answer["calls_statement"]
        assert answer["read_in_part"] == parts

    def test_the_api_view_and_the_index_say_so(self, lost: Any) -> None:
        document = self._document(lost)
        answer = sandbox_api_calls(document)
        assert "at least" in answer["counts_statement"]
        assert answer["read_in_part"] == ["calls", "apistats"]
        assert _sections_in_part(document) == ["api_calls", "apistats"]

    def test_a_list_the_report_gives_by_itself_is_read_whole(self, lost: Any) -> None:
        document = self._document(lost, r=["HKCU\\Software\\K"], registry="$.r[*]")
        answer = read_view("sandbox_registry_ops", document, READER)
        assert answer["total"] == 1 and "calls_statement" in answer
        assert "read_in_part" not in answer


def _sections_in_part(document: dict[str, Any]) -> list[str]:
    sections = section_index(document, READER)["sections"]
    return [name for name, row in sections.items() if row.get("read_in_part")]
