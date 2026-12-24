"""What a mapping matched and could not read is stated, and never read as nothing observed.

A call is joined to its process on the id as the sandbox wrote it; one whose
id is unreadable, unknown or shared by several processes is left unplaced and
counted. A channel whose matched rows were all refused is not read.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.core.config import RestMappingConfig
from malspark.providers.sandbox.rest_mapping import MappingResult, apply_mapping, compile_mapping
from malspark.providers.sandbox_tools import sandbox_api_calls
from malspark.schemas.sandbox_document import CALLS_NOT_COUNTED_KEY, sandbox_document
from tests.linear_cost import assert_scales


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
