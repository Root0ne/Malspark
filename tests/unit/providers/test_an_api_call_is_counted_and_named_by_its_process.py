"""The API view counts what the sandbox recorded, and names the process that made it.

A count is the sandbox's own where its statistics state the pair of process
and API, else the number of calls the report lists for it. A call nested under
a process is that row's, whatever other process the guest gave its pid to.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.providers.sandbox_tools import sandbox_api_calls


def _rows(answer: dict[str, Any]) -> list[tuple[str, int, list[str]]]:
    return [(row["api"], row["count"], row["processes"]) for row in answer["apis"]]


def _proc(pid: Any, name: str, *apis: str) -> dict[str, Any]:
    return {
        "process_id": pid,
        "pid": pid,
        "process_name": name,
        "calls": [{"api": a} for a in apis],
    }


def _report(*processes: dict[str, Any], **behavior: Any) -> dict[str, Any]:
    return {"behavior": {"processes": list(processes), **behavior}}


class TestTheCount:
    def test_the_listed_calls_are_counted_where_no_statistics_state_them(self) -> None:
        report = _report(_proc(1, "a.exe", "A", *["Z"] * 500))
        assert _rows(sandbox_api_calls(report)) == [("Z", 500, ["a.exe"]), ("A", 1, ["a.exe"])]

    def test_the_sandbox_s_own_count_stands_for_its_pair_alone(self) -> None:
        report = _report(
            _proc(1, "a.exe", "Z", "Z", "Y"), _proc(2, "b.exe", "Z"), apistats={"1": {"Z": 90}}
        )
        assert _rows(sandbox_api_calls(report)) == [
            ("Z", 91, ["a.exe", "b.exe"]),
            ("Y", 1, ["a.exe"]),
        ]

    def test_a_flat_call_with_no_pid_is_not_counted_twice(self) -> None:
        report = _report(apistats={"1": {"Z": 3}}, calls=[{"api": "Z"}, {"api": "Y"}])
        assert _rows(sandbox_api_calls(report)) == [("Z", 3, ["1"]), ("Y", 1, [])]

    def test_a_row_with_no_pid_has_its_calls_counted_as_listed(self) -> None:
        nameless = _proc(None, "a.exe", "Z")
        report = _report(nameless, _proc(2, "b.exe", "Z"), apistats={"2": {"Z": 5}})
        assert _rows(sandbox_api_calls(report, process="a.exe")) == [("Z", 1, ["a.exe"])]
        assert _rows(sandbox_api_calls(report)) == [("Z", 6, ["a.exe", "b.exe"])]

    @pytest.mark.parametrize("pid", [None, 0])
    def test_a_row_with_no_pid_is_not_counted_beside_statistics_no_row_holds(
        self, pid: int | None
    ) -> None:
        report = _report(_proc(pid, "a.exe", *["Z"] * 5), apistats={"1": {"Z": 5}})
        assert _rows(sandbox_api_calls(report)) == [("Z", 5, ["a.exe"])]
        assert _rows(sandbox_api_calls(report, process="a.exe")) == [("Z", 5, ["a.exe"])]
        # A row that holds its pid has its own statistics; these are not the other's.
        both = _report(_proc(pid, "a.exe", "Z"), _proc(2, "b.exe", "Z"), apistats={"2": {"Z": 5}})
        assert _rows(sandbox_api_calls(both)) == [("Z", 6, ["a.exe", "b.exe"])]

    @pytest.mark.parametrize("key", ["a.exe", "A.EXE"])
    @pytest.mark.parametrize("pid", [None, 0, 7])
    def test_statistics_under_a_process_s_name_are_that_process_s(
        self, pid: int | None, key: str
    ) -> None:
        report = _report(_proc(pid, "a.exe", *["Z"] * 5), apistats={key: {"Z": 50}})
        for process in (None, "a.exe", *(["7"] if pid else [])):
            assert _rows(sandbox_api_calls(report, process=process)) == [("Z", 50, ["a.exe"])]

    @pytest.mark.parametrize("key", ["a.exe", "A.EXE"])
    def test_a_flat_call_is_of_the_name_its_pid_has(self, key: str) -> None:
        flat = [{"pid": 7, "api": "Z"}] * 5
        report = _report(_proc(7, "a.exe"), apistats={key: {"Z": 5}}, calls=flat)
        for process in (None, "a.exe", "7"):
            assert _rows(sandbox_api_calls(report, process=process)) == [("Z", 5, ["a.exe"])]

    def test_a_name_two_pids_hold_answers_for_neither_pid(self) -> None:
        report = _report(
            _proc(7, "a.exe", *["Z"] * 5), _proc(8, "a.exe", "Z"), apistats={"a.exe": {"Z": 50}}
        )
        assert _rows(sandbox_api_calls(report, process="7")) == [("Z", 5, ["a.exe"])]
        for process in (None, "a.exe"):
            assert _rows(sandbox_api_calls(report, process=process)) == [("Z", 50, ["a.exe"])]

    def test_a_key_is_named_where_the_rows_without_a_pid_are_fewer(self) -> None:
        stats = {"1": {"Z": 5}, "2": {"Z": 3}}
        one = _proc(None, "a.exe", "Z")
        [row] = sandbox_api_calls(_report(one, apistats=stats))["apis"]
        assert (row["count"], row["processes"], row["process_count"]) == (8, ["1", "2"], 2)
        both = _report(one, _proc(None, "b.exe", "Z"), apistats=stats)
        assert _rows(sandbox_api_calls(both)) == [("Z", 8, ["a.exe", "b.exe"])]

    def test_the_sandbox_s_lower_count_stands_beside_rows_without_a_pid(self) -> None:
        report = _report(_proc(None, "a.exe", *["Z"] * 5), apistats={"1": {"Z": 2}})
        assert _rows(sandbox_api_calls(report)) == [("Z", 2, ["a.exe"])]

    def test_nothing_is_said_of_a_floor_where_every_call_was_read(self) -> None:
        assert "counts_statement" not in sandbox_api_calls(_report(_proc(1, "a.exe", "Z")))


class TestAReusedPid:
    REPORT = _report(_proc(200, "a.exe", "NtOpenFile"), _proc(200, "b.exe", "NtClose", "NtClose"))

    def test_a_call_is_its_own_row_s(self) -> None:
        assert _rows(sandbox_api_calls(self.REPORT)) == [
            ("NtClose", 2, ["b.exe"]),
            ("NtOpenFile", 1, ["a.exe"]),
        ]
        assert _rows(sandbox_api_calls(self.REPORT, process="a.exe")) == [
            ("NtOpenFile", 1, ["a.exe"])
        ]
        assert _rows(sandbox_api_calls(self.REPORT, process="b.exe")) == [("NtClose", 2, ["b.exe"])]
        assert len(sandbox_api_calls(self.REPORT, process="200")["apis"]) == 2

    def test_statistics_of_the_shared_pid_are_no_one_process_s(self) -> None:
        shared = _report(
            _proc(200, "a.exe", "NtOpenFile"),
            _proc(200, "b.exe", "NtOpenFile"),
            apistats={"200": {"NtOpenFile": 7, "NtOther": 4}},
        )
        assert _rows(sandbox_api_calls(shared)) == [
            ("NtOpenFile", 7, ["a.exe", "b.exe"]),
            ("NtOther", 4, ["200"]),
        ]
        asked = sandbox_api_calls(shared, process="a.exe")
        assert _rows(asked) == [("NtOpenFile", 1, ["a.exe"])]
        assert asked["left_out_shared_pids"] == ["200"]

    def test_a_shared_pid_is_named_where_its_statistics_state_more_than_is_listed(self) -> None:
        def asked(stated: int) -> dict[str, Any]:
            report = _report(
                _proc(200, "a.exe", "NtOpenFile"),
                _proc(200, "b.exe", "NtOpenFile"),
                apistats={"200": {"NtOpenFile": stated}},
            )
            return sandbox_api_calls(report, process="a.exe")

        assert asked(7)["left_out_shared_pids"] == ["200"]
        assert "left_out_shared_pids" not in asked(2), "every stated call is listed"
