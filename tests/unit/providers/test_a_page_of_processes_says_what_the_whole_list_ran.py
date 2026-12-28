"""A page of a long process list says first which kinds of command line the whole list holds.

The first pages of a list of repeats are read as the list. An answer that does
not show every row names each kind of command line in the sample's tree, how
many rows it has, where the first is, and whether this answer shows any.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.agents.mcp_client import MCPLangChainToolkit
from malspark.agents.output_shortening import BOOKKEEPING_KEY
from malspark.core.truncation_ledger import TruncationLedger
from malspark.providers import sandbox_tools
from malspark.providers.command_kinds import FEW_VALUES, command_kinds
from malspark.providers.sandbox_tools import (
    COMMAND_EXAMPLE_CHARS,
    COMMAND_KINDS_CHARS,
    COMMAND_KINDS_KEY,
    COMMAND_VALUE_CHARS,
    sandbox_processes,
)
from malspark.schemas.answer_completeness import read_answer
from tests.linear_cost import assert_scales_grown

ONCE = 'schtasks /Create /SC ONCE /TN first /TR "C:\\Temp\\a.exe" /ST 17:33'
AT_START = 'schtasks /Create /SC ONSTART /TN second /TR "C:\\Temp\\a.exe"'


def _report(lines: list[str], **outside: str) -> dict[str, Any]:
    """The submitted file's process and one child per line; ``outside``: another tree's."""
    rows = [
        {"pid": 10, "ppid": 4, "process_name": "sample.exe", "command_line": "C:\\T\\sample.exe"},
        *(
            {"pid": 100 + at, "ppid": 10, "process_name": "child.exe", "command_line": line}
            for at, line in enumerate(lines)
        ),
        *(
            {"pid": 90_000 + at, "ppid": 5, "process_name": f"{name}.exe", "command_line": line}
            for at, (name, line) in enumerate(outside.items())
        ),
    ]
    return {"target": {"file": {"name": "sample.exe"}}, "behavior": {"processes": rows}}


def _long() -> dict[str, Any]:
    return _report([ONCE, *(f"stopper stop service{at}" for at in range(300)), AT_START, AT_START])


def _forms(*lines: str) -> list[tuple[str, int, int]]:
    return [(k.example, len(k.rows), k.lines) for k in command_kinds(enumerate(lines))]


class TestTheKinds:
    def test_a_place_of_many_names_is_one_kind_and_a_mode_word_is_not(self) -> None:
        many = [f"schtasks /Create /SC ONCE /TN t{at}" for at in range(FEW_VALUES + 1)]
        assert _forms(*many, "schtasks /Create /SC ONSTART /TN t0") == [
            (many[0], FEW_VALUES + 1, FEW_VALUES + 1),
            ("schtasks /Create /SC ONSTART /TN t0", 1, 1),
        ]

    def test_a_place_of_few_values_keeps_its_lines_apart(self) -> None:
        few = [f"reg add HKLM\\Software\\K{at}\\Run /v x" for at in range(FEW_VALUES)]
        assert len(_forms(*few)) == FEW_VALUES

    @pytest.mark.parametrize(
        ("one", "other"),
        [
            ("ping -n 1 host", "ping -n 25 host"),
            ("at 17:33 a.exe", "at 09:05:10 a.exe"),
            ("tool --id=7", "tool --id=0x1F"),
            ('"C:\\T\\tool.exe" run', "c:\\t\\TOOL.EXE  run"),
        ],
    )
    def test_a_number_or_the_way_it_is_written_makes_no_kind(self, one: str, other: str) -> None:
        assert _forms(one, other) == [(one, 2, 2)]

    @pytest.mark.parametrize(
        ("one", "other"),
        [
            ("tool stop x", "tool2 stop x"),
            ("tool /all x", "tool /quiet x"),
            ('cmd /C "del /f C:\\a"', 'cmd /C "rd /f C:\\a"'),
            ("/usr/bin/env x", "/usr/bin/env -i x"),
        ],
    )
    def test_another_program_option_or_inner_command_is_another_kind(
        self, one: str, other: str
    ) -> None:
        assert len(_forms(one, other)) == 2

    def test_the_inner_command_of_many_lines_is_still_told_apart(self) -> None:
        lines = [f'cmd /C "run{at} /f C:\\a"' for at in range(FEW_VALUES * 3)]
        assert len(_forms(*lines)) == len(lines)

    @pytest.mark.parametrize(
        "line",
        [
            'cmd.exe /c "C:\\Windows\\System32\\{}.exe /q"',
            'sh -c "/usr/bin/{} -rf /x"',
            'cmd /c "{} x"',
        ],
    )
    def test_the_inner_program_is_told_by_its_name_under_any_folder(self, line: str) -> None:
        names = [f"tool{chr(97 + at)}" for at in range(FEW_VALUES + 2)]
        assert len(_forms(*map(line.format, names))) == len(names)

    def test_the_folder_of_an_inner_program_is_a_place_like_any_other(self) -> None:
        lines = [f'cmd /c "C:\\d{at}\\tool.exe /q"' for at in range(FEW_VALUES + 1)]
        ((_example, rows, different),) = _forms(*lines)
        assert (rows, different) == (len(lines), len(lines))

    @pytest.mark.parametrize(
        "line",
        [
            "cmd.exe /c {}",
            'cmd /c "{}"',
            "sudo {} foo",
            "net {} foo",
            "shell -Command {} foo",
            "reg add {} /v x /d y",
        ],
    )
    def test_a_kind_of_many_commands_says_the_first_of_them_and_how_many(self, line: str) -> None:
        verbs = [f"Verb{chr(97 + at)}" for at in range(FEW_VALUES + 2)]
        (kind,) = command_kinds(enumerate(map(line.format, [*verbs, "VERBA"])))
        (place,) = kind.differs_in
        assert place.values == tuple(verbs[:FEW_VALUES])
        assert place.different == len(verbs)

    def test_each_place_the_lines_differ_in_is_said_and_no_other(self) -> None:
        lines = [f"copy a{at}.txt b.txt c{at}.txt" for at in range(FEW_VALUES + 1)]
        (kind,) = command_kinds(enumerate(lines))
        assert [place.values[0] for place in kind.differs_in] == ["a0.txt", "c0.txt"]
        assert command_kinds([(0, "copy a b"), (1, "copy a b")])[0].differs_in == ()

    @pytest.mark.parametrize(
        "line", ['"', '""', '\\"', '"a', "/", "-", "--=", "\\", "=", "\0", 'a "  "']
    )
    def test_a_line_of_any_shape_is_one_kind(self, line: str) -> None:
        assert _forms(line, line) == [(line, 2, 1)]

    def test_no_line_no_kind(self) -> None:
        assert _forms("", "  ") == []

    @pytest.mark.parametrize(
        "piece", ['"', '\\"', '" ', "/a", "a.", "\\a.b", "-a=", "=", "' ", "0:"]
    )
    def test_one_long_line_is_read_in_linear_time(self, piece: str) -> None:
        assert_scales_grown(
            lambda size: piece * size, 5_000, lambda line: command_kinds([(0, line)])
        )

    def test_many_lines_are_read_in_linear_time(self) -> None:
        assert_scales_grown(
            lambda size: [(at, f"tool{at} stop {at}x /q") for at in range(size)],
            1_000,
            command_kinds,
        )


class TestTheAnswer:
    def test_a_page_names_what_stands_past_it(self) -> None:
        answer = sandbox_processes(_long(), limit=50)
        said = answer[COMMAND_KINDS_KEY]
        by_line = {kind["example"]: kind for kind in said["kinds"]}
        assert by_line[AT_START] == {
            "example": AT_START,
            "rows": 2,
            "different_lines": 1,
            "first_row": 302,
            "rows_on_this_page": 0,
        }
        assert by_line["stopper stop service0"] == {
            "example": "stopper stop service0",
            "rows": 300,
            "different_lines": 300,
            "differs_in": [
                {"different": 300, "first_values": [f"service{at}" for at in range(FEW_VALUES)]}
            ],
            "first_row": 2,
            "rows_on_this_page": 48,
        }
        assert by_line[ONCE]["rows_on_this_page"] == 1
        keys = list(answer)
        assert keys.index(COMMAND_KINDS_KEY) < keys.index("processes")
        assert "kinds_left_out" not in said

    def test_the_first_row_is_the_offset_that_reads_it(self) -> None:
        report = _long()
        kinds = sandbox_processes(report, limit=5)[COMMAND_KINDS_KEY]["kinds"]
        for kind in kinds:
            (row,) = sandbox_processes(report, kind["first_row"], 1)["processes"]
            assert row["command_line"] == kind["example"]

    def test_the_rows_of_a_page_are_as_asked(self) -> None:
        report = _long()
        every = sandbox_processes(report)
        page = sandbox_processes(report, 20, 30)
        assert page["processes"] == every["processes"][20:50]
        assert (page["total"], page["next_offset"]) == (304, 50)

    def test_an_answer_of_every_row_is_the_rows_alone(self) -> None:
        assert COMMAND_KINDS_KEY not in sandbox_processes(_long())
        assert COMMAND_KINDS_KEY not in sandbox_processes(_long(), room=1_000_000)

    def test_a_sandbox_that_states_no_command_line_answers_as_before(self) -> None:
        report = _long()
        for row in report["behavior"]["processes"]:
            del row["command_line"]
        assert set(sandbox_processes(report, limit=5, room=4_000)) == {
            "processes",
            "total",
            "shown",
            "next_offset",
        }

    def test_a_process_outside_the_tree_is_no_kind_of_it(self) -> None:
        said = sandbox_processes(_report(["tool a"] * 9, other="other b"), limit=2)
        lines = [kind["example"] for kind in said[COMMAND_KINDS_KEY]["kinds"]]
        assert lines == ["C:\\T\\sample.exe", "tool a"]
        assert "list of the sample's process tree" in said[COMMAND_KINDS_KEY]["note"]

    def test_where_the_report_places_no_row_every_row_counts_and_it_is_said(self) -> None:
        report = _report(["tool a"] * 9, other="other b")
        report["target"] = {}
        said = sandbox_processes(report, limit=2)[COMMAND_KINDS_KEY]
        assert "other b" in [kind["example"] for kind in said["kinds"]]
        assert "rows the report does not place are counted" in said["note"]

    def test_too_many_kinds_keep_the_ones_that_ran_least_and_count_the_rest(self) -> None:
        many = [f'shell /c "act{at} /x {"y" * 60}"' for at in range(400)]
        answer = sandbox_processes(_report([*many, AT_START]), limit=5)
        said = answer[COMMAND_KINDS_KEY]
        assert AT_START in [kind["example"] for kind in said["kinds"]]
        assert len(json.dumps(said["kinds"])) <= COMMAND_KINDS_CHARS
        rest = said["kinds_left_out"]
        assert rest["count"] + len(said["kinds"]) == 402
        assert rest["programs"] == [{"program": "shell", "kinds": rest["count"]}]
        first = [kind["first_row"] for kind in said["kinds"]]
        assert first == sorted(first)

    def test_the_differing_values_share_the_room_the_kinds_leave(self) -> None:
        wide = [f"tool{at // 9} run {'v' * 70}{at}" for at in range(9 * 20)]
        said = sandbox_processes(_report(wide), limit=5)[COMMAND_KINDS_KEY]
        assert len(json.dumps(said["kinds"])) <= COMMAND_KINDS_CHARS
        assert "kinds_left_out" not in said
        places = [kind["differs_in"][0] for kind in said["kinds"][1:]]
        assert {place["different"] for place in places} == {9}
        held = [len(place["first_values"]) for place in places]
        assert max(held) - min(held) <= 1 and max(held) < FEW_VALUES

    @pytest.mark.parametrize("room", [16_000, 60_000, None])
    @pytest.mark.parametrize("names", [80, 260])
    def test_a_kind_that_differs_in_many_places_stays_listed(
        self, names: int, room: int | None
    ) -> None:
        lines = [
            "zip a " + " ".join(f"n{at}x{name}" for name in range(names))
            for at in range(FEW_VALUES + 1)
        ]
        said = sandbox_processes(_report(lines), limit=1, room=room)[COMMAND_KINDS_KEY]
        assert "kinds_left_out" not in said
        kind = said["kinds"][1]
        assert (kind["rows"], kind["different_lines"]) == (9, 9)
        assert [place["different"] for place in kind["differs_in"]] == [9] * 8
        assert kind["differs_in"][0]["first_values"][0] == "n0x0"
        assert kind["places_not_shown"] == names - 8
        assert len(json.dumps(said["kinds"])) <= (COMMAND_KINDS_CHARS if room != 16_000 else 4_000)

    def test_a_long_differing_value_is_cut_and_marked(self) -> None:
        lines = [f"tool {at}{'a' * 200}" for at in range(FEW_VALUES + 1)]
        said = sandbox_processes(_report(lines), limit=1)[COMMAND_KINDS_KEY]
        value = said["kinds"][1]["differs_in"][0]["first_values"][0]
        assert len(value) == COMMAND_VALUE_CHARS and value.endswith("…")

    def test_a_very_long_line_is_cut_and_marked(self) -> None:
        said = sandbox_processes(_report(["tool " + "a" * 5_000, "b c"]), limit=1)
        example = said[COMMAND_KINDS_KEY]["kinds"][1]["example"]
        assert len(example) == COMMAND_EXAMPLE_CHARS and example.endswith("…")

    def test_the_list_of_kinds_makes_no_page_of_its_own(self) -> None:
        report = _long()
        last = sandbox_processes(report, offset=290)
        assert COMMAND_KINDS_KEY in last
        assert not read_answer(last, args={"offset": 290}).partial


class _Container:
    def __init__(self, report: dict[str, Any], room: int) -> None:
        self.sandbox_report = report
        self.sizer = MCPLangChainToolkit(
            None, max_output_chars=room, truncation_ledger=TruncationLedger()
        )

    def get_server_registry(self) -> Any:
        return self

    def answer_sizer(self) -> MCPLangChainToolkit:
        return self.sizer


def test_a_list_past_the_room_ends_its_page_and_says_what_it_does_not_show() -> None:
    room = 20_000
    container = _Container(_long(), room)
    tool = next(t for t in sandbox_tools.sandbox_tools(container) if t.name == "sandbox_processes")
    text = tool.invoke({})
    answer = json.loads(text)
    assert len(text) <= room and BOOKKEEPING_KEY not in answer
    rows = answer["processes"]
    assert answer["next_offset"] == len(rows) and 40 < len(rows) < 304
    kinds = {kind["example"]: kind for kind in answer[COMMAND_KINDS_KEY]["kinds"]}
    assert kinds[AT_START]["rows_on_this_page"] == 0
    assert kinds["stopper stop service0"]["rows_on_this_page"] == len(rows) - 2
