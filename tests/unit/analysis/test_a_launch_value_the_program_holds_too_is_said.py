"""A value of a further detonation's launch that the program's code holds as a text too is said.

What a run did at a folder it was given may come from the argument or from the
same folder written in the program; the run alone cannot tell the two apart.
Every name here is made up.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from tests.linear_cost import assert_scales_grown

from malspark.analysis.launch_in_code import in_code_words, values_in_code
from malspark.pipeline.triage_pack import PIPELINE, pack_block, pack_entries
from malspark.schemas.evidence import LedgerEntry

ANSWER = {
    "tool": "function_index",
    "image_base": "0x400000",
    "own_functions": {"0x401000": 90, "0x402000": 60},
    "rows": [
        {
            "function": "0x401000",
            "name": "main.stage",
            "own_code": True,
            "plain_strings": [
                {"text": "C:\\Store\\", "at": "0x405000"},
                {"text": "drop$=C:\\Store", "at": "0x405020"},
                {"text": "C:\\Storehouse", "at": "0x405040"},
                {"text": "E:\\Table\\out.log", "at": "0x405050"},
                {"text": "copy failed: letmein99 was refused", "at": "0x405060"},
            ],
        },
        {
            "function": "0x402000",
            "name": "main.main",
            "own_code": True,
            "plain_strings": [
                {"text": "letmein42", "at": "0x405080"},
                {"text": "Qx7a.Kp2Lm", "at": "0x4050a0"},
                {"text": "/q7x/Kp2Lm", "at": "0x4050c0"},
            ],
            "decoded_strings": [{"text": "http://hidden.example.org/in"}],
        },
        {
            "function": "0x409000",
            "name": "runtime.start",
            "plain_strings": [{"text": "D:\\Lib", "at": "0x405100"}],
        },
    ],
}


def _index(answer: dict[str, Any] = ANSWER) -> LedgerEntry:
    return LedgerEntry(
        id="ev_0003",
        seq=3,
        tool="function_index",
        agent=PIPELINE,
        output=json.dumps(answer),
    )


def _held(launch: str, answer: dict[str, Any] = ANSWER) -> list[tuple[str, bool]]:
    return [(v.value, v.place) for v in values_in_code(launch, [_index(answer)])]


class TestTheValues:
    @pytest.mark.parametrize(
        ("launch", "value"),
        [
            ("--dir C:\\Store", "C:\\Store"),
            ("--dir c:/store/", "c:/store/"),
            ("--dir=C:\\Store --fast", "C:\\Store"),
            ('/d "C:\\Store"', "C:\\Store"),
        ],
    )
    def test_a_place_the_code_writes_is_found_however_the_launch_writes_it(
        self, launch: str, value: str
    ) -> None:
        assert _held(launch) == [(value, True)]

    @pytest.mark.parametrize(
        "launch",
        [
            "--dir C:\\Sto",  # a part of a name
            "--dir C:\\Store\\inner",  # a folder below the one the code writes
            "--dir E:\\Other",
            "--dir D:\\Lib",  # a library's text, where the file says whose code is whose
            "--key letmein99",  # a word inside a sentence
            "--main -stage",
            "-T 0",
            "",
        ],
    )
    def test_nothing_is_said_of_a_value_the_program_does_not_write(self, launch: str) -> None:
        assert _held(launch) == []

    def test_a_url_is_a_place_and_the_host_in_it_a_word(self) -> None:
        url = "http://hidden.example.org/in"
        assert _held(f"-l {url}") == [(url, True), ("hidden.example.org", False)]

    @pytest.mark.parametrize(
        ("launch", "value"),
        [
            ("out.log", "out.log"),
            ("-l Hidden.example.org", "Hidden.example.org"),
            ("--key Qx7a.Kp2Lm", "Qx7a.Kp2Lm"),
            ("--key /q7x/Kp2Lm", "/q7x/Kp2Lm"),
        ],
    )
    def test_a_dotted_or_a_slashed_word_may_be_a_password_and_is_no_place(
        self, launch: str, value: str
    ) -> None:
        (held,) = values_in_code(launch, [_index()])
        assert (held.value, held.place) == (value, False)
        assert in_code_words([held]).endswith(" [ev_0003]")

    def test_a_place_the_usage_alone_names_is_held_and_nothing_is_concluded(self) -> None:
        example = {"text": "Options:\nUsage: x.exe --dir F:\\Demo\n", "at": "0x405200"}
        row = {**ANSWER["rows"][1], "plain_strings": [example]}
        rows = [ANSWER["rows"][0], row]
        assert _held("--dir F:\\Demo", {**ANSWER, "rows": rows}) == [("F:\\Demo", False)]
        # The function that uses the place is named, not the one that prints the usage.
        example["text"] = "usage: x.exe --dir C:\\Store"
        (held,) = values_in_code("--dir C:\\Store", [_index({**ANSWER, "rows": rows})])
        assert held.place and held.functions == ((0x401000, "main.stage"),)

    def test_a_word_is_said_to_be_held_and_nothing_is_concluded_from_it(self) -> None:
        held = values_in_code("--key letmein42", [_index()])
        assert in_code_words(held) == (
            "the program's own code holds `letmein42` too, in main.main (0x402000) [ev_0003]"
        )

    def test_a_file_that_states_no_own_code_is_read_whole_and_said_so(self) -> None:
        plain = {k: v for k, v in ANSWER.items() if k != "own_functions"}
        plain["rows"] = [{k: v for k, v in r.items() if k != "own_code"} for r in ANSWER["rows"]]
        held = values_in_code("--dir D:\\Lib", [_index(plain)])
        assert in_code_words(held).startswith("the program's code holds `D:\\Lib` too, in ")

    def test_no_index_says_nothing(self) -> None:
        assert values_in_code("--dir C:\\Store", []) == []

    def test_the_search_stays_linear(self) -> None:
        def held(size: int) -> Any:
            text = {"text": "C:\\Stor" * size, "at": "0x405000"}
            row = {**ANSWER["rows"][0], "plain_strings": [text]}
            return [_index({**ANSWER, "rows": [row]})]

        assert_scales_grown(held, 5_000, lambda one: values_in_code("--dir C:\\Store", one))
        assert_scales_grown(
            lambda size: "C:\\Stor" * size,
            5_000,
            lambda launch: values_in_code(launch, held(1)),
        )


class TestThePack:
    @staticmethod
    def _pack(launch: str) -> str:
        view = {
            "detonation": "d2",
            "launched_with": launch,
            "processes": [{"pid": 1, "name": "x.exe", "command_line": "x.exe"}],
            "total": 1,
        }
        row = LedgerEntry(
            id="ev_0020",
            seq=20,
            tool="sandbox_processes",
            agent=PIPELINE,
            source="pack",
            output="x",
            structured=view,
        )
        return pack_block(pack_entries([_index(), row]), 0)

    def test_the_line_that_states_the_launch_says_which_value_the_code_holds(self) -> None:
        (line,) = [one for one in self._pack("--dir C:\\Store").splitlines() if "[ev_0020]" in one]
        assert (
            "(the program's own code holds `C:\\Store` too, in main.stage (0x401000) [ev_0003]: "
            "the record does not settle whether what the run did there came from the argument)"
        ) in line

    def test_a_launch_with_another_value_says_nothing(self) -> None:
        assert "does not settle" not in self._pack("--dir C:\\Elsewhere")
