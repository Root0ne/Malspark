"""A line of the pack, read alone, says what was looked at, what was found and what was not."""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.analysis import behaviour_code as bc
from malspark.analysis.sandbox_sections import section_index
from malspark.pipeline import triage_pack
from malspark.pipeline.triage_pack import PIPELINE, render_pack
from malspark.providers.sandbox.readers import required_reader
from malspark.providers.sandbox_tools import sandbox_processes
from malspark.schemas.evidence import LedgerEntry, build_entry, format_entry_id
from malspark.schemas.sandbox_document import sandbox_document
from malspark.schemas.sandbox_report import STAGED_KEY
from tests.large_detonation import SAMPLE, SHA256


def _entry(tool: str, payload: Any, seq: int = 1, **more: Any) -> LedgerEntry:
    agent = more.pop("agent", PIPELINE)
    return build_entry(
        entry_id=format_entry_id(seq),
        seq=seq,
        agent=agent,
        tool=tool,
        args=more.pop("args", {}),
        server=PIPELINE,
        output=payload if isinstance(payload, str) else json.dumps(payload),
        stage="triage_pack",
        **more,
    )


def _line(tool: str, payload: Any) -> str:
    return render_pack([_entry(tool, payload)], 0)


def _ran(*processes: tuple[int, int, str, str]) -> Any:
    """A document of these processes: pid, parent, image and command line."""
    payload = {
        "info": {"id": 7},
        "target": {"category": "file", "file": {"name": SAMPLE, "sha256": SHA256}},
        "behavior": {
            "processes": [
                {"process_id": pid, "parent_id": up, "process_name": name, "command_line": line}
                for pid, up, name, line in processes
            ]
        },
    }
    return sandbox_document(required_reader("cape2").read(payload, provider="cape"))


class TestTheSectionsLine:
    @staticmethod
    def _said(pids: list[int]) -> str:
        report = {"behavior": {"processes": [{"pid": pid} for pid in pids]}}
        return _line("sandbox_sections", section_index(report))

    def test_many_process_ids_are_said_once_as_their_form(self) -> None:
        line = self._said(list(range(10, 900, 7)))
        assert "`processes` 128 (ids proc:<pid of its row>; the sandbox_processes tool" in line
        assert "proc:17" not in line

    def test_a_few_are_listed(self) -> None:
        assert "`processes` 2 (proc:10, proc:17)" in self._said([10, 17])

    def test_the_form_says_the_repeats_where_one_pid_stands_twice(self) -> None:
        line = self._said([*range(10, 900, 7), 10])
        assert "for a second row of one pid proc:<pid>.2, for a third .3 and so on" in line


class TestTheObservedValues:
    def test_a_result_of_none_is_a_sentence_and_its_note_stands_once(self) -> None:
        report = {"behavior": {"summary": {"mutexes": [f"Global\\m{n}" for n in range(5)]}}}
        answer = bc.link_behaviour_to_code(report, None, bc.StaticInputs())
        answer["compared"] = [{"entry": "ev_0002", "tool": "strings"}]
        line = _line(bc.TOOL, answer)
        assert (
            "none of the 5 values the sandbox observed stands as a text in what was read of the "
            "file" in line
        )
        assert line.count(bc.HELD_NOWHERE) == 1
        assert line.count("static side partly read") == 0

    @pytest.mark.parametrize(("count", "said"), [(5, "5 values"), (1, "1 value")])
    def test_with_no_static_answer_nothing_was_compared(self, count: int, said: str) -> None:
        report = {"behavior": {"summary": {"mutexes": [f"Global\\m{n}" for n in range(count)]}}}
        line = _line(bc.TOOL, bc.link_behaviour_to_code(report, None, bc.StaticInputs()))
        was = "was" if count == 1 else "were"
        assert (
            f"the {said} the sandbox observed {was} compared with nothing: no static answer was "
            "read" in line
        )
        assert "stands as a text" not in line and bc.HELD_NOWHERE not in line


class TestTheSamplesOwnProcesses:
    def _said(self, *processes: tuple[int, int, str, str]) -> str:
        answer = sandbox_processes(_ran(*processes))
        # The row the sandbox started the submitted file as, which a reader's answer marks.
        answer["processes"][0][STAGED_KEY] = True
        return _line("sandbox_processes", answer)

    def test_each_says_who_started_it_its_arguments_and_what_it_started(self) -> None:
        line = self._said(
            (10, 1, SAMPLE, f"C:\\x\\{SAMPLE}"),
            (11, 10, SAMPLE, f"C:\\x\\{SAMPLE} -quiet"),
            (12, 11, "shell.exe", "shell.exe /c a"),
        )
        assert "the sample's own 2 processes one by one: proc:10 " in line
        assert f"proc:10 its parent is not listed, without arguments, started {SAMPLE} ×1" in line
        assert f'proc:11 started by {SAMPLE}, with arguments "-quiet", started shell.exe ×1' in line

    @pytest.mark.parametrize(
        ("line", "said"),
        [
            (f"C:\\Program Files\\x y\\{SAMPLE} -q", 'with arguments "-q"'),
            (f"C:\\Program Files\\x y\\{SAMPLE}", "without arguments"),
            (f'"C:\\Program Files\\x y\\{SAMPLE}" -q', 'with arguments "-q"'),
            ("C:\\PROGRA~1\\s y\\other -q", 'with the command line "C:'),
            ("", "no command line recorded"),
        ],
    )
    def test_an_image_s_path_is_no_argument(self, line: str, said: str) -> None:
        told = self._said((10, 1, SAMPLE, line), (11, 10, SAMPLE, SAMPLE))
        assert f"proc:10 its parent is not listed, {said}" in told

    def test_one_of_its_own_says_nothing_more(self) -> None:
        line = self._said((10, 1, SAMPLE, SAMPLE), (12, 10, "shell.exe", "shell.exe"))
        assert "one by one" not in line


class TestThePlainWords:
    def test_the_machine_has_its_name_and_the_stamp_its_date(self) -> None:
        held = {"machine": 34404, "sections": [], "timestamp": 1_600_000_000}
        line = _line("pe_info", held)
        assert "executable for x86-64 (machine 34404)" in line
        assert "(2020-09-13 12:26:40 UTC, as the file states it)" in line
        assert "header time stamp 0 (not set)" in _line("pe_info", {**held, "timestamp": 0})
        assert "executable, machine 9" in _line("pe_info", {**held, "machine": 9})

    def test_each_kind_of_a_text_s_shape_stands_with_its_own_values(self) -> None:
        rows = [{"kind": "url", "value": "http://a.example/"}, {"kind": "domain", "value": "b.Map"}]
        line = _line("iocs_from_file", {"iocs": rows, "counts": {"url": 1, "domain": 1}})
        assert f"{triage_pack.IOCS_BY_SHAPE}: domain 1 (b.Map); url 1 (http://a.example/)" in line

    @pytest.mark.parametrize(
        ("shown", "said"),
        [(2, "2 of the 9 printable texts of"), (9, "all 9 printable texts of")],
    )
    def test_the_strings_are_said_of_the_file(self, shown: int, said: str) -> None:
        held = {"strings": [{"text": "abcdefgh"}] * shown, "total": 9}
        assert said in _line("strings", held)

    def test_no_event_rule_matched_is_no_hit_count(self) -> None:
        assert _line("sigma_match_sandbox", {"matches": [], "event_count": 1}) == (
            "[ev_0001] sigma: 1 event; no rule matched"
        )

    def test_with_rules_left_out_none_matched_is_said_of_those_evaluated(self) -> None:
        left = {"rules": 30, "rows": [{"rules": 30, "why": "time"}]}
        line = _line(
            "sigma_match_sandbox", {"matches": [], "event_count": 5, "not_evaluated": left}
        )
        assert line.endswith("(30 for time); no rule that was evaluated matched")

    def test_a_place_without_a_section_is_not_read_as_in_the_last_one(self) -> None:
        places = [{"section": ".text", "rva": "0x10"}, {"rva": "0x5"}, {"rva": "0x6"}]
        assert triage_pack._places(places) == ".text 0x10 no section 0x5 0x6"
        assert triage_pack._places(places[1:]) == "0x5 0x6"
