"""A value ends, stands and is counted as the run's record holds it.

A URL that is a text of its own ends before the field after it and nowhere earlier, a
reputation cell cites the lookups of the sample, a width leaves a mark of the platform whole,
a note given to a writer is a citation where the prose copied it, the search for a value reads
the run's own copy of an answer the budget dropped, and one registry write is one whatever
command line carries it.
Every value here is made up for the test.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from malspark.agents.run_evidence_corpus import RunEvidenceCorpus
from malspark.reporting.builder import MalwareReportBuilder
from malspark.reporting.composer import _ProseOut, _source_note, without_copied_notes
from malspark.reporting.judge_reasons import CUT_MARK, closed_cut_parts, status_cuts
from malspark.reporting.ledger_projection import (
    answers_kept_apart,
    cell_network_values,
    tool_sightings,
)
from malspark.reporting.models import MalwareReport, ProcessNode
from malspark.reporting.renderers.markdown import _reputation_line
from malspark.reporting.renderers.stix_renderer import decoded_indicators, judge_only_reason
from malspark.reporting.stated_host_values import RecordedLine, _report_writes, _writes_recorded_in
from malspark.schemas.evidence import apply_budget, build_entry
from malspark.tools.strings import url_end
from tests.linear_cost import assert_scales_grown

HOST = "a7731.example.org"
SAMPLE = "a" * 64
OTHER = "b" * 64


class TestWhereADecodedUrlEnds:
    @pytest.mark.parametrize("mark", [",", ";"])
    def test_a_whole_text_ends_as_one_inside_a_longer_text_does(self, mark: str) -> None:
        text = f"http://{HOST}/a{mark}foo"

        assert decoded_indicators(text) == [f"http://{HOST}/a", HOST]
        assert text not in decoded_indicators(f"get {text} now")

    @pytest.mark.parametrize(
        "rest",
        [
            "/gate.php?id=1,2,3",
            "/gate.php?a=1;b=2",
            "/a;v=2?x=1",
            "/a;session=AB12?x=1",
            "/a;v=2",
            "/a;v=1,2",
            "/a;b;v=2",
            "/a;b?x=1",
            "/a,b/c.php",
            "/a;b/c.php",
        ],
    )
    def test_a_mark_of_the_url_s_own_ends_it_nowhere(self, rest: str) -> None:
        text = f"http://{HOST}{rest}"

        assert decoded_indicators(text) == [text, HOST]
        assert cell_network_values(text, None) == [("url", text), ("domain", HOST)]
        assert cell_network_values(text, "url") == [("url", text), ("domain", HOST)]

    @pytest.mark.parametrize(
        ("rest", "kept"),
        [
            ("/a;", "/a"),
            ("/a;foo;bar", "/a"),
            ("/a;v=2;foo", "/a;v=2"),
            ("/a,b/c;foo", "/a,b/c"),
            ("/a?id=1,2;", "/a?id=1,2"),
            ("/a;\tb/c", "/a"),
            (";foo", ""),
        ],
    )
    def test_a_bare_tail_is_cut_in_a_decoded_and_a_declared_text(
        self, rest: str, kept: str
    ) -> None:
        whole = f"http://{HOST}{kept}"

        assert decoded_indicators(f"http://{HOST}{rest}") == [whole, HOST]
        assert cell_network_values(f"http://{HOST}{rest}", "url") == [
            ("url", whole),
            ("domain", HOST),
        ]

    def test_two_urls_in_one_text_are_both_read(self) -> None:
        one, two = f"http://{HOST}/a", "http://b7731.example.org/c"

        assert {one, two} <= set(decoded_indicators(f"{one};{two}"))
        assert f"{one};{two}" not in decoded_indicators(f"{one};{two}")
        # In a query the text may be one URL or two: each reading is given.
        text = f"{one}?x=1,{two}"
        assert {text, f"{one}?x=1", two} <= set(decoded_indicators(text))

    @pytest.mark.parametrize("unit", [",", ";", ";a", ";a=", ",/", "@", ", ", "?;"])
    def test_a_long_text_is_read_in_linear_time(self, unit: str) -> None:
        assert_scales_grown(
            lambda size: f"http://{HOST}/" + unit * (size // len(unit)) + "x", 2000, url_end
        )

    def test_a_url_that_goes_on_nowhere_is_whole(self) -> None:
        assert decoded_indicators(f"http://{HOST}/a?b=c") == [f"http://{HOST}/a?b=c", HOST]

    def test_a_mark_before_the_host_ends_no_url(self) -> None:
        text = f"http://user;x:p@{HOST}/a"

        assert text in decoded_indicators(text)


def _entry(number: int, tool: str, payload: Any, **args: Any) -> Any:
    return build_entry(
        entry_id=f"ev_{number:04d}",
        seq=number,
        agent="pipeline",
        tool=tool,
        args=args,
        server="pipeline",
        output=json.dumps(payload),
    )


def _built(ledger: list[Any], corpus: Any = None) -> MalwareReport:
    return MalwareReportBuilder(
        file_hash=SAMPLE,
        file_name="fixture.bin",
        sample_path=None,
        sandbox_report={},
        reports={},
        isr_reports={},
        stix_output={},
        run_summary={},
        discussion_history=[],
        final_decision="Malware",
        overall_confidence=0.8,
        sample_platform="windows",
        sample_file_type="PE",
        evidence_ledger=ledger,
        evidence_corpus=corpus,
    ).build_deterministic()


class TestTheReputationCellCitesTheSampleSLookups:
    @staticmethod
    def _lookup(number: int, **args: Any) -> Any:
        return _entry(number, "get_file_report", {"malicious": 0}, **args)

    def test_a_lookup_of_another_file_is_not_cited(self) -> None:
        report = _built([self._lookup(1, hash=SAMPLE), self._lookup(2, hash=OTHER.upper())])
        cell = _reputation_line(report)

        assert "ev_0001" in cell and "ev_0002" not in cell
        assert [row.of_another_file for row in report.evidence_index] == [False, True]
        assert "of_another_file" not in report.evidence_index[0].model_dump()

    def test_lookups_of_other_files_alone_are_said_to_be_that(self) -> None:
        assert _reputation_line(_built([self._lookup(2, hash=OTHER)])) == (
            "no reputation lookup of this file in this run; ev_0002: of other files"
        )

    def test_a_lookup_that_does_not_say_its_file_is_cited(self) -> None:
        # No digest, a form nobody reads, and a kind of digest the sample's is not known in.
        for args in ({}, {"path": "/x"}, {"hash": "c" * 40}):
            assert "ev_0003" in _reputation_line(_built([self._lookup(3, **args)]))


class TestAWidthLeavesAPlatformMarkWhole:
    MARK = "**[no support stands]**"

    def test_a_cut_inside_a_mark_keeps_the_mark(self) -> None:
        cut = closed_cut_parts([("one two ", False), (self.MARK, True), (" three four", False)], 20)

        assert cut == [("one two ", False), (self.MARK, True), (CUT_MARK, True)]

    def test_a_cut_right_before_a_mark_keeps_the_mark(self) -> None:
        cut = closed_cut_parts([("one two", False), (f" {self.MARK}", True), (" three", False)], 9)

        assert cut == [("one two", False), (f" {self.MARK}", True), (CUT_MARK, True)]

    def test_a_text_that_ends_in_the_mark_is_whole_and_no_cut(self) -> None:
        pieces = [("one two ", False), (self.MARK, True)]

        assert closed_cut_parts(pieces, 20) == pieces
        assert status_cuts("said", 20, lambda _text: pieces) == 0
        assert status_cuts("said", 20, lambda _text: [*pieces, (" three", False)]) == 1

    def test_a_cut_in_other_words_is_made_as_before(self) -> None:
        pieces = [("one two three four", False), (self.MARK, True)]

        assert closed_cut_parts(pieces, 12) == [("one two", False), (CUT_MARK, True)]


class TestANoteAWriterCopiedIsACitation:
    @pytest.mark.parametrize(
        ("source", "written"),
        [
            (["ev_0007"], " [ev_0007]"),
            (["ev_0007", "ev_0008"], " [ev_0007, ev_0008]"),
            ([], ""),
            ({"x: y": ["ev_0007"], "z": []}, " [ev_0007]"),
        ],
    )
    def test_each_form_the_platform_writes(self, source: Any, written: str) -> None:
        said = {"body": f"It opens a port{_source_note(source)}.", "title": _source_note(source)}

        assert without_copied_notes(said, ("body",)) == {
            "body": f"It opens a port{written}.",
            "title": said["title"],
        }

    def test_a_citation_already_there_is_not_repeated(self) -> None:
        said = {"body": "It opens a port [ev_0007] (source: ev_0007)."}

        assert without_copied_notes(said, ("body",)) == {"body": "It opens a port [ev_0007]."}

    @pytest.mark.parametrize(
        "text", ["(source: the vendor)", "(source: ev_0007 and the vendor)", "(sources: ev_0007)"]
    )
    def test_the_writer_s_own_bracket_stays(self, text: str) -> None:
        assert without_copied_notes({"body": text}, ("body",)) == {"body": text}

    def test_the_schema_s_prose_field_is_the_one_read(self) -> None:
        assert "body" in _ProseOut.model_fields

    @pytest.mark.parametrize("unit", ["(source: ", "(source: ev_0007) ", "(source: a; ", "("])
    def test_a_long_text_is_read_in_linear_time(self, unit: str) -> None:
        assert_scales_grown(
            lambda size: {"body": unit * (size // len(unit))},
            2000,
            lambda said: without_copied_notes(said, ("body",)),
        )


class TestTheSearchReadsTheRunSOwnCopy:
    @staticmethod
    def _dropped() -> Any:
        entry = _entry(5, "strings", {"strings": [HOST]})
        apply_budget([entry], 1)
        assert entry.truncated and not entry.output
        return entry

    def test_an_answer_the_budget_dropped_is_read_from_the_copy(self) -> None:
        corpus = RunEvidenceCorpus(10_000)
        corpus.remember("ev_0005", "strings", f"found {HOST}")
        ledger = [self._dropped()]
        held, unread = answers_kept_apart(ledger, corpus)

        assert unread == []
        assert tool_sightings(ledger, [("domain", HOST)], held)[0] == {
            HOST: [("ev_0005", "strings")]
        }
        assert "answers_not_searched" not in _built(ledger, corpus).model_dump()

    def test_an_answer_nobody_kept_is_named(self) -> None:
        for corpus in (None, RunEvidenceCorpus(10_000)):
            report = _built([self._dropped()], corpus)

            assert report.answers_not_searched == [("ev_0005", "strings")]

    def test_an_empty_answer_and_a_failed_call_are_no_gap(self) -> None:
        empty = _entry(6, "strings", {}).model_copy(update={"output": ""})
        failed = self._dropped().model_copy(update={"ok": False})

        assert answers_kept_apart([empty, failed], None) == ({}, [])

    def test_the_reason_says_what_was_not_read(self) -> None:
        assert str(judge_only_reason(not_searched="ev_0005 (strings)")) == (
            "no: named only by the judge's indicator; no tool answer whose text this run kept "
            "holds it (the text of ev_0005 (strings) was not kept), and no second source "
            "records it"
        )


class TestOneRegistryWriteIsOneWhateverTheLine:
    WRITE = "reg add HKLM\\Software\\Vendor7731 /v Mode7731 /d x /f"

    @staticmethod
    def _report(*marked: tuple[str, bool | None]) -> Any:
        tree = [
            ProcessNode(pid=at + 1, name="x.exe", command_line=line, sample_process_tree=mark)
            for at, (line, mark) in enumerate(marked)
        ]
        return SimpleNamespace(
            dynamic=SimpleNamespace(process_tree=tree, detonation_trees={}, registry_mods=[])
        )

    def _settling(self, *marked: tuple[str, bool | None]) -> int:
        return len(_report_writes(self._report(*marked)).settling)

    def test_the_child_of_a_shell_outside_the_tree_settles_nothing(self) -> None:
        assert self._settling((f"cmd /c {self.WRITE}", False), (self.WRITE, None)) == 0

    def test_a_write_the_sample_makes_too_settles(self) -> None:
        shell = (f"cmd /c {self.WRITE}", False)

        assert self._settling(shell, (self.WRITE, True)) == 1
        assert self._settling((self.WRITE, None)) == 1

    def test_a_cited_entry_is_read_the_same_way(self) -> None:
        def held(mark: bool | None) -> int:
            lines = [RecordedLine(f"cmd /c {self.WRITE}", False), RecordedLine(self.WRITE, mark)]
            return len(_writes_recorded_in(lines, None))

        assert (held(None), held(True)) == (0, 1)

    def test_a_write_the_report_marks_as_the_sample_s_stays_in_a_cited_entry(self) -> None:
        lines = [RecordedLine(f"cmd /c {self.WRITE}", False), RecordedLine(self.WRITE, None)]

        assert len(_writes_recorded_in(lines, self._report((self.WRITE, True)))) == 1
        assert _writes_recorded_in(lines, self._report((self.WRITE, None))) == []
