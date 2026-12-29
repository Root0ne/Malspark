"""A value that stands between strings stored without a gap is held, recorded and published.

Some programs store their strings one behind the other, so the entry an analyst
cites holds a value only inside a longer run; the code passes its length, and
the analyst read its ends there. The checks ask no writer about such a value,
alone or beside another, and offer nobody the run as the value. Each is
recorded as not asked, with the run. The publish rule lets one through where
its ends are all that is missing, and the answer says what is not certain; every
other test of the rule refuses as before, and so does the rule for a text a
pattern cut out of the strings, whose ends nobody read. A recorded field marks
its ends, so a value cut out of one is no joined string: it is asked about and
refused. Where only one end runs on, the value may be a longer one cut short,
whatever tool answered: it is refused, and asked about where a space stands at
the other end, as in a command line. The first string of a literal in code is the
one exception, where that code writes the value's length beside the literal.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from malspark.pipeline.validation import (
    RECORDED_ONLY_CODES,
    EntryTexts,
    asked_in_this_mode,
    feedback_text,
    stated_value_violations,
    wrong_entry_citations,
)
from malspark.reporting.builder import build_consolidated_iocs, full_ioc_list
from malspark.reporting.models import (
    ConfigItem,
    EvidenceIndexRow,
    FileHashes,
    HostIdentifier,
    MalwareReport,
    SampleIdentity,
    StaticAnalysis,
    StringIOC,
    TechnicalAnalysis,
)
from malspark.reporting.renderers import MarkdownRenderer
from malspark.reporting.renderers.analyst import _runs_over_a_string
from malspark.reporting.renderers.stix_renderer import CUT_REASON
from malspark.reporting.stated_host_values import identifier_answers, with_held_in
from malspark.schemas.evidence import LedgerEntry
from tests.linear_cost import assert_scales_grown

NOTE = "EXAMPLE-NOTE-7731.txt"
TASK = "example_nightly"
RUN = f"closed{TASK}NetExampleCall{NOTE}kernel"
RECORDED = "report.value_inside_a_longer_token"


def _entry(entry_id: str, answer: Any, args: dict[str, Any] | None = None) -> LedgerEntry:
    return LedgerEntry(
        id=entry_id,
        agent="static",
        server="static",
        tool="t",
        output=json.dumps(answer),
        args=args or {},
    )


JOINED = _entry("ev_0001", {"strings": [RUN]})
APART = _entry("ev_0002", {"strings": [NOTE, TASK]})


def _texts(*entries: LedgerEntry) -> EntryTexts:
    return EntryTexts.from_ledger(entries or (JOINED,))


def _items(value: str) -> dict[str, Any]:
    return {
        "items": [
            {
                "key": "Note",
                "value": value,
                "how_obtained": "decompiled",
                "evidence_refs": ["ev_0001"],
            }
        ]
    }


def _asked_and_recorded(found: Any) -> tuple[list[Any], list[Any]]:
    asked = asked_in_this_mode(found)
    return asked, [v for v in found if v not in asked]


class TestNobodyIsAsked:
    @pytest.mark.parametrize(
        "payload",
        [
            _items(NOTE),
            {"identifiers": [{"kind": "file name", "value": NOTE, "evidence_refs": ["ev_0001"]}]},
        ],
    )
    def test_a_row_is_recorded_with_the_run(self, payload: dict[str, Any]) -> None:
        asked, (recorded,) = _asked_and_recorded(stated_value_violations(payload, _texts()))

        assert asked == []
        assert (recorded.code, recorded.asked) == (RECORDED, False)
        assert f"only inside a longer run of text: '{RUN}'." in recorded.message

    def test_of_a_cell_only_the_value_held_nowhere_is_asked_about(self) -> None:
        found = stated_value_violations(_items(f"{NOTE}, OtherExampleMarker"), _texts())

        (asked,), (recorded,) = _asked_and_recorded(found)
        assert "'OtherExampleMarker' was not found as a whole value" in asked.message
        assert RUN not in feedback_text([asked])
        assert "longer token" not in feedback_text([asked])
        assert f"'{NOTE}' stands in ev_0001 (t) only inside" in recorded.message

    def test_a_value_held_nowhere_is_asked_about_as_before(self) -> None:
        (asked,), recorded = _asked_and_recorded(
            stated_value_violations(_items("OtherExampleMarker"), _texts())
        )

        assert asked.code == "report.value_not_in_cited_entry"
        assert recorded == []

    def test_a_sentence_whose_value_another_entry_holds_whole(self) -> None:
        found = wrong_entry_citations(
            {"body": f"It writes `{NOTE}` [ev_0001]."}, _texts(JOINED, APART), prose=("body",)
        )

        asked, (recorded,) = _asked_and_recorded(found)
        assert asked == []
        assert (recorded.code, recorded.asked) == (RECORDED, False)
        assert recorded.message == (
            f"'{NOTE}' stands in the answer of ev_0001 (t), which the sentence cites, only "
            f"inside a longer run of text: '{RUN}'; it was found whole in ev_0002 (t)."
        )
        assert recorded.quoted == ()

    def test_a_sentence_whose_value_the_cited_entry_holds_nowhere(self) -> None:
        other = _entry("ev_0001", {"strings": ["unrelated"]})
        (found,) = wrong_entry_citations(
            {"body": f"It writes `{NOTE}` [ev_0001]."}, _texts(other, APART), prose=("body",)
        )

        assert found.code == "report.citation_wrong_entry"
        assert asked_in_this_mode([found]) == [found]

    def test_a_rewrite_holding_one_is_not_refused(self) -> None:
        from malspark.reporting.section_agreement import _asked_of_a_rewrite, _rewrite_violations

        given = (f"It writes `{NOTE}` [ev_0001].", ["ev_0001"], None, _texts(JOINED, APART))

        assert _asked_of_a_rewrite(*given) == []
        assert [v.code for v in _rewrite_violations(*given)] == [RECORDED]


def _report(
    *rows: HostIdentifier, entries: tuple[LedgerEntry, ...] = (JOINED,), verdict: str = "Malware"
) -> MalwareReport:
    report = MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="7" * 64), platform="windows"),
        verdict=verdict,
        overall_confidence=0.9,
        technical_analysis=TechnicalAnalysis(
            host_identifiers=with_held_in(list(rows), _texts(*entries))
        ),
    )
    report.consolidated_iocs = build_consolidated_iocs(report)
    return report


def _row(value: str = TASK, kind: str = "scheduled task", **over: Any) -> HostIdentifier:
    return HostIdentifier(
        **{
            "kind": kind,
            "value": value,
            "use": "creates/writes",
            "evidence_refs": ["ev_0001"],
            **over,
        }
    )


def _answer(report: MalwareReport) -> str:
    ((_, answer),) = identifier_answers(report)
    return str(answer)


INSIDE = "found in ev_0001 only inside a longer run of text, which does not mark where it ends"


class TestThePublishRule:
    def test_it_is_published_and_its_answer_says_what_is_not_certain(self) -> None:
        report = _report(_row(NOTE, "file name"))

        assert _answer(report) == (
            f"yes: stated by the analysis (file name, creates/writes), {INSIDE}"
        )
        (listed,) = [row for row in full_ioc_list(report) if row.value == NOTE]
        assert listed.published == _answer(report)
        assert f"{INSIDE}" in MarkdownRenderer().render(report)

    def test_the_record_names_the_entries_and_never_calls_them_whole(self) -> None:
        report = _report(_row())

        (row,) = report.technical_analysis.host_identifiers  # type: ignore[union-attr]
        assert (row.held_in, row.held_inside) == ([], ["ev_0001"])
        assert "held_inside" not in json.dumps(HostIdentifier.model_json_schema())

    def test_a_value_an_entry_holds_whole_says_so_and_nothing_of_a_run(self) -> None:
        report = _report(_row(evidence_refs=["ev_0001", "ev_0002"]), entries=(JOINED, APART))

        assert "found whole in ev_0002" in _answer(report)
        assert "longer run" not in _answer(report)

    @pytest.mark.parametrize(
        ("row", "verdict", "refusal"),
        [
            (
                _row(use="not shown"),
                "Malware",
                "no: the analysis does not show the sample creating or writing it",
            ),
            (
                _row(),
                "Benign",
                "no: the verdict is Benign, which publishes no malicious indicator",
            ),
            (
                _row("example_night%s"),
                "Malware",
                "no: it holds a format placeholder, so it is a template no log records whole",
            ),
        ],
    )
    def test_every_other_test_of_the_rule_refuses_as_before(
        self, row: HostIdentifier, verdict: str, refusal: str
    ) -> None:
        pool = _entry("ev_0001", {"strings": [RUN, "closedexample_night%sclosed"]})

        assert _answer(_report(row, entries=(pool,), verdict=verdict)) == refusal

    def test_a_short_value_inside_a_run_stays_refused(self) -> None:
        pool = _entry("ev_0001", {"strings": ["poolupdaterxpool"]})

        assert _answer(_report(_row("updaterx"), entries=(pool,))) == (
            "no: a cited entry holds its text only inside a longer run of letters or digits"
        )

    def test_a_run_only_in_the_echo_of_the_entry_s_own_call_is_no_record(self) -> None:
        asked = f"pool{TASK}pool"
        echo = _entry("ev_0001", {"pattern": asked, "matches": []}, {"pattern": asked})

        assert _answer(_report(_row(), entries=(echo,))).startswith("no: ")

    def test_a_text_a_pattern_cut_out_of_the_strings_stays_refused(self) -> None:
        path = "C:\\ExampleRelay\\run"
        report = MalwareReport(
            identity=SampleIdentity(hashes=FileHashes(sha256="7" * 64), platform="windows"),
            verdict="Malware",
            overall_confidence=0.9,
            static=StaticAnalysis(
                interesting_strings=[StringIOC(kind="path", value=path, cut_from=f"{path}ExampleB")]
            ),
        )

        (row,) = [row for row in build_consolidated_iocs(report) if row.value == path]
        assert str(row.published).startswith(f"no: {CUT_REASON}")


NO_RUN = "no: a cited entry holds its text only inside a longer run of letters or digits"
COMMAND = "schtasks /create /tn ExampleNightlyBackup /tr C:\\x\\payloadrunner.exe"
PROCESSES = {"processes": [{"pid": 8, "ppid": 4, "command_line": COMMAND}]}


def _recorded(answer: Any, kind: str = "", entry_id: str = "ev_0001") -> LedgerEntry:
    """An entry of a tool of no known name, which declares ``kind`` or nothing."""
    return _entry(entry_id, answer).model_copy(
        update={
            "tool": "watched",
            "source": "mcp:lab",
            "facts": {"v": 1, "kind": kind} if kind else None,
        }
    )


CUT_OUT_OF_A_FIELD = [
    pytest.param(
        _recorded({"files_created": ["C:\\Users\\x\\report.docx"]}, "sandbox_report_section"),
        "file path",
        "C:\\Users\\x\\report.doc",
        id="file",
    ),
    pytest.param(
        _recorded({"mutexes": ["Global\\ExampleMutexLongName"]}, "sandbox_mutexes"),
        "mutex",
        "Global\\ExampleMutexLong",
        id="mutex",
    ),
    pytest.param(
        _recorded(
            {"registry_keys_written": ["HKCU\\Software\\ExampleCo\\RunnerSettings"]},
            "sandbox_registry",
        ),
        "registry key",
        "HKCU\\Software\\ExampleCo\\Runner",
        id="registry key",
    ),
    pytest.param(_recorded(PROCESSES), "scheduled task", "ExampleNightly", id="task in a command"),
    pytest.param(
        _recorded(PROCESSES), "file path", "C:\\x\\payloadrunner.ex", id="file in a command"
    ),
]


class TestAValueCutOutOfARecordedField:
    @pytest.mark.parametrize(("entry", "kind", "value"), CUT_OUT_OF_A_FIELD)
    def test_it_is_refused(self, entry: LedgerEntry, kind: str, value: str) -> None:
        report = _report(_row(value, kind), entries=(entry,))

        assert _answer(report) == NO_RUN
        assert report.technical_analysis.host_identifiers[0].held_inside is None  # type: ignore[union-attr]

    @pytest.mark.parametrize(("entry", "kind", "value"), CUT_OUT_OF_A_FIELD)
    def test_its_row_is_asked_about(self, entry: LedgerEntry, kind: str, value: str) -> None:
        rows = {"identifiers": [{"kind": kind, "value": value, "evidence_refs": ["ev_0001"]}]}
        (asked,), recorded = _asked_and_recorded(stated_value_violations(rows, _texts(entry)))

        assert recorded == []
        assert asked.code == "report.value_not_in_cited_entry"
        assert "stands in ev_0001 (watched) only inside a longer run of text" in asked.message

    @pytest.mark.parametrize(("entry", "kind", "value"), CUT_OUT_OF_A_FIELD)
    def test_a_sentence_citing_it_is_asked_about(
        self, entry: LedgerEntry, kind: str, value: str
    ) -> None:
        whole = _entry("ev_0002", {"strings": [value]})
        found = wrong_entry_citations(
            {"rows": [{"value": value, "evidence_refs": ["ev_0001"]}]}, _texts(entry, whole)
        )

        assert [(v.code, v.asked) for v in found] == [("report.citation_wrong_entry", True)]

    def test_a_cited_sandbox_item_is_a_recorded_field(self) -> None:
        from malspark.reporting.stated_host_values import place_among_joined_strings

        class _Items:
            def text(self, _item_id: str) -> str:
                return RUN.lower()

        entries = EntryTexts(items=_Items())
        assert place_among_joined_strings(entries, "proc:12", [RUN.lower()], [TASK]) is None
        assert place_among_joined_strings(entries, "ev_0001", [RUN.lower()], [TASK]) is not None

    def test_the_strings_entry_counts_beside_the_sandbox_s(self) -> None:
        watched = _recorded({"mutexes": [RUN]}, "sandbox_mutexes")
        pool = _entry("ev_0002", {"strings": [RUN]})
        cited = ["ev_0001", "ev_0002"]
        report = _report(_row(evidence_refs=cited), entries=(watched, pool))

        assert _answer(report).startswith("yes: ")
        assert INSIDE.replace("ev_0001", "ev_0002") in _answer(report)
        rows = {"identifiers": [{"kind": "task", "value": TASK, "evidence_refs": cited}]}
        asked, (recorded,) = _asked_and_recorded(
            stated_value_violations(rows, _texts(watched, pool))
        )
        assert asked == []
        assert "ev_0002" in recorded.message
        assert "ev_0001" not in recorded.message

    def test_a_pool_beside_a_command_line_in_one_answer_counts(self) -> None:
        line = {"pid": 8, "ppid": 4, "command_line": f"schtasks /tn {TASK}backup"}
        entry = _recorded({"processes": [line], "strings": [RUN]})

        assert _answer(_report(_row(), entries=(entry,))).startswith("yes: ")
        rows = {"identifiers": [{"kind": "task", "value": TASK, "evidence_refs": ["ev_0001"]}]}
        asked, (recorded,) = _asked_and_recorded(stated_value_violations(rows, _texts(entry)))
        assert asked == []
        assert f"'{RUN}'" in recorded.message

    def test_a_list_of_the_commands_run_is_recorded_command_lines(self) -> None:
        entry = _recorded({"executed_commands": [COMMAND]})

        assert _answer(_report(_row("ExampleNightly"), entries=(entry,))) == NO_RUN


def _told(answer: Any, entry_id: str = "ev_0001") -> LedgerEntry:
    """As :func:`_recorded` of no declared kind, its answer the text itself where it is one."""
    entry = _recorded(answer, entry_id=entry_id)
    return entry.model_copy(update={"output": answer}) if isinstance(answer, str) else entry


PROCESS_TEXT = json.dumps(PROCESSES, indent=1)
# The same command line as tools of other shapes record it.
IN_A_COMMAND_LINE = [
    pytest.param(PROCESS_TEXT[:-12], id="a document cut at its end"),
    pytest.param(PROCESS_TEXT[20:], id="a page from its middle"),
    pytest.param("Processes\n" + PROCESS_TEXT, id="a heading before the document"),
    pytest.param("\n".join([json.dumps(PROCESSES)] * 2), id="one document a line"),
    pytest.param({"result": json.dumps(PROCESSES)}, id="a document in a string"),
    pytest.param({"content": [{"type": "text", "text": PROCESS_TEXT}]}, id="a text block"),
    pytest.param({"rows": [{"pid": 8, "ppid": 4, "cmdline": COMMAND}]}, id="cmdline"),
    pytest.param({"rows": [{"pid": 8, "commandLine": COMMAND}]}, id="commandLine"),
    pytest.param({"rows": [{"ProcessId": 8, "CommandLine": COMMAND}]}, id="CommandLine"),
    pytest.param({"rows": [{"pid": 8, "command_line": COMMAND}]}, id="a row without a parent"),
    pytest.param({"commands": [COMMAND]}, id="a list of commands"),
    pytest.param(f"Command line: {COMMAND}", id="plain text"),
    pytest.param({"signatures": [{"description": f"Runs {COMMAND}"}]}, id="a description"),
]
# A value cut short out of another field of a tool that declares nothing.
IN_ANOTHER_FIELD = [
    pytest.param({"files_created": [PATH := "C:\\x\\y\\report.docx"]}, PATH[:-1], id="file"),
    pytest.param({"files_created": [PATH]}, "\\x\\y\\report.doc", id="end of a path"),
    pytest.param(
        {"mutexes": ["Global\\ExampleMutexLongName"]}, "Global\\ExampleMutexLong", id="mutex"
    ),
    pytest.param(
        json.dumps({"text": json.dumps({"mutexes": ["ExampleMutexLongName"]})}),
        "ExampleMutexLong",
        id="mutex in a document in a string",
    ),
    pytest.param(
        {"registry_keys_written": ["HKCU\\Software\\ExampleCo\\RunnerSettings"]},
        "HKCU\\Software\\ExampleCo\\Runner",
        id="registry key",
    ),
    pytest.param({"rows": [{"image": "examplerunner64.exe"}]}, "examplerunner64.ex", id="image"),
    pytest.param(
        {"urls": ["http://example.org/updatepayload.binary"]},
        "updatepayload.bin",
        id="file of a URL",
    ),
    pytest.param({"strings": ["examplelogfile.txt"]}, "examplelogfile.tx", id="a whole string"),
    pytest.param(
        {"argv": ["schtasks", "/tn", "ExampleNightlyBackup"]}, "ExampleNightly", id="argv"
    ),
]

# The value cut short behind what a text writes a break, a blank, a quote or a colour with.
CUT = "ExampleNightlyBackup"
BEHIND_A_MARK = [
    pytest.param({"result": f"Tasks:\n{CUT}\nend"}, id="a line break behind a colon"),
    pytest.param({"result": f"Tasks:\r\n{CUT}"}, id="a line break of two characters"),
    pytest.param({"result": f"Tasks\n{CUT}\nend"}, id="a line break behind a word"),
    pytest.param({"result": f"Tasks:\t{CUT}"}, id="a tab"),
    pytest.param({"result": f"Tasks:\u00a0{CUT}"}, id="a blank written by its number"),
    pytest.param({"result": json.dumps({"tasks": f"a\n{CUT}"})}, id="a document in a string"),
    pytest.param(f"schtasks%20/tn%20{CUT}", id="a blank of a URL"),
    pytest.param(f"name%3D{CUT}", id="a sign of a URL"),
    pytest.param(f"\x1b[1;32m{CUT}\x1b[0m", id="a colour"),
    pytest.param({"result": f"\x1b[32m{CUT}\x1b[0m"}, id="a colour in a document"),
    pytest.param(f"\\e[38;2;255;255;255m{CUT}", id="a colour written as a script does"),
    pytest.param(f"[32m{CUT}[0m", id="a colour without its escape"),
    pytest.param({"result": f"[32m{CUT}[0m"}, id="one in a document"),
    pytest.param(f"\x1b[38:5:1m{CUT}", id="a colour of parts joined by colons"),
    pytest.param(f"\\x9b32m{CUT}", id="a colour behind an escape of one character"),
    pytest.param(f"\x1b(B{CUT}", id="a character set"),
    pytest.param(f"tasks:#012{CUT}", id="a line break of a system log"),
    pytest.param(f"tasks:#011{CUT}", id="a tab of a system log"),
    pytest.param(f"schtasks%2520{CUT}", id="a blank of a URL written twice"),
    pytest.param(f"tasks^J{CUT}", id="a line break written with a caret"),
    pytest.param(f"name=3D{CUT}", id="a sign of a mail"),
    pytest.param(f"tasks=AD{CUT}", id="a character of a mail"),
    pytest.param(f"tasks\\xfd{CUT}", id="a character by its number"),
    pytest.param(f"tasks\\ufeff{CUT}", id="one of four digits"),
    pytest.param(f"tasks_x000D_{CUT}", id="a line break of a table"),
    pytest.param({"result": f"0{CUT}"}, id="a length"),
]


class TestAValueThatRunsOnAtOneEndAlone:
    @pytest.mark.parametrize("answer", BEHIND_A_MARK)
    def test_cut_short_behind_a_mark_it_is_refused_and_asked_about(self, answer: Any) -> None:
        entry = _told(answer)

        assert _answer(_report(_row("ExampleNightly"), entries=(entry,))) == NO_RUN
        rows = {"identifiers": [{"kind": "task", "value": "ExampleNightly"}]}
        rows["identifiers"][0]["evidence_refs"] = ["ev_0001"]  # type: ignore[assignment]
        (asked,), recorded = _asked_and_recorded(stated_value_violations(rows, _texts(entry)))
        assert recorded == []
        assert asked.code == "report.value_not_in_cited_entry"

    @pytest.mark.parametrize("before", ["done\n", "100%", "a b", "x1b[0", "caf\u00e9"])
    def test_a_string_between_two_others_is_published_whatever_ends_the_first(
        self, before: str
    ) -> None:
        entry = _entry("ev_0001", {"strings": [f"{before}closed{TASK}NetExample"]})

        assert _answer(_report(_row(), entries=(entry,))).startswith("yes: ")

    @pytest.mark.parametrize("answer", IN_A_COMMAND_LINE)
    def test_cut_out_of_a_command_line_it_is_refused_and_asked_about(self, answer: Any) -> None:
        entry = _told(answer)

        assert _answer(_report(_row("ExampleNightly"), entries=(entry,))) == NO_RUN
        rows = {"identifiers": [{"kind": "task", "value": "ExampleNightly"}]}
        rows["identifiers"][0]["evidence_refs"] = ["ev_0001"]  # type: ignore[assignment]
        (asked,), recorded = _asked_and_recorded(stated_value_violations(rows, _texts(entry)))
        assert recorded == []
        assert asked.code == "report.value_not_in_cited_entry"

    @pytest.mark.parametrize(("answer", "value"), IN_ANOTHER_FIELD)
    def test_cut_out_of_another_field_it_is_refused(self, answer: Any, value: str) -> None:
        report = _report(_row(value), entries=(_told(answer),))

        assert not _answer(report).startswith("yes")
        assert report.technical_analysis.host_identifiers[0].held_inside is None  # type: ignore[union-attr]

    @pytest.mark.parametrize("run", [f"{TASK}NetExample", f"Example[+]{TASK}Net", f"Example{TASK}"])
    def test_the_first_or_the_last_of_a_run_is_recorded_and_refused(self, run: str) -> None:
        entry = _entry("ev_0001", {"strings": [run]})

        assert _answer(_report(_row(), entries=(entry,))) == NO_RUN
        rows = {"identifiers": [{"kind": "task", "value": TASK, "evidence_refs": ["ev_0001"]}]}
        asked, (recorded,) = _asked_and_recorded(stated_value_violations(rows, _texts(entry)))
        assert asked == []
        assert "only inside a longer run of text" in recorded.message


# What a program that joins its strings writes: where the first one begins, and its length.
CODE = 'void f(void) {{\n  local_18 =\n      "{literal}";\n  g(local_18, 0xf);\n}}'
TEMPLATE = 'h("{\\"id\\": \\"x\\"}");'
# What the literal of a program that joins its strings holds beside one of them: more than any one
# name is long.
OTHERS = "NetExampleCallBufferFreeExampleWaitForObjectExampleReadFile" * 5


def _document(code: str) -> str:
    return json.dumps({"name": "f", "code": code})


# The notations a tool gives a function's code in.
CODE_WRITTEN = [
    pytest.param(str, id="plain"),
    pytest.param(lambda code: f"Function f\n{code}", id="plain behind a heading"),
    pytest.param(lambda code: code[code.index("\n") :], id="a page of the plain code"),
    pytest.param(_document, id="a document"),
    pytest.param(lambda code: f"Function f\n{_document(code)}", id="a document behind a heading"),
    pytest.param(lambda code: _document(code)[4:], id="a page of a document"),
    pytest.param(lambda code: json.dumps({"result": _document(code)}), id="one in a string"),
    pytest.param(
        lambda code: json.dumps({"content": [{"type": "text", "text": _document(code)}]}),
        id="one in a text block",
    ),
    pytest.param(lambda code: _document(f"{TEMPLATE}\n{code}"), id="beside a template"),
    pytest.param(lambda code: f"{TEMPLATE}\n{code}", id="beside one in plain code"),
    pytest.param(lambda code: code.replace(";", ""), id="a notation without semicolons"),
]


class TestALiteralOfCode:
    """The quote of a literal marks where its first string begins, and the length beside it where
    that string ends."""

    @pytest.mark.parametrize("tool", ["decompile_function", "lab_decompiler"])
    @pytest.mark.parametrize("written", CODE_WRITTEN)
    def test_its_first_string_is_published_by_its_length(self, written: Any, tool: str) -> None:
        answer = written(CODE.format(literal=f"{TASK}{OTHERS}"))
        entry = _told(answer).model_copy(update={"tool": tool})

        assert _answer(_report(_row(), entries=(entry,))).startswith("yes: ")

    @pytest.mark.parametrize(
        ("code", "value"),
        [
            (f'local_20 = 0xf;\n  local_18 = \n    "{TASK}{OTHERS}: x";', TASK),
            (f'open("{TASK}{OTHERS}", 15);', TASK),
            (f'open(0xF, "{TASK}{OTHERS}");', TASK),
            (f'p = "{TASK}{OTHERS}";\n  n = 0xf;', TASK),
            (f'p = "C:\\\\Example\\\\Nightly{OTHERS}";\n  n = 0x12;', "C:\\Example\\Nightly"),
            (f'g(\n    a,\n    "{TASK}{OTHERS}",\n    0xf,\n    b);', TASK),
            (f'p = "{TASK}{OTHERS}"\nn = 15\nq = 1\n', TASK),
            (f'n = 15\np = "{TASK}{OTHERS}"\nq = 1\n', TASK),
            # The least a literal of several strings is long.
            (f'p = "{TASK}{OTHERS[: 261 - len(TASK)]}";\n  n = 0xf;', TASK),
        ],
    )
    def test_the_length_stands_in_its_statement_or_the_next(self, code: str, value: str) -> None:
        kind = "file path" if "\\" in value else "scheduled task"
        entry = _told(code).model_copy(update={"tool": "decompile_function"})

        assert _answer(_report(_row(value, kind), entries=(entry,))).startswith("yes: ")

    @pytest.mark.parametrize(
        "code",
        [
            pytest.param(CODE.format(literal=f"{OTHERS}{TASK}"), id="the last string"),
            pytest.param(f'p = "{TASK}{OTHERS}";', id="no length"),
            pytest.param(f'p = "{TASK}{OTHERS}";\n  n = 0x1e;', id="another length"),
            pytest.param(f'p = "{TASK}{OTHERS}";\n  n = a + 15b;', id="no number alone"),
            pytest.param(f'p = "{TASK}{OTHERS}";\n  q = 1;\n  n = 0xf;', id="two statements on"),
            pytest.param(f'n = 0xf;\n  q = 1;\n  p = "{TASK}{OTHERS}";', id="two before"),
            pytest.param(f'p = "{TASK}{OTHERS}", "x", 0xf;', id="behind another literal"),
            pytest.param(f'f(0xf, "x", "{TASK}{OTHERS}");', id="before another literal"),
            pytest.param(f'p = "{TASK}{OTHERS}";{" " * 80}n = 0xf;', id="far away"),
            pytest.param(f'p = "{TASK}{OTHERS}"\nq = 1\nsleep(15)\n', id="two lines on"),
            pytest.param(f'retry(15)\na = 1\nb = 2\np = "{TASK}{OTHERS}"\n', id="lines before"),
            pytest.param(f'say("x \\"{TASK}{OTHERS}\\"", 0xf);', id="quoted in a literal"),
            pytest.param(f'say("{TASK}er has not started. {OTHERS}", 0xf);', id="a text of words"),
            pytest.param(f'say("{TASK}er\\nhas not started.{OTHERS}", 0xf);', id="lines of words"),
            pytest.param(
                f'p = "{TASK}{OTHERS[: 260 - len(TASK)]}";\n  n = 0xf;', id="as long as a name"
            ),
        ],
    )
    def test_one_whose_length_is_not_beside_it_is_refused(self, code: str) -> None:
        for answer in (code, _document(code)):
            entry = _told(answer).model_copy(update={"tool": "decompile_function"})

            assert _answer(_report(_row(), entries=(entry,))) == NO_RUN

    @pytest.mark.parametrize(
        "code",
        [
            'MessageBoxA(0, "ExampleMutexLongName", 0, 0x10);',
            'OpenMutexA(0x10, 0, "ExampleMutexLongName");',
            'snprintf(buf, 0x10, "ExampleMutexLongName");',
            'strncmp(p, "ExampleMutexLongName", 16);',
            'create("ExampleMutexLongName"); Sleep(16);',
            'i = 16; create("ExampleMutexLongName");',
            'local_18 = 0x10; h = CreateMutexA(0, 0, "ExampleMutexLongName");',
            't[3] = "ExampleMutexLongName"; t[4] = 16;',
            'create("ExampleMutexLongName"); n = 16; q = "ExampleMutexOne";',
            '["ExampleMutexLongName", 16, 3]',
            '"ExampleMutexLongName",16,0x40',
            'p = "ExampleMutexLongName"\nq = 1\nsleep(16)',
            'MessageBoxA(0, "ExampleMutexLongForTheNightlyBackupRunnerOfExampleCo", 0, 0x10);',
            f'MessageBoxA(0, "ExampleMutexLongName could not be made. {OTHERS}", 0, 0x10);',
        ],
    )
    def test_a_number_beside_one_name_is_no_length_of_a_part_of_it(self, code: str) -> None:
        for answer in (code, _document(code)):
            entry = _told(answer).model_copy(update={"tool": "decompile_function"})

            for kind in ("mutex", "scheduled task"):
                report = _report(_row("ExampleMutexLong", kind), entries=(entry,))
                assert _answer(report) == NO_RUN

    @pytest.mark.parametrize(
        ("literal", "value", "whole", "kind"),
        [
            ("C:\\\\Example\\\\Nightly\\\\Backup", "C:\\Example\\Nightly\\Bac", 25, "folder"),
            (
                "HKCU\\\\Software\\\\ExampleCo\\\\Runners",
                "HKCU\\Software\\ExampleCo\\Runn",
                31,
                "registry key",
            ),
            ("Global\\\\ExampleMutexLongName", "Global\\ExampleMutexLongNam", 27, "mutex"),
        ],
    )
    def test_the_length_of_the_whole_is_not_that_of_a_part(
        self, literal: str, value: str, whole: int, kind: str
    ) -> None:
        assert len(literal.replace("\\\\", "\\")) == whole
        for code in (f'f("{literal}", {whole});', f'f("{literal}{OTHERS}", {whole});'):
            entry = _told(code).model_copy(update={"tool": "decompile_function"})

            assert _answer(_report(_row(value, kind), entries=(entry,))) == NO_RUN

    @pytest.mark.parametrize(
        ("answer", "value", "kind"),
        [
            *(
                pytest.param(
                    {"names": sign.join([CUT, "OtherFunctionName", "ThirdFunctionName", "Fourth"])},
                    "ExampleNightly",
                    "scheduled task",
                    id=f"names joined by {sign!r}",
                )
                for sign in ("\n", ",", ";", "|")
            ),
            pytest.param(
                f'k("HKCU\\\\Software\\\\ExampleCo\\\\Runner{OTHERS}\\\\Channels\\\\Partners");',
                "HKCU\\Software\\ExampleCo\\Runner",
                "registry key",
                id="a key",
            ),
            pytest.param(
                f'f("C:\\\\ProgramData\\\\Example{OTHERS}\\\\Updates\\\\run.exe");',
                "C:\\ProgramData\\Example",
                "folder",
                id="a folder",
            ),
            pytest.param(
                f'f("C:\\\\ProgramData\\\\{OTHERS}\\\\please{NOTE}");',
                NOTE,
                "file name",
                id="a file",
            ),
            pytest.param(
                {"mutex": "ExampleMutexLongName_{a1b2c3d4-0000-0000-0000-abcdefabcdef}_abcdefgh"},
                "ExampleMutexLong",
                "mutex",
                id="a mutex",
            ),
            pytest.param(
                f'f("{CUT}@@YAXPEAUExampleContext@@KPEB_WAEAUExampleOther@@@Z");',
                "ExampleNightly",
                "scheduled task",
                id="a decorated name",
            ),
        ],
    )
    def test_a_longer_value_cut_short_in_code_is_refused(
        self, answer: Any, value: str, kind: str
    ) -> None:
        entry = _told(answer).model_copy(update={"tool": "decompile_function"})

        assert _answer(_report(_row(value, kind), entries=(entry,))) == NO_RUN

    @pytest.mark.parametrize(
        "code",
        [
            CODE.format(literal=f'cmd /c \\"{TASK}backup.exe\\"'),
            CODE.format(literal=f"schtasks /tn {TASK}backup"),
        ],
    )
    def test_a_value_cut_out_of_a_literal_s_middle_is_refused(self, code: str) -> None:
        for answer in (code, json.dumps({"code": code})):
            entry = _told(answer).model_copy(update={"tool": "decompile_function"})
            assert _answer(_report(_row(), entries=(entry,))) == NO_RUN

    @pytest.mark.parametrize(
        "written",
        [
            pytest.param(str, id="whole"),
            pytest.param(lambda document: document[3:], id="a page from its middle"),
            pytest.param(lambda document: document[1:], id="cut at its start"),
            pytest.param(lambda document: f"Listing\n{document}", id="behind a heading"),
            pytest.param(lambda document: json.dumps({"result": document}), id="in a string"),
            pytest.param(lambda document: f"{document}\n{document}", id="one a line"),
            pytest.param(
                lambda document: json.dumps(json.loads(document), indent=2), id="indented"
            ),
        ],
    )
    def test_a_field_of_a_listing_s_document_is_no_literal(self, written: Any) -> None:
        document = json.dumps({"name": f"{TASK}backup", "code": CODE.format(literal="x")})
        entry = _told(written(document)).model_copy(update={"tool": "decompile_function"})

        assert _answer(_report(_row(), entries=(entry,))) == NO_RUN

    @pytest.mark.parametrize(
        "beside",
        [
            pytest.param(json.dumps(["first", f"{TASK}backup", "last"])[4:], id="a list's page"),
            pytest.param(f'g(x);\n"{TASK}backup", "last"]', id="one behind a statement"),
            pytest.param(json.dumps({"r": json.dumps([f"{TASK}backup"])}), id="a list in a string"),
            pytest.param(f'name: "{TASK}backup"', id="a field without a document"),
            pytest.param(f'task="{TASK}backup"', id="an assignment"),
            pytest.param(f'<fn name="{TASK}backup">', id="an attribute"),
            pytest.param(f'1,"{TASK}backup",0x10', id="a row of a table"),
            pytest.param(f'loaded "{TASK}backup" in 3 ms', id="a line of a log"),
            pytest.param(f'"name": "{TASK}backup"', id="a member without its brace"),
            pytest.param(f'char *x = "{TASK}backup";', id="a literal of one string"),
        ],
    )
    def test_a_name_cut_short_behind_a_quote_is_refused(self, beside: str) -> None:
        for answer in (beside, f"{beside}\n{CODE.format(literal='x')}"):
            entry = _told(answer).model_copy(update={"tool": "decompile_function"})

            assert _answer(_report(_row(), entries=(entry,))) == NO_RUN


CLAUSE = "found only inside a longer run of text, which does not mark where it ends"


def _analyst(report: MalwareReport) -> str:
    return MarkdownRenderer(layout="analyst").render(report)


def _rows_with(markdown: str, value: str) -> list[str]:
    return [line for line in markdown.splitlines() if line.startswith("|") and value in line]


class TestTheReportSaysIt:
    def test_the_role_cell_of_a_published_row(self) -> None:
        from malspark.reporting.renderers import HtmlRenderer

        report = _report(_row(NOTE, "file name"))

        (row,) = _rows_with(_analyst(report), NOTE)
        assert f"stated by the analysis; {CLAUSE}" in row
        assert CLAUSE in HtmlRenderer(layout="analyst").render(report)

    def test_a_row_held_whole_says_nothing_of_a_run(self) -> None:
        report = _report(_row(NOTE, "file name", evidence_refs=["ev_0002"]), entries=(APART,))

        (row,) = _rows_with(_analyst(report), NOTE)
        assert "longer run" not in row

    def test_a_drafted_rule_s_description(self) -> None:
        from malspark.reporting.detection_signatures import build_detection_rules

        def _descriptions(report: MalwareReport) -> str:
            report.attribution.family = "ExampleFamily"
            rules = [r for r in build_detection_rules(report) if r.kind == "sigma"]
            assert rules
            return " ".join(" ".join(rule.body.split()) for rule in rules)

        said = (
            "Selected values found only inside a longer run of text, which does not mark where "
            f"they end: {TASK}"
        )
        assert said in _descriptions(_report(_row()))
        whole = _report(_row(evidence_refs=["ev_0002"]), entries=(APART,))
        assert "longer run" not in _descriptions(whole)


class TestTwoRowsOfOneValue:
    @pytest.mark.parametrize("cited", [("ev_0001", "ev_0002"), ("ev_0002", "ev_0001")])
    def test_the_whole_one_answers_whatever_the_order(self, cited: tuple[str, str]) -> None:
        rows = [_row(NOTE, "file name", evidence_refs=[ref]) for ref in cited]
        report = _report(*rows, entries=(JOINED, APART))
        report.evidence_index = [_indexed("ev_0001"), _indexed("ev_0002")]

        (listed,) = [r for r in build_consolidated_iocs(report) if r.value == NOTE]
        assert "found whole in ev_0002" in str(listed.published)
        assert "longer run" not in str(listed.published)
        assert listed.evidence_ids == ["ev_0001", "ev_0002"]


def _indexed(entry_id: str) -> EvidenceIndexRow:
    return EvidenceIndexRow(id=entry_id, tool="t", ok=True)


def _finding(**over: str) -> dict[str, str]:
    return {"agent": "composer", "code": RECORDED, "message": "stands inside", **over}


class TestNobodyLeftItUnresolved:
    ROWS = [
        _finding(asked="false", count="2"),
        {"agent": "static", "code": "attck.absence_claim", "message": "left standing"},
    ]
    SUMMARY = {"validation": {"retries": 1, "unresolved": ROWS}}

    def test_the_bundle_lists_it_after_the_count(self) -> None:
        report = _report()
        report.run_summary = {"validation": {"retries": 1, "unresolved": self.ROWS}}
        said = MarkdownRenderer().render(report).split("**Validation:**", 1)[1]

        assert "1 finding(s) left unresolved; recorded, not asked: 2." in said
        assert (
            f"`{RECORDED}` (composer) (recorded, not asked) (left 2 times): stands inside" in said
        )
        assert said.index("left standing") < said.index("stands inside")

    def test_one_a_run_did_ask_about_is_left_unresolved(self) -> None:
        report = _report()
        report.run_summary = {"validation": {"retries": 1, "unresolved": [_finding()]}}
        said = MarkdownRenderer().render(report)

        assert "1 finding(s) left unresolved." in said
        assert "recorded, not asked" not in said

    def test_the_run_summary_s_text_and_its_log_line(self) -> None:
        from malspark.analysis.run_summary import RunSummaryBuilder, summary_counts_line

        built = RunSummaryBuilder(start_time=0.0).set_validation(
            {"retries": 1, "by_code": {}, "unresolved": self.ROWS}
        )
        text = built.build().to_markdown()

        assert "| Unresolved findings | 1 |\n| Recorded, not asked | 2 |" in text
        wrong, recorded = text.split("**Still wrong after the retry:**")[1].split(
            "**Recorded, not asked:**"
        )
        assert "left standing" in wrong
        assert "stands inside" not in wrong
        assert "stands inside" in recorded
        assert summary_counts_line(self.SUMMARY).endswith("unresolved=1, recorded not asked=2")

    def test_the_command_line(self, capsys: pytest.CaptureFixture[str]) -> None:
        from malspark.cli import _print_run_summary_inline

        _print_run_summary_inline(self.SUMMARY)
        said = capsys.readouterr().out

        assert "| 1 unresolved | recorded, not asked: 2" in said
        assert "stands inside" not in said

    def test_the_console_holds_the_same_codes(self) -> None:
        rows = Path(__file__).resolve().parents[3] / "apps/web/src/lib/validationRows.ts"
        text = rows.read_text(encoding="utf-8")
        opened = text.index("const RECORDED_ONLY")
        body = text[text.index("[", opened) : text.index("]", opened)]

        assert set(re.findall(r'"([^"]+)"', body)) == RECORDED_ONLY_CODES


class TestARowThatIsItselfSeveralStrings:
    @pytest.mark.parametrize(
        ("label", "value", "others"),
        [
            ("Service name (ExampleSvc)", "createExampleSvcBypass", []),
            ("Service name (ExampleSvc)", "ExampleSvcHostControl", []),
            ("Autostart", "HKCU\\RunExampleHKLM\\RunOther", ["HKCU\\RunExample", "HKLM\\RunOther"]),
            ("Names", "alphaExampleSvc", ["ExampleSvc"]),
        ],
    )
    def test_its_value_runs_over_a_string_it_names(
        self, label: str, value: str, others: list[str]
    ) -> None:
        assert _runs_over_a_string(label, value, [value, *others])

    @pytest.mark.parametrize(
        ("label", "value", "others"),
        [
            ("Service name (ExampleSvc)", "ExampleSvc", []),
            ("Cipher (AES)", "AES256", []),
            ("Autostart", "HKCU\\Example\\RunOnce", ["HKCU\\Example\\Run"]),
            ("Address", "https://example.org/a", ["http"]),
            ("Names", "alphaone, betatwo", ["alphaone", "betatwo"]),
            ("Name", "myabc", ["abc"]),
            ("Command", "vssadmin delete shadows /all /quiet", ["admin"]),
            ("Command", "net stop MSSQLSERVER", ["SERVER"]),
            ("Command", "powershell -enc AAAA", ["shell"]),
            ("File name", "notcmd.exe", ["cmd.exe"]),
            ("Cipher (ChaCha)", "ChaCha20", []),
            ("Key size (bits)", "256bits", []),
            ("User agent (Mozilla)", "Mozilla5.0", []),
            ("File path", "C:\\Example\\runner.exe", [".exe", "\\runner.exe"]),
            ("Exclusion command (path)", "Example -ExclusionPath", []),
            ("Options", "-example, -noexample", ["Example"]),
            ("Name", "example", [""]),
        ],
    )
    def test_any_other_row_is_printed(self, label: str, value: str, others: list[str]) -> None:
        assert not _runs_over_a_string(label, value, [value, *others])

    def test_the_report_counts_it_and_the_bundle_prints_it(self) -> None:
        joined = "createExampleSvcBypass"
        pool = _entry("ev_0001", {"strings": [joined, "ExampleKind"]})
        report = _report(_row(joined, "service (ExampleSvc)"), entries=(pool,))
        assert report.technical_analysis is not None
        report.technical_analysis.configuration = [
            ConfigItem(
                key=key, value=value, how_obtained="static-string", evidence_refs=["ev_0001"]
            )
            for key, value in (("Service name (ExampleSvc)", joined), ("Kind", "ExampleKind"))
        ]
        printed = _analyst(report)

        assert joined not in printed
        assert "ExampleKind" in printed
        for what in ("configuration row", "host identifier row"):
            assert (
                f"1 further {what} is not printed here: its value runs on past the string its "
                "label or another row names, into the text beside it in the file; the bundle "
                "lists it."
            ) in printed
        assert joined in MarkdownRenderer().render(report)

    def test_reading_a_long_value_is_linear(self) -> None:
        assert_scales_grown(
            lambda size: ("Name (zzzz)", "abcd" * size, ["bcda", "abca"]),
            2_000,
            lambda given: _runs_over_a_string(*given),
        )
