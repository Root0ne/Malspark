"""What the program's own code does by a whole command is told where it is asked and written.

The pack says which tasks, services and registry values the code's commands create, whether a
command names a host, and which names and values no run's command line holds. The judge
is shown the command beside the technique a claim cites the function for; the agreement
question has it as a fact beside the passage that writes the name or the value; the
indicator table says that a creation is on a host the command names. A registry value of a
user of the guest is written by no account number.

Every value is synthetic.
"""

from __future__ import annotations

import base64
import json
import re
from typing import Any

import pytest

from malspark.agents.judge_agent import (
    _with_own_commands,
    question_evidence,
    technique_question_text,
)
from malspark.extractors.act_rows import ActRows
from malspark.extractors.capability_matrix import TechniqueQuestion
from malspark.pipeline.triage_pack import render_pack
from malspark.pipeline.validation import EntryTexts
from malspark.reporting.builder import build_consolidated_iocs
from malspark.reporting.models import (
    FileHashes,
    FlowStep,
    HostIdentifier,
    MalwareReport,
    SampleIdentity,
    TechnicalAnalysis,
    TechnicalSubsection,
)
from malspark.reporting.own_command_words import command_facts, pack_line
from malspark.reporting.own_commands import CodeCommand, own_commands
from malspark.reporting.renderers.markdown import MarkdownRenderer
from malspark.reporting.section_agreement import passages_of
from malspark.reporting.stated_host_values import identifier_values, with_held_in
from malspark.schemas.evidence import LedgerEntry
from tests.linear_cost import assert_scales

OWN = 0x401000
SERVICE, TASK, HERE = "ExampleRelaySvc7731", "ExampleSpread7731", "ExampleNightly7731"
STORE = "C:\\Store7731"
REMOTE = {"made_from": ["\\\\", None]}
SCRIPT = {
    "made_from": [f"powershell -Command \"Add-Allowed -AllowedFolder '{STORE}'; Add-X '", None]
}
MAKES_SERVICE = [REMOTE, "create", SERVICE, {"made_from": ['binPath="', None, '"']}]
MAKES_TASK = ["/Create", "/S", None, "/TN", TASK, "/TR", SCRIPT, "/SC", "ONCE"]
MAKES_HERE = ["/Create", "/TN", HERE, "/TR", None, "/SC", "ONCE"]
LISTS = (("sc", MAKES_SERVICE), ("schtasks", MAKES_TASK), ("schtasks", MAKES_HERE))


def _index(*lists: tuple[str, list[Any]]) -> LedgerEntry:
    rows = [
        {
            "at": hex(OWN + 0x10 * n),
            "callee": "0x40a000",
            "before": [program],
            "entries": len(items),
            "items": items,
        }
        for n, (program, items) in enumerate(lists, 1)
    ]
    cells = [{"text": t, "at": hex(0x500000 + n * 64)} for n, t in enumerate((SERVICE, HERE))]
    data = {
        "image_base": "0x400000",
        "rows": [
            {
                "function": hex(OWN),
                "name": "example.spread",
                "direct": 1,
                "plain_strings": cells,
                "text_lists": rows,
            }
        ],
        "own_functions": {hex(OWN): 512},
        "named_by": "the file's own function table",
    }
    return _entry("ev_0007", "code_index", data, "function_index")


def _run(*lines: str, total: int | None = None, **more: Any) -> LedgerEntry:
    rows = [{"pid": n, "ppid": 1, "command_line": line} for n, line in enumerate(lines, 10)]
    data = {"processes": rows, "total": len(rows) if total is None else total, **more}
    return _entry("ev_0008", "watched", data, "")


def _entry(ref: str, tool: str, data: dict[str, Any], kind: str) -> LedgerEntry:
    return LedgerEntry.model_validate(
        {
            "id": ref,
            "agent": "pipeline",
            "stage": "triage_pack",
            "tool": tool,
            "ok": True,
            "structured": data,
            "output": json.dumps(data),
            **({"facts": {"v": 1, "kind": kind, "reader": "function_table"}} if kind else {}),
        }
    )


def _report(body: str = "", step: str = "", *rows: HostIdentifier) -> MalwareReport:
    report = MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="7" * 64), platform="windows"),
        verdict="Malware",
        overall_confidence=0.9,
        malware_category="loader",
    )
    report.technical_analysis = TechnicalAnalysis(
        persistence_detail=TechnicalSubsection(title="Persistence", body=body) if body else None,
        execution_flow=[FlowStep(order=1, action=step)] if step else [],
        host_identifiers=list(rows),
    )
    return report


class TestTheHostACommandNames:
    @pytest.mark.parametrize(
        ("program", "words", "named"),
        [
            ("sc", ("\\\\\0", "create", SERVICE), True),
            ("sc", ("\\\\EXAMPLE-7731", "create", SERVICE), True),
            ("sc", ("\\\\localhost", "create", SERVICE), False),
            ("sc", ("create", SERVICE, "binPath= \\\\EXAMPLE-7731\\a\\x.exe"), False),
            ("schtasks", ("/Create", "/S", "\0", "/TN", TASK), True),
            ("schtasks", ("/Create", "/S", "/TN", TASK), False),
            ("schtasks", ("/Create", "/TN", TASK, "/SC", "ONCE"), False),
            ("reg", ("add", "\\\\EXAMPLE-7731\\HKLM\\Software\\X"), True),
            ("reg", ("add", "HKLM\\Software\\X"), False),
            ("del", ("/s", "C:\\Example"), False),
            ("wmic", ("/node:\0", "process", "call", "create", "x"), True),
            ("wmic", ("/node:localhost", "process", "call", "create", "x"), False),
            ("powershell", ("Invoke-Command", "-ComputerName", "%s", "-File", "x"), True),
            ("powershell", ("Invoke-Command", "-ComputerName:EXAMPLE-7731"), True),
            ("sc", ("\0", "create", SERVICE), True),
            ("sc", ("create", SERVICE, "binPath= x -ComputerName EXAMPLE-7731"), False),
            ("schtasks", ("/Create", "/TN", TASK, "/TR", "wmic /node:EXAMPLE-7731 x"), False),
            ("powershell", ("Restart-Computer", "-ComputerName", "\0"), True),
        ],
    )
    def test_it_is_read_from_what_names_a_host(
        self, program: str, words: tuple[str, ...], named: bool
    ) -> None:
        assert CodeCommand(program, words, OWN).on_named_host is named

    def test_a_name_also_created_here_is_not_said_to_be_on_a_named_host(self) -> None:
        both = own_commands([_index(("sc", MAKES_SERVICE), ("sc", MAKES_SERVICE[1:]))])
        assert both.services == {SERVICE.lower()}
        assert both.on_named_host == frozenset()
        one = own_commands([_index(*LISTS)])
        assert one.on_named_host == {("service", SERVICE.lower()), ("task", TASK.lower())}


class TestThePackSaysIt:
    def test_what_is_created_for_which_host_and_what_no_run_holds(self) -> None:
        line = pack_line([_index(*LISTS), _run("sample.exe", f"schtasks /create /tn {HERE}")])
        assert line.startswith("[ev_0007] ")
        assert f"service {SERVICE} (0x401010)" in line and f"task {TASK} (0x401020)" in line
        assert "on a host the command names" in line and HERE not in line
        assert "(ev_0008) names any of them." in line
        assert f"`-AllowedFolder {STORE}`" in line

    def test_it_stands_in_the_rendered_pack(self) -> None:
        pack = [_index(*LISTS), _run("sample.exe")]
        assert render_pack(pack, 4000).split("\n")[-1] == pack_line(pack)
        assert pack_line([_index(), _run("sample.exe")]) == ""

    @pytest.mark.parametrize(
        "run",
        [
            f"powershell Add-Allowed -AllowedFolder {STORE}",
            f"powershell Add-Allowed -AllowedFolder 'D:\\x','{STORE}\\'",
        ],
    )
    def test_a_value_a_run_holds_is_not_said(self, run: str) -> None:
        assert STORE not in pack_line([_index(*LISTS), _run(run)])

    def test_the_value_elsewhere_in_a_run_is_not_the_parameter_s(self) -> None:
        runs = _run(f"cmd /c mkdir {STORE}", f"x -AllowedFolder {STORE}\\sample.exe")
        assert f"`-AllowedFolder {STORE}`" in pack_line([_index(*LISTS), runs])

    @pytest.mark.parametrize("runs", [[], [_run("sample.exe", total=40)]])
    def test_nothing_is_said_of_runs_whose_list_is_not_whole(self, runs: list[Any]) -> None:
        line = pack_line([_index(*LISTS), *runs])
        assert SERVICE in line and "No command line" not in line and STORE not in line


class TestNothingUntrueIsSaid:
    """What the line of the pack and the facts must not say of a command."""

    @pytest.mark.parametrize(
        "made",
        [
            ("schtasks", ["/Create", "/TN", TASK, "/TR", "wmic /node:EXAMPLE-7731 process x"]),
            ("sc", ["create", SERVICE, "binPath= cmd /c wmic /node:EXAMPLE-7731 process x"]),
        ],
    )
    def test_a_host_inside_what_a_task_runs_is_not_the_command_s(
        self, made: tuple[str, list[Any]]
    ) -> None:
        line = pack_line([_index(made), _run("sample.exe")])
        assert "create, naming no host to create it on" in line and "on a" not in line

    @pytest.mark.parametrize("host", [REMOTE, "\\\\127.0.0.2", None])
    def test_which_host_it_is_is_not_said(self, host: Any) -> None:
        made = ("sc", [host, "create", SERVICE, "binPath= x"])
        said = [pack_line([_index(made)]), command_facts([_index(made)])[0].text]
        assert all("on a host the command names" in text for text in said)
        assert not any("another host" in text for text in said)

    def test_a_value_a_run_handed_over_encoded_is_held(self) -> None:
        script = f"Add-Allowed -AllowedFolder '{STORE}'".encode("utf-16-le")
        run = _run(f"powershell -enc {base64.b64encode(script).decode()}")
        assert STORE not in pack_line([_index(*LISTS), run])

    def test_a_name_a_run_only_deletes_is_still_told(self) -> None:
        line = pack_line([_index(*LISTS), _run(f"schtasks /delete /tn {HERE} /f")])
        assert f"naming no host to create it on: task {HERE}" in line
        assert f"names {SERVICE}, {TASK}." in line

    def test_a_host_made_of_pieces_loses_no_creation(self) -> None:
        made = ("sc", [{"made_from": ["%s", None]}, "create", SERVICE, "binPath= x"])
        assert own_commands([_index(made)]).on_named_host == {("service", SERVICE.lower())}

    def test_a_list_said_to_be_read_in_part_is_not_whole(self) -> None:
        run = _run("sample.exe", read_in_part=["processes"])
        assert "o command line" not in pack_line([_index(*LISTS), run])

    def test_a_short_answer_is_not_the_whole_of_a_longer_list(self) -> None:
        runs = [_run("sample.exe"), _run("sample.exe", total=40)]
        assert "o command line" not in pack_line([_index(*LISTS), *runs])

    def test_a_value_that_goes_on_unread_loses_no_letter(self) -> None:
        script = {"made_from": [f"powershell Add-Allowed -AllowedFolder {STORE}", None]}
        line = pack_line([_index(("schtasks", ["/TR", script])), _run("sample.exe")])
        assert line == ""

    def test_pieces_a_call_was_given_are_not_told_joined(self) -> None:
        script = {"made_from": ["powershell Add-Allowed %s -AllowedFolder ", STORE, None]}
        made = ("schtasks", ["/Create", "/TN", TASK, "/TR", script])
        entries = [_index(made), _run("sample.exe")]
        assert STORE not in pack_line(entries)
        said = command_facts(entries)[0].text
        assert f"/TN {TASK} /TR {{1}}`" in said
        assert said.endswith(
            "; each number in braces is a value set at run time in example.spread (0x401000) (in "
            "your own text say what it is, never its number): "
            "{1}: what a call "
            "gives back"
        )

    def test_no_number_of_a_shortened_command_is_left_unsaid(self) -> None:
        """One is cut in two nowhere, and each that stands in the command is said, no other."""
        made = {"made_by": "GetThing", "made_from": ["a `b`", {"made_by": "GetOther"}]}
        for size in range(40, 60):
            items = ["/Create", "/TN", TASK, "/TR", "x" * size, made, made, "/SC", "ONCE"]
            (fact,) = command_facts([_index(("schtasks", items)), _run("sample.exe")])
            command, said = fact.text.split("`")[1], fact.text.rpartition("its number): ")[2]
            shown = re.findall(r"\{\d+\}", command)
            assert "{" not in re.sub(r"\{\d+\}", "", command)
            assert shown == re.findall(r"\{\d+\}", said if shown else "")
            assert "\\x60" not in fact.text and "GetOther" not in fact.text

    def test_many_values_of_a_command_are_counted_where_they_are_not_said(self) -> None:
        items = ["/Create", "/TN", TASK, "/TR", *[{"made_by": "GetThing"}] * 8]
        (fact,) = command_facts([_index(("schtasks", items)), _run("sample.exe")])
        assert "{1}, {2}, {3}, {4}, {5}, {6}: each what GetThing gives back; where 2 more of these "
        assert fact.text.endswith("; where 2 more of these numbers come from is not said here")

    def test_what_the_report_may_say_has_no_number_and_no_origin(self) -> None:
        entries = [_index(*LISTS), _run("sample.exe")]
        facts = command_facts(entries)
        service = next(one for one in facts if one.value == SERVICE)
        assert "{1}" in service.text and "gives back" in service.text
        assert service.qualifier.startswith(
            f"the program's own code holds the command `sc … create {SERVICE} …` "
        )
        assert all("{" not in one.qualifier for one in facts)
        assert all("gives back" not in one.qualifier for one in facts)
        report = _report(f"The service {SERVICE} was not established.")
        (asked,) = [p for p in passages_of(report, entries=entries) if p.id.startswith("command.")]
        assert (asked.text, asked.qualifier) == (service.text, service.qualifier)

    def test_what_the_report_may_say_has_no_text_a_maker_was_given(self) -> None:
        made = {"made_by": "GetThing", "made_from": ["%s %s", "zz key", None]}
        items = ["/Create", "/TN", TASK, "/TR", made, "/ST", {"made_by": "GetOther"}]
        (fact,) = command_facts([_index(("schtasks", items)), _run("sample.exe")])
        assert f"`schtasks /Create /TN {TASK} /TR … /ST …`" in fact.qualifier

    def test_a_key_s_default_value_has_no_name_to_ask_for(self) -> None:
        key = "HKEY_CURRENT_USER\\Software\\Example7731\\command"
        runs = _run("reg add HKCU\\Software\\Example7731\\command /ve /d x")
        assert pack_line([_index(("reg", ["add", key, "/ve", "/d", "x"])), runs]) == ""
        named = pack_line([_index(("reg", ["add", key, "/v", "Relay7731", "/d", "x"])), runs])
        assert "registry value Relay7731 (0x401010)" in named

    def test_a_text_of_a_function_is_told_as_one(self) -> None:
        index = _index()
        made = f"schtasks /create /tn {TASK} /tr C:\\Example\\a.exe /sc once"
        index.structured["rows"][0]["plain_strings"] = [{"text": made, "at": "0x500000"}]
        entries = [_entry("ev_0007", "code_index", index.structured, "function_index")]
        assert f"{TASK} (a text of 0x401000)" in pack_line(entries + [_run("sample.exe")])
        assert "(at a text of 0x401000)" in command_facts(entries + [_run("sample.exe")])[0].text

    @pytest.mark.parametrize(
        "first",
        ["usage: example [options]", "%s\n", "-Folder", "/Create", None, "Folders: C:\\a b\\c d"],
    )
    def test_a_list_with_no_program_is_no_command(self, first: str | None) -> None:
        listed = _index((first, ["-AllowedFolder", STORE]))  # type: ignore[arg-type]
        assert pack_line([listed, _run("sample.exe")]) == ""

    @pytest.mark.parametrize(
        "program", ["example.exe", "C:\\Example Files\\example.exe", "%ProgramFiles%\\a b\\x.exe"]
    )
    def test_a_program_at_its_place_is_one(self, program: str) -> None:
        listed = _index((program, ["-AllowedFolder", STORE]))
        assert STORE in pack_line([listed, _run("sample.exe")])

    def test_two_places_of_one_word_are_two_values(self) -> None:
        listed = _index(("Add-Allowed", ["-AllowedFolder", "'C:\\A7731','C:\\B7731'"]))
        line = pack_line([listed, _run("sample.exe")])
        assert "`-AllowedFolder C:\\A7731`" in line and "`-AllowedFolder C:\\B7731`" in line


class TestTheJudgeIsShownTheCommand:
    def _asked(self, claim: str) -> tuple[TechniqueQuestion, str, dict[str, str]]:
        ledger = [_index(*LISTS)]
        question = TechniqueQuestion("T1543.003", "claimed", [("static", claim, ["ev_0007"])])
        known = question_evidence(ledger)
        texts = {ref: one.text for ref, one in known.items()}
        _with_own_commands([question], ledger, known, texts)
        return question, technique_question_text([question], cards=False), texts

    def test_it_stands_beside_the_claim_and_a_copy_of_it_is_found(self) -> None:
        question, text, texts = self._asked(f"example.spread holds sc, create and {SERVICE}.")
        assert f"`sc {{1}} create {SERVICE} {{2}}`" in question.own_commands[0]
        assert question.own_commands[0].endswith(
            "; each number in braces is a value set at run time in that function (in your own text "
            "say what it is, never its number): "
            "{1}, {2}: each what a call gives back"
        )
        assert question.own_commands[0] in text
        assert "on a host the command names" in question.own_commands[0]
        rows = ActRows([_index(*LISTS)], texts)
        copied = question.own_commands[0].split("`")[1]
        assert rows.check("ev_0007", copied).refused == ""
        assert rows.check("ev_0007", copied).found

    @pytest.mark.parametrize(
        "claim",
        [
            f"The service is {SERVICE}.",
            "At 0x401010 the code runs sc.exe with create.",
            "The code of example.spread runs sc. It hands over create.",
        ],
    )
    def test_the_ways_a_claim_writes_it_are_read(self, claim: str) -> None:
        question, _text, _texts = self._asked(claim)
        assert SERVICE in question.own_commands[0]

    @pytest.mark.parametrize(
        "claim", ["The file holds a packed section.", "example.spread holds the text sc, as text."]
    )
    def test_a_claim_on_something_else_is_shown_none(self, claim: str) -> None:
        question, _text, _texts = self._asked(claim)
        assert question.own_commands == []


class TestThePassagesAreReadBesideIt:
    def _passages(self, body: str, step: str) -> dict[str, Any]:
        runs = _run("sample.exe", f"schtasks /create /tn {HERE}")
        found = passages_of(_report(body, step), entries=[_index(*LISTS), runs])
        return {passage.id: passage for passage in found}

    def test_a_creation_called_open_and_a_value_told_as_seen_are_asked(self) -> None:
        body = f"The service {SERVICE} was not established."
        step = f"The sample adds allowed folders for {STORE} (observed)."
        found = self._passages(body, step)
        facts = [p for p in found.values() if p.id.startswith("command.")]
        assert [p.label.partition(", for ")[2] for p in facts] == [
            "persistence_detail",
            "execution_flow.1",
        ]
        assert "on a host the command names" in facts[0].text and facts[0].cites >= {
            "ev_0007",
            "ev_0008",
        }
        assert found["persistence_detail"].held == (body,)
        assert found["execution_flow.1"].held == (step,)
        # Where a check refuses the answer, the section counts such a sentence.
        assert found["persistence_detail"].against == ((body, facts[0].id),)
        assert found["execution_flow.1"].against == ((step, facts[1].id),)

    def test_the_folder_alone_and_a_creation_a_run_shows_are_not(self) -> None:
        found = self._passages(f"The task {HERE} is created.", f"It copies itself to {STORE}.")
        assert not [ref for ref in found if ref.startswith("command.")]
        assert found["execution_flow.1"].held == ()

    @pytest.mark.parametrize(
        ("step", "asked"),
        [
            (f"The code at 0x401000 holds sc, create and {SERVICE}, and no run showed it.", False),
            (f"The sample's code adds allowed folders for {STORE} [ev_0007].", False),
            (f"The sample's code adds allowed folders for {STORE}.", True),
            (f"The sample's code adds allowed folders for {STORE} [ev_0007][ev_0008].", True),
            (f"The service {SERVICE} is a string-level lead only [ev_0007].", True),
            (f"Dynamic analysis confirms that the code creates {SERVICE}.", True),
            (f"The sample's code adds allowed folders for {STORE} (observed).", True),
            (f"The sample's code may not create {SERVICE}.", True),
            (f"In the code {SERVICE} is a string only.", True),
            (f"The sample creates the service {SERVICE}.", True),
            (f"It adds the allowed folder {STORE}.", True),
        ],
    )
    def test_a_sentence_that_tells_it_of_the_code_is_not_asked(
        self, step: str, asked: bool
    ) -> None:
        found = self._passages("", step)
        assert any(ref.startswith("command.") for ref in found) is asked

    def test_stays_linear(self) -> None:
        def _entries(count: int) -> list[LedgerEntry]:
            lists = [("sc", [REMOTE, "create", f"S{n}", "binPath= x"]) for n in range(count)]
            return [_index(*lists), _run("sample.exe", "x -AllowedFolder " + "a" * count)]

        assert_scales(_entries, 200, command_facts)
        assert_scales(
            lambda count: [_index(("x", ["-Folder " * count, "-ComputerName " * count]))],
            20_000,
            command_facts,
        )


class TestTheTableSaysIt:
    def test_a_service_made_on_another_host_says_so(self) -> None:
        index = _index(*LISTS)
        report = _report()
        rows = [
            HostIdentifier(kind=kind, value=value, use="not shown", evidence_refs=["ev_0007"])
            for kind, value in (("service", SERVICE), ("scheduled task", HERE))
        ]
        analysis = report.technical_analysis
        assert analysis is not None
        analysis.host_identifiers = with_held_in(rows, EntryTexts.from_ledger([index]), report)
        report.consolidated_iocs = build_consolidated_iocs(report)
        said = {ioc.value: str(ioc.published) for ioc in report.consolidated_iocs}
        assert "creates it on a host the command names (ev_0007)" in said[SERVICE]
        assert "on a host" not in said[HERE] and "creates it (ev_0007)" in said[HERE]
        printed = MarkdownRenderer(layout="analyst").render(report)
        assert "creates it on a host the command names, and no run" in printed

    @pytest.mark.parametrize("account", ["S-1-5-21-1-2-3-1000", "S-1-12-1-1-2-3-4"])
    def test_a_value_stated_by_an_account_s_number_is_written_as_the_exports_do(
        self, account: str
    ) -> None:
        run = "Software\\Example7731\\Run\\ExampleRelay7731"
        stated = f"\\REGISTRY\\USER\\{account}\\{run}"
        row = HostIdentifier(
            kind="registry value", value=stated, use="creates/writes", evidence_refs=["ev_0008"]
        )
        row.held_in = ["ev_0008"]
        report = _report("", "", row)
        report.consolidated_iocs = build_consolidated_iocs(report)
        wanted = f"HKEY_CURRENT_USER\\{run}"
        assert [ioc.value for ioc in report.consolidated_iocs if ioc.source == "analysis"] == [
            wanted
        ]
        assert identifier_values([row], report) == [wanted]
