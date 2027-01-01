"""What the program's own code does by a whole command is told where it is asked and written.

The pack says which tasks, services and registry values the code's commands create, whether a
command names another host, and which names and values no run's command line holds. The judge
is shown the command beside the technique a claim cites the function for; the agreement
question has it as a fact beside the passage that writes the name or the value; the
indicator table says that a creation is another host's. A registry value of a user of the guest is
written by no account number.

Every value is synthetic.
"""

from __future__ import annotations

import json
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
        ("program", "words", "elsewhere"),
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
            ("powershell", ("-Command", "Invoke-Command -ComputerName %s -File x"), True),
            ("powershell", ("Restart-Computer", "-ComputerName", "\0"), True),
        ],
    )
    def test_it_is_read_from_what_names_a_host(
        self, program: str, words: tuple[str, ...], elsewhere: bool
    ) -> None:
        assert CodeCommand(program, words, OWN).elsewhere is elsewhere

    def test_a_name_also_created_here_is_not_said_to_be_elsewhere(self) -> None:
        both = own_commands([_index(("sc", MAKES_SERVICE), ("sc", MAKES_SERVICE[1:]))])
        assert both.services == {SERVICE.lower()}
        assert both.elsewhere == frozenset()
        one = own_commands([_index(*LISTS)])
        assert one.elsewhere == {("service", SERVICE.lower()), ("task", TASK.lower())}


class TestThePackSaysIt:
    def test_what_is_created_for_which_host_and_what_no_run_holds(self) -> None:
        line = pack_line([_index(*LISTS), _run("sample.exe", f"schtasks /create /tn {HERE}")])
        there, _, here = line.partition("with no other host named")
        assert line.startswith("[ev_0007] ")
        assert f"service {SERVICE} (0x401010)" in there and f"task {TASK} (0x401020)" in there
        assert "on another host" in there and f"task {HERE} (0x401030)" in here
        assert f"(ev_0008) names {SERVICE}, {TASK}." in line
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
        assert f'`sc \\\\… create {SERVICE} binPath="…"`' in question.own_commands[0]
        assert question.own_commands[0] in text and "on another host" in question.own_commands[0]
        rows = ActRows([_index(*LISTS)], texts)
        copied = question.own_commands[0].split("`")[1]
        assert rows.check("ev_0007", copied).refused == ""
        assert rows.check("ev_0007", copied).found

    def test_a_claim_on_something_else_is_shown_none(self) -> None:
        question, _text, _texts = self._asked("The file holds a packed section.")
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
        assert "on another host" in facts[0].text and facts[0].cites >= {"ev_0007", "ev_0008"}
        assert found["persistence_detail"].held == (body,)
        assert found["execution_flow.1"].held == (step,)

    def test_the_folder_alone_and_a_creation_a_run_shows_are_not(self) -> None:
        found = self._passages(f"The task {HERE} is created.", f"It copies itself to {STORE}.")
        assert not [ref for ref in found if ref.startswith("command.")]
        assert found["execution_flow.1"].held == ()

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
        assert "creates it on another host, which the command names (ev_0007)" in said[SERVICE]
        assert "another host" not in said[HERE] and "creates it (ev_0007)" in said[HERE]
        printed = MarkdownRenderer(layout="analyst").render(report)
        assert "creates it on another host, which the command names, and no run" in printed

    def test_a_value_stated_by_an_account_s_number_is_written_as_the_exports_do(self) -> None:
        run = "Software\\Example7731\\Run\\ExampleRelay7731"
        stated = f"\\REGISTRY\\USER\\S-1-5-21-1-2-3-1000\\{run}"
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
