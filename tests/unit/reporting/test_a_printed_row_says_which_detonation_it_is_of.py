"""Where a run holds several detonations, each printed row and claim says which one it is of.

The table of the commands the sample started and the table of dropped files name
the first detonation beside a further one, a process is named by the id the
machine gave it, and a claim older than a further detonation says so. A command
line the model copied with its escapes is printed as the sandbox recorded it.

Every value is synthetic.
"""

from __future__ import annotations

import hashlib
from typing import Any

import pytest

from malspark.reporting.claim_coverage import record_claims
from malspark.reporting.models import (
    DynamicBehavior,
    FileHashes,
    MalwareReport,
    ObservedIn,
    ProcessNode,
    SampleIdentity,
    TechnicalAnalysis,
    TechnicalSubsection,
)
from malspark.reporting.renderers.layout import ANALYST, BUNDLE, FULL
from malspark.reporting.renderers.markdown import (
    BEFORE_RULE,
    MarkdownRenderer,
    dropped_size_cell,
)
from malspark.schemas.isr_models import AgentISR, ClaimEvidence
from tests.linear_cost import assert_scales

SHA = "61" * 32
COMMAND = 'tool.exe -Set "Alpha Value" C:\\Lab\\one'
MARK = ObservedIn(detonation="d2", launched_with="-x").model_dump(mode="json")


def _tree(*children: ProcessNode, **fields: Any) -> ProcessNode:
    name = f"C:\\Lab\\{SHA}.exe"
    return ProcessNode(pid=84, ppid=5, name=name, command_line=name, children=[*children], **fields)


def _report(
    *children: ProcessNode, further: bool = False, prose: str = "", **fields: Any
) -> MalwareReport:
    trees = {"d2": [_tree(ProcessNode(pid=90, ppid=84, name="b.exe", command_line="b.exe /q"))]}
    return MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256=SHA), file_name=f"{SHA}.exe"),
        dynamic=DynamicBehavior(
            process_tree=[_tree(*children)], detonation_trees=trees if further else {}, **fields
        ),
        technical_analysis=TechnicalAnalysis(
            evasion_antiforensics=TechnicalSubsection(title="Evasion", body=prose)
            if prose
            else None
        ),
        run_summary={"sandbox": {"status": "ok"}},
    )


def _child(**fields: Any) -> ProcessNode:
    return ProcessNode(
        **{"pid": 88, "ppid": 84, "name": "tool.exe", "command_line": COMMAND, **fields}
    )


def _printed(report: MalwareReport, layout: Any = ANALYST) -> str:
    return MarkdownRenderer(layout=layout).render(report)


class TestTheCommandsTable:
    def test_one_detonation_is_not_numbered(self) -> None:
        text = _printed(_report(_child()))
        assert "Commands the sample started _(observed)_:" in text
        assert "first detonation" not in text

    @pytest.mark.parametrize("layout", [ANALYST, FULL])
    def test_beside_a_further_one_the_table_names_the_first(self, layout: Any) -> None:
        text = _printed(_report(_child(), further=True), layout)
        assert "ommands the sample started in the first detonation" in text
        assert "_The processes of detonation 2 stand in " in text

    def test_the_id_of_the_machine_is_printed_where_the_record_holds_it(self) -> None:
        text = _printed(_report(_child(guest_pid="4400", task="t1")))
        assert "| 4400 | `tool.exe" in text
        # The tree the note points to holds both numbers.
        bundle = _printed(_report(_child(guest_pid="4400", task="t1")), BUNDLE)
        assert "pid=88 guest_pid=4400 ppid=84" in bundle

    def test_a_number_of_the_listing_is_said_to_be_one(self) -> None:
        assert "| 88 (as the sandbox lists it) | `tool.exe" in _printed(_report(_child(task="t1")))
        assert "| 88 | `tool.exe" in _printed(_report(_child()))


class TestTheDroppedFiles:
    ROWS = [
        {"operation": "write", "path": "C:\\Lab\\a", "sha256": "aa" * 32, "size": 4},
        {"operation": "write", "path": "C:\\Lab\\b", "sha256": "bb" * 32, "size": 4}
        | {"observed_in": [MARK]},
        {"operation": "write", "path": "C:\\Lab\\c", "sha256": "cc" * 32, "size": 4}
        | {"observed_in": [{"detonation": "d1"}, MARK]},
    ]

    def test_each_row_names_its_detonation(self) -> None:
        text = _printed(_report(further=True, file_operations=self.ROWS))
        said = "in the sandbox's dropped-files list of "
        assert [line.split(said)[1].rstrip(" |") for line in text.splitlines() if said in line] == [
            "the first detonation",
            "detonation 2",
            "the first detonation and detonation 2",
        ]
        full = _printed(_report(further=True, file_operations=self.ROWS), FULL)
        assert full.count("dropped (sandbox); in the first detonation |") == 1

    def test_one_detonation_is_not_named(self) -> None:
        text = _printed(_report(file_operations=self.ROWS[:1]))
        assert "| in the sandbox's dropped-files list |" in text

    def test_the_digest_of_no_content_is_a_file_recorded_empty(self) -> None:
        empty = hashlib.sha256(b"").hexdigest()
        assert dropped_size_cell({"sha256": empty.upper(), "size": None}) == "recorded empty"
        assert dropped_size_cell({"sha256": empty, "size": 0}) == "0 bytes"
        assert dropped_size_cell({"sha256": "aa" * 32}) == "not recorded"


class TestAClaimOlderThanADetonation:
    @staticmethod
    def _rows(*older: tuple[int | None, list[str], list[str]]) -> tuple[list[list[str]], str]:
        claims = [
            ClaimEvidence(
                claim=f"Claim {n}.",
                evidence_ref="",
                confidence=0.5,
                carried_since_round=round_,
                written_before=before,
                read_since=read,
            )
            for n, (round_, before, read) in enumerate(older)
        ]
        report = _report()
        isr = AgentISR(agent_id="static", domain="static", claims=claims)
        record_claims(report, {"static_analyst": isr})
        return [row.written_before for row in report.claims_in_force], _printed(report, BUNDLE)

    def test_each_claim_says_what_reported_after_it(self) -> None:
        before, text = self._rows((1, ["d2"], []), (2, ["d2", "d3"], []), (None, [], []))
        assert before == [["d2"], ["d2", "d3"], []]
        assert "since round 1; written before detonation 2; confidence 0.50; " in text
        assert "since round 2; written before detonations 2 and 3; confidence 0.50; " in text
        assert text.count(BEFORE_RULE) == 1

    def test_one_its_analyst_left_standing_after_reading_it_is_older_all_the_same(self) -> None:
        before, _text = self._rows((0, ["d2"], ["d2"]))
        assert before == [["d2"]]

    def test_a_run_with_no_further_detonation_marks_none(self) -> None:
        before, text = self._rows((0, [], []), (1, [], []))
        assert before == [[], []] and BEFORE_RULE not in text


class TestACommandCopiedWithItsEscapes:
    ESCAPED = COMMAND.replace("\\", "\\\\").replace('"', '\\"')

    @pytest.mark.parametrize("layout", [ANALYST, FULL])
    def test_a_recorded_command_is_printed_as_recorded(self, layout: Any) -> None:
        text = _printed(_report(_child(), prose=f"It runs `{self.ESCAPED}` once."), layout)
        assert f"It runs `{COMMAND}` once." in text

    def test_a_span_no_command_line_holds_stays_as_written(self) -> None:
        said = 'It holds `other.exe \\\\\\\\host \\"b\\"` and `\\\\\\\\`.'
        assert said in _printed(_report(_child(), prose=said))

    @pytest.mark.parametrize("span", [r"\\host\share", r"\\share\\old", r"\\share"])
    def test_a_network_path_is_never_cut_to_one_of_the_machine(self, span: str) -> None:
        held = _child(command_line=r"tool.exe D:\host\share\old E:\new")
        assert f"It names `{span}`." in _printed(_report(held, prose=f"It names `{span}`."))

    def test_a_span_recorded_as_written_stays(self) -> None:
        held = _child(command_line='tool.exe \\"a\\" "a"')
        said = 'It runs `tool.exe \\"a\\"`.'
        assert said in _printed(_report(held, prose=said))

    def test_the_reading_is_linear(self) -> None:
        from malspark.reporting.renderers.markdown import _Context

        context = _Context(_report(_child()))
        assert_scales(lambda size: lambda: context.commands_unescaped('`a\\"` `' * size), 2_000)
