"""A run nobody performed is not a result.

Two live runs, one shape. A hosted endpoint answered 402 to every call: every
analyst failed, the judge raised, and the job still finished as "completed"
with verdict Suspicious, confidence 0.0, no evidence and an empty error
message. A second run got as far as a judge that emitted no malware object over
a run with no evidence at all, and the bundle heuristic read that as Benign at
0.10 — a false negative with a number on it.

Neither is a degraded analysis. The first has no analysis to report and fails;
the second reports Suspicious and says why.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.core.builtin_declarations import ACT_KINDS, LAYOUT_KINDS
from malspark.core.program_reading import program_readings
from malspark.pipeline.outcome import (
    INCONCLUSIVE_REASON,
    INCONCLUSIVE_REASONS,
    UNREAD_BEFORE_THE_VERDICT_REASON,
    UNREAD_REASON,
    absent_analysis_message,
    corrected_reasons,
    nothing_read_the_sample,
    nothing_was_analysed,
    verdict_for_run,
)
from malspark.schemas.evidence import apply_budget, build_entry
from malspark.schemas.isr_models import AgentISR, ClaimEvidence
from malspark.schemas.sandbox_document import FIXTURE_KEY, SYNTHETIC_KEY


def _isr(claims: int = 1) -> AgentISR:
    return AgentISR(
        agent_id="static",
        domain="static",
        claims=[
            ClaimEvidence(claim=f"claim {n}", evidence_ref=f"ev_000{n}", confidence=0.5)
            for n in range(claims)
        ],
    )


def _entry(**over: Any) -> Any:
    """A tool's answer to a call the static analyst asked for."""
    fields = {
        "entry_id": "ev_0001",
        "seq": 1,
        "agent": "static",
        "tool": "strings",
        "args": {},
        "server": "analysis",
        "output": "three strings",
        "stage": "analysis",
    }
    return build_entry(**{**fields, **over})


class TestAnEmptyRunIsNeverBenign:
    def test_no_evidence_and_no_claims_is_inconclusive(self) -> None:
        decision, reason = verdict_for_run(
            "Benign", evidence_entries=[], isr_reports={}, sandbox_report=None
        )

        assert decision == "Suspicious"
        assert reason == INCONCLUSIVE_REASON

    def test_a_claim_is_enough_to_leave_the_verdict_alone(self) -> None:
        """A judge that examined a claim and found nothing malicious meant it."""
        decision, reason = verdict_for_run(
            "Benign", evidence_entries=[], isr_reports={"static": _isr()}, sandbox_report=None
        )

        assert (decision, reason) == ("Benign", "")

    def test_a_tool_call_is_enough_on_its_own(self) -> None:
        decision, reason = verdict_for_run(
            "Benign",
            evidence_entries=[_entry()],
            isr_reports={"static": _isr(claims=0)},
            sandbox_report=None,
        )

        assert (decision, reason) == ("Benign", "")

    def test_every_other_verdict_passes_through_untouched(self) -> None:
        for verdict in ("Malware", "Suspicious"):
            assert verdict_for_run(
                verdict, evidence_entries=[], isr_reports={}, sandbox_report=None
            ) == (verdict, "")

    def test_the_two_signals_are_read_together(self) -> None:
        assert nothing_was_analysed([], {}) is True
        assert nothing_was_analysed([], {"static": _isr(claims=0)}) is True
        assert nothing_was_analysed([_entry()], {}) is False
        assert nothing_was_analysed([], {"static": _isr()}) is False


class TestWhatCountsAsAnExamination:
    """The platform opens every run itself; that alone examined nothing."""

    @pytest.mark.parametrize(
        "entry",
        [
            _entry(agent="pipeline", stage="triage_pack"),
            _entry(ok=False, error="the server went away"),
            _entry(output='{"error": "no such file"}'),
            _entry(ok=False, ran=False, error="not run: the budget was spent"),
        ],
        ids=["the platform's own step", "a failed call", "an answer that says so", "not run"],
    )
    def test_a_benign_over_it_is_inconclusive(self, entry: Any) -> None:
        decision, reason = verdict_for_run(
            "Benign", evidence_entries=[entry], isr_reports={}, sandbox_report=None
        )

        assert (decision, reason) == ("Suspicious", INCONCLUSIVE_REASON)
        assert nothing_was_analysed([entry, _entry(entry_id="ev_0002", seq=2)], {}) is False

    @staticmethod
    def _served_again(**holder: Any) -> list[Any]:
        """An answer the platform filed, and the note an agent got for asking for it again."""
        return [
            _entry(agent="pipeline", stage="triage_pack", **holder),
            _entry(
                entry_id="ev_0002",
                seq=2,
                output="Answered before as ev_0001.",
                repeated_of="ev_0001",
            ),
        ]

    def test_an_answer_served_again_is_judged_by_the_entry_that_holds_it(self) -> None:
        failed = self._served_again(output='{"error": "no such file"}')

        assert nothing_was_analysed(failed, {}) is True
        assert nothing_was_analysed(self._served_again(), {}) is False


def _of_kind(kind: str, n: int, **over: Any) -> Any:
    """An answer of a tool that declares ``kind``; ``""`` for one that declares none."""
    facts = {"v": 1, "kind": kind, **over.pop("facts", {})} if kind else None
    fields = {
        "entry_id": f"ev_{n:04d}",
        "seq": n,
        "tool": f"tool_{n}",
        "server": "any",
        "source": "mcp:any",
        "output": "an answer",
    }
    entry = _entry(**{**fields, **over})
    entry.facts = facts
    return entry


def _read_as(name: str, output: str, args: dict[str, Any] | None = None, **block: Any) -> Any:
    """An answer of a program server's tool nobody declared, stored as a call of it is.

    The server lists the tool alone, under a block that states ``block`` beside its role.
    """
    from malspark.core.config import MCPServerConfig
    from malspark.core.declared_reading import facts_record
    from malspark.core.served_declarations import laid_under
    from malspark.core.tool_declarations import Declared, SourceRef, ToolDeclarations

    given = args or {}
    listed = {"name": name, "inputSchema": {"properties": {n: {"type": "string"} for n in given}}}
    config = MCPServerConfig(roles=["decompiler"], **block)
    source = SourceRef("mcp", "any")
    declared = laid_under(
        Declared.of(source, config, enabled=True), {}, program=program_readings([listed])
    )
    entry = _of_kind("", 9, tool=name, output=output, args=given)
    entry.facts = facts_record("mcp:any", name, declared=ToolDeclarations([declared]))
    return entry


def _and_with_no_kind(entry: Any) -> list[Any]:
    """An answer, and the same one of a tool that states no kind, as either ledger holds it."""
    unstated = (None, {"v": 1, "platform_read": []})
    return [entry, *(entry.model_copy(update={"facts": facts}) for facts in unstated)]


def _platform_s_own(n: int, tool: str) -> Any:
    """An answer of a tool the platform serves in process: no server and no source."""
    return _of_kind("", n, tool=tool, server=None, source=None)


CODE = "int main(void)\n{\n  run(1);\n}"
BYTES = "00000000: 4d5a 9000 0300 0000 0400 0000 ffff 0000 b800"
# Calls of tools nobody declared that said what their names say and no more.
NAMED_AND_NO_MORE = {
    "opened": _read_as("open_file", "File opened.", {"file_path": "/a"}),
    "opened, as JSON": _read_as("load_program", '{"success": true}', {"file": "/a"}),
    "selected": _read_as("switch_program", "Switched.", {"program": "a"}),
    "closed": _read_as("close_program", "Closed.", {"name": "a"}),
    "renamed": _read_as("rename_function", "Renamed.", {"address": "0x10", "name": "b"}),
    "how the server stands": _read_as("server_status", '{"open": 1, "version": "1.2"}'),
    "imports": _read_as("list_imports", "a.dll First\na.dll Second", {"offset": "0"}),
    "segments": _read_as("list_segments", ".text: 401000 - 402000\n.data: 403000 - 404000"),
    "which program": _read_as("get_program_info", '{"name": "a"}', {"program": "a"}),
    "analyzers": _read_as("list_analyzers", '["One", "Two"]'),
    "imports, as JSON": _read_as("list_imports", '[{"library": "a.dll", "names": ["B", "C"]}]'),
    "imports, in words": _read_as(
        "list_imports", "1 a.dll FUNC First\n2 a.dll NONE FUNC Second one"
    ),
    "calling conventions": _read_as("list_calling_conventions", "__cdecl\n__stdcall"),
}

IDENTITY = [_of_kind("identity", 1, agent="pipeline", stage="triage_pack")]
HEADER = [*IDENTITY, _of_kind("format_info", 2)]
SIGNATURE = [*HEADER, _of_kind("signing", 3)]
LOOKED_UP = [
    *SIGNATURE,
    _of_kind("reference", 4),
    _of_kind("reputation", 5),
    _platform_s_own(6, "read_evidence"),
    _of_kind("calculator", 7),
]
UNREAD = {
    "identity and hashes": IDENTITY,
    "and the header": HEADER,
    "and the signature": SIGNATURE,
    "and look-ups, a stored-evidence read and calculations": LOOKED_UP,
}


class TestWhatReadsTheSample:
    """Benign says the sample was examined, so something has to have read it."""

    @pytest.mark.parametrize("ledger", UNREAD.values(), ids=UNREAD)
    def test_which_file_it_is_and_what_others_hold_is_no_reading(self, ledger: list[Any]) -> None:
        assert nothing_read_the_sample(ledger, sandbox_report=None) is True

    @pytest.mark.parametrize(
        "step",
        [
            _of_kind("strings", 9),
            _of_kind("signature_rules", 9, agent="pipeline", stage="triage_pack"),
            _of_kind("decompile", 9),
            _of_kind("sandbox_processes", 9, source="sandbox", server=None),
            _of_kind("", 9),
            _of_kind("utility", 9),
            _of_kind("text_iocs", 9, facts={"holds_strings": True}),
        ],
        ids=[
            "strings",
            "rules of the pack",
            "code",
            "the sandbox",
            "an undeclared tool",
            "a tool whose name says nothing",
            "a tool that says it holds strings",
        ],
    )
    def test_one_answer_that_reads_it_is_enough(self, step: Any) -> None:
        assert nothing_read_the_sample([*LOOKED_UP, step], sandbox_report=None) is False

    @pytest.mark.parametrize(
        "over",
        [
            {"ok": False, "error": "the server went away"},
            {"output": '{"error": "no such file"}'},
            {"ok": False, "ran": False, "error": "not run: the budget was spent"},
        ],
        ids=["failed", "an answer that says so", "not run"],
    )
    def test_a_reading_step_with_no_answer_read_nothing(self, over: dict[str, Any]) -> None:
        assert (
            nothing_read_the_sample(
                [*IDENTITY, _of_kind("strings", 9, **over)], sandbox_report=None
            )
            is True
        )

    def test_an_answer_served_again_counts_as_the_entry_that_holds_it(self) -> None:
        def again(of: str) -> Any:
            return _of_kind("", 9, output=f"Answered before as {of}.", repeated_of=of)

        failed = _of_kind("strings", 2, output='{"error": "no such file"}')

        assert nothing_read_the_sample([*HEADER, again("ev_0002")], sandbox_report=None) is True
        assert (
            nothing_read_the_sample([*IDENTITY, failed, again("ev_0002")], sandbox_report=None)
            is True
        )
        assert (
            nothing_read_the_sample([_of_kind("strings", 1), again("ev_0001")], sandbox_report=None)
            is False
        )

    def test_a_question_to_the_team_is_not_a_reading_of_its_own(self) -> None:
        asked = _of_kind("", 2, tool="ask_other", server="team", source=None)

        assert nothing_read_the_sample([*IDENTITY, asked], sandbox_report=None) is True

    def test_the_platform_s_own_server_is_read_by_the_kind_it_ships(self) -> None:
        """An entry of it stored without a kind is no undeclared tool's."""
        header = _of_kind("", 2, tool="pe_info", server="analysis", source="mcp:analysis")

        assert nothing_read_the_sample([*IDENTITY, header], sandbox_report=None) is True

    @pytest.mark.parametrize(
        ("name", "arguments", "answer"),
        [
            ("pseudocode", ["function_name"], "an answer"),
            ("strings", [], "an answer"),
            ("load_function_code", ["address"], "an answer"),
            ("load_bytes", ["offset", "length"], "an answer"),
            ("hexdump", ["offset", "length"], "an answer"),
            ("functions", [], "an answer"),
            ("callgraph", ["roots"], "an answer"),
            ("export_c", ["function"], "an answer"),
            ("grep_code", ["pattern"], "an answer"),
            ("lookup_funcs", ["queries"], "an answer"),
            ("read_section", ["name"], "an answer"),
            ("read_segment_bytes", ["name"], "an answer"),
            ("dump_segment", ["name"], "an answer"),
            ("validate_loop", ["address"], "an answer"),
            ("server_disassemble", ["address"], "an answer"),
            ("convert_to_c", ["address"], CODE),
            ("convert_to_c", ["address"], json.dumps({"code": CODE})),
            ("get_import_callers", ["name"], "an answer"),
            ("get_export_code", ["name"], "an answer"),
            ("get_export_code", [], CODE),
            ("dump_segments", [], BYTES),
            ("open_file", ["file_path"], "first line of it\nsecond line of it"),
            ("list_imports", ["name"], "an answer"),
            ("get_import_strings", [], "an answer"),
            ("load_document", ["path"], json.dumps({"lines": ["Dear customer,", "regards"]})),
            ("apply_yara_rules", ["path"], json.dumps({"matches": ["rule_a", "rule_b"]})),
            ("create_timeline", ["task_id"], json.dumps({"events": [["started", "wrote"]]})),
            (
                "read_sections",
                ["file_path"],
                json.dumps({"sections": [{"title": "Page 1", "text": "Open it to see, please"}]}),
            ),
        ],
    )
    def test_a_program_tool_nobody_declared_reads_it_whatever_its_name(
        self, name: str, arguments: list[str], answer: str
    ) -> None:
        for entry in _and_with_no_kind(_read_as(name, answer, dict.fromkeys(arguments, "0x10"))):
            assert nothing_read_the_sample([*LOOKED_UP, entry], sandbox_report=None) is False

    @pytest.mark.parametrize("entry", NAMED_AND_NO_MORE.values(), ids=NAMED_AND_NO_MORE)
    def test_an_answer_that_says_no_more_than_the_tool_s_name_is_no_reading(
        self, entry: Any
    ) -> None:
        assert entry.facts["kind"] and "kind" in entry.facts["platform_read"]
        for told in _and_with_no_kind(entry):
            assert nothing_read_the_sample([*LOOKED_UP, told], sandbox_report=None) is True

    def test_an_answer_of_such_a_tool_the_budget_blanked_may_have_held_more(self) -> None:
        for entry in _and_with_no_kind(_read_as("open_file", "opened " * 20, {"file_path": "/a"})):
            assert apply_budget([entry], 1)[0] == 1

            assert nothing_read_the_sample([*LOOKED_UP, entry], sandbox_report=None) is False

    @pytest.mark.parametrize("kind", sorted({**ACT_KINDS, **LAYOUT_KINDS}))
    def test_a_kind_a_declaration_states_is_taken_at_its_word(self, kind: str) -> None:
        """Whatever the call asked for: the server or its operator said what it answers."""
        entry = _of_kind(kind, 9, output=CODE, args={"name": "a"}, facts={"platform_read": []})

        assert nothing_read_the_sample([*LOOKED_UP, entry], sandbox_report=None) is True

    def test_the_tool_a_block_names_to_open_a_program_is_declared_to(self) -> None:
        named = {"open_tool": "fetch", "path_argument": "path"}
        entry = _read_as("fetch", CODE, {"path": "/a"}, sample_open=named)

        assert entry.facts["kind"] == "open_sample"
        assert entry.facts["platform_read"] == []
        assert nothing_read_the_sample([*LOOKED_UP, entry], sandbox_report=None) is True

    def test_a_list_of_the_server_s_own_scripts_is_told_by_the_program_it_does_not_name(
        self,
    ) -> None:
        """A server whose tools name no program may list the sample's own scripts."""
        block = {"open_tool": "open", "path_argument": "path", "program_arguments": ["program"]}
        scripts = "a.py, b.py"

        shared = _read_as("list_scripts", scripts, sample_open=block)
        of_the_program = _read_as("list_scripts", scripts, {"program": "a"}, sample_open=block)
        one_program = _read_as("list_scripts", scripts)

        assert shared.facts["kind"] == "server_listing"
        assert nothing_read_the_sample([*LOOKED_UP, shared], sandbox_report=None) is True
        for entry in (of_the_program, one_program):
            assert nothing_read_the_sample([*LOOKED_UP, entry], sandbox_report=None) is False

    @pytest.mark.parametrize("source", ["provider:cape2", "mcp:theirs"])
    @pytest.mark.parametrize(
        ("tool", "answer", "read"),
        [
            ("get_cuckoo_status", "an answer", False),
            ("get_task_status", '{"status": "pending"}', False),
            ("get_task_report", "an answer", True),
            ("get_task_iocs", "an answer", True),
        ],
    )
    def test_a_sandbox_service_s_own_status_is_no_reading(
        self, source: str, tool: str, answer: str, read: bool
    ) -> None:
        from malspark.core.declared_reading import facts_record

        args = {"task_id": 7}
        entry = _of_kind("", 9, tool=tool, source=source, server=None, output=answer, args=args)
        entry.facts = facts_record(source, tool)

        assert nothing_read_the_sample([*LOOKED_UP, entry], sandbox_report=None) is not read

    @pytest.mark.parametrize(
        ("answer", "read"),
        [
            ({"package": "a.b", "dex_strings": ["a url", "a path"]}, True),
            ({"package": "a.b", "dex_strings": []}, False),
            ({"package": "a.b", "dex_strings": "no: the reader is not installed"}, False),
            ({"package": "a.b"}, False),
        ],
        ids=["its strings", "none found", "not read", "not asked for"],
    )
    def test_a_header_answer_that_holds_its_text_reads_it(
        self, answer: dict[str, Any], read: bool
    ) -> None:
        entry = _of_kind("format_info", 9, output=json.dumps(answer))

        assert nothing_read_the_sample([*IDENTITY, entry], sandbox_report=None) is not read
        # A kind with no such part holds none, whatever its answer names.
        other = _of_kind("identity", 9, output=json.dumps(answer))
        assert nothing_read_the_sample([*IDENTITY, other], sandbox_report=None) is True

    def test_an_answer_the_budget_blanked_may_have_held_its_text(self) -> None:
        def blanked(kind: str) -> Any:
            entry = _of_kind(kind, 9, output=json.dumps({"dex_strings": ["a url"]}))
            assert apply_budget([entry], 1)[0] == 1
            return entry

        header, signature = blanked("format_info"), blanked("signing")

        assert nothing_read_the_sample([*IDENTITY, header], sandbox_report=None) is False
        assert nothing_read_the_sample([*IDENTITY, signature], sandbox_report=None) is True

    @pytest.mark.parametrize(
        ("report", "read"),
        [
            (None, False),
            ({SYNTHETIC_KEY: True}, False),
            ({"signatures": []}, True),
            ({FIXTURE_KEY: True, "signatures": []}, True),
        ],
        ids=["no report", "the stand-in", "a sandbox's", "a recorded one"],
    )
    def test_an_observed_sandbox_report_is_its_behaviour_read(
        self, report: dict[str, Any] | None, read: bool
    ) -> None:
        """An analyst may be handed it in its prompt, with no entry of it."""
        assert nothing_read_the_sample(LOOKED_UP, sandbox_report=report) is not read
        verdict, _reason = verdict_for_run(
            "Benign",
            evidence_entries=LOOKED_UP,
            isr_reports={"static": _isr()},
            sandbox_report=report,
        )
        assert verdict == ("Benign" if read else "Suspicious")

    def test_an_empty_ledger_is_the_empty_run_s_to_tell(self) -> None:
        assert nothing_read_the_sample([], sandbox_report=None) is False


class TestAnUnreadSampleIsNeverBenign:
    def test_whatever_its_analysts_wrote_down(self) -> None:
        decision = verdict_for_run(
            "Benign",
            evidence_entries=LOOKED_UP,
            isr_reports={"static": _isr(claims=3)},
            sandbox_report=None,
        )

        assert decision == ("Suspicious", UNREAD_REASON)
        assert UNREAD_REASON.startswith("inconclusive: ")

    def test_the_other_verdicts_pass_through_untouched(self) -> None:
        for verdict in ("Malware", "Suspicious"):
            assert verdict_for_run(
                verdict,
                evidence_entries=LOOKED_UP,
                isr_reports={"static": _isr()},
                sandbox_report=None,
            ) == (verdict, "")

    def test_a_run_that_did_no_more_than_open_keeps_its_own_reason(self) -> None:
        assert verdict_for_run(
            "Benign", evidence_entries=IDENTITY, isr_reports={}, sandbox_report=None
        ) == (
            "Suspicious",
            INCONCLUSIVE_REASON,
        )

    def test_a_sample_read_after_the_verdict_is_told_so(self) -> None:
        """The evidence-only static provider answers in the report stage."""
        late = [*LOOKED_UP, _of_kind("capability_rules", 9, stage="report")]

        assert corrected_reasons([UNREAD_REASON], LOOKED_UP, sandbox_report=None) == [UNREAD_REASON]
        assert corrected_reasons([UNREAD_REASON], late, sandbox_report=None) == [
            UNREAD_BEFORE_THE_VERDICT_REASON
        ]
        assert {UNREAD_REASON, UNREAD_BEFORE_THE_VERDICT_REASON} <= set(INCONCLUSIVE_REASONS)

    @pytest.mark.parametrize("reason", [UNREAD_REASON, UNREAD_BEFORE_THE_VERDICT_REASON])
    def test_the_report_and_its_exports_read_it_as_inconclusive(self, reason: str) -> None:
        from malspark.reporting.builder import MalwareReportBuilder
        from malspark.reporting.models import FileHashes, MalwareReport, SampleIdentity
        from malspark.reporting.renderers.markdown import MarkdownRenderer

        report = MalwareReportBuilder.apply_fallback_narrative(
            MalwareReport(
                identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64), file_type="pe"),
                verdict="Suspicious",
                degraded_mode=True,
                degradation_reasons=[reason],
            )
        )

        rendered = MarkdownRenderer().render(report)
        assert reason in rendered
        assert "This analysis is inconclusive" in rendered


class TestARunWithNoAnalysisAtAll:
    def _state(self, **fields: Any) -> dict[str, Any]:
        return {
            "reports": {"static": "[ERROR] static analyst failed (APIStatusError)"},
            "isr_reports": {},
            "judge_report": "[ERROR] Judge failed (APIStatusError): Error code: 402 - payment",
            **fields,
        }

    def test_every_analyst_failed_and_the_judge_never_answered(self) -> None:
        message = absent_analysis_message(self._state())

        assert message.startswith("no analysis was produced")
        assert "APIStatusError" in message
        assert "402" in message, "the operator reads the provider's status, not a verdict"

    def test_the_message_carries_none_of_the_providers_body(self) -> None:
        """Only the class and the status: a body can quote back a credential."""
        state = self._state(
            judge_report=(
                "[ERROR] Judge failed (APIStatusError): Error code: 401 - "
                "{'error': {'message': 'invalid api key sk-live-abcdef'}}"
            )
        )

        assert "sk-live-abcdef" not in absent_analysis_message(state)

    def test_one_analyst_that_answered_keeps_the_degraded_path(self) -> None:
        state = self._state(reports={"static": "The sample is packed and resolves imports."})

        assert absent_analysis_message(state) == ""

    def test_a_claim_without_prose_also_keeps_the_degraded_path(self) -> None:
        state = self._state(isr_reports={"static": _isr()})

        assert absent_analysis_message(state) == ""

    def test_a_judge_that_answered_is_an_analysis_however_thin(self) -> None:
        state = self._state(judge_report="Analyzed negotiation history and expert reports.")

        assert absent_analysis_message(state) == ""

    def test_a_verdict_stage_that_never_ran_is_also_a_non_answer(self) -> None:
        """The question is whether there is a verdict, not whether one failed.

        A verdict stage carrying a ``when`` that declines never enters the
        judge node, so nothing writes the failure string and nothing writes a
        decision — and such a run used to take the ordinary completion path
        and publish a report for an analysis nobody performed.
        """
        state = {"reports": {"static": "[ERROR] static analyst failed"}, "isr_reports": {}}

        message = absent_analysis_message(state)

        assert message.startswith("no analysis was produced")
        assert "no verdict was produced" in message

    def test_a_blank_judge_report_is_a_non_answer_too(self) -> None:
        state = self._state(judge_report="   ")

        assert absent_analysis_message(state).startswith("no analysis was produced")

    def test_a_decision_without_a_judge_report_still_counts_as_an_answer(self) -> None:
        """A verdict is a verdict whichever field of the state carries it."""
        state = self._state(judge_report="", final_decision="Suspicious")

        assert absent_analysis_message(state) == ""

    def test_a_report_stage_that_raised_keeps_its_own_message(self) -> None:
        """That run fails too, through the check that knows what raised."""
        state = self._state(report_error="ValueError: boom")

        assert absent_analysis_message(state) == ""

    def test_a_revised_report_counts_as_an_answer(self) -> None:
        state = self._state(revised_reports={"static": "Revised: the sample is packed."})

        assert absent_analysis_message(state) == ""


class TestTheEvidenceTheVerdictStageCouldNotSee:
    """The evidence-only static provider's passes land after the verdict.

    capa and YARA have no tool loop, so ``report_node`` collects their bundle
    and writes their ledger entries there — after ``verdict_for_run`` has
    already read an empty ledger. The verdict stays where the judge's answer
    put it; the sentence stops claiming nothing was analysed.
    """

    def test_a_run_that_did_record_evidence_gets_the_narrower_sentence(self) -> None:
        from malspark.pipeline.outcome import NO_CLAIMS_REASON, corrected_reasons

        corrected = corrected_reasons(
            [INCONCLUSIVE_REASON, "analyst failures: static"], [object()], sandbox_report=None
        )

        assert corrected == [NO_CLAIMS_REASON, "analyst failures: static"]

    def test_a_run_with_no_evidence_keeps_the_sentence_it_had(self) -> None:
        from malspark.pipeline.outcome import corrected_reasons

        assert corrected_reasons([INCONCLUSIVE_REASON], [], sandbox_report=None) == [
            INCONCLUSIVE_REASON
        ]

    def test_the_report_reads_either_sentence_as_inconclusive(self) -> None:
        from malspark.pipeline.outcome import NO_CLAIMS_REASON
        from malspark.reporting.builder import MalwareReportBuilder
        from malspark.reporting.models import FileHashes, MalwareReport, SampleIdentity
        from malspark.reporting.renderers.markdown import MarkdownRenderer

        report = MalwareReportBuilder.apply_fallback_narrative(
            MalwareReport(
                identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64), file_type="pe"),
                verdict="Suspicious",
                degraded_mode=True,
                degradation_reasons=[NO_CLAIMS_REASON],
            )
        )

        findings = MarkdownRenderer().render(report).split("## 1. Key findings", 1)[1]
        assert "This analysis is inconclusive" in findings.split("## 2.", 1)[0]


class TestTheWorkerFailsSuchAJob:
    def test_the_raise_sits_above_everything_that_persists_a_report(self) -> None:
        """The claim worth pinning is the order.

        A report written before the check would be a published result for a
        run nobody performed, which is the whole finding. Read off the module
        source because exercising ``run_analysis`` needs a database, Redis and
        a sample.
        """
        import inspect

        from app.worker import analysis_worker

        source = inspect.getsource(analysis_worker._store_the_finished_run)
        raised = source.index("raise AbsentAnalysisError")

        # The transaction that stores the report and completes the job.
        assert raised < source.index("_store_the_completion,"), "no report is stored first"
        assert raised < source.index('"phase_change", {"phase": "reporting"}')
        stored = inspect.getsource(analysis_worker._store_the_completion)
        assert "await _store_the_report(" in stored and 'status="completed"' in stored
        assert "_store_the_completion" not in inspect.getsource(analysis_worker.run_analysis)

    def test_the_failure_path_writes_the_reason_to_the_job_row(self) -> None:
        """Through a session of its own, and as a reason rather than a message.

        The row is written by ``mark_job_failed``, which opens a new session:
        the one the run was writing through is the one a terminated backend
        leaves unusable. What it writes is ``failure_reason`` — the class of
        the exception and the error id — because ``job.error_message`` is
        published on ``JobResponse``.
        """
        import inspect

        from app.worker import analysis_worker

        source = inspect.getsource(analysis_worker.run_analysis)
        caught = source[source.index("\n    except Exception as exc:") :].split("finally:")[0]
        assert "_end_the_failed_run(run, exc)" in caught
        handler = inspect.getsource(analysis_worker._end_the_failed_run)

        assert "failure_reason(" in handler, "the row carries a reason, not a message"
        assert "mark_job_failed(" in handler, "and it is written on a session of its own"
        assert "db." not in handler, "the failure path must not reach for the run's own session"

    def test_the_reason_carries_the_class_and_the_id_and_nothing_else(self) -> None:
        from app.worker.analysis_worker import AbsentAnalysisError, failure_reason

        assert failure_reason(ValueError("/srv/samples/x.exe is missing"), "abc") == (
            "ValueError (error id abc)"
        )
        # The exceptions whose sentence this module wrote itself.
        absent = AbsentAnalysisError("no analysis was produced: ... (APIStatusError 402)")
        assert failure_reason(absent, "abc").startswith("no analysis was produced")
        assert failure_reason(absent, "abc").endswith("(error id abc)")

    def test_a_sentence_this_module_wrote_reaches_the_operator_whole(self) -> None:
        """The two attached-report refusals are answers, not stack traces."""
        from app.worker.analysis_worker import StatedFailure, failure_reason

        stated = StatedFailure("The attached sandbox report does not belong to this sample.")
        assert failure_reason(stated, "abc") == (
            "The attached sandbox report does not belong to this sample. (error id abc)"
        )

    def test_the_absent_run_is_its_own_error_class(self) -> None:
        """Its own class so the handler above cannot be reached by accident."""
        from app.worker.analysis_worker import AbsentAnalysisError, StatedFailure

        assert issubclass(AbsentAnalysisError, StatedFailure)
        assert issubclass(StatedFailure, Exception)
        error = AbsentAnalysisError("no analysis was produced: ... (APIStatusError 402)")
        assert f"{type(error).__name__}: {error}".startswith("AbsentAnalysisError: ")

    def test_every_worded_refusal_in_the_module_is_a_stated_failure(self) -> None:
        """A sentence raised as a bare exception would be swallowed by its class.

        Read off the source: a ``raise`` whose argument is a sentence — more
        than three words of prose — belongs to the class that keeps sentences,
        or to one of its subclasses. Neither edge of the older form is left:
        it matched the name ``StatedFailure`` literally, so a correct raise of
        ``AbsentAnalysisError`` would have failed it, and it keyed on a
        trailing full stop, so a sentence without one walked past.
        """
        import ast
        import inspect

        from app.worker import analysis_worker
        from app.worker.analysis_worker import StatedFailure

        def keeps_its_message(name: str) -> bool:
            raised = getattr(analysis_worker, name, None)
            return isinstance(raised, type) and issubclass(raised, StatedFailure)

        tree = ast.parse(inspect.getsource(analysis_worker))
        # An exception class's own body is about how it is built, not about how
        # a job ended.
        for node in list(ast.walk(tree)):
            if isinstance(node, ast.ClassDef):
                node.body = []
        inspected: list[str] = []
        worded: list[str] = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Raise) or not isinstance(node.exc, ast.Call):
                continue
            if not node.exc.args:
                continue
            first = node.exc.args[0]
            # Only a message written at the raise: a message computed elsewhere
            # — ``RuntimeError(report_error or "…")`` carries a pipeline
            # exception's own words — is exactly what must *not* be promoted
            # into a class that publishes it.
            if not isinstance(first, ast.Constant | ast.JoinedStr):
                continue
            raised = getattr(node.exc.func, "id", "") or getattr(node.exc.func, "attr", "")
            said = " ".join(
                part.value
                for part in ast.walk(first)
                if isinstance(part, ast.Constant) and isinstance(part.value, str)
            ).strip()
            if len(said.split()) <= 3:
                # A word or two is a diagnosis for the log, not a sentence for
                # an operator; those travel as their class name and the id.
                continue
            inspected.append(f"{raised}: {said[:40]}")
            if not keeps_its_message(raised):
                worded.append(f"{raised}: {said[:60]}")
        # A guard that inspected nothing passes for the wrong reason.
        assert inspected, "no worded raise was found in the module at all"
        assert worded == [], worded

    def test_the_guard_sees_a_subclass_and_a_sentence_without_a_full_stop(self) -> None:
        """The two edges the older form of the guard had, pinned.

        Checked against a sample of source rather than by reading the guard
        twice: ``AbsentAnalysisError`` is a correct worded raise and must pass,
        and a bare ``RuntimeError`` with an unpunctuated sentence must not.
        """
        import ast

        from app.worker.analysis_worker import AbsentAnalysisError, StatedFailure

        sample = ast.parse(
            'raise AbsentAnalysisError("no analysis was produced by this run")\n'
            'raise RuntimeError("the configured provider refused every request")\n'
        )
        by_name = {"AbsentAnalysisError": AbsentAnalysisError, "RuntimeError": RuntimeError}
        verdicts = {}
        for node in ast.walk(sample):
            if isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call):
                name = getattr(node.exc.func, "id", "")
                raised = by_name[name]
                verdicts[name] = issubclass(raised, StatedFailure)
        assert verdicts == {"AbsentAnalysisError": True, "RuntimeError": False}


class TestWhatAStatedFailureMaySay:
    """The class publishes its message, so it marks one it cannot vouch for.

    Marked rather than refused: raising here would replace the failure being
    reported with a failure about reporting it, inside whatever ``except``
    built it. The job says the class name in that case, exactly as it does for
    every other exception, and the sentence goes to the log under the error id.
    """

    def test_a_path_is_not_an_authored_sentence(self) -> None:
        from app.worker.analysis_worker import StatedFailure, failure_reason

        stated = StatedFailure("the sample at /srv/malspark/data/samples/aa/sample.exe was refused")
        assert stated.publishable is False
        assert failure_reason(stated, "abc") == "StatedFailure (error id abc)"

    def test_a_secret_shaped_value_is_not_either(self) -> None:
        from app.worker.analysis_worker import StatedFailure, failure_reason
        from tests.credential_shapes import prefixed_key

        secret = prefixed_key("sk-")
        stated = StatedFailure(f"the provider refused the call: api_key={secret}")
        assert stated.publishable is False
        assert secret not in failure_reason(stated, "abc")

    def test_a_drivers_own_words_are_not_promoted_into_one(self) -> None:
        """``StatedFailure(str(exc))`` is the shape the contract exists against."""
        from app.worker.analysis_worker import StatedFailure, failure_reason

        driver_error = OSError("could not open /etc/malspark/credentials.toml")
        stated = StatedFailure(str(driver_error))
        assert stated.publishable is False
        assert "/etc/malspark" not in failure_reason(stated, "abc")

    def test_the_sentence_still_reaches_the_log_under_the_error_id(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        import logging

        from app.worker.analysis_worker import StatedFailure, failure_reason

        stated = StatedFailure("the sample at /srv/malspark/data/samples/aa/sample.exe was refused")
        with caplog.at_level(logging.ERROR):
            failure_reason(stated, "abc123")

        said = " ".join(record.getMessage() for record in caplog.records)
        assert "abc123" in said
        assert "/srv/malspark" in said, "the operator's own log keeps what the API may not"

    def test_the_sentences_this_module_raises_are_accepted(self) -> None:
        from app.worker.analysis_worker import AbsentAnalysisError, StatedFailure

        assert StatedFailure(
            "The attached sandbox report does not belong to this sample."
        ).publishable
        assert StatedFailure(
            "A sandbox report is attached to this job, but the configured "
            "sandbox provider ('mock') cannot accept an uploaded report."
        ).publishable
        assert AbsentAnalysisError(
            "no analysis was produced: every analyst failed and the judge did "
            "not answer (APIStatusError 402)"
        ).publishable

    def test_every_sentence_this_module_raises_is_publishable(self) -> None:
        """The check CI performs so a job never has to.

        Walks each ``raise`` of a ``StatedFailure`` in the module, rebuilds the
        sentence as it is written — an f-string's placeholders stand in for the
        values they interpolate — and asserts the publisher's scrubber would
        leave it alone. A worded refusal added later with a path in it fails
        here rather than in somebody's run.
        """
        import ast
        import inspect

        from app.worker import analysis_worker
        from app.worker.analysis_worker import StatedFailure, is_publishable

        def written(node: ast.expr) -> str:
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                return node.value
            if isinstance(node, ast.JoinedStr):
                # ``{provider!r}`` stands for whatever it interpolates; what is
                # under test is the sentence around it.
                return "".join(
                    part.value if isinstance(part, ast.Constant) else "'placeholder'"
                    for part in node.values
                )
            return ""

        source = inspect.getsource(analysis_worker)
        checked: list[str] = []
        for node in ast.walk(ast.parse(source)):
            if not isinstance(node, ast.Raise) or not isinstance(node.exc, ast.Call):
                continue
            name = getattr(node.exc.func, "id", "")
            raised = getattr(analysis_worker, name, None)
            if not (isinstance(raised, type) and issubclass(raised, StatedFailure)):
                continue
            if not node.exc.args:
                continue
            sentence = written(node.exc.args[0])
            if not sentence:
                # Not written at the raise — ``AbsentAnalysisError(absent)``
                # carries a sentence ``pipeline.outcome`` composed, which its
                # own tests cover.
                continue
            checked.append(sentence)
            assert is_publishable(sentence), sentence
        assert checked, "no worded StatedFailure was found to check"


class TestWhatTheReaderIsTold:
    def _inconclusive_report(self) -> Any:
        from malspark.reporting.models import FileHashes, MalwareReport, SampleIdentity

        return MalwareReport(
            identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64), file_type="pe"),
            verdict="Suspicious",
            overall_confidence=0.1,
            degraded_mode=True,
            degradation_reasons=[INCONCLUSIVE_REASON],
        )

    def test_the_key_findings_say_inconclusive_rather_than_classified(self) -> None:
        from malspark.reporting.builder import MalwareReportBuilder
        from malspark.reporting.renderers.markdown import MarkdownRenderer

        report = MalwareReportBuilder.apply_fallback_narrative(self._inconclusive_report())
        findings = (
            MarkdownRenderer().render(report).split("## 1. Key findings", 1)[1].split("## 2.")[0]
        )

        assert "This analysis is inconclusive" in findings
        assert "classified as" not in findings.lower()
        assert report.executive_summary == ""

    def test_an_ordinary_run_says_no_summary_was_written(self) -> None:
        from malspark.reporting.builder import MalwareReportBuilder
        from malspark.reporting.models import FileHashes, MalwareReport, SampleIdentity
        from malspark.reporting.renderers.markdown import MarkdownRenderer

        report = MalwareReportBuilder.apply_fallback_narrative(
            MalwareReport(
                identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64), file_type="pe"),
                verdict="Malware",
                overall_confidence=0.8,
            )
        )
        findings = MarkdownRenderer().render(report).split("## 1. Key findings", 1)[1]

        assert "No summary was written: no report model ran." in findings
        assert "inconclusive" not in findings.split("## 2.", 1)[0]

    def test_the_header_carries_the_reason(self) -> None:
        """The degraded banner is where a reader meets it, not a JSON field."""
        from malspark.reporting.renderers.markdown import MarkdownRenderer

        markdown = MarkdownRenderer().render(self._inconclusive_report())

        assert INCONCLUSIVE_REASON in markdown

    def test_the_judge_is_told_that_an_empty_run_is_not_benign(self) -> None:
        from malspark.agents.judge_agent import JUDGE_VERDICT_SYSTEM

        assert "Each verdict is a finding, and none is a default" in JUDGE_VERDICT_SYSTEM
        assert (
            "say so and return Suspicious: an empty report is not a clean sample"
            in JUDGE_VERDICT_SYSTEM
        )

    def test_the_judge_is_told_what_malware_and_benign_rest_on(self) -> None:
        from malspark.agents.judge_agent import VERDICT_WORDS_RULE

        assert (
            "Malware: the evidence shows malicious behaviour or malicious code of the sample."
        ) in VERDICT_WORDS_RULE
        assert (
            "Benign: the sample was examined and nothing observed of it points to malicious "
            "behaviour."
        ) in VERDICT_WORDS_RULE

    def test_the_judge_is_told_what_suspicious_rests_on(self) -> None:
        """An open point is a limit; Suspicious names something observed of the sample."""
        from malspark.agents.judge_agent import JUDGE_VERDICT_SYSTEM, VERDICT_WORDS_RULE

        assert JUDGE_VERDICT_SYSTEM.count(VERDICT_WORDS_RULE) == 1
        assert (
            "Suspicious: something observed of the sample points to malicious behaviour and is "
            "not settled."
        ) in VERDICT_WORDS_RULE
        limits = VERDICT_WORDS_RULE.split("An open point is no such observation. ")[1]
        limits = limits.split("are limits. State them, let them lower your confidence")[0]
        for open_point in (
            "A check nobody made",
            "a path that was not run",
            "an origin nobody confirmed",
            "an oddity that says nothing about behaviour",
            "activity the record does not tie to the sample",
            "an ability or act that the program's own function explains and that was not seen to "
            "do harm",
        ):
            assert open_point in limits
        assert "and return Benign where nothing else is left" in VERDICT_WORDS_RULE

    def test_what_could_not_be_read_in_the_sample_is_no_limit(self) -> None:
        """A packed layer is something observed of the sample, unlike a check nobody made."""
        from malspark.agents.judge_agent import VERDICT_WORDS_RULE

        assert (
            "a packed layer or an encrypted payload, is an observation and not a limit"
            in VERDICT_WORDS_RULE
        )
