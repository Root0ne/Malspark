"""A second source is a record of the sample's own tree that wrote, created or started the value.

An outside process's activity, a registry read and a command line that only
mentions a value confirm nothing, and a refusal names the record that holds the
value so and why it does not count, as the judge is told before it keeps one; a
judge's bare file name is every recorded file of that name; and a flow of a
process one of the sample's processes acted on stays outside the tree, with
that link stated for the judge.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

import pytest

from malspark.agents.run_evidence_corpus import RunEvidenceCorpus, beside_key
from malspark.pipeline.nodes import judge_sandbox_facts
from malspark.pipeline.validation import (
    UNATTRIBUTED_INDICATOR_CODE,
    unattributed_indicator_violations,
)
from malspark.providers import sandbox_tools
from malspark.reporting.builder import MalwareReportBuilder, build_consolidated_iocs
from malspark.reporting.ledger_projection import value_key
from malspark.reporting.misp import build_misp_attributes
from malspark.reporting.models import (
    DynamicBehavior,
    EvidenceSection,
    FileHashes,
    JudgeIndicator,
    MalwareReport,
    PersistenceMechanism,
    ProcessNode,
    RegistryMod,
    SampleIdentity,
    SecondSourceRead,
    StaticAnalysis,
    StringIOC,
)
from malspark.reporting.renderers.stix_renderer import (
    ExtendedSTIXRenderer,
    SecondSources,
    corroborating_values,
    indicator_pattern,
    judge_value_answer,
    publishes,
    sandbox_facts_for_the_judge,
    second_source,
    second_source_reads,
    second_source_refusal_parts,
)
from malspark.schemas.evidence import EvidenceCounter, LedgerEntry, build_entry
from malspark.schemas.isr_models import AgentISR, Artifact
from malspark.schemas.sandbox_report import triage_overview_to_sandbox_report
from malspark.schemas.stix_models import Bundle, Indicator
from tests.linear_cost import assert_scales
from tests.unit._ledger_helpers import entry as ledger_entry
from tests.unit._ledger_helpers import ledger_from_sandbox

KEY = "HKEY_CURRENT_USER\\Software\\ExampleVendor7731"
WRITTEN = "C:\\ProgramData\\Vendor7731\\cache.bin"
IMAGE = "C:\\ProgramData\\Vendor7731\\helper7731.exe"
OUTSIDE = "no: the publish rule matched pid 99 to a listed process outside the sample's"


def _tree(**over: Any) -> list[ProcessNode]:
    return [
        ProcessNode(
            pid=100,
            name="sample.exe",
            children=[ProcessNode(pid=200, name="child7731.exe", **over)],
        ),
        ProcessNode(pid=99, name=IMAGE),
    ]


def _report(strings: list[Any] = (), judge: list[Any] = (), **dynamic: Any) -> MalwareReport:
    persistence = dynamic.pop("persistence", [])
    report = MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64), file_name="sample.exe"),
        verdict="Malware",
        overall_confidence=0.9,
        malware_category="loader",
        static=StaticAnalysis(interesting_strings=list(strings)),
        dynamic=DynamicBehavior(**{"process_tree": _tree(), **dynamic}),
        persistence=persistence,
        judge_indicators=list(judge),
    )
    report.consolidated_iocs = build_consolidated_iocs(report)
    return report


def _confirmed(report: MalwareReport, value: str, *, path: bool = False) -> bool:
    return bool(second_source(value, corroborating_values(report), path=path))


def _write(pid: int, path: str = WRITTEN) -> dict[str, Any]:
    return {"operation": "write", "path": path, "pid": pid}


class TestWhoseRecordItIs:
    @pytest.mark.parametrize(("pid", "held"), [(200, True), (99, False)])
    def test_a_file_the_tree_wrote_confirms_and_another_process_s_does_not(
        self, pid: int, held: bool
    ) -> None:
        assert _confirmed(_report(file_operations=[_write(pid)]), WRITTEN, path=True) is held

    def test_a_record_naming_no_process_confirms_nothing(self) -> None:
        op = {"operation": "write", "path": WRITTEN}
        assert not _confirmed(_report(file_operations=[op]), WRITTEN, path=True)

    def test_an_outside_process_s_image_is_not_the_sample_s_doing(self) -> None:
        report = _report([StringIOC(kind="path", value=IMAGE)])

        assert not _confirmed(report, IMAGE, path=True)
        assert _confirmed(report, "child7731.exe")
        assert not [
            o
            for o in ExtendedSTIXRenderer().render(report).objects
            if "helper7731" in str(getattr(o, "pattern", ""))
        ]

    @pytest.mark.parametrize(
        ("operation", "pid", "held"),
        [
            ("modify", "200", True),
            ("create", "200", True),
            ("query", "200", False),
            ("delete", "200", False),
            ("modify", "99", False),
        ],
    )
    def test_a_registry_key_is_confirmed_by_a_write_of_the_tree_alone(
        self, operation: Any, pid: str, held: bool
    ) -> None:
        mod = RegistryMod(hive="HKCU", key=KEY, value_name="cfg", operation=operation, pids=[pid])
        report = _report(registry_mods=[mod])

        assert _confirmed(report, KEY) is held
        assert _confirmed(report, KEY.replace("HKEY_CURRENT_USER", "HKCU")) is held
        assert _confirmed(report, f"{KEY}\\cfg") is held

    def test_a_command_line_that_mentions_a_value_confirms_nothing(self) -> None:
        report = _report(process_tree=_tree(command_line=f'reg query "{KEY}"'))
        assert not _confirmed(report, KEY)

    @pytest.mark.parametrize(("pids", "held"), [(["200"], True), (["99"], False), ([], False)])
    def test_an_autorun_s_payload_answers_for_who_registered_it(
        self, pids: list[str], held: bool
    ) -> None:
        run = PersistenceMechanism(kind="registry_run", target=KEY, payload=WRITTEN, pids=pids)
        assert _confirmed(_report(persistence=[run]), WRITTEN, path=True) is held


def _entry(tool: str, answer: Any) -> LedgerEntry:
    return build_entry(
        entry_id="ev_0001",
        seq=1,
        agent="dynamic",
        tool=tool,
        args={},
        server=None,
        output=json.dumps(answer),
    )


def _cited(
    tool: str, answer: Any, value: str, kind: str = "path", **dynamic: Any
) -> tuple[MalwareReport, list[SecondSourceRead]]:
    """A report whose analyst cites one entry, and what the build records of that entry."""
    report = _report([StringIOC(kind=kind, value=value)], **dynamic)
    report.sections = [
        EvidenceSection(
            key="k", title="x", source="artifact:dynamic", evidence_ids=["ev_0001"], text="x"
        )
    ]
    report.second_source_reads = second_source_reads(report, [_entry(tool, answer)])
    return report, report.second_source_reads


def _reads(tool: str, answer: Any, value: str, kind: str = "path", **dynamic: Any) -> list[str]:
    _, reads = _cited(tool, answer, value, kind, **dynamic)
    return [held for read in reads for held in read.holds]


def _sandbox(
    api: str, value: str, *pids: int, argument: str = "ServerName", named: bool = True
) -> dict[str, Any]:
    """A sandbox report in which each process of ``pids`` made one call naming ``value``."""
    names = {100: "sample.exe", 200: "child7731.exe", 99: IMAGE}
    call = {"api": api, "arguments": [{"name": argument, "value": value}]}
    processes = [
        {"pid": pid, "calls": [call], **({"process_name": names[pid]} if named else {})}
        for pid in pids
    ]
    return {"behavior": {"processes": processes}}


class TestWhatACitedSandboxAnswerHolds:
    @pytest.mark.parametrize(("pid", "held"), [(200, True), (99, False)])
    def test_a_dropped_file_s_row_counts_by_its_writer(self, pid: int, held: bool) -> None:
        answer = {"dropped": [{"path": WRITTEN, "pids": [pid]}], "total": 1}
        assert bool(_reads("sandbox_dropped_files", answer, WRITTEN)) is held

    @pytest.mark.parametrize(
        ("operation", "held"), [("modify", True), ("query", False), ("delete", False)]
    )
    def test_a_registry_row_counts_by_what_was_done(self, operation: str, held: bool) -> None:
        answer = {"registry": [{"key": KEY, "operation": operation, "pids": ["200"]}]}
        assert bool(_reads("sandbox_registry_ops", answer, KEY, "registry")) is held

    def test_the_other_name_of_the_hive_is_the_same_key(self) -> None:
        answer = {"registry": [{"key": KEY, "operation": "modify", "pids": ["200"]}]}
        asked = KEY.replace("HKEY_CURRENT_USER", "HKCU")
        assert _reads("sandbox_registry_ops", answer, asked, "registry") == [asked.lower()]

    def test_a_command_line_in_a_row_of_the_tree_counts_for_nothing(self) -> None:
        answer = {"processes": [{"pid": 200, "name": "child7731.exe", "command_line": WRITTEN}]}
        assert not _reads("sandbox_processes", answer, WRITTEN)

    @pytest.mark.parametrize("named", [True, False])
    @pytest.mark.parametrize(
        ("api", "pids", "held"),
        [
            ("InternetConnectA", (200,), True),
            ("InternetConnectA", (100, 200), True),
            ("InternetConnectA", (99,), False),
            # Its one row holds the first call's arguments, which may be the other process's.
            ("InternetConnectA", (99, 200), False),
            ("RegQueryValueExW", (200,), False),
        ],
    )
    def test_a_call_counts_where_it_acts_and_every_caller_is_the_tree_s(
        self, api: str, pids: tuple[int, ...], held: bool, named: bool
    ) -> None:
        value = "c2.example7731.com"
        answer = sandbox_tools.sandbox_api_calls(_sandbox(api, value, *pids, named=named))

        assert answer["apis"][0]["processes"]
        assert bool(_reads("sandbox_api_calls", answer, value, "domain")) is held

    def test_a_path_among_a_call_s_arguments_is_read_with_its_escapes(self) -> None:
        report = _sandbox("CopyFileW", WRITTEN, 200, argument="NewFileName")
        answer = sandbox_tools.sandbox_api_calls(report)

        assert _reads("sandbox_api_calls", answer, WRITTEN)

    @pytest.mark.parametrize(
        ("callers", "held"),
        [
            ({"processes": {"200": 3}}, True),
            ({"processes": {"200": 3, "99": 1}}, False),
            ({"processes": ["child7731.exe"], "process_count": 1}, True),
            ({"processes": ["child7731.exe"], "process_count": 2}, False),
        ],
    )
    def test_callers_are_read_as_names_or_as_counts_by_number(
        self, callers: dict[str, Any], held: bool
    ) -> None:
        value = "c2.example7731.com"
        row = {"api": "InternetConnectA", "first_args": value, **callers}

        assert bool(_reads("sandbox_api_calls", {"apis": [row]}, value, "domain")) is held

    @pytest.mark.parametrize(("pid", "held"), [(200, True), (99, False)])
    def test_a_mutex_counts_by_the_process_that_made_it(self, pid: int, held: bool) -> None:
        name = "ExampleMutex7731"
        report = _sandbox("CreateMutexW", name, pid, argument="MutexName")
        answer = sandbox_tools.sandbox_mutexes(report)

        assert answer["pids"] == {name: [str(pid)]}
        assert bool(_reads("sandbox_mutexes", answer, name, "mutex")) is held

    @pytest.mark.parametrize(
        ("fields", "held"),
        [
            ({"ProcessId": "200", "TargetObject": KEY}, True),
            ({"ProcessId": "99", "TargetObject": KEY}, False),
            ({"Image": "C:\\x\\child7731.exe", "TargetObject": KEY}, True),
            ({"Image": "C:\\x\\other7731.exe", "TargetObject": KEY}, False),
            ({"ProcessId": "200", "CommandLine": f"reg query {KEY}"}, False),
            ({"ProcessId": "200", "ParentCommandLine": f"reg query {KEY}"}, False),
            ({"ProcessId": "200", "EventType": "DeleteValue", "TargetObject": KEY}, False),
            ({"TargetObject": KEY}, False),
        ],
    )
    def test_an_event_a_rule_matched_counts_by_its_process_and_its_act(
        self, fields: dict[str, str], held: bool
    ) -> None:
        answer = {"matches": [{"rule": "r7731", "title": "t", "matched_fields": fields}]}

        assert bool(_reads("sigma_match_sandbox", answer, KEY, "registry")) is held

    @pytest.mark.parametrize(("pid", "held"), [(200, True), (99, False)])
    def test_a_signature_s_description_is_no_act_of_the_indicators_under_it(
        self, pid: int, held: bool
    ) -> None:
        indicators = [{"pid": pid, "ioc": WRITTEN}]
        row = {"name": "x", "description": "Reads and deletes files", "indicators": indicators}

        assert bool(_reads("sandbox_signatures", {"signatures": [row]}, WRITTEN)) is held

    def test_what_the_sandbox_extracted_names_no_process_and_still_counts(self) -> None:
        answer = {
            "section": "extracted",
            "items": [
                {"id": "ext:0", "fields": {"ransom_note": {"emails": ["a@example7731.com"]}}}
            ],
        }
        assert _reads("sandbox_items", answer, "a@example7731.com", "email")

    def test_a_tool_that_declares_nothing_is_read_but_for_a_process_listed_outside(self) -> None:
        assert _reads("never_declared_box", {"rows": [{"pid": 7, "path": WRITTEN}]}, WRITTEN)
        assert _reads("never_declared_box", {"rows": [{"path": WRITTEN}]}, WRITTEN)
        assert not _reads("never_declared_box", {"rows": [{"pid": 99, "path": WRITTEN}]}, WRITTEN)

    def test_a_listing_that_names_no_process_of_the_sample_places_nothing_outside(self) -> None:
        answer = {"rows": [{"pid": 99, "path": WRITTEN}]}
        listing = [ProcessNode(pid=99, name=IMAGE)]

        assert _reads("never_declared_box", answer, WRITTEN, process_tree=listing)

    def test_reading_an_answer_costs_its_length(self) -> None:
        report = _report([StringIOC(kind="path", value=WRITTEN)])
        report.sections = [
            EvidenceSection(
                key="k", title="x", source="artifact:dynamic", evidence_ids=["ev_0001"], text="x"
            )
        ]

        def _answer(rows: int) -> LedgerEntry:
            row = {"operation": "write", "path": f"{WRITTEN}x", "pid": 99}
            return _entry("sandbox_items", {"section": "files", "items": [row] * rows})

        assert_scales(_answer, 500, lambda entry: second_source_reads(report, [entry]))


COMMAND = f'schtasks /create /tn x /tr "{WRITTEN}"'
COMMAND_LINE = (
    "the sandbox records it only in the command line of child7731.exe (pid 200), "
    "which may only mention it"
)
# The same record where another holder stands beside it.
COMMAND_LINE_TOO = COMMAND_LINE.replace(" only in ", " in ")
UNCITED = (
    "sandbox_dropped_files (ev_0001) holds it, "
    "and an entry confirms a value only where a claim cites it"
)
NOT_ITS_TREE = "which the publish rule does not place in the sample's process tree"
NOT_AN_ACT = "which the publish rule does not count as writing or creating or contacting it"


def _data(pid: str, operation: Any = "modify") -> RegistryMod:
    return RegistryMod(
        hive="HKCU", key=KEY, value_name="cfg", new_value=WRITTEN, operation=operation, pids=[pid]
    )


def _published(report: MalwareReport, value: str) -> str:
    (said,) = [str(row.published) for row in report.consolidated_iocs if row.value == value]
    return said


class TestWhatStandsBesideAnAnswer:
    """Nothing beside an answer changes how it is read, and an embedded document is read as one."""

    IMAGE_LINE = "[image content, image/png, 3 bytes; not shown as text]"

    def _read(self, tool: str, answer: Any, embedded: str = "") -> list[SecondSourceRead]:
        report, _ = _cited(tool, {}, WRITTEN)
        entry = _entry(tool, answer)
        corpus = RunEvidenceCorpus(100_000)
        corpus.remember(entry.id, tool, entry.output)
        if embedded:
            entry.embedded_text = f"[embedded text]\n{embedded}"
        # As the model reads it: the lines of the other blocks, then the embedded text.
        beside = "\n".join(part for part in (self.IMAGE_LINE, entry.embedded_text) if part)
        corpus.remember(beside_key(entry.id), tool, beside)
        return second_source_reads(report, [entry], corpus)

    @pytest.mark.parametrize(("pid", "held"), [(200, True), (99, False)])
    @pytest.mark.parametrize("embedded", [False, True], ids=["the answer", "a document"])
    def test_a_row_counts_by_its_process_wherever_it_stands(
        self, embedded: bool, pid: int, held: bool
    ) -> None:
        rows = {"dropped": [{"path": WRITTEN, "pids": [pid]}], "total": 1}
        reads = (
            self._read("sandbox_dropped_files", {"total": 0}, json.dumps(rows))
            if embedded
            else self._read("sandbox_dropped_files", rows)
        )

        assert [value for read in reads for value in read.holds] == [WRITTEN.lower()] * held
        assert [read.only_in for read in reads] == [
            {} if held else {"other_process": [WRITTEN.lower()]}
        ]

    @pytest.mark.parametrize(
        ("section", "held"), [("files", False), ("signatures", True), ("", True)]
    )
    @pytest.mark.parametrize("embedded", [False, True], ids=["the answer", "a document"])
    def test_a_document_that_names_its_section_is_read_as_that_section(
        self, embedded: bool, section: str, held: bool
    ) -> None:
        rows = {"section": section, "items": [{"path": WRITTEN}]}
        reads = (
            self._read("sandbox_items", {"total": 0}, json.dumps(rows))
            if embedded
            else self._read("sandbox_items", rows)
        )

        assert [bool(read.holds) for read in reads] == [held]
        assert [read.only_in for read in reads] == [
            {} if held else {"no_process": [WRITTEN.lower()]}
        ]

    @pytest.mark.parametrize(("tool", "held"), [("sandbox_dropped_files", False), ("look", True)])
    def test_an_embedded_text_without_rows_counts_where_the_answer_s_would(
        self, tool: str, held: bool
    ) -> None:
        (read,) = self._read(tool, {"total": 0}, f"It wrote {WRITTEN}")

        assert bool(read.holds) is held
        assert read.only_in == ({} if held else {"unread_answer": [WRITTEN.lower()]})


class TestARefusalNamesWhoHoldsTheValue:
    @pytest.mark.parametrize(
        ("dynamic", "said"),
        [
            ({"process_tree": _tree(command_line=COMMAND)}, COMMAND_LINE),
            (
                {"registry_mods": [_data("99")]},
                f"the sandbox records it only in a registry write, {NOT_ITS_TREE}",
            ),
            (
                {"registry_mods": [_data("200", "query")]},
                f"the sandbox records it only in a registry query, {NOT_AN_ACT}",
            ),
        ],
    )
    def test_the_sandbox_s_own_record_and_why_it_does_not_count(
        self, dynamic: dict[str, Any], said: str
    ) -> None:
        report = _report([StringIOC(kind="path", value=WRITTEN)], **dynamic)

        assert not publishes(_published(report, WRITTEN))
        assert said in _published(report, WRITTEN)

    def test_a_cited_entry_that_only_mentions_it_is_recorded_and_named(self) -> None:
        answer = {"processes": [{"pid": 200, "name": "child7731.exe", "command_line": WRITTEN}]}
        report, (read,) = _cited("sandbox_processes", answer, WRITTEN)
        report.consolidated_iocs = build_consolidated_iocs(report)

        assert (read.holds, read.only_in) == ([], {"command_line": [WRITTEN.lower()]})
        assert "(ev_0001) holds it only in a command line, which may only mention it" in (
            _published(report, WRITTEN)
        )

    def test_a_read_that_leaves_nothing_out_is_stored_as_it_was(self) -> None:
        read = SecondSourceRead(entry="ev_0001", tool="box", standing="observes", cited=True)
        assert "only_in" not in read.model_dump()

    def test_naming_the_records_costs_their_length(self) -> None:
        def _record(size: int) -> SecondSources:
            return SecondSources(mentions=(("command_line", "x", f"{WRITTEN.lower()}x " * size),))

        assert_scales(
            _record,
            16_000,
            lambda record: second_source_refusal_parts(WRITTEN, record, path=True),
        )


class TestTheJudgeIsAskedAboutAValueOnlyMentioned:
    SAMPLE = {"file_name": "sample.exe", "sha256": "a" * 64}

    def _fact(
        self,
        report: MalwareReport,
        kind: str,
        value: str,
        *entries: LedgerEntry,
        cited: Sequence[str] = (),
    ) -> str:
        fact = sandbox_facts_for_the_judge(
            None, report.dynamic, [], self.SAMPLE, ledger=entries, cited=cited
        )
        return str(fact(kind, value))

    @pytest.mark.parametrize(
        ("kind", "value"),
        [
            ("path", WRITTEN),
            ("registry", KEY),
            ("mutex", "ExampleMutex7731"),
            ("email", "operator@example7731.com"),
        ],
    )
    def test_its_answer_against_the_fact_decides(self, kind: str, value: str) -> None:
        judge = [JudgeIndicator(kind=kind, value=value)]
        report = _report(judge=judge, process_tree=_tree(command_line=f'x.exe "{value}"'))

        assert self._fact(report, kind, value) == COMMAND_LINE
        before = judge_value_answer(report, kind, value, corroborating_values(report))
        assert not publishes(before)
        assert COMMAND_LINE in before
        assert "its keep publishes nothing" in before

        asked = {
            "code": UNATTRIBUTED_INDICATOR_CODE,
            "subject": f"{kind}:{value_key(kind, value)}",
            "answered": "true",
        }
        report.run_summary = {"validation": {"unresolved": [asked]}}
        after = judge_value_answer(report, kind, value, corroborating_values(report))
        assert publishes(after), after
        assert COMMAND_LINE in after

    def test_an_entry_of_the_run_that_only_mentions_it_is_told_too(self) -> None:
        answer = {"processes": [{"pid": 200, "name": "child7731.exe", "command_line": WRITTEN}]}
        told = self._fact(_report(), "path", WRITTEN, _entry("sandbox_processes", answer))

        assert "(ev_0001) holds it only in a command line, which may only mention it" in told

    def test_a_value_a_record_of_the_tree_holds_is_not_asked_about(self) -> None:
        tree = _tree(command_line=COMMAND)
        held = _report(process_tree=tree, registry_mods=[_data("200")])
        answer = {"dropped": [{"path": WRITTEN, "pids": [200]}]}
        entry = _entry("sandbox_dropped_files", answer)
        listed = _report(process_tree=tree)

        assert self._fact(held, "path", WRITTEN) == ""
        assert self._fact(listed, "path", WRITTEN, entry, cited=["ev_0001"]) == ""
        # An entry no claim cites confirms nothing once the report is built either.
        assert self._fact(listed, "path", WRITTEN, entry) == f"{COMMAND_LINE_TOO}; {UNCITED}"

    def test_every_digest_the_run_holds_of_the_sample_is_not_asked_about(self) -> None:
        md5, sha1, other = "b" * 32, "c" * 40, "d" * 40
        report = _report(
            process_tree=_tree(command_line=f"x.exe {'a' * 64} {md5} {sha1} {other}"),
            file_operations=[{"operation": "write", "sha256": "a" * 64, "sha1": sha1, "pid": 200}],
        )
        known = {**self.SAMPLE, "digests": [md5.upper()]}
        fact = sandbox_facts_for_the_judge(None, report.dynamic, [], known)

        assert [fact("hash", one) for one in ("a" * 64, md5, sha1)] == ["", "", ""]
        assert fact("hash", other) == COMMAND_LINE

    def test_a_mailbox_is_a_question_of_its_own(self) -> None:
        mailbox = "operator@example7731.com"
        report = _report(process_tree=_tree(command_line=f"mail.exe {mailbox}"))
        bundle = Bundle(objects=[_judge_s(f"[email-addr:value = '{mailbox}']")])
        fact = sandbox_facts_for_the_judge(None, report.dynamic, [], self.SAMPLE)

        (asked,) = unattributed_indicator_violations(bundle, fact)

        assert (asked.code, asked.subject) == (UNATTRIBUTED_INDICATOR_CODE, f"email:{mailbox}")
        assert "which may only mention it" in asked.message

    def test_the_run_s_own_entries_and_citations_reach_the_question(self) -> None:
        md5, other = "b" * 32, "e" * 32
        counter = EvidenceCounter()
        processes = {"processes": [{"pid": 100, "name": "sample.exe"}]}
        rows = [{"pid": 100, "path": WRITTEN, "seen": [md5, other]}]
        ledger = [
            ledger_entry("sandbox_processes", processes, counter, agent="dynamic"),
            ledger_entry("never_declared_box", {"rows": rows}, counter, agent="dynamic"),
            ledger_entry("hashes", {"md5": md5, "sha256": "a" * 64}, counter),
        ]
        named = Artifact(kind="files", value=WRITTEN, evidence_ids=[ledger[1].id])
        citing = {"dynamic": AgentISR(agent_id="dynamic", domain="dynamic", artifacts=[named])}
        clause = (
            f"never_declared_box ({ledger[1].id}) holds it, and an entry confirms a value "
            "only where a claim cites it"
        )

        uncited = judge_sandbox_facts(ledger, {}, None, sample=self.SAMPLE)
        cited = judge_sandbox_facts(ledger, citing, None, sample=self.SAMPLE)

        assert (uncited("path", WRITTEN), cited("path", WRITTEN)) == (clause, "")
        assert (uncited("hash", other), uncited("hash", md5)) == (clause, "")


def _judge_s(pattern: str) -> Indicator:
    return Indicator(
        name="the judge's",
        indicator_types=["malicious-activity"],
        pattern=pattern,
        pattern_type="stix",
        valid_from=datetime(2026, 1, 2, tzinfo=UTC),
    )


def _surfaces(report: MalwareReport, needle: str) -> list[int]:
    """How many published rows, STIX patterns and MISP attributes name ``needle``.

    The judge's values stand in a bundle of its own, as in a run.
    """
    report.consolidated_iocs = build_consolidated_iocs(report)
    judged = [indicator_pattern(one.kind, one.value) for one in report.judge_indicators]
    base = Bundle(objects=[_judge_s(pattern) for pattern in judged if pattern])
    rows = [r for r in report.consolidated_iocs if needle in r.value and publishes(r.published)]
    patterns = [
        o
        for o in ExtendedSTIXRenderer().render(report, base_bundle=base).objects
        if needle in str(getattr(o, "pattern", ""))
    ]
    attributes = build_misp_attributes(report, report.consolidated_iocs, owner="o")
    return [len(rows), len(patterns), len([a for a in attributes if needle in str(a["value"])])]


class TestAnEntryCountsAtTheQuestionAsItDoesOnceTheReportIsBuilt:
    ANSWER = {"dropped": [{"path": WRITTEN, "pids": [200]}], "total": 1}

    def _built(self, *, cited: bool, **over: Any) -> MalwareReport:
        report = _report(judge=[JudgeIndicator(kind="path", value=WRITTEN)])
        if cited:
            report.sections = [
                EvidenceSection(
                    key="k",
                    title="x",
                    source="artifact:dynamic",
                    evidence_ids=["ev_0001"],
                    text="x",
                )
            ]
        entry = _entry("sandbox_dropped_files", self.ANSWER)
        report.second_source_reads = second_source_reads(report, [entry])
        return report.model_copy(update=over)

    def _asked(self, *cited: str) -> str:
        fact = sandbox_facts_for_the_judge(
            None,
            _report().dynamic,
            [],
            {"file_name": "sample.exe", "sha256": "a" * 64},
            ledger=[_entry("sandbox_dropped_files", self.ANSWER)],
            cited=cited,
        )
        return str(fact("path", WRITTEN))

    def test_a_cited_one_confirms_the_value_at_both(self) -> None:
        assert self._asked("ev_0001") == ""
        assert _surfaces(self._built(cited=True), "cache.bin") == [1, 1, 1]

    def test_an_uncited_one_is_named_at_both_and_the_answer_decides(self) -> None:
        asked = {
            "code": UNATTRIBUTED_INDICATOR_CODE,
            "subject": f"path:{value_key('path', WRITTEN)}",
            "answered": "true",
        }
        before = self._built(cited=False)
        after = self._built(cited=False, run_summary={"validation": {"unresolved": [asked]}})

        assert self._asked() == UNCITED
        assert _surfaces(before, "cache.bin") == [0, 0, 0]
        assert UNCITED in _published(before, WRITTEN)
        assert _surfaces(after, "cache.bin") == [1, 1, 1]
        assert UNCITED in _published(after, WRITTEN)


LOADED = "C:\\ProgramData\\Vendor7731\\loaded7731.exe"


class TestAnImageNamesEveryProcessOfItsName:
    """A common image runs for the guest too: its name alone places nothing in the tree."""

    @pytest.mark.parametrize("shared", [False, True])
    @pytest.mark.parametrize(
        ("tool", "answer"),
        [
            (
                "sandbox_api_calls",
                {
                    "apis": [
                        {
                            "api": "CopyFileW",
                            "first_args": LOADED,
                            "processes": ["svchost.exe"],
                            "process_count": 1,
                        }
                    ]
                },
            ),
            (
                "sigma_match_sandbox",
                {
                    "matches": [
                        {
                            "rule": "r7731",
                            "title": "t",
                            "matched_fields": {
                                "Image": "C:\\Windows\\System32\\svchost.exe",
                                "TargetFilename": LOADED,
                            },
                        }
                    ]
                },
            ),
        ],
    )
    def test_a_value_is_published_only_where_each_of_them_is_the_sample_s(
        self, tool: str, answer: dict[str, Any], shared: bool
    ) -> None:
        own = ProcessNode(pid=300, name="svchost.exe")
        tree = [ProcessNode(pid=100, name="sample.exe", children=[own])]
        if shared:
            tree.append(ProcessNode(pid=301, name="svchost.exe"))
        report, _ = _cited(tool, answer, LOADED, process_tree=tree)

        assert _surfaces(report, "loaded7731.exe") == ([0, 0, 0] if shared else [1, 1, 1])
        assert shared is (NOT_ITS_TREE in _published(report, LOADED))


class TestOneSentenceNamesEveryPlace:
    WRITE = f"in a registry write, {NOT_ITS_TREE}"
    OF = "the command line of child7731.exe (pid 200), which may only mention it"
    TREE = {"process_tree": _tree(command_line=COMMAND), "registry_mods": [_data("99")]}

    def test_one_holder_with_two_records_holds_it_only_in_both(self) -> None:
        report = _report([StringIOC(kind="path", value=WRITTEN)], **self.TREE)
        said = _published(report, WRITTEN)

        assert f"the sandbox records it only in {self.OF}, and {self.WRITE}" in said
        assert said.count(" only in ") == 1

    def test_two_holders_hold_it_only_in_neither(self) -> None:
        answer = {"processes": [{"pid": 200, "name": "child7731.exe", "command_line": WRITTEN}]}
        report, _ = _cited("sandbox_processes", answer, WRITTEN, **self.TREE)
        report.consolidated_iocs = build_consolidated_iocs(report)
        said = _published(report, WRITTEN)

        assert (
            f"the sandbox records it in {self.OF}, and {self.WRITE}, and sandbox_processes "
            "(ev_0001) holds it in a command line, which may only mention it"
        ) in said
        assert " only in " not in said

    def test_an_answer_that_states_no_rows_is_said_to_be_unread(self) -> None:
        entry = build_entry(
            entry_id="ev_0001",
            seq=1,
            agent="dynamic",
            tool="sandbox_dropped_files",
            args={},
            server=None,
            output=f"One file was written: {WRITTEN}",
        )
        report = _report([StringIOC(kind="path", value=WRITTEN)])
        report.second_source_reads = second_source_reads(report, [entry])
        report.consolidated_iocs = build_consolidated_iocs(report)

        assert (
            "sandbox_dropped_files (ev_0001) holds it only in an answer, whose rows the publish "
            "rule cannot read"
        ) in _published(report, WRITTEN)


class TestFromTheSandboxSReportToThePublishedRow:
    @pytest.mark.parametrize(("pid", "held"), [(100, True), (99, False)])
    def test_a_path_the_file_holds_is_confirmed_by_what_the_sample_wrote(
        self, pid: int, held: bool
    ) -> None:
        # The sample's value names the path; no record of its own is of that file.
        call = {
            "api": "RegSetValueExW",
            "arguments": [
                {"name": "FullName", "value": KEY},
                {"name": "ValueName", "value": "cfg"},
                {"name": "Buffer", "value": IMAGE},
            ],
        }
        sandbox = {
            "behavior": {
                "processes": [
                    {"pid": one, "process_name": name, "calls": [call] if one == pid else []}
                    for one, name in ((100, "sample.exe"), (99, "other7731.exe"))
                ]
            }
        }
        counter = EvidenceCounter()
        ledger = [
            ledger_entry("iocs_from_file", {"iocs": [{"value": IMAGE, "kind": "path"}]}, counter),
            *ledger_from_sandbox(sandbox, counter),
        ]
        report = MalwareReportBuilder(
            file_hash="a" * 64,
            file_name="sample.exe",
            sample_path=None,
            sandbox_report=sandbox,
            reports={},
            isr_reports={},
            stix_output={"objects": []},
            run_summary={},
            discussion_history=[],
            final_decision="Malware",
            overall_confidence=0.9,
            evidence_ledger=ledger,
        ).build_deterministic()
        patterns = [
            str(getattr(one, "pattern", ""))
            for one in ExtendedSTIXRenderer().render(report).objects
        ]

        said = _published(report, IMAGE)
        assert publishes(said) is held, said
        assert any("helper7731.exe" in pattern for pattern in patterns) is held
        assert held or "the sandbox records it in a registry write and " in said


class TestAJudgeSBareName:
    def _answer(self, report: MalwareReport, name: str = "cache.bin") -> str:
        return str(judge_value_answer(report, "path", name, corroborating_values(report)))

    def test_only_outside_records_refuse_it_with_their_reason_and_the_judge_is_told(self) -> None:
        judge = [JudgeIndicator(kind="path", value="cache.bin")]
        report = _report(judge=judge, file_operations=[_write(99)])
        fact = sandbox_facts_for_the_judge(
            None, report.dynamic, [], {"file_name": "sample.exe", "sha256": "a" * 64}
        )

        assert self._answer(report).startswith(OUTSIDE)
        assert "matched pid 99" in fact("path", "cache.bin")

    def test_one_in_tree_record_supports_it(self) -> None:
        judge = [JudgeIndicator(kind="path", value="cache.bin")]
        elsewhere = _write(200, "C:\\Temp\\CACHE.bin")
        report = _report(judge=judge, file_operations=[_write(99), elsewhere])

        assert publishes(self._answer(report))

    def test_a_name_no_record_holds_is_asked_as_before(self) -> None:
        report = _report(file_operations=[_write(99)])
        assert "matched pid" not in self._answer(report, "other.bin")


ADDRESS = "185.220.101.5"


def _injected(signatures: list[Any], flow_pid: int = 7) -> dict[str, Any]:
    processes = [
        {"procid": 1, "image": "C:\\x\\sample.exe", "cmd": "sample.exe", "orig": True},
        {"procid": 7, "image": "C:\\Windows\\explorer.exe", "cmd": "explorer.exe"},
        {"procid": 8, "image": "C:\\Windows\\other.exe", "cmd": "other.exe"},
    ]
    task = {
        "processes": processes,
        "network": {"flows": [{"proto": "tcp", "dst": f"{ADDRESS}:443", "procid": flow_pid}]},
        "signatures": signatures,
    }
    sandbox = triage_overview_to_sandbox_report(
        {"sample": {"id": "s", "target": "sample.exe", "sha256": "a" * 64}},
        provider="triage",
        source_format="triage",
        task_reports={"behavioral1": task},
    )
    return sandbox.network.tcp[0]


def _signature(source: int, target: int) -> dict[str, Any]:
    return {
        "name": "Suspicious use of WriteProcessMemory",
        "indicators": [{"procid": source, "procid_target": target}],
    }


class TestAProcessTheSampleActedOn:
    def _why(self, row: dict[str, Any]) -> str:
        from malspark.reporting.ledger_projection import network_from_ledger
        from malspark.reporting.renderers.stix_renderer import sandbox_row_kwargs

        entry = build_entry(
            entry_id="ev_0001",
            seq=1,
            agent="dynamic",
            tool="sandbox_network",
            args={},
            server=None,
            output=json.dumps({"tcp": [row]}),
        )
        report = _report()
        report.network = network_from_ledger([entry], {}, None)
        return sandbox_row_kwargs(report, "ip", ADDRESS)["unattributed"]

    def test_the_link_is_stated_beside_the_process_and_the_judge_decides(self) -> None:
        row = _injected([_signature(1, 7)])

        assert row["sample_process_tree"] is False
        assert (
            "explorer.exe (procid 7), which the sandbox records a process of the sample's tree "
            "acting on: sample.exe (procid 1) under its signature "
            '"Suspicious use of WriteProcessMemory"'
        ) in self._why(row)

    @pytest.mark.parametrize("signatures", [[], [_signature(8, 7)], [_signature(1, 8)]])
    def test_nothing_is_stated_where_no_process_of_the_tree_acted_on_it(
        self, signatures: list[Any]
    ) -> None:
        row = _injected(signatures)

        assert "acted_on_by" not in row
        assert "acting on" not in self._why(row)
