"""A host value only a signature's indicator holds is asked whose process the indicator names.

An indicator that names a process and states a file, a key, a value of a key, a
mutex or a digest is a record of that value. Where every such record names a
process outside the sample's tree, or one the sandbox's mark alone names, the value is
refused in the words any other record's refusal has, on every surface, and the
judge is told of it. One record of a process of the tree lifts the refusal, and
is never read as the statement that the tree wrote the value: an indicator is as
often of a file opened as of one written. A value is read by its form, never by
the sandbox's words, and each record is placed in its own detonation and task.
Such a record takes nothing from a value the code passes to a call, or one a
second source of the run records.

Every value is synthetic.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.providers.sandbox_tools import sandbox_signatures
from malspark.reporting.builder import build_consolidated_iocs
from malspark.reporting.call_bindings import BoundValue
from malspark.reporting.detection_signatures import build_detection_rules
from malspark.reporting.indicator_records import host_value_in
from malspark.reporting.ledger_projection import dynamic_from_ledger
from malspark.reporting.misp import build_misp_attributes
from malspark.reporting.models import (
    DynamicBehavior,
    FileHashes,
    HostIdentifier,
    IndicatorRecord,
    JudgeIndicator,
    MalwareReport,
    ProcessNode,
    RegistryMod,
    SampleIdentity,
    SecondSourceRead,
    StaticAnalysis,
    StringIOC,
    TechnicalAnalysis,
)
from malspark.reporting.renderers.stix_renderer import (
    ExtendedSTIXRenderer,
    corroborating_values,
    judge_value_answer,
    one_reading,
    publishes,
    sandbox_facts_for_the_judge,
    sandbox_host_kwargs,
    second_source,
    second_source_reads,
    writes_of_the_sample_s_tree,
)
from malspark.reporting.stated_host_values import identifier_answers
from malspark.schemas.evidence import LedgerEntry, build_entry
from malspark.schemas.sandbox_report import sample_process_trees
from tests.linear_cost import assert_scales, assert_scales_grown, assert_under

SAMPLE = "sample.exe"
KEY = "HKEY_CURRENT_USER\\Software\\ExampleVendor7731\\Components"
AS_RECORDED = "\\REGISTRY\\USER\\S-1-5-21-1-2-3-1000\\Software\\ExampleVendor7731\\Components"
FILE = "C:\\ProgramData\\ExampleVendor7731\\state.dat"
OUTSIDE = (
    "the publish rule matched process id 40 of task t1 to a listed process outside the "
    "sample's process tree; a signature names it with that process, which does not say that the "
    "process wrote it"
)
SHELL, OWN, DISPUTED, UNLISTED = "40", "11", "50", "77"


def _tree() -> list[ProcessNode]:
    child = ProcessNode(pid=11, ppid=10, name="child.exe", task="t1", marked=True)
    return [
        ProcessNode(pid=10, name=SAMPLE, task="t1", marked=True, children=[child]),
        ProcessNode(pid=40, name="shell.exe", task="t1"),
        ProcessNode(pid=50, name="host.exe", task="t1", marked=True),
    ]


def _record(value: str, process: str, kind: str = "registry", **more: Any) -> IndicatorRecord:
    return IndicatorRecord(kind=kind, value=value, process_id=process, **{"task": "t1", **more})


def _report(*records: IndicatorRecord, stated: Any = None, **over: Any) -> MalwareReport:
    dynamic = {"process_tree": _tree(), "indicator_records": list(records), **over.pop("dyn", {})}
    analysis = (
        TechnicalAnalysis(
            host_identifiers=[
                HostIdentifier(
                    kind=kind,
                    value=value,
                    use="creates/writes",
                    evidence_refs=["ev_0001"],
                    held_in=["ev_0001"],
                )
                for kind, value in stated
            ]
        )
        if stated
        else None
    )
    fields: dict[str, Any] = {
        "identity": SampleIdentity(hashes=FileHashes(sha256="a" * 64), file_name=SAMPLE),
        "verdict": "Malware",
        "overall_confidence": 0.9,
        "malware_category": "loader",
        "dynamic": DynamicBehavior(**dynamic),
        "technical_analysis": analysis,
    }
    report = MalwareReport(**{**fields, **over})
    report.consolidated_iocs = build_consolidated_iocs(report)
    return report


def _answer(report: MalwareReport) -> str:
    return str(identifier_answers(report)[0][1])


def _entry(indicators: list[dict[str, Any]], number: int = 1) -> LedgerEntry:
    return build_entry(
        entry_id=f"ev_{number:04d}",
        seq=number,
        agent="dynamic",
        tool="sandbox_signatures",
        args={},
        server=None,
        output=json.dumps({"signatures": [{"name": "s"}], "indicators": indicators}),
    )


def _indicator(value: str, process: str = SHELL, **more: Any) -> dict[str, Any]:
    return {
        "signature": "s",
        "task": "t1",
        "process": {"id": process, "image": "shell.exe"},
        "description": "Key created",
        "values": {"ioc": value},
        **more,
    }


class TestAValueAnotherProcessMadeIsRefused:
    @pytest.mark.parametrize(
        ("kind", "value", "record"),
        [
            ("registry key", KEY, _record(AS_RECORDED, SHELL)),
            ("registry value", f"{KEY}\\Version", _record(f"{AS_RECORDED}\\Version", SHELL)),
            (
                "registry key",
                KEY,
                _record(f"{AS_RECORDED}\\Version", SHELL, "registry_value"),
            ),
            ("file path", FILE, _record(FILE, SHELL, "path")),
            ("mutex", "Global\\ExMutex7731", _record("Global\\ExMutex7731", SHELL, "mutex")),
        ],
    )
    def test_the_analysis_s_statement_does_not_publish_it(
        self, kind: str, value: str, record: IndicatorRecord
    ) -> None:
        assert publishes(_answer(_report(stated=[(kind, value)])))
        assert _answer(_report(record, stated=[(kind, value)])) == f"no: {OUTSIDE}"

    def test_a_disputed_process_is_said_as_any_record_s_is(self) -> None:
        said = _answer(_report(_record(AS_RECORDED, DISPUTED), stated=[("registry key", KEY)]))

        assert said.startswith("no: the sandbox report says it was made by a process whose lineage")
        assert "host.exe (procid 50)" in said

    def test_a_process_that_runs_the_submitted_file_is_the_sample_s_without_the_mark(self) -> None:
        tree = _tree()
        tree[0].marked = tree[0].children[0].marked = False
        dyn = {"process_tree": tree}
        stated = [("registry key", KEY)]
        records = {who: _record(AS_RECORDED, who) for who in ("10", OWN, DISPUTED)}

        for who in ("10", OWN):
            assert publishes(_answer(_report(records[who], stated=stated, dyn=dyn)))
            both = _report(records[who], records[DISPUTED], stated=stated, dyn=dyn)
            assert publishes(_answer(both))
        assert not publishes(_answer(_report(records[DISPUTED], stated=stated, dyn=dyn)))

    def test_no_surface_carries_it(self) -> None:
        def _carried(report: MalwareReport) -> list[bool]:
            stix = [
                str(getattr(o, "pattern", ""))
                for o in ExtendedSTIXRenderer().render(report).objects
            ]
            rules = [rule.body for rule in build_detection_rules(report)]
            misp = [str(one) for one in build_misp_attributes(report, owner="t")]
            rows = [row.value for row in report.consolidated_iocs if publishes(row.published)]
            return [
                any("ExampleVendor7731" in one for one in held)
                for held in (stix, rules, misp, rows)
            ]

        stated = [("registry key", KEY), ("file path", FILE)]
        published = _carried(_report(stated=stated))
        assert published[0] and published[2] and published[3]
        refused = _report(_record(AS_RECORDED, SHELL), _record(FILE, SHELL, "path"), stated=stated)
        assert _carried(refused) == [False] * 4

    def test_the_judge_s_string_row_is_asked_as_the_export_asks_it(self) -> None:
        report = _report(
            _record(FILE, SHELL, "path"),
            static=StaticAnalysis(interesting_strings=[StringIOC(value=FILE, kind="path")]),
            judge_indicators=[JudgeIndicator(kind="path", value=FILE)],
        )
        row = next(row for row in report.consolidated_iocs if row.value == FILE)

        assert str(row.published).startswith(f"no: {OUTSIDE}")
        said = judge_value_answer(report, "path", FILE, corroborating_values(report))
        assert str(row.published) == str(said)


class TestAnotherWayTheRunHoldsItStands:
    """An indicator of another process takes nothing from what else holds the value."""

    ARGUMENTS = {"api": "WriteFile", "arguments": FILE}

    def _answers(self, *records: IndicatorRecord, **over: Any) -> list[str]:
        report = _report(
            *records,
            stated=[("file path", FILE)],
            static=StaticAnalysis(interesting_strings=[StringIOC(value=FILE, kind="path")]),
            **over,
        )
        rows = [str(row.published) for row in report.consolidated_iocs if row.value == FILE]
        judge_s = [
            str(judge_value_answer(report, "path", named, corroborating_values(report)))
            for named in (FILE, "state.dat")
        ]
        return [*rows, _answer(report), *judge_s]

    def test_a_call_of_the_tree_s(self) -> None:
        opened = _record(FILE, SHELL, "path")
        own = {"notable_apis": [{**self.ARGUMENTS, "process": "child.exe"}]}
        other = {"notable_apis": [{**self.ARGUMENTS, "process": "shell.exe"}]}

        said = self._answers(opened, dyn=own)
        assert len(said) >= 4
        assert all(publishes(one) for one in said)
        assert not any(publishes(one) for one in self._answers(opened, dyn=other))

    def test_a_binding_of_the_code_s(self) -> None:
        bound = BoundValue(
            kind="path",
            value=FILE,
            role="file",
            entry="ev_0002",
            api="CreateFileW",
            call_at="0x401000",
            argument=1,
            imported_as="CreateFileW",
        )

        said = self._answers(_record(FILE, SHELL, "path"), bound_values=[bound])

        assert all(publishes(one) for one in said[:-1])

    def test_a_cited_entry(self) -> None:
        report = _report(_record(FILE, SHELL, "path"), stated=[("file path", FILE)])
        assert not publishes(_answer(report))

        report.second_source_reads = [
            SecondSourceRead(
                entry="ev_0002", tool="a", standing="observes", cited=True, holds=[FILE.lower()]
            )
        ]

        assert publishes(_answer(report))

    def test_the_judge_is_told_of_no_refusal_the_rule_does_not_make(self) -> None:
        def _told(process: str, cited: tuple[str, ...]) -> str:
            dynamic = _report(_record(FILE, SHELL, "path")).dynamic
            entry = _entry([_indicator(FILE, process, description="File created")])
            ask = sandbox_facts_for_the_judge(
                None, dynamic, sample={"file_name": SAMPLE}, ledger=[entry], cited=cited
            )
            return str(ask("path", FILE))

        assert _told(OWN, ("ev_0001",)) == ""
        assert _told(OWN, ()) == OUTSIDE
        assert _told(SHELL, ("ev_0001",)) == OUTSIDE

    def test_a_write_another_process_made_is_refused_as_it_was(self) -> None:
        write = {"operation": "write", "path": FILE, "pids": ["40"], "task": "t1"}
        own = [{**self.ARGUMENTS, "process": "child.exe"}]

        said = self._answers(dyn={"file_operations": [write], "notable_apis": own})

        assert not publishes(said[-2])


class TestTheJudgeIsToldOfIt:
    def test_the_fact_is_the_refusal(self) -> None:
        dynamic = _report(_record(AS_RECORDED, SHELL), _record(FILE, OWN, "path")).dynamic
        ask = sandbox_facts_for_the_judge(None, dynamic, sample={"file_name": SAMPLE})

        assert ask("registry", KEY) == OUTSIDE
        assert ask("path", FILE) == ""

    def test_its_keep_stands_only_on_its_answer_to_that(self) -> None:
        named = [JudgeIndicator(kind="registry", value=KEY)]
        report = _report(_record(AS_RECORDED, SHELL), judge_indicators=named)

        said = judge_value_answer(report, "registry", KEY, corroborating_values(report))

        assert said.startswith(f"no: {OUTSIDE}")
        assert "so its keep publishes nothing" in said

    def test_a_file_named_by_its_name_alone_is_every_record_of_that_name(self) -> None:
        report = _report(_record(FILE, SHELL, "path"))
        assert (
            sandbox_host_kwargs(report, "path", "state.dat", by_name=True)["unattributed"]
            == OUTSIDE
        )

        other = _record("D:\\x\\state.dat", OWN, "path")
        report = _report(_record(FILE, SHELL, "path"), other)
        assert sandbox_host_kwargs(report, "path", "state.dat", by_name=True) == {}


class TestOneRecordOfTheTreeLiftsTheRefusal:
    def test_beside_another_process_s_indicator(self) -> None:
        records = [_record(AS_RECORDED, SHELL), _record(AS_RECORDED, OWN)]

        assert publishes(_answer(_report(*records, stated=[("registry key", KEY)])))

    def test_beside_another_process_s_write(self) -> None:
        write = {"operation": "write", "path": FILE, "pids": ["40"], "task": "t1"}
        dyn = {"file_operations": [write]}
        refused = _report(dyn=dyn)
        assert sandbox_host_kwargs(refused, "path", FILE)["unattributed"]

        report = _report(_record(FILE, OWN, "path"), dyn=dyn)

        assert "unattributed" not in sandbox_host_kwargs(report, "path", FILE)
        assert not writes_of_the_sample_s_tree(report, "path", FILE)

    def test_it_is_never_a_write_of_the_tree_s(self) -> None:
        report = _report(_record(AS_RECORDED, OWN))

        assert sandbox_host_kwargs(report, "registry", KEY) == {}
        assert not writes_of_the_sample_s_tree(report, "registry", KEY)

    def test_an_indicator_takes_nothing_from_a_write_of_the_tree_s(self) -> None:
        write = {"operation": "write", "path": FILE, "pids": ["11"], "task": "t1"}
        report = _report(_record(FILE, SHELL, "path"), dyn={"file_operations": [write]})

        assert writes_of_the_sample_s_tree(report, "path", FILE)
        assert "unattributed" not in sandbox_host_kwargs(report, "path", FILE)

    def test_the_values_under_a_key_every_host_has_are_not_said_to_be_written_by_it(self) -> None:
        run = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
        mods = [
            RegistryMod(key=run, value_name=name, operation="modify", pids=["40"])
            for name in ("One7731", "Two7731")
        ]
        opened = _record(f"{run}\\Two7731", OWN)
        dynamic = _report(opened, dyn={"registry_mods": mods}).dynamic
        ask = sandbox_facts_for_the_judge(None, dynamic, sample={"file_name": SAMPLE})

        said = ask("registry", run)

        assert "'One7731'" in said
        assert "'Two7731'" not in said
        assert "wrote 1 other" not in said
        assert "1 other value under it, which does not say that it wrote it" in said


class TestARecordTheListingDoesNotPlaceRefusesNothing:
    @pytest.mark.parametrize("beside", [UNLISTED, OWN])
    def test_a_value_not_every_record_of_which_is_another_s(self, beside: str) -> None:
        records = [_record(AS_RECORDED, SHELL), _record(AS_RECORDED, beside)]

        assert publishes(_answer(_report(*records, stated=[("registry key", KEY)])))

    def test_a_listing_that_names_no_process_of_the_sample(self) -> None:
        listing = [ProcessNode(pid=40, name="shell.exe", task="t1")]
        report = _report(
            _record(AS_RECORDED, SHELL),
            stated=[("registry key", KEY)],
            dyn={"process_tree": listing},
        )

        assert publishes(_answer(report))

    @pytest.mark.parametrize("task", ["t2", ""])
    def test_a_listing_of_its_own_task_that_names_none(self, task: str) -> None:
        stated = [("registry key", KEY)]
        second = ProcessNode(pid=90, name="shell.exe", task="t2")
        record = _record(AS_RECORDED, "90", task=task)

        alone = _report(record, stated=stated, dyn={"process_tree": [*_tree(), second]})
        assert publishes(_answer(alone))

        own = ProcessNode(pid=91, name=SAMPLE, task="t2", marked=True)
        named = _report(record, stated=stated, dyn={"process_tree": [*_tree(), second, own]})
        assert "to a listed process outside the sample's" in _answer(named)

    def test_a_value_and_a_process_are_placed_by_one_rule(self) -> None:
        two = [
            ProcessNode(pid=60, name=SAMPLE, task="t1", marked=True),
            ProcessNode(pid=60, name="other.exe", task="t1"),
            ProcessNode(pid=90, name="shell.exe", task="t2"),
        ]
        dyn = {"process_tree": [*_tree(), *two]}
        trees = sample_process_trees(dyn["process_tree"], SAMPLE)
        asked = {(SHELL, "t1"): True, (UNLISTED, "t1"): False, ("60", "t1"): False}
        asked |= {("90", "t2"): False, (OWN, "t1"): False}

        for (process, task), foreign in asked.items():
            record = _record(AS_RECORDED, process, task=task)
            said = _answer(_report(record, stated=[("registry key", KEY)], dyn=dyn))
            assert trees.is_foreign(process, task) is foreign
            assert publishes(said) is not foreign

    def test_a_sample_listed_without_a_pid_is_named(self) -> None:
        listing = [ProcessNode(pid=0, name=SAMPLE, task="t1"), *_tree()[1:2]]
        stated = [("registry key", KEY)]
        report = _report(_record(AS_RECORDED, SHELL), stated=stated, dyn={"process_tree": listing})

        assert _answer(report) == f"no: {OUTSIDE}"

    def test_an_id_that_is_another_process_s_guest_pid_is_read_by_its_own(self) -> None:
        tree = _tree()
        tree[0].guest_pid, tree[1].guest_pid = "40", "4100"
        stated = [("registry key", KEY)]

        alone = _report(_record(AS_RECORDED, SHELL), stated=stated, dyn={"process_tree": tree})
        both = _record(AS_RECORDED, SHELL, guest_pid="4100")

        assert publishes(_answer(alone))
        assert "pid 4100 of task t1 to a listed process outside" in _answer(
            _report(both, stated=stated, dyn={"process_tree": tree})
        )

    def test_each_record_is_placed_in_its_own_task_and_detonation(self) -> None:
        launched = [
            ProcessNode(pid=40, name=SAMPLE, task="t1", marked=True),
            ProcessNode(pid=11, name="shell.exe", task="t1"),
        ]
        dyn = {"detonation_trees": {"d2": launched}}
        later = [{"detonation": "d2", "launched_with": "-x"}]
        stated = [("registry key", KEY)]

        own = _report(_record(AS_RECORDED, SHELL, observed_in=later), stated=stated, dyn=dyn)
        other = _report(_record(AS_RECORDED, OWN, observed_in=later), stated=stated, dyn=dyn)

        assert publishes(_answer(own))
        assert "process id 11 of task t1 to a listed process outside" in _answer(other)
        assert publishes(
            _answer(_report(_record(AS_RECORDED, SHELL, task="t9"), stated=stated, dyn=dyn))
        )


class TestAValueIsReadByItsForm:
    @pytest.mark.parametrize(
        ("text", "read"),
        [
            (AS_RECORDED, ("registry", AS_RECORDED)),
            (f'{AS_RECORDED}\\Name = "a = b"', ("registry_value", f"{AS_RECORDED}\\Name")),
            (f'{AS_RECORDED}\\ = "a"', ("registry", AS_RECORDED)),
            ("HKLM\\Software\\X", ("registry", "HKLM\\Software\\X")),
            (FILE, ("path", FILE)),
            (f"\\??\\{FILE}", ("path", FILE)),
            ("\\\\server\\share\\a.dll", ("path", "\\\\server\\share\\a.dll")),
            ("/etc/cron.d/x7731", ("path", "/etc/cron.d/x7731")),
            ("Global\\Ex7731", ("mutex", "Global\\Ex7731")),
            ("b" * 64, ("hash", "b" * 64)),
            ("\\??\\E:", None),
            ("\\REGISTRY\\MACHINE", None),
            ("C:\\Windows\\", None),
            ("\\Device\\Ex7731", None),
            ('"C:\\a\\b.exe" /x', None),
            ("C:\\a\\b.exe C:\\c\\d.dll", None),
            ("/bin/sh -c /tmp/x", None),
            ("Token: ExamplePrivilege", None),
            ("http://example.test/a", None),
            ("example.test", None),
            ("4100", None),
            ('{"path":"C:\\\\a"}', None),
            ("", None),
        ],
    )
    def test_the_kind_is_the_form_s(self, text: str, read: Any) -> None:
        assert host_value_in(text) == read

    def test_the_head_of_a_cut_text_is_no_value_but_a_key_s_whose_data_was_cut(self) -> None:
        assert host_value_in(f"{FILE}…", cut=True) is None
        assert host_value_in(f"{AS_RECORDED}…", cut=True) is None
        assert host_value_in(f'{AS_RECORDED}\\Name = "aaa…', cut=True) == (
            "registry_value",
            f"{AS_RECORDED}\\Name",
        )


class TestTheLedgerSIndicatorsAreRead:
    def test_each_once_with_its_process_and_task(self) -> None:
        listed = [
            _indicator(AS_RECORDED),
            _indicator(AS_RECORDED, description="Key opened"),
            {**_indicator(FILE), "process": {"id": "40", "guest_pid": "4100"}},
            {"signature": "s", "values": {"ioc": FILE}},
            _indicator("a word"),
        ]
        dynamic = dynamic_from_ledger([_entry(listed), _entry(listed, 2)])

        assert dynamic is not None
        assert [one.model_dump() for one in dynamic.indicator_records] == [
            {"kind": "registry", "value": AS_RECORDED, "process_id": "40", "task": "t1"},
            {
                "kind": "path",
                "value": FILE,
                "process_id": "40",
                "guest_pid": "4100",
                "task": "t1",
            },
        ]

    def test_the_view_s_own_answer_is_read_as_it_states_it(self) -> None:
        document = {
            "signatures": [
                {
                    "name": "s",
                    "marks": [{"pid": 40, "ioc": AS_RECORDED, "description": "Key created"}],
                }
            ],
            "processes": [{"pid": 40, "name": "shell.exe"}],
        }
        answer = sandbox_signatures(document, normalised_by=("cape", "cape2"))
        entry = _entry(answer["indicators"])

        dynamic = dynamic_from_ledger([entry])

        assert dynamic is not None
        assert [(one.value, one.process_id) for one in dynamic.indicator_records] == [
            (AS_RECORDED, "40")
        ]

    def test_a_report_with_none_is_stored_as_it_was(self) -> None:
        assert "indicator_records" not in DynamicBehavior().model_dump()

    def test_such_an_entry_is_no_second_source_for_another_process_s_value(self) -> None:
        def _source(process: str) -> str:
            report = _report(
                static=StaticAnalysis(interesting_strings=[StringIOC(value=FILE, kind="path")]),
            )
            entry = _entry([_indicator(FILE, process, description="File created")])
            reads = second_source_reads(report, [entry])
            report.second_source_reads = [one.model_copy(update={"cited": True}) for one in reads]
            return second_source(FILE, corroborating_values(report), path=True)

        assert _source(OWN)
        assert not _source(SHELL)


class TestTheCostIsLinear:
    def test_of_reading_the_ledger(self) -> None:
        def _ledger(size: int) -> list[LedgerEntry]:
            return [_entry([_indicator(f"{AS_RECORDED}\\{n}") for n in range(size)])]

        assert_scales(_ledger, 1000, dynamic_from_ledger)

    def test_of_the_index(self) -> None:
        def _built(size: int) -> MalwareReport:
            records = [_record(f"{AS_RECORDED}\\{n}", SHELL) for n in range(size)]
            return MalwareReport(
                identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64), file_name=SAMPLE),
                dynamic=DynamicBehavior(process_tree=_tree(), indicator_records=records),
            )

        def _asked(report: MalwareReport) -> None:
            with one_reading(report):
                assert sandbox_host_kwargs(report, "registry", f"{KEY}\\1")

        assert_scales(_built, 1000, _asked)

    @pytest.mark.parametrize("unit", [" = ", "C:\\", "\\", " /", "a ", "\\??\\C:\\", "HKLM\\"])
    def test_of_reading_a_form(self, unit: str) -> None:
        assert_scales_grown(lambda size: f"C:\\{unit * size}x", 100_000, host_value_in)
        # A key's form is read so fast that a ratio measures the memory it is copied through.
        key = f"HKLM\\{unit * 1_000_000}x"
        assert_under(lambda: host_value_in(key), 0.5)
