"""A behaviour or traffic rule selects on an event a run recorded, and says so where it does not.

One test for every kind of rule: an event of the sample's own processes selects a
value; another act on it, or another process's, leaves it out with the reason; a
value only a text or read code holds stays and is marked as one no event was read of;
where no sandbox event was read the draft says that. A registry value is matched by its end
and a key with its closing separator, a name only an anonymity network resolves by
its look-up, and two samples of one family give rule names that load together.

Every value is synthetic.
"""

from __future__ import annotations

import base64
import json
import re
from typing import Any

import pytest
import yaml

from malspark.providers.detonation import DetonationRecord
from malspark.reporting import file_acts, recorded_events
from malspark.reporting.detection_signatures import (
    DetectionRule,
    build_detection_rules,
    drafts_not_built,
)
from malspark.reporting.indicator_records import indicator_records
from malspark.reporting.models import (
    ConsolidatedIOC,
    DynamicBehavior,
    EvidenceIndexRow,
    FileHashes,
    IndicatorRecord,
    MalwareReport,
    NetworkDomain,
    NetworkIOCs,
    NetworkIP,
    NetworkURL,
    ObservedIn,
    ProcessNode,
    RegistryMod,
    SampleIdentity,
)
from malspark.reporting.recorded_events import (
    ANOTHER_PROCESS_S,
    ANOTHER_S_TRAFFIC,
    KEY_ONLY_LOOKED_AT,
    NAMED_ONLY,
    NO_EVENT_READ,
    NO_RUN,
    RunEvents,
    RunRecords,
    Standing,
    _tasks_made,
    registry_act,
    without_event_words,
)
from malspark.reporting.stated_host_values import ENDS_NOT_MARKED
from malspark.schemas.evidence import LedgerEntry, build_entry
from malspark.schemas.sandbox_document import compose, kept_source
from malspark.schemas.sandbox_report import SandboxReport
from tests.linear_cost import assert_scales

CODE, RUN = "ev_0001", "ev_0002"
RUN_KEY = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
VENDOR_KEY = "HKCU\\Software\\ExampleVendor7731"
HIDDEN = "a" * 16 + "7731abcd"
NOTED = "C:\\Data\\note7731.txt"

BOX = {"provider": "box7731", "source_format": "box7731"}


def _row(kind: str, value: str, *, source: str = "analysis", ref: str = CODE) -> ConsolidatedIOC:
    return ConsolidatedIOC(
        type=kind,
        value=value,
        kind=kind,
        source=source,
        is_network=kind in ("domain", "url", "ip"),
        published="yes: stated by the analysis",
        evidence_ids=[ref] if ref else [],
    )


def _acted(value: str, *acts: str, by: str = "10") -> IndicatorRecord:
    return IndicatorRecord(
        kind="registry_value", value=value, process_id=by, registry_acts=list(acts)
    )


def _report(
    *rows: ConsolidatedIOC,
    ran: bool = True,
    acts: tuple[IndicatorRecord, ...] = (),
    mods: tuple[RegistryMod, ...] = (),
    command: str = "",
    network: NetworkIOCs | None = None,
    sha256: str = "a" * 64,
) -> MalwareReport:
    dynamic = DynamicBehavior(
        process_tree=[
            ProcessNode(
                pid=10,
                name="sample.exe",
                sample_process_tree=True,
                children=[ProcessNode(pid=11, name="cmd.exe", command_line=command)],
            ),
            ProcessNode(pid=40, name="other.exe", sample_process_tree=False),
        ],
        indicator_records=list(acts),
        registry_mods=list(mods),
    )
    report = MalwareReport(
        identity=SampleIdentity(
            hashes=FileHashes(sha256=sha256), file_name="sample.exe", platform="windows"
        ),
        verdict="Malware",
        overall_confidence=0.9,
        malware_category="ransomware",
        dynamic=dynamic if ran else None,
        network=network or NetworkIOCs(),
        evidence_index=[
            EvidenceIndexRow(id=CODE, tool="decompile_function", agent="static", server="static"),
            *(
                [
                    EvidenceIndexRow(
                        id=RUN, tool="sandbox_signatures", agent="pipeline", source="pack"
                    )
                ]
                if ran
                else []
            ),
        ],
    )
    report.consolidated_iocs = list(rows)
    return report


def _drafts(report: MalwareReport, kind: str) -> list[DetectionRule]:
    return [rule for rule in build_detection_rules(report) if rule.kind == kind]


def _sigma(report: MalwareReport) -> tuple[dict[str, Any], DetectionRule]:
    (rule,) = _drafts(report, "sigma")
    return yaml.safe_load(rule.body), rule


class TestARegistryValue:
    def test_one_the_sample_set_is_selected_and_carries_no_mark(self) -> None:
        value = f"{RUN_KEY}\\ExampleVal7731"
        body, rule = _sigma(_report(_row("registry_value", value), acts=(_acted(value, "set"),)))
        assert body["detection"]["selection_registry"] == {
            "TargetObject|endswith": [
                "\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\ExampleVal7731"
            ]
        }
        assert rule.no_event_read == "" and NO_EVENT_READ not in body["description"]

    @pytest.mark.parametrize("acts", [("opened",), ("read",), ("opened", "read")])
    def test_one_only_looked_at_is_left_out_with_the_reason(self, acts: tuple[str, ...]) -> None:
        value = f"{RUN_KEY}\\ExampleVal7731"
        report = _report(_row("registry_value", value), acts=(_acted(value, *acts),))
        assert _drafts(report, "sigma") == []
        (why,) = [item.why for item in drafts_not_built(report, []) if item.kind == "sigma"]
        assert KEY_ONLY_LOOKED_AT in why

    def test_one_another_process_set_and_the_sample_opened_says_whose_acts_it_tells(self) -> None:
        value = f"{RUN_KEY}\\ExampleVal7731"
        acts = (_acted(value, "set", by="40"), _acted(value, "opened"))
        report = _report(_row("registry_value", value), acts=acts)
        assert _drafts(report, "sigma") == []
        (why,) = [item.why for item in drafts_not_built(report, []) if item.kind == "sigma"]
        assert KEY_ONLY_LOOKED_AT in why and "acts of other processes aside" in why

    def test_one_looked_at_and_set_is_selected(self) -> None:
        value = f"{RUN_KEY}\\ExampleVal7731"
        report = _report(_row("registry_value", value), acts=(_acted(value, "opened", "set"),))
        assert len(_drafts(report, "sigma")) == 1

    def test_one_another_process_set_is_left_out_with_the_reason(self) -> None:
        value, good = f"{RUN_KEY}\\ExampleVal7731", f"{RUN_KEY}\\ExampleGood7731"
        body, rule = _sigma(
            _report(
                _row("registry_value", value),
                _row("registry_value", good),
                acts=(_acted(value, "set", by="40"), _acted(good, "set")),
            )
        )
        assert "ExampleVal7731" not in str(body["detection"])
        assert f"Values left out: 1 {ANOTHER_PROCESS_S}." in body["description"]
        assert [item.why for item in rule.values_left_out] == [ANOTHER_PROCESS_S]

    @pytest.mark.parametrize(("act", "by"), [("set", "40"), ("opened", "10")])
    def test_a_record_of_what_lies_under_a_key_is_none_of_the_key(self, act: str, by: str) -> None:
        body, _rule = _sigma(
            _report(_row("registry", VENDOR_KEY), acts=(_acted(f"{VENDOR_KEY}\\Seen", act, by=by),))
        )
        assert "ExampleVendor7731" in str(body["detection"])
        assert NAMED_ONLY in body["description"] and "left out" not in body["description"]

    def test_a_value_the_sample_set_under_a_key_selects_the_key(self) -> None:
        body, rule = _sigma(
            _report(_row("registry", VENDOR_KEY), acts=(_acted(f"{VENDOR_KEY}\\Seen", "set"),))
        )
        assert rule.no_event_read == "" and NAMED_ONLY not in body["description"]

    @pytest.mark.parametrize("recorded_as_32_bit", [True, False])
    def test_the_32_bit_view_of_a_key_is_the_key(self, recorded_as_32_bit: bool) -> None:
        plain = "HKLM\\Software\\ExampleVendor7731\\Seen"
        node = plain.replace("Software", "Software\\Wow6432Node")
        recorded, stated = (node, plain) if recorded_as_32_bit else (plain, node)
        report = _report(_row("registry_value", stated), acts=(_acted(recorded, "set"),))
        assert _sigma(report)[1].no_event_read == ""

    def test_one_whose_end_is_not_known_is_matched_anywhere(self) -> None:
        value = f"{RUN_KEY}\\ExampleVal"
        row = _row("registry_value", value)
        row.published = f"yes: stated by the analysis, found in {CODE} {ENDS_NOT_MARKED}"
        whole = _row("registry_value", f"{RUN_KEY}\\Example77")
        tail = "\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\"
        alone, _rule = _sigma(_report(row))
        assert alone["detection"]["selection_registry"] == {
            "TargetObject|contains": [f"{tail}ExampleVal"]
        }
        both, _rule = _sigma(_report(row, whole))
        assert both["detection"] == {
            "selection_registry": {"TargetObject|endswith": [f"{tail}Example77"]},
            "selection_registry_open": {"TargetObject|contains": [f"{tail}ExampleVal"]},
            "condition": "1 of selection_*",
        }

    @pytest.mark.parametrize(
        ("act", "by", "left_out"),
        [("set", "10", ""), ("set", "40", ANOTHER_PROCESS_S), ("read", "10", KEY_ONLY_LOOKED_AT)],
    )
    def test_one_whose_end_is_not_known_is_asked_for_as_it_is_matched(
        self, act: str, by: str, left_out: str
    ) -> None:
        row = _row("registry_value", f"{VENDOR_KEY}\\Exam")
        row.published = f"yes: stated by the analysis, found in {CODE} {ENDS_NOT_MARKED}"
        report = _report(row, acts=(_acted(f"{VENDOR_KEY}\\Example", act, by=by),))
        if left_out:
            assert _drafts(report, "sigma") == []
            (why,) = [item.why for item in drafts_not_built(report, []) if item.kind == "sigma"]
            assert left_out in why
        else:
            assert _sigma(report)[1].no_event_read == ""

    def test_one_only_code_states_stays_and_is_marked_in_the_rule_and_the_report(self) -> None:
        value = f"{RUN_KEY}\\ExampleVal7731"
        body, rule = _sigma(_report(_row("registry_value", value)))
        assert f"Selected values {NO_EVENT_READ}: " in body["description"]
        assert rule.standing is not None
        assert f"(its one value {NO_EVENT_READ})" in rule.standing

    def test_one_a_run_names_without_an_act_says_that(self) -> None:
        value = f"{RUN_KEY}\\ExampleVal7731"
        body, _rule = _sigma(_report(_row("registry_value", value, ref=RUN)))
        assert NAMED_ONLY in body["description"] and NO_EVENT_READ not in body["description"]

    def test_without_a_run_the_draft_says_there_was_none(self) -> None:
        value = f"{RUN_KEY}\\ExampleVal7731"
        body, rule = _sigma(_report(_row("registry_value", value), ran=False))
        assert "No sandbox event was read, so none of a selected value" in body["description"]
        assert NO_EVENT_READ not in body["description"] and rule.no_event_read == NO_RUN

    def test_a_value_is_matched_by_its_end_and_a_key_with_its_separator(self) -> None:
        body, _rule = _sigma(
            _report(_row("registry_value", f"{RUN_KEY}\\r"), _row("registry", VENDOR_KEY))
        )
        detection = body["detection"]
        ends = detection["selection_registry"]["TargetObject|endswith"]
        under = detection["selection_registry_key"]["TargetObject|contains"]
        assert under == ["\\Software\\ExampleVendor7731\\"]
        assert ends == [
            "\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\r",
            "\\Software\\ExampleVendor7731",
        ]
        assert detection["condition"] == "1 of selection_*"
        logged = "HKU\\S-1-5-21\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\reader"
        assert not any(logged.endswith(end) for end in ends)
        assert not any(piece in logged for piece in under)

    def test_a_recorded_query_alone_selects_nothing(self) -> None:
        report = _report(
            mods=(RegistryMod(hive="HKCU", key=VENDOR_KEY, operation="query", pids=["10"]),)
        )
        report.consolidated_iocs = [_row("registry", VENDOR_KEY, source="sandbox")]
        assert _drafts(report, "sigma") == []


@pytest.mark.parametrize(
    ("said", "act"),
    [
        ("Set value (str)", "set"),
        ("Key created", "created"),
        ("Key opened", "opened"),
        ("Key value queried", "read"),
        ("Deletes registry key", "deleted"),
        ("Failed to set value", None),
        ("File created", None),
        ("Key opened or created", None),
        ("Key opened for writing", None),
    ],
)
def test_a_sandbox_s_words_say_one_act_or_none(said: str, act: str | None) -> None:
    assert registry_act(said, None) == act


def test_the_acts_are_read_from_a_signature_s_indicators_and_stay_out_of_the_dump() -> None:
    def _said(description: str) -> dict[str, Any]:
        return {
            "signature": "autorun",
            "process": {"id": "10", "image": "sample.exe", "sample_process_tree": True},
            "description": description,
            "values": {"ioc": f'{RUN_KEY}\\ExampleVal7731 = "x"'},
        }

    indicators = [_said("Key value queried"), _said("Set value (str)"), _said("Set value (str)")]
    entry = build_entry(
        entry_id=RUN,
        seq=1,
        agent="dynamic",
        tool="sandbox_signatures",
        args={},
        server=None,
        output=json.dumps({"signatures": [{"name": "autorun"}], "indicators": indicators}),
    )
    (record,), _unread = indicator_records([entry])
    assert record.registry_acts == ["read", "set"]
    assert "registry_acts" not in record.model_dump()


class TestATask:
    @pytest.mark.parametrize(
        "command",
        [
            'schtasks /create /sc onstart /tn "ExampleTask7731" /tr C:\\x.exe',
            "cmd.exe /c schtasks.exe /Create /TN ExampleTask7731 /TR C:\\x.exe",
            "powershell Register-ScheduledTask -TaskName 'ExampleTask7731' -Action $a",
            "schtasks.exe -create -tn ExampleTask7731 -tr C:\\x.exe",
            'schtasks /create /tn "\\Folder\\ExampleTask7731" /tr C:\\x.exe',
            "cmd /c schtasks /create /tn Other7731 /tr a & schtasks /create /tn ExampleTask7731",
            'schtasks /create /tr "schtasks /run /tn Foo" /tn ExampleTask7731',
            'cmd /c "schtasks /create /ru SYSTEM /tn ExampleTask7731" /q',
            "schtasks /create /xml C:\\x.xml /tn:ExampleTask7731",
            "powershell Register-ScheduledTask ExampleTask7731 -Action $a",
            "powershell Register-ScheduledTask -Force -Action (New-X -Y a) 'ExampleTask7731'",
            "powershell Register-ScheduledTask -Xml '<URI>\\F\\ExampleTask7731</URI>' -TaskName a",
            "powershell $f.RegisterTaskDefinition('ExampleTask7731', $d, 6)",
            "powershell $f.RegisterTask('\\\\F\\\\ExampleTask7731', $x, 6)",
            "powershell -NoProfile -enc "
            + base64.b64encode(
                "Register-ScheduledTask ExampleTask7731".encode("utf-16-le")
            ).decode(),
        ],
    )
    def test_one_a_command_of_the_run_made_has_its_event(self, command: str) -> None:
        body, rule = _sigma(_report(_row("scheduled_task", "ExampleTask7731"), command=command))
        assert body["detection"]["selection_task"]["TaskName|endswith"] == ["\\ExampleTask7731"]
        assert rule.no_event_read == ""

    @pytest.mark.parametrize(
        "command",
        [
            "",
            "schtasks /create /tn Another7731",
            "schtasks /create /tn AnotherExampleTask7731",
        ],
    )
    def test_one_no_command_names_has_no_event_read(self, command: str) -> None:
        _body, rule = _sigma(_report(_row("scheduled_task", "ExampleTask7731"), command=command))
        assert NO_EVENT_READ in rule.no_event_read

    @pytest.mark.parametrize(
        "command",
        [
            "schtasks /delete /tn ExampleTask7731",
            "schtasks /delete /tn ExampleTask7731 & schtasks /create /tn Another7731",
            "example.exe --plan ExampleTask7731 --now",
            "powershell Unregister-ScheduledTask ExampleTask7731",
        ],
    )
    def test_one_a_command_only_names_is_said_to_be_named(self, command: str) -> None:
        _body, rule = _sigma(_report(_row("scheduled_task", "ExampleTask7731"), command=command))
        assert NAMED_ONLY in rule.no_event_read and NO_EVENT_READ not in rule.no_event_read

    @pytest.mark.parametrize(
        ("side", "words"), [(True, ""), (None, ""), (False, f"its one value {NAMED_ONLY}")]
    )
    @pytest.mark.parametrize("folder", ["", "Folder\\"])
    def test_its_own_file_in_the_task_folder_is_its_event(
        self, folder: str, side: bool | None, words: str
    ) -> None:
        report = _report(_row("scheduled_task", "ExampleTask7731"))
        assert report.dynamic is not None
        row = {
            "operation": "write",
            "path": [f"C:\\Windows\\System32\\Tasks\\{folder}ExampleTask7731"],
        }
        report.dynamic.file_operations = [
            row if side is None else {**row, "sample_process_tree": side}
        ]
        assert _sigma(report)[1].no_event_read == words

    @pytest.mark.parametrize(
        ("act", "by", "words"),
        [
            ("set", "10", ""),
            ("created", "77", ""),
            ("created", "40", f"its one value {NAMED_ONLY}"),
            ("deleted", "10", f"its one value {NAMED_ONLY}"),
        ],
    )
    def test_its_key_in_the_task_store_is_its_event(self, act: str, by: str, words: str) -> None:
        store = "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree"
        report = _report(
            _row("scheduled_task", "ExampleTask7731"),
            acts=(_acted(f"{store}\\ExampleTask7731\\Id", act, by=by),),
        )
        assert _sigma(report)[1].no_event_read == words

    def test_one_a_process_outside_the_tree_made_is_left_out(self) -> None:
        report = _report(_row("scheduled_task", "ExampleTask7731"))
        assert report.dynamic is not None
        other = report.dynamic.process_tree[1]
        other.command_line = "schtasks /create /tn ExampleTask7731 /tr a"
        assert _drafts(report, "sigma") == []
        (why,) = [item.why for item in drafts_not_built(report, []) if item.kind == "sigma"]
        assert ANOTHER_PROCESS_S in why
        # Without a process of the sample in the listing, nothing says whose it is.
        report.dynamic.process_tree = [other.model_copy(update={"sample_process_tree": None})]
        assert _sigma(report)[1].no_event_read == ""


class TestAProcessOutsideTheTree:
    """What it did selects for no kind of rule."""

    @pytest.mark.parametrize(
        ("kind", "element"),
        [
            ("image", "\\example7731.exe"),
            ("command", "C:\\Data\\example7731.dat"),
            ("data", "C:\\Data\\example7731.exe"),
        ],
    )
    @pytest.mark.parametrize("own", [True, False])
    def test_only_the_sample_s_own_selects(self, kind: str, element: str, own: bool) -> None:
        by = "10" if own else "40"
        mod = RegistryMod(hive="HKCU", key=VENDOR_KEY, value_name="v", new_value=element, pids=[by])
        report = _report(mods=(mod,))
        assert report.dynamic is not None
        node = report.dynamic.process_tree[0 if own else 1]
        node.name, node.command_line = "C:\\example7731.exe", f"x.exe {element}"
        rests = RunEvents(report).standing(kind, element, refs=[CODE])
        assert rests == (Standing() if own else Standing(ANOTHER_PROCESS_S))


class TestANameARecordHoldsIsSaidToBeNamed:
    """Whatever the record states, and however it states the name."""

    @pytest.mark.parametrize(
        ("kind", "value", "command"),
        [
            ("registry", f"{VENDOR_KEY}\\Seen", "x.exe HKCU\\Software\\ExampleVendor7731\\Seen"),
            ("registry_value", f"{VENDOR_KEY}\\Seen", f"reg add {VENDOR_KEY} /v Seen /d 1"),
            (
                "registry_value",
                f"{VENDOR_KEY}\\Seen",
                "Set-ItemProperty -Path HKCU:\\Software\\ExampleVendor7731 -Name 'Seen'",
            ),
            (
                "path",
                "C:\\ProgramData\\Example77\\note7731.txt",
                "x C:/ProgramData/Example77/note7731.txt",
            ),
            ("folder", "C:\\ProgramData\\Example7731\\", 'x "C:\\ProgramData\\Example7731"'),
            ("ads", ":example7731", "more < C:\\a.txt:example7731"),
            ("named_pipe", "\\\\.\\pipe\\example7731", "x \\\\.\\pipe\\example7731"),
            ("domain", "c2.example7731.net", "ping c2.example7731.net"),
            ("ip", "203.0.113.77", "ping 203.0.113.77 -n 1"),
            ("url", "http://c2.example7731.net/gate", "curl http://c2.example7731.net/gate"),
        ],
    )
    def test_of_every_kind(self, kind: str, value: str, command: str) -> None:
        def _said(line: str) -> str:
            (rule,) = [
                rule
                for rule in build_detection_rules(_report(_row(kind, value), command=line))
                if rule.kind != "yara"
            ]
            return rule.no_event_read

        assert _said("x.exe") == f"its one value {NO_EVENT_READ}"
        assert _said(command) == f"its one value {NAMED_ONLY}"

    def test_a_name_inside_another_is_not_the_name(self) -> None:
        command = "ping c2.example7731.net.example.org & x C:\\note7731.txt.bak & y my-note7731.txt"
        events = RunEvents(_report(command=command))
        for kind, value in (("domain", "c2.example7731.net"), ("path", "\\note7731.txt")):
            assert events.standing(kind, value, refs=[CODE]).basis == "text"

    @pytest.mark.parametrize("whole_report", [True, False])
    def test_in_an_answer_or_a_whole_report_the_report_has_no_row_of(
        self, whole_report: bool
    ) -> None:
        call = {
            "api": "RegSetValueExW",
            "arguments": [
                {"name": "FullName", "value": VENDOR_KEY},
                {"name": "ValueName", "value": "Seen"},
            ],
        }
        report = _report(_row("registry_value", f"{VENDOR_KEY}\\Seen"))
        # A report's part on the file itself is no record of a run.
        static = {"strings": [f"{VENDOR_KEY}\\Seen"], "static": {"a": f"{VENDOR_KEY}\\Seen"}}
        report.run_records = RunRecords(reports=[DetonationRecord(report=static)])
        assert NO_EVENT_READ in _sigma(report)[1].no_event_read
        if whole_report:
            held: dict[str, Any] = {"processes": [{"pid": 10, "calls": [call]}]}
            report.run_records = RunRecords(reports=[DetonationRecord(report=held)])
        else:
            answer = {"section": "processes", "rows": [call], "requested_by": []}
            report.run_records = RunRecords([_answer(answer)])
        assert _sigma(report)[1].no_event_read == f"its one value {NAMED_ONLY}"

    @pytest.mark.parametrize(
        ("block", "held", "named"),
        [
            # The document's own words for the form's parts, past what an answer shows.
            ("dropped", [{"name": f"f{n}.bin"} for n in range(399)] + [{"name": NOTED}], True),
            ("ids", {"alerts": [], "files": [{"filename": NOTED}]}, True),
            ("behavior", {"enhanced": [{"data": {"file": NOTED}}]}, True),
            # A block of the sandbox's own that the form has no part for.
            ("a_block_of_its_own", {"rows": [{"path": NOTED}]}, True),
            ("a_block_of_its_own", {NOTED: 3}, True),
            # The file, the job and the platform's own words.
            ("target", {"file": {"name": NOTED}}, False),
            ("static", {"strings": [NOTED]}, False),
            ("strings", [NOTED], False),
            ("info", {"custom": NOTED}, False),
            ("cti", {"names": [NOTED]}, False),
            ("launched_with", {"arguments": NOTED}, False),
        ],
    )
    def test_the_document_a_live_run_holds_is_read_by_its_own_words(
        self, block: str, held: Any, named: bool
    ) -> None:
        published, extras, arrangement = kept_source({"behavior": {}, block: held}, {})
        document = compose(
            SandboxReport(**BOX, published=published, extras=extras, arrangement=arrangement)
        )
        assert document[block] == held
        records = RunRecords(reports=[DetonationRecord(report=document)])
        report = _report(_row("path", NOTED))
        report.run_records = records
        words = NAMED_ONLY if named else NO_EVENT_READ
        assert _sigma(report)[1].no_event_read == f"its one value {words}"

    def test_a_document_laid_out_from_the_form_is_read_too(self) -> None:
        rows = [{"name": f"f{n}.bin"} for n in range(399)] + [{"name": NOTED}]
        document = compose(SandboxReport(**BOX, dropped_files=rows))
        report = _report(_row("path", NOTED))
        report.run_records = RunRecords(reports=[DetonationRecord(report=document)])
        assert _sigma(report)[1].no_event_read == f"its one value {NAMED_ONLY}"

    @pytest.mark.parametrize("ran", [True, False])
    @pytest.mark.parametrize(
        ("tool", "source", "output", "named"),
        [
            ("get_report", "mcp:box7731", json.dumps({"seen": [{"file": NOTED}]}), True),
            ("get_report", "mcp:box7731", json.dumps([{"file": NOTED}]), True),
            ("get_report", "mcp:box7731", f"wrote:\n  {NOTED} at 0:07\n", True),
            ("get_report", "mcp:box7731", json.dumps({"seen": [NOTED + "x"]}), False),
            ("decompile_function", "mcp:box7731", json.dumps({"code": NOTED}), False),
            ("list_strings", "mcp:box7731", json.dumps([NOTED]), False),
            ("get_xrefs", "mcp:box7731", json.dumps([NOTED]), False),
            # The platform's reader of the run's earlier entries, whatever they are of.
            ("read_evidence", None, json.dumps({"entry": NOTED}), False),
            ("strings_from_file", "pack", json.dumps({"strings": [NOTED]}), False),
        ],
    )
    def test_an_answer_of_a_tool_nothing_says_read_the_file_alone(
        self, tool: str, source: str | None, output: str, named: bool, ran: bool
    ) -> None:
        entry = build_entry(
            entry_id="ev_0009",
            seq=2,
            agent="pipeline" if source == "pack" else "dynamic",
            tool=tool,
            args={},
            server=None,
            output=output,
            source=source,
        )
        report = _report(_row("path", NOTED), ran=ran)
        report.run_records = RunRecords([entry])
        body, rule = _sigma(report)
        assert (NAMED_ONLY in rule.no_event_read) == named == (NAMED_ONLY in body["description"])
        assert (NO_RUN in rule.no_event_read) == (not ran)

    def test_a_whole_report_alone_is_a_run_that_was_read(self) -> None:
        report = _report(_row("path", NOTED), ran=False)
        report.run_records = RunRecords(reports=[DetonationRecord(report={"behavior": {}})])
        assert _sigma(report)[1].no_event_read == f"its one value {NO_EVENT_READ}"

    def test_what_the_platform_says_of_its_own_request_is_no_record(self) -> None:
        answer = {
            "detonation": "d2",
            "launched_with": "--plan ExampleTask7731",
            "requested_by": [{"why": "to see ExampleTask7731 made"}],
            "processes": [],
        }
        report = _report(_row("scheduled_task", "ExampleTask7731"))
        report.run_records = RunRecords([_answer(answer)])
        assert NO_EVENT_READ in _sigma(report)[1].no_event_read

    def test_a_value_looked_at_that_a_command_of_the_sample_names_is_kept(self) -> None:
        value = f"{VENDOR_KEY}\\Seen"
        command = f"reg add {VENDOR_KEY} /v Seen /d 1"
        row, act = _row("registry_value", value), _acted(value, "opened")
        assert _drafts(_report(row, acts=(act,)), "sigma") == []
        _body, rule = _sigma(_report(row, acts=(act,), command=command))
        assert rule.no_event_read == f"its one value {NAMED_ONLY}"


class TestTraffic:
    def _body(self, report: MalwareReport) -> str:
        (rule,) = _drafts(report, "suricata")
        assert rule.compile_error is None
        return rule.body

    def test_a_name_the_sample_asked_for_carries_no_mark(self) -> None:
        seen = NetworkDomain(fqdn="c2.example7731.net", source="sandbox", sample_process_tree=True)
        report = _report(_row("domain", "c2.example7731.net"), network=NetworkIOCs(domains=[seen]))
        assert NO_EVENT_READ[1:] not in self._body(report)

    def test_a_name_only_the_file_holds_is_marked(self) -> None:
        report = _report(_row("domain", "c2.example7731.net"))
        body = self._body(report)
        assert "# With no matching sandbox event read.\nalert dns" in body

    def test_a_name_only_another_process_asked_for_is_left_out(self) -> None:
        other = NetworkDomain(
            fqdn="c2.example7731.net", source="sandbox", sample_process_tree=False
        )
        row = _row("domain", "c2.example7731.net", ref="ev_0003")
        report = _report(row, network=NetworkIOCs(domains=[other]))
        # A sweep of the file's strings is no read of its code.
        report.evidence_index.append(
            EvidenceIndexRow(id="ev_0003", tool="iocs_from_file", agent="pipeline", source="pack")
        )
        assert _drafts(report, "suricata") == []
        (why,) = [item.why for item in drafts_not_built(report, []) if item.kind == "suricata"]
        assert ANOTHER_PROCESS_S in why

    @pytest.mark.parametrize("kind", ["domain", "url", "ip"])
    def test_one_the_file_s_code_is_cited_for_stays_and_says_whose_traffic_it_was(
        self, kind: str
    ) -> None:
        host = "203.0.113.77" if kind == "ip" else "c2.example7731.net"
        value = f"http://{host}/gate" if kind == "url" else host
        side: dict[str, Any] = {"source": "sandbox", "sample_process_tree": False}
        seen = {
            "domain": {"domains": [NetworkDomain(fqdn=host, **side)]},
            "url": {"urls": [NetworkURL(url=value, **side)]},
            "ip": {"ips": [NetworkIP(address=host, **side)]},
        }[kind]
        report = _report(_row(kind, value, ref=CODE), network=NetworkIOCs(**seen))
        (rule,) = _drafts(report, "suricata")
        assert rule.compile_error is None
        assert f"# R{ANOTHER_S_TRAFFIC[1:]}.\nalert" in rule.body
        assert NO_EVENT_READ[1:] not in rule.body
        assert rule.standing is not None and f"its one value {ANOTHER_S_TRAFFIC}" in rule.standing

    def test_the_request_to_a_hidden_name_recorded_in_the_clear_keeps_its_rule(self) -> None:
        url = f"http://{HIDDEN}.onion/chat"
        seen = NetworkURL(url=url, source="sandbox", sample_process_tree=True)
        body = self._body(
            _report(
                _row("url", url),
                _row("domain", f"{HIDDEN}.onion"),
                network=NetworkIOCs(urls=[seen]),
            )
        )
        assert f'http.host; content:"{HIDDEN}.onion"' in body
        assert "no sensor reads" not in body

    @pytest.mark.parametrize("longer", ["", "abcdefgh"])
    @pytest.mark.parametrize("seen_by", ["nothing", "a tool", "another"])
    def test_no_mark_takes_the_room_of_a_rule(self, longer: str, seen_by: str) -> None:
        rows = [
            _row(kind, value, ref=RUN if seen_by == "a tool" else CODE)
            for n in range(12)
            for kind, value in (
                ("domain", f"c{n}{longer}.vendor7731.example"),
                ("ip", f"203.0.113.{n + 1}"),
                ("url", f"http://u{n}{longer}.vendor7731.example/p{n}"),
                ("user_agent", f"Agent7731/{n}.0"),
            )
        ]
        others = [
            NetworkDomain(fqdn=row.value, source="sandbox", sample_process_tree=False)
            for row in rows
            if row.kind == "domain" and seen_by == "another"
        ]
        body = self._body(_report(*rows, network=NetworkIOCs(domains=others)))

        sids = [int(sid) for sid in re.findall(r"^alert .*sid:(\d+);", body, re.M)]
        assert len(sids) == 37 and "cut at the draft's size" not in body
        words = {"nothing": NO_EVENT_READ, "a tool": NAMED_ONLY, "another": ANOTHER_S_TRAFFIC}
        (mark,) = [line for line in body.splitlines() if words[seen_by][1:] in line]
        last = sids[11] if seen_by == "another" else sids[-1]
        assert mark.endswith(f", for a value of each of these rules: SID {sids[0]}-{last}.")

    def test_without_a_run_the_draft_says_so_once(self) -> None:
        report = _report(
            _row("domain", "c2.example7731.net"), _row("domain", "d2.example7731.net"), ran=False
        )
        body = self._body(report)
        assert body.count("# No sandbox event was read.") == 1
        assert NO_EVENT_READ[1:] not in body

    @pytest.mark.parametrize("scheme", ["http", "https"])
    def test_a_url_in_an_anonymity_network_is_drafted_as_the_look_up_of_its_name(
        self, scheme: str
    ) -> None:
        body = self._body(_report(_row("url", f"{scheme}://{HIDDEN}.onion/chat")))
        assert "http.host" not in body and "tls.sni" not in body
        assert f'dns.query; dotprefix; content:".{HIDDEN}.onion"' in body
        assert "The rule matches a look-up of the name" in body

    def test_a_name_and_a_url_on_it_give_one_rule(self) -> None:
        body = self._body(
            _report(_row("domain", f"{HIDDEN}.onion"), _row("url", f"http://{HIDDEN}.onion/chat"))
        )
        assert body.count("\nalert ") == 1

    def test_a_url_seen_in_a_run_is_matched_as_before(self) -> None:
        url = "http://c2.example7731.net/gate"
        seen = NetworkURL(url=url, source="sandbox", sample_process_tree=True)
        body = self._body(_report(_row("url", url), network=NetworkIOCs(urls=[seen])))
        assert 'http.host; content:"c2.example7731.net"' in body
        assert NO_EVENT_READ[1:] not in body


def test_two_samples_of_one_family_give_rule_names_that_load_together() -> None:
    names = [
        rule.name
        for digest in ("a" * 64, "b" * 64)
        for rule in _drafts(
            _report(_row("path", "C:\\ProgramData\\Example7731.bin"), sha256=digest), "yara"
        )
    ]
    assert len(set(names)) == 2
    assert not any(digest * 16 in name for name in names for digest in "ab")


def test_an_element_nothing_holds_is_left_out() -> None:
    events = RunEvents(_report())
    assert events.standing("registry", "\\Software\\Example7731").left_out
    assert not events.standing("registry", "\\Software\\Example7731", refs=[CODE]).left_out


def _answer(data: dict[str, Any]) -> LedgerEntry:
    """A sandbox's answer the platform recorded."""
    return build_entry(
        entry_id="ev_0009",
        seq=2,
        agent="dynamic",
        tool="sandbox_processes",
        args={},
        server=None,
        output=json.dumps(data),
        source="sandbox",
    )


def test_looking_a_name_up_costs_what_the_record_is_long() -> None:
    def _built(size: int) -> RunEvents:
        calls = [{"key": "C:\\Example7731", "name": f"seen{n} " * 5} for n in range(size)]
        # Each word of the name looked up stands somewhere, so the text is searched.
        calls.append({"name": "none"})
        report = _report(command='schtasks /create /tn a /tr "b ' * size)
        report.run_records = RunRecords(reports=[DetonationRecord(report={"processes": calls})])
        return RunEvents(report)

    assert_scales(
        _built,
        5_000,
        lambda events: events.standing("path", "\\Example7731\\none", refs=[CODE]),
    )


def test_reading_the_records_costs_what_they_are_long() -> None:
    def _built(size: int) -> list[DetonationRecord]:
        calls = [{"key": f"C:\\Example{n}", "arguments": [f"seen{n}"] * 5} for n in range(size)]
        return [DetonationRecord(report={"behavior": {"calls": calls}})]

    assert_scales(
        _built, 1_000, lambda reports: RunRecords(reports=reports).holds("none7731", "", "")
    )


def test_many_names_cost_one_reading_of_the_record(monkeypatch: pytest.MonkeyPatch) -> None:
    searched: list[str] = []
    real = recorded_events._stands_whole

    def _counted(text: str, name: str, **more: Any) -> bool:
        searched.append(name)
        return real(text, name, **more)

    calls = [{"path": f"C:\\Data\\seen{n}.txt"} for n in range(50)]
    records = RunRecords(reports=[DetonationRecord(report={"behavior": {"calls": calls}})])
    monkeypatch.setattr(recorded_events, "_stands_whole", _counted)
    for n in range(300):
        assert not records.holds(f"none{n}.txt", "", "")
    assert searched == []
    assert records.holds("data\\seen7.txt", "data", "seen7.txt")
    # Where the end is not known, the last word of the name may go on.
    assert records.holds("data\\see", "data", "see", open_ended=True)
    assert not records.holds("data\\see", "data", "see")


def test_no_word_of_a_mark_says_what_a_run_did_not_do() -> None:
    marks = [
        *(getattr(recorded_events, name) for name in ("KEY_ONLY_LOOKED_AT", "NOTHING_HOLDS_IT")),
        *(ANOTHER_PROCESS_S, NO_RUN, *recorded_events.WITHOUT_EVENT.values()),
        *(file_acts.OPENED, file_acts.ENDING_APPENDED),
    ]
    for mark in marks:
        assert not re.search(r"not seen|never|did not|unseen|no record|state no", mark), mark


@pytest.mark.parametrize("opened", ['"', "(", "a:", "-x ", "register-scheduledtask -a (", "\\"])
def test_reading_a_command_is_linear(opened: str) -> None:
    assert_scales(lambda size: f"schtasks /create {opened * size}", 100_000, _tasks_made)


@pytest.mark.parametrize("name", ["listed_writes", "notable_apis"])
def test_a_list_of_a_run_alone_is_a_record_of_one(name: str) -> None:
    row: Any = "C:\\a.txt" if name == "listed_writes" else {"api": "Sleep"}
    report = _report(ran=False)
    report.dynamic = DynamicBehavior(**{name: [row]})
    assert RunEvents(report).ran


def test_reading_the_record_is_linear() -> None:
    def _built(size: int) -> MalwareReport:
        acts = tuple(_acted(f"{VENDOR_KEY}\\v{i}", "opened") for i in range(size))
        return _report(acts=acts, command="schtasks /tn " * size)

    assert_scales(
        _built, 200, lambda report: RunEvents(report).standing("registry", "\\Example\\none")
    )


@pytest.mark.parametrize("name", ["domains", "urls", "ips"])
def test_traffic_a_sandbox_recorded_is_a_record_of_a_run(name: str) -> None:
    row = {
        "domains": NetworkDomain(fqdn="c2.example7731.net", source="sandbox"),
        "urls": NetworkURL(url="http://c2.example7731.net/", source="sandbox"),
        "ips": NetworkIP(address="203.0.113.77", source="sandbox"),
    }[name]
    assert RunEvents(_report(ran=False, network=NetworkIOCs(**{name: [row]}))).ran
    held = row.model_copy(update={"source": "strings"})
    assert not RunEvents(_report(ran=False, network=NetworkIOCs(**{name: [held]}))).ran


def test_a_count_of_every_value_says_each() -> None:
    assert without_event_words(["text"] * 3, 3, True) == f"each of its 3 values {NO_EVENT_READ}"
    assert without_event_words(["text"], 1, True) == f"its one value {NO_EVENT_READ}"
    assert without_event_words(["text"], 3, True) == f"1 of its 3 values {NO_EVENT_READ}"


def test_a_value_a_row_places_in_a_detonation_is_never_said_to_have_no_run() -> None:
    row = ConsolidatedIOC(
        type="Domain",
        kind="domain",
        value="c2.example.net",
        source="strings",
        published="yes: recorded",
        observed_in=[ObservedIn(detonation="d2")],
    )
    events = RunEvents(
        MalwareReport(
            identity=SampleIdentity(hashes=FileHashes(sha256="7" * 64)), consolidated_iocs=[row]
        )
    )

    assert events.ran
    standing = events.standing("domain", row.value, source="strings", recorded=True)
    assert (standing.left_out, standing.basis) == ("", "named")
