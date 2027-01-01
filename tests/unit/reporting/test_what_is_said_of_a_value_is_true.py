"""What the report and the exports say of a published or a refused host value is the case.

A registry value stated by its name alone is written under the one key the run's writes give
that name. A task or a service the program's own code creates by a whole command counts as
shown, and its row says that no run showed it. The reason a value has no STIX object names
what it lacks, section 8.1 counts what the bundle leaves out, and a drafted rule is marked
printed only where the report prints its body.

Every value is synthetic.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.pipeline.validation import EntryTexts
from malspark.reporting.builder import MalwareReportBuilder, build_consolidated_iocs
from malspark.reporting.detection_signatures import rule_standing
from malspark.reporting.misp import build_misp_attributes
from malspark.reporting.models import (
    DetectionRule,
    DynamicBehavior,
    FileHashes,
    HostIdentifier,
    IndicatorRecord,
    MalwareReport,
    ProcessNode,
    RegistryMod,
    SampleIdentity,
    TechnicalAnalysis,
)
from malspark.reporting.own_commands import own_commands
from malspark.reporting.renderers.markdown import MarkdownRenderer
from malspark.reporting.renderers.stix_renderer import publishes, row_pattern
from malspark.reporting.stated_host_values import identifier_answers, with_held_in
from malspark.schemas.evidence import LedgerEntry
from tests.linear_cost import assert_scales

OWN, LIBRARY = 0x401000, 0x409000
RUN = "Software\\Example7731\\Start"
VALUE, TASK, SERVICE = "ExampleRelay7731", "example_nightly7731", "ExampleRelaySvc7731"
SETS = ["add", f"HKCU\\{RUN}", "/v", VALUE, "/t", "REG_SZ", "/d", None, "/f"]
MAKES_TASK = ["/Create", "/SC", "ONCE", "/TN", TASK, "/TR", None, "/ST", None]
MAKES_SERVICE = [
    {"made_from": ["\\\\", None]},
    "create",
    SERVICE,
    {"made_from": ['binPath="', None, '"']},
]


def _list(program: str, items: list[Any], **more: Any) -> dict[str, Any]:
    return {
        "at": "0x401080",
        "callee": "0x40a000",
        "before": [program],
        "entries": len(items),
        "items": items,
        **more,
    }


def _index(*lists: dict[str, Any], texts: tuple[str, ...] = (), at: int = OWN) -> LedgerEntry:
    cells = [{"text": t, "at": hex(0x500000 + n * 4096)} for n, t in enumerate(texts)]
    data = {
        "image_base": "0x400000",
        "rows": [
            {"function": hex(at), "direct": 1, "plain_strings": cells, "text_lists": list(lists)}
        ],
        "own_functions": {hex(OWN): 64},
        "named_by": "the file's own function table",
    }
    return LedgerEntry.model_validate(
        {
            "id": "ev_0007",
            "agent": "pipeline",
            "stage": "triage_pack",
            "tool": "code_index",
            "facts": {"v": 1, "kind": "function_index", "reader": "function_table"},
            "ok": True,
            "structured": data,
            "output": json.dumps(data),
        }
    )


def _seen(*rows: dict[str, str]) -> LedgerEntry:
    """An answer of a tool that watched the run, one record a row."""
    data = {"rows": list(rows)}
    return LedgerEntry.model_validate(
        {
            "id": "ev_0008",
            "agent": "dynamic",
            "stage": "analysis",
            "tool": "watched",
            "server": "example",
            "ok": True,
            "structured": data,
            "output": json.dumps(data),
        }
    )


def _report(
    *rows: tuple[str, str, str],
    entry: LedgerEntry,
    dynamic: DynamicBehavior | None = None,
    seen: LedgerEntry | None = None,
) -> MalwareReport:
    report = MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="7" * 64), platform="windows"),
        verdict="Malware",
        overall_confidence=0.9,
        malware_category="loader",
        dynamic=dynamic or DynamicBehavior(),
    )
    cited = [entry] if seen is None else [entry, seen]
    items = [
        HostIdentifier(kind=kind, value=value, use=use, evidence_refs=[one.id for one in cited])
        for kind, value, use in rows
    ]
    report.technical_analysis = TechnicalAnalysis(
        host_identifiers=with_held_in(items, EntryTexts.from_ledger(cited), report)
    )
    report.consolidated_iocs = build_consolidated_iocs(report)
    return MalwareReportBuilder.attach_detection_signatures(report)


def _said(report: MalwareReport) -> dict[str, str]:
    return {stated.value: answer for stated, answer in identifier_answers(report)}


def _ran(line: str, *, inside: bool = True) -> DynamicBehavior:
    node = ProcessNode(pid=12, name="reg.exe", command_line=line, sample_process_tree=inside)
    return DynamicBehavior(process_tree=[node])


STATED = ("registry value", VALUE, "creates/writes")
NAMED = _index(texts=(VALUE,))
GUEST = "S-1-5-21-1111111111-2222222222-3333333333-1001"


def _mod(hive: str, key: str = RUN, **more: Any) -> RegistryMod:
    return RegistryMod(hive=hive, key=key, value_name=VALUE, operation="modify", **more)


def _marked(value: str, *acts: str) -> IndicatorRecord:
    return IndicatorRecord(
        kind="registry_value", value=value, process_id="12", registry_acts=list(acts)
    )


def _wrote(*mods: RegistryMod, marks: tuple[IndicatorRecord, ...] = ()) -> dict[str, Any]:
    """The run's registry records, in the report and in the entry that shows them."""
    rows = [{"key": f"{mod.hive}\\{mod.key}", "name": VALUE} for mod in mods]
    return {
        "dynamic": DynamicBehavior(registry_mods=list(mods), indicator_records=list(marks)),
        "seen": _seen(*rows, *({"mark": mark.value} for mark in marks)),
    }


class TestAValueNamedWithoutItsKey:
    def _one(self, report: MalwareReport) -> str:
        (value,) = _said(report)
        return value

    @pytest.mark.parametrize("key", [f"HKCU\\{RUN}", f"HKLM\\{RUN}"])
    def test_is_published_under_the_key_a_command_of_the_run_gives_it(self, key: str) -> None:
        line = f"reg add {key} /v {VALUE} /d x"
        report = _report(STATED, entry=NAMED, dynamic=_ran(line), seen=_seen({"line": line}))
        assert self._one(report) == f"{key}\\{VALUE}"
        (row,) = [r for r in report.consolidated_iocs if VALUE in r.value]
        assert row.value == f"{key}\\{VALUE}" and VALUE in str(row_pattern(row, report))
        (misp,) = [a for a in build_misp_attributes(report, owner="x") if VALUE in a["value"]]
        assert misp["value"].endswith(f"\\{RUN}\\{VALUE}")

    def test_is_published_under_the_key_the_own_code_gives_it(self) -> None:
        report = _report(STATED, entry=_index(_list("reg", SETS), texts=(VALUE,)))
        assert self._one(report) == f"HKCU\\{RUN}\\{VALUE}"

    @pytest.mark.parametrize("acts", [(), ("set",), ("opened", "created")])
    def test_is_published_under_the_key_a_signature_s_indicator_holds(
        self, acts: tuple[str, ...]
    ) -> None:
        path = f"\\REGISTRY\\MACHINE\\{RUN}\\{VALUE}"
        report = _report(STATED, entry=NAMED, **_wrote(marks=(_marked(path, *acts),)))
        assert self._one(report) == path

    @pytest.mark.parametrize("act", ["read", "deleted", "opened"])
    def test_takes_no_key_from_what_was_only_looked_at_or_removed(self, act: str) -> None:
        mark = _marked(f"HKLM\\Software\\Other7731\\{VALUE}", act)
        assert self._one(_report(STATED, entry=NAMED, **_wrote(marks=(mark,)))) == VALUE
        beside = _report(STATED, entry=NAMED, **_wrote(_mod("HKCU"), marks=(mark,)))
        assert self._one(beside) == f"HKCU\\{RUN}\\{VALUE}"

    def test_with_two_keys_stays_as_stated(self) -> None:
        entry = _index(_list("reg", SETS), texts=(VALUE,))
        assert self._one(_report(STATED, entry=entry, **_wrote(_mod("HKLM")))) == VALUE

    def test_takes_no_key_from_a_process_outside_the_sample_s_tree(self) -> None:
        line = f"reg add HKLM\\{RUN} /v {VALUE} /d x"
        ran = _ran(line, inside=False)
        report = _report(STATED, entry=NAMED, dynamic=ran, seen=_seen({"line": line}))
        assert self._one(report) == VALUE

    def test_reads_the_registry_channel_too(self) -> None:
        report = _report(STATED, entry=NAMED, **_wrote(_mod("HKLM")))
        assert self._one(report) == f"HKLM\\{RUN}\\{VALUE}"

    def test_takes_no_key_of_a_write_the_cited_entries_do_not_show(self) -> None:
        wrote = _wrote(_mod("HKLM"))
        assert self._one(_report(STATED, entry=NAMED, dynamic=wrote["dynamic"])) == VALUE
        apart = _seen({"key": f"HKLM\\{RUN}", "name": "Other7731"}, {"name": VALUE})
        report = _report(STATED, entry=NAMED, dynamic=wrote["dynamic"], seen=apart)
        assert self._one(report) == VALUE

    def test_takes_no_key_of_a_hive_the_record_does_not_state(self) -> None:
        report = _report(STATED, entry=NAMED, **_wrote(_mod("UNKNOWN")))
        assert self._one(report) == VALUE
        assert _said(report)[VALUE].startswith("yes: ")

    @pytest.mark.parametrize("hive", [f"HKU\\{GUEST}", f"\\REGISTRY\\USER\\{GUEST}"])
    def test_names_no_account_of_the_guest(self, hive: str) -> None:
        mark = _marked(f"{hive}\\{RUN}\\{VALUE}")
        alone = _report(STATED, entry=NAMED, **_wrote(marks=(mark,)))
        assert self._one(alone) == f"HKEY_CURRENT_USER\\{RUN}\\{VALUE}"
        coded = _index(_list("reg", SETS), texts=(VALUE,))
        beside = _report(STATED, entry=coded, **_wrote(marks=(mark,)))
        assert self._one(beside) == f"HKCU\\{RUN}\\{VALUE}"
        for report in (alone, beside):
            assert GUEST not in json.dumps(build_misp_attributes(report, owner="x"))
        cloud = _marked(f"HKU\\S-1-12-1-1-2-3-4\\{RUN}\\{VALUE}")
        clouded = _report(STATED, entry=NAMED, **_wrote(marks=(cloud,)))
        assert self._one(clouded) == f"HKEY_CURRENT_USER\\{RUN}\\{VALUE}"

    def test_an_entry_s_folded_text_leaves_the_name_as_stated(self) -> None:
        line = f"reg add HKLM\\{RUN} /v {VALUE} /d x"
        row = {"pid": "12", "ppid": "4", "command_line": line}
        report = _report(STATED, entry=NAMED, seen=_seen(row))
        assert self._one(report) == f"hklm\\{RUN.lower()}\\{VALUE}"

    def test_without_a_key_says_what_it_lacks(self) -> None:
        answer = _said(_report(STATED, entry=NAMED))[VALUE]
        assert "no STIX object for a value named without its key; carried by" in answer
        assert "this kind" not in answer

    @pytest.mark.parametrize(
        "folder", ["ExampleStage7731", "%APPDATA%\\Example7731\\Stage", "\\Example7731\\Stage"]
    )
    def test_a_folder_without_a_drive_or_share_says_what_it_lacks(self, folder: str) -> None:
        row = ("folder", folder, "creates/writes")
        answer = _said(_report(row, entry=_index(texts=(folder,))))[folder]
        assert "no STIX object for a folder not written from a drive or a share" in answer


class TestACreationInTheOwnCode:
    @pytest.mark.parametrize(
        ("kind", "value", "program", "items"),
        [
            ("scheduled task", TASK, "schtasks", MAKES_TASK),
            ("service", SERVICE, "sc", MAKES_SERVICE),
            ("registry value", f"HKCU\\{RUN}\\{VALUE}", "reg", SETS),
        ],
    )
    def test_counts_as_shown_and_says_no_run_showed_it(
        self, kind: str, value: str, program: str, items: list[Any]
    ) -> None:
        entry = _index(_list(program, items), texts=(value,))
        report = _report((kind, value, "not shown"), entry=entry)
        answer = _said(report)[value]
        assert answer.startswith(f"yes: stated by the analysis ({kind}), found whole in ev_0007; ")
        # The service's command names the host it is for.
        host = " on a host the command names" if kind == "service" else ""
        assert (
            f"the program's own code holds the whole command that creates it{host} (ev_0007), "
            "and no run showed it"
        ) in answer
        (row,) = [r for r in report.consolidated_iocs if r.value == value]
        assert publishes(row.published)
        printed = MarkdownRenderer(layout="analyst").render(report)
        assert f"holds the whole command that creates it{host}, and no run showed it" in printed

    def test_a_service_is_said_to_be_in_no_sigma_draft(self) -> None:
        entry = _index(_list("sc", MAKES_SERVICE), texts=(SERVICE,))
        report = _report(("service", SERVICE, "creates/writes"), entry=entry)
        assert _said(report)[SERVICE].endswith("carried by /iocs and MISP")
        assert not any(SERVICE in rule.body for rule in report.detection_signatures)

    def test_a_run_that_names_it_is_not_denied(self) -> None:
        entry = _index(_list("schtasks", MAKES_TASK), texts=(TASK,))
        ran = _ran(f"schtasks /Create /TN {TASK} /TR x.exe /SC ONCE")
        answer = _said(_report(("scheduled task", TASK, "not shown"), entry=entry, dynamic=ran))
        assert answer[TASK].startswith("yes: ") and "no run" not in answer[TASK]
        stated = ("scheduled task", TASK, "creates/writes")
        answer = _said(_report(stated, entry=entry, dynamic=ran))
        assert "own code" not in answer[TASK]

    @pytest.mark.parametrize(
        "wrote",
        [
            {"dynamic": _ran(f"reg add HKEY_CURRENT_USER\\{RUN} /v {VALUE} /d x")},
            _wrote(_mod("HKU", f"{GUEST}\\{RUN}")),
            _wrote(marks=(_marked(f"\\REGISTRY\\USER\\{GUEST}\\{RUN}\\{VALUE}"),)),
        ],
    )
    def test_a_run_that_names_it_under_another_spelling_is_not_denied(self, wrote: Any) -> None:
        path = f"HKCU\\{RUN}\\{VALUE}"
        entry = _index(_list("reg", SETS), texts=(path,))
        answer = _said(_report(("registry value", path, "not shown"), entry=entry, **wrote))[path]
        assert "the program's own code holds the whole command" in answer
        assert "no run" not in answer

    def test_a_value_the_analysis_says_is_only_read_keeps_its_refusal(self) -> None:
        entry = _index(_list("schtasks", MAKES_TASK), texts=(TASK,))
        answer = _said(_report(("scheduled task", TASK, "reads/checks"), entry=entry))[TASK]
        assert answer.startswith("no: the analysis says the sample only reads or checks it")

    @pytest.mark.parametrize(
        "entry",
        [
            _index(_list("schtasks", ["/Delete", "/TN", TASK, "/F"]), texts=(TASK,)),
            _index(_list("schtasks", ["/Create", "/TN", TASK]), texts=(TASK,)),
            _index(_list("schtasks", MAKES_TASK, texts_shortened=1), texts=(TASK,)),
            _index(_list("schtasks", MAKES_TASK, entries=12), texts=(TASK,)),
            _index(_list("schtasks", MAKES_TASK), texts=(TASK,), at=LIBRARY),
            _index(texts=(TASK, f"cannot run schtasks /create /tn {TASK} /tr x")),
            _index(texts=(TASK, f"schtasks /create /tr x.exe /tn {TASK}")),
            _index(texts=(TASK, f"Usage:\n  schtasks /create /tn {TASK} /tr x.exe /sc once")),
            _index(texts=(TASK, f"schtasks makes it:\nschtasks /create /tn {TASK} /tr x.exe /f")),
        ],
    )
    def test_anything_less_than_a_whole_command_shows_nothing(self, entry: LedgerEntry) -> None:
        answer = _said(_report(("scheduled task", TASK, "not shown"), entry=entry))[TASK]
        assert answer == "no: the analysis does not show the sample creating or writing it"


def _tasks(*lists: dict[str, Any], texts: tuple[str, ...] = ()) -> set[str]:
    return set(own_commands([_index(*lists, texts=texts)]).tasks)


class TestTheCommandsRead:
    def test_a_name_with_a_gap_is_no_name(self) -> None:
        for name in (None, {"made_from": ["example_%d", None]}, "example_%s", "%A%%B%"):
            items = ["/Create", "/TN", name, "/TR", "x.exe"]
            assert _tasks(_list("schtasks", items)) == set()
        assert _tasks(texts=('schtasks /create /tn "%s" /tr "%s"',)) == set()

    def test_a_text_that_may_be_written_over_is_no_name(self) -> None:
        held = {"text": TASK, "section_writable": True}
        assert _tasks(_list("schtasks", ["/Create", "/TN", held, "/TR", "x.exe"])) == set()

    @pytest.mark.parametrize(
        "listed",
        [
            _list("C:\\Windows\\System32\\schtasks.exe", MAKES_TASK),
            _list("cmd", ["/C", "schtasks", *MAKES_TASK]),
            _list("cmd.exe", ["/c", f'schtasks /create /tn "{TASK}" /tr "%s" /sc once']),
            _list("schtasks", ["/create", "/xml", None, "/tn", f"\\{TASK.upper()}"]),
        ],
    )
    def test_a_command_is_read_through_its_shell_and_its_folder(self, listed: Any) -> None:
        assert _tasks(listed) == {TASK}

    def test_a_whole_command_in_one_text_is_read(self) -> None:
        text = f'@echo off\r\nschtasks /create /tn "{TASK} two" /tr "%s" /f\r\n'
        assert _tasks(texts=(text,)) == {f"{TASK} two"}
        line = f"schtasks /delete /tn x /f & schtasks /create /tn {TASK} /tr x.exe /f"
        assert _tasks(texts=(line,)) == {TASK}

    def test_stays_linear(self) -> None:
        def _entries(count: int) -> list[LedgerEntry]:
            lists = [_list("schtasks", MAKES_TASK) for _ in range(count)]
            texts = tuple(f"sc create S{n} binPath= x y" for n in range(count))
            return [_index(*lists, texts=texts)]

        assert_scales(_entries, 200, own_commands)


class TestWhatTheReportSaysOfItsExports:
    def _closing(self, report: MalwareReport) -> str:
        printed = MarkdownRenderer(layout="analyst").render(report)
        return next(line for line in printed.splitlines() if "machine-readable outputs" in line)

    def test_the_values_no_pattern_is_written_for_are_counted_by_type(self) -> None:
        rows = [("scheduled task", TASK, "creates/writes"), STATED]
        said = self._closing(_report(*rows, entry=_index(texts=(TASK, VALUE))))
        assert said.endswith(
            "The STIX bundle leaves out 2 of them: Registry value (1), Scheduled task (1)."
        )

    def test_nothing_is_added_where_the_bundle_holds_them_all(self) -> None:
        row = ("mutex", "Example7731Mutex", "creates/writes")
        assert "leaves out" not in self._closing(_report(row, entry=_index(texts=(row[1],))))

    def test_a_rule_is_marked_printed_where_the_report_prints_its_body(self) -> None:
        report = _report(("scheduled task", TASK, "creates/writes"), entry=_index(texts=(TASK,)))
        (rule,) = [r for r in report.detection_signatures if r.kind == "sigma"]
        printed = MarkdownRenderer(layout="analyst").render(report)
        assert rule.body not in printed
        assert (rule.printed, rule.passed_check) == (False, True)
        assert str(rule.standing).startswith("Precision: ") and str(rule.standing) in printed
        assert rule_standing(rule, report) == (rule.printed, rule.standing)
        report.verdict = "Suspicious"
        assert rule_standing(rule, report)[0] is True

    def test_a_rule_that_did_not_pass_says_so_wherever_bodies_go(self) -> None:
        rule = DetectionRule(kind="sigma", name="x", body="x", compile_error="no")
        assert rule_standing(rule)[1].startswith("Not printed in the analyst report: ")
