"""A drafted rule leaves a file name out for a reason the record gives, and for nothing else.

The Sigma category ``file_event`` selects a file's creation. A sandbox also
records a file as opened, changed or renamed, and a rule over a name recorded
only so selects an event nobody saw. A name is left out where the sample's own
tree renamed or changed the file, or only opened it while no list holds it as
dropped or written and no words say that it wrote it, or where its ending is one
that many recorded files carry behind a complete name. A recorded creation
admits it, one content under one name in several folders does, and where the
record says nothing it stays. A name the platform's launcher gave and one with
an ending of its own in a run that gave its files different ones are in no rule,
the YARA draft included. A YARA string only a run showed and the check finds
nowhere in the file is taken out: two scans for any number of them, within the
check's budget. Every name left out is counted, with why.

Every value is synthetic.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import ANY, patch

import pytest
import yaml

from malspark.core.config import RestMappingConfig
from malspark.providers.sandbox.rest_mapping import apply_mapping, compile_mapping
from malspark.providers.sandbox_tools import sandbox_dropped_files
from malspark.reporting import detection_signatures as drafts
from malspark.reporting.builder import build_consolidated_iocs
from malspark.reporting.detection_signatures import (
    OwnSample,
    build_detection_rules,
    drafts_not_built,
)
from malspark.reporting.file_acts import (
    CHANGED,
    ENDING_APPENDED,
    ENDING_DIFFERS,
    NOT_IN_THE_FILE,
    OPENED,
    PLATFORM_NAMED,
    RENAMED,
    file_act,
    file_record,
)
from malspark.reporting.indicator_records import indicator_records
from malspark.reporting.ledger_projection import dynamic_from_ledger
from malspark.reporting.models import (
    DynamicBehavior,
    EvidenceIndexRow,
    FileHashes,
    HostIdentifier,
    IndicatorRecord,
    MalwareReport,
    PlatformGivenName,
    ProcessNode,
    SampleIdentity,
    TechnicalAnalysis,
)
from malspark.schemas.evidence import build_entry
from malspark.schemas.sandbox_document import sandbox_document
from tests.linear_cost import assert_scales

needs_engine = pytest.mark.skipif(not drafts._YARA_AVAILABLE, reason="yara-python is not installed")

NOTE = "C:\\Users\\Admin\\Desktop\\ExampleNote7731.txt"
OTHER = "C:\\ProgramData\\ExampleVendor7731\\state.bin"
ELEMENT = "\\ExampleNote7731.txt"
RUN, CODE = "ev_0002", "ev_0001"


def _acted(value: str, *acts: str, side: bool | None = True) -> IndicatorRecord:
    return IndicatorRecord(
        kind="path",
        value=value,
        process_id="40" if side is False else "10",
        file_acts=list(acts),
        sample_process_tree=side,
    )


def _dropped(path: str, digest: str = "1", side: bool | None = True) -> dict[str, Any]:
    row = {"operation": "write", "path": path, "name": path, "sha256": digest * 64, "pid": 10}
    return row if side is None else {**row, "sample_process_tree": side}


def _report(
    *stated: str | tuple[str, str],
    acts: tuple[IndicatorRecord, ...] = (),
    dropped: tuple[dict[str, Any], ...] = (),
    read_in: str = RUN,
    given: tuple[str, ...] = (),
    written: tuple[str, ...] = (),
) -> MalwareReport:
    """A run whose analysis states ``stated`` (a path, or a kind and a value) from ``read_in``."""
    rows = [one if isinstance(one, tuple) else ("file path", one) for one in stated]
    report = MalwareReport(
        identity=SampleIdentity(
            hashes=FileHashes(sha256="a" * 64), file_name="sample.exe", platform="windows"
        ),
        verdict="Malware",
        overall_confidence=0.9,
        malware_category="ransomware",
        dynamic=DynamicBehavior(
            process_tree=[
                ProcessNode(pid=10, name="sample.exe"),
                ProcessNode(pid=40, name="shell.exe"),
            ],
            indicator_records=list(acts),
            file_operations=list(dropped),
            listed_writes=list(written),
        ),
        evidence_index=[
            EvidenceIndexRow(id=CODE, tool="decompile_function", agent="static", server="static"),
            EvidenceIndexRow(id=RUN, tool="sandbox_signatures", agent="pipeline", source="pack"),
        ],
        platform_given_names=[
            PlatformGivenName(name=name, given_to="sample", detonation="d2", held_by=[CODE])
            for name in given
        ],
        technical_analysis=TechnicalAnalysis(
            host_identifiers=[
                HostIdentifier(
                    kind=kind,
                    value=value,
                    use="creates/writes",
                    evidence_refs=[read_in],
                    held_in=[read_in],
                )
                for kind, value in rows
            ]
        ),
    )
    report.consolidated_iocs = build_consolidated_iocs(report)
    return report


def _file_rule(report: MalwareReport) -> tuple[list[str], str, dict[str, str]]:
    """The elements of the draft over new files, its description, and what it left out."""
    for rule in build_detection_rules(report):
        body = yaml.safe_load(rule.body) if rule.kind == "sigma" else {}
        if (body.get("logsource") or {}).get("category") == "file_event":
            chosen = [
                value
                for name, fields in body["detection"].items()
                if name != "condition"
                for values in fields.values()
                for value in values
            ]
            left = {item.value: item.why for item in rule.values_left_out}
            return chosen, body["description"], left
    return [], "", {}


class TestWhatTheRecordSaysOfTheFile:
    def test_a_created_file_is_selected_and_nothing_is_said(self) -> None:
        chosen, said, left = _file_rule(_report(NOTE, acts=(_acted(NOTE, "created"),)))

        assert chosen == [ELEMENT]
        assert "File names left out" not in said and left == {}

    @pytest.mark.parametrize(("act", "why"), [("changed", CHANGED), ("renamed", RENAMED)])
    def test_a_file_only_changed_or_renamed_is_left_out_with_why(self, act: str, why: str) -> None:
        chosen, said, left = _file_rule(
            _report(NOTE, OTHER, acts=(_acted(NOTE, "created"), _acted(OTHER, act)))
        )

        assert chosen == [ELEMENT]
        assert said.endswith(f"File names left out: 1 {why}.")
        assert left == {OTHER: why}

    def test_a_file_created_and_then_changed_is_selected(self) -> None:
        acts = (_acted(NOTE, "changed"), _acted(NOTE, "created"))
        assert _file_rule(_report(NOTE, acts=acts))[0]

    def test_a_file_only_opened_is_left_out(self) -> None:
        acts = (_acted(NOTE, "created"), _acted(OTHER, "opened"))
        assert _file_rule(_report(NOTE, OTHER, acts=acts))[2] == {OTHER: OPENED}

    @pytest.mark.parametrize("act", ["opened", "changed", "renamed"])
    @pytest.mark.parametrize("side", [False, None])
    def test_an_act_not_stated_to_be_the_sample_s_refuses_nothing(
        self, act: str, side: bool | None
    ) -> None:
        report = _report(NOTE, acts=(_acted(NOTE, act, side=side),), dropped=(_dropped(NOTE),))
        assert _file_rule(report)[0] == [ELEMENT]

    def test_an_act_on_another_file_of_the_name_refuses_nothing(self) -> None:
        acts = (_acted("C:\\Windows\\Temp\\ExampleNote7731.txt", "changed"),)
        assert _file_rule(_report(NOTE, acts=acts))[0] == [ELEMENT]

    def test_names_left_out_are_counted_by_why(self) -> None:
        opened = [f"C:\\Data\\ExampleOpened{n}.bin" for n in range(3)]
        acts = (_acted(NOTE, "created"), *(_acted(path, "changed") for path in opened))
        _chosen, said, _left = _file_rule(_report(NOTE, *opened, acts=acts))

        assert said.endswith(f"File names left out: 3 {CHANGED}.")

    def test_with_no_name_left_no_draft_is_built_and_the_reason_is_kept(self) -> None:
        report = _report(OTHER, acts=(_acted(OTHER, "changed"),))
        built = build_detection_rules(report)

        assert not [rule for rule in built if rule.kind == "sigma"]
        assert any(
            CHANGED in row.why for row in drafts_not_built(report, built) if row.kind == "sigma"
        )


class TestAFileListedAsDropped:
    def test_it_counts_as_created_where_nothing_says_otherwise(self) -> None:
        assert _file_rule(_report(NOTE, dropped=(_dropped(NOTE),)))[0]

    def test_it_stays_where_the_sample_opened_it_besides(self) -> None:
        report = _report(NOTE, acts=(_acted(NOTE, "opened"),), dropped=(_dropped(NOTE),))
        assert _file_rule(report)[0] == [ELEMENT]

    def test_a_sandbox_s_list_of_written_files_is_read_as_the_dropped_list_is(self) -> None:
        opened = (_acted(NOTE, "opened"),)
        changed = (_acted(NOTE, "changed"),)
        assert _file_rule(_report(NOTE, acts=opened, written=(NOTE,)))[0] == [ELEMENT]
        assert _file_rule(_report(NOTE, written=(NOTE,)))[0] == [ELEMENT]
        assert _file_rule(_report(NOTE, OTHER, acts=changed, written=(NOTE,)))[2] == {NOTE: CHANGED}

    @pytest.mark.parametrize("stated", [NOTE, "ExampleNote7731.txt"])
    def test_a_row_that_names_no_folder_is_the_file_of_that_name(self, stated: str) -> None:
        bare, opened = "ExampleNote7731.txt", (_acted(NOTE, "opened"),)
        said = (stated if stated == NOTE else ("file name", stated), OTHER)

        for listed in ({"dropped": (_dropped(bare),)}, {"written": (bare,)}):
            assert ELEMENT in _file_rule(_report(*said, acts=opened, **listed))[0]
        # A name that only ends alike is another file, and a change still refuses it.
        other = (_dropped("MyExampleNote7731.txt"),)
        assert _file_rule(_report(*said, acts=opened, dropped=other))[2] == {stated: OPENED}
        changed = (_acted(NOTE, "changed"),)
        assert _file_rule(_report(*said, acts=changed, dropped=(_dropped(bare),)))[2] == {
            stated: CHANGED
        }

    def test_a_row_that_names_no_folder_is_no_second_folder(self) -> None:
        rows = (_dropped(NOTE), _dropped("ExampleNote7731.txt"))
        report = _report(NOTE, OTHER, acts=(_acted(NOTE, "changed"),), dropped=rows)
        assert _file_rule(report)[2] == {NOTE: CHANGED}

    def test_words_that_the_sample_wrote_a_file_list_its_path(self) -> None:
        said = (_acted(NOTE, "opened"), _acted(NOTE, "written"))
        assert _file_rule(_report(NOTE, acts=said))[0] == [ELEMENT]
        assert _file_rule(_report(NOTE, acts=(_acted(NOTE, "opened", "written"),)))[0] == [ELEMENT]

    @pytest.mark.parametrize(
        ("path", "side"),
        [
            ("C:\\Windows\\Temp\\ExampleNote7731.txt", True),
            ("ExampleNote7731.txt", True),
            (NOTE, False),
            (NOTE, None),
        ],
    )
    def test_only_for_that_path_and_the_sample_s_own_tree(
        self, path: str, side: bool | None
    ) -> None:
        acts = (_acted(NOTE, "opened"), _acted(path, "written", side=side))
        assert _file_rule(_report(NOTE, OTHER, acts=acts))[2] == {NOTE: OPENED}

    @pytest.mark.parametrize(("act", "why"), [("changed", CHANGED), ("renamed", RENAMED)])
    def test_a_file_changed_or_renamed_was_not_new_when_written(self, act: str, why: str) -> None:
        report = _report(NOTE, OTHER, acts=(_acted(NOTE, act, "written"),))
        assert _file_rule(report)[2] == {NOTE: why}

    @pytest.mark.parametrize(("act", "why"), [("changed", CHANGED), ("renamed", RENAMED)])
    def test_not_where_a_row_says_it_was_changed_or_renamed(self, act: str, why: str) -> None:
        report = _report(
            NOTE,
            OTHER,
            acts=(_acted(OTHER, act),),
            dropped=(_dropped(NOTE), _dropped(OTHER, "2")),
        )
        assert _file_rule(report)[2] == {OTHER: why}

    def test_not_where_many_files_carry_its_ending_behind_a_whole_name(self) -> None:
        paths = [f"C:\\Data\\ExamplePicture{n}.svg.qzxwvu" for n in range(12)]
        rows = tuple(_dropped(path, "2") for path in paths)

        many = _report(NOTE, paths[0], dropped=(_dropped(NOTE), *rows))
        assert _file_rule(many)[2] == {paths[0]: ENDING_APPENDED}
        # Listed as written is listed too, and a few such files say nothing yet.
        listed = _report(NOTE, paths[0], written=(NOTE, *paths))
        assert _file_rule(listed)[2] == {paths[0]: ENDING_APPENDED}
        few = _report(NOTE, paths[0], dropped=(_dropped(NOTE), *rows[:3]))
        assert _file_rule(few)[2] == {}

    @pytest.mark.parametrize("inner", ["data", "kdbx", "wprp"])
    def test_nor_where_the_type_before_that_ending_is_on_no_list(self, inner: str) -> None:
        path = f"C:\\Data\\cache7731.{inner}.qzxwvu"
        rows = (_dropped(f"C:\\Data\\ExampleFile{n}.docx.qzxwvu", "2") for n in range(30))
        report = _report(NOTE, path, dropped=(_dropped(NOTE), _dropped(path, "3"), *rows))

        assert _file_rule(report)[2] == {path: ENDING_APPENDED}

    @pytest.mark.parametrize("ending", ["lock", "key", "old", "part"])
    def test_nor_where_the_ending_is_a_type_that_many_whole_names_carry(self, ending: str) -> None:
        paths = [f"C:\\Data\\ExampleFile{n}.docx.{ending}" for n in range(40)]
        rows = (_dropped(NOTE), *(_dropped(path, "2") for path in paths))

        many = _report(NOTE, paths[0], dropped=rows)
        assert _file_rule(many)[2] == {paths[0]: ENDING_APPENDED}
        one = _report(NOTE, paths[0], dropped=rows[:2])
        assert _file_rule(one)[2] == {}

    @pytest.mark.parametrize(
        "path",
        [
            "/usr/lib/libexample7731.so.1",
            "C:\\ProgramData\\Example7731.Service.Helper",
            "C:\\Users\\Public\\HOW.TO.DECRYPT",
            "C:\\Data\\example7731.update.qzzzwx",
            "C:\\Data\\example7731.tar.gz",
            "C:\\Data\\report7731.final.docx",
            "C:\\Data\\setup7731.x64.exe",
        ],
    )
    @pytest.mark.parametrize("act", [None, "created"])
    @pytest.mark.parametrize("letters", [False, True])
    def test_an_ordinary_dotted_name_stays(self, path: str, act: str | None, letters: bool) -> None:
        # Beside files whose endings differ, too.
        rows = tuple(_dropped(one, "2") for one in _differing(letters=letters))
        acts = (_acted(path, act),) if act else ()
        report = _report(path, acts=acts, dropped=(_dropped(path), *rows))

        assert len(_file_rule(report)[0]) == 1
        yara = next(rule for rule in build_detection_rules(report) if rule.kind == "yara")
        assert yara.values_left_out == []

    def test_one_content_in_several_folders_is_a_new_file(self) -> None:
        # A changed original keeps a content of its own; a note does not.
        there = "C:\\Data\\ExampleNote7731.txt"
        report = _report(
            NOTE, acts=(_acted(NOTE, "changed"),), dropped=(_dropped(NOTE), _dropped(there))
        )
        assert _file_rule(report)[0] == [ELEMENT]

    def test_a_different_content_in_each_folder_is_not(self) -> None:
        there = "C:\\Data\\ExampleNote7731.txt"
        report = _report(
            NOTE, acts=(_acted(NOTE, "changed"),), dropped=(_dropped(NOTE), _dropped(there, "2"))
        )
        assert _file_rule(report)[0] == []

    @pytest.mark.parametrize(
        "again",
        [
            "\\Device\\HarddiskVolume1\\Users\\Admin\\Desktop\\ExampleNote7731.txt",
            "\\??\\C:\\Users\\Admin\\Desktop\\ExampleNote7731.txt",
            "\\\\?\\C:\\Users\\Admin\\Desktop\\ExampleNote7731.txt",
            "C:\\Users\\Guest7731\\Desktop\\ExampleNote7731.txt",
        ],
    )
    def test_one_folder_in_two_spellings_is_one(self, again: str) -> None:
        acts = (_acted(NOTE, "changed"),)
        rows = (_dropped(NOTE), _dropped(again))
        assert _file_rule(_report(NOTE, OTHER, acts=acts, dropped=rows))[2] == {NOTE: CHANGED}

    def test_folders_are_counted_within_one_detonation(self) -> None:
        there = {**_dropped("C:\\Data\\ExampleNote7731.txt"), "observed_in": [{"detonation": "d2"}]}
        report = _report(
            NOTE, OTHER, acts=(_acted(NOTE, "changed"),), dropped=(_dropped(NOTE), there)
        )
        assert _file_rule(report)[2] == {NOTE: CHANGED}

    @pytest.mark.parametrize("pid", [10, None])
    def test_a_row_two_detonations_saw_is_of_the_first_one_too(self, pid: int | None) -> None:
        # A row only the job's own detonation saw states no mark.
        both = [{"detonation": "d1"}, {"detonation": "d2"}]
        desktop = {**_dropped(NOTE), "pid": pid, "observed_in": both}
        data = _dropped("C:\\Data\\ExampleNote7731.txt")
        acts = (_acted(NOTE, "changed"),)

        for rows in ((desktop, data), (data, desktop)):
            assert _file_rule(_report(NOTE, acts=acts, dropped=rows))[0] == [ELEMENT]
        later = {**data, "observed_in": [{"detonation": "d3"}]}
        report = _report(NOTE, OTHER, acts=acts, dropped=(desktop, later))
        assert _file_rule(report)[2] == {NOTE: CHANGED}

    def test_two_drives_are_two_folders(self) -> None:
        rows = (_dropped("C:\\ExampleNote7731.txt"), _dropped("D:\\ExampleNote7731.txt"))
        path = "C:\\ExampleNote7731.txt"
        report = _report(path, acts=(_acted(path, "changed"),), dropped=rows)
        assert _file_rule(report)[0] == [ELEMENT]

    def test_a_device_s_path_names_the_file_a_drive_s_does(self) -> None:
        acts = (
            _acted(
                "\\Device\\HarddiskVolume2\\ProgramData\\ExampleVendor7731\\state.bin", "changed"
            ),
        )
        assert _file_rule(_report(NOTE, OTHER, acts=acts))[2] == {OTHER: CHANGED}


@pytest.mark.parametrize("read_in", [CODE, RUN])
def test_a_name_the_record_says_nothing_of_stays(read_in: str) -> None:
    assert _file_rule(_report(NOTE, read_in=read_in)) == ([ELEMENT], ANY, {})


def test_a_folder_stays() -> None:
    report = _report(
        ("folder", "C:\\ProgramData\\ExampleVendor7731"), acts=(_acted(OTHER, "changed"),)
    )
    assert _file_rule(report)[0]


def _entry(number: int, tool: str, answer: dict[str, Any]) -> Any:
    return build_entry(
        entry_id=f"ev_{number:04d}",
        seq=number,
        agent="dynamic",
        tool=tool,
        args={},
        server=None,
        output=json.dumps(answer),
    )


def test_a_mapped_sandbox_s_dropped_file_is_listed_by_its_name_alone() -> None:
    # The mapping's reader keeps a dropped file's name, digest and size.
    compiled = compile_mapping(RestMappingConfig(processes="$.p[*]", dropped_files="$.d[*]"))
    payload = {
        "p": [{"pid": 10, "name": "sample.exe"}],
        "d": [{"name": "ExampleNote7731.txt", "path": NOTE, "sha256": "1" * 64, "size": 7}],
    }
    mapped = apply_mapping(compiled, payload, provider="rest", task_id="7").report
    answer = sandbox_dropped_files(sandbox_document(mapped))
    dynamic = dynamic_from_ledger([_entry(1, "sandbox_dropped_files", answer)])
    assert dynamic is not None
    assert [(row["name"], row["path"]) for row in dynamic.file_operations] == [
        ("ExampleNote7731.txt", "")
    ]

    rows = tuple(dynamic.file_operations)
    report = _report(NOTE, acts=(_acted(NOTE, "opened"),), dropped=rows)
    assert _file_rule(report)[0] == [ELEMENT]


def test_a_ledger_s_write_lists_are_read_into_the_record() -> None:
    def _item(kind: str, path: str) -> dict[str, Any]:
        return {"id": "file:1", "kind": kind, "fields": {"value": path}}

    dynamic = dynamic_from_ledger(
        [
            _entry(1, "sandbox_mutexes", {"mutexes": ["ExampleMutex7731"]}),
            _entry(
                2,
                "sandbox_items",
                {
                    "section": "files",
                    "items": [_item("write_files", NOTE), _item("read_files", "x")],
                },
            ),
            _entry(
                3,
                "sandbox_report_section",
                {"section": "behavior", "value": {"summary": {"wrote_files": [OTHER, NOTE, 7]}}},
            ),
            _entry(4, "sandbox_report_section", {"section": "file_writes", "rows": ["C:\\z.bin"]}),
        ]
    )
    assert dynamic is not None and dynamic.listed_writes == [NOTE, OTHER, "C:\\z.bin"]


def _differing(count: int = 12, *, letters: bool = False) -> list[str]:
    """Files each with an ending of its own, six letters or letters and digits."""
    marks = [
        f"{chr(97 + n // 26)}{chr(97 + n % 26)}" if letters else f"{n:02d}" for n in range(count)
    ]
    return [f"C:\\Data\\ExampleFile{n}.docx.qz{mark}wx" for n, mark in enumerate(marks)]


class TestANameInNoRule:
    def test_one_of_many_different_endings(self) -> None:
        first, *rest = _differing()
        report = _report(
            NOTE,
            first,
            acts=(_acted(NOTE, "created"), _acted(first, "created")),
            dropped=tuple(_dropped(path, "2") for path in (first, *rest)),
        )

        assert _file_rule(report)[2] == {first: ENDING_DIFFERS}
        yara = next(rule for rule in build_detection_rules(report) if rule.kind == "yara")
        assert "ExampleFile0" not in yara.body
        assert f"// File names left out: 1 {ENDING_DIFFERS}." in yara.body
        assert [(item.value, item.why) for item in yara.values_left_out] == [
            (first, ENDING_DIFFERS)
        ]

    @pytest.mark.parametrize("inner", ["data", "kdbx", "wprp"])
    def test_one_of_them_behind_a_type_on_no_list(self, inner: str) -> None:
        path = f"C:\\Data\\cache7731.{inner}.qz07wx"
        rows = (_dropped(one, "2") for one in _differing(30))
        report = _report(NOTE, path, dropped=(_dropped(NOTE), _dropped(path, "3"), *rows))

        assert _file_rule(report)[2] == {path: ENDING_DIFFERS}
        yara = next(rule for rule in build_detection_rules(report) if rule.kind == "yara")
        assert "cache7731" not in yara.body
        assert [(item.value, item.why) for item in yara.values_left_out] == [(path, ENDING_DIFFERS)]

    @pytest.mark.parametrize("folder", ["C:\\Stage\\", "C:\\x\\", ""])
    def test_a_name_the_platform_gave_with_any_folder(self, folder: str) -> None:
        # Something else of the run holds the name, so the publish rule lets the
        # value stand; a rule run on another machine still matches on nothing of it.
        path = f"{folder}ExampleMember.exe"
        kind = "file path" if folder else "file name"
        report = _report(
            NOTE,
            (kind, path),
            acts=(_acted(NOTE, "created"), _acted(path, "created")),
            given=("ExampleMember.exe",),
        )
        stated = [row.value for row in report.consolidated_iocs]
        assert path in stated

        bodies = [rule.body for rule in build_detection_rules(report) if rule.kind != "suricata"]
        assert bodies and all("ExampleMember" not in body for body in bodies)
        assert _file_rule(report)[2] == {path: PLATFORM_NAMED}


@needs_engine
class TestAYaraStringOnlyARunShowed:
    def _yara(self, report: MalwareReport, sample: OwnSample | None) -> Any:
        return next(r for r in build_detection_rules(report, sample) if r.kind == "yara")

    def _sample(self, tmp_path: Path, held: str) -> OwnSample:
        path = tmp_path / "sample.bin"
        path.write_bytes(b"\x00" * 64 + held.encode() + b"\x00" * 64)
        return OwnSample(path=str(path), budget_seconds=60)

    def test_it_is_taken_out_where_the_file_does_not_hold_it(self, tmp_path: Path) -> None:
        report = _report(NOTE, OTHER, acts=(_acted(NOTE, "created"), _acted(OTHER, "created")))
        rule = self._yara(report, self._sample(tmp_path, NOTE))

        assert "ExampleNote7731" in rule.body and "state.bin" not in rule.body
        assert [(item.value, item.why) for item in rule.values_left_out] == [
            (OTHER, NOT_IN_THE_FILE)
        ]
        assert f"// File names left out: 1 {NOT_IN_THE_FILE}." in rule.body
        assert all(item.offset is not None for item in rule.sample_strings)

    def test_one_read_in_code_is_left_out_as_a_value_the_file_does_not_hold(
        self, tmp_path: Path
    ) -> None:
        report = _report(NOTE, read_in=CODE)
        rule = self._yara(report, self._sample(tmp_path, "nothing of it"))

        assert "ExampleNote7731" not in rule.body
        assert [(item.value, item.why) for item in rule.values_left_out] == [
            (NOTE, "found nowhere in the sample's bytes")
        ]
        assert NOT_IN_THE_FILE not in rule.body

    def test_one_the_sandbox_s_own_row_brings_is_asked_for_too(self, tmp_path: Path) -> None:
        # A dropped file's row names no entry: its source says where it was seen.
        report = _report(NOTE, read_in=CODE, dropped=(_dropped(OTHER),))
        row = next(row for row in report.consolidated_iocs if row.value == OTHER)
        assert (row.source, row.evidence_ids) == ("sandbox", [])
        row.published = "yes: kept by the judge"

        rule = self._yara(report, self._sample(tmp_path, NOTE))
        assert "state.bin" not in rule.body and "ExampleNote7731" in rule.body
        assert [item.value for item in rule.values_left_out] == [OTHER]
        held = self._yara(report, self._sample(tmp_path, NOTE + OTHER))
        assert "state.bin" in held.body and held.values_left_out == []

    @pytest.mark.parametrize("count", [1, 60, 230])
    def test_two_scans_take_out_every_name_the_file_lacks(self, tmp_path: Path, count: int) -> None:
        held = [f"C:\\Data\\ExampleHeld{n:02d}.bin" for n in range(24)]
        lacking = [f"C:\\Data\\ExampleLacking{n:03d}.bin" for n in range(count)]
        report = _report(*lacking, *held)
        opened: list[int] = []
        sample = replace(self._sample(tmp_path, " ".join(held)), on_open=lambda: opened.append(1))
        with patch.object(drafts, "_run_on_sample", wraps=drafts._run_on_sample) as scans:
            rule = self._yara(report, sample)

        assert scans.call_count == 2 and opened == [1]
        assert "ExampleLacking" not in rule.body and "more published" not in rule.body
        assert f"// File names left out: {count} {NOT_IN_THE_FILE}." in rule.body
        assert [item.value for item in rule.values_left_out] == lacking
        assert len(rule.sample_strings) == 24 and rule.sample_not_checked is None
        assert all(item.offset is not None for item in rule.sample_strings)

    def test_a_name_past_a_full_draft_is_left_out_for_its_room_alone(self, tmp_path: Path) -> None:
        held = [f"C:\\Data\\ExampleHeld{n:02d}.bin" for n in range(25)]
        sample = self._sample(tmp_path, " ".join(held))
        with patch.object(drafts, "_run_on_sample", wraps=drafts._run_on_sample) as scans:
            rule = self._yara(_report(*held, OTHER), sample)
            assert scans.call_count == 1 and rule.values_left_out == []
            assert "1 more published strings are not in this draft" in rule.body
            # One place freed goes to the next name the file holds.
            rule = self._yara(_report(OTHER, *held, NOTE), sample)

        assert [item.value for item in rule.values_left_out] == [OTHER]
        assert "ExampleHeld24" in rule.body
        assert "1 more published strings are not in this draft" in rule.body

    def _timed(self, monkeypatch: pytest.MonkeyPatch, takes: float) -> list[int]:
        """Let each scan take ``takes`` seconds of a clock of its own; the timeouts it is handed."""
        import yara

        clock, handed = [100.0], []
        compile_rules = drafts._compile_yara

        class _Slow:
            def __init__(self, rules: Any) -> None:
                self.rules = rules

            def match(self, *, timeout: int, **kwargs: Any) -> Any:
                handed.append(timeout)
                clock[0] += min(takes, timeout)
                if takes > timeout:
                    raise yara.TimeoutError("scanning timed out")
                return self.rules.match(timeout=timeout, **kwargs)

        def _compiling(body: str) -> tuple[Any, str | None]:
            rules, error = compile_rules(body)
            return (_Slow(rules) if f"rule {drafts._PROBE_WHOLE}" in body else rules), error

        monkeypatch.setattr(drafts, "_compile_yara", _compiling)
        monkeypatch.setattr(drafts, "time", SimpleNamespace(monotonic=lambda: clock[0]))
        return handed

    def test_the_two_scans_share_the_budget(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        report = _report(*(f"C:\\Data\\ExampleLacking{n}.bin" for n in range(100)), NOTE)
        sample = replace(self._sample(tmp_path, NOTE), budget_seconds=5)
        handed = self._timed(monkeypatch, 2.0)
        rule = self._yara(report, sample)

        assert handed == [5, 3]
        assert len(rule.values_left_out) == 100 and rule.matched_by == ["strings"]
        assert "gave no answer" not in rule.body

    @pytest.mark.parametrize(
        ("takes", "timeouts", "why"),
        [(2.9, [4, 1], "NOT_CHECKED_TIMED_OUT"), (3.5, [4], "NOT_CHECKED_NO_TIME")],
    )
    @pytest.mark.parametrize("held", [0, 1, 2, 24])
    @pytest.mark.parametrize("own", [True, False])
    def test_where_the_second_does_not_fit_the_first_one_s_answer_stands(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        takes: float,
        timeouts: list[int],
        why: str,
        held: int,
        own: bool,
    ) -> None:
        names = [f"C:\\Data\\ExampleHeld{n:02d}.bin" for n in range(held)]
        report = _report(*(f"C:\\Data\\ExampleLacking{n:02d}.bin" for n in range(30)), *names)
        sample = replace(self._sample(tmp_path, " ".join(names)), budget_seconds=4)
        if own:
            report.identity.hashes.sha256 = hashlib.sha256(
                Path(str(sample.path)).read_bytes()
            ).hexdigest()
        full = self._yara(report, sample)
        handed = self._timed(monkeypatch, takes)
        rule = self._yara(report, sample)

        # What a second scan would have said, and that there was none: the budget is the one set.
        assert handed == timeouts
        assert (rule.matches_sample, rule.matched_by) == (full.matches_sample, full.matched_by)
        assert rule.sample_strings == full.sample_strings and rule.sample_not_checked is None
        assert rule.values_left_out == full.values_left_out and len(rule.values_left_out) == 30
        said = drafts.FIRST_SCAN_STANDS.format(why=getattr(drafts, why).format(seconds=4))
        assert rule.body == f"{full.body}\n// {said}"
        assert "budget of 4 s (core.reporting.detection_rule_check_seconds)" in said

    def test_a_first_scan_past_the_budget_takes_nothing_out(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        sample = replace(self._sample(tmp_path, NOTE), budget_seconds=4)
        handed = self._timed(monkeypatch, 4.5)
        rule = self._yara(_report(NOTE, OTHER), sample)

        assert handed == [4] and rule.values_left_out == []
        assert rule.sample_not_checked == drafts.NOT_CHECKED_TIMED_OUT.format(seconds=4)

    def test_a_file_that_was_not_scanned_takes_nothing_out(self) -> None:
        rule = self._yara(_report(NOTE, acts=(_acted(NOTE, "created"),)), None)

        assert "ExampleNote7731" in rule.body and rule.values_left_out == []


class TestTheSandboxSWords:
    @pytest.mark.parametrize(
        ("said", "act"),
        [
            (("File created",), "created"),
            (("Creates a file in the user's folder",), "created"),
            (("Drops file in system folder",), "created"),
            (("File opened for modification",), "changed"),
            (("File created", "file overwritten"), None),
            (("File opened (read-only)",), "opened"),
            (("File opened for modification (read-only)",), "opened"),
            (("File opened",), "opened"),
            (("File not modified",), None),
            (("Attempts to rename a file",), None),
            (("Modifies file permissions",), None),
            (("File renamed",), "renamed"),
            (("Files moved and changed",), "renamed"),
            (("Key created",), None),
            (("Process profile opened",), None),
            (("NtCreateFile",), None),
            (("File written",), "written"),
            (("Opens the file and writes to it",), "written"),
            (("Wrote a new file", "File created"), "created"),
            (("File opened for modification", "file written"), "changed"),
            (("File not written",), None),
            (("NtWriteFile",), None),
            (("Queries the creation time of a file",), None),
            (("Changes the file times",), None),
            ((None, 7), None),
        ],
    )
    def test_an_act_is_read_from_whole_words_that_speak_of_a_file(
        self, said: tuple[Any, ...], act: str | None
    ) -> None:
        assert file_act(*said) == act

    def test_a_signature_s_indicator_records_the_act_and_the_side(self) -> None:
        def _row(description: str, value: str) -> dict[str, Any]:
            return {
                "signature": "wrote_files",
                "process": {"id": "10", "image": "sample.exe", "sample_process_tree": True},
                "description": description,
                "values": {"ioc": value},
            }

        indicators = [
            _row("File opened for modification", NOTE),
            _row("File created", NOTE),
            _row("Key value queried", "HKLM\\Software\\ExampleVendor7731"),
        ]
        entry = build_entry(
            entry_id="ev_0001",
            seq=1,
            agent="dynamic",
            tool="sandbox_signatures",
            args={},
            server=None,
            output=json.dumps({"signatures": [{"name": "wrote_files"}], "indicators": indicators}),
        )
        (note, key), _unread = indicator_records([entry])

        assert (note.file_acts, note.sample_process_tree) == (["changed", "created"], True)
        assert "file_acts" not in key.model_dump() and "sample_process_tree" not in key.model_dump()


def test_the_record_of_many_files_is_read_in_linear_time() -> None:
    def _build(count: int) -> MalwareReport:
        rows = tuple(_dropped(f"C:\\Data\\Example{n}.docx.q{n}z") for n in range(count))
        return _report(NOTE, dropped=rows)

    assert_scales(_build, 500, file_record)
