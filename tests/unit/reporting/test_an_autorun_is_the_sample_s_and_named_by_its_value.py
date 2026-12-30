"""An autorun is published as the value the sample's tree wrote, never as the key every host has.

A persistence row answers for the process that wrote it as every other host
value does: the mechanism keeps the pids of its calls, one a process outside
the sample's tree wrote waits for the judge, and so does one no record places.
A registry key or value the catalogue says every Windows installation has is
published by no surface and matched on by no rule, whichever copy of the key a
32-bit program was given; the value written under it is named with its key where
the record names it, and the judge naming the key is asked about those values.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import pytest
import yaml

from malspark.pipeline.validation import UNATTRIBUTED_INDICATOR_CODE
from malspark.reporting.builder import build_consolidated_iocs
from malspark.reporting.dedupe import full_hive, registry_record
from malspark.reporting.detection_signatures import (
    _yara_registry_string,
    build_detection_rules,
    drafts_not_built,
)
from malspark.reporting.ledger_projection import persistence_from_ledger
from malspark.reporting.misp import build_misp_attributes
from malspark.reporting.models import (
    DynamicBehavior,
    FileHashes,
    JudgeIndicator,
    MalwareReport,
    PersistenceMechanism,
    ProcessNode,
    RegistryMod,
    SampleIdentity,
    StaticAnalysis,
    StringIOC,
)
from malspark.reporting.renderers import MarkdownRenderer
from malspark.reporting.renderers.stix_renderer import (
    ExtendedSTIXRenderer,
    _as_consumers_match_it,
    asserted_values,
    catalogue_registry_reason,
    corroborating_values,
    judge_value_answer,
    publishes,
    sandbox_facts_for_the_judge,
)
from malspark.reporting.stated_host_values import SETTING_REASON
from malspark.schemas.evidence import build_entry
from malspark.schemas.stix_models import Bundle, Indicator
from malspark.schemas.stix_pattern import with_comparisons
from tests.linear_cost import assert_scales

RUN = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
VENDOR = "HKEY_CURRENT_USER\\Software\\ExampleVendor7731"
EVERY_HOST = "no: a registry key or value every Windows installation has"
TREE = [
    ProcessNode(pid=100, name="sample.exe", children=[ProcessNode(pid=200, name="child.exe")]),
    ProcessNode(pid=99, name="OneDriveSetup.exe"),
]


def _write(name: str, pid: str, *, key: str = RUN, data: str = "C:\\ProgramData\\x\\agent.exe"):
    return RegistryMod(
        hive="HKCU",
        key=key,
        value_name=name or None,
        new_value=data,
        operation="modify",
        pids=[pid],
    )


def _run(name: str | None, *pids: str, target: str = RUN, payload: str = "") -> Any:
    return PersistenceMechanism(
        kind="registry_run", target=target, payload=payload, value_name=name, pids=list(pids)
    )


def _report(mods: list[Any] = (), persistence: list[Any] = (), **over: Any) -> MalwareReport:
    fields: dict[str, Any] = {
        "identity": SampleIdentity(hashes=FileHashes(sha256="a" * 64), file_name="sample.exe"),
        "verdict": "Malware",
        "overall_confidence": 0.9,
        "malware_category": "loader",
        "dynamic": DynamicBehavior(process_tree=TREE, registry_mods=list(mods)),
        "persistence": list(persistence),
    }
    report = MalwareReport(**{**fields, **over})
    report.consolidated_iocs = build_consolidated_iocs(report)
    return report


def _rows(report: MalwareReport) -> dict[str, Any]:
    return {row.value: row for row in report.consolidated_iocs}


def _patterns(report: MalwareReport) -> list[str]:
    return [str(getattr(o, "pattern", "")) for o in ExtendedSTIXRenderer().render(report).objects]


def _body(report: MalwareReport, kind: str) -> str:
    return next((r.body for r in build_detection_rules(report) if r.kind == kind), "")


class TestTheMechanismKeepsItsWriters:
    def test_the_projection_keeps_the_pids_and_the_value_s_name(self) -> None:
        rows = [
            {"key": RUN, "operation": "modify", "value": "a", "value_name": "Upd", "pids": ["200"]},
            {"key": RUN, "operation": "modify", "value": "a", "value_name": "Upd", "pids": ["100"]},
            {"key": RUN, "operation": "modify", "value": "b", "value_name": "Od", "pids": ["99"]},
        ]
        entry = build_entry(
            entry_id="ev_0001",
            seq=1,
            agent="dynamic",
            tool="sandbox_registry_ops",
            args={},
            server=None,
            output=json.dumps({"registry": rows}),
        )

        mechanisms = persistence_from_ledger([entry])

        assert [(one.value_name, one.pids) for one in mechanisms] == [
            ("Upd", ["200", "100"]),
            ("Od", ["99"]),
        ]

    @pytest.mark.parametrize("bare_first", [True, False])
    def test_the_key_s_own_record_adds_nothing_beside_a_named_value(self, bare_first: bool) -> None:
        bare = {"key": RUN, "operation": "create", "value": None, "pids": ["200"]}
        named = {
            "key": RUN,
            "operation": "modify",
            "value": "a",
            "value_name": "Upd",
            "pids": ["200"],
        }
        rows = [bare, named] if bare_first else [named, bare]
        entry = build_entry(
            entry_id="ev_0001",
            seq=1,
            agent="dynamic",
            tool="sandbox_registry_ops",
            args={},
            server=None,
            output=json.dumps({"registry": rows}),
        )

        assert [one.value_name for one in persistence_from_ledger([entry])] == ["Upd"]

    def test_a_mechanism_that_names_none_is_stored_as_it_was(self) -> None:
        assert not {"pids", "value_name"} & set(
            PersistenceMechanism(kind="service", target="x").model_dump()
        )


class TestTheRowAnswersForItsWriter:
    def test_a_value_the_tree_wrote_is_published(self) -> None:
        report = _report([_write("Updater", "200")], [_run("Updater", "200")])

        row = _rows(report)[f"{RUN}\\Updater"]

        assert (row.kind, row.type, row.source) == (
            "registry_value",
            "Registry value",
            "persistence",
        )
        assert row.published == "yes: a persistence mechanism this run recorded"
        # What the value starts stands beside its name.
        assert "C:\\ProgramData\\x\\agent.exe" in row.context

    @pytest.mark.parametrize("with_mechanism", [True, False])
    def test_another_process_s_autorun_is_refused_with_or_without_a_mechanism(
        self, with_mechanism: bool
    ) -> None:
        report = _report(
            [_write("OneDrive", "99")], [_run("OneDrive", "99")] if with_mechanism else []
        )

        assert _rows(report)[f"{RUN}\\OneDrive"].published == (
            "no: the publish rule matched pid 99 to a listed process outside the sample's "
            "process tree"
        )

    def test_one_no_record_places_is_refused_as_every_host_value_is(self) -> None:
        report = _report(persistence=[_run(None, target=VENDOR)])

        assert _rows(report)[VENDOR].published == (
            "no: the publish rule found no process that wrote it"
        )

    def test_two_values_under_one_key_answer_apart(self) -> None:
        report = _report(
            [_write("Updater", "200"), _write("OneDrive", "99", data="C:\\y\\od.exe")],
            [_run("Updater", "200")],
        )
        rows = _rows(report)

        assert publishes(rows[f"{RUN}\\Updater"].published)
        assert not publishes(rows[f"{RUN}\\OneDrive"].published)
        assert "OneDrive" not in _body(report, "sigma")
        assert "od.exe" not in _body(report, "sigma")

    def test_the_judge_is_told_and_its_answer_decides(self) -> None:
        value = f"{RUN}\\OneDrive"
        mods, mechs = [_write("OneDrive", "99")], [_run("OneDrive", "99")]
        fact = sandbox_facts_for_the_judge(
            None,
            DynamicBehavior(process_tree=TREE, registry_mods=mods),
            mechs,
            {"file_name": "sample.exe", "sha256": "a" * 64},
        )
        asked = {
            "code": UNATTRIBUTED_INDICATOR_CODE,
            "subject": f"registry_value:{value.lower()}",
            "answered": "true",
        }
        judged = [JudgeIndicator(kind="registry_value", value=value)]

        assert "matched pid 99" in fact("registry_value", value)
        # Its key alone is asked about by the values no record places in the tree.
        assert "the value 'OneDrive' written under it and" in fact("registry", RUN)
        assert "matched pid 99" in fact("registry", RUN)
        assert not publishes(_rows(_report(mods, mechs, judge_indicators=judged))[value].published)
        kept = _report(
            mods,
            mechs,
            judge_indicators=judged,
            run_summary={"validation": {"unresolved": [asked]}},
        )
        assert publishes(_rows(kept)[value].published)

    def test_a_listing_with_no_process_of_the_sample_is_said_as_that(self) -> None:
        listing = DynamicBehavior(
            process_tree=[ProcessNode(pid=99, name="other.exe")],
            registry_mods=[_write("Updater", "99")],
        )
        report = _report(persistence=[_run("Updater", "99")], dynamic=listing)

        assert _rows(report)[f"{RUN}\\Updater"].published == (
            "no: the publish rule matched pid 99 to a listed process and found no process of "
            "the sample in the process list it read"
        )


def _answered(kind: str, value: str) -> dict[str, Any]:
    row = {
        "code": UNATTRIBUTED_INDICATOR_CODE,
        "subject": f"{kind}:{value.lower()}",
        "answered": "true",
    }
    return {"validation": {"unresolved": [row]}}


def _facts(report: MalwareReport) -> Any:
    sample = {"file_name": "sample.exe", "sha256": "a" * 64}
    return sandbox_facts_for_the_judge(None, report.dynamic, report.persistence, sample)


class TestTheJudgeWritesTheValueAsOnePath:
    """A pattern on the key alone, naming a value of it, is that value."""

    VALUE = f"{RUN}\\Updater"
    ESCAPED = VALUE.replace("\\", "\\\\")

    def _judged(self, *pids: str, **over: Any) -> MalwareReport:
        mod = _write("Updater", "200").model_copy(update={"pids": list(pids)})
        judged = [JudgeIndicator(kind="registry", value=self.VALUE)]
        return _report([mod], [_run("Updater", *pids)], judge_indicators=judged, **over)

    def test_one_the_tree_wrote_is_one_row_and_one_indicator(self) -> None:
        report = self._judged("200")
        base = Bundle(
            objects=[
                Indicator(
                    name="autorun",
                    indicator_types=["malicious-activity"],
                    pattern=f"[windows-registry-key:key = '{self.ESCAPED}']",
                    pattern_type="stix",
                    valid_from=datetime(2026, 1, 2, tzinfo=UTC),
                )
            ]
        )
        objects = ExtendedSTIXRenderer().render(report, base_bundle=base).objects
        naming = [p for o in objects if "Updater" in (p := str(getattr(o, "pattern", "")))]

        rows = [row for row in report.consolidated_iocs if "Updater" in row.value]
        assert [(row.kind, publishes(row.published)) for row in rows] == [("registry_value", True)]
        escaped = RUN.replace("\\", "\\\\")
        assert naming == [
            f"[windows-registry-key:key = '{escaped}' AND "
            "windows-registry-key:values[*].name = 'Updater']"
        ]

    def test_one_no_record_places_is_asked_about_and_the_answer_decides(self) -> None:
        before = self._judged()
        after = self._judged(run_summary=_answered("registry", self.VALUE))

        assert "found no process that wrote it" in _facts(before)("registry", self.VALUE)
        assert not publishes(_rows(before)[self.VALUE].published)
        assert publishes(_rows(after)[self.VALUE].published)
        assert publishes(
            judge_value_answer(after, "registry", self.VALUE, corroborating_values(after))
        )


class TestTheJudgeNamesTheKeyAlone:
    """The question about a key every host has names the values written under it."""

    def _judged(self, names: list[str], **over: Any) -> MalwareReport:
        mods = [_write(name, "200").model_copy(update={"pids": []}) for name in names]
        return _report(mods, judge_indicators=[JudgeIndicator(kind="registry", value=RUN)], **over)

    def test_they_are_asked_about_by_name_and_the_answer_decides(self) -> None:
        names = ["Updater", "Helper"]
        before = self._judged(names)
        after = self._judged(names, run_summary=_answered("registry", RUN))

        assert "the values 'Updater' and 'Helper' written under it" in _facts(before)(
            "registry", RUN
        )
        for name in names:
            refused = _rows(before)[f"{RUN}\\{name}"].published
            assert not publishes(refused)
            assert "names its key" in refused
            assert publishes(_rows(after)[f"{RUN}\\{name}"].published)
        assert not publishes(_rows(after)[RUN].published)

    def test_a_value_the_question_did_not_name_is_not_kept_by_its_answer(self) -> None:
        names = [f"Value{number:02d}" for number in range(22)]
        report = self._judged(names, run_summary=_answered("registry", RUN))
        said = [_rows(report)[f"{RUN}\\{name}"].published for name in names]

        assert "2 more values under it are not named here" in _facts(report)("registry", RUN)
        assert [publishes(one) for one in said] == [True] * 20 + [False] * 2
        assert "the question about that key did not name this value" in said[-1]

    def test_a_key_whose_values_are_all_the_tree_s_asks_nothing(self) -> None:
        assert _facts(_report([_write("Updater", "200")]))("registry", RUN) == ""


class TestAKeyEveryHostHas:
    @pytest.mark.parametrize("hive", ["HKLM", "HKEY_LOCAL_MACHINE", "HKCU"])
    @pytest.mark.parametrize("node", ["", "\\WOW6432Node", "\\Wow6432Node"])
    @pytest.mark.parametrize("name", ["Run", "RunOnce", "RunOnceEx"])
    def test_an_autorun_key_is_one_in_each_copy_windows_keeps(
        self, hive: str, node: str, name: str
    ) -> None:
        key = f"{hive}\\SOFTWARE{node}\\Microsoft\\Windows\\CurrentVersion\\{name}"

        assert catalogue_registry_reason("registry", key)
        assert not catalogue_registry_reason("registry_value", f"{key}\\Updater")

    def test_a_vendor_s_key_in_the_32_bit_copy_is_its_own(self) -> None:
        assert not catalogue_registry_reason(
            "registry", "HKLM\\SOFTWARE\\WOW6432Node\\ExampleVendor7731"
        )

    def test_the_value_a_32_bit_program_wrote_is_named_and_its_key_is_not(self) -> None:
        key = RUN.replace(
            "HKEY_CURRENT_USER\\Software", "HKEY_LOCAL_MACHINE\\SOFTWARE\\WOW6432Node"
        )
        rows = _rows(
            _report([_write("Updater", "200", key=key)], [_run("Updater", "200", target=key)])
        )

        assert key not in rows
        assert publishes(rows[f"{key}\\Updater"].published)

    @pytest.mark.parametrize(
        "over",
        [
            {"persistence": [_run(None, "200")]},
            {
                "mods": [_write("", "200")],
                "judge_indicators": [JudgeIndicator(kind="registry", value=RUN)],
            },
            {
                "static": StaticAnalysis(
                    interesting_strings=[StringIOC(kind="registry", value=RUN)]
                ),
                "mods": [_write("", "200")],
                "judge_indicators": [JudgeIndicator(kind="registry", value=RUN)],
            },
        ],
    )
    def test_no_surface_publishes_it_whoever_records_or_names_it(self, over: Any) -> None:
        report = _report(**over)

        assert _rows(report)[RUN].published.startswith(EVERY_HOST)
        assert not [p for p in _patterns(report) if "windows-registry-key" in p]
        assert not [
            a
            for a in build_misp_attributes(report, report.consolidated_iocs, owner="o")
            if a["type"] == "regkey"
        ]

    def test_the_yara_draft_does_not_match_the_key_alone(self) -> None:
        report = _report([_write("Updater", "200")], [_run("Updater", "200")])

        assert _yara_registry_string(RUN) not in _body(report, "yara")
        assert _yara_registry_string(f"{RUN}\\Updater") in _body(report, "yara")

    def test_the_value_with_its_key_is_on_every_surface(self) -> None:
        report = _report([_write("Updater", "200")], [_run("Updater", "200")])

        escaped = RUN.replace("\\", "\\\\")
        assert (
            f"[windows-registry-key:key = '{escaped}' AND "
            "windows-registry-key:values[*].name = 'Updater']"
        ) in _patterns(report)
        assert [
            (a["value"], a["category"])
            for a in build_misp_attributes(report, report.consolidated_iocs, owner="o")
            if a["type"] == "regkey"
        ] == [(f"{RUN}\\Updater", "Persistence mechanism")]
        detection = yaml.safe_load(_body(report, "sigma"))["detection"]
        assert detection["selection_registry"] == {
            "TargetObject|endswith": [
                "\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater"
            ]
        }

    def test_what_the_tree_registered_under_a_bare_key_is_still_drafted(self) -> None:
        payload = "C:\\ProgramData\\x\\agent.exe"

        assert "\\agent.exe" in _body(
            _report(persistence=[_run(None, "200", payload=payload)]), "sigma"
        )
        assert "\\agent.exe" not in _body(
            _report(persistence=[_run(None, "99", payload=payload)]), "sigma"
        )

    def test_the_judge_naming_the_key_keeps_what_the_tree_wrote_under_it(self) -> None:
        key = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System"
        mods = [_write("ExampleValue7731", "200", key=key)]
        value = f"{key}\\ExampleValue7731"

        assert not publishes(_rows(_report(mods))[value].published)
        kept = _report(mods, judge_indicators=[JudgeIndicator(kind="registry", value=key)])
        assert _rows(kept)[value].published == (
            "yes: kept as an indicator by the judge's indicator on its key; the sandbox "
            "recorded it from the sample's process tree"
        )
        assert not publishes(_rows(kept)[key].published)

    def test_the_judge_naming_the_key_keeps_no_setting_of_windows_under_it(self) -> None:
        key = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System"
        report = _report(
            [_write("DisableTaskMgr", "200", key=key)],
            judge_indicators=[JudgeIndicator(kind="registry", value=key)],
        )

        assert _rows(report)[f"{key}\\DisableTaskMgr"].published == f"no: {SETTING_REASON}"

    def test_a_key_of_the_sample_s_own_the_judge_names_is_published_beside_its_value(self) -> None:
        report = _report(
            [_write("cfg", "200", key=VENDOR)],
            judge_indicators=[JudgeIndicator(kind="registry", value=VENDOR)],
        )
        rows = _rows(report)

        assert (rows[VENDOR].kind, publishes(rows[VENDOR].published)) == ("registry", True)
        # The judge named the key: the value under it waits to be named itself.
        assert rows[f"{VENDOR}\\cfg"].kind == "registry_value"
        assert not publishes(rows[f"{VENDOR}\\cfg"].published)


def _escaped(text: str) -> str:
    return text.replace("\\", "\\\\")


def _value_pattern(key: str, name: str) -> str:
    return (
        f"[windows-registry-key:key = '{_escaped(key)}' AND "
        f"windows-registry-key:values[*].name = '{_escaped(name)}']"
    )


def _on_every_surface(report: MalwareReport, needle: str) -> tuple[list[Any], list[str], list[str]]:
    """The rows, the STIX patterns and the MISP registry attributes that name ``needle``."""
    return (
        [row for row in report.consolidated_iocs if needle in row.value],
        [one for one in _patterns(report) if _escaped(needle) in one],
        [
            attribute["value"]
            for attribute in build_misp_attributes(report, report.consolidated_iocs, owner="o")
            if attribute["type"] == "regkey" and needle in attribute["value"]
        ],
    )


# A value's name may be a path of its own, separators included.
NAMED_AS_A_PATH = "C:\\Tools7731\\agent.exe"


class TestARecordSaysWhereTheNameBegins:
    """One sandbox writes a value's whole path where the key belongs, another the key alone."""

    @pytest.mark.parametrize(
        ("key", "name", "read"),
        [
            (f"{VENDOR}\\cfg", "cfg", (VENDOR, "cfg", f"{VENDOR}\\cfg")),
            (f"{VENDOR}\\CFG", "cfg", (VENDOR, "cfg", f"{VENDOR}\\CFG")),
            (VENDOR, "cfg", (VENDOR, "cfg", f"{VENDOR}\\cfg")),
            (f"{VENDOR}\\", "cfg", (VENDOR, "cfg", f"{VENDOR}\\cfg")),
            (f"{VENDOR}xcfg", "cfg", (f"{VENDOR}xcfg", "cfg", f"{VENDOR}xcfg\\cfg")),
            (VENDOR, None, (VENDOR, "", VENDOR)),
            (
                f"{VENDOR}\\{NAMED_AS_A_PATH}",
                NAMED_AS_A_PATH,
                (VENDOR, NAMED_AS_A_PATH, f"{VENDOR}\\{NAMED_AS_A_PATH}"),
            ),
            (f"{VENDOR}\\a/b7731", "a/b7731", (VENDOR, "a/b7731", f"{VENDOR}\\a/b7731")),
            # Nothing in such a record tells a key's last part from the value's name.
            (f"{VENDOR}\\cfg\\cfg", "cfg", (f"{VENDOR}\\cfg", "cfg", f"{VENDOR}\\cfg\\cfg")),
        ],
    )
    def test_the_key_the_name_and_the_whole_path(
        self, key: str, name: str | None, read: tuple[str, str, str]
    ) -> None:
        assert registry_record(key, name) == read

    @pytest.mark.parametrize("name", ["cfg", NAMED_AS_A_PATH, "a/b7731"])
    @pytest.mark.parametrize("whole", [True, False])
    def test_a_named_value_is_that_value_on_every_surface(self, name: str, whole: bool) -> None:
        path = f"{VENDOR}\\{name}"
        wrote = _write(name, "200", key=path if whole else VENDOR)
        # A read of the same value names none beside the path.
        read = RegistryMod(hive="HKCU", key=path, operation="query", pids=["200"])
        report = _report(
            [read, wrote, read], judge_indicators=[JudgeIndicator(kind="registry", value=path)]
        )
        rows, patterns, attributes = _on_every_surface(report, "ExampleVendor7731")

        assert [(row.value, row.kind, publishes(row.published)) for row in rows] == [
            (path, "registry_value", True)
        ]
        assert patterns == [_value_pattern(VENDOR, name)]
        assert attributes == [path]

    @pytest.mark.parametrize("whole", [True, False])
    def test_the_drafts_match_on_the_value_and_not_on_its_key(self, whole: bool) -> None:
        path = f"{RUN}\\Updater"
        report = _report(
            [_write("Updater", "200", key=path if whole else RUN)],
            [_run("Updater", "200", target=path if whole else RUN)],
        )

        detection = yaml.safe_load(_body(report, "sigma"))["detection"]
        assert detection["selection_registry"] == {
            "TargetObject|endswith": [
                "\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater"
            ]
        }
        assert _yara_registry_string(path) in _body(report, "yara")
        assert _yara_registry_string(RUN) not in _body(report, "yara")

    @pytest.mark.parametrize("operation", ["create", "modify"])
    def test_a_key_a_write_names_alone_is_a_key(self, operation: Any) -> None:
        mod = RegistryMod(hive="HKCU", key=VENDOR, operation=operation, pids=["200"])
        report = _report([mod], judge_indicators=[JudgeIndicator(kind="registry", value=VENDOR)])
        rows, patterns, attributes = _on_every_surface(report, "ExampleVendor7731")

        assert [(row.value, row.kind) for row in rows] == [(VENDOR, "registry")]
        assert patterns == [f"[windows-registry-key:key = '{_escaped(VENDOR)}']"]
        assert attributes == [VENDOR]

    @pytest.mark.parametrize("whole", [True, False])
    def test_the_persistence_table_prints_the_name_its_key_does_not_end_in(
        self, whole: bool
    ) -> None:
        target = f"{RUN}\\Updater" if whole else RUN
        mechanism = _run("Updater", "200", target=target)
        for layout in ("full", "analyst"):
            printed = MarkdownRenderer(layout=layout).render(_report(persistence=[mechanism]))

            assert (", value `Updater`" in printed) is not whole, layout


class TestAPathTwoRecordsHoldIsOneValue:
    """A strings row or a mechanism naming no value, at the path of a recorded value."""

    PATH = f"{RUN}\\Updater"

    def _held(self, *pids: str, **over: Any) -> MalwareReport:
        mod = _write("Updater", "200").model_copy(update={"pids": list(pids)})
        return _report(
            [mod],
            [_run(None, *pids, target=self.PATH)],
            static=StaticAnalysis(
                interesting_strings=[StringIOC(kind="registry", value=self.PATH)]
            ),
            judge_indicators=[JudgeIndicator(kind="registry", value=self.PATH)],
            **over,
        )

    def test_the_tree_s_own_is_one_row_one_indicator_and_one_attribute(self) -> None:
        rows, patterns, attributes = _on_every_surface(self._held("200"), "Updater")

        assert [(row.kind, publishes(row.published)) for row in rows] == [("registry_value", True)]
        assert patterns == [_value_pattern(RUN, "Updater")]
        assert attributes == [self.PATH]

    def test_one_no_record_places_waits_for_the_answer_on_each(self) -> None:
        before = self._held()
        after = self._held(run_summary=_answered("registry", self.PATH))
        waiting, unsaid, unlisted = _on_every_surface(before, "Updater")
        rows, patterns, attributes = _on_every_surface(after, "Updater")

        assert "found no process that wrote it" in _facts(before)("registry", self.PATH)
        assert [(row.kind, publishes(row.published)) for row in waiting] == [
            ("registry_value", False)
        ]
        assert (unsaid, unlisted) == ([], [])
        assert [(row.kind, publishes(row.published)) for row in rows] == [("registry_value", True)]
        assert (len(patterns), len(attributes)) == (1, 1)


class TestTheJudgeWritesThePlainKeyOfARecordedOne:
    """The guest user's own hive and the 32-bit copy of a key are the key the judge names."""

    @pytest.mark.parametrize(
        ("recorded", "under"),
        [
            (RUN.replace("HKEY_CURRENT_USER", "HKEY_USERS\\S-1-5-21-1-2-3-1001"), "it"),
            (RUN.replace("\\Software\\", "\\Software\\Wow6432Node\\"), ""),
        ],
    )
    def test_the_values_recorded_there_are_asked_about_and_the_answer_decides(
        self, recorded: str, under: str
    ) -> None:
        mods = [_write("Updater", "99", key=recorded)]
        judged = [JudgeIndicator(kind="registry", value=RUN)]
        before = _report(mods, judge_indicators=judged)
        after = _report(mods, judge_indicators=judged, run_summary=_answered("registry", RUN))
        told = _facts(before)("registry", RUN)
        (waiting,), unsaid, unlisted = _on_every_surface(before, "Updater")
        (kept,), patterns, attributes = _on_every_surface(after, "Updater")

        named = under or f"'{recorded}'"
        assert f"the value 'Updater' written under {named} and" in told
        assert "matched pid 99" in told
        assert not publishes(waiting.published)
        assert "names its key" in str(waiting.published)
        assert (unsaid, unlisted) == ([], [])
        assert publishes(kept.published)
        assert patterns == [_value_pattern(full_hive(recorded), "Updater")]
        assert attributes == [full_hive(f"{recorded}\\Updater")]


class TestAnExportNamesNoUserOfTheGuest:
    """A user's identifier is on one machine: every export writes ``HKEY_CURRENT_USER``."""

    @pytest.mark.parametrize("whole", [True, False])
    def test_a_value_in_that_user_s_hive_has_one_spelling(self, whole: bool) -> None:
        key = RUN.replace("HKEY_CURRENT_USER", "HKEY_USERS\\S-1-5-21-1-2-3-1001")
        path = f"{key}\\Updater"
        mods = [_write("Updater", "200", key=path if whole else key)]
        report = _report(mods, [_run("Updater", "200", target=path if whole else key)])
        rules = build_detection_rules(report)
        attributes = build_misp_attributes(report, report.consolidated_iocs, owner="o")
        exports = json.dumps(
            [
                _patterns(report),
                attributes,
                [[rule.body, rule.source_evidence] for rule in rules],
            ]
        )

        assert "S-1-5-21" not in exports
        assert [a["value"] for a in attributes if a["type"] == "regkey"] == [f"{RUN}\\Updater"]
        assert _yara_registry_string(f"{RUN}\\Updater") in _body(report, "yara")
        # The table keeps what the sandbox recorded.
        assert path in _rows(report)


class TestAValueEveryHostHas:
    """Its key and its name are no indicator; the data written there stands beside the answer."""

    WINLOGON = "HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon"

    @pytest.mark.parametrize("run", [True, False])
    def test_it_is_refused_with_its_reason_and_its_data(self, run: bool) -> None:
        data = "explorer.exe, C:\\ProgramData\\x\\agent.exe"
        mechanisms = [_run("Shell", "200", target=self.WINLOGON, payload=data)] if run else []
        row = _rows(_report([_write("Shell", "200", key=self.WINLOGON, data=data)], mechanisms))[
            f"{self.WINLOGON}\\Shell"
        ]

        assert row.published == (
            f"{EVERY_HOST}; every host has its key and its name, and only the data written there "
            "can be the sample's"
        )
        assert "agent.exe" in row.context


class TestAWriteNoRecordPlacesIsCountedInTheReason:
    @pytest.mark.parametrize(
        ("names", "said"),
        [
            (["Upd"], "the value a sandbox recorded under a key every Windows installation has is"),
            (
                ["Upd", "Other"],
                "the 2 values a sandbox recorded under a key every Windows installation has are",
            ),
        ],
    )
    def test_the_missing_sigma_draft_says_so(self, names: list[str], said: str) -> None:
        mods = [_write(name, "200").model_copy(update={"pids": []}) for name in names]
        report = _report(mods)
        (item,) = drafts_not_built(report, build_detection_rules(report))

        assert f"{said} left out, since no record read places" in item.why

    def test_one_the_tree_made_is_not_counted(self) -> None:
        report = _report([_write("Upd", "200"), _write("Other", "99")])

        assert _body(report, "sigma")
        assert drafts_not_built(report, build_detection_rules(report)) == []


class TestTheJudgeSPatternIsKeptAroundTheValue:
    def _exported(self, pattern: str) -> list[str]:
        names = ("Updater", "Helper")
        report = _report(
            [_write(name, "200") for name in names],
            judge_indicators=[
                JudgeIndicator(kind="registry", value=f"{RUN}\\{name}") for name in names
            ],
        )
        base = Bundle(
            objects=[
                Indicator(
                    name="autorun",
                    indicator_types=["malicious-activity"],
                    pattern=pattern,
                    pattern_type="stix",
                    valid_from=datetime(2026, 1, 2, tzinfo=UTC),
                )
            ]
        )
        objects = ExtendedSTIXRenderer().render(report, base_bundle=base).objects
        return [str(getattr(one, "pattern", "")) for one in objects]

    def test_a_qualifier_stays(self) -> None:
        one = f"windows-registry-key:key = '{_escaped(RUN)}\\\\Updater'"

        exported = self._exported(f"[{one}] REPEATS 3 TIMES")

        assert f"{_value_pattern(RUN, 'Updater')} REPEATS 3 TIMES" in exported

    def test_the_other_comparisons_of_a_compound_pattern_stay(self) -> None:
        both = [
            f"windows-registry-key:key = '{_escaped(RUN)}\\\\{name}'"
            for name in ("Updater", "Helper")
        ]
        split = [f"({_value_pattern(RUN, name)[1:-1]})" for name in ("Updater", "Helper")]

        assert f"[{' OR '.join(split)}]" in self._exported(f"[{' OR '.join(both)}]")

    @pytest.mark.parametrize("beside", ["Updater", "Other"])
    @pytest.mark.parametrize("turned", [False, True])
    def test_one_path_beside_two_names_keeps_the_value_each_place_says(
        self, beside: str, turned: bool
    ) -> None:
        whole = f"windows-registry-key:key = '{_escaped(RUN)}\\\\Updater'"
        named = f"({whole} AND windows-registry-key:values[*].name = '{beside}')"
        last = f"({whole} AND windows-registry-key:values[*].name = 'Updater')"
        for other in (whole, last):
            pattern = f"[{' OR '.join([other, named] if turned else [named, other])}]"
            judged = Indicator(
                name="autorun",
                indicator_types=["malicious-activity"],
                pattern=pattern,
                pattern_type="stix",
                valid_from=datetime(2026, 1, 2, tzinfo=UTC),
            )
            written = _as_consumers_match_it(judged, _report([_write("Updater", "200")])).pattern

            assert written != pattern
            assert [one.value for one in asserted_values(written)] == [
                one.value for one in asserted_values(pattern)
            ]

    def test_no_exported_half_names_the_key_alone(self) -> None:
        whole = f"windows-registry-key:key = '{_escaped(RUN)}\\\\Updater'"
        exported = self._exported(
            f"[{whole} AND windows-registry-key:values[*].name = 'Updater'] OR [{whole}]"
        )

        value = _value_pattern(RUN, "Updater")
        assert f"{value} OR {value}" in exported

    def test_rewriting_a_comparison_costs_the_pattern_s_length(self) -> None:
        def _pattern(size: int) -> str:
            return "[" + " OR ".join(["mutex:name = 'a7731'"] * size) + "]"

        assert_scales(
            _pattern,
            500,
            lambda pattern: with_comparisons(pattern, lambda _at, one: [f"{one.path} = 'b'"] * 2),
        )
