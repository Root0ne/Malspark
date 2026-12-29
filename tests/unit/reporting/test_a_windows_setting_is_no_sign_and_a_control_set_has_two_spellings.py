"""What a registry path says of the sample, and how its control set is spelled.

Two rules:

* ``SYSTEM\\CurrentControlSet`` and the numbered set a sandbox records
  (``SYSTEM\\ControlSet001``) are one key: one row, one answer of the catalogue
  and one Sigma selection, written as an event log writes it; a drafted YARA
  string matches either;
* a value Windows itself names, under the key it keeps it in, is no indicator
  and no selection by its name: the declared catalogue lists the keys
  (``settings_values``). Under a key whose value names the writer chooses, a Run
  key or a program's own, it stays one, and so does a key.
"""

from __future__ import annotations

from typing import Any

import pytest
import yaml

from malspark.pipeline.validation import EntryTexts
from malspark.reporting.builder import MalwareReportBuilder, build_consolidated_iocs
from malspark.reporting.dedupe import (
    indicator_fingerprint,
    pattern_fingerprint,
    selected_control_set,
)
from malspark.reporting.detection_signatures import _yara_registry_string, hiveless_key
from malspark.reporting.models import (
    DynamicBehavior,
    FileHashes,
    HostIdentifier,
    MalwareReport,
    ProcessNode,
    RegistryMod,
    SampleIdentity,
    TechnicalAnalysis,
)
from malspark.reporting.renderers.stix_renderer import publish_answer, publishes
from malspark.reporting.stated_host_values import (
    SERVICE_KEY_REASON,
    SETTING_REASON,
    benign_catalogue,
    benign_reason,
    identifier_answers,
    typed_kind,
    with_held_in,
)
from tests.linear_cost import assert_scales_grown

OWN = "Services\\ExampleSvc7731\\Mode7731"
NUMBERED = f"\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\{OWN}"
SELECTED = f"HKLM\\SYSTEM\\CurrentControlSet\\{OWN}"
WALLPAPER = "HKCU\\Control Panel\\Desktop\\Wallpaper"


def _report(*rows: tuple[str, str], lines: tuple[str, ...] = (), **over: Any) -> MalwareReport:
    """A report whose analysis states ``rows``, each held whole by the entry it cites, over a
    sandbox that recorded ``lines`` in the sample's tree."""
    entries = EntryTexts(texts={"ev_0001": "\n".join(f'"{value}"' for _, value in rows).lower()})
    dynamic = over.pop(
        "dynamic",
        DynamicBehavior(
            process_tree=[
                ProcessNode(pid=at, name="x.exe", command_line=line, sample_process_tree=True)
                for at, line in enumerate(lines, 1)
            ]
        ),
    )
    report = MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="7" * 64), platform="windows"),
        verdict="Malware",
        overall_confidence=0.9,
        malware_category="ransomware",
        dynamic=dynamic,
        **over,
    )
    identifiers = [
        HostIdentifier(kind=kind, value=value, use="creates/writes", evidence_refs=["ev_0001"])
        for kind, value in rows
    ]
    report.technical_analysis = TechnicalAnalysis(
        host_identifiers=with_held_in(identifiers, entries, report)
    )
    report.consolidated_iocs = build_consolidated_iocs(report)
    return MalwareReportBuilder.attach_detection_signatures(report)


def _selected(report: MalwareReport) -> list[str]:
    """The registry paths the drafted Sigma rules select on."""
    bodies = [yaml.safe_load(r.body) for r in report.detection_signatures if r.kind == "sigma"]
    return [
        path
        for body in bodies
        for path in body["detection"].get("selection_registry", {}).get("TargetObject|contains", [])
    ]


class TestAControlSetHasTwoSpellings:
    @pytest.mark.parametrize(
        ("written", "read"),
        [
            ("HKLM\\SYSTEM\\ControlSet001\\Services", "HKLM\\SYSTEM\\CurrentControlSet\\Services"),
            ("SYSTEM\\ControlSet002", "SYSTEM\\CurrentControlSet"),
            (
                "\\REGISTRY\\MACHINE\\system\\controlset001\\X",
                "\\REGISTRY\\MACHINE\\system\\CurrentControlSet\\X",
            ),
            ("HKLM/SYSTEM/ControlSet001/X", "HKLM/SYSTEM/CurrentControlSet/X"),
        ],
    )
    def test_the_numbered_set_reads_as_the_selected_one(self, written: str, read: str) -> None:
        assert selected_control_set(written) == read
        assert selected_control_set(read) == read

    @pytest.mark.parametrize(
        "path",
        [
            "HKLM\\SYSTEM\\ControlSet001Old\\Services",
            "HKLM\\SYSTEM\\ControlSet\\Services",
            "HKLM\\SOFTWARE\\ControlSet001\\Services",
            "HKLM\\SYSTEM\\Vendor\\ControlSet001",
            "HKCU\\SYSTEM\\ControlSet001\\Services",
            "\\REGISTRY\\USER\\S-1-5-21-1-2-3-1000\\SYSTEM\\ControlSet001\\X",
            "ControlSet001\\Services",
            "HKLM\\SYSTEM\\ControlSet\u0661\\X",
            "",
        ],
    )
    def test_any_other_path_is_as_written(self, path: str) -> None:
        assert selected_control_set(path) == path
        assert "CurrentControlSet" not in hiveless_key(path)

    def test_it_is_read_in_linear_time(self) -> None:
        assert_scales_grown(lambda size: "HKLM\\" * size, 20_000, selected_control_set)
        assert_scales_grown(lambda size: "\\" * size, 100_000, selected_control_set)

    def test_both_spellings_are_one_value(self) -> None:
        assert indicator_fingerprint("registry_value", NUMBERED) == indicator_fingerprint(
            "registry_value", SELECTED
        )
        one, other = (
            pattern_fingerprint(
                "stix", "[windows-registry-key:key = '" + key.replace("\\", "\\\\") + "']"
            )
            for key in (NUMBERED, SELECTED)
        )
        assert one == other

    def test_the_row_keeps_the_recorded_spelling_and_sigma_the_log_s(self) -> None:
        report = _report(("registry value", NUMBERED), ("registry value", SELECTED))

        (row,) = [r for r in report.consolidated_iocs if r.kind == "registry_value"]
        assert row.value == NUMBERED
        assert _selected(report) == [f"\\SYSTEM\\CurrentControlSet\\{OWN}"]

    def test_the_catalogue_answers_both_alike(self) -> None:
        for spelled in ("ControlSet001", "ControlSet002", "CurrentControlSet"):
            key = f"HKLM\\SYSTEM\\{spelled}\\Services\\Spooler"
            assert benign_reason(typed_kind("registry key"), key) == SERVICE_KEY_REASON

    @pytest.mark.parametrize("path", [NUMBERED, SELECTED, f"SYSTEM\\ControlSet001\\{OWN}"])
    @pytest.mark.parametrize("tail", ["", "\\Ünal7731"])
    def test_a_yara_string_matches_either_spelling_in_either_encoding(
        self, path: str, tail: str
    ) -> None:
        yara = pytest.importorskip("yara")
        string = _yara_registry_string(path + tail)
        rules = yara.compile(source=f"rule r {{ strings: $a = {string} condition: $a }}")
        hive = "" if path.startswith("SYSTEM") else "HKLM\\"

        for spelled in ("ControlSet001", "ControlSet002", "CurrentControlSet"):
            held = f"{hive}SYSTEM\\{spelled}\\{OWN}{tail}"
            for encoding in ("utf-8", "utf-16-le"):
                assert rules.match(data=held.encode(encoding)), (spelled, encoding)
        for other in ("ControlSet", "ControlSetX01", "OtherControlSet001"):
            assert not rules.match(data=f"{hive}SYSTEM\\{other}\\{OWN}{tail}".encode())


class TestASettingOfWindowsIsNoSign:
    def test_the_names_are_the_catalogue_s_and_none_stands_under_a_key_of_its_writer(self) -> None:
        settings = benign_catalogue().settings_values

        assert settings
        assert not [
            path
            for path in settings
            for key in [path.rpartition("\\")[0]]
            if key.rpartition("\\")[2].startswith("run") or "exclusions" in key
        ]

    @pytest.mark.parametrize(
        "key",
        [
            "HKCU\\Control Panel\\Desktop",
            "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
            "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
            "HKLM\\SYSTEM\\ControlSet001\\Services\\LanmanServer\\Parameters",
            "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Spooler\\Parameters",
        ],
    )
    def test_a_name_no_windows_setting_has_takes_its_normal_route(self, key: str) -> None:
        report = _report(("registry value", f"{key}\\Qzx7731"))

        ((_, answer),) = identifier_answers(report)
        assert publishes(answer)
        assert _selected(report)

    def test_the_reason_is_true_of_the_name_it_refuses(self) -> None:
        assert SETTING_REASON == (
            "a setting of Windows itself, so its name says nothing of the sample"
        )

    @pytest.mark.parametrize(
        "value",
        [
            WALLPAPER,
            "\\REGISTRY\\USER\\S-1-5-21-1-2-3-1000\\Control Panel\\Desktop\\Wallpaper",
            "HKLM\\SYSTEM\\ControlSet001\\Control\\Lsa\\EveryoneIncludesAnonymous",
            "HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters\\NullSessionShares",
            # Every service's parameters have this one.
            "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Spooler\\Parameters\\ServiceDllUnloadOnStop",
        ],
    )
    def test_a_setting_of_windows_is_refused_whoever_names_it(self, value: str) -> None:
        report = _report(("registry value", value))

        ((_, answer),) = identifier_answers(report)
        assert answer == f"no: {SETTING_REASON}"
        assert str(publish_answer("registry_value", value, "sandbox", None)) == answer
        assert not [r for r in report.consolidated_iocs if r.kind == "registry_value"]
        name = value.rpartition("\\")[2]
        assert not [r for r in report.detection_signatures if name in r.body]
        assert not [r for r in report.detection_signatures if r.kind == "sigma"]

    @pytest.mark.parametrize(
        ("kind", "value"),
        [
            ("registry value", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Mode7731"),
            ("registry value", "HKCU\\Software\\Vendor7731\\Wallpaper"),
            ("registry value", SELECTED),
            (
                "registry value",
                "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Exclusions\\Paths"
                "\\C:\\x7731",
            ),
            # What Windows loads from here is a sign, whoever named the value.
            ("registry value", "HKLM\\SYSTEM\\ControlSet001\\Control\\Lsa\\Security Packages"),
            (
                "registry value",
                "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\BootExecute",
            ),
            ("registry value", "HKCU\\Control Panel\\Desktop\\SCRNSAVE.EXE"),
            (
                "registry value",
                "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders"
                "\\Startup",
            ),
            (
                "registry value",
                "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders"
                "\\Common Startup",
            ),
            # A key made under a settings key is named by who made it.
            ("registry key", "HKCU\\Control Panel\\Desktop\\Key7731"),
        ],
    )
    def test_a_name_its_writer_chose_stays_an_indicator(self, kind: str, value: str) -> None:
        report = _report((kind, value))

        ((_, answer),) = identifier_answers(report)
        assert publishes(answer)
        assert _selected(report)

    def test_the_sandbox_s_own_record_of_a_setting_drafts_no_rule(self) -> None:
        mods = [
            RegistryMod(
                hive="HKCU",
                key="Control Panel\\Desktop",
                value_name=name,
                new_value="C:\\Stage\\x7731.bmp",
                operation="modify",
                pids=["1"],
            )
            for name in ("Wallpaper",)
        ]
        dynamic = DynamicBehavior(
            process_tree=[ProcessNode(pid=1, name=f"{'7' * 64}.exe")], registry_mods=mods
        )
        report = _report(dynamic=dynamic)

        assert _selected(report) == []
        assert SETTING_REASON in " ".join(item.why for item in report.drafts_not_built)
        # The write stays in the table, with the data that can be the sample's.
        (row,) = [r for r in report.consolidated_iocs if r.kind == "registry_value"]
        assert "C:\\Stage\\x7731.bmp" in row.context
        assert "a setting of Windows itself" in row.context

    def test_a_name_with_no_key_is_read_under_the_key_the_record_gives_it(self) -> None:
        write = "reg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa /v NoLMHash /d 1 /f"
        answers = [
            identifier_answers(_report(("registry value", "NoLMHash"), lines=lines))[0][1]
            for lines in (
                (write,),
                (write, "reg add HKCU\\Software\\Vendor7731 /v NoLMHash /d 1 /f"),
                (),
            )
        ]

        assert answers[0] == f"no: {SETTING_REASON}"
        assert publishes(answers[1])
        assert publishes(answers[2])

    def test_a_recorded_value_typed_a_key_is_read_as_the_value(self) -> None:
        write = 'reg add "HKCU\\Control Panel\\Desktop" /v Wallpaper /d x.bmp /f'

        ((_, answer),) = identifier_answers(_report(("registry key", WALLPAPER), lines=(write,)))
        assert answer == f"no: {SETTING_REASON}"
