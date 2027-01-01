"""What opens a path is read once, for the publish decision and for the drafted rule.

A recorder may open a path with a volume's device, a long path's prefix, the
object manager's prefix or its link to the system root, a drive that names no
root or an environment name. A drafted rule leaves that opening out, since no
log writes it. The publish decision reads the same path: a common name, a file
Windows ships or one of Windows' own folders under such an opening is what it
is under a drive, never a matcher, and a name with a folder of its own stays
one.
"""

from __future__ import annotations

import pytest

from malspark.reporting.misp import build_misp_attributes
from malspark.reporting.models import MalwareReport
from malspark.reporting.renderers.stix_renderer import ExtendedSTIXRenderer, publishes
from malspark.reporting.stated_host_values import (
    GENERIC_NOTE,
    KNOWN_NAMES_REASON,
    PAST_AN_UNKNOWN_NAME,
    as_a_log_writes,
    benign_reason,
    identifier_answers,
    is_generic,
    typed_kind,
    without_root,
)
from tests.linear_cost import assert_scales_grown, peak_bytes
from tests.unit.reporting.test_a_sigma_selection_that_stands_alone_holds_a_specific_value import (
    _report,
    _sigma,
)

OPENINGS = [
    "\\??\\C:\\",
    "\\DosDevices\\C:\\",
    "\\GLOBAL??\\C:\\",
    "\\\\?\\C:\\",
    "\\\\.\\C:\\",
    "//?/C:/",
    "\\Device\\HarddiskVolume2\\",
    "\\Device\\HarddiskVolumeShadowCopy7\\",
    "\\Device\\CdRom1\\",
    "\\\\?\\GLOBALROOT\\Device\\HarddiskVolume2\\",
    "\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy7\\",
    "\\\\?\\Volume{12ab-7731}\\",
    "C:",
    "%VENDOR7731%\\",
]
SHIPPED_FILE = "a file Windows ships, in the folder Windows keeps it in"


def _answer(report: MalwareReport) -> str:
    ((_, answer),) = identifier_answers(report)
    return answer


def _flags(report: MalwareReport) -> dict[str, bool]:
    return {
        a["value"]: a["to_ids"]
        for a in build_misp_attributes(report, report.consolidated_iocs, owner="x")
    }


def _patterns(report: MalwareReport, name: str) -> list[str]:
    bundle = ExtendedSTIXRenderer().render(report).model_dump(mode="json")
    return [o["pattern"] for o in bundle["objects"] if name in str(o.get("pattern", ""))]


def _drafted_on(report: MalwareReport, name: str) -> list[str]:
    return [
        rule.kind
        for rule in report.detection_signatures
        if rule.kind in ("sigma", "yara") and name in rule.body
    ]


@pytest.mark.parametrize("opening", OPENINGS)
class TestUnderEachOpening:
    @pytest.mark.parametrize("folders", ["", "Users\\bob\\", "Users\\bob\\AppData\\Local\\Temp\\"])
    def test_a_common_name_is_listed_only(self, opening: str, folders: str) -> None:
        report = _report([("file path", f"{opening}{folders}update.exe")])

        assert publishes(_answer(report)) and GENERIC_NOTE in _answer(report)
        assert _drafted_on(report, "update.exe") == []
        assert _patterns(report, "update.exe") == []
        assert not any(flag for value, flag in _flags(report).items() if "update.exe" in value)

    def test_a_folder_of_a_common_name_is_listed_only(self, opening: str) -> None:
        report = _report([("folder", f"{opening}update")])

        assert GENERIC_NOTE in _answer(report)
        assert _sigma(report) == []

    def test_a_file_windows_ships_is_not_published(self, opening: str) -> None:
        report = _report([("file path", f"{opening}Windows\\System32\\svchost.exe")])

        assert not publishes(_answer(report)) and SHIPPED_FILE in _answer(report)
        assert _drafted_on(report, "svchost.exe") == []

    def test_a_folder_of_windows_own_is_not_published(self, opening: str) -> None:
        report = _report([("folder", f"{opening}Users\\bob\\AppData\\Local\\Temp")])

        assert not publishes(_answer(report)) and KNOWN_NAMES_REASON in _answer(report)
        assert _sigma(report) == []

    @pytest.mark.parametrize("name", ["update.exe", "svchost.exe"])
    def test_a_name_with_a_folder_of_its_own_is_kept(self, opening: str, name: str) -> None:
        report = _report([("file path", f"{opening}V7731\\{name}")])

        assert publishes(_answer(report)) and GENERIC_NOTE not in _answer(report)
        (body,) = _sigma(report)
        assert body["detection"]["selection_file"] == {
            "TargetFilename|endswith": [f"\\V7731\\{name}"]
        }


class TestTheObjectManagersLinkToTheSystemRoot:
    @pytest.mark.parametrize("opening", ["\\SystemRoot\\", "\\\\?\\GLOBALROOT\\SystemRoot\\"])
    def test_is_read_as_the_system_root(self, opening: str) -> None:
        own = _report([("file path", f"{opening}System32\\drivers\\a7731.sys")])
        shipped = _report([("file path", f"{opening}System32\\svchost.exe")])

        (body,) = _sigma(own)
        assert body["detection"]["selection_file"] == {"TargetFilename|endswith": ["\\a7731.sys"]}
        assert _answer(shipped) == f"no: {SHIPPED_FILE}"
        assert _sigma(shipped) == []

    def test_is_a_folder_like_any_other_below_a_drive(self) -> None:
        value = "\\Device\\HarddiskVolume2\\SystemRoot\\System32\\svchost.exe"

        assert without_root(value) == "\\SystemRoot\\System32\\svchost.exe"
        assert publishes(_answer(_report([("file path", value)])))


class TestAShareReachedThroughADevice:
    @pytest.mark.parametrize(
        "opening",
        [
            "\\Device\\Mup\\",
            "\\Device\\LanmanRedirector\\",
            "\\Device\\LanmanRedirector\\;Z:7731\\",
            "\\Device\\Mup\\;LanmanRedirector\\;Z:7731\\",
        ],
    )
    def test_is_read_from_its_server(self, opening: str) -> None:
        assert as_a_log_writes(f"{opening}srv7731\\share\\a7731.exe").strip("\\") == (
            "srv7731\\share\\a7731.exe"
        )


class TestTheReasonIsTrueOfTheValueAsWritten:
    def test_an_unknown_environment_name_is_not_called_windows_own(self) -> None:
        kind = typed_kind("folder")
        assert kind is not None

        assert benign_reason(kind, "%VENDOR7731%\\Temp") == (
            PAST_AN_UNKNOWN_NAME + KNOWN_NAMES_REASON
        )
        assert benign_reason(kind, "%VENDOR7731%") == ""

    def test_a_shipped_name_right_under_one_is_a_copy_out_of_place(self) -> None:
        kind = typed_kind("file path")
        assert kind is not None

        assert benign_reason(kind, "%VENDOR7731%\\svchost.exe") == ""

    def test_a_volume_and_nothing_on_it_is_a_drive(self) -> None:
        kind = typed_kind("folder")
        assert kind is not None

        for value in ("\\Device\\HarddiskVolume2", "\\Device\\HarddiskVolume2\\", "C:\\"):
            assert benign_reason(kind, value) == KNOWN_NAMES_REASON


class TestAPathWithNoSuchOpening:
    @pytest.mark.parametrize(
        ("value", "generic", "reason"),
        [
            ("%APPDATA%\\update.exe", True, ""),
            ("%APPDATA%\\svchost.exe", False, ""),
            ("%APPDATA%\\V7731\\update.exe", False, ""),
            ("\\\\srv7731\\share\\update.exe", False, ""),
            ("C:\\Device\\Mup\\update.exe", False, ""),
            ("C:\\DosDevices\\update.exe", False, ""),
            ("\\Device\\CdRomX\\update.exe", False, ""),
            ("C:\\SystemRoot\\svchost.exe", False, ""),
            ("update.exe", True, ""),
            ("svchost.exe", False, SHIPPED_FILE),
            ("%windir%\\System32\\svchost.exe", False, SHIPPED_FILE),
            ('"C:\\Users\\bob\\update.exe"', True, ""),
        ],
    )
    def test_is_answered_as_it_is_written(self, value: str, generic: bool, reason: str) -> None:
        kind = typed_kind("file path")
        assert kind is not None

        assert (is_generic(kind, value), benign_reason(kind, value)) == (generic, reason)

    def test_the_reading_stays_linear(self) -> None:
        for build in (
            lambda n: "\\Device\\Mup" + "\\;a" * n,
            lambda n: "\\??\\Volume{" + "a" * n,
            lambda n: "%" + "a" * n,
        ):
            assert_scales_grown(build, 20_000, as_a_log_writes)

    def test_a_long_row_of_sessions_is_read_in_no_memory_of_its_own(self) -> None:
        value = "\\Device\\Mup" + "\\;a" * 20_000
        as_a_log_writes(value)

        assert peak_bytes(lambda: as_a_log_writes(value)) < 8 * len(value)


class TestAFolderBelowAUsersFolderThatHoldsNoProfiles:
    """A common name in it has a folder of its own, on every surface that publishes it."""

    @pytest.mark.parametrize(
        ("value", "matched"),
        [
            ("C:\\Temp\\Users\\own7731\\updater.exe", True),
            ("C:\\Users\\own7731\\updater.exe", False),
        ],
    )
    def test_is_a_matcher_and_a_profile_s_is_listed_only(self, value: str, matched: bool) -> None:
        report = _report([("file path", value)])
        (row,) = [r for r in report.consolidated_iocs if r.source == "analysis"]

        assert publishes(row.published)
        assert (GENERIC_NOTE not in row.published) is matched
        assert _flags(report)[value] is matched
        assert bool(_patterns(report, "updater.exe")) is matched
        assert bool(_drafted_on(report, "updater.exe")) is matched


class TestAKeyWindowsStartsProgramsFrom:
    KEY = "Software\\Microsoft\\Active Setup\\Installed Components"

    @pytest.mark.parametrize("hive", ["HKLM\\", "HKCU\\"])
    def test_active_setup_s_is_every_host_s(self, hive: str) -> None:
        for key in (self.KEY, self.KEY.replace("Software\\", "Software\\Wow6432Node\\")):
            report = _report([("registry key", hive + key)])

            assert not publishes(_answer(report))
            assert _drafted_on(report, "Installed Components") == []

    def test_so_is_the_key_above_it(self) -> None:
        report = _report([("registry key", "HKLM\\Software\\Microsoft\\Active Setup")])

        assert not publishes(_answer(report))
        assert _drafted_on(report, "Active Setup") == []

    @pytest.mark.parametrize(
        ("kind", "below"),
        [("registry key", "\\{7731-ab}"), ("registry value", "\\{7731-ab}\\StubPath")],
    )
    def test_a_component_registered_there_is_selected(self, kind: str, below: str) -> None:
        report = _report([(kind, f"HKLM\\{self.KEY}{below}")])

        assert publishes(_answer(report))
        (body,) = _sigma(report)
        assert body["detection"]["selection_registry"] == {
            "TargetObject|endswith": [f"\\{self.KEY}{below}"]
        }
