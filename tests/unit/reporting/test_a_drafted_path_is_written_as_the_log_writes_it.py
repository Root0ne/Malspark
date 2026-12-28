"""A path in a Sigma selection is a piece of what the log writes.

A log writes a file's path from its drive. A path recorded under a volume's
device, the object manager's prefix, a drive that names no root or an
environment name the catalogue does not know was selected with that opening,
which no event holds. A path a persistence command carries inside a switch was
not read, a folder named like a program Windows ships ended the reading of an
unquoted program's path, and a name the data writes with no folder could be
selected with a separator before it that the data does not hold.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.reporting import detection_signatures as ds
from malspark.reporting.models import PersistenceMechanism
from tests.linear_cost import assert_scales
from tests.unit.reporting.test_a_sigma_selection_that_stands_alone_holds_a_specific_value import (
    _report,
    _sigma,
)
from tests.unit.reporting.test_an_autorun_s_data_is_selected_by_the_paths_it_names import (
    RUN,
    _sandboxed,
    _written,
)


def _stated(kind: str, value: str) -> dict[str, Any]:
    (body,) = _sigma(_report([(kind, value)]))
    return dict(body["detection"])


def _details(data: str) -> list[str]:
    """What the draft over the sandbox's record of a Run value holding ``data`` selects in it."""
    (body,) = _sigma(_sandboxed([_written("r7731", data)]))
    payload = body["detection"].get("selection_payload", {})
    return list(payload.get("Details|contains", []))


def _process(data: str) -> dict[str, Any]:
    """The process-creation draft of a Run key's payload, no key being left to select on."""
    (body,) = _sigma(
        _report(
            [], persistence=[PersistenceMechanism(kind="registry_run", target=RUN, payload=data)]
        )
    )
    assert body["logsource"]["category"] == "process_creation"
    return dict(body["detection"])


class TestAStatedPath:
    @pytest.mark.parametrize(
        ("stated", "selected"),
        [
            ("\\Device\\HarddiskVolume2\\Vendor7731\\a7731.exe", "\\Vendor7731\\a7731.exe"),
            ("\\Device\\HarddiskVolume2\\Users\\a\\a7731.exe", "\\a7731.exe"),
            ("\\Device\\Mup\\srv7731\\share\\a7731.exe", "\\srv7731\\share\\a7731.exe"),
            ("\\\\?\\Volume{12ab-7731}\\V7731\\a7731.exe", "\\V7731\\a7731.exe"),
            ("\\??\\C:\\V7731\\a7731.exe", "\\V7731\\a7731.exe"),
            ("\\??\\UNC\\srv7731\\share\\a7731.exe", "\\srv7731\\share\\a7731.exe"),
            ("C:Vendor7731\\a7731.exe", "\\Vendor7731\\a7731.exe"),
            ("C:a7731.exe", "\\a7731.exe"),
            ("%VENDOR7731%\\bin7731\\a7731.exe", "\\bin7731\\a7731.exe"),
        ],
    )
    def test_is_selected_from_where_the_log_and_the_record_agree(
        self, stated: str, selected: str
    ) -> None:
        assert _stated("file path", stated)["selection_file"] == {
            "TargetFilename|endswith": [selected]
        }

    @pytest.mark.parametrize(
        "stated", ["\\Device\\HarddiskVolume2\\Vendor7731", "%VENDOR7731%\\Vendor7731"]
    )
    def test_that_is_a_folder_is_selected_the_same_way(self, stated: str) -> None:
        assert _stated("folder", stated)["selection_folder"] == {
            "TargetFilename|contains": ["\\Vendor7731\\"]
        }

    @pytest.mark.parametrize(
        ("stated", "selected"),
        [
            # A folder of one of these names is a folder like any other.
            ("C:\\Volume{7731}\\a7731.exe", "\\Volume{7731}\\a7731.exe"),
            ("UNC\\srv7731\\a7731.exe", "\\UNC\\srv7731\\a7731.exe"),
            ("C:\\x7731\\%A7731%\\a7731.exe", "\\x7731\\%A7731%\\a7731.exe"),
            ("%APPDATA%\\Vendor7731\\a7731.exe", "\\Vendor7731\\a7731.exe"),
        ],
    )
    def test_keeps_every_folder_of_its_own(self, stated: str, selected: str) -> None:
        assert _stated("file path", stated)["selection_file"] == {
            "TargetFilename|endswith": [selected]
        }

    def test_of_windows_own_file_is_left_out_as_windows_own(self) -> None:
        selection = {"selection_file": {"TargetFilename|endswith": ["\\cmd.exe"]}}
        stated = "\\Device\\HarddiskVolume2\\Windows\\System32\\cmd.exe"

        kept, left_out = ds.selection_specific(selection, {("selection_file", "\\cmd.exe"): stated})

        assert kept == {}
        assert left_out == [
            ("\\cmd.exe", "a file Windows ships, in the folder Windows keeps it in")
        ]


class TestAFolderBelowAnotherUsersFolder:
    @pytest.mark.parametrize(
        ("stated", "selected"),
        [
            ("C:\\Temp\\Users\\own7731\\a7731.txt", "\\own7731\\a7731.txt"),
            ("C:\\Users\\a\\AppData\\Users\\own7731\\a7731.txt", "\\own7731\\a7731.txt"),
            # The users folder itself, under a drive or an environment name for one.
            ("D:\\Users\\own7731\\a7731.txt", "\\a7731.txt"),
            ("%SystemDrive%\\Users\\own7731\\a7731.txt", "\\a7731.txt"),
            ("\\Device\\HarddiskVolume2\\Users\\own7731\\a7731.txt", "\\a7731.txt"),
        ],
    )
    def test_is_the_sample_s_own_and_no_profile_s_name(self, stated: str, selected: str) -> None:
        assert _stated("file path", stated)["selection_file"] == {
            "TargetFilename|endswith": [selected]
        }

    def test_is_selected_where_it_is_the_folder_stated(self) -> None:
        assert _stated("folder", "C:\\Temp\\Users\\own7731")["selection_folder"] == {
            "TargetFilename|contains": ["\\own7731\\"]
        }

    def test_makes_a_common_name_in_it_specific(self) -> None:
        assert _stated("file path", "C:\\Temp\\Users\\own7731\\updater.exe")["selection_file"] == {
            "TargetFilename|endswith": ["\\own7731\\updater.exe"]
        }


class TestAPathASwitchCarries:
    @pytest.mark.parametrize(
        ("data", "selected"),
        [
            ("regsvr32.exe /s /n /i:C:\\Users\\a\\x7731.sct scrobj.dll", "\\x7731.sct"),
            ("mshta.exe --config=%APPDATA%\\Vendor7731\\x7731.dat", "\\x7731.dat"),
            ("msiexec /i:\\\\srv7731\\s\\x7731.msi", "\\x7731.msi"),
        ],
    )
    def test_is_selected_where_the_log_holds_the_command(self, data: str, selected: str) -> None:
        assert selected in _details(data)
        assert selected in _process(data)["selection_payload"]["CommandLine|contains"]

    @pytest.mark.parametrize(
        "data",
        [
            "regsvr32.exe /s /i:http://h7731.example/x7731.sct",
            "msiexec /i:x7731.msi",
            "msiexec /q:7731",
        ],
    )
    def test_is_read_only_where_it_is_rooted(self, data: str) -> None:
        assert _details(data) == []


class TestAFolderNamedLikeAProgramWindowsShips:
    DATA = "C:\\Program Files\\cmd tools7731\\svc host.exe /x"

    def test_does_not_end_an_unquoted_program_s_path(self) -> None:
        assert ds.data_words(self.DATA) == [
            "C:\\Program Files\\cmd tools7731\\svc host.exe",
            "/x",
        ]
        assert _details(self.DATA) == ["\\svc host.exe"]
        assert _process(self.DATA)["selection_persistence"] == {
            "Image|endswith": ["\\svc host.exe"]
        }

    def test_and_windows_own_program_still_stands_alone(self) -> None:
        assert ds.data_words("C:\\Windows\\System32\\cmd x7731.bat") == [
            "C:\\Windows\\System32\\cmd",
            "x7731.bat",
        ]

    def test_the_reading_stays_linear(self) -> None:
        assert_scales(lambda n: "C:\\a7731 " + "\\cmd " * n, 4_000, ds._unquoted_program)


class TestAFileAnotherProgramRuns:
    @pytest.mark.parametrize(
        ("data", "selected"),
        [
            ("C:\\Users\\a\\AppData\\powershell x7731.ps1", "\\powershell x7731.ps1"),
            ("C:\\Vendor7731\\cmd x7731.bat /q", "\\cmd x7731.bat"),
            ('"C:\\Vendor7731\\x7731.ps1" -a', "\\x7731.ps1"),
            ("C:\\Vendor7731\\x7731.bat /q", "\\x7731.bat"),
            ("C:\\Vendor7731\\x7731.dll,Start", "\\x7731.dll"),
        ],
    )
    def test_is_selected_in_the_data_and_never_as_an_image(self, data: str, selected: str) -> None:
        detection = _process(data)

        assert "selection_persistence" not in detection
        assert detection["selection_payload"] == {"CommandLine|contains": [selected]}
        assert _details(data) == [selected]

    @pytest.mark.parametrize("name", ["x7731.vbs", "x7731.dll"])
    def test_a_target_is_selected_in_the_command_line(self, name: str) -> None:
        registered = ds._Registered()
        registered.image(f"\\{name}", "", f"C:\\Vendor7731\\{name}")

        process, _named, unheld = registered.selections("process_creation")
        assert process == {"selection_payload": {"CommandLine|contains": [f"\\{name}"]}}
        assert unheld == []
        registry, _named, unheld = registered.selections("registry_set")
        assert registry == {}
        assert unheld == [(f"\\{name}", ds.NO_FIELD_REASON)]

    def test_a_script_named_with_no_folder_is_never_selected_alone(self) -> None:
        payload = PersistenceMechanism(kind="registry_run", target=RUN, payload="x7731.ps1")

        assert _sigma(_report([], persistence=[payload])) == []

    def test_a_program_joined_the_same_way_is_the_image(self) -> None:
        assert _process("C:\\Vendor7731\\svc host.exe")["selection_persistence"] == {
            "Image|endswith": ["\\svc host.exe"]
        }


class TestASelectedPieceOfTheData:
    @pytest.mark.parametrize(
        "data",
        [
            "rundll32.exe host.exe",
            "%VENDOR7731%\\svchost.exe",
            "C:/Vendor7731/a7731.exe /x",
            "C:/Vendor7731/svchost.exe",
            "\\\\?\\C:\\Vendor7731\\svchost.exe",
            "C:Vendor7731\\svchost.exe",
            "C:\\Vendor7731\\\\svchost.exe",
            "C:\\\\Vendor7731//svchost.exe /x",
        ],
    )
    def test_stands_in_the_data_as_it_was_written(self, data: str) -> None:
        assert all(piece in ds.sigma_literal(data) for piece in _details(data))

    def test_keeps_a_repeated_separator_of_the_data(self) -> None:
        assert _details("C:\\Vendor7731\\\\svchost.exe") == [
            ds.sigma_literal("\\Vendor7731\\\\svchost.exe")
        ]

    def test_is_read_in_linear_time(self) -> None:
        assert_scales(
            lambda n: "\\a" * n + "\\\\" * n + "b.exe",
            4_000,
            lambda word: ds._as_the_data_writes(word, "\\a" * (word.count("a")) + "\\b.exe"),
        )

    def test_keeps_the_separators_of_the_data(self) -> None:
        assert _details("C:/Vendor7731/svchost.exe") == ["/Vendor7731/svchost.exe"]
        assert _process("C:/Vendor7731/svchost.exe")["selection_persistence"] == {
            "Image|endswith": ["\\Vendor7731\\svchost.exe"]
        }
