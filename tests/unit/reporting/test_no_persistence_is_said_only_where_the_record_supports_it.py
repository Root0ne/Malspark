"""The report says that no persistence was observed only where the record supports it.

A service the sandbox lists without saying how it came to be there, a command
that may arrange a service, a task or a Run key's value by any program of the
system, an autostart key without what was done to it, and an answer the ledger
does not hold whole make no persistence row, for no record says what was
installed; nor does a signature or an event rule that only speaks of it.
They do not show that nothing was either: the report then says neither. It is
read from the ledger's whole entries, never from a cell of a table, which is
cut.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.analysis.detonation_reads import later_detonation_name
from malspark.core.declared_reading import facts_record
from malspark.core.platform_sources import SANDBOX_SOURCE
from malspark.reporting import recorded_events
from malspark.reporting.evidence_bundles import sandbox_saw_no_persistence
from malspark.reporting.ledger_projection import (
    dynamic_from_ledger,
    names_listed,
    persistence_from_ledger,
    persistence_left_open,
)
from malspark.reporting.ledger_report import build_sections
from malspark.reporting.models import FileHashes, MalwareReport, SampleIdentity
from malspark.reporting.recorded_events import arranges_a_task, may_arrange
from malspark.reporting.renderers.markdown import MarkdownRenderer
from malspark.schemas.evidence import EvidenceCounter, LedgerEntry
from tests.linear_cost import assert_scales
from tests.unit._ledger_helpers import entry

ABSENCE = "no persistence observed"
RUN = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
SERVICES = "HKLM\\SYSTEM\\CurrentControlSet\\Services"
NOTHING: dict[str, Any] = {"total": 0, "services": [], "tasks": [], "commands": []}


def _ledger(
    *answers: dict[str, Any], processes: list[dict[str, Any]] | None = None
) -> list[LedgerEntry]:
    """A run whose sandbox watched the registry and the files, and gave ``answers``."""
    counter = EvidenceCounter()
    own = {"pid": 9, "ppid": 1, "name": "harbor.exe", "command_line": "harbor.exe"}
    return [
        entry(tool, answer, counter, agent="dynamic")
        for tool, answer in (
            ("sandbox_processes", {"processes": [own, *(processes or [])]}),
            ("sandbox_registry_ops", {"operations": []}),
            ("sandbox_dropped_files", {"files": []}),
            *(("sandbox_services_and_tasks", answer) for answer in answers),
        )
    ]


def _report(ledger: list[LedgerEntry]) -> MalwareReport:
    return MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64)),
        verdict="Malware",
        dynamic=dynamic_from_ledger(ledger),
        persistence=persistence_from_ledger(ledger),
        sections=build_sections(ledger),
    )


def _says_absence(ledger: list[LedgerEntry]) -> bool:
    """Whether the report says it, the renderer and the reader of the composer agreeing."""
    report = _report(ledger)
    said = ABSENCE in MarkdownRenderer().render(report)
    assert sandbox_saw_no_persistence(report) is said
    return said


def _ran(command: str) -> dict[str, Any]:
    """The answer of a sandbox that listed ``command`` beside a service it only started."""
    tasks = [command] if "schtasks" in command.lower() else []
    return {
        "total": 2,
        "services": ["TimeSync"],
        "started_services": ["TimeSync"],
        "tasks": tasks,
        "commands": [command],
    }


@pytest.mark.parametrize("answers", [(), (NOTHING,), (_ran("cmd /c dir"),), (NOTHING, NOTHING)])
def test_it_is_said_where_the_record_lists_nothing_that_may_have(answers: Any) -> None:
    assert _says_absence(_ledger(*answers))


def test_a_service_the_answer_does_not_say_was_created_withholds_it() -> None:
    """An answer without ``created_services``: a server's own tool, or one stored earlier."""
    ledger = _ledger({"total": 1, "services": ["HarborSvc"], "tasks": []})

    assert persistence_from_ledger(ledger) == []
    assert not _says_absence(ledger)


def test_one_service_of_several_that_is_said_in_neither_way_withholds_it() -> None:
    answer = {**NOTHING, "services": ["TimeSync", "HarborSvc"], "started_services": ["TimeSync"]}
    assert not _says_absence(_ledger(answer))

    answer["started_services"] = ["TimeSync", "HarborSvc"]
    assert _says_absence(_ledger(answer))


@pytest.mark.parametrize(
    "command",
    [
        "sc create HarborSvc binPath= C:\\work\\h.exe start= auto",
        'cmd /c "C:\\Windows\\System32\\sc.exe" \\\\. create HarborSvc binPath= h.exe',
        "sc config HarborSvc start= auto",
        "sc config HarborSvc binPath= C:\\work\\h.exe",
        "sc config TimeSync start= disabled & sc config HarborSvc start= delayed-auto",
        "powershell New-Service -Name HarborSvc -BinaryPathName C:\\work\\h.exe",
        "powershell -c \"Set-Service HarborSvc -StartupType Automatic\"",
        "powershell Register-ScheduledTask -TaskName Harbor -Action $a",
        "powershell Enable-ScheduledTask -TaskName Harbor",
        "at 12:00 C:\\work\\h.exe",
        "at.exe \\\\host 23:15 /every:M h.exe",
        "wmic service call create HarborSvc,h.exe",
        "wmic service where name='HarborSvc' call changestartmode automatic",
        "installutil.exe C:\\work\\h.exe",
        f"reg add {SERVICES}\\HarborSvc /v ImagePath /d h.exe",
        f"reg add {SERVICES}\\HarborSvc /v Start /t REG_DWORD /d 2 /f",
        f"reg add {RUN} /v Harbor /d C:\\work\\h.exe /f",
        f'cmd /c reg.exe add "{RUN}Once" /v Harbor /d h.exe',
        f"powershell Set-ItemProperty -Path HKCU:{RUN[4:]} -Name Harbor -Value h.exe",
        f"powershell New-ItemProperty 'HKCU:{RUN[4:]}' -Name Harbor -Value h.exe",
        f"mshta vbscript:CreateObject('W.Shell').RegWrite('{RUN}\\Harbor','h.exe')",
        f"reg delete {RUN} /v Old /f & reg add {RUN} /v Harbor /d h.exe",
        f"harbor.exe --keep {RUN}",
        "systemctl enable harbor.service",
        "sh -c 'cp h /etc/cron.d/harbor'",
        "launchctl load /Library/LaunchDaemons/harbor.plist",
    ],
)  # fmt: skip
def test_a_command_that_makes_a_service_or_a_task_by_any_program_withholds_it(
    command: str,
) -> None:
    ledger = _ledger(_ran(command))

    assert may_arrange(command)
    assert persistence_from_ledger(ledger) == []
    assert not _says_absence(ledger)


@pytest.mark.parametrize(
    "command",
    [
        "",
        "cmd /c dir C:\\work",
        "sc query HarborSvc",
        "sc start HarborSvc",
        "sc config HarborSvc start= disabled",
        "powershell Set-Service -Name HarborSvc -StartupType Disabled",
        "powershell Set-Service -Name HarborSvc -Status Stopped",
        "wmic service where name='HarborSvc' call changestartmode disabled",
        f"reg add {SERVICES}\\HarborSvc /v Start /t REG_DWORD /d 4 /f",
        f"reg add {SERVICES}\\HarborSvc\\Parameters /v Size /d 8",
        f"reg query {SERVICES}\\HarborSvc /v ImagePath",
        "powershell Get-Service",
        "powershell Get-ScheduledTask -TaskName Harbor",
        "net start TimeSync",
        "wmic process call create h.exe",
        "installutil.exe",
        "format.exe at C:\\work",
        "look at the 12:00 train",
        "reg query HKLM\\SOFTWARE\\Harbor",
        f"reg query {RUN} /v Harbor",
        f"reg.exe delete {RUN} /v Harbor /f",
        f"reg export {RUN} C:\\work\\run.reg",
        f"powershell Get-ItemProperty -Path HKCU:{RUN[4:]}",
        f"powershell Remove-ItemProperty -Path HKCU:{RUN[4:]} -Name Harbor",
        f"powershell Test-Path HKCU:{RUN[4:]}",
        "reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunMRU /v a /d h.exe",
        "systemctl status harbor.service",
        "cat /etc/hosts",
        "create.exe C:\\work",
    ],
)
def test_a_command_that_makes_none_leaves_it_said(command: str) -> None:
    assert not may_arrange(command)
    assert _says_absence(_ledger(_ran(command)))


ASKS = ["schtasks", "cmd /c schtasks /query /fo LIST", "schtasks /delete /tn Harbor /f",
        "schtasks /change /tn Harbor /disable", "schtasks /create /?"]  # fmt: skip
UNREAD = ['wmic process call create "schtasks /create /tn Harbor /tr h.exe"',
          "schtasks %1 %2", "schtasks /create /sc daily", "harbor.exe --with schtasks",
          "schtasks /query & forfiles /c schtasks",
          "powershell Start-Process schtasks -ArgumentList '/create /tn Harbor /tr h.exe'",
          "s^chtasks /create /sc daily"]  # fmt: skip


@pytest.mark.parametrize(
    ("command", "says"), [*((c, True) for c in ASKS), *((c, False) for c in UNREAD)]
)
def test_a_command_that_names_the_task_tool_is_read_or_withholds_it(
    command: str, says: bool
) -> None:
    ledger = _ledger(_ran(command))

    assert not arranges_a_task(command)
    assert persistence_from_ledger(ledger) == []
    assert _says_absence(ledger) is says


def test_a_command_is_read_whole_at_any_length() -> None:
    """The table of the services and tasks cuts it, in front of the task tool's name."""
    command = f'wmic process call create "{"x" * 5000} schtasks /create /tn Harbor /tr h.exe"'
    ledger = _ledger(_ran(command))

    assert not any(command in cell for s in _report(ledger).sections for r in s.rows for cell in r)
    assert not _says_absence(ledger)


@pytest.mark.parametrize("command", ["schtasks /change /tn Harbor /enable",
                                     "schtasks /change /tn Harbor /ru SYSTEM"])  # fmt: skip
def test_a_task_that_is_switched_on_or_changed_withholds_it(command: str) -> None:
    ledger = _ledger(_ran(command))

    assert arranges_a_task(command) is None
    assert persistence_from_ledger(ledger) == []
    assert not _says_absence(ledger)


def test_a_command_line_of_the_process_list_is_read_too() -> None:
    row = {"pid": 12, "ppid": 9, "name": "sc.exe", "command_line": "sc create HarborSvc h.exe"}

    assert not _says_absence(_ledger(NOTHING, processes=[row]))
    assert not _says_absence(_ledger(NOTHING, processes=[{**row, "sample_process_tree": True}]))
    assert _says_absence(_ledger(NOTHING, processes=[{**row, "sample_process_tree": False}]))


@pytest.mark.parametrize(
    ("row", "says"),
    [
        ({"name": "persistence_autorun", "description": "Starts again with the system"}, False),
        ({"name": "harbor_rule", "description": "Installs itself for autorun"}, False),
        ({"name": "harbor_rule", "description": "Persists through a value it sets"}, False),
        ({"name": "harbor_rule", "technique_ids": ["T1547.001"]}, False),
        ({"name": "harbor_rule", "technique_ids": ["T1546.003"]}, False),
        ({"name": "harbor_rule", "technique_ids": ["T1037"]}, False),
        ({"name": "harbor_rule", "technique_ids": ["TA0003"]}, False),
        ({"name": "harbor_rule", "description": "HTTP persistent connection"}, True),
        ({"name": "harbor_rule", "description": "Checks persistent storage"}, True),
        ({"name": "persistence_autorun", "sample_process_tree": True}, False),
        ({"name": "persistence_autorun", "sample_process_tree": False}, True),
        ({"name": "harbor_rule", "technique_ids": ["T1082"], "description": "Asks a name"}, True),
    ],
)
def test_a_signature_that_speaks_of_persistence_withholds_it(
    row: dict[str, Any], says: bool
) -> None:
    """The report prints the signature: it does not say beside it that none was observed."""
    ledger = _ledger(NOTHING)
    ledger.append(entry("sandbox_signatures", {"signatures": [row]}, EvidenceCounter()))

    assert persistence_from_ledger(ledger) == []
    assert _says_absence(ledger) is says


def test_an_answer_that_is_not_whole_withholds_it_until_a_whole_one_stands_beside_it() -> None:
    first = {**NOTHING, "services_total": 3, "services_next_offset": 1, "truncated": True}
    cut = _ledger(NOTHING)
    cut[-1] = cut[-1].model_copy(update={"truncated": True})

    assert not _says_absence(_ledger(first))
    assert not _says_absence(cut)
    assert _says_absence(_ledger(first, NOTHING))


def _later(answer: dict[str, Any], tool: str = "sandbox_services_and_tasks") -> LedgerEntry:
    """The platform's read of a further detonation, whose answers make no row."""
    stated = {"detonation": "d2", "launched_with": "/quiet", **answer}
    facts = {"source": SANDBOX_SOURCE, "facts": facts_record("sandbox", tool)}
    read = entry(tool, stated, EvidenceCounter(), agent="pipeline")
    later = read.model_copy(update={"id": "ev_0090", **facts})
    assert later_detonation_name(later) == "d2"
    return later


@pytest.mark.parametrize(
    ("answer", "says"),
    [
        (NOTHING, True),
        ({**NOTHING, "services": ["HarborSvc"], "started_services": ["HarborSvc"]}, True),
        ({**NOTHING, "services": ["HarborSvc"], "created_services": ["HarborSvc"]}, False),
        (_ran("schtasks /create /tn Harbor /tr h.exe"), False),
        (_ran("sc create HarborSvc h.exe"), False),
    ],
)
def test_what_a_further_detonation_installed_withholds_it(
    answer: dict[str, Any], says: bool
) -> None:
    """Its services are no row of the job's own detonation, and the word is the run's."""
    ledger = [*_ledger(NOTHING), _later(answer)]

    assert persistence_from_ledger(ledger) == []
    assert _says_absence(ledger) is says


def _registry(**row: Any) -> dict[str, Any]:
    return {"registry": [{"key": RUN, "value_name": "Harbor", "value": "h.exe", **row}]}


@pytest.mark.parametrize(
    ("operation", "says"),
    [("create", False), ("modify", False), ("query", True), ("delete", True)],
)
def test_an_autostart_value_a_further_detonation_wrote_withholds_it(
    operation: str, says: bool
) -> None:
    later = _later(_registry(operation=operation), "sandbox_registry_ops")
    ledger = [*_ledger(NOTHING), later]

    assert persistence_from_ledger(ledger) == []
    assert _says_absence(ledger) is says


@pytest.mark.parametrize(
    ("row", "says"),
    [
        ({"operation": "RegSetValue"}, False),
        ({"operation": "Modify"}, False),
        ({"operation": "access"}, False),
        ({}, False),
        ({"operation": "query"}, True),
        ({"operation": "Delete"}, True),
        ({"operation": "RegSetValue", "key": "HKCU\\Software\\Harbor"}, True),
    ],
)
def test_an_autostart_key_whose_operation_is_not_read_withholds_it(
    row: dict[str, Any], says: bool
) -> None:
    ledger = _ledger(NOTHING)
    ledger.append(entry("sandbox_registry_ops", _registry(**row), EvidenceCounter()))

    assert persistence_from_ledger(ledger) == []
    assert _says_absence(ledger) is says


@pytest.mark.parametrize(
    ("tag", "says"),
    [
        ("attack.t1547.001", False),
        ("attack.t1053.005", False),
        ("attack.t1546.003", False),
        ("attack.t1082", True),
        ("attack.discovery", True),
    ],
)
def test_an_event_rule_that_names_a_technique_of_persistence_withholds_it(
    tag: str, says: bool
) -> None:
    match = {"rule": "Autostart entry set", "level": "high", "tags": [tag]}
    ledger = _ledger(NOTHING)
    ledger.append(entry("sigma_match_sandbox", {"matches": [match]}, EvidenceCounter()))

    assert persistence_from_ledger(ledger) == []
    assert _says_absence(ledger) is says


def test_an_event_rule_whose_match_is_a_row_leaves_nothing_open() -> None:
    match = {"rule": "Autostart entry set", "level": "high", "tags": ["attack.t1547.001"],
             "matched_fields": {"TargetObject": f"{RUN}\\Harbor"}}  # fmt: skip
    ledger = _ledger(NOTHING)
    ledger.append(entry("sigma_match_sandbox", {"matches": [match]}, EvidenceCounter()))

    assert [row.kind for row in persistence_from_ledger(ledger)] == ["registry_run"]
    assert not persistence_left_open(ledger)


def test_an_event_rule_beside_a_row_leaves_nothing_open() -> None:
    match = {"rule": "Autostart entry set", "level": "high", "tags": ["attack.t1547.001"]}
    ledger = _ledger(NOTHING)
    ledger.append(entry("sigma_match_sandbox", {"matches": [match]}, EvidenceCounter()))
    assert persistence_left_open(ledger)

    ledger.append(entry("sandbox_registry_ops", _registry(operation="modify"), EvidenceCounter()))

    assert [row.kind for row in persistence_from_ledger(ledger)] == ["registry_run"]
    assert not persistence_left_open(ledger)


def test_the_words_of_a_line_without_the_task_tool_are_not_parted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(recorded_events, "_CommandLine", None)

    assert not may_arrange("cmd /c dir C:\\work & powershell -c Get-Service")


def test_what_makes_a_row_is_said_as_the_row() -> None:
    command = "schtasks /create /tn Harbor /tr h.exe"
    created = {**_ran(command), "services": ["HarborSvc"], "created_services": ["HarborSvc"]}
    ledger = _ledger(created)

    assert [row.target for row in persistence_from_ledger(ledger)] == ["HarborSvc", command]
    assert not persistence_left_open(ledger)
    assert not _says_absence(ledger)


def test_the_mark_is_kept_only_where_it_is_set_and_a_stored_report_reads_as_before() -> None:
    plain, held = _report(_ledger(NOTHING)), _report(_ledger(_ran("sc create HarborSvc h.exe")))

    stored = plain.model_dump(mode="json")
    assert "persistence_open" not in stored["dynamic"]
    assert ABSENCE in MarkdownRenderer().render(MalwareReport.model_validate(stored))

    kept = held.model_dump(mode="json")
    assert kept["dynamic"]["persistence_open"] is True
    assert ABSENCE not in MarkdownRenderer().render(MalwareReport.model_validate(kept))
    del kept["dynamic"]["persistence_open"]
    assert ABSENCE in MarkdownRenderer().render(MalwareReport.model_validate(kept))


class TestAPartThatIsNoList:
    @pytest.mark.parametrize(
        ("value", "names"),
        [
            ("Harbor", ["Harbor"]),
            (["Harbor", "", None], ["Harbor"]),
            ("", []),
            (None, []),
            (7, []),
            ({"name": "Harbor"}, []),
        ],
    )
    def test_a_text_is_one_name_and_anything_else_is_none(self, value: Any, names: Any) -> None:
        assert names_listed(value) == names

    def test_neither_the_rows_nor_the_table_hold_its_letters(self) -> None:
        command = "schtasks /create /tn Harbor /tr h.exe"
        report = _report(
            _ledger({"services": "Harbor", "created_services": "Harbor", "tasks": command})
        )

        assert [(row.kind, row.target) for row in report.persistence] == [
            ("service", "Harbor"),
            ("scheduled_task", command),
        ]
        (table,) = [s for s in report.sections if s.key == "sandbox_services_and_tasks"]
        assert [row[:2] for row in table.rows] == [["service", "Harbor"], ["task", command]]


@pytest.mark.parametrize(
    "opened",
    [
        "\\currentversion\\run ",
        "a-",
        "at ",
        "at \\\\a ",
        "at -f ",
        "installutil ",
        "sc create ",
        "controlset1",
        "a.",
        "^",
        "new-",
    ],
)
def test_reading_what_a_command_may_arrange_stays_linear(opened: str) -> None:
    assert_scales(lambda size: opened * (size // len(opened)), 100_000, may_arrange)
