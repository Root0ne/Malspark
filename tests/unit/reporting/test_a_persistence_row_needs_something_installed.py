"""A persistence row from a sandbox's services and tasks says what was installed.

``sandbox_services_and_tasks`` lists the services the run created and the ones
it only started, and every command that names the task tool; a machine starts
its own services in every run. The report's persistence rows, their techniques
and what the detection rules read of them come only from a service the record
says was created and from a command that creates a scheduled task, or gives one
what to run. The agents still read every service, said as what it was, and
every command.
"""

from __future__ import annotations

import base64
from typing import Any

import pytest

from malspark.providers.sandbox_tools import sandbox_services_and_tasks
from malspark.reporting.evidence_bundles import sandbox_saw_no_persistence
from malspark.reporting.ledger_projection import persistence_from_ledger
from malspark.reporting.ledger_report import build_sections
from malspark.reporting.models import DynamicBehavior, FileHashes, MalwareReport, SampleIdentity
from malspark.reporting.recorded_events import arranges_a_task
from malspark.schemas.evidence import EvidenceCounter
from tests.linear_cost import assert_scales
from tests.unit._ledger_helpers import entry


def _call(api: str, name: str, **over: Any) -> dict[str, Any]:
    return {
        "api": api,
        "arguments": [{"name": "ServiceName", "value": name}],
        "status": True,
        **over,
    }


def _report(calls: list[dict[str, Any]] | None = None, **summary: list[str]) -> dict[str, Any]:
    return {
        "behavior": {
            "processes": [{"process_id": 7, "process_name": "harbor.exe", "calls": calls or []}],
            "summary": {
                "created_services": [],
                "started_services": [],
                "executed_commands": [],
                **summary,
            },
        }
    }


def _rows(answer: dict[str, Any]) -> list[tuple[str, str, str | None]]:
    ledger = [entry("sandbox_services_and_tasks", answer, EvidenceCounter(), agent="dynamic")]
    return [(row.kind, row.target, row.technique_id) for row in persistence_from_ledger(ledger)]


class TestAService:
    def test_a_started_service_is_shown_and_is_no_persistence(self) -> None:
        answer = sandbox_services_and_tasks(_report(started_services=["PrintHelper", "TimeSync"]))

        assert answer["services"] == ["PrintHelper", "TimeSync"]
        assert answer["started_services"] == ["PrintHelper", "TimeSync"]
        assert "created_services" not in answer
        assert _rows(answer) == []

    def test_a_created_service_is_a_row(self) -> None:
        answer = sandbox_services_and_tasks(
            _report(created_services=["HarborSvc"], started_services=["HarborSvc", "TimeSync"])
        )

        assert answer["services"] == ["HarborSvc", "TimeSync"]
        assert answer["created_services"] == ["HarborSvc"]
        assert answer["started_services"] == ["HarborSvc", "TimeSync"]
        assert _rows(answer) == [("service", "HarborSvc", "T1543.003")]

    def test_a_call_that_creates_one_is_a_row_and_one_that_starts_one_is_not(self) -> None:
        answer = sandbox_services_and_tasks(
            _report([_call("CreateServiceW", "HarborSvc"), _call("StartServiceA", "TimeSync")])
        )

        assert answer["services"] == ["HarborSvc", "TimeSync"]
        assert (answer["created_services"], answer["started_services"]) == (
            ["HarborSvc"],
            ["TimeSync"],
        )
        assert _rows(answer) == [("service", "HarborSvc", "T1543.003")]

    def test_a_create_the_record_says_failed_created_nothing(self) -> None:
        answer = sandbox_services_and_tasks(
            _report([_call("CreateServiceA", "HarborSvc", status=False)])
        )

        assert answer["services"] == ["HarborSvc"]
        assert "created_services" not in answer
        assert _rows(answer) == []

    def test_a_page_says_it_of_its_own_services(self) -> None:
        report = _report(created_services=["One", "Two"], started_services=["Three"])

        first = sandbox_services_and_tasks(report, limit=1)
        assert (first["services"], first["created_services"]) == (["One"], ["One"])
        assert "started_services" not in first
        last = sandbox_services_and_tasks(report, offset=2, limit=1)
        assert (last["services"], last["started_services"]) == (["Three"], ["Three"])
        assert "created_services" not in last

    def test_an_answer_stored_before_does_not_say_which_were_created(self) -> None:
        assert _rows({"total": 2, "services": ["HarborSvc", "TimeSync"], "tasks": []}) == []


CREATES = 'schtasks /create /tn "Harbor Update" /sc onlogon /tr "C:\\\\work\\\\h.exe -q"'
ENCODED = base64.b64encode(CREATES.encode("utf-16-le")).decode()


@pytest.mark.parametrize(
    "command",
    [
        CREATES,
        'schtasks.exe /Create /F /TN "Harbor" /XML "C:\\work\\h.tmp"',
        '"C:\\Windows\\System32\\schtasks.exe" /create /tn Harbor /tr h.exe',
        "%windir%\\system32\\schtasks -create -tn Harbor -tr h.exe",
        "SCHTASKS /CREATE /TN:Harbor /TR:h.exe",
        "schtasks /change /tn Harbor /tr C:\\work\\h.exe",
        "cmd /c schtasks /create /tn Harbor /tr h.exe",
        "C:\\Windows\\system32\\cmd.exe /q /d /cschtasks /create /tn Harbor /tr h.exe",
        'cmd.exe /c "schtasks /create /tn "Harbor Update" /tr "C:\\my files\\h.exe""',
        'cmd /c "schtasks /create /tn \\"Harbor Update\\" /tr h.exe"',
        'cmd /c "echo go & schtasks /create /tn Harbor /tr h.exe"',
        'cmd /c "echo go" & schtasks /create /tn Harbor /tr h.exe',
        "cmd /c echo y | schtasks /create /tn Harbor /tr h.exe",
        'cmd /c start "" /min schtasks /create /tn Harbor /tr h.exe',
        "cmd /c cmd /c call schtasks /create /tn Harbor /tr h.exe",
        "cmd /c (schtasks /create /tn Harbor /tr h.exe)",
        "powershell -NoProfile -ExecutionPolicy Bypass -Command \"schtasks /create /tn 'H U' "
        "/tr 'h.exe'\"",
        "powershell.exe -nop -w hidden $x=1; schtasks /create /tn Harbor /tr h.exe",
        'pwsh -c "& { schtasks /create /tn Harbor /tr h.exe }"',
        f"powershell -nop -enc {ENCODED}",
    ],
)
def test_a_command_that_creates_a_task_or_gives_one_what_to_run_is_a_row(command: str) -> None:
    answer = sandbox_services_and_tasks(_report(executed_commands=[command]))

    assert arranges_a_task(command)
    if "schtasks" in command.lower():
        assert _rows(answer) == [("scheduled_task", command, "T1053.005")]


@pytest.mark.parametrize(
    "command",
    [
        "schtasks",
        "schtasks /query /fo LIST /v",
        'schtasks /query /tn "Harbor"',
        "schtasks /delete /tn Harbor /f",
        "schtasks /run /tn Harbor",
        "schtasks /end /tn Harbor",
        "schtasks /change /tn Harbor /disable",
        "schtasks /create /?",
        "schtasks /create /sc daily",
        'schtasks /create /tn "" /tr h.exe',
        "schtasks /query | findstr /create /tn Harbor",
        "echo schtasks /create /tn Harbor /tr h.exe",
        "cmd /c echo schtasks /create /tn Harbor /tr h.exe",
        'cmd /c "echo go" schtasks /create /tn Harbor /tr h.exe',
        "echo it's schtasks /create /tn Harbor /tr h.exe",
        'tool.exe "a & schtasks /create /tn Harbor /tr h.exe"',
        "echo (schtasks /create /tn Harbor)",
        "findstr /c:schtasks notes.txt /create /tn Harbor",
        "C:\\schtasks\\tool.exe /create /tn Harbor /tr h.exe",
        "notepad C:\\work\\schtasks.exe /create /tn Harbor",
        "cmd /k dir C:\\schtasks",
        "powershell -File C:\\work\\schtasks.ps1 -create -tn Harbor",
        "myschtasks.exe /create /tn Harbor /tr h.exe",
    ],
)
def test_any_other_command_stays_in_the_list_and_is_no_row(command: str) -> None:
    answer = sandbox_services_and_tasks(_report(executed_commands=[command]))

    assert not arranges_a_task(command)
    assert answer["commands"] == [command]
    assert answer["tasks"] == [command]
    assert _rows(answer) == []


@pytest.mark.parametrize("command", [None, "", '"', "'", "cmd /c", 'cmd /c "', "start", "\\"])
def test_a_line_that_says_nothing_arranges_nothing(command: str | None) -> None:
    assert arranges_a_task(command) is False


ASKS = ["schtasks", "cmd /c schtasks /query /fo LIST", "schtasks /delete /tn Harbor /f",
        "schtasks /change /tn Harbor /disable", "schtasks /create /?"]  # fmt: skip
UNREAD = ['wmic process call create "schtasks /create /tn Harbor /tr h.exe"',
          "schtasks %1 %2", "schtasks /create /sc daily", "harbor.exe --with schtasks",
          "schtasks /query & forfiles /c schtasks"]  # fmt: skip


@pytest.mark.parametrize(
    ("command", "says"), [*((c, True) for c in ASKS), *((c, False) for c in UNREAD)]
)
def test_no_persistence_is_said_only_over_commands_that_are_read(command: str, says: bool) -> None:
    """A command that may have created a task gives no row, and no word that none was made."""
    answer = sandbox_services_and_tasks(
        _report(executed_commands=[command], started_services=["TimeSync"])
    )
    ledger = [entry("sandbox_services_and_tasks", answer, EvidenceCounter(), agent="dynamic")]
    report = MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64)),
        verdict="Malware",
        dynamic=DynamicBehavior(given=["registry", "files"]),
        persistence=persistence_from_ledger(ledger),
        sections=build_sections(ledger),
    )

    assert arranges_a_task(command) is (False if says else None)
    assert report.persistence == []
    assert sandbox_saw_no_persistence(report) is says


@pytest.mark.parametrize(
    "opened",
    ['"', "'", "(", "\\", '\\"', "& ", "a:", "/x ", "cmd /c ", 'cmd /c "', "powershell -c 'x' ",
     'start "" ', "cmd /c \"a b\" ", "schtasks /create "],
)  # fmt: skip
def test_reading_a_task_command_stays_linear(opened: str) -> None:
    assert_scales(lambda size: opened * (size // len(opened)), 100_000, arranges_a_task)
