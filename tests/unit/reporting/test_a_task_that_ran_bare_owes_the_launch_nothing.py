"""A task that ran the sample without the launch arguments owes them nothing.

One submission may open several tasks, some of which run the archive's sample
on its own. "Arguments honoured" is the provider's word on the submission: a
value such a task observed is the sample's own, and a detonation whose every
task ran bare supplies nothing at all.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

from malspark.analysis.launch_facts import LAUNCH_TASKS_KEY
from malspark.analysis.launch_ordered import launch_ordered
from malspark.analysis.run_environment import STATED_ENTRIES, detonations_record
from malspark.core.declared_reading import facts_record
from malspark.providers.detonation import DetonationRecord
from malspark.reporting.launch_echo import LAUNCH_SUPPLIED, honoured_launches
from malspark.reporting.models import MalwareReport
from malspark.schemas.evidence import LedgerEntry
from tests.unit.reporting._launch_runs import (
    answer_for,
    built,
    detonations_of,
    further_reads,
    further_report,
    own_reads,
    request,
    stated,
    static,
)

FOLDER = "C:\\Landing"
LAUNCH = f"--dir {FOLDER}"
MIXED = {"with_arguments": ["t1"], "without_arguments": ["t2"]}
BARE = {"without_arguments": ["t1", "t2"]}


def _reads(tasks: dict[str, list[str]], maker: str) -> list[LedgerEntry]:
    """The detonation's reads; the process that names the folder ran in the task ``maker``."""
    held = further_report(
        command=f"x.exe {LAUNCH}",
        written=(f"{FOLDER}\\out\\readme.txt",),
        children=(("cmd.exe", f"cmd.exe /c mkdir {FOLDER}"),),
    )
    out = []
    for entry in further_reads(LAUNCH, held):
        data: dict[str, Any] = {**(entry.structured or {}), LAUNCH_TASKS_KEY: tasks}
        if "processes" in data:
            data["processes"] = [
                {**row, "task": maker if row["name"] == "cmd.exe" else "t1"}
                for row in data["processes"]
            ]
        out.append(entry.model_copy(update={"structured": data}))
    return out


def _report(tasks: dict[str, list[str]], maker: str) -> MalwareReport:
    ledger = [static("ev_0001", {"strings": ["x"]}), *own_reads(), request(LAUNCH)]
    ledger += _reads(tasks, maker)
    return built(ledger, (stated("folder", FOLDER, "ev_0023"),))


def test_a_value_only_a_launched_task_saw_stays_the_launch_s() -> None:
    assert answer_for(_report(MIXED, "t1"), FOLDER).startswith(f"no: {LAUNCH_SUPPLIED}: ")


def test_a_value_a_bare_task_saw_is_the_sample_s() -> None:
    report = _report(MIXED, "t2")
    (launched,) = report.launch_values
    assert {v.value: v.held_by for v in launched.values}[FOLDER.lower()] == ["ev_0020"]
    assert LAUNCH_SUPPLIED not in answer_for(report, FOLDER)


def test_a_detonation_whose_every_task_ran_bare_supplies_nothing() -> None:
    assert _report(BARE, "t1").launch_values == []


def _recorded(commands: dict[str, str]) -> dict[str, Any]:
    """The run's record of a launched detonation whose tasks ran these command lines."""
    launcher = {"sample_member": "sample.exe", "launcher_member": "go.ps1"}
    processes = [
        {
            "pid": pid,
            "process_name": "C:\\Temp\\sample.exe",
            "command_line": command,
            "extra": {"platform_task": task, "platform_lineage": "sample"},
        }
        for pid, (task, command) in enumerate(commands.items(), start=5)
    ]
    record = DetonationRecord(
        ordinal=2,
        origin="agent",
        arguments=LAUNCH,
        provider="any",
        launch={"honoured": True, "launcher": launcher},
        report={"behavior": {"processes": processes}},
    )
    (row,) = detonations_record(SimpleNamespace(detonations=[record])) or []
    return row


WITH, WITHOUT = f"C:\\Temp\\sample.exe {LAUNCH}", "C:\\Temp\\sample.exe"


def test_the_run_s_record_says_it_task_by_task() -> None:
    row = _recorded({"t1": WITH, "t2": WITHOUT})
    assert row["arguments_honoured"] is True
    assert row[LAUNCH_TASKS_KEY] == MIXED
    assert "launch_by_task_cut" not in row


def test_the_record_says_how_many_tasks_each_list_left_out() -> None:
    ran = {f"w{n:02}": WITH for n in range(STATED_ENTRIES + 3)}
    bare = {f"b{n:02}": WITHOUT for n in range(STATED_ENTRIES + 1)}
    row = _recorded({**ran, **bare})
    assert row[LAUNCH_TASKS_KEY] == {
        "with_arguments": list(ran)[:STATED_ENTRIES],
        "without_arguments": list(bare)[:STATED_ENTRIES],
    }
    assert row["launch_by_task_cut"] == (
        "with_arguments: 3 more task(s) left out; without_arguments: 1 more task(s) left out"
    )

    row = _recorded({**ran, "t2": WITHOUT})
    assert row[LAUNCH_TASKS_KEY]["without_arguments"] == ["t2"]
    assert row["launch_by_task_cut"] == "with_arguments: 3 more task(s) left out"


def test_a_record_whose_every_task_ran_bare_is_not_honoured() -> None:
    rows = detonations_of(_reads(MIXED, "t1"))
    report = SimpleNamespace(run_summary={"environment": {"detonations": rows}})
    assert honoured_launches(report) == {"d2"}
    rows[1][LAUNCH_TASKS_KEY] = BARE
    assert honoured_launches(report) == frozenset()


def test_a_signature_of_a_bare_task_was_not_asked_for_by_the_launch() -> None:
    launch = '--run "cmd.exe /c echo probe"'

    def _ledger(tasks: dict[str, list[str]]) -> list[LedgerEntry]:
        said = {"detonation": "d2", "launched_with": launch, LAUNCH_TASKS_KEY: tasks}
        processes = [
            {"pid": 1, "task": "t1", "name": "x.exe", "command_line": f"x.exe {launch}"},
            {"pid": 2, "task": "t2", "name": "cmd.exe", "command_line": "cmd.exe /c echo probe"},
        ]
        signature = {"signature": "Shell", "task": "t2", "process": {"id": "2"}}
        views = {
            "sandbox_processes": {"processes": processes},
            "sandbox_signatures": {"indicators_stated": {"Shell": 1}, "indicators": [signature]},
        }
        return [
            LedgerEntry(
                id=f"ev_{at:04d}",
                tool=tool,
                structured={**view, **said},
                agent="pipeline",
                source="pack",
                facts=facts_record("sandbox", tool),
            )
            for at, (tool, view) in enumerate(views.items(), 1)
        ]

    assert launch_ordered(_ledger({"with_arguments": ["t1", "t2"]}))
    assert launch_ordered(_ledger(MIXED)) == {}
