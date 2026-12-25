"""Which processes are the sample's is read from the submitted file, and stated once per process.

The sandbox gives a process a flag of its own (``orig``) that names no
lineage: the desktop's processes carry it, the submitted program's first
process does not. The reader states each process's place once
(``sample_process_tree``), and the process view, the signatures' indicators,
the pack's line and the flows all give that statement.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from malspark.pipeline.triage_pack import _indicator
from malspark.providers.sandbox.readers import required_reader
from malspark.providers.sandbox_tools import sandbox_processes, sandbox_signatures
from malspark.reporting.ledger_projection import traffic_maker
from malspark.reporting.models import DynamicBehavior, ProcessNode, RegistryMod
from malspark.reporting.renderers.stix_renderer import sandbox_facts_for_the_judge
from malspark.schemas.sandbox_document import sandbox_document
from malspark.schemas.sandbox_report import SAMPLE_TREE_KEY, SandboxReport

LIVE = Path(__file__).resolve().parents[3] / "fixtures" / "sandbox" / "triage_live"
READ_BY = ("triage", "triage", "tasks")
SHA256 = "a" * 64
OWN, CHILD, DESKTOP = 10, 11, 20
SHAPES = [
    pytest.param({CHILD, DESKTOP}, id="the-child-and-the-desktop"),
    pytest.param({DESKTOP}, id="only-the-desktop"),
    pytest.param({OWN, CHILD, DESKTOP}, id="all"),
    pytest.param(set(), id="none"),
]


def _task(flagged: set[int]) -> dict[str, Any]:
    rows = [
        (OWN, 5, "C:\\Users\\Admin\\AppData\\Local\\Temp\\invoice.exe", "invoice.exe"),
        (CHILD, OWN, "C:\\Windows\\System32\\cmd.exe", "cmd.exe /c whoami"),
        (DESKTOP, 6, "C:\\Windows\\explorer.exe", "explorer.exe"),
    ]
    return {
        "processes": [
            {
                "procid": procid,
                "procid_parent": parent,
                "pid": procid + 4000,
                "image": image,
                "cmd": cmd,
                **({"orig": True} if procid in flagged else {}),
            }
            for procid, parent, image, cmd in rows
        ],
        "network": {
            "flows": [
                {"proto": "tcp", "dst": f"198.51.100.{procid}:443", "procid": procid}
                for procid in (OWN, CHILD, DESKTOP)
            ]
        },
        "signatures": [
            {
                "name": "Writes to memory",
                "indicators": [
                    {"procid": OWN, "procid_target": CHILD},
                    {"procid": DESKTOP, "description": "Key opened"},
                ],
            }
        ],
    }


def _read(task: dict[str, Any], target: str = "invoice.exe") -> SandboxReport:
    overview = {
        "sample": {"id": "s1", "target": target, "sha256": SHA256},
        "signatures": [{"name": "Writes to memory", "score": 3}],
    }
    return required_reader("triage").read(
        overview, provider="triage", task_id="s1", task_reports={"behavioral1": task}
    )


def _stated(document: dict[str, Any]) -> dict[int, bool | None]:
    rows = sandbox_processes(document, normalised_by=READ_BY)["processes"]
    assert not any("marked" in row for row in rows)
    return {row["pid"]: row.get(SAMPLE_TREE_KEY) for row in rows}


@pytest.mark.parametrize("flagged", SHAPES)
class TestAProgramWhoseOwnProcessCarriesNoFlag:
    PLACES = {OWN: True, CHILD: True, DESKTOP: False}

    def test_the_process_view_says_which_is_which(self, flagged: set[int]) -> None:
        assert _stated(sandbox_document(_read(_task(flagged)))) == self.PLACES

    def test_its_flows_are_the_sample_s_and_the_desktop_s_is_not(self, flagged: set[int]) -> None:
        report = _read(_task(flagged))
        rows = {row["procid"]: row for row in report.network.tcp}
        assert {procid: row[SAMPLE_TREE_KEY] for procid, row in rows.items()} == self.PLACES
        assert traffic_maker(rows[OWN]) is True
        assert traffic_maker(rows[DESKTOP]) == ("outside", "explorer.exe (procid 20)")

    def test_an_indicator_and_the_pack_s_words_say_it_too(self, flagged: set[int]) -> None:
        document = sandbox_document(_read(_task(flagged)))
        pair, alone = sandbox_signatures(document, normalised_by=READ_BY)["indicators"]
        assert pair["process"][SAMPLE_TREE_KEY] is pair["target"][SAMPLE_TREE_KEY] is True
        assert alone["process"][SAMPLE_TREE_KEY] is False
        assert _indicator(pair).count("in the sample's process tree") == 2
        assert "outside the sample's process tree" in _indicator(alone)
        assert "marked" not in _indicator(pair) + _indicator(alone)

    def test_a_key_is_the_sample_s_by_the_process_that_wrote_it(self, flagged: set[int]) -> None:
        key = "HKEY_CURRENT_USER\\Software\\Example\\cfg"
        nodes = [
            ProcessNode(
                pid=row["pid"],
                ppid=int(row["ppid"] or 0),
                name=row["name"],
                command_line=row["command_line"],
                task=row["task"],
                sample_process_tree=row.get(SAMPLE_TREE_KEY),
            )
            for row in sandbox_processes(
                sandbox_document(_read(_task(flagged))), normalised_by=READ_BY
            )["processes"]
        ]

        def fact(pid: int) -> str | None:
            dynamic = DynamicBehavior(
                process_tree=nodes,
                registry_mods=[RegistryMod(key=key, operation="modify", pids=[str(pid)])],
            )
            sample = {"file_name": "invoice.exe", "sha256": SHA256}
            return sandbox_facts_for_the_judge(None, dynamic, sample=sample)("registry", key)

        assert fact(OWN) == fact(CHILD) == ""
        assert "outside the sample's process tree" in str(fact(DESKTOP))


class TestAMemberOfASubmittedArchive:
    def test_the_task_s_own_target_names_the_sample_s_process(self) -> None:
        task = {**_task({DESKTOP}), "task": {"target": "invoice.exe", "sha256": "b" * 64}}
        document = sandbox_document(_read(task, target="submission.zip"))
        assert _stated(document) == {OWN: True, CHILD: True, DESKTOP: False}

    def test_the_task_s_own_digest_names_it(self) -> None:
        task = {**_task(set()), "task": {"target": "", "sha256": "b" * 64}}
        task["processes"][0]["image"] = f"C:\\Temp\\{'b' * 64}.exe"
        document = sandbox_document(_read(task, target="submission.zip"))
        assert _stated(document) == {OWN: True, CHILD: True, DESKTOP: False}

    def test_where_no_process_runs_either_nothing_is_stated(self) -> None:
        task = {**_task({CHILD, DESKTOP}), "task": {"target": "other.exe", "sha256": "b" * 64}}
        report = _read(task, target="submission.zip")
        assert _stated(sandbox_document(report)) == {OWN: None, CHILD: None, DESKTOP: None}
        assert not any(SAMPLE_TREE_KEY in row for row in report.network.tcp)

    def test_a_live_archive_s_member_and_its_child_are_the_sample_s(self) -> None:
        report = required_reader("triage").read(
            json.loads((LIVE / "overview.json").read_text(encoding="utf-8")),
            provider="triage",
            task_id="s1",
            task_reports={
                name: json.loads((LIVE / f"{name}.json").read_text(encoding="utf-8"))
                for name in ("behavioral1", "behavioral2")
            },
        )
        assert _stated(sandbox_document(report)) == {84: True, 86: True, 87: True, 89: True}


class TestWhatTheListingDoesNotSettle:
    def test_a_pid_two_processes_share_settles_nothing(self) -> None:
        task = _task(set())
        task["processes"].append(
            {"procid": CHILD, "procid_parent": 6, "image": "C:\\Windows\\sihost.exe"}
        )
        report = _read(task)
        rows = {row["procid"]: row for row in report.network.tcp}
        assert SAMPLE_TREE_KEY not in rows[CHILD]
        assert rows[OWN][SAMPLE_TREE_KEY] is True
        # Each row is still placed by its own lineage.
        listed = sandbox_processes(sandbox_document(report), normalised_by=READ_BY)["processes"]
        assert [row[SAMPLE_TREE_KEY] for row in listed] == [True, True, False, False]

    def test_each_task_is_read_on_its_own(self) -> None:
        other = _task({DESKTOP})
        other["processes"] = other["processes"][2:]
        report = required_reader("triage").read(
            {"sample": {"id": "s1", "target": "invoice.exe", "sha256": SHA256}},
            provider="triage",
            task_id="s1",
            task_reports={"behavioral1": _task(set()), "behavioral2": other},
        )
        listed = sandbox_processes(sandbox_document(report), normalised_by=READ_BY)["processes"]
        assert [(row["task"], row.get(SAMPLE_TREE_KEY)) for row in listed] == [
            ("behavioral1", True),
            ("behavioral1", True),
            ("behavioral1", False),
            ("behavioral2", None),
        ]

    def test_a_field_of_the_sandbox_s_under_the_key_is_not_read(self) -> None:
        task = _task(set())
        for proc in task["processes"]:
            proc[SAMPLE_TREE_KEY] = True
        assert _stated(sandbox_document(_read(task))) == {OWN: True, CHILD: True, DESKTOP: False}

    def test_a_row_with_only_the_guest_s_numbers_is_placed_by_them(self) -> None:
        task = _task(set())
        for proc in task["processes"]:
            proc["pid"], proc["ppid"] = proc.pop("procid"), proc.pop("procid_parent")
        assert _stated(sandbox_document(_read(task))) == {OWN: True, CHILD: True, DESKTOP: False}


def test_a_report_whose_reader_states_nothing_is_placed_by_its_own_listing() -> None:
    raw = {
        "info": {"id": 1},
        "target": {"file": {"name": "invoice.exe", "sha256": SHA256}},
        "behavior": {
            "processes": [
                {"process_id": 10, "parent_id": 5, "process_name": "invoice.exe"},
                {"process_id": 11, "parent_id": 10, "process_name": "cmd.exe"},
                {"process_id": 20, "parent_id": 6, "process_name": "explorer.exe"},
            ]
        },
    }
    report = required_reader("cape2").read(raw, provider="cape", task_id="1")
    rows = sandbox_processes(sandbox_document(report))["processes"]
    assert [row[SAMPLE_TREE_KEY] for row in rows] == [True, True, False]
