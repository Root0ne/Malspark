"""In a launcher run, the files the launcher's own process leaves are the launcher's.

A sandbox lists the files a run wrote and the memory regions it dumped, each
with the process that wrote it. A row written by a process of the launcher's
lineage (the script host running the generated launcher, not the program it
started) is the launcher's, read as the signatures are; a row naming no writer
keeps the reading by the archive's members. A member's copy is the platform's
only at the member's own place in the guest, the folder the archive was
unpacked into joined with the member's path inside it, holding the member's
digest where the row states one: elsewhere, a file with a member's digest is a
copy the sample made, and one at the member's place with another digest is the
member changed.

The reports under ``fixtures/sandbox/triage_live`` are written by hand in the
shape of a live Triage report of two harmless submissions: an archive whose launcher starts cmd.exe
with a text file beside it (the second also holds ``sub/marker2.txt``).
cmd.exe stands for the started program here.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from malspark.pipeline.sandbox_status import sandbox_status
from malspark.providers.sandbox.readers import required_reader
from malspark.providers.sandbox_tools import sandbox_dropped_files, sandbox_processes
from malspark.schemas.sandbox_document import (
    LAUNCH_KEY,
    LAUNCHER_FILES_KEY,
    MEMBER_FACT_KEY,
    UNPLACED_MEMBER_FILES_KEY,
    UNSETTLED_LAUNCHER_FILES_KEY,
    sandbox_document,
    unearned_marks_removed,
)
from malspark.schemas.sandbox_report import (
    DROPPED_BY_LAUNCHER,
    DROPPED_BY_LAUNCHER_REACHED,
    DROPPED_LAUNCHER,
    DROPPED_SAMPLE,
    LINEAGE_KEY,
    LINEAGE_LAUNCHER_UNSETTLED,
    LINEAGE_REASON_KEY,
    MEMBER_CHANGED,
    MEMBER_COPIED,
    MEMBER_WRITTEN,
    PROCESS_TASK_KEY,
    SAMPLE_TREE_KEY,
    SandboxReport,
    attribute_the_launcher,
)
from tests.linear_cost import assert_scales

LIVE = Path(__file__).resolve().parents[2] / "fixtures" / "sandbox" / "triage_live"
TEMP = "C:\\Users\\Guest\\AppData\\Local\\Temp"
PLACE = "c:/users/guest/appdata/local/temp"
HOSTS = ["powershell.exe", "pwsh.exe"]
# The first submission's launcher, with cmd.exe in the sample's place.
FIRST = {
    "sample_member": "cmd.exe",
    "launcher_member": "launch.ps1",
    "script_host_images": HOSTS,
    "launcher_sha256": "abfaf1c09ddb07bd63c59d064b7ebd192d0793956113816441d56277c8443775",
    "sample_sha256": "",
}
MARKER = "ed5b8120601641c516d02ed9dc643a59648524248d5e2af877da39ea253c723e"
MARKER2 = "00a6580137a3a1ab1158cfb7f034486e74b561dbbeb40a375596dc0068c7b403"
# The second submission's launcher, its text file in the sample's place.
SECOND = {
    "sample_member": "marker.txt",
    "launcher_member": "launch.ps1",
    "script_host_images": HOSTS,
    "launcher_sha256": "bff81d64ad91fb7fa42474c289464b7bbd07446d4c536c87d2e6714ee9250cc5",
    "sample_sha256": MARKER,
}


def _json(name: str) -> Any:
    return json.loads((LIVE / name).read_text(encoding="utf-8"))


def _read(overview: str, tasks: dict[str, dict[str, Any]]) -> SandboxReport:
    return required_reader("triage").read(
        _json(overview), provider="triage", task_id="s1", task_reports=tasks
    )


def _first(*rows: dict[str, Any], signatures: list[dict[str, Any]] | None = None) -> SandboxReport:
    one, two = _json("behavioral1.json"), _json("behavioral2.json")
    one["dumped"] += list(rows)
    one["signatures"] += signatures or []
    return _read("overview.json", {"behavioral1": one, "behavioral2": two})


def _listed(report: SandboxReport) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """The sample's dropped files and the launcher's, as the dropped-file view lists them."""
    answer = sandbox_dropped_files(sandbox_document(report))
    return answer["dropped"], answer.get("platform_files") or []


def _launch_mark(record: dict[str, Any]) -> dict[str, Any]:
    launcher = {**record, "launcher_text": "Start-Process ...", "script_host": "PowerShell"}
    return {"arguments": "/c x", "provider": "triage", "honoured": True, "launcher": launcher}


def _second(*rows: dict[str, Any]) -> SandboxReport:
    task = _json("second_behavioral1.json")
    task["dumped"] += list(rows)
    return _read("second_overview.json", {"behavioral1": task})


def _reasons(report: SandboxReport) -> dict[str, str | None]:
    return {
        str(row.get("path") or row.get("name")): row.get(LINEAGE_REASON_KEY)
        for row in report.dropped_files
    }


class TestTheLauncherSOwnProcess:
    def test_its_policy_test_script_and_memory_regions_are_the_launcher_s(self) -> None:
        report = _first()
        attribute_the_launcher(report, FIRST)
        # Every row of both tasks is the script host's (procid 71 and 74).
        assert len(report.dropped_files) == 7
        assert set(_reasons(report).values()) == {DROPPED_BY_LAUNCHER}
        assert all(row[LINEAGE_KEY] == "launcher" for row in report.dropped_files)
        answer = sandbox_dropped_files(
            sandbox_document(report), normalised_by=("triage", "triage", "tasks")
        )
        assert answer["dropped"] == [] and answer["total"] == 0
        assert len(answer["platform_files"]) == 7
        # Each listed with its writer, the script host, by the process list's
        # own id in its task, the guest's pid beside it, as the job's reader
        # declares the fields.
        assert {
            (tuple(row["pids"]), row["task"], row["guest_pid"]) for row in answer["platform_files"]
        } == {(("71",), "behavioral1", "5104"), (("74",), "behavioral2", "6108")}
        assert {row[LINEAGE_REASON_KEY] for row in answer["platform_files"]} == {
            DROPPED_BY_LAUNCHER
        }
        # The policy-test script the script host wrote on start, by its digest.
        policy_test = "f8cb6d83fb53cee8106f96328d0e451209e2316a899125033511da119f8f6f7d"
        assert policy_test in {row["sha256"] for row in answer["platform_files"]}
        assert DROPPED_BY_LAUNCHER == "written by the generated launcher's process"

    def test_a_file_the_started_program_writes_is_the_sample_s(self) -> None:
        written = {"pid": 5212, "procid": 73, "path": f"{TEMP}\\first.txt", "sha256": "c" * 64}
        report = _first(written)
        attribute_the_launcher(report, FIRST)
        (row,) = [r for r in report.dropped_files if r.get("procid") == 73]
        assert LINEAGE_KEY not in row and MEMBER_FACT_KEY not in row
        answer = sandbox_dropped_files(sandbox_document(report))
        assert [r["sha256"] for r in answer["dropped"]] == ["c" * 64]

    def test_with_the_real_run_s_record_the_host_s_files_are_still_its(self) -> None:
        # The record of a real run names sample.exe, which no process runs
        # here: the host alone is the launcher's, and its rows with it.
        record = {**FIRST, "sample_member": "sample.exe"}
        report = _first({"procid": 73, "path": f"{TEMP}\\first.txt"})
        attribute_the_launcher(report, record)
        reasons = _reasons(report)
        assert reasons.pop(f"{TEMP}\\first.txt") is None
        assert set(reasons.values()) == {DROPPED_BY_LAUNCHER}

    def test_a_row_written_by_the_launcher_and_the_program_is_not_the_launcher_s(self) -> None:
        report = _first({"pids": [71, 73], "path": f"{TEMP}\\shared.txt"})
        # ``pids`` is read where the row names no ``procid``.
        attribute_the_launcher(report, FIRST)
        assert _reasons(report)[f"{TEMP}\\shared.txt"] is None

    def test_a_writer_field_holding_a_list_inside_its_list_names_no_writer(self) -> None:
        # Read as text, the inner list's middle item would be the launcher's id.
        report = _first({"procid": [[1, 71, 1]], "path": f"{TEMP}\\nested.txt"})
        attribute_the_launcher(report, FIRST)
        assert _reasons(report)[f"{TEMP}\\nested.txt"] is None

    def test_a_row_naming_no_writer_keeps_the_member_reading(self) -> None:
        report = _first({"path": f"{TEMP}\\notes.txt", "sha256": "d" * 64})
        attribute_the_launcher(report, FIRST)
        assert _reasons(report)[f"{TEMP}\\notes.txt"] is None

    def test_without_a_launcher_record_nothing_changes(self) -> None:
        report = _first()
        before = report.model_dump()
        attribute_the_launcher(report, None)
        assert report.model_dump() == before
        assert sandbox_dropped_files(sandbox_document(report))["total"] == 7

    def test_attributed_twice_the_rows_are_the_same(self) -> None:
        report = _first({"path": f"{TEMP}\\copy.txt", "sha256": MARKER})
        attribute_the_launcher(report, SECOND)
        once = copy.deepcopy(report.dropped_files)
        attribute_the_launcher(report, SECOND)
        assert report.dropped_files == once


class TestAMemberIsThePlatformSOnlyAtItsPlace:
    def test_the_member_at_its_place_is_the_platform_s(self) -> None:
        report = _second(
            {"path": f"{TEMP}\\marker.txt", "sha256": MARKER},
            # Read without case: the guest is Windows.
            {"path": f"{TEMP.upper()}\\MARKER.TXT", "sha256": MARKER.upper()},
            # A row that states no digest, at the place.
            {"path": f"{TEMP}\\marker.txt"},
        )
        attribute_the_launcher(report, SECOND)
        rows = report.dropped_files[-3:]
        assert [row.get(LINEAGE_REASON_KEY) for row in rows] == [DROPPED_SAMPLE] * 3
        assert report.extras[UNPLACED_MEMBER_FILES_KEY] == 0

    def test_the_same_digest_under_another_name_is_the_sample_s_copy(self) -> None:
        report = _second({"path": f"{TEMP}\\copy.txt", "sha256": MARKER})
        attribute_the_launcher(report, SECOND)
        row = report.dropped_files[-1]
        assert LINEAGE_KEY not in row
        assert row[MEMBER_FACT_KEY] == {
            "fact": MEMBER_COPIED,
            "member": "marker.txt",
            "member_at": [f"{PLACE}/marker.txt"],
            "at": [f"{TEMP}\\copy.txt"],
        }
        answer = sandbox_dropped_files(sandbox_document(report))
        (listed,) = [r for r in answer["dropped"] if r.get(MEMBER_FACT_KEY)]
        assert listed[MEMBER_FACT_KEY]["fact"] == MEMBER_COPIED

    def test_the_same_name_with_another_digest_is_the_sample_s(self) -> None:
        report = _second({"path": f"{TEMP}\\marker.txt", "sha256": "e" * 64})
        attribute_the_launcher(report, SECOND)
        row = report.dropped_files[-1]
        assert LINEAGE_KEY not in row
        assert row[MEMBER_FACT_KEY]["fact"] == MEMBER_CHANGED
        assert row[MEMBER_FACT_KEY]["member_at"] == [f"{PLACE}/marker.txt"]

    def test_a_member_in_a_subfolder_at_its_place_is_the_platform_s(self) -> None:
        record = {**SECOND, "sample_member": "sub/marker2.txt", "sample_sha256": MARKER2}
        report = _second(
            {"path": f"{TEMP}\\sub\\marker2.txt", "sha256": MARKER2},
            # The same file away from its folder is a copy.
            {"path": f"{TEMP}\\marker2.txt", "sha256": MARKER2},
        )
        attribute_the_launcher(report, record)
        placed, moved = report.dropped_files[-2:]
        assert placed[LINEAGE_REASON_KEY] == DROPPED_SAMPLE
        assert moved[MEMBER_FACT_KEY]["fact"] == MEMBER_COPIED
        assert moved[MEMBER_FACT_KEY]["member"] == "sub/marker2.txt"
        assert moved[MEMBER_FACT_KEY]["member_at"] == [f"{PLACE}/sub/marker2.txt"]

    def test_a_row_stating_no_path_keeps_the_reading_by_digest_and_is_counted(self) -> None:
        report = _second({"sha256": MARKER})
        attribute_the_launcher(report, SECOND)
        assert report.dropped_files[-1][LINEAGE_REASON_KEY] == DROPPED_SAMPLE
        assert report.extras[UNPLACED_MEMBER_FILES_KEY] == 1

    def test_the_launcher_s_own_files_are_its_in_the_second_run_too(self) -> None:
        report = _second()
        attribute_the_launcher(report, SECOND)
        assert set(_reasons(report).values()) == {DROPPED_BY_LAUNCHER}

    def test_a_sandbox_s_field_under_the_member_fact_s_name_is_taken_out(self) -> None:
        report = _second({"path": f"{TEMP}\\x.txt", MEMBER_FACT_KEY: {"fact": "forged"}})
        assert unearned_marks_removed(report) == [MEMBER_FACT_KEY]
        assert all(MEMBER_FACT_KEY not in row for row in report.dropped_files)


class TestARowIsReadInItsOwnTask:
    def test_one_id_is_the_launcher_in_one_task_and_the_program_in_the_other(self) -> None:
        one, two = _json("behavioral1.json"), _json("behavioral2.json")
        # The second task numbers its processes the other way round: 73 is its
        # script host and 71 the program it started.
        swap = {74: 73, 76: 71}
        for proc in two["processes"]:
            proc["procid"] = swap[proc["procid"]]
            if proc["procid_parent"] in swap:
                proc["procid_parent"] = swap[proc["procid_parent"]]
        two["dumped"] = [{"procid": 71, "path": f"{TEMP}\\first.txt", "sha256": "c" * 64}]
        one["dumped"] = [{"procid": 71, "path": f"{TEMP}\\policy.ps1", "sha256": "d" * 64}]
        report = _read("overview.json", {"behavioral1": one, "behavioral2": two})
        assert [row[PROCESS_TASK_KEY] for row in report.dropped_files] == [
            "behavioral1",
            "behavioral2",
        ]
        attribute_the_launcher(report, FIRST)
        assert _reasons(report) == {
            f"{TEMP}\\policy.ps1": DROPPED_BY_LAUNCHER,
            f"{TEMP}\\first.txt": None,
        }

    def test_a_row_naming_no_task_is_not_the_launcher_s_by_its_writer_and_is_counted(
        self,
    ) -> None:
        report = _first()
        report.dropped_files.append({"procid": 71, "path": f"{TEMP}\\untasked.txt"})
        attribute_the_launcher(report, FIRST)
        assert _reasons(report)[f"{TEMP}\\untasked.txt"] is None
        assert report.extras[UNSETTLED_LAUNCHER_FILES_KEY] == 1
        assert report.extras[LAUNCHER_FILES_KEY] == 7


class TestWhatTheSampleCouldHaveCausedStaysInView:
    def test_every_row_is_in_the_sample_s_list_or_the_launcher_s(self) -> None:
        report = _first({"procid": 73, "path": f"{TEMP}\\first.txt"})
        attribute_the_launcher(report, FIRST)
        sample, launcher = _listed(report)
        assert len(sample) + len(launcher) == len(report.dropped_files) == 8
        assert len(sample) == 1 and len(launcher) == 7

    def test_the_launch_statement_names_the_launcher_s_files(self) -> None:
        report = _first()
        attribute_the_launcher(report, FIRST)
        document = sandbox_document(report)
        document[LAUNCH_KEY] = _launch_mark(FIRST)
        assert document[LAUNCHER_FILES_KEY] == 7
        said = sandbox_status(document).statement
        assert (
            "7 files the sandbox lists as written or dumped by the launcher's own process are "
            "listed with the launcher's facts, each with its path, digest and writer, and not "
            "among the sample's files." in said
        )

    def test_a_launcher_process_the_program_wrote_into_keeps_its_files_with_the_sample(
        self,
    ) -> None:
        # The started program (73) writes into the script host (71) in the
        # first task: what the host wrote there may be the program's doing.
        injected = {
            "name": "Writes to the memory of another process",
            "indicators": [{"pid": 5212, "procid": 73, "procid_target": 71}],
        }
        report = _first(signatures=[injected])
        attribute_the_launcher(report, FIRST)
        first = [r for r in report.dropped_files if r[PROCESS_TASK_KEY] == "behavioral1"]
        second = [r for r in report.dropped_files if r[PROCESS_TASK_KEY] == "behavioral2"]
        assert {r[LINEAGE_KEY] for r in first} == {LINEAGE_LAUNCHER_UNSETTLED}
        assert {r[LINEAGE_REASON_KEY] for r in first} == {DROPPED_BY_LAUNCHER_REACHED}
        assert {r[LINEAGE_REASON_KEY] for r in second} == {DROPPED_BY_LAUNCHER}
        sample, launcher = _listed(report)
        assert len(sample) == 4 and len(launcher) == 3
        assert {r[LINEAGE_REASON_KEY] for r in sample} == {DROPPED_BY_LAUNCHER_REACHED}
        assert report.extras[UNSETTLED_LAUNCHER_FILES_KEY] == 4
        document = sandbox_document(report)
        document[LAUNCH_KEY] = _launch_mark(FIRST)
        assert "4 files a launcher process wrote or dumped stay among the sample's files" in (
            sandbox_status(document).statement
        )

    def test_an_indicator_naming_the_host_as_target_and_no_source_reaches_it(self) -> None:
        unsourced = {"name": "Opens a process", "indicators": [{"procid_target": 71}]}
        report = _first(signatures=[unsourced])
        attribute_the_launcher(report, FIRST)
        first = [r for r in report.dropped_files if r[PROCESS_TASK_KEY] == "behavioral1"]
        assert {r[LINEAGE_KEY] for r in first} == {LINEAGE_LAUNCHER_UNSETTLED}

    def test_the_host_acting_on_its_own_child_does_not_reach_it(self) -> None:
        # The live report's own write into memory: the host (71) writes into
        # the program it starts (73), which is how it starts it.
        report = _first()
        attribute_the_launcher(report, FIRST)
        assert report.extras[UNSETTLED_LAUNCHER_FILES_KEY] == 0


class TestTheGuestPathIsShownWhereTheReaderDeclaresIt:
    def test_a_triage_row_shows_its_guest_path(self) -> None:
        report = _first({"procid": 73, "path": f"{TEMP}\\first.txt", "name": "files/0x1.dat"})
        document = sandbox_document(report)
        answer = sandbox_dropped_files(document, normalised_by=("triage", "triage", "tasks"))
        paths = {row["name"]: row["path"] for row in answer["dropped"]}
        assert paths["files/0x1.dat"] == f"{TEMP}\\first.txt"
        attribute_the_launcher(report, FIRST)
        answer = sandbox_dropped_files(
            sandbox_document(report), normalised_by=("triage", "triage", "tasks")
        )
        assert f"{TEMP}\\__PSScriptPolicyTest_aaaa1111.bbb.ps1" in {
            row["path"] for row in answer["platform_files"]
        }

    def test_a_cape_row_s_path_stays_hidden(self) -> None:
        fixture = LIVE.parent / "cape2_synthetic.json"
        raw = json.loads(fixture.read_text(encoding="utf-8"))
        report = required_reader("cape2").read(raw, provider="cape2", task_id="1")
        answer = sandbox_dropped_files(sandbox_document(report), normalised_by=("cape2", "cape2"))
        (row,) = answer["dropped"]
        # CAPE's ``path`` is where the sandbox's own host stored the file.
        assert row["name"] == "second.exe" and row["path"] == ""


class TestAFileTheSampleWritesIsNeverTheMemberSCopy:
    """A row one of whose writers is the sample's process is the sample's, the member stated."""

    def test_the_sample_writing_at_the_launcher_member_s_place_is_the_sample_s(self) -> None:
        row = {"procid": 73, "path": f"{TEMP}\\launch.ps1", "name": "files/a.dat"}
        report = _first(row)
        attribute_the_launcher(report, FIRST)
        (written,) = [r for r in report.dropped_files if r.get("procid") == 73]
        assert LINEAGE_KEY not in written and LINEAGE_REASON_KEY not in written
        assert written[MEMBER_FACT_KEY]["fact"] == MEMBER_WRITTEN
        assert written[MEMBER_FACT_KEY]["member"] == "launch.ps1"
        dropped, platform = _listed(report)
        assert [r["name"] for r in dropped] == ["files/a.dat"]
        assert all(r["name"] != "files/a.dat" for r in platform)

    def test_the_sample_writing_at_the_sample_member_s_place_is_the_sample_s(self) -> None:
        # The record states no digest for the sample member; the row states one.
        row = {"procid": 73, "pid": 5212, "path": f"{TEMP}\\cmd.exe", "sha256": "e" * 64}
        report = _first(row)
        attribute_the_launcher(report, FIRST)
        (written,) = [r for r in report.dropped_files if r.get("procid") == 73]
        assert LINEAGE_KEY not in written
        assert written[MEMBER_FACT_KEY]["fact"] == MEMBER_WRITTEN
        assert written[MEMBER_FACT_KEY]["member"] == "cmd.exe"
        dropped, _platform = _listed(report)
        assert [r["sha256"] for r in dropped] == ["e" * 64]

    def test_the_sample_writing_another_digest_at_the_place_is_stated_changed(self) -> None:
        launcher_digest = FIRST["launcher_sha256"]
        row = {"procid": 73, "path": f"{TEMP}\\launch.ps1", "sha256": "f" * 64}
        report = _first(row)
        attribute_the_launcher(report, FIRST)
        (written,) = [r for r in report.dropped_files if r.get("procid") == 73]
        assert written[MEMBER_FACT_KEY]["fact"] == MEMBER_CHANGED
        assert launcher_digest != "f" * 64

    def test_a_row_naming_no_writer_at_the_place_stays_the_platform_s(self) -> None:
        row = {"path": f"{TEMP}\\launch.ps1", "sha256": FIRST["launcher_sha256"]}
        report = _first(row)
        attribute_the_launcher(report, FIRST)
        assert _reasons(report)[f"{TEMP}\\launch.ps1"] == DROPPED_LAUNCHER


HOST_OUTSIDE = {
    "procid": 90,
    "procid_parent": 95,
    "pid": 4000,
    "image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "cmd": f"powershell.exe -ExecutionPolicy bypass -File {TEMP}\\launch.ps1",
}


class TestTheLauncherIsAnAncestorOfTheSampleSProcess:
    """Where parents are stated, a script host above no process of the tree is not the launcher."""

    def _report(self, *, parents: bool = True) -> SandboxReport:
        one, two = _json("behavioral1.json"), _json("behavioral2.json")
        one["processes"].append(dict(HOST_OUTSIDE))
        one["dumped"].append({"procid": 90, "path": f"{TEMP}\\dropped.ps1", "name": "files/b.dat"})
        one["network"]["flows"].append(
            {"id": 50, "proto": "tcp", "dst": "203.0.113.9:443", "procid": 90}
        )
        if not parents:
            for task in (one, two):
                for proc in task["processes"]:
                    proc.pop("procid_parent", None)
        return _read("overview.json", {"behavioral1": one, "behavioral2": two})

    def test_the_live_launcher_is_the_parent_of_the_started_program(self) -> None:
        report = self._report()
        attribute_the_launcher(report, FIRST)
        lineage = {
            (p.extra[PROCESS_TASK_KEY], p.pid): p.extra.get(LINEAGE_KEY) for p in report.processes
        }
        assert lineage[("behavioral1", 71)] == "launcher"
        assert lineage[("behavioral1", 73)] == "sample"

    def test_a_host_the_sample_started_outside_its_tree_is_not_the_launcher_s(self) -> None:
        report = self._report()
        attribute_the_launcher(report, FIRST)
        (host,) = [p for p in report.processes if p.pid == 90]
        assert host.extra.get(LINEAGE_KEY) is None
        assert _reasons(report)[f"{TEMP}\\dropped.ps1"] is None
        dropped, _platform = _listed(report)
        assert "files/b.dat" in {r["name"] for r in dropped}
        (flow,) = [f for f in report.network.tcp if f["dst"] == "203.0.113.9"]
        assert LINEAGE_KEY not in flow and flow[SAMPLE_TREE_KEY] is False

    def test_where_no_parent_is_stated_the_host_is_the_launcher_s_as_before(self) -> None:
        report = self._report(parents=False)
        attribute_the_launcher(report, FIRST)
        (host,) = [p for p in report.processes if p.pid == 90]
        assert host.extra.get(LINEAGE_KEY) == "launcher"
        assert _reasons(report)[f"{TEMP}\\dropped.ps1"] == DROPPED_BY_LAUNCHER


# An address a run may publish, which only the host naming the launcher reached.
ADDRESS = "45.33.32.120"


def _one_task(task: dict[str, Any]) -> SandboxReport:
    report = _read("overview.json", {"behavioral1": task})
    attribute_the_launcher(report, FIRST)
    return report


def _lineages(report: SandboxReport) -> dict[int, Any]:
    return {p.pid: p.extra.get(LINEAGE_KEY) for p in report.processes}


class TestNoHostAboveTheSampleSProcess:
    """Parents stated and no host an ancestor of the tree: no host is the launcher's."""

    def _reversed(self) -> dict[str, Any]:
        # The started program's listed parent is a desktop process, not the host;
        # the host reaches an address of its own.
        task = _json("behavioral1.json")
        task["processes"].append(
            {"procid": 50, "procid_parent": 0, "pid": 500, "image": "C:\\Windows\\explorer.exe"}
        )
        for proc in task["processes"]:
            if proc["procid"] == 73:
                proc["procid_parent"] = 50
        task["network"]["flows"].append(
            {"id": 60, "proto": "tcp", "dst": "203.0.113.60:443", "procid": 71}
        )
        return task

    def test_the_attribution_is_not_established_with_the_reason(self) -> None:
        report = _one_task(self._reversed())
        mark = sandbox_document(report)["launcher_attribution"]
        assert mark.startswith("not established: ")
        assert "no host naming launch.ps1 is an ancestor" in mark and "behavioral1" in mark
        assert "parents are stated" in mark
        assert (
            sandbox_status(
                {**sandbox_document(report), LAUNCH_KEY: _launch_mark(FIRST)}
            ).statement.count("could not be established")
            == 1
        )

    def test_nothing_is_moved_off_the_sample(self) -> None:
        unread = _read("overview.json", {"behavioral1": self._reversed()})
        report = _one_task(self._reversed())
        assert not report.channels.get("launcher.signatures")
        assert [s.name for s in report.signatures] == [s.name for s in unread.signatures]
        dropped, platform = _listed(report)
        assert platform == [] and len(dropped) == len(unread.dropped_files)

    def test_the_host_s_rows_stay_in_the_sample_s_view_marked_disputed(self) -> None:
        report = _one_task(self._reversed())
        lineages = _lineages(report)
        assert lineages[71] == LINEAGE_LAUNCHER_UNSETTLED and lineages[73] == "sample"
        (flow,) = [f for f in report.network.tcp if f["dst"] == "203.0.113.60"]
        assert flow[LINEAGE_KEY] == LINEAGE_LAUNCHER_UNSETTLED and SAMPLE_TREE_KEY not in flow
        written = [r for r in report.dropped_files if r.get("procid") == 71]
        assert written and all(r[LINEAGE_KEY] == LINEAGE_LAUNCHER_UNSETTLED for r in written)
        dropped, _platform = _listed(report)
        assert {r[LINEAGE_KEY] for r in dropped} == {LINEAGE_LAUNCHER_UNSETTLED}
        # The process view states the host's lineage as not established.
        rows = sandbox_processes(sandbox_document(report))["processes"]
        (host,) = [row for row in rows if row["pid"] == 71]
        assert host[LINEAGE_KEY] == LINEAGE_LAUNCHER_UNSETTLED

    def test_the_host_s_address_names_the_host_whose_attribution_is_not_established(
        self,
    ) -> None:
        from malspark.reporting.renderers.stix_renderer import publishes
        from tests.unit.reporting.test_traffic_another_process_made_is_not_the_sample_s import (
            _answer,
            _report,
        )

        # The host's own flow, to an address a run may publish.
        task = self._reversed()
        (flow,) = [f for f in task["network"]["flows"] if f["id"] == 60]
        flow["dst"] = f"{ADDRESS}:443"
        report = _report(_one_task(task))
        answer = _answer(report, "ip", ADDRESS)
        assert answer.startswith(
            "no: the publish rule found a flow to it made by a script host naming the launcher, "
            "whose attribution is not established (powershell.exe (procid 71))"
        )
        # The decision is the one the address had without the host named: no
        # flow of the tree reached it, so it is published only where the judge
        # keeps it.
        (row,) = [ip for ip in report.network.ips if ip.address == ADDRESS]
        assert row.launcher_unsettled_processes == ["powershell.exe (procid 71)"]
        row.launcher_unsettled_processes = []
        unnamed = _answer(report, "ip", ADDRESS)
        assert unnamed.startswith("no: the publish rule found a flow to it made by")
        assert not publishes(answer) and not publishes(unnamed)

    def test_an_address_another_process_also_reached_is_not_put_on_the_host(self) -> None:
        from tests.unit.reporting.test_traffic_another_process_made_is_not_the_sample_s import (
            _answer,
            _report,
        )

        # The host's flow and a flow of a process of no stated lineage, to one address.
        task = self._reversed()
        (flow,) = [f for f in task["network"]["flows"] if f["id"] == 60]
        flow["dst"] = f"{ADDRESS}:443"
        task["network"]["flows"].append(
            {"id": 61, "proto": "tcp", "dst": f"{ADDRESS}:443", "procid": 52}
        )
        report = _report(_one_task(task))
        (row,) = [ip for ip in report.network.ips if ip.address == ADDRESS]
        assert row.launcher_unsettled_processes == []
        # What the rule read in each flow is said; the other flow keeps its number.
        assert _answer(report, "ip", ADDRESS) == (
            "no: the publish rule found flows to it made by a process the report does not list "
            "(procid 52) and by a script host naming the launcher, whose attribution is not "
            "established (powershell.exe procid 71), and no model kept it as an indicator"
        )

    def test_a_page_of_the_view_names_no_host(self) -> None:
        import json

        from malspark.providers.sandbox_tools import sandbox_network
        from malspark.reporting.ledger_projection import network_from_ledger
        from malspark.schemas.evidence import build_entry

        # Only the host's flow reaches the address, but a page of the view
        # cannot say no flow on another page is another process's.
        task = self._reversed()
        (flow,) = [f for f in task["network"]["flows"] if f["id"] == 60]
        flow["dst"] = f"{ADDRESS}:443"
        document = sandbox_document(_one_task(task))
        args = {"offset": 0, "limit": 500}
        # The answer says, as the tool's own page does, that more flows exist.
        answer = sandbox_network(document, **args)
        answer = {**answer, "tcp_total": len(answer["tcp"]) + 1, "tcp_next_offset": 500}
        entry = build_entry(
            entry_id="ev_0001",
            seq=1,
            agent="dynamic",
            tool="sandbox_network",
            args=args,
            server=None,
            output=json.dumps(answer),
        )
        network = network_from_ledger([entry])
        assert network is not None
        (row,) = [ip for ip in network.ips if ip.address == ADDRESS]
        assert row.launcher_unsettled_processes == []

    def test_read_again_the_report_is_the_same(self) -> None:
        report = _one_task(self._reversed())
        before = report.model_dump()
        attribute_the_launcher(report, FIRST)
        assert report.model_dump() == before

    def test_a_host_the_sample_started_beside_the_real_launcher_stays_outside_it(self) -> None:
        # The sample's tree starts under the live launcher (71); a second host
        # naming the launcher runs under a service outside the tree.
        task = _json("behavioral1.json")
        task["processes"] += [
            {"procid": 60, "procid_parent": 0, "pid": 600, "image": "C:\\w\\svchost.exe"},
            {"procid": 90, "procid_parent": 60, "pid": 900, "image": "C:\\w\\WmiPrvSE.exe"},
            {**HOST_OUTSIDE, "procid": 91, "procid_parent": 90},
        ]
        report = _one_task(task)
        lineages = _lineages(report)
        assert lineages[71] == "launcher" and lineages[73] == "sample"
        assert lineages[91] is None
        assert sandbox_document(report)["launcher_attribution"] == "established"


class TestTheCostIsLinear:
    def test_many_sample_folders_and_many_written_files(self) -> None:
        # The members' places are built once per report, not once per row.
        def make(n: int) -> SandboxReport:
            one = _json("behavioral1.json")
            one["processes"] += [
                {"procid": 1000 + i, "procid_parent": 71, "image": f"C:\\d{i}\\cmd.exe"}
                for i in range(n)
            ]
            one["dumped"] = [
                {"procid": 1000 + i, "path": f"C:\\x{i}\\f.bin", "sha256": "d" * 64}
                for i in range(n)
            ]
            return _read("overview.json", {"behavioral1": one})

        assert_scales(make, 400, lambda report: attribute_the_launcher(report, FIRST), factor=8)

    def test_a_long_parent_chain_above_many_sample_processes(self) -> None:
        # Each chain is walked up only to a process already reached.
        def make(n: int) -> SandboxReport:
            one = _json("behavioral1.json")
            one["processes"] = [
                {"procid": 1 + i, "procid_parent": i, "image": f"C:\\p{i}.exe"} for i in range(n)
            ] + [
                {"procid": 10**6 + i, "procid_parent": n, "image": "C:\\u\\cmd.exe"}
                for i in range(n)
            ]
            one["dumped"] = []
            return _read("overview.json", {"behavioral1": one})

        assert_scales(make, 1000, lambda report: attribute_the_launcher(report, FIRST), factor=8)


class TestAFileTheSampleWritesUnderAMemberSName:
    def test_a_row_stating_no_whole_path_is_the_sample_s_with_the_member_stated(self) -> None:
        report = _first({"procid": 73, "name": "launch.ps1"})
        attribute_the_launcher(report, FIRST)
        (written,) = [r for r in report.dropped_files if r.get("procid") == 73]
        assert LINEAGE_KEY not in written
        assert written[MEMBER_FACT_KEY]["fact"] == MEMBER_WRITTEN
