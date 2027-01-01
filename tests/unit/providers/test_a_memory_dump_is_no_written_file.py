"""A sandbox's list of what it dumped holds files and memory regions, of any process of the guest.

A row is a written file only where the sandbox lists a file. A dumped memory region is a
memory dump: the reader of the report's format says which rows are regions
(``Reading.dropped_region_marks``), and a row of a format that says nothing is one where it
plainly is (neither path nor digest, and a memory address or a region's size). Each row says whether
its process is in the sample's process tree, where the report settles it. A signature the
sandbox scored nowhere has no severity.

The report is made up: the sample, its child and the desktop's process, each with a file and
a dumped region. No process carries the sandbox's own mark.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.pipeline.triage_pack import _sandbox_dropped
from malspark.providers.sandbox.readers import required_reader
from malspark.providers.sandbox_tools import (
    sandbox_dropped_files,
    sandbox_processes,
    sandbox_signatures,
    sandbox_tools,
)
from malspark.reporting.builder import build_consolidated_iocs
from malspark.reporting.ledger_projection import dynamic_from_ledger
from malspark.reporting.ledger_report import build_sections
from malspark.schemas.evidence import EvidenceCounter
from malspark.schemas.sandbox_document import sandbox_document
from malspark.schemas.sandbox_report import (
    MEMORY_DUMP,
    attribute_the_launcher,
    is_memory_region,
    written_during_the_run,
)
from tests.unit._ledger_helpers import entry
from tests.unit.pipeline.test_a_launcher_run_is_read_as_the_launcher_s import (
    LAUNCHER,
    _overview,
    _task,
)

TASKS = ("triage", "triage", "tasks")
CHILD_FILE = "C:\\Users\\u\\AppData\\Local\\Temp\\child.dat"
SHELL_FILE = "C:\\Users\\u\\AppData\\Local\\shell.cache"


def _process(procid: int, parent: int, image: str) -> dict[str, Any]:
    return {
        "procid": procid,
        "procid_parent": parent,
        "pid": procid * 10,
        "image": image,
        "cmd": image,
        "started": procid,
    }


def _file(procid: int, path: str, digit: str) -> dict[str, Any]:
    return {
        "procid": procid,
        "pid": procid * 10,
        "path": path,
        "name": f"files/{procid}.dat",
        "kind": "martian",
        "origin": "ransom",
        "sha256": digit * 64,
        "size": 60,
    }


def _region(procid: int) -> dict[str, Any]:
    return {
        "procid": procid,
        "pid": procid * 10,
        "name": f"memory/{procid * 10}-1-memory.dmp",
        "kind": "region",
        "origin": "exception",
        "addr": 4096 * procid,
        "length": 8192,
    }


ROWS = [_file(91, CHILD_FILE, "a"), _file(70, SHELL_FILE, "b"), _region(91), _region(70)]


def _document(
    processes: list[dict[str, Any]] | None = None, rows: list[dict[str, Any]] | None = None
) -> dict[str, Any]:
    if processes is None:
        processes = [
            _process(90, 70, "C:\\Users\\u\\sample.exe"),
            _process(91, 90, "C:\\Users\\u\\child.exe"),
            _process(70, 1, "C:\\Windows\\explorer.exe"),
        ]
    report = required_reader("triage").read(
        {
            "sample": {"id": "s1", "target": "sample.exe", "sha256": "c" * 64},
            "tasks": {"behavioral1": {"kind": "behavioral"}},
            "signatures": [
                {"name": "scored", "score": 7},
                {"name": "unscored"},
                {"name": "zero", "score": 0},
            ],
        },
        provider="triage",
        task_id="s1",
        task_reports={
            "behavioral1": {"processes": processes, "dumped": ROWS if rows is None else rows}
        },
    )
    return sandbox_document(report)


def _answer(document: dict[str, Any] | None = None, **page: Any) -> dict[str, Any]:
    return sandbox_dropped_files(document or _document(), normalised_by=TASKS, **page)


def _stored(answer: dict[str, Any]) -> dict[str, Any]:
    """``answer`` as an entry written before a row stated its operation and its side holds it."""
    new = ("operation", "sample_process_tree")
    return {
        "dropped": [{k: v for k, v in row.items() if k not in new} for row in answer["dropped"]],
        "total": answer["total"],
    }


def _ledger(answer: dict[str, Any]) -> list[Any]:
    return [entry("sandbox_dropped_files", answer, EvidenceCounter())]


class TestTheViewSaysWhatEachRowIs:
    def test_a_region_states_that_it_is_a_memory_dump_and_a_file_states_nothing_new(self) -> None:
        rows = _answer()["dropped"]

        assert [row.get("operation") for row in rows] == [None, None, MEMORY_DUMP, MEMORY_DUMP]
        assert len(rows) == len(ROWS)

    def test_the_answer_counts_the_regions_of_the_whole_list(self) -> None:
        answer = _answer(limit=1)

        assert (answer["total"], answer["memory_regions"]) == (4, 2)

    def test_an_answer_of_files_alone_says_that_it_holds_no_region(self) -> None:
        assert _answer(_document(rows=ROWS[:2]))["memory_regions"] == 0

    def test_a_region_keeps_its_name_size_and_process(self) -> None:
        region = _answer()["dropped"][2]

        assert region["name"] == ROWS[2]["name"]
        assert (region["size"], region["pids"], region["task"]) == (8192, ["91"], "behavioral1")


class TestTheRowsOfASandboxNobodyDeclared:
    @pytest.mark.parametrize(
        "row",
        [
            {"name": "dump-1", "addr": 4096},
            {"name": "dump-1", "address": "0x1000", "size": 10},
            {"name": "dump-1", "region_size": 8192},
            {"name": "dump-1", "kind": "region"},
        ],
    )
    def test_a_row_that_plainly_is_a_region_is_one(self, row: dict[str, Any]) -> None:
        (answer,) = sandbox_dropped_files({"dropped_files": [row]})["dropped"]

        assert answer["operation"] == MEMORY_DUMP

    @pytest.mark.parametrize(
        "row",
        [
            {"name": "a.dat"},
            {"name": "a.dat", "size": 10},
            {"name": "a.dat", "length": 10},
            {"name": "a.dat", "path": "C:\\a.dat", "length": 10},
            {"name": "C:\\a.dat", "length": 10},
            {"name": "a.dat", "md5": "d" * 32, "addr": 4096},
        ],
    )
    def test_a_row_that_says_nothing_of_memory_is_read_as_before(self, row: dict[str, Any]) -> None:
        (answer,) = sandbox_dropped_files({"dropped_files": [row]})["dropped"]

        assert "operation" not in answer

    @pytest.mark.parametrize("fact", [{"md5": "d" * 32}, {"path": "C:\\a.dat"}])
    def test_every_reader_of_the_answer_reads_a_row_as_the_view_did(
        self, fact: dict[str, Any]
    ) -> None:
        answer = sandbox_dropped_files({"dropped_files": [{"kind": "region", **fact}]})
        dynamic = dynamic_from_ledger(_ledger(answer))
        sections = {s.key for s in build_sections(_ledger(answer))}

        assert "operation" not in answer["dropped"][0]
        assert _sandbox_dropped(answer) == "1 files; all with no process read"
        assert dynamic is not None
        assert [op["operation"] for op in dynamic.file_operations] == ["write"]
        assert "sandbox_memory_regions" not in sections

    def test_what_the_reader_declares_decides(self) -> None:
        reading = required_reader("triage").reading("tasks")

        assert is_memory_region({"kind": "region", "path": "C:\\a.dat"}, reading)
        assert not is_memory_region({"kind": "region", "path": "C:\\a.dat"}, None)


class TestEachRowSaysWhoseItIs:
    def test_the_child_s_rows_are_the_sample_s_and_the_desktop_s_are_not(self) -> None:
        sides = [row.get("sample_process_tree") for row in _answer()["dropped"]]

        assert sides == [True, False, True, False]

    def test_a_page_says_the_same_as_the_whole(self) -> None:
        (row,) = _answer(offset=1, limit=1)["dropped"]

        assert row["sample_process_tree"] is False

    def test_a_process_the_report_does_not_list_is_not_placed(self) -> None:
        (row,) = _answer(_document(rows=[_file(5, SHELL_FILE, "b")]))["dropped"]

        assert "sample_process_tree" not in row

    def test_a_listing_that_names_no_process_of_the_sample_places_none(self) -> None:
        shell = [_process(70, 1, "C:\\Windows\\explorer.exe")]
        rows = _answer(_document(processes=shell))["dropped"]

        assert not any("sample_process_tree" in row for row in rows)

    def test_a_writer_named_by_the_guest_s_pid_alone_is_placed(self) -> None:
        row = {k: v for k, v in _file(70, SHELL_FILE, "b").items() if k != "procid"}
        (answer,) = _answer(_document(rows=[row]))["dropped"]

        assert answer["pids"] == ["700"]
        assert answer["sample_process_tree"] is False

    def test_a_launcher_s_run_says_it_as_its_process_rows_do(self) -> None:
        # The submitted name is the archive's: no process runs it, and only the
        # launch record says which are the sample's.
        task = {**_task(), "dumped": [_file(3, CHILD_FILE, "a")]}
        report = required_reader("triage").read(
            _overview(), provider="triage", task_id="s1", task_reports={"behavioral1": task}
        )
        attribute_the_launcher(report, LAUNCHER)
        document = sandbox_document(report)
        (row,) = _answer(document)["dropped"]
        listed = sandbox_processes(document, normalised_by=TASKS)["processes"]

        assert row["sample_process_tree"] is True
        assert {str(p["pid"]): p.get("sample_process_tree") for p in listed}["3"] is True


class TestTheReport:
    @pytest.mark.parametrize("held", [lambda a: a, _stored], ids=["written now", "stored"])
    def test_only_a_file_is_a_write(self, held: Any) -> None:
        dynamic = dynamic_from_ledger(_ledger(held(_answer())))

        assert dynamic is not None
        assert [op["operation"] for op in dynamic.file_operations] == [
            "write",
            "write",
            MEMORY_DUMP,
            MEMORY_DUMP,
        ]

    @pytest.mark.parametrize("held", [lambda a: a, _stored], ids=["written now", "stored"])
    def test_the_regions_stand_in_a_table_of_their_own(self, held: Any) -> None:
        sections = {s.key: s for s in build_sections(_ledger(held(_answer())))}

        files, regions = sections["sandbox_dropped_files"], sections["sandbox_memory_regions"]
        assert [row[1] for row in files.rows] == [CHILD_FILE, SHELL_FILE]
        assert [row[0] for row in regions.rows] == [ROWS[2]["name"], ROWS[3]["name"]]
        assert regions.columns == ["Name", "Size", "Dumped from process"]
        assert files.evidence_ids == regions.evidence_ids

    def test_each_table_names_the_process_and_its_side(self) -> None:
        sections = {s.key: s for s in build_sections(_ledger(_answer()))}
        said = ["91 (in the sample's process tree)", "70 (outside the sample's process tree)"]

        assert sections["sandbox_dropped_files"].columns[-1] == "Process"
        assert [row[-1] for row in sections["sandbox_dropped_files"].rows] == said
        assert [row[-1] for row in sections["sandbox_memory_regions"].rows] == said

    def test_a_table_whose_rows_state_no_side_is_as_it_was(self) -> None:
        answer = sandbox_dropped_files({"dropped_files": [{"name": "a.dat", "pid": 5}]})
        sections = {s.key: s for s in build_sections(_ledger(answer))}
        table = sections["sandbox_dropped_files"]

        assert (table.title, table.columns) == (
            "Files written",
            ["Name", "Path", "Size", "SHA-256"],
        )
        assert "sandbox_memory_regions" not in sections

    def test_a_path_another_process_wrote_is_not_called_the_sample_s(self) -> None:
        from malspark.reporting.models import FileHashes, MalwareReport, SampleIdentity

        report = MalwareReport(
            identity=SampleIdentity(
                file_name="sample.exe",
                file_size_bytes=1,
                file_type="pe",
                hashes=FileHashes(sha256="c" * 64),
            ),
            dynamic=dynamic_from_ledger(_ledger(_answer())),
        )
        said = {row.value: row.context for row in build_consolidated_iocs(report)}

        assert said[CHILD_FILE] == "written by the sample"
        assert said[SHELL_FILE] == "written by a process outside the sample's process tree"


class TestThePackLineAndTheRunsWrites:
    @pytest.mark.parametrize("held", [lambda a: a, _stored], ids=["written now", "stored"])
    def test_the_line_counts_files_and_regions_apart(self, held: Any) -> None:
        line = _sandbox_dropped(held(_answer()))
        assert line.split("; ")[0] == "2 files and 2 memory regions"

    def test_a_line_of_files_alone_is_as_it_was(self) -> None:
        assert _sandbox_dropped(_answer(_document(rows=ROWS[:2]))) == (
            "2 files; 1 of processes in the sample's tree, 1 of others"
        )

    def test_a_region_is_no_path_written_during_the_run(self) -> None:
        reading = required_reader("triage").reading("tasks")
        written = written_during_the_run(_document(), reading) or []

        assert CHILD_FILE in written
        assert not any("memory/" in path for path in written)


class TestASignatureWithoutAScore:
    def test_it_has_no_severity(self) -> None:
        rows = sandbox_signatures(_document(), normalised_by=TASKS)["signatures"]

        assert {row["name"]: row["severity"] for row in rows} == {
            "scored": 7,
            "unscored": None,
            "zero": None,
        }


class TestTheWordsOfTheTools:
    @staticmethod
    def _described(name: str) -> str:
        class _Container:
            sandbox_report = _document()
            sandbox_normalised = TASKS

        held = next(t for t in sandbox_tools(_Container()) if t.name == name)
        return " ".join(held.description.split())

    def test_the_list_is_called_what_it_is(self) -> None:
        said = self._described("sandbox_dropped_files")

        assert "files the sample wrote" not in said
        assert "files and memory regions the sandbox dumped" in said
        assert "a label alone shows nothing" in said

    @pytest.mark.parametrize("name", ["sandbox_registry_ops", "sandbox_mutexes"])
    def test_a_view_of_every_process_s_calls_names_no_one_of_them(self, name: str) -> None:
        assert "the sample" not in self._described(name).split("``offset``")[0]
