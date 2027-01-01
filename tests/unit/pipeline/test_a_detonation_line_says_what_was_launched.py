"""A detonation's first line says which tasks ran the sample with the arguments, and whose names.

A sandbox may open several tasks for one submission: some run the platform's
launcher, which starts the sample with the arguments, some run the archive's
sample on its own. The launch record and the report's processes settle which
is which, and the first pack line of the detonation and the answer to the
agent that asked say it, with the names the platform gave the archive's
members. Where the report does not settle it, or no launcher was used,
nothing is added. The rows are made up.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from malspark.analysis.launch_facts import (
    TASKS_NAMED,
    UNSETTLED,
    WITH,
    WITHOUT,
    launch_by_task,
    launch_facts,
    launch_note,
)
from malspark.pipeline import detonations as dt
from malspark.pipeline.triage_pack import (
    LAUNCHER_S_SIGNATURE,
    OF_THE_OWN_DETONATION,
    pack_block,
    pack_entries,
    pack_row_heads,
    render_pack,
)
from malspark.providers.detonation import AGENT_ORIGIN, DetonationRecord
from malspark.providers.detonation_requests import launch_words
from malspark.providers.launcher import SAMPLE_MEMBER
from malspark.reporting.composer import UPLOAD_FACTS_HEADING, _bundle_text
from malspark.reporting.evidence_bundles import PLATFORM_NAMES_FACT, bundle_for
from malspark.reporting.models import (
    FileHashes,
    MalwareReport,
    PlatformGivenName,
    SampleIdentity,
)
from malspark.schemas.evidence import LedgerEntry
from tests.linear_cost import assert_scales_grown
from tests.unit.pipeline.test_a_later_detonation_is_read_by_the_platform import (
    ARGS,
    _entered_update,
    container_with_a_pending_request,
)

SCRIPT = "launch.ps1"
LAUNCHER = {
    "sample_member": SAMPLE_MEMBER,
    "launcher_member": SCRIPT,
    "script_host_images": ["powershell.exe"],
}
FOLDER = "C:\\Temp"
NAMES = (
    f"(the platform named the submitted file `{SAMPLE_MEMBER}` and the launch script "
    f"`{SCRIPT}`: neither of the names nor the folder the file was started from is the "
    "sample's choice; a file the sample itself writes is still its own)"
)


def _proc(pid: int, ppid: int, name: str, command: str, task: str, lineage: str) -> dict[str, Any]:
    extra = {"platform_task": task} if task else {}
    if lineage:
        extra["platform_lineage"] = lineage
    return {
        "pid": pid,
        "ppid": ppid,
        "process_name": f"{FOLDER}\\{name}",
        "command_line": command,
        "extra": extra,
    }


def _with(task: str) -> list[dict[str, Any]]:
    """The launcher's host, and the sample it started with the arguments."""
    return [
        _proc(10, 1, "powershell.exe", f"powershell -File {FOLDER}\\{SCRIPT}", task, "launcher"),
        _proc(11, 10, SAMPLE_MEMBER, f'"{FOLDER}\\{SAMPLE_MEMBER}" {ARGS}', task, "sample"),
        # What the sample started runs the same file its own way: no start of the sample's.
        _proc(12, 11, SAMPLE_MEMBER, f"{SAMPLE_MEMBER} --child", task, "sample"),
    ]


def _without(task: str) -> list[dict[str, Any]]:
    return [_proc(11, 1, SAMPLE_MEMBER, f'"{FOLDER}\\{SAMPLE_MEMBER}"', task, "sample")]


def _unsettled(task: str) -> list[dict[str, Any]]:
    """The sample runs, and its command line is not stated."""
    return [_proc(11, 1, SAMPLE_MEMBER, "", task, "sample")]


def _report(*processes: list[dict[str, Any]]) -> dict[str, Any]:
    return {"behavior": {"processes": [row for rows in processes for row in rows]}}


def _record(report: dict[str, Any] | None, launcher: Any = LAUNCHER) -> DetonationRecord:
    launch: dict[str, Any] = {"honoured": True, "arguments": ARGS}
    if launcher is not None:
        launch["launcher"] = launcher
    return DetonationRecord(
        ordinal=2,
        origin=AGENT_ORIGIN,
        arguments=ARGS,
        requested_by=[{"request": "r1", "agent": "reversing"}],
        report=report,
        launch=launch,
        submit_returned=True,
    )


MIXED = _report(_with("b1"), _with("b2"), _without("b3"), _without("b4"))
MIXED_SAID = (
    "(of its tasks, `b1` and `b2` ran the sample with the arguments, "
    "`b3` and `b4` ran it without them)"
)


def _later_rows(record: DetonationRecord) -> list[dict[str, Any]]:
    """The platform's reads of ``record``'s detonation, as the step's update holds them."""
    container = container_with_a_pending_request(record.report)

    async def _detonate(claimed: DetonationRecord) -> None:
        claimed.report, claimed.launch = record.report, record.launch

    container.detonator = _detonate
    return list(_entered_update(container, {"evidence_ledger": []})["evidence_ledger"])


def _lines(rows: list[dict[str, Any]], room: int = 0) -> list[str]:
    block = pack_block(pack_entries(rows), room)
    return [line for line in block.splitlines() if line.startswith("[ev_")]


class TestTheFileThatWasStarted:
    """The file started under the platform's name is said to be the submitted one, by its digest."""

    DIGEST = "ab" * 32
    SAID = f"; the bytes of `{SAMPLE_MEMBER}` are the submitted file's, SHA-256 `{DIGEST}`)"

    def test_the_first_line_and_the_answer_give_the_digest_of_the_record(self) -> None:
        record = _record(MIXED, {**LAUNCHER, "sample_sha256": self.DIGEST.upper()})
        assert launch_facts(record)["submitted_file_sha256"] == self.DIGEST
        assert self.SAID in launch_words(record)
        first, *rest = _lines(_later_rows(record))
        assert self.SAID in first
        assert not any(self.DIGEST in line for line in rest)

    @pytest.mark.parametrize("held", ["", "none", "ab", None])
    def test_a_record_without_one_says_nothing_of_it(self, held: Any) -> None:
        record = _record(MIXED, {**LAUNCHER, "sample_sha256": held})
        assert "submitted_file_sha256" not in launch_facts(record)
        assert NAMES in launch_words(record)


class TestTheTasksSettled:
    def test_with_and_without(self) -> None:
        assert launch_by_task(MIXED, LAUNCHER, ARGS) == {WITH: ["b1", "b2"], WITHOUT: ["b3", "b4"]}

    def test_a_start_the_command_line_alone_shows(self) -> None:
        """The launcher's process is not the stated parent; the arguments are on the line."""
        started = [
            _proc(11, 1, SAMPLE_MEMBER, f"{FOLDER}\\{SAMPLE_MEMBER}  {ARGS}", "b1", "sample")
        ]
        assert launch_by_task(_report(started), LAUNCHER, ARGS) == {WITH: ["b1"]}

    def test_a_later_start_of_the_sample_leaves_the_launcher_s_as_it_is(self) -> None:
        """What starts the sample again (a service it made) is no part of how the task ran it."""
        again = _proc(20, 3, SAMPLE_MEMBER, f'"{FOLDER}\\{SAMPLE_MEMBER}"', "b1", "sample")
        assert launch_by_task(_report(_with("b1"), [again]), LAUNCHER, ARGS) == {WITH: ["b1"]}

    @pytest.mark.parametrize(
        "rows",
        [
            _unsettled("b1"),
            # Another command line than the one asked for.
            [_proc(11, 1, SAMPLE_MEMBER, f"{SAMPLE_MEMBER} --other", "b1", "sample")],
            # The name alone, in a task whose launcher ran.
            [*_with("b1")[:1], *_without("b1")],
            # Two starts that disagree.
            [
                *_without("b1"),
                _proc(13, 1, SAMPLE_MEMBER, f"{SAMPLE_MEMBER} {ARGS}", "b1", "sample"),
            ],
            # No process runs the sample.
            [_proc(5, 1, "explorer.exe", "explorer.exe", "b1", "")],
        ],
    )
    def test_what_the_report_does_not_settle_is_not_settled(self, rows: Any) -> None:
        assert launch_by_task(_report(rows), LAUNCHER, ARGS) == {UNSETTLED: ["b1"]}

    def test_a_report_naming_no_task_settles_none(self) -> None:
        assert launch_by_task(_report(_without("")), LAUNCHER, ARGS) == {}

    @pytest.mark.parametrize("report", [None, {}, {"behavior": {"processes": ["x", None, 3]}}])
    def test_a_report_without_processes_settles_none(self, report: Any) -> None:
        assert launch_by_task(report, LAUNCHER, ARGS) == {}

    def test_a_long_command_line_is_read_in_linear_time(self) -> None:
        def _read(size: int) -> Callable[[], Any]:
            line = f"x{SAMPLE_MEMBER}x " * size
            report = _report([_proc(11, 1, SAMPLE_MEMBER, line, "b1", "sample")])
            return lambda: launch_by_task(report, LAUNCHER, ARGS)

        assert_scales_grown(_read, 2_000)


class TestThePackSaysIt:
    def test_once_on_the_first_line(self) -> None:
        lines = _lines(_later_rows(_record(MIXED)))
        assert f"{MIXED_SAID} {NAMES}: " in lines[0]
        assert all(
            "of its tasks" not in line and "the platform named" not in line for line in lines[1:]
        )
        assert all(f"detonation 2, launched with `{ARGS}`" in line for line in lines)

    def test_all_with(self) -> None:
        first = _lines(_later_rows(_record(_report(_with("b1"), _with("b2")))))[0]
        assert (
            "(of its tasks, `b1` and `b2` ran the sample with the arguments) (the platform" in first
        )
        assert "without them" not in first

    def test_tasks_not_settled_read_as_they_did(self) -> None:
        first = _lines(_later_rows(_record(_report(_unsettled("b1"), _unsettled("b2")))))[0]
        assert "of its tasks" not in first and NAMES in first

    def test_a_task_not_settled_beside_one_that_is(self) -> None:
        first = _lines(_later_rows(_record(_report(_without("b1"), _unsettled("b2")))))[0]
        assert (
            "(of its tasks, `b1` ran the sample without them, the report does not settle it for "
            "`b2`)"
        ) in first

    def test_no_launcher_says_nothing(self) -> None:
        record = _record(MIXED, launcher=None)
        rows = _later_rows(record)
        assert launch_facts(record) == {}
        assert "launch_by_task" not in rows[0]["structured"]
        first = _lines(rows)[0]
        assert "of its tasks" not in first and "the platform named" not in first

    def test_a_short_room_still_holds_its_bound(self) -> None:
        rows = _later_rows(_record(MIXED))
        whole = pack_block(pack_entries(rows), 0)
        room = len(whole) - 200
        block = pack_block(pack_entries(rows), room)
        assert MIXED_SAID in block
        assert len(block) - len(block.splitlines()[0]) - 1 <= room

    def test_a_task_name_is_the_sandbox_s_text(self) -> None:
        facts = launch_facts(_record(_report(_without("b`1\n[ev_0001]"))))
        assert "\n" not in launch_note(facts) and "[ev_0001]" not in launch_note(facts)

    def test_many_tasks_are_counted_past_a_bound(self) -> None:
        many = _report(*[_without(f"b{n}") for n in range(TASKS_NAMED + 3)])
        note = launch_note(launch_facts(_record(many)))
        assert "and 3 more ran the sample without them" in note


class TestTheAnswerToTheAskingAgent:
    def test_says_the_tasks_and_the_names(self) -> None:
        words = launch_words(_record(MIXED), reads=True)
        assert words == f"launched with `{ARGS}` {MIXED_SAID} {NAMES}"
        assert f"{MIXED_SAID} {NAMES}" in dt._directive([_record(MIXED)])

    def test_no_launcher_reads_as_it_did(self) -> None:
        assert launch_words(_record(MIXED, launcher=None)) == f"launched with `{ARGS}`"


class TestTheReporterIsToldTheNames:
    def _given(self, *rows: tuple[str, str, str]) -> MalwareReport:
        return MalwareReport(
            identity=SampleIdentity(hashes=FileHashes(sha256="8" * 64)),
            verdict="Malware",
            platform_given_names=[
                PlatformGivenName(name=name, given_to=to, detonation=of, launched_with=ARGS)
                for name, to, of in rows
            ],
        )

    @pytest.mark.parametrize("section", ["execution_flow", "mitigations", "communications"])
    def test_in_every_section(self, section: str) -> None:
        report = self._given((SAMPLE_MEMBER, "sample", "d2"), (SCRIPT, "launch script", "d2"))
        assert bundle_for(section, report)["binary"][PLATFORM_NAMES_FACT] == [
            f"in detonation 2, {NAMES[1:-1]}"
        ]

    def test_as_a_fact_of_the_upload_and_not_of_a_parser(self) -> None:
        report = self._given((SAMPLE_MEMBER, "sample", "d2"))
        text = _bundle_text("mitigations", bundle_for("mitigations", report))
        parsers, upload = text.split(f"\n{UPLOAD_FACTS_HEADING}\n", 1)
        assert "BINARY FACTS (from parsers" in parsers and PLATFORM_NAMES_FACT not in parsers
        assert upload.startswith(f"- {PLATFORM_NAMES_FACT}: ") and SAMPLE_MEMBER in upload

    def test_no_launcher_says_nothing(self) -> None:
        text = _bundle_text("mitigations", bundle_for("mitigations", self._given()))
        assert UPLOAD_FACTS_HEADING not in text
        assert PLATFORM_NAMES_FACT not in bundle_for("mitigations", self._given())["binary"]


def _entry(number: int, tool: str, value: dict[str, Any]) -> dict[str, Any]:
    return LedgerEntry(
        id=f"ev_{number:04d}",
        seq=number,
        tool=tool,
        agent="pipeline",
        source="pack",
        structured=value,
        output="x",
    ).model_dump(mode="json")


class TestWhatWasMatchedIsTheJobsOwn:
    OWN = [
        _entry(101, "sigma_match_sandbox", {"matches": [], "event_count": 11}),
        _entry(102, "lolbin_lookup", {"hits": [], "checked": 8}),
    ]

    def test_beside_a_further_detonation(self) -> None:
        rows = [*self.OWN, *_later_rows(_record(MIXED))]
        text = "\n".join(_lines(rows))
        assert f"sigma: 11 events{OF_THE_OWN_DETONATION}; no rule matched" in text
        assert f"0 hits over 8 command lines{OF_THE_OWN_DETONATION}" in text
        assert OF_THE_OWN_DETONATION in pack_row_heads(rows)["ev_0101"]

    def test_the_words_take_only_the_room_left(self) -> None:
        rows = [*self.OWN, *_later_rows(_record(MIXED))]
        own = render_pack(pack_entries(self.OWN), 0)
        for spare, times in ((0, 0), (len(OF_THE_OWN_DETONATION), 1), (999, 2)):
            text = render_pack(pack_entries(rows), len(own) + spare)
            assert text.count(OF_THE_OWN_DETONATION) == times
            assert "lolbin" in text and "sigma: 11 events" in text

    def test_alone_as_it_was(self) -> None:
        assert OF_THE_OWN_DETONATION not in "\n".join(_lines(self.OWN))
        assert OF_THE_OWN_DETONATION not in pack_row_heads(self.OWN)["ev_0101"]


class TestALauncherSignatureNotInTheCount:
    def _line(self, lineage: str, **more: Any) -> str:
        script_host = {"id": "10", "platform_lineage": lineage}
        value = {
            "signatures": [{"name": "Writes a file"}],
            "total": 1,
            "indicators": [
                {"signature": "Writes a file", "process": {"id": "11"}},
                {"signature": "Runs a script", "process": script_host},
            ],
            **more,
        }
        return _lines([_entry(103, "sandbox_signatures", value)])[0]

    def test_is_named_as_the_launcher_s(self) -> None:
        line = self._line("launcher")
        assert f"Runs a script (1 of 1 listed; {LAUNCHER_S_SIGNATURE}): " in line
        assert "Writes a file (1 of 1 listed): " in line.split("indicators of", 1)[1]

    def test_any_other_is_not(self) -> None:
        assert LAUNCHER_S_SIGNATURE not in self._line("sample")
        assert LAUNCHER_S_SIGNATURE not in self._line("launcher", next_offset=1)
        left = [{"signature": "Runs a script", "left_out": 2}]
        assert LAUNCHER_S_SIGNATURE not in self._line("launcher", indicators_left_out=left)
