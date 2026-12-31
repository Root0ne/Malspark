"""An upload is said only where a declaration says the tool sends the sample out.

A tool of a server that does not say it stays local is read as one that sends
the sample (``core.derived_declarations.discloses``), and that caution holds
wherever a call is decided. The run's disclosure tells what happened, and a
call the platform only read so is not known to have sent anything: it is a row
of its own (``possible_uploads``), said as an upload that is not ruled out,
with how often the tool was given the sample's path. An upload row of a tool
is one a declaration states: the operator's, the platform's own or a trusted
server's. An entry stored before the origin was recorded is said as that.
"""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import MagicMock

import pytest

from malspark.analysis.disclosure import (
    LEFT_THE_MACHINE_RECORD,
    disclosure_lines,
    disclosure_record,
    job_sample_paths,
    left_the_machine,
    sample_own_paths,
)
from malspark.analysis.tool_effects import effects_lines

SAMPLE = "/work/job/harbor.bin"
CARVED = "/work/job/artefacts/part-1.bin"
LOCAL = {
    "llm.provider": "openai",
    "llm.openai.base_url": "http://127.0.0.1:8080/v1",
    "mcp.servers.tarn.transport": "stdio",
    "mcp.servers.tarn.url": "",
    "mcp.servers.fell.transport": "streamable-http",
    "mcp.servers.fell.url": "https://fell.example/mcp",
    "mcp.servers.hill.transport": "streamable-http",
    "mcp.servers.hill.url": "",
}
UNTOLD = (
    "the settings do not say where a local tool server sends what it is given, so where the "
    "calls' content went cannot be told"
)
READ = {"v": 1, "kind": "", "discloses_sample": True, "platform_read": ["discloses_sample"]}
DECLARED = {"v": 1, "kind": "", "discloses_sample": True, "platform_read": []}
UNRECORDED = {"v": 1, "kind": "", "discloses_sample": True}
READ_SUBMISSION = {
    "v": 1,
    "kind": "submission",
    "discloses_sample": True,
    "effects": {"executes": "sandbox", "network": True, "third_party": "bytes"},
    "platform_read": [
        "kind",
        "discloses_sample",
        "effects.executes",
        "effects.network",
        "effects.third_party",
    ],
}
EFFECTS_DECLARED = {
    "v": 1,
    "kind": "",
    "discloses_sample": True,
    "effects": {"third_party": "bytes", "network": True},
    "platform_read": ["discloses_sample"],
}


def _entry(facts: dict[str, Any], *, server: str = "tarn", tool: str = "inspect", **over: Any):
    return {
        "id": "ev_0001",
        "source": f"mcp:{server}",
        "server": server,
        "tool": tool,
        "ok": True,
        "args": {"path": SAMPLE},
        "facts": facts,
        **over,
    }


def _record(*entries: dict[str, Any], **over: Any) -> dict[str, Any]:
    over.setdefault("sample_paths", [SAMPLE])
    return disclosure_record(LOCAL, entries=entries, **over)


def _upload_lines(record: dict[str, Any]) -> list[str]:
    return [line for line in disclosure_lines(record) if line.startswith("Sample upload")]


def test_a_call_the_platform_only_read_as_sending_is_not_said_as_an_upload() -> None:
    record = _record(*(_entry(READ) for _ in range(5)))

    assert record["uploads"] == []
    (row,) = record["possible_uploads"]
    assert (row["source"], row["where"], row["calls"], row["given"], row["failed"]) == (
        "mcp:tarn",
        "unknown",
        5,
        5,
        0,
    )
    assert row["said_by"] == "read"
    assert _upload_lines(record) == [
        "Sample upload not ruled out: tool server `tarn` (stdio, run on this machine) was given "
        f"the sample's path 5 times; {UNTOLD}. No declaration says whether the tools behind "
        "these calls send the sample on, so an upload cannot be ruled out."
    ]
    assert not any("declared to send it out" in line for line in disclosure_lines(record))


def test_what_is_open_still_keeps_nothing_from_being_said() -> None:
    record = _record(_entry(READ))

    assert record["nothing_left"] is False
    assert not any("Nothing left" in line for line in disclosure_lines(record))


@pytest.mark.parametrize("facts", [DECLARED, EFFECTS_DECLARED])
def test_a_declaration_that_says_it_is_an_upload(facts: dict[str, Any]) -> None:
    record = _record(_entry(facts))

    assert record["possible_uploads"] == []
    (row,) = record["uploads"]
    assert (row["by"], row["source"], row["calls"]) == ("tool", "mcp:tarn", 1)
    assert _upload_lines(record) == [
        "Sample upload: tool server `tarn` (stdio, run on this machine) was handed the sample "
        "once by a tool declared to send it out of the deployment; the settings do not say where "
        "a local tool server sends what it is given, so where it went cannot be told."
    ]


def test_an_entry_stored_before_the_origin_was_recorded_is_not_said_as_declared() -> None:
    record = _record(_entry(UNRECORDED), _entry(UNRECORDED))

    assert record["uploads"] == []
    (row,) = record["possible_uploads"]
    assert row["said_by"] == "unrecorded"
    assert _upload_lines(record) == [
        "Sample upload not ruled out: tool server `tarn` (stdio, run on this machine) was given "
        f"the sample's path 2 times; {UNTOLD}. The record marks the tools behind these calls as "
        "sending the sample out and does not say whether a declaration did, so an upload cannot "
        "be ruled out."
    ]


def test_a_tool_read_as_submitting_does_not_look_harmless() -> None:
    record = _record(_entry(READ_SUBMISSION, server="fell", tool="push"))

    assert record["uploads"] == []
    assert _upload_lines(record) == [
        "Sample upload not ruled out: tool server `fell` (streamable-http) at `fell.example` "
        "(outside this machine) was given the sample's path once. What these calls held was "
        "addressed to that host. The tools behind these calls are read as submitting what they "
        "are given and no declaration confirms it, so an upload cannot be ruled out."
    ]


@pytest.mark.parametrize("server", ["tarn", "fell", "hill"])
def test_a_submission_given_the_sample_s_path_says_one_thing_of_it(server: str) -> None:
    """Said to have been given the sample's path, and nowhere that it is not known what it was."""
    record = _record(_entry(READ_SUBMISSION, server=server, tool="push"))
    (line,) = _upload_lines(record)

    for said in (line, left_the_machine(record)):
        assert "was given the sample's path once" in said
        assert "no declaration confirms it" in said
        assert "whether it was the sample" not in said
        assert "whether the sample's content was in it" not in said


@pytest.mark.parametrize("facts", [READ, READ_SUBMISSION, UNRECORDED])
@pytest.mark.parametrize(
    ("oks", "failure"),
    [
        (
            (False, False),
            "; 2 of the attempts failed or did not finish, so whether they arrived cannot be told",
        ),
        (
            (False, True),
            "; 1 of the attempts failed or did not finish, so whether it arrived cannot be told",
        ),
        ((True, True), ""),
    ],
)
def test_no_sentence_says_a_call_that_failed_went_to_the_host(
    facts: dict[str, Any], oks: tuple[bool, ...], failure: str
) -> None:
    record = _record(*(_entry(facts, server="fell", tool="push", ok=ok) for ok in oks))
    (line,) = _upload_lines(record)
    short = left_the_machine(record)

    assert f"was given the sample's path 2 times{failure}. " in line
    assert "What these calls held was addressed to that host" in line
    assert f"was given the sample's path 2 times{failure}; what it was given was addressed" in short
    assert "went to" not in line + short


def test_a_receiver_the_record_does_not_place_is_said_as_such() -> None:
    record = _record(_entry(READ, server="hill", tool="push"))

    assert _upload_lines(record) == [
        "Sample upload not ruled out: tool server `hill` (streamable-http) was given the "
        "sample's path once; the address recorded for it names no host, so where the calls' "
        "content went cannot be told. No declaration says whether the tools behind these calls "
        "send the sample on, so an upload cannot be ruled out."
    ]
    assert (
        "Sample upload not ruled out: tool server `hill` was given the sample's path once, "
        "destination not recorded; no declaration says whether it sends the sample on."
    ) in left_the_machine(record)


def test_one_server_s_declared_and_read_tools_are_two_rows() -> None:
    record = _record(_entry(DECLARED, tool="push"), _entry(READ), _entry(READ))

    assert [row["calls"] for row in record["uploads"]] == [1]
    assert [row["calls"] for row in record["possible_uploads"]] == [2]


def test_only_the_calls_given_the_sample_are_counted_as_given() -> None:
    other = _entry(READ, args={"path": "/srv/other.txt"})
    failed = _entry(READ, ok=False)
    record = _record(_entry(READ), _entry(READ), other, failed)

    (row,) = record["possible_uploads"]
    assert (row["calls"], row["given"], row["failed"]) == (4, 3, 1)
    (line,) = _upload_lines(record)
    assert (
        "was called 4 times, 3 times with the sample's path; 1 of the attempts failed or did not "
        f"finish, so whether it arrived cannot be told; {UNTOLD}. No declaration"
    ) in line

    (line,) = _upload_lines(_record(other))
    assert f"(stdio, run on this machine) was called once; {UNTOLD}. No declaration" in line


def test_a_file_carved_out_of_the_sample_is_not_counted_as_the_sample_s_path() -> None:
    container = MagicMock(
        sample_path=SAMPLE,
        server_sample_paths={"tarn": "/mnt/harbor.bin"},
        static_sample_paths={},
        artefact_paths=[CARVED],
    )
    own = sample_own_paths(container)
    assert own == [SAMPLE, "/mnt/harbor.bin"]
    assert job_sample_paths(container) == [*own, CARVED]

    record = _record(
        _entry(READ),
        _entry(READ, args={"path": CARVED}),
        sample_paths=job_sample_paths(container),
        own_paths=own,
    )
    (row,) = record["possible_uploads"]
    assert (row["calls"], row["given"]) == (2, 1)


def test_an_answer_without_a_run_is_counted_beside_the_calls() -> None:
    again = _entry(READ, ran=False, repeated_of="ev_0001")
    record = _record(_entry(READ), again)

    (row,) = record["possible_uploads"]
    assert (row["calls"], row["served"], row["given"]) == (1, 1, 1)
    (line,) = _upload_lines(record)
    assert "was given the sample's path once (+1 answered without a run); the settings" in line


def test_the_report_s_short_form_says_the_same() -> None:
    said = left_the_machine(
        _record(
            _entry(READ),
            _entry(READ, ok=False),
            _entry(READ, server="fell"),
            _entry(READ_SUBMISSION, server="fell", tool="push"),
        )
    )

    lead = "Sample upload not ruled out: tool server"
    fell = "`fell` at `fell.example` (outside this machine) was given the sample's path once"
    assert said == (
        f"{lead} {fell}; what it was given was addressed to that host, and no declaration says "
        "whether the sample's content was in it. "
        f"{lead} {fell}; what it was given was addressed to that host; it is read as submitting "
        "what it is given, and no declaration confirms it. "
        f"{lead} `tarn` was given the sample's path 2 times, destination not recorded; 1 of the "
        "attempts failed or did not finish, so whether it arrived cannot be told; no declaration "
        "says whether it sends the sample on. " + LEFT_THE_MACHINE_RECORD
    )
    old = left_the_machine(_record(_entry(UNRECORDED)))
    assert (
        f"{lead} `tarn` was given the sample's path once, destination not recorded; it is marked "
        "as sending the sample out, and the record does not say whether a declaration says so."
    ) in old


def test_the_effects_part_points_to_the_row_the_call_stands_in() -> None:
    record = _record(
        _entry(DECLARED, server="fell", tool="push"),
        _entry(READ),
        _entry(READ_SUBMISSION, server="fell", tool="hand"),
    )
    lines = effects_lines(record["effects"])

    assert (
        "Taken as sending the sample's file out of the deployment: `push` on tool server `fell`; "
        "the upload rows of the disclosure above say what is known of where each call sent it."
    ) in lines
    assert (
        "Taken as sending the sample's file out of the deployment: `hand` on tool server `fell`; "
        "`inspect` on tool server `tarn`; the disclosure above lists these calls as an upload "
        "that is not ruled out."
    ) in lines


def test_a_record_stored_before_renders_as_it_did() -> None:
    """A record of version 5 kept every tool row in ``uploads`` and no origin of it."""
    stored = json.loads(json.dumps(_record(_entry(DECLARED))))
    stored["v"] = 5
    del stored["possible_uploads"]
    for row in stored["effects"]["tools"]:
        row.pop("sends_from", None)

    assert _upload_lines(stored) == _upload_lines(_record(_entry(DECLARED)))
    assert "was handed the sample once" in left_the_machine(stored)
    assert any(
        line.endswith(
            "the upload rows of the disclosure above say what is known of where each call sent it."
        )
        for line in effects_lines(stored["effects"])
    )
