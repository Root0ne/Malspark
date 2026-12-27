"""A process whose image is a dropped file with the submitted digest runs the sample.

A service or a scheduled task that starts the copy is no process the sample
started, and the copy has a name of its own: the path the report lists the
submitted digest at says what it is. The whole path and the digest, never a
file name alone.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.providers.sandbox.readers import required_reader
from malspark.providers.sandbox_tools import sandbox_processes
from malspark.schemas.sandbox_document import sandbox_document
from malspark.schemas.sandbox_report import attribute_the_launcher, copies_of_the_submitted

SHA = "a" * 64
COPY = "C:\\Program Files (x86)\\Updates\\svchost.exe"
REAL = "C:\\Windows\\System32\\svchost.exe"
OTHER = "C:\\Program Files (x86)\\Browser\\browser.exe"
OWN = "C:\\Users\\Admin\\AppData\\Local\\Temp\\invoice.exe"
# (id, parent, image): the sample, the system's process, its copy, the copy's child, another.
ROWS = [
    (10, 5, OWN),
    (20, 4, REAL),
    (30, 20, COPY),
    (31, 30, "C:\\Windows\\cmd.exe"),
    (40, 4, OTHER),
]
PLACES = {10: True, 20: False, 30: True, 31: True, 40: False}


def _triage(dropped: dict[str, Any], own: str = OWN) -> Any:
    task = {
        "processes": [
            {"procid": i, "procid_parent": p, "image": own if i == 10 else image, "cmd": ""}
            for i, p, image in ROWS
        ],
        "dumped": [dropped],
    }
    return required_reader("triage").read(
        {"sample": {"id": "s", "target": "invoice.exe", "sha256": SHA}},
        provider="triage",
        task_reports={"behavioral1": task},
    )


def _cape(dropped: dict[str, Any]) -> dict[str, Any]:
    return {
        "target": {"file": {"name": "invoice.exe", "sha256": SHA}},
        "behavior": {
            "processes": [
                {
                    "process_id": i,
                    "parent_id": p,
                    "module_path": image,
                    "process_name": image.rsplit("\\", 1)[-1],
                }
                for i, p, image in ROWS
            ]
        },
        "dropped": [dropped],
    }


def _places(document: dict[str, Any], by: tuple[str, str, str]) -> dict[int, Any]:
    rows = sandbox_processes(document, normalised_by=by)["processes"]
    return {row["pid"]: row.get("sample_process_tree") for row in rows}


BY_TRIAGE, BY_CAPE = ("triage", "triage", "tasks"), ("cape2", "cape2", "")


def test_the_copy_and_what_it_started_are_the_sample_s() -> None:
    report = _triage({"path": COPY.lower(), "sha256": SHA.upper()})
    assert _places(sandbox_document(report), BY_TRIAGE) == PLACES
    cape = _cape({"name": ["svchost.exe"], "guest_paths": [COPY], "sha256": SHA})
    assert _places(cape, BY_CAPE) == PLACES


@pytest.mark.parametrize(
    "dropped",
    [
        {"path": COPY, "sha256": "b" * 64},
        {"path": COPY},
        {"path": "svchost.exe", "sha256": SHA},
        {"name": "svchost.exe", "sha256": SHA},
    ],
    ids=["another file", "no digest", "a bare name", "a name"],
)
def test_neither_a_name_nor_a_path_alone_says_so(dropped: dict[str, Any]) -> None:
    outside = {**PLACES, 30: False, 31: False}
    assert _places(sandbox_document(_triage(dropped)), BY_TRIAGE) == outside
    assert _places(_cape(dropped), BY_CAPE) == outside


def test_a_launched_run_reads_its_copy_too() -> None:
    launcher = {
        "sample_member": "sample.exe",
        "launcher_member": "launch.ps1",
        "script_host_images": ["powershell.exe"],
        "launcher_sha256": "c" * 64,
        "sample_sha256": SHA,
    }
    report = _triage({"path": COPY, "sha256": SHA}, own="C:\\Temp\\sample.exe")
    attribute_the_launcher(report, launcher)
    assert _places(sandbox_document(report), BY_TRIAGE) == PLACES


def test_no_digest_makes_no_copy() -> None:
    assert copies_of_the_submitted([{"path": COPY, "sha256": ""}], [""]) == frozenset()
