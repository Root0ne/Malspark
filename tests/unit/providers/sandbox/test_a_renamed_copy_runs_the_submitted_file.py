"""A process whose image is a dropped file with the submitted digest runs the sample.

A service or a scheduled task that starts the copy is no process the sample
started, and the copy has a name of its own: the path the report lists the
submitted digest at says what it is. The whole path and the digest, never a
file name alone. Where such copies alone are known, the sample's own process is
among the others under a name nothing tells: of those nothing is stated.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.extractors.foreign_techniques import SampleProcesses, _Actor
from malspark.providers.sandbox.readers import required_reader
from malspark.providers.sandbox_tools import sandbox_network, sandbox_processes, sandbox_signatures
from malspark.reporting.ledger_projection import dynamic_from_ledger, network_from_ledger
from malspark.reporting.renderers.stix_renderer import _lineage_marks
from malspark.schemas.evidence import build_entry
from malspark.schemas.sandbox_document import LAUNCHER_ATTRIBUTION_KEY, sandbox_document
from malspark.schemas.sandbox_report import (
    ATTRIBUTION_ESTABLISHED,
    attribute_the_launcher,
    copies_of_the_submitted,
)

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
# The sample's process (10) under a name nothing tells, its child, and the copy a service starts.
UNNAMED = "C:\\Users\\Admin\\AppData\\Local\\Temp\\host.tmp"
UPDATE = "C:\\ProgramData\\Updates\\upd.exe"
UNNAMED_ROWS = [
    (10, 5, UNNAMED),
    (11, 10, "C:\\Windows\\cmd.exe"),
    (20, 4, REAL),
    (30, 20, UPDATE),
    (31, 30, "C:\\Windows\\cmd.exe"),
]
COPIES_ALONE = {10: None, 11: None, 20: None, 30: True, 31: True}
# The sample's own address, and one the copy reached.
OWN_ADDRESS, COPY_ADDRESS = "203.0.113.9", "203.0.113.30"
LAUNCHER = {
    "sample_member": "sample.exe",
    "launcher_member": "launch.ps1",
    "script_host_images": ["powershell.exe"],
    "launcher_sha256": "c" * 64,
    "sample_sha256": SHA,
}


def _triage(dropped: dict[str, Any], own: str = OWN, rows: Any = ROWS, **task: Any) -> Any:
    task = {
        "processes": [
            {
                "procid": i,
                "procid_parent": p,
                "image": own if image == OWN else image,
                "cmd": "powershell -File launch.ps1" if "powershell" in image else "",
            }
            for i, p, image in rows
        ],
        "dumped": [dropped],
        **task,
    }
    return required_reader("triage").read(
        {"sample": {"id": "s", "target": "invoice.exe", "sha256": SHA}},
        provider="triage",
        task_reports={"behavioral1": task},
    )


def _cape(dropped: dict[str, Any], rows: Any = ROWS) -> dict[str, Any]:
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
                for i, p, image in rows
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
    report = _triage({"path": COPY, "sha256": SHA}, own="C:\\Temp\\sample.exe")
    attribute_the_launcher(report, LAUNCHER)
    assert _places(sandbox_document(report), BY_TRIAGE) == PLACES


class TestTheCopyAloneIsKnown:
    """The copy and what it started are the sample's; of the others nothing is stated."""

    DROPPED = {"path": UPDATE, "guest_paths": [UPDATE], "name": ["upd.exe"], "sha256": SHA}
    FLOWS = {
        "flows": [
            {"id": 1, "proto": "tcp", "dst": f"{OWN_ADDRESS}:443", "procid": 10},
            {"id": 2, "proto": "tcp", "dst": f"{COPY_ADDRESS}:443", "procid": 30},
        ]
    }

    def test_in_the_process_view_of_each_form(self) -> None:
        report = _triage(self.DROPPED, rows=UNNAMED_ROWS)
        assert _places(sandbox_document(report), BY_TRIAGE) == COPIES_ALONE
        assert _places(_cape(self.DROPPED, rows=UNNAMED_ROWS), BY_CAPE) == COPIES_ALONE

    def test_in_a_launched_run_beside_the_launcher_s_own_host(self) -> None:
        host = (9, 4, "C:\\Windows\\powershell.exe")
        report = _triage(self.DROPPED, rows=[host, *UNNAMED_ROWS], network=self.FLOWS)
        attribute_the_launcher(report, LAUNCHER)
        assert _places(sandbox_document(report), BY_TRIAGE) == {9: False, **COPIES_ALONE}
        assert [row.get("sample_process_tree") for row in report.network.tcp] == [None, True]
        # The member's own process is not told, so neither is who is the launcher's.
        assert report.extras[LAUNCHER_ATTRIBUTION_KEY] != ATTRIBUTION_ESTABLISHED

    def test_the_parent_of_a_copy_says_nothing_of_who_started_the_sample(self) -> None:
        # The member's own parent is not listed; the service that starts its copy is.
        rows = [(9, 4, "C:\\Windows\\powershell.exe"), (10, 77, OWN), *UNNAMED_ROWS[2:]]
        report = _triage(self.DROPPED, own="C:\\Temp\\sample.exe", rows=rows)
        attribute_the_launcher(report, LAUNCHER)
        assert report.extras[LAUNCHER_ATTRIBUTION_KEY] == ATTRIBUTION_ESTABLISHED
        assert [proc.extra.get("platform_lineage") for proc in report.processes] == [
            "launcher",
            "sample",
            None,
            "sample",
            "sample",
        ]

    def test_nothing_that_reads_the_rows_says_the_sample_s_own_is_another_s(self) -> None:
        signature = {"name": "asks", "indicators": [{"procid": 10, "ioc": "x"}]}
        report = _triage(
            self.DROPPED, rows=UNNAMED_ROWS, network=self.FLOWS, signatures=[signature]
        )
        document = sandbox_document(report)
        views = {
            "sandbox_processes": sandbox_processes(document, normalised_by=BY_TRIAGE),
            "sandbox_network": sandbox_network(document, normalised_by=BY_TRIAGE),
            "sandbox_signatures": sandbox_signatures(document, normalised_by=BY_TRIAGE),
        }
        ledger = [
            build_entry(
                entry_id=f"ev_000{seq}",
                seq=seq,
                agent="dynamic",
                tool=tool,
                args={},
                server=None,
                output=json.dumps(answer),
            )
            for seq, (tool, answer) in enumerate(views.items(), 1)
        ]
        assert "sample_process_tree" not in json.dumps(views["sandbox_signatures"])

        network = network_from_ledger(ledger)
        assert network is not None
        assert {
            ip.address: (ip.sample_process_tree, ip.outside_processes) for ip in network.ips
        } == {
            OWN_ADDRESS: (None, []),
            COPY_ADDRESS: (True, []),
        }
        dynamic = dynamic_from_ledger(ledger)
        assert dynamic is not None
        assert _lineage_marks(dynamic.process_tree, "invoice.exe", SHA) == {}
        processes = SampleProcesses(ledger, "invoice.exe", SHA)
        assert processes.side(_Actor("", "10", "behavioral1")) == ""
        assert processes.side(_Actor("", "30", "behavioral1")) == "in the sample's process tree"


def test_no_digest_makes_no_copy() -> None:
    assert copies_of_the_submitted([{"path": COPY, "sha256": ""}], [""]) == frozenset()
