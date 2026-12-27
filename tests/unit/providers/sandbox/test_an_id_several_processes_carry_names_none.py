"""In a launched run, an id several processes carry is read as the listing's rule reads it.

A guest reuses a process's id. The first process listed under it is not the
one meant: what an id of two processes started is not settled, each of the two
is read by its own row, and the report says the attribution was not
established.
"""

from __future__ import annotations

from typing import Any

from malspark.schemas.sandbox_report import (
    ATTRIBUTION_ESTABLISHED,
    LAUNCHER_ATTRIBUTION_KEY,
    LINEAGE_KEY,
    LINEAGE_LAUNCHER,
    LINEAGE_SAMPLE,
    SAMPLE_TREE_KEY,
    SandboxNetwork,
    SandboxProcess,
    SandboxReport,
    attribute_the_launcher,
    tree_statements,
)

LAUNCHER = {
    "sample_member": "sample.exe",
    "launcher_member": "launch.ps1",
    "script_host_images": ["powershell.exe"],
}
HOST = (5, 1, "C:\\Windows\\powershell.exe", "powershell.exe -File C:\\T\\launch.ps1")
SAMPLE = (10, 5, "C:\\T\\sample.exe", "")


def _report(*rows: tuple[int, int, str, str], flow: int = 0) -> SandboxReport:
    report = SandboxReport(
        provider="any",
        source_format="any",
        processes=[
            SandboxProcess(pid=pid, ppid=ppid, name=name, command_line=line)
            for pid, ppid, name, line in rows
        ],
        network=SandboxNetwork(tcp=[{"dst": "192.0.2.1", "procid": str(flow)}] if flow else []),
    )
    attribute_the_launcher(report, LAUNCHER)
    return report


def _said(report: SandboxReport) -> list[tuple[Any, Any]]:
    return [(p.extra.get(LINEAGE_KEY), p.extra.get(SAMPLE_TREE_KEY)) for p in report.processes]


REUSED = [
    HOST,
    SAMPLE,
    (20, 10, "C:\\T\\child.exe", ""),
    (20, 1, "C:\\Windows\\other.exe", ""),
    (21, 20, "C:\\Windows\\cmd.exe", ""),
]


def test_what_an_id_of_two_processes_started_is_not_settled() -> None:
    report = _report(*REUSED, flow=21)
    assert _said(report) == [
        (LINEAGE_LAUNCHER, False),
        (LINEAGE_SAMPLE, True),
        (LINEAGE_SAMPLE, True),
        (None, False),
        (None, None),
    ]
    (row,) = report.network.tcp
    assert SAMPLE_TREE_KEY not in row
    assert "carry one id" in str(report.extras[LAUNCHER_ATTRIBUTION_KEY])


def test_the_order_of_the_two_changes_nothing() -> None:
    turned = [*REUSED[:2], REUSED[3], REUSED[2], REUSED[4]]
    said = _said(_report(*turned))
    assert said[2:] == [(None, False), (LINEAGE_SAMPLE, True), (None, None)]


def test_the_listing_s_own_rule_says_the_same() -> None:
    nodes = [{"pid": pid, "ppid": ppid, "name": name} for pid, ppid, name, _line in REUSED]
    ours = [side for _lineage, side in _said(_report(*REUSED))]
    assert tree_statements(nodes, "sample.exe") == ours


def test_an_id_only_other_processes_share_leaves_the_rest_settled() -> None:
    others = [(30, 1, "C:\\a.exe", ""), (30, 2, "C:\\b.exe", ""), (31, 30, "C:\\c.exe", "")]
    report = _report(HOST, SAMPLE, *others)
    assert _said(report)[2:] == [(None, False)] * 3
    assert report.extras[LAUNCHER_ATTRIBUTION_KEY] == ATTRIBUTION_ESTABLISHED
