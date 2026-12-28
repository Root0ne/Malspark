"""A stored report's process trees state each process's side by the renderers' lineage rule.

A report stored before a process row stated whether it is in the sample's
process tree is given the statement where it is served
(``ledger_projection.with_process_sides``): the same answer the report's own
surfaces give of the process, per task, and none where the listing does not
settle it. A tree that states a side is left as it is, and the stored document
is never changed.
"""

from __future__ import annotations

import copy
from typing import Any

import pytest

from malspark.reporting.ledger_projection import with_process_sides
from malspark.reporting.models import FileHashes, MalwareReport, SampleIdentity
from malspark.reporting.renderers import MarkdownRenderer
from malspark.reporting.renderers.markdown import started_by_the_sample
from malspark.reporting.renderers.stix_renderer import _lineage_marks
from malspark.schemas.sandbox_report import PLACED_IN_TREE, PLACED_OUTSIDE, process_placement
from tests.linear_cost import assert_scales_grown

SAMPLE = "invoice.exe"
DIGEST = "a" * 64


def _node(pid: int, ppid: int, name: str, *children: dict[str, Any], **more: Any) -> dict[str, Any]:
    return {
        "pid": pid,
        "ppid": ppid,
        "name": name,
        "command_line": f"{name} /run",
        "children": list(children),
        "injected_into": [],
        **more,
    }


def _tree(**root: Any) -> list[dict[str, Any]]:
    """The desktop, marked by the sandbox, with the submitted file and its child under it."""
    sample = _node(20, 10, f"C:\\Temp\\{SAMPLE}", _node(30, 20, "cmd.exe"))
    return [
        _node(10, 4, "explorer.exe", sample, _node(40, 10, "notepad.exe"), marked=True, **root),
        _node(50, 4, "svchost.exe", **root),
    ]


def _document(tree: Any, **dynamic: Any) -> dict[str, Any]:
    report = MalwareReport(
        identity=SampleIdentity(file_name=SAMPLE, hashes=FileHashes(sha256=DIGEST)),
        verdict="Malware",
        overall_confidence=0.9,
    )
    document = report.model_dump(mode="json")
    document["dynamic"] = {"process_tree": tree, **dynamic}
    return document


def _sides(nodes: list[dict[str, Any]]) -> dict[int, Any]:
    out: dict[int, Any] = {}
    for node in nodes:
        out[node["pid"]] = node.get("sample_process_tree", "absent")
        out |= _sides(node["children"])
    return out


READ = {10: False, 20: True, 30: True, 40: False, 50: False}


def test_each_process_states_its_side_and_the_stored_document_is_not_changed() -> None:
    stored = _document(_tree(), detonation_trees={"d2": _tree()})
    before = copy.deepcopy(stored)

    served = with_process_sides(stored)

    assert _sides(served["dynamic"]["process_tree"]) == READ
    assert _sides(served["dynamic"]["detonation_trees"]["d2"]) == READ
    assert stored == before


def test_the_sides_are_the_ones_the_loaded_report_s_surfaces_give() -> None:
    stored = _document(_tree())
    served = with_process_sides(stored)
    loaded, again = MalwareReport.model_validate(stored), MalwareReport.model_validate(served)
    assert loaded.dynamic is not None and again.dynamic is not None
    sides = _sides(served["dynamic"]["process_tree"])

    placed = process_placement(loaded.dynamic.process_tree, SAMPLE, DIGEST)
    said = {PLACED_IN_TREE: True, PLACED_OUTSIDE: False}
    assert sides == {node.pid: said[where] for node, where in placed}
    outside = {key[0] for key in _lineage_marks(loaded.dynamic.process_tree, SAMPLE, DIGEST)}
    assert outside == {pid for pid, side in sides.items() if side is False}
    started, others = started_by_the_sample(loaded)
    assert [node.pid for node in started] == [30] and sides[30] is True
    assert {node.pid for node in others} == {20, 40}
    # The report reads the same with the sides stated.
    assert MarkdownRenderer().render(again) == MarkdownRenderer().render(loaded)


def test_each_task_s_processes_are_read_on_their_own() -> None:
    other = [_node(20, 4, "winword.exe", _node(30, 20, "splwow64.exe"), task="t2")]
    served = with_process_sides(_document([*_tree(task="t1"), *other]))
    tree = served["dynamic"]["process_tree"]
    assert _sides(tree[:2]) == READ
    # No process of the second task runs the file, so nothing is said of any.
    assert _sides(tree[2:]) == {20: "absent", 30: "absent"}


def test_the_stored_report_s_surfaces_place_each_task_on_its_own() -> None:
    # Pid 20 is the submitted file in one task and a program of the desktop in the other.
    other = [
        _node(20, 4, "winword.exe", _node(31, 20, "splwow64.exe"), task="t2"),
        _node(60, 4, SAMPLE, _node(61, 60, "net.exe"), task="t2"),
    ]
    stored = _document([*_tree(task="t1"), *other])
    served = with_process_sides(stored)
    loaded, again = MalwareReport.model_validate(stored), MalwareReport.model_validate(served)
    assert loaded.dynamic is not None and again.dynamic is not None
    sides = _sides(served["dynamic"]["process_tree"][:2]) | {
        f"t2:{pid}": side for pid, side in _sides(served["dynamic"]["process_tree"][2:]).items()
    }
    assert sides == READ | {"t2:20": False, "t2:31": False, "t2:60": True, "t2:61": True}

    for report in (loaded, again):
        started, others = started_by_the_sample(report)
        assert [node.pid for node in started] == [30, 61]
        assert 31 in {node.pid for node in others}
    assert MarkdownRenderer().render(again) == MarkdownRenderer().render(loaded)


def test_a_task_that_lists_no_process_of_the_sample_takes_no_mark_from_another() -> None:
    silent = [_node(70, 4, "winword.exe", task="t2")]
    loaded = MalwareReport.model_validate(_document([*_tree(task="t1"), *silent]))
    assert loaded.dynamic is not None
    marks = _lineage_marks(loaded.dynamic.process_tree, SAMPLE, DIGEST)
    assert {key[0] for key in marks} == {10, 40, 50}


@pytest.mark.parametrize("children", [5, [7], {"pid": 3}], ids=["number", "no-row", "row"])
def test_a_tree_that_cannot_be_read_costs_itself_alone(children: Any) -> None:
    broken = _tree()
    broken[1]["children"] = children
    stored = _document(broken, detonation_trees={"d2": _tree(), "d3": copy.deepcopy(broken)})

    dynamic = with_process_sides(stored)["dynamic"]

    assert _sides(dynamic["detonation_trees"]["d2"]) == READ
    # What of the broken tree can be read may be stated; the rest stands as stored.
    assert dynamic["process_tree"][1]["children"] == children


def test_a_process_the_rule_does_not_settle_states_nothing() -> None:
    # A second reading of the sample's pid, with no parent and no image.
    served = with_process_sides(_document([*_tree(), _node(20, 0, "")]))
    tree = served["dynamic"]["process_tree"]
    assert tree[0]["children"][0]["sample_process_tree"] is True
    assert "sample_process_tree" not in tree[2]


@pytest.mark.parametrize("launched", ["d1", "d2"])
def test_a_launched_detonation_s_marks_are_read_first(launched: str) -> None:
    member = _node(20, 10, "member.exe", _node(30, 20, "cmd.exe"), marked=True)
    tree = [_node(10, 4, "host.exe", member)]
    stored = _document(tree, detonation_trees={"d2": copy.deepcopy(tree)})
    upload = {"detonation": launched, "launch_launcher": {"sample_member": "member.exe"}}
    stored["run_summary"] = {"disclosure": {"uploads": [upload]}}

    dynamic = with_process_sides(stored)["dynamic"]

    trees = {"d1": dynamic["process_tree"], "d2": dynamic["detonation_trees"]["d2"]}
    unread = dict.fromkeys((10, 20, 30), "absent")
    for name, nodes in trees.items():
        assert _sides(nodes) == ({10: False, 20: True, 30: True} if name == launched else unread)


LAUNCHER = {
    "sample_member": "member.exe",
    "launcher_member": "launch.ps1",
    "script_host_images": ["powershell.exe"],
}


@pytest.mark.parametrize("above", [False, True], ids=["beside the member", "above the member"])
def test_a_script_host_whose_attribution_is_not_established_states_nothing(above: bool) -> None:
    """The member's listed parent is the desktop, so a host beside it is not the launcher's."""
    member = _node(20, 12 if above else 10, "C:\\Temp\\member.exe", marked=True)
    host = _node(12, 10, "powershell.exe", _node(13, 12, "conhost.exe"))
    host["command_line"] = "powershell.exe -File C:\\Temp\\launch.ps1"
    if above:
        host["children"].append(member)
    beside = [host] if above else [host, member]
    tree = [_node(10, 4, "explorer.exe", *beside, _node(40, 10, "powershell.exe"))]
    stored = _document(tree, detonation_trees={"d2": copy.deepcopy(tree)})
    uploads = [{"detonation": name, "launch_launcher": LAUNCHER} for name in ("d1", "d2")]
    stored["run_summary"] = {"disclosure": {"uploads": uploads}}
    said = {10: False, 12: False if above else None, 13: False, 20: True, 40: False}

    loaded = MalwareReport.model_validate(stored).model_dump(mode="json")["dynamic"]
    served = with_process_sides(stored)["dynamic"]

    for dynamic in (loaded, served):
        for nodes in (dynamic["process_tree"], dynamic["detonation_trees"]["d2"]):
            sides = _sides(nodes)
            assert {pid: None if at == "absent" else at for pid, at in sides.items()} == said


def test_a_tree_that_states_a_side_is_left_as_it_is_beside_one_that_states_none() -> None:
    stated = _tree()
    stated[0]["children"][0]["children"][0]["sample_process_tree"] = False
    stored = _document(stated, detonation_trees={"d2": _tree()})
    dynamic = with_process_sides(stored)["dynamic"]
    assert dynamic["process_tree"] is stated
    assert _sides(dynamic["detonation_trees"]["d2"]) == READ


@pytest.mark.parametrize(
    "document",
    [
        None,
        {},
        {"dynamic": None},
        _document([]),
        _document(None),
        _document([_node(1, 0, "svchost.exe")]),
        _document([_node(20, 0, SAMPLE, sample_process_tree=True)]),
    ],
    ids=["none", "empty", "no-block", "no-process", "no-tree", "nothing-settled", "stated"],
)
def test_a_document_nothing_is_added_to_comes_back_as_it_is(document: Any) -> None:
    assert with_process_sides(document) is document


def test_the_cost_grows_with_the_tree() -> None:
    def _deep_and_wide(size: int) -> dict[str, Any]:
        node = _node(size + 1, size, "cmd.exe")
        for pid in range(size, 1, -1):
            node = _node(pid, pid - 1, SAMPLE if pid == 2 else "cmd.exe", node)
        wide = [_node(size + 2 + at, 1, "svchost.exe") for at in range(size)]
        return _document([_node(1, 0, "explorer.exe", node, *wide)])

    assert_scales_grown(_deep_and_wide, 200, with_process_sides)
