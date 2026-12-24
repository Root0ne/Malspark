"""The report names the parts the sandbox did not give from what the run's ledger already holds.

A view that answers ``absent`` and a ``no:`` row of the section index say the
report does not hold a part. Nobody has to ask for the report's own list of
unavailable parts for that to be known, and "no persistence observed" is said
only where the registry and the files were both given.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.analysis.sandbox_sections import SECTIONS_TOOL, section_index
from malspark.core.config import RestMappingConfig
from malspark.providers.sandbox.rest_mapping import apply_mapping, compile_mapping
from malspark.providers.sandbox_tools import (
    read_view,
    sandbox_dropped_files,
    sandbox_mutexes,
    sandbox_network,
    sandbox_registry_ops,
    sandbox_services_and_tasks,
)
from malspark.reporting.evidence_bundles import sandbox_saw_no_persistence
from malspark.reporting.ledger_projection import dynamic_from_ledger
from malspark.reporting.models import FileHashes, MalwareReport, SampleIdentity
from malspark.schemas.evidence import LedgerEntry, build_entry
from malspark.schemas.sandbox_document import sandbox_document

PROCESSES = [{"pid": 84, "ppid": 1, "name": "a.exe", "command_line": "a.exe"}]
# A report with every part the persistence sentence rests on, and one without them.
WATCHED: dict[str, Any] = {
    "behavior": {
        "processes": PROCESSES,
        "summary": {"keys": [], "files": [], "read_keys": [], "write_keys": [], "delete_keys": []},
    }
}
BLIND: dict[str, Any] = {"behavior": {"processes": PROCESSES}}


def _entry(tool: str, answer: dict[str, Any], seq: int) -> LedgerEntry:
    source = "pack" if tool == SECTIONS_TOOL else "sandbox"
    return build_entry(
        entry_id=f"ev_{seq:04d}",
        seq=seq,
        agent="pipeline",
        tool=tool,
        args={},
        server=source,
        source=source,
        output=json.dumps(answer),
    )


def _ledger(*answers: tuple[str, dict[str, Any]]) -> list[LedgerEntry]:
    tree = ("sandbox_processes", {"processes": PROCESSES})
    return [_entry(tool, answer, n) for n, (tool, answer) in enumerate([tree, *answers], 1)]


def _named(*answers: tuple[str, dict[str, Any]]) -> list[str]:
    dynamic = dynamic_from_ledger(_ledger(*answers))
    assert dynamic is not None
    return dynamic.unavailable


def _report(*answers: tuple[str, dict[str, Any]]) -> MalwareReport:
    return MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64)),
        verdict="Malware",
        dynamic=dynamic_from_ledger(_ledger(*answers)),
    )


def test_the_index_of_a_report_without_the_parts_names_them() -> None:
    index = (SECTIONS_TOOL, section_index(BLIND))
    named = _named(index)
    assert {"files", "registry", "mutexes", "dropped_files"} <= set(named)
    assert "processes" not in named
    assert not sandbox_saw_no_persistence(_report(index))


def test_a_report_that_gave_both_keeps_its_sentence() -> None:
    index = (SECTIONS_TOOL, section_index(WATCHED))
    named = _named(index)
    assert not {"files", "registry"} & set(named)
    assert sandbox_saw_no_persistence(_report(index))


def test_a_view_s_own_answer_is_enough() -> None:
    view = ("sandbox_registry_ops", sandbox_registry_ops(BLIND))
    assert _named(view) == ["api_calls", "registry"]
    assert not sandbox_saw_no_persistence(_report(view))


def test_a_view_s_parts_are_named_as_the_report_s_own_list_names_them() -> None:
    services = ("sandbox_services_and_tasks", sandbox_services_and_tasks(BLIND))
    network = ("sandbox_network", sandbox_network({"network": {"dns": [], "tcp": []}}))
    assert _named(services) == ["api_calls", "commands", "services"]
    # Only the kinds that are not there, never the network that is.
    assert set(_named(network)) == {"hosts", "http", "udp", "domains", "icmp", "tls"}


def test_a_part_another_entry_gave_is_not_named() -> None:
    # No registry list, but calls the registry view reads the operations from.
    calls = {"behavior": {"processes": [{**PROCESSES[0], "calls": []}]}}
    index = (SECTIONS_TOOL, section_index(calls))
    assert "registry" in _named(index)
    given = ("sandbox_registry_ops", sandbox_registry_ops(calls))
    assert "absent" not in given[1]
    assert "registry" not in _named(index, given)
    assert "registry" not in _named(given, index)


def test_the_list_holds_no_name_twice_and_does_not_depend_on_the_order_of_the_entries() -> None:
    index = (SECTIONS_TOOL, section_index(BLIND))
    view = ("sandbox_registry_ops", sandbox_registry_ops(BLIND))
    named = _named(index, view)
    assert len(named) == len(set(named))
    assert _named(view, index) == named
    # A store may hand the index's sections back in another order.
    turned = dict(reversed(list(index[1]["sections"].items())))
    assert _named((SECTIONS_TOOL, {**index[1], "sections": turned}), view) == named


@pytest.mark.parametrize("word", ["registry", "calls", "generic_events"])
def test_the_report_s_own_list_stands_first_and_as_it_is_written(word: str) -> None:
    own = ("sandbox_report_section", {"section": "unavailable", "rows": [word]})
    named = _named((SECTIONS_TOOL, section_index(BLIND)), own)
    assert named[0] == word
    if word == "calls":
        assert "api_calls" not in named


def _given(*answers: tuple[str, dict[str, Any]]) -> list[str]:
    dynamic = dynamic_from_ledger(_ledger(*answers))
    assert dynamic is not None and dynamic.given is not None
    return dynamic.given


def test_a_process_view_alone_is_no_word_on_the_registry_or_the_files() -> None:
    assert _given() == ["processes"]
    assert _named() == []
    assert not sandbox_saw_no_persistence(_report())


def test_the_registry_alone_is_not_enough_and_a_file_part_completes_it() -> None:
    registry = ("sandbox_registry_ops", sandbox_registry_ops(WATCHED))
    dropped = ("sandbox_dropped_files", sandbox_dropped_files({"dropped": []}))
    assert not sandbox_saw_no_persistence(_report(registry))
    assert not sandbox_saw_no_persistence(_report(dropped))
    assert sandbox_saw_no_persistence(_report(registry, dropped))
    # The files' own list named missing still stands against it.
    blind = (SECTIONS_TOOL, section_index(BLIND))
    assert not sandbox_saw_no_persistence(_report(registry, dropped, blind))


def test_a_report_stored_before_the_given_parts_were_kept_reads_as_it_did() -> None:
    report = _report()
    assert report.dynamic is not None
    report.dynamic.given = None
    assert "given" not in report.dynamic.model_dump()
    assert sandbox_saw_no_persistence(report)
    report.dynamic.unavailable = ["registry"]
    assert not sandbox_saw_no_persistence(report)


def test_a_part_read_out_of_calls_that_were_not_all_read_is_not_given() -> None:
    made = {"api": "RegSetValueExA", "arguments": {"FullName": "HKCU\\K"}}
    calls = [{**PROCESSES[0], "calls": "x"}, {"pid": 85, "name": "b.exe", "calls": [made]}]
    document: dict[str, Any] = {"behavior": {"processes": calls}}
    registry = ("sandbox_registry_ops", sandbox_registry_ops(document))
    index = (SECTIONS_TOOL, section_index(document))
    assert "registry" not in _given(registry, index)
    # Its rows are there, so the report does not say that the part is not.
    assert "registry" not in _named(registry, index)
    mutexes = ("sandbox_mutexes", sandbox_mutexes(document))
    assert "mutexes" in _named(mutexes, index)
    # A list the report gives by itself is given, whatever the calls hold.
    document["behavior"]["summary"] = {"keys": []}
    assert "registry" in _given(("sandbox_registry_ops", sandbox_registry_ops(document)))


RUN_KEY_WRITE = {
    "api": "RegSetValueExA",
    "args": {"FullName": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\x"},
}
PLACED = {"pid": 4, "api": "X"}


def _mapped(calls: list[Any], registry: list[Any] | None = None) -> dict[str, Any]:
    """A REST sandbox's report through a mapping: processes, calls, dropped files, registry."""
    payload = {"p": [{"pid": 4, "name": "a.exe"}], "c": calls, "d": [], "r": registry}
    paths = {"processes": "$.p[*]", "calls": "$.c[*]", "dropped_files": "$.d[*]"}
    if registry is not None:
        paths["registry"] = "$.r[*]"
    compiled = compile_mapping(RestMappingConfig(**paths))
    return sandbox_document(apply_mapping(compiled, payload, provider="rest", task_id="7").report)


Answer = tuple[str, dict[str, Any]]


def _read(document: dict[str, Any]) -> tuple[list[Answer], Answer]:
    """The two views the sentence rests on and the section index, as the run reads them."""
    reader = ("rest", "generic")
    views = ("sandbox_registry_ops", "sandbox_dropped_files")
    return (
        [(view, read_view(view, document, reader)) for view in views],
        (SECTIONS_TOOL, section_index(document, reader)),
    )


@pytest.mark.parametrize(
    ("calls", "registry"),
    [
        ([PLACED, {"pid": 99, **RUN_KEY_WRITE}], None),
        ([PLACED, 5, "x"], None),
        ([PLACED], ["HKCU\\Software\\K", 5, {}, {"a": 1}]),
    ],
    ids=["a call no process holds", "calls not read", "registry rows not read"],
)
def test_nothing_is_denied_of_a_registry_read_in_part(
    calls: list[Any], registry: list[Any] | None
) -> None:
    views, index = _read(_mapped(calls, registry))
    # Whichever of the answers the run holds, in either order.
    for held in (views, [*views, index], [index, *views], [index]):
        assert "registry" not in _given(*held)
        assert not sandbox_saw_no_persistence(_report(*held))


@pytest.mark.parametrize("registry", [None, ["HKCU\\Software\\K"], []])
def test_a_mapped_report_read_whole_keeps_its_sentence(registry: list[Any] | None) -> None:
    views, _index = _read(_mapped([PLACED], registry))
    assert sandbox_saw_no_persistence(_report(*views))


def test_a_later_detonation_s_missing_part_says_nothing_of_the_job_s_own() -> None:
    launch = {"detonation": "d2", "launched_with": "-x"}
    later = (SECTIONS_TOOL, {**section_index(BLIND, None, "d2"), **launch})
    view = ("sandbox_registry_ops", {**read_view("sandbox_registry_ops", BLIND, None), **launch})
    own = (SECTIONS_TOOL, section_index(WATCHED))
    assert _named(own, later, view) == _named(own)


def test_a_missing_part_alone_is_no_sandbox_observation() -> None:
    entry = _entry(SECTIONS_TOOL, section_index({}), 1)
    assert dynamic_from_ledger([entry]) is None
