"""A signature item's processes are every one its indicators name, listed on the item or not.

An item lists the head of its signature's indicators. The processes the others
name are on the item too, so what is read of its roots is the whole signature's,
and the item says on which side of the sample's process tree it was raised: a
step marked observed that cites one only other processes raised is asked about.
Every value is synthetic.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from tests.large_detonation import (
    CAPE,
    OWN,
    SHA256,
    SHELL,
    TRIAGE,
    document,
    entry,
    filler,
    mark,
    per_task,
)
from tests.linear_cost import assert_scales

from malspark.analysis.evidence_roots import (
    ROWS_UNCHOSEN,
    SIGNATURE_ITEM_CUT,
    SIGNATURE_UNPLACED,
    run_roots,
)
from malspark.analysis.sandbox_sections import ItemCitations, ItemIndex, Sections, section_index
from malspark.pipeline.validation import FLOW_VOICE_CODE, flow_voice_violations
from malspark.providers.sandbox_tools import SIGNATURE_PIDS_SHOWN, read_view, sandbox_items
from malspark.reporting.evidence_bundles import raised_outside_the_tree, sandbox_item_observation
from malspark.reporting.models import FileHashes, MalwareReport, SampleIdentity
from malspark.schemas.evidence import LedgerEntry
from malspark.schemas.signature_indicators import SIGNATURE_INDICATORS_SHOWN

BOTH = [(document, CAPE), (per_task, TRIAGE)]
HEAD = SIGNATURE_INDICATORS_SHOWN


def _ledger(report: Any, reader: Any, *, old: bool = False) -> list[LedgerEntry]:
    """The section index, the processes and the signature items, as a run records them."""
    items = sandbox_items(report, "signatures", normalised_by=reader)
    if old:
        for item in items["items"]:
            item.pop("sample_process_tree", None)
            for key in ("processes", "processes_total", "naming_no_process"):
                item.get("indicators_left_out", {}).pop(key, None)
    index = section_index(report, reader)
    return [
        LedgerEntry(id="ev_0001", tool="sandbox_sections", structured=index, agent="pipeline"),
        entry(2, "sandbox_processes", read_view("sandbox_processes", report, reader)),
        entry(3, "sandbox_items", items, agent="dynamic"),
    ]


def _item(ledger: list[LedgerEntry]) -> dict[str, Any]:
    (item,) = ledger[2].structured["items"]
    return item


@pytest.mark.parametrize(("build", "reader"), BOTH)
def test_a_process_only_an_unlisted_indicator_names_is_a_root_of_the_item(
    build: Any, reader: Any
) -> None:
    report = build({"wide": [*filler(HEAD), mark(SHELL, "HKLM\\Late")]})
    ledger = _ledger(report, reader)
    roots = run_roots(ledger)

    (rest,) = _item(ledger)["indicators_left_out"]["processes"]
    assert (rest["id"], rest["image"], rest["sample_process_tree"]) == ("40", "shell.exe", False)
    assert len(roots.of_entry("ev_0003").roots) == 2
    assert roots.of_item("sig:1") == ("", ROWS_UNCHOSEN.format(entry="sig:1"))


def test_a_statement_that_names_one_of_them_picks_it() -> None:
    report = document({"wide": [*filler(HEAD), mark(SHELL, "HKLM\\Late")]})
    found, _reasons = run_roots(_ledger(report, CAPE)).of_statement(
        "`shell.exe` opened the key [sig:1].", ["sig:1"]
    )
    assert found == [f"sandbox process {SHELL}"]


def test_an_item_whose_others_name_the_listed_process_keeps_its_one_root() -> None:
    ledger = _ledger(document({"wide": filler()}), CAPE)

    assert _item(ledger)["indicators_left_out"]["processes"] == []
    assert run_roots(ledger).of_item("sig:1") == (f"sandbox process {OWN}", "")


def test_an_unlisted_indicator_that_names_no_process_says_so_as_a_listed_one_does() -> None:
    ledger = _ledger(document({"wide": [*filler(), mark(None, "HKLM\\Late")]}), CAPE)

    assert _item(ledger)["indicators_left_out"]["naming_no_process"] == 1
    assert run_roots(ledger).of_item("sig:1") == ("", SIGNATURE_UNPLACED)


def test_an_item_recorded_without_the_others_processes_picks_none() -> None:
    ledger = _ledger(document({"wide": filler()}), CAPE, old=True)

    assert run_roots(ledger).of_item("sig:1") == ("", SIGNATURE_ITEM_CUT.format(entry="sig:1"))


def test_the_processes_an_item_names_past_its_rows_are_bounded_and_counted() -> None:
    late = [mark(500 + n, f"HKLM\\{n}") for n in range(SIGNATURE_PIDS_SHOWN + 5)]
    rest = _item(_ledger(document({"wide": [*filler(HEAD), *late]}), CAPE))["indicators_left_out"]

    assert len(rest["processes"]) == SIGNATURE_PIDS_SHOWN
    assert rest["processes_total"] == SIGNATURE_PIDS_SHOWN + 5


def test_an_image_an_item_shares_past_the_processes_it_names_places_nothing() -> None:
    """The first and the last of more processes than the item names run the same image."""
    last = 100 + SIGNATURE_PIDS_SHOWN + 3
    late = [mark(pid, f"HKLM\\{pid}") for pid in range(100, last + 1)]
    report = document({"wide": [*filler(HEAD), *late]})
    (own, *_rest) = report["behavior"]["processes"]
    for pid in range(100, last + 1):
        name = "same.exe" if pid in (100, last) else f"p{pid}.exe"
        row = {"process_id": pid, "parent_id": 2, "process_name": name, "command_line": name}
        report["behavior"]["processes"].append({**{k: None for k in own}, **row, "pid": pid})
    ledger = _ledger(report, CAPE)
    rest = _item(ledger)["indicators_left_out"]
    assert rest["processes"][0]["image"] == "same.exe" and rest["processes_total"] == 14
    roots = run_roots(ledger)

    for cited in ("sig:1", "ev_0003"):
        found, reasons = roots.of_statement(f"`same.exe` opened the key [{cited}].", [cited])
        assert found == []
        assert any(SIGNATURE_ITEM_CUT.format(entry="sig:1") in one for one in reasons)
        found, _reasons = roots.of_statement(f"pid 100 opened the key [{cited}].", [cited])
        assert found == ["sandbox process 100"]


def _asked(
    marks: list[Any],
    build: Any = document,
    reader: Any = CAPE,
    *,
    also: tuple[str, ...] = (),
    more: dict[str, list[Any]] | None = None,
    old: bool = False,
) -> Iterator[Any]:
    report = build({"wide": marks, **(more or {})})
    index = ItemIndex.from_answer(section_index(report, reader))
    assert index is not None
    items: Any = ItemCitations(index=index, sections=Sections(report, reader))
    if old:
        held_item = items.item

        def _as_recorded(item_id: str) -> Any:
            found = held_item(item_id)
            for key in ("processes", "processes_total", "naming_no_process"):
                found.get("indicators_left_out", {}).pop(key, None)
            return found

        items.item = _as_recorded
    held = MalwareReport(identity=SampleIdentity(hashes=FileHashes(sha256=SHA256)))
    step = {
        "order": 1,
        "action": "It opens a key.",
        "voice": "observed",
        "evidence_refs": ["sig:1"],
    }
    yield from flow_voice_violations(
        {"steps": [{**step, "evidence_refs": ["sig:1", *also]}]},
        ["ev_0002"],
        observed_item=sandbox_item_observation(held, items),
        outside_item=raised_outside_the_tree(items),
    )


@pytest.mark.parametrize(("build", "reader"), BOTH)
def test_an_observed_step_citing_a_signature_raised_only_outside_the_tree_is_asked_about(
    build: Any, reader: Any
) -> None:
    (found,) = _asked(filler(pid=SHELL), build, reader)

    assert found.code == FLOW_VOICE_CODE
    assert "cites sig:1, raised only by processes outside the sample's process tree" in (
        found.message
    )


@pytest.mark.parametrize(
    "marks",
    [
        [*filler(pid=SHELL), mark(OWN, "HKLM\\Late")],
        [*filler(pid=SHELL), mark(99, "HKLM\\Late")],
        [mark(None, "HKLM\\K")],
        [mark(SHELL, "HKLM\\K"), mark(None, "HKLM\\L"), mark(None, "HKLM\\M")],
        [*filler(pid=SHELL), mark(None, "HKLM\\Late")],
    ],
    ids=[
        "one of the tree past the rows",
        "one not settled past the rows",
        "none named",
        "two that name none",
        "one past the rows that names none",
    ],
)
def test_one_the_report_does_not_place_wholly_outside_is_not(marks: list[Any]) -> None:
    assert list(_asked(marks)) == []


def test_an_item_recorded_without_the_others_processes_is_not_asked_about() -> None:
    assert list(_asked(filler(pid=SHELL))) != []
    assert list(_asked(filler(pid=SHELL), old=True)) == []


@pytest.mark.parametrize("also", ["proc:11", "sig:2", "ev_0002"])
def test_a_step_that_also_cites_what_can_show_the_tree_s_act_is_not_asked(also: str) -> None:
    more = {"of the tree": [mark(OWN, "HKLM\\K")]}
    assert list(_asked(filler(pid=SHELL), also=(also,), more=more)) == []


def test_a_step_citing_two_raised_only_outside_is_asked_once_naming_both() -> None:
    (found,) = _asked(filler(pid=SHELL), also=("sig:2",), more={"b": [mark(SHELL, "HKLM\\K")]})
    assert "sig:1" in found.message and "sig:2" in found.message


def test_a_report_nobody_declared_a_reader_for_states_no_side() -> None:
    assert list(_asked(filler(pid=SHELL), reader=None)) == []


def test_naming_the_others_scales_with_the_indicators() -> None:
    def build(size: int) -> Any:
        return document({"wide": [mark(500 + n, f"HKLM\\{n}") for n in range(size)]})

    assert_scales(build, 300, lambda r: sandbox_items(r, "signatures", normalised_by=CAPE))
