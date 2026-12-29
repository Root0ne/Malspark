"""A routine an entry keeps part of the listing of is listed in part, never whole.

The ledger facts, the limitation inventory and the agreement round read the
listed routines from one place; an entry a cut left nothing of a routine in
does not list it, and one that kept some says how much. Every address and tool
name here is a neutral synthetic value.
"""

from __future__ import annotations

import json
from typing import Any

from malspark.agents.function_callees import read_routines, unread_callees
from malspark.agents.output_shortening import shorten_json_document
from malspark.reporting.agreement_facts import ledger_facts
from malspark.reporting.limitation_inventory import _code_row, build_inventory
from malspark.reporting.models import MalwareReport
from malspark.reporting.section_agreement import listed_routine_clause
from malspark.schemas.evidence import LedgerEntry

FIRST, SECOND, THIRD = 0x401000, 0x402000, 0x403000
_DECOMPILE = {"v": 1, "kind": "decompile", "reader": "listing"}
_BATCH = {"v": 1, "kind": "decompile_batch", "reader": "listing"}


def _code(address: int, pad: int, calls: int | None = None) -> str:
    body = f"  FUN_{calls:08x}();\n" if calls else ""
    return f"int FUN_{address:08x}(void)\n{{\n{body}" + "  x = x + 1;\n" * pad + "}\n"


def _batch(entry_id: str, codes: dict[int, str], limit: int = 0) -> LedgerEntry:
    whole = json.dumps({hex(address): code for address, code in codes.items()})
    text = shorten_json_document(whole, limit).text if limit else whole
    return LedgerEntry(
        id=entry_id,
        tool="lift_routines",
        args={"addresses": [hex(address) for address in codes]},
        output=text,
        structured=json.loads(text),
        truncated=bool(limit),
        chars_dropped=len(whole) - len(text),
        facts=dict(_BATCH),
    )


def _single(entry_id: str, address: int, pad: int, calls: int | None = None) -> LedgerEntry:
    return LedgerEntry(
        id=entry_id,
        tool="lift_routine",
        args={"address": hex(address)},
        output=_code(address, pad, calls),
        facts=dict(_DECOMPILE),
    )


def test_a_member_the_cut_shortened_is_listed_in_part_with_its_counts() -> None:
    entry = _batch("ev_0001", {FIRST: _code(FIRST, 1000), SECOND: _code(SECOND, 100)}, 8_000)

    listed = {r.address: r for r in ledger_facts([entry]).listed}

    kept = len(json.loads(entry.output)[hex(FIRST)])
    total = len(_code(FIRST, 1000))
    assert 0 < kept < total
    assert listed[FIRST].in_part == f"{kept:,} of {total:,} characters"
    assert listed[SECOND].in_part == ""


def test_a_routine_another_entry_keeps_whole_is_listed_whole() -> None:
    entry = _batch("ev_0001", {FIRST: _code(FIRST, 1000), SECOND: _code(SECOND, 100)}, 8_000)

    facts = ledger_facts([entry, _single("ev_0002", FIRST, 1000)])

    assert {r.address: r.in_part for r in facts.listed} == {FIRST: "", SECOND: ""}


def test_a_routine_the_cut_left_nothing_of_is_not_listed() -> None:
    codes = {FIRST: _code(FIRST, 1000), SECOND: _code(SECOND, 900), THIRD: _code(THIRD, 100)}
    batch = _batch("ev_0001", codes, 2_500)
    assert json.loads(batch.output)[hex(FIRST)] == ""
    ledger = [batch, _single("ev_0002", 0x404000, 3, FIRST)]

    assert FIRST not in read_routines(ledger)
    assert [u.address for u in unread_callees(ledger)] == [FIRST]


def test_a_listing_cut_as_text_is_listed_in_part() -> None:
    entry = _single("ev_0001", FIRST, 1000)
    entry.output, entry.truncated, entry.chars_dropped = entry.output[:4_000], True, 9_000

    (routine,) = ledger_facts([entry]).listed

    assert routine.in_part


def test_the_inventory_counts_it_apart_and_leaves_its_question_open() -> None:
    entry = _batch("ev_0001", {FIRST: _code(FIRST, 1000), SECOND: _code(SECOND, 100)}, 8_000)
    report = MalwareReport.model_construct(run_summary={}, limitation_inventory=None)

    inventory: Any = build_inventory(report, [entry])

    assert (inventory.listed, inventory.listed_in_part) == (2, 1)
    (row,) = _code_row(inventory)
    assert "1 routine has listed code, 1 more is not listed whole" in row.text


def test_an_inventory_with_none_in_part_is_stored_as_before() -> None:
    report = MalwareReport.model_construct(run_summary={}, limitation_inventory=None)

    inventory = build_inventory(report, [_single("ev_0001", FIRST, 3)])

    assert "listed_in_part" not in inventory.model_dump()
    assert "not listed whole" not in _code_row(inventory)[0].text


def test_the_clause_says_how_much_of_the_code_is_kept() -> None:
    whole = listed_routine_clause("0x1000", "ev_0001", "lists")
    part = listed_routine_clause("0x1000", "ev_0001", "lists", "4 of 9 characters")

    assert "lists the code of the routine at 0x1000" in whole
    assert "lists only part of the code (4 of 9 characters) of the routine at 0x1000" in part
