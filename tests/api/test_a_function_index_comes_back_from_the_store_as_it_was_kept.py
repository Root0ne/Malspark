"""A function index of any size, whole, cut or failed, is served as the run kept it.

The entry is written as the worker writes it, read back through the evidence
endpoint, and its readers are asked about what came back: a cut index still
says how much it leaves out, a failed one is no map and says why.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from app.worker.analysis_worker import _evidence_row
from malspark.analysis.program_map import program_map
from malspark.pipeline.run_state import render_run_state
from malspark.pipeline.triage_pack import INDEX_BUDGETS, INDEX_TOOL, PIPELINE, hold_to_budget
from malspark.reporting.follow_up import stored_ledger
from malspark.schemas.evidence import LedgerEntry, build_entry, fit_structures_to_budget
from tests.api.test_the_call_map_is_served_from_the_stored_ledger import _client, stored

__all__ = ["stored"]

BASE = 0x400000
ROWS = 6_000


def _index(*, ok: bool = True) -> LedgerEntry:
    rows = [
        {"function": hex(BASE + 32 * n), "direct": 1, "plain_strings": [{"text": f"text {n} " * 9}]}
        for n in range(ROWS)
    ]
    own = {row["function"]: 32 for row in rows[-3:]}
    answer = {"image_base": hex(BASE), "total": ROWS, "rows": rows, "own_functions": own}
    return build_entry(
        entry_id="ev_0009",
        seq=9,
        agent=PIPELINE,
        tool=INDEX_TOOL,
        args={},
        server=PIPELINE,
        output=json.dumps(answer) if ok else "ValueError: no code",
        ok=ok,
        error=None if ok else "ValueError: no code",
        stage="triage_pack",
    )


def _served(stored: SimpleNamespace, entry: LedgerEntry, budget: int) -> tuple[Any, list[Any]]:
    hold_to_budget([entry], budget)
    dump = entry.model_dump(mode="json")
    assert fit_structures_to_budget([dump], budget) == 0
    stored.session.add(_evidence_row(dump, job_id=stored.job.id))
    stored.session.commit()
    stored.session.expire_all()
    page = _client(stored, stored.owner).get(f"/api/v1/jobs/{stored.job.id}/evidence")
    assert page.status_code == 200
    rows = page.json()["entries"]
    (row,) = [r for r in rows if r["entry_id"] == entry.id]
    for key in ("output", "structured", "truncated", "ok", "error"):
        assert row[key] == dump[key]
    ledger, unread = stored_ledger(rows)
    assert not unread
    return row, list(ledger)


def _sentence(ledger: list[Any]) -> str:
    state = {"evidence_ledger": [entry.model_dump(mode="json") for entry in ledger]}
    lines = render_run_state(state).split("\n")
    return next((line for line in lines if line.startswith("function index")), "")


def test_an_index_of_most_of_a_megabyte_is_served_whole(stored: SimpleNamespace) -> None:
    row, ledger = _served(stored, _index(), 524_288)
    assert len(row["output"]) > 700_000 and not row["truncated"]
    assert len(program_map(ledger).functions) == ROWS
    assert f"lists the {ROWS} functions" in _sentence(ledger)


def test_a_cut_index_is_served_as_a_cut_one(stored: SimpleNamespace) -> None:
    budget = 50_000
    row, ledger = _served(stored, _index(), budget)
    kept = len(row["structured"]["rows"])
    assert row["truncated"] and len(row["output"]) <= INDEX_BUDGETS * budget
    assert row["structured"]["left_out"] == {"rows": ROWS - kept}
    assert len(program_map(ledger).own()) == 3
    assert f"lists {kept} of the {ROWS} functions" in _sentence(ledger)


@pytest.mark.parametrize("budget", [0, 50_000])
def test_a_failed_index_is_no_map(stored: SimpleNamespace, budget: int) -> None:
    row, ledger = _served(stored, _index(ok=False), budget)
    assert row["error"] == "ValueError: no code"
    assert program_map(ledger).absent == "[ev_0009] the function index failed"
    assert _sentence(ledger) == ""
