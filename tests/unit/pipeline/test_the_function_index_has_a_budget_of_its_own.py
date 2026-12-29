"""The function index is held to an evidence byte budget of its own, and is cut, never blanked.

It takes no room of the pack's other answers and gives none up to them. One
larger than its room keeps its head, the program's own functions and then the
rows in rank order, and counts what it left out; the job's store keeps it whole
first. The room follows the declared kind, so another tool's index has it too.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

import pytest

from malspark.analysis.program_map import program_map
from malspark.pipeline.run_state import index_sentence
from malspark.pipeline.triage_pack import INDEX_BUDGETS, PIPELINE, hold_to_budget, render_pack
from malspark.schemas.evidence import (
    LedgerEntry,
    beside_bytes,
    build_entry,
    fit_structures_to_budget,
    format_entry_id,
    stored_bytes,
)
from malspark.schemas.evidence_spill import EvidenceSpill
from malspark.tools.artefact_index import SELF, row_line
from malspark.tools.index_answer import LEFT_OUT, compacted, kept_within
from tests.linear_cost import assert_scales_grown

BASE = 0x400000


def _row(at: int, texts: int = 1) -> dict[str, Any]:
    return {
        "function": hex(BASE + at),
        "offset": hex(at),
        "direct": texts,
        "imports": [],
        "plain_strings": [{"text": f"text {at:x} {i}", "sources": [SELF]} for i in range(texts)],
        "capa": [{"rule": "a rule", "sources": ["ev_0001"]}],
        "callers": [],
        "callees": [hex(BASE)],
        "indirect": {"artefacts": 0, "through": 0},
    }


def _answer(rows: int = 40, own: int = 0) -> dict[str, Any]:
    listed = [_row(0x1000 + 0x10 * i, texts=1) for i in range(rows)]
    return {
        "tool": "function_index",
        "image_base": hex(BASE),
        "functions_known": rows + 5,
        "function_sources": {"entry point": 1},
        "undecoded_functions": 0,
        "total": rows,
        "rows": listed,
        "own_functions": {row["function"]: 99 for row in listed[-own:]} if own else {},
        "function_names": {hex(BASE + 0x9000 + i): f"runtime.f{i}" for i in range(20)},
        "other_callees": {hex(BASE + 0x9000 + i): [hex(BASE)] for i in range(20)},
        "absent": {},
    }


def _entry(seq: int, payload: Any, tool: str = "function_index", **more: Any) -> LedgerEntry:
    return build_entry(
        entry_id=format_entry_id(seq),
        seq=seq,
        agent=PIPELINE,
        tool=tool,
        args={},
        server=PIPELINE,
        output=payload if isinstance(payload, str) else json.dumps(payload),
        stage="triage_pack",
        **more,
    )


def _other(seq: int, size: int) -> LedgerEntry:
    return _entry(seq, "x" * size, tool="strings")


class TestTheIndexDisplacesNothingAndIsNotBlanked:
    def test_the_others_are_charged_as_with_no_index(self) -> None:
        index = _entry(2, _answer())
        budget = stored_bytes(index)
        entries = [_other(1, budget - 10), index, _other(3, 10), _other(4, 1)]
        assert hold_to_budget(entries, budget) == 1
        assert [entry.truncated for entry in entries] == [False, False, False, True]
        assert index.structured == _answer()

    def test_no_budget_is_no_bound(self) -> None:
        index = _entry(1, _answer())
        assert hold_to_budget([index], 0) == 0
        assert index.structured == _answer()

    def test_a_larger_one_is_cut_and_counted_and_another_pass_changes_nothing(self) -> None:
        index = _entry(1, _answer(own=5))
        budget = stored_bytes(index) // (2 * INDEX_BUDGETS)
        assert hold_to_budget([index], budget) == 0
        assert stored_bytes(index) <= INDEX_BUDGETS * budget
        assert index.truncated and index.output == json.dumps(index.structured)
        held = index.model_dump()
        assert hold_to_budget([index], budget) == 0
        assert index.model_dump() == held

    def test_the_whole_answer_is_kept_in_the_jobs_store_first(self) -> None:
        kept: dict[str, bytes] = {}

        def put(sha256: str, blob: bytes, _type: str) -> str:
            kept[sha256] = blob
            return f"evidence/{sha256}"

        index = _entry(1, _answer())
        index._spill = EvidenceSpill(put)
        whole = index.output
        hold_to_budget([index], stored_bytes(index) // (2 * INDEX_BUDGETS))
        assert kept == {hashlib.sha256(whole.encode()).hexdigest(): whole.encode()}
        assert len(index.spilled) == 1

    def test_another_tools_index_has_the_same_room_by_its_kind(self) -> None:
        facts = {"v": 1, "kind": "function_index", "reader": "function_table"}
        index = _entry(2, _answer(), tool="routine_table")
        index.server, index.source, index.facts = "a-server", "declared", facts
        budget = stored_bytes(index)
        assert hold_to_budget([_other(1, budget), index], budget) == 0
        assert index.structured == _answer()

    def test_a_table_of_lines_keeps_its_first_lines(self) -> None:
        table = "\n".join(["a head:", *(f"- 0x{i:x}: called by 0, calls 0" for i in range(200))])
        index = _entry(1, {"image_base": hex(BASE), "total": 200, "table": table})
        assert hold_to_budget([index], 2_000 // INDEX_BUDGETS) == 0
        lines = index.structured["table"].split("\n")
        assert table.startswith(index.structured["table"]) and len(lines) > 10
        assert index.structured[LEFT_OUT] == {"table": 201 - len(lines)}

    @pytest.mark.parametrize("payload", [_answer(), "a text that is no answer " * 40])
    def test_only_what_cannot_be_cut_to_the_room_is_dropped(self, payload: Any) -> None:
        index = _entry(1, payload)
        assert hold_to_budget([index], 60 // INDEX_BUDGETS) == 1
        assert index.output == "" and index.truncated

    def test_a_structure_beside_another_answer_is_not_evicted_for_it(self) -> None:
        beside = _entry(1, "prose", tool="other_tool", structured_content={"a": "b" * 100})
        beside.structured, beside.structured_from_server = {"a": "b" * 100}, True
        index = _entry(2, _answer())
        assert fit_structures_to_budget([beside, index], 1_000) == 0
        assert beside.structured is not None

    def test_a_structure_beside_its_prose_shares_its_room(self) -> None:
        answer = _answer(rows=400, own=4)
        kept: dict[str, bytes] = {}
        index = self._beside("prose about the program", answer, kept)
        budget = 4_000
        assert hold_to_budget([index], budget) == 0
        assert stored_bytes(index) + beside_bytes(index) <= INDEX_BUDGETS * budget
        assert index.output == "prose about the program" and index.structured_from_server
        assert index.truncated and index.structured[LEFT_OUT]["rows"] > 0
        assert len(program_map([index]).own()) == 4
        assert [json.loads(blob) for blob in kept.values()] == [answer]

    def test_a_prose_past_the_room_leaves_it_to_the_structure(self) -> None:
        answer = _answer(rows=400)
        kept: dict[str, bytes] = {}
        index = self._beside("p" * 20_000, answer, kept)
        assert hold_to_budget([index], 4_000) == 0
        assert stored_bytes(index) + beside_bytes(index) <= INDEX_BUDGETS * 4_000
        assert index.output == json.dumps(index.structured) and index.structured["rows"]
        assert {len(blob) for blob in kept.values()} == {20_000, len(json.dumps(answer))}

    @pytest.mark.parametrize("structure", [{"a": "b" * 20_000}, _answer(rows=400)])
    def test_a_structure_that_cannot_be_cut_goes_and_its_prose_stays(self, structure: Any) -> None:
        index = self._beside("prose " * 20, structure, {})
        assert hold_to_budget([index], 100) == 0
        assert index.output == "prose " * 20 and index.structured is None

    @staticmethod
    def _beside(prose: str, structure: Any, kept: dict[str, bytes]) -> LedgerEntry:
        def put(sha256: str, blob: bytes, _type: str) -> str:
            kept[sha256] = blob
            return f"evidence/{sha256}"

        index = _entry(1, prose, structured_content=structure)
        assert index.structured_from_server and index.structured == structure
        index._spill = EvidenceSpill(put)
        return index


class TestWhatACutIndexKeeps:
    def test_the_own_functions_then_the_rows_in_rank_order(self) -> None:
        answer = _answer(rows=40, own=4)
        kept = kept_within(answer, 4_000)
        assert kept is not None
        assert len(json.dumps(kept)) <= 4_000
        assert kept["own_functions"] == answer["own_functions"]
        at = [answer["rows"].index(row) for row in kept["rows"]]
        ranked = len(at) - 4
        assert at == [*range(ranked), 36, 37, 38, 39] and ranked > 0
        assert kept["total"] == 40
        assert kept[LEFT_OUT]["rows"] == 40 - len(at)
        named = len(kept["function_names"])
        assert kept[LEFT_OUT].get("function_names", 0) == 20 - named
        assert "the analysis server's function_index tool" in kept["left_out_note"]
        assert len(program_map([_entry(1, kept)]).own()) == 4

    def test_every_reader_sees_that_rows_are_missing(self) -> None:
        index = _entry(1, _answer(rows=40, own=4))
        hold_to_budget([index], 4_000 // INDEX_BUDGETS)
        rows = len(index.structured["rows"])
        assert f"lists {rows} of the 40 functions" in index_sentence(index.id, index.structured)
        text = render_pack([index], 0)
        assert "40 of the 45 functions the run knows hold artefacts of their own" in text
        assert f"{40 - rows} rows not kept in [ev_0001] (evidence byte budget)" in text
        assert "dropped" not in text

    def test_it_is_linear_in_the_rows(self) -> None:
        assert_scales_grown(
            lambda n: (_answer(rows=n, own=n // 4), 60 * n), 500, lambda held: kept_within(*held)
        )

    def test_the_lines_are_linear_in_the_rows(self) -> None:
        assert_scales_grown(
            lambda n: [_entry(1, _answer(rows=n, own=n // 4))],
            100,
            lambda entries: render_pack(entries, 8_000),
        )


class TestTheAnswerIsSaidOnce:
    def test_what_is_empty_is_left_out_and_the_row_reads_the_same(self) -> None:
        whole = _row(0x1000)
        row = compacted({"rows": [whole]})["rows"][0]
        assert set(whole) - set(row) == {"imports", "callers", "indirect"}
        assert row["plain_strings"] == [{"text": "text 1000 0"}]
        assert row["capa"] == whole["capa"]
        assert row_line(row, "ev_0009") == row_line(whole, "ev_0009")

    def test_an_empty_list_under_the_neutral_rule_name_stays(self) -> None:
        row = compacted({"rows": [{"function": "0x1", "rules": []}]})["rows"][0]
        assert row["rules"] == []

    def test_an_answer_with_no_rows_is_as_it_was(self) -> None:
        for answer in ({"error": "no such file"}, "text", None, {"not_read": "no", "rows": None}):
            assert compacted(answer) == answer
