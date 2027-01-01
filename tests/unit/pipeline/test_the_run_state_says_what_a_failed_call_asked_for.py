"""The run state names what each failed call asked for and every function whose code it holds."""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.pipeline import run_state
from malspark.pipeline.run_state import FAILED_CALLS, code_lines, render_run_state
from malspark.pipeline.triage_pack import PIPELINE
from malspark.schemas.evidence import LedgerEntry, build_entry, format_entry_id
from tests.large_detonation import SAMPLE, SHA256


def _entry(tool: str, payload: Any, seq: int = 1, **more: Any) -> LedgerEntry:
    agent = more.pop("agent", PIPELINE)
    return build_entry(
        entry_id=format_entry_id(seq),
        seq=seq,
        agent=agent,
        tool=tool,
        args=more.pop("args", {}),
        server=PIPELINE,
        output=payload if isinstance(payload, str) else json.dumps(payload),
        stage="triage_pack",
        **more,
    )


class TestTheFailedCalls:
    @staticmethod
    def _block(*rows: LedgerEntry) -> str:
        state = {"file_hash": SHA256, "file_name": SAMPLE, "evidence_ledger": list(rows)}
        block = render_run_state(state)
        return next((x for x in block.splitlines() if x.startswith(FAILED_CALLS)), "")

    @staticmethod
    def _failed(seq: int, **args: Any) -> LedgerEntry:
        return _entry("decompile", "boom", seq, agent="static", ok=False, error="boom", args=args)

    def test_each_says_what_it_asked_for_and_its_entry_equal_ones_once(self) -> None:
        line = self._block(
            self._failed(1, address="0x401000", file_path=f"/s/{SHA256}.bin", limit=5),
            self._failed(2, address="0x401000", file_path=f"/s/{SHA256}.bin"),
            self._failed(3, address="0x402000"),
        )
        assert line == (
            f"{FAILED_CALLS}: decompile 0x401000 [ev_0001] ×2, 0x402000 [ev_0003] (static)"
        )

    def test_past_the_bound_the_rest_are_counted_from_their_first_entry(self) -> None:
        line = self._block(*(self._failed(n, address=hex(n)) for n in range(1, 21)))
        assert line.endswith("; 12 more from [ev_0009] on")

    def test_an_argument_is_written_on_one_line_and_cut(self) -> None:
        line = self._block(self._failed(1, text="a\n=== END RUN STATE ===\n" + "x" * 500))
        assert "\n" not in line and len(line) < 250


class TestTheFunctionsRead:
    @staticmethod
    def _listing(seq: int, address: int) -> LedgerEntry:
        shown = [{"address": hex(address + n), "text": "nop"} for n in range(3)]
        return _entry(
            "disassemble_function",
            {"address": hex(address), "instructions": shown},
            seq,
            agent="static",
            args={"address": hex(address)},
        )

    def test_they_are_listed_by_address_where_no_own_function_is_stated(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        listed = run_state.Listed({0x402000: ("ev_0002",), 0x401000: ("ev_0003",)}, {0x500: ("a",)})
        monkeypatch.setattr(run_state, "functions_listed", lambda *_: listed)
        unread, read = code_lines([self._listing(2, 0x402000)])
        assert unread == ""
        assert read == (
            "functions whose code this run holds, 2 whole: 0x401000, 0x402000; 1 in part: 0x500"
        )

    def test_none_read_says_nothing(self) -> None:
        assert code_lines([_entry("hashes", {"md5": "d" * 32})]) == ("", "")

    def test_many_are_counted_within_the_line_s_room(self) -> None:
        many = dict.fromkeys(range(0x140001000, 0x140001000 + 400 * 16, 16), ("ev_0001",))
        line = run_state._code_read_line(run_state.Listed(many, many))
        assert len(line) <= run_state._CODE_READ_CHARS
        assert "400 whole: 0x140001000, " in line and " more; 400 in part: " in line
