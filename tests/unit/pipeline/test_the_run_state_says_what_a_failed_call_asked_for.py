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
            f"{FAILED_CALLS}: decompile 0x402000 [ev_0003], 0x401000 [ev_0001] ×2 (static)"
        )

    def test_the_newest_are_told_and_the_rest_counted_with_their_lowest_entry(self) -> None:
        rows = [
            _entry(f"t{n}", "boom", n, agent=f"a{n % 3}", ok=False, error="boom")
            for n in range(2, 60)
        ]
        line = self._block(*reversed(rows))
        assert line.endswith("; 54 more, the first [ev_0002]")
        assert all(f"[ev_{n:04d}]" in line for n in range(56, 60))

    def test_one_whose_equal_call_a_later_entry_answers_falls_out(self) -> None:
        assert "no answer" in FAILED_CALLS
        asked = {"address": "0x401000"}
        again = _entry("decompile", "int f();", 3, agent="static", args=asked)
        other = _entry("decompile", "int g();", 4, agent="static", args={"address": "0x402000"})
        assert self._block(self._failed(2, **asked), again) == ""
        assert "0x401000 [ev_0002]" in self._block(self._failed(2, **asked), other)
        assert "0x401000 [ev_0005]" in self._block(again, self._failed(5, **asked))

    def test_a_path_stands_by_its_name_and_a_secret_is_not_written(self) -> None:
        secret = "-".join(("Xy", "12345"))
        line = self._block(
            self._failed(
                1,
                path="/home/some one/in/a.zip",
                password=secret,
                command="list /srv/jobs/7/b.bin",
                pattern="\\d+\\.\\d+",
                files=["C:\\Users\\x\\c.txt"],
            )
        )
        assert "a.zip, list b.bin, " in line and "c.txt" in line and "d+" in line
        assert not any(one in line for one in (secret, "some", "srv", "Users"))

    def test_parts_carved_from_the_sample_are_told_apart(self) -> None:
        carved = [f"/work/carved/{SHA256}/body_0x{n}000.zip" for n in (1, 2)]
        line = self._block(*(self._failed(n, path=one) for n, one in enumerate(carved, 1)))
        assert "body_0x2000.zip [ev_0002], body_0x1000.zip [ev_0001]" in line
        assert SHA256 not in line and "×" not in line

    def test_each_of_two_paths_stands_by_its_name(self) -> None:
        line = self._block(self._failed(1, command="/home/u v/a.zip and /etc/p/q.txt"))
        assert "a.zip and q.txt [ev_0001]" in line

    def test_a_credential_within_a_text_is_masked(self) -> None:
        secret = "-".join(("Xy", "12345"))
        line = self._block(self._failed(1, url=f"https://user:{secret}@host.example/a"))
        assert "host.example" in line and secret not in line

    @pytest.mark.parametrize("flag", ["--password", "--api-key"])
    def test_a_credential_behind_a_flag_is_masked(self, flag: str) -> None:
        secret = "-".join(("Xy", "12345"))
        line = self._block(
            self._failed(1, command=f"fetch {flag} {secret} host.example"),
            self._failed(2, args=["get", flag, secret, "other.example"]),
        )
        assert "fetch" in line and "host.example" in line and "get" in line
        assert secret not in line

    def test_calls_written_alike_whose_texts_differ_are_two(self) -> None:
        line = self._block(
            *(self._failed(n, path=f"/w/carved/{one}/body.bin") for n, one in enumerate("ab", 1))
        )
        assert "body.bin [ev_0002], body.bin [ev_0001] (static)" in line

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

    def test_where_not_all_addresses_fit_the_counts_stand_alone(self) -> None:
        many = dict.fromkeys(range(0x140001000, 0x140001000 + 30 * 16, 16), ("ev_0001",))
        line = run_state._code_read_line(run_state.Listed(many, {0x500: ("ev_0002",)}))
        assert line == "functions whose code this run holds, 30 whole; 1 in part"
