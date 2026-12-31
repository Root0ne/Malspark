"""The program's own code nobody read is put to an analyst that reads code, once.

Where the file's own function table states which functions are the program's,
the question about unread functions lists every one of them no listing of any
analyst of the job holds, called by a read routine or not. The run state and
the report's limitations state the same count. Where no call is known at all,
the functions the index lists stand in.

Every address, name and value here is made up for the test.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from malspark.agents.base_agent import BaseAnalyst, current_run_state
from malspark.agents.callees_question import (
    CALLEES_SHOWN,
    FROM_CALLS,
    FROM_INDEX,
    FROM_OWN_CODE,
    HEADS_FOR_IDLE,
    HEADS_KEPT,
    INDEX_IN_PART,
    NOT_RUN_NO_CALLS,
    UNREAD_CALLEES_CODE,
    CalleesFound,
    CalleeToRead,
    callees_asked_record,
    callees_to_read,
    unread_callees_violation,
)
from malspark.agents.function_callees import unread_callees
from malspark.agents.own_code import (
    LINE_CHARS,
    functions_listed,
    own_code,
    own_code_line,
    own_code_of_ledger,
)
from malspark.analysis.program_map import program_map
from malspark.pipeline.run_state import render_run_state
from malspark.reporting.limitation_inventory import CODE, build_inventory, inventory_rows
from malspark.reporting.models import MalwareReport
from malspark.schemas.evidence import LedgerEntry
from malspark.schemas.isr_models import AgentISR, ClaimEvidence
from tests.linear_cost import assert_scales

BASE = 0x400000
MAIN = BASE + 0x1000
BIG = BASE + 0x2000  # many artefacts, called by nobody known
WIDE = BASE + 0x3000  # few artefacts, much code
SMALL = BASE + 0x4000  # few artefacts, little code
PLAIN = BASE + 0x5000  # nothing tied to it
RUNTIME = BASE + 0x8000  # the table names it as not the program's
UNNAMED = BASE + 0x9000  # the table does not name it
SECRET = "EvilConfigName"

OWN = {MAIN: 0x200, BIG: 0x100, WIDE: 0x900, SMALL: 0x40, PLAIN: 0x80}
DIRECT = {MAIN: 5, BIG: 20, WIDE: 3, SMALL: 2}


def _index(
    own: dict[int, int] | None = None,
    direct: dict[int, int] | None = None,
    calls: dict[int, list[int]] | None = None,
    names: dict[int, str] | None = None,
    **more: Any,
) -> LedgerEntry:
    data: dict[str, Any] = {
        "image_base": hex(BASE),
        "rows": [
            {"function": hex(a), "offset": hex(a - BASE), "direct": n, "name": f"{SECRET}.f{a:x}"}
            for a, n in (DIRECT if direct is None else direct).items()
        ],
        "other_callees": {hex(a): [hex(c) for c in cs] for a, cs in (calls or {}).items()},
        "own_functions": {hex(a): size for a, size in (OWN if own is None else own).items()},
        "function_names": {
            hex(a): name for a, name in (names or {PLAIN: "p", RUNTIME: "runtime.x"}).items()
        },
        **more,
    }
    return LedgerEntry(
        id="ev_0002", seq=2, agent="pipeline", tool="function_index", output=json.dumps(data)
    )


def _decompile(entry: str, address: int, *calls: int, agent: str = "reader") -> LedgerEntry:
    body = "".join(f"  FUN_{c:x}();\n" for c in calls)
    return LedgerEntry(
        id=entry,
        seq=int(entry[3:]),
        agent=agent,
        tool="decompile_function",
        args={"address": hex(address)},
        output=f"\nvoid FUN_{address:x}(void)\n\n{{\n{body}  return;\n}}\n",
    )


def _shown(entry: str, start: int, end: int, step: int = 4, **more: Any) -> LedgerEntry:
    """A listing of the instructions at ``start`` up to ``end``, one each ``step`` bytes."""
    lines = [f"{hex(at)}      mov eax, ebx" for at in range(start, end, step)]
    return LedgerEntry(
        id=entry,
        seq=int(entry[3:]),
        agent=more.pop("agent", "reader"),
        tool="disassemble_bytes",
        args={"start_address": hex(start), "length": end - start},
        output="\n".join(lines),
        **more,
    )


def _found(*entries: LedgerEntry, pack: LedgerEntry | None = None, **kw: Any) -> CalleesFound:
    return callees_to_read((), list(entries), [pack or _index()], **kw)


def _addresses(found: CalleesFound) -> list[int]:
    return [c.address for c in found.ranked]


class TestTheList:
    def test_every_own_function_no_listing_holds_is_listed_called_or_not(self) -> None:
        found = _found(_decompile("ev_0003", MAIN))

        assert found.source == FROM_OWN_CODE
        # By artefacts (power of two), then size, then address.
        assert _addresses(found) == [BIG, WIDE, SMALL, PLAIN]
        assert (found.own_stated, found.own_read) == (5, 1)

    def test_a_function_another_analyst_read_is_not_listed(self) -> None:
        other = _decompile("ev_0009", BIG, agent="another")

        found = _found(_decompile("ev_0003", MAIN), job=[other])

        assert _addresses(found) == [WIDE, SMALL, PLAIN]
        assert found.own_read == 2

    def test_nothing_is_asked_when_all_of_it_is_read(self) -> None:
        found = _found(*(_decompile(f"ev_{n:04}", a) for n, a in enumerate(OWN, 3)))

        assert found.ranked == () and found.not_run == ""
        assert unread_callees_violation(found) is None

    def test_an_own_callee_keeps_its_caller_beside_what_the_index_ties_to_it(self) -> None:
        found = _found(_decompile("ev_0003", MAIN, WIDE))

        reasons = {c.address: c.reason() for c in found.ranked}
        assert reasons[WIDE].startswith("3 artefact(s); 2304 bytes; called by 0x401000")
        assert reasons[BIG] == "20 artefact(s); 256 bytes"
        assert reasons[PLAIN] == "128 bytes"

    def test_a_function_the_table_names_as_another_s_is_left_out_and_counted(self) -> None:
        found = _found(_decompile("ev_0003", MAIN, RUNTIME, UNNAMED))

        assert RUNTIME not in _addresses(found)
        assert _addresses(found)[-1] == UNNAMED
        assert found.library == 1
        message = unread_callees_violation(found).message  # type: ignore[union-attr]
        assert "Left out: 1 function(s)" in message
        assert "nor 1 other function(s) around the routines you read" in message

    def test_what_another_analyst_was_asked_about_stands_last(self) -> None:
        found = _found(_decompile("ev_0003", MAIN), put_to_others={BIG})

        assert _addresses(found) == [WIDE, SMALL, PLAIN, BIG]
        assert found.put_before == 1
        message = unread_callees_violation(found).message  # type: ignore[union-attr]
        assert "The last was put to another analyst too." in message

    def test_the_texts_of_a_table_are_counted_once(self) -> None:
        # ``direct`` holds the texts of the tables a row lists already.
        table = {"at": "0x500000", "entries": 90, "texts": [f"t{n}" for n in range(90)]}
        rows = [
            {"function": hex(SMALL), "direct": 92, "text_tables": [table]},
            {"function": hex(BIG), "direct": 130},
        ]

        found = _found(_decompile("ev_0003", MAIN), pack=_index(rows=rows))

        assert _addresses(found)[:2] == [BIG, SMALL]
        assert {c.address: c.artefacts for c in found.ranked}[SMALL] == 92

    def test_one_not_listed_whole_is_said_so_and_never_not_listed(self) -> None:
        found = _found(_decompile("ev_0003", MAIN), _shown("ev_0004", BIG, BIG + 0x40))

        assert _addresses(found) == [BIG, WIDE, SMALL, PLAIN]
        message = unread_callees_violation(found).message  # type: ignore[union-attr]
        assert message.startswith("No answer read as code holds 3 of the 5 functions")
        assert "program's own code; 1 more is not listed whole. Ranked" in message
        assert "0x402000 (20 artefact(s); 256 bytes; not listed whole, see [ev_0004])" in message

    def test_with_only_parts_left_nothing_is_called_not_listed(self) -> None:
        read = [_decompile(f"ev_{n:04}", a) for n, a in enumerate(OWN, 3) if a != BIG]

        found = _found(*read, _shown("ev_0010", BIG, BIG + 8))

        message = unread_callees_violation(found).message  # type: ignore[union-attr]
        assert "No listing" not in message
        assert message.startswith("1 function(s) of the program's own code or around")

    def test_with_every_own_function_read_the_others_are_counted_alone(self) -> None:
        read = [_decompile(f"ev_{n:04}", a, UNNAMED) for n, a in enumerate(OWN, 3)]

        message = unread_callees_violation(_found(*read)).message  # type: ignore[union-attr]

        assert message.startswith(
            "No answer read as code holds 1 function(s) around the routines you read. Ranked"
        )

    def test_the_order_is_said_where_the_program_s_own_stand_first(self) -> None:
        found = _found(_decompile("ev_0003", MAIN, UNNAMED))

        message = unread_callees_violation(found).message  # type: ignore[union-attr]
        assert "The program's own first, each by artefacts" in message


class TestWhatAListingHolds:
    def _listed(self, entry: LedgerEntry) -> set[int]:
        return set(functions_listed(program_map([_index()]), [entry]).whole)

    def _in_part(self, *entries: LedgerEntry, pack: LedgerEntry | None = None) -> set[int]:
        listed = functions_listed(program_map([pack or _index()]), entries)
        assert not set(listed.whole) & set(listed.in_part)
        return set(listed.in_part)

    def test_an_address_inside_a_function_and_an_offset_are_of_that_function(self) -> None:
        inside = LedgerEntry(
            id="ev_0003",
            tool="decompile_function",
            args={"address": hex(WIDE + 0x500 - BASE)},
            output="void renamed(void)\n{\n  return;\n}\n",
        )

        assert self._listed(inside) == {WIDE}

    def test_a_number_of_bytes_is_a_listing_in_part(self) -> None:
        part = _shown("ev_0003", WIDE, WIDE + 48)

        assert self._listed(part) == set()
        assert self._in_part(part) == {WIDE}
        assert self._in_part(_shown("ev_0003", WIDE + 0x100, WIDE + 0x130)) == {WIDE}

    def test_ranges_that_cover_the_stated_size_are_a_whole_listing(self) -> None:
        first = _shown("ev_0003", BIG, BIG + 0x80)
        # Its last instruction is the function's last byte.
        second = _shown("ev_0004", BIG + 0x80, BIG + 0x100, 1)
        short = _shown("ev_0005", BIG + 0x80, BIG + 0xF0)
        index = program_map([_index()])

        assert functions_listed(index, [first, second]).whole == {BIG: ("ev_0003", "ev_0004")}
        assert functions_listed(index, [first, short]).in_part == {BIG: ("ev_0003", "ev_0005")}
        gap = _shown("ev_0004", BIG + 0xA0, BIG + 0x100, 1)
        assert self._in_part(first, gap) == {BIG}

    def test_a_range_that_runs_on_shows_the_next_function_in_part(self) -> None:
        over = _shown("ev_0003", SMALL, PLAIN + 0x20, 8)

        assert self._listed(over) == {SMALL}
        assert self._in_part(over) == {PLAIN}

    def test_a_range_is_never_whole_where_the_index_states_no_size(self) -> None:
        unsized = _index(own={}, direct={BIG: 20})

        assert self._in_part(_shown("ev_0003", BIG, BIG + 0x200), pack=unsized) == {BIG}

    def test_an_undeclared_listing_of_no_stated_extent_is_read_as_a_range(self) -> None:
        def listing(at: int) -> LedgerEntry:
            return LedgerEntry(
                id="ev_0003", tool="acme_disassembly", args={"address": hex(at)}, output="push rbp"
            )

        assert self._listed(listing(WIDE)) == set()
        assert self._in_part(listing(WIDE)) == {WIDE}
        assert self._in_part(listing(WIDE + 8)) == {WIDE}

    @pytest.mark.parametrize("written", ["FUN_00402000", "sub_402000", "fcn.00402000", "402000h"])
    def test_an_address_written_as_a_name_or_with_a_suffix_is_read(self, written: str) -> None:
        def asked(tool: str, output: str) -> LedgerEntry:
            return LedgerEntry(id="ev_0003", tool=tool, args={"address": written}, output=output)

        ended = _asm(BIG, *["mov eax, ebx"] * 63, "ret")
        assert self._listed(asked("disassemble_function", ended)) == {BIG}
        assert self._listed(asked("decompile_function", "void x(void)\n{\n}\n")) == {BIG}
        assert self._in_part(asked("acme_disassembly", "push rbp")) == {BIG}

    def test_a_caller_s_listing_and_an_error_hold_nothing_of_it(self) -> None:
        failed = _decompile("ev_0004", BIG).model_copy(update={"ok": False})

        assert self._listed(_decompile("ev_0003", MAIN, BIG)) == {MAIN}
        assert self._listed(failed) == set()

    def test_a_listing_the_budget_blanked_was_read(self) -> None:
        blanked = _decompile("ev_0003", BIG).model_copy(update={"output": "", "truncated": True})

        assert self._listed(blanked) == {BIG}

    def test_a_listing_asked_for_by_the_table_s_name_is_of_that_function(self) -> None:
        named = LedgerEntry(
            id="ev_0003",
            tool="decompile_function",
            args={"name": f"{SECRET}.f{BIG:x}"},
            output="void x(void)\n{\n}\n",
        )

        assert self._listed(named) == {BIG}

    def test_a_listing_of_a_file_the_run_produced_is_not_the_sample_s(self) -> None:
        carved = _decompile("ev_0003", BIG)
        carved.args["carved_path"] = "/x/carved.bin"

        assert self._listed(carved) == set()

    @pytest.mark.parametrize(
        ("program", "of_the_sample"),
        [
            ("other.exe", False),
            ("/work/other.exe", False),
            ("ab.exe", True),
            ("/ghidra/ab.exe", True),
            ("", True),
        ],
    )
    def test_a_listing_of_another_program_is_not_the_sample_s(
        self, program: str, of_the_sample: bool
    ) -> None:
        identity = LedgerEntry(
            id="ev_0001",
            seq=1,
            agent="pipeline",
            tool="identify_file",
            facts={"v": 1, "kind": "identity", "arguments": {"path": "path"}},
            args={"path": "/samples/ab.exe"},
            output='{"category": "executable"}',
        )
        read = _decompile("ev_0003", BIG)
        read.args["program"] = program
        read.facts = {"v": 1, "kind": "decompile", "arguments": {"program": "program"}}
        rest = _decompile("ev_0004", MAIN)

        code = own_code_of_ledger([identity, _index(), read, rest])
        asked = callees_to_read((), [read, rest], [identity, _index()])

        assert (BIG in {f.function.address for f in code.read()}) is of_the_sample
        assert (BIG not in _addresses(asked)) is of_the_sample
        # Where nothing names the sample, no program is known to be another.
        assert BIG in {f.function.address for f in own_code_of_ledger([_index(), read]).read()}


def _answered(tool: str, output: str, at: int = BIG, **args: Any) -> LedgerEntry:
    """An answer to ``tool`` about the function at ``at``, ``args`` beside the address."""
    return LedgerEntry(id="ev_0003", tool=tool, args={"address": hex(at), **args}, output=output)


def _asm(start: int, *said: str, step: int = 4) -> str:
    return "\n".join(f"{hex(start + step * n)}      {line}" for n, line in enumerate(said))


class TestAnAnswerThatHoldsLessThanTheFunction:
    """Every form in which an answer to a call for a whole function is not all of it."""

    PSEUDO = "void f(void)\n{\n  a = 1;\n  if (a) {\n    g();\n  }\n  return;\n}\n"
    LED = "00402000  int f(int x)\n00402004      a = 1\n00402009      return a\n"

    def _state(self, *entries: LedgerEntry, at: int = BIG) -> str:
        listed = functions_listed(program_map([_index()]), entries)
        return "listed" if at in listed.whole else "in part" if at in listed.in_part else "not"

    def test_a_member_the_answer_guardrail_cut_is_listed_in_part(self) -> None:
        def batch(kept: str, **row: int) -> LedgerEntry:
            answer: dict[str, Any] = {hex(BIG): kept, hex(WIDE): self.PSEUDO}
            answer |= {"shortened": {f"/{hex(BIG)}": row}, "truncated": True}
            both = f"{hex(BIG)},{hex(WIDE)}"
            return LedgerEntry(
                id="ev_0003",
                tool="batch_decompile",
                args={"functions": both},
                output=json.dumps(answer),
                truncated=True,
                chars_dropped=900,
            )

        cut = batch("void f(void)", kept_chars=12, omitted_chars=900)
        assert self._state(cut) == "in part"
        assert self._state(cut, at=WIDE) == "listed"
        assert self._state(batch("", kept_chars=0, omitted_chars=912)) == "not"

    def test_a_member_reported_as_an_error_lists_nothing(self) -> None:
        answer = {hex(BIG): "Error: no function", hex(WIDE): self.PSEUDO}
        batch = LedgerEntry(id="ev_0003", tool="batch_decompile", output=json.dumps(answer))

        assert self._state(batch) == "not"
        assert self._state(batch, at=WIDE) == "listed"

    def test_a_listing_cut_as_text_is_listed_in_part(self) -> None:
        cut = _answered("decompile_function", self.PSEUDO[:40]).model_copy(
            update={"truncated": True, "chars_dropped": 60}
        )

        assert self._state(cut) == "in part"

    def test_a_body_opened_and_not_closed_is_listed_in_part(self) -> None:
        # The tool pages by itself: the call says nothing of it.
        assert self._state(_answered("decompile_function", self.PSEUDO[:40])) == "in part"
        quoted = 'void f(void)\n{\n  // a "{"\n  g("{", \'{\'); /* { */\n}\n'
        assert self._state(_answered("decompile_function", quoted)) == "listed"

    def test_a_page_is_the_whole_listing_only_where_it_shows_the_end(self) -> None:
        def page(output: str, **args: Any) -> str:
            return self._state(_answered("decompile_function", output, **args))

        assert page(self.PSEUDO, page_size=8) == "listed"
        assert page(self.PSEUDO, page_size=500, cursor="") == "listed"
        assert page("a = 1;\nb = 2;\n", max_lines=2) == "in part"
        assert page(self.LED, max_lines=3) == "in part"
        assert page(self.LED, max_lines=30) == "listed"
        assert page(self.PSEUDO, cursor="abc") == "in part"

    def test_pages_that_run_on_from_each_other_to_the_end_are_the_whole_listing(self) -> None:
        lines = self.PSEUDO.splitlines(keepends=True)

        def page(entry: str, at: int, count: int = 4) -> LedgerEntry:
            text = "".join(lines[at : at + count])
            asked = {"cursor": str(at) if at else "", "page_size": count}
            return _answered("decompile_function", text, **asked).model_copy(update={"id": entry})

        first, second = page("ev_0003", 0), page("ev_0004", 4)
        assert functions_listed(program_map([_index()]), [second, first]).whole == {
            BIG: ("ev_0004", "ev_0003")
        }
        assert self._state(first) == self._state(second) == "in part"
        assert self._state(first, page("ev_0004", 5)) == "in part"

    def test_a_page_of_a_disassembly_is_read_as_the_instructions_it_shows(self) -> None:
        def page(count: int) -> LedgerEntry:
            said = ["mov eax, ebx"] * (count - 1) + ["ret"]
            return _answered("disassemble_function", _asm(SMALL, *said), SMALL, page_size=count)

        assert self._state(page(8), at=SMALL) == "in part"
        # Braces around an operand close no body.
        pushes = _asm(BIG, *["push {r4, lr}"] * 8)
        assert self._state(_answered("disassemble_function", pushes, page_size=8)) == "in part"
        # As many as the call allowed, and the last of them ends the function.
        assert self._state(page(16), at=SMALL) == "listed"

    def test_a_whole_listing_that_leaves_out_the_start_or_the_end_is_in_part(self) -> None:
        def listing(start: int, count: int, at: int = SMALL) -> str:
            shown = _asm(start, *["mov eax, ebx"] * count)
            return self._state(_answered("disassemble_function", shown, at), at=SMALL)

        assert listing(SMALL, 16) == "listed"
        # Code runs on from the last one, so what is left is no padding.
        assert listing(SMALL, 10) == "in part"
        assert listing(SMALL, 1) == "in part"
        assert listing(SMALL + 0x20, 8, at=SMALL + 0x20) == "in part"

    def test_what_pads_a_function_to_the_next_one_is_no_code_left_out(self) -> None:
        ended = _asm(SMALL, *["mov eax, ebx"] * 9, "ret")

        assert self._state(_answered("disassemble_function", ended, SMALL), at=SMALL) == "listed"

    @pytest.mark.parametrize(
        ("row", "all_of_it"),
        [
            (lambda at: {"address": at, "opcode": "mov eax, ebx"}, "listed"),
            (
                lambda at: {"segment": ".text", "address": hex(at), "instruction": "mov eax, ebx"},
                "listed",
            ),
            # No address is read at the head of the line, so nothing proves the end.
            (lambda at: {"instruction": "mov eax, ebx", "address": hex(at)}, "in part"),
            (lambda at: f"mov eax, ebx ; {at}", "in part"),
        ],
    )
    def test_a_disassembly_is_whole_only_by_the_addresses_it_shows(
        self, row: Any, all_of_it: str
    ) -> None:
        def listed(count: int) -> str:
            rows = json.dumps({"lines": [row(WIDE + 4 * n) for n in range(count)]})
            return self._state(_answered("acme_disassemble_function", rows, WIDE), at=WIDE)

        assert listed(16) == "in part"
        assert listed(0x900 // 4) == all_of_it

    @pytest.mark.parametrize(
        ("last", "state"),
        [
            ("Next page: offset=8", "in part"),
            ("... (120 more lines, next page: offset=3)", "in part"),
            ("4 more instructions, use offset=12", "in part"),
            ("lines 1-40 of 120", "in part"),
            ("--More--\n```", "in part"),
            ("next_offset: null", "listed"),
            ("0 more lines", "listed"),
            ("lines 81-120 of 120", "listed"),
        ],
    )
    def test_a_last_line_that_says_more_follows_speaks_against_the_whole(
        self, last: str, state: str
    ) -> None:
        # No size is stated for the function, so nothing else tells.
        at = UNNAMED
        for tool, text in (
            ("acme_disassemble_function", _asm(at, *["mov eax, ebx"] * 8, "ret")),
            ("acme_decompile_function", self.PSEUDO),
        ):
            assert self._state(_answered(tool, f"{text}\n{last}\n", at), at=at) == state

    def test_a_symbol_named_like_a_next_page_says_nothing(self) -> None:
        body = self.PSEUDO.replace("return;", "return next_offset;")

        assert self._state(_answered("decompile_function", body)) == "listed"

    def test_a_neighbour_s_listing_that_runs_on_shows_this_function_too(self) -> None:
        # The first function ends where the second one starts.
        index = _index(own={BIG: 0x20, BIG + 0x20: 0x20}, direct={})
        through = _answered("disassemble_function", _asm(BIG, *["mov eax, ebx"] * 15, "ret"))

        listed = functions_listed(program_map([index]), [through])

        assert listed.whole == {BIG: ("ev_0003",), BIG + 0x20: ("ev_0003",)}

    @pytest.mark.parametrize("tool", ["acme_disassemble_function", "decompile_function"])
    def test_an_empty_answer_lists_nothing(self, tool: str) -> None:
        assert self._state(_answered(tool, "")) == self._state(_answered(tool, " \n")) == "not"

    @pytest.mark.parametrize(
        "line",
        [
            "invalid",
            "(bad)",
            "??",
            "ff ff      invalid",
            "fe      (bad)",
            ".byte 0xff",
            "db 0ffh",
            "ff 25 00 10  |.%..|",
        ],
    )
    def test_lines_that_show_no_instruction_are_no_code(self, line: str) -> None:
        shown = _asm(SMALL, *[line] * 64, step=1)

        for tool in ("disassemble", "disassemble_function"):
            assert self._state(_answered(tool, shown, SMALL), at=SMALL) == "not"

    @pytest.mark.parametrize(
        "output",
        [
            "Failed to read 0x402000",
            '{"success": true}',
            '{"error": "function not found", "address": "0x402000"}',
            '{"success": false, "address": "0x402000", "code": null}',
            '{"results": [{"address": "0x402000", "name": "main", "code": null, "error": "x y"}]}',
            '{"status": "ok", "count": 1, "results": [{"address": "0x402000", "error": "late"}]}',
            '[{"address": "0x402000", "error": "timeout"}]',
            '[{"address": "0x402000", "name": "main", "code": ""}]',
            '{"0x402000": {"error": "timeout"}}',
        ],
    )
    def test_an_answer_that_proves_it_shows_no_code_lists_nothing(self, output: str) -> None:
        for tool in ("disassemble", "disassemble_function", "decompile_function"):
            assert self._state(_answered(tool, output)) == "not"
        question = unread_callees_violation(
            _found(_decompile("ev_0009", MAIN), _answered("disassemble", output))
        )
        assert question is not None and "ev_0003" not in question.message

    @pytest.mark.parametrize(
        "output",
        [
            '{"success": true, "start_address": "00402000", "message": "Disassembled 24 byte(s)"}',
            "<log>\n[ERROR] Cannot find function in 0x00402000\n</log>\n",
            "0x402000: no function here",
            "This call was made already, with the same answer; see ev_0007",
            "decompilation failed",
            "HTTP 500",
            "status=error",
            "429 Too Many Requests",
            "rate limit exceeded; try again later;",
            "Error in FUN_00403000 (bad)",
            '[{"address": "0x402000", "name": "main", "size": 120}]',
            "\n".join(f"{hex(BIG + n)}  Push ebx" for n in range(20)),
            "0: iload_0\n1: iload_1\n2: iadd\n3: ireturn",
            "IL_0000: ldarg.0\nIL_0001: ldarg.1\nIL_0005: ret",
            "error_handler:\n  push ebx\n  ret",
            pytest.param("push rbp\n" * 400, id="a long run of one line"),
        ],
    )
    def test_any_other_answer_is_not_listed_whole_whatever_it_says(self, output: str) -> None:
        for tool in ("disassemble", "disassemble_function", "decompile_function"):
            assert self._state(_answered(tool, output)) == "in part"
            assert self._state(_answered(tool, output), at=WIDE) == "not"
        question = unread_callees_violation(
            _found(_decompile("ev_0009", MAIN), _answered("disassemble", output))
        )
        assert question is not None and "not listed whole, see [ev_0003]" in question.message

    @pytest.mark.parametrize(
        "page",
        [
            "  iVar1 = FUN_00403000(param_1);\n  if (iVar1) {\n    g();\n  }\n",
            "  FUN_00403000(param_1);\n  if (a) {\n    g();\n  }\n",
            "  return FUN_00403000(param_1);\n",
            "00402000    int32_t rax = sub_403000(arg1)\n00402004    return rax\n",
            "00402000    int32_t sub_403000(int32_t a)\n00402004        a = 1\n"
            "00402008        return a\n",
        ],
    )
    def test_a_call_in_a_body_is_not_the_function_listed(self, page: str) -> None:
        for args in ({"offset": 40}, {}):
            entry = _answered("decompile_function", page, **args)
            assert self._state(entry, at=WIDE) == "not"
            assert self._state(entry) != "not"
        by_name = LedgerEntry(
            id="ev_0003", tool="decompile_function", args={"name": "q", "offset": 40}, output=page
        )
        assert self._state(by_name, at=WIDE) == "not"

    def test_pages_whose_first_line_is_a_call_make_the_whole_listing(self) -> None:
        text = "void f(void)\n{\n  a = FUN_00403000(b);\n  FUN_00403000(a);\n  return;\n}\n"
        lines = text.splitlines(keepends=True)
        pages = [
            _answered(
                "decompile_function", "".join(lines[at : at + 2]), offset=at, limit=2
            ).model_copy(update={"id": f"ev_{at + 3:04}"})
            for at in (0, 2, 4)
        ]

        listed = functions_listed(program_map([_index()]), pages)

        assert set(listed.whole) == {BIG} and not listed.in_part

    @pytest.mark.parametrize(
        ("first", "start"),
        [
            ("void FUN_00403000(int a,\n                  int b)\n", WIDE),
            ("/* 0x3000 f */\nundefined8 * __fastcall\nFUN_00403000(void)\n\n", WIDE),
            ("function fcn.00403000 () ", WIDE),
            ("FUN_00403000(void)\n", BIG),
            ("else if (FUN_00403000(x)) ", BIG),
        ],
    )
    def test_the_start_is_read_from_a_signature_alone(self, first: str, start: int) -> None:
        entry = _answered("decompile_function", first + "{\n  return;\n}\n")

        assert self._state(entry, at=start) != "not"
        assert self._state(entry, at=BIG if start == WIDE else WIDE) == "not"

    def test_a_listing_with_a_gap_or_a_mark_of_a_cut_is_not_whole(self) -> None:
        said = ["mov eax, ebx"] * 63 + ["ret"]
        lines = _asm(BIG, *said).splitlines()

        def shown(*text: str, at: int = BIG, **args: Any) -> str:
            return self._state(
                _answered("disassemble_function", "\n".join(text), at, **args), at=at
            )

        assert shown(*lines) == "listed"
        assert shown(*lines[:10], *lines[-10:]) == "in part"
        assert shown(*lines[:10], "... 40 lines omitted ...", *lines[-10:]) == "in part"
        # What aligns the code behind a jump may be left out, behind any other line it is code.
        aligned = [*lines[:4], f"{hex(BIG + 0x10)}  jmp 0x402024", *lines[8:]]
        assert shown(*aligned) == "listed"
        assert shown(*aligned[:4], f"{hex(BIG + 0x10)}  mov eax, ebx", *lines[8:]) == "in part"
        assert shown(*aligned[:5], *lines[9:]) == "in part"
        # Without a stated size nothing but the lines themselves tells.
        unsized = _asm(UNNAMED, *said).splitlines()
        assert shown(*unsized, at=UNNAMED) == "listed"
        assert shown(*unsized[:-1], at=UNNAMED) == "in part"
        assert shown(*unsized[:20], *unsized[30:], at=UNNAMED) == "in part"
        assert shown(*unsized[:20], "...", *unsized[20:], at=UNNAMED) == "in part"
        assert shown(*unsized, at=UNNAMED, limit=64) == "in part"
        assert shown(*unsized[:-1], f"{hex(UNNAMED + 252)}  call 0x1", at=UNNAMED) == "in part"

    @pytest.mark.parametrize(
        ("change", "state"),
        [
            (lambda t: t.replace("  if", "[... 1200 characters truncated ...]\n  if"), "in part"),
            (lambda t: t.replace("  if", "  // ...\n  if"), "in part"),
            (lambda t: "Showing lines 1-40 of 120; next page: offset=40\n" + t, "in part"),
            (lambda t: t + "Next page: offset=40\nTotal: 120 lines\n", "in part"),
            (lambda t: json.dumps({"code": t, "total_lines": 120, "returned": 40}), "in part"),
            (lambda t: json.dumps({"code": t, "total_lines": 8, "returned": 8}), "listed"),
            (lambda t: json.dumps({"code": t, "error": "timed out in a callee"}), "in part"),
            (lambda t: json.dumps({"code": t, "error": None}), "listed"),
            (lambda t: json.dumps(t), "listed"),
            # What the program itself says is no mark.
            (lambda t: t.replace("  return;", '  g("next page: 3");  // 12 more lines'), "listed"),
            (lambda t: t.replace("{\n  a", "{\n  /* truncated */\n  a", 1), "listed"),
            (lambda t: t.replace("void f(void)", "int f(int next_page, ...)"), "listed"),
        ],
    )
    def test_a_mark_of_a_cut_is_read_where_a_tool_writes_it(self, change: Any, state: str) -> None:
        assert self._state(_answered("decompile_function", change(self.PSEUDO))) == state

    @pytest.mark.parametrize(
        ("line", "state"),
        [
            ("jmp 0x403000", "listed"),
            ("e8 00 00 00 00  call 0x403000", "listed"),
            ("call failed", "in part"),
            ("retry later", "in part"),
        ],
    )
    def test_one_line_of_a_short_function_proves_its_end_by_its_form(
        self, line: str, state: str
    ) -> None:
        index = program_map([_index(own={BIG: 5}, direct={})])

        listed = functions_listed(index, [_answered("disassemble_function", f"{hex(BIG)}: {line}")])

        assert (BIG in listed.whole, BIG in listed.in_part) == (
            state == "listed",
            state == "in part",
        )

    def test_a_body_that_closes_what_it_did_not_open_is_no_whole_one(self) -> None:
        for text in ("  }\n  if (a) {\n    g();\n", "if (a) {\n  g();\n}\n", "g(); }\n{ h();"):
            assert self._state(_answered("decompile_function", text)) == "in part"
        assert self._state(_answered("decompile_function", "int f(void) { return 1; }")) == "listed"

    def test_a_language_without_braces_is_whole_with_its_signature_and_code(self) -> None:
        led = (
            "00402000    int32_t sub_402000(int32_t arg1)\n\n"
            "00402004        int32_t rax = sub_403000(arg1)\n00402009        return rax\n"
        )
        assert self._state(_answered("decompile_function", led)) == "listed"
        by_name = LedgerEntry(
            id="ev_0003", tool="decompile_function", args={"name": "q"}, output=led
        )
        assert self._state(by_name) == "in part"
        assert self._state(_answered("decompile_function", led[:100])) == "in part"
        in_words = "int f(int x)\nThe rest timed out\nTry again\n"
        assert self._state(_answered("decompile_function", in_words)) == "in part"
        assert (
            self._state(_answered("decompile_function", self.LED + "The rest: f(x)\n")) == "in part"
        )

    @pytest.mark.parametrize(
        "text",
        [
            "Callees of main (2):\n  FUN_00403000()\n  FUN_00404000()\n",
            "Function main (0x402000)\n  calls: CreateFileW(), ReadFile()\n  returns: int (4)\n",
            "Decompiler error (timeout)\n  retry for 0x402000 (30 s)\n  waited while busy (60 s)\n",
            "00402000 main (2 callees)\n00403000   FUN_00403000()\n00404000   FUN_00404000()\n",
            "00403000 f (int x)\n00402004   a = 1\n00402008   return a\n",
            "int f(int x)\n    a = 1\n    return a\n",
        ],
    )
    def test_without_braces_only_the_function_s_addresses_make_a_text_its_body(
        self, text: str
    ) -> None:
        for said in (text, json.dumps(text)):
            assert self._state(_answered("decompile_function", said)) == "in part"

    @pytest.mark.parametrize(
        ("text", "state"),
        [
            ("void f(void)\n{\n  // decompilation failed: timeout\n}\n", "in part"),
            ("void f(void)\n{\n  /* the rest is not shown */\n}\n", "in part"),
            ("{'error': 'timeout while reading; retry'}", "in part"),
            ('result (json): {"error": "x"; }', "in part"),
            ("void f(void)\n{\n}\n", "listed"),
            ("func f(a int) int {\n\treturn a\n}\n", "listed"),
            ("{\n  if (a) { b(); }\n}\n", "listed"),
        ],
    )
    def test_braces_are_a_body_only_with_code_or_nothing_between_them(
        self, text: str, state: str
    ) -> None:
        assert self._state(_answered("decompile_function", text)) == state

    @pytest.mark.parametrize(
        ("said", "state"),
        [
            ({"error": "timed out in a callee"}, "in part"),
            ({"partial": True}, "in part"),
            ({"complete": False}, "in part"),
            ({"success": False}, "in part"),
            ({"timedOut": True}, "in part"),
            ({"status": "timed out"}, "in part"),
            ({"meta": {"hasMore": True}}, "in part"),
            ({"total_lines": 90, "line_count": 4}, "in part"),
            ({"total": 90, "count": 4}, "in part"),
            ({"error": None, "partial": False, "success": True, "status": "ok"}, "listed"),
            ({"total_lines": 8, "line_count": 8}, "listed"),
            ({"total_functions": 90, "line_count": 8}, "listed"),
        ],
    )
    def test_a_document_that_says_it_is_no_whole_answer_is_believed(
        self, said: dict[str, Any], state: str
    ) -> None:
        for key in ("code", "hlil"):
            answer = json.dumps({key: self.PSEUDO, **said})
            assert self._state(_answered("decompile_function", answer)) == state

    def test_a_row_without_its_bytes_shows_its_instruction(self) -> None:
        rows = [
            {"address": hex(SMALL + 4 * n), "opcode": "", "disp": line}
            for n, line in enumerate(["mov eax, ebx"] * 15 + ["ret"])
        ]

        entry = _answered("acme_disassemble_function", json.dumps(rows), SMALL)

        assert self._state(entry, at=SMALL) == "listed"
        assert self._state(_answered("disassemble", '[{"opcode": "", "code": ""}]')) == "not"

    @pytest.mark.parametrize("last", ["call 0x403000", "jmp 0x402000", "ret"])
    def test_a_page_as_long_as_its_call_allowed_proves_what_it_shows(self, last: str) -> None:
        def page(count: int, tool: str, limit: int) -> LedgerEntry:
            shown = _asm(BIG, *["mov eax, ebx"] * (count - 1), last)
            return _answered(tool, shown, limit=limit)

        for tool in ("disassemble_function", "disassemble"):
            # Behind a call, a jump or an inner return the code may run on.
            for count in (57, 60, 63):
                assert self._state(page(count, tool, count)) == "in part"
            assert self._state(page(64, tool, 64)) == "listed"
            on = _answered(tool, _asm(BIG + 4 * 57, *["mov eax, ebx"] * 6, "ret"), BIG + 4 * 57)
            rest = on.model_copy(update={"id": "ev_0004"})
            assert self._state(page(57, tool, 57), rest) == "listed"
        # A listing that ended by itself: what is left pads the function.
        assert self._state(page(57, "disassemble_function", 900)) == "listed"

    def test_a_batch_the_guardrail_shortened_is_read_member_by_member(self) -> None:
        answer: dict[str, Any] = {hex(BIG): "Error: Function not found", hex(WIDE): self.PSEUDO}
        answer |= {hex(MAIN): self.PSEUDO[:30], "truncated": True}
        answer["shortened"] = {f"/{hex(MAIN)}": {"kept_chars": 30, "omitted_chars": 900}}
        batch = LedgerEntry(
            id="ev_0003",
            tool="batch_decompile",
            args={"functions": f"{hex(BIG)},{hex(WIDE)},{hex(MAIN)}"},
            output=json.dumps(answer),
            truncated=True,
            chars_dropped=900,
        )

        assert [self._state(batch, at=at) for at in (BIG, WIDE, MAIN)] == [
            "not",
            "listed",
            "in part",
        ]

    @pytest.mark.parametrize("opening", ["[", '{"a":', '{"0x402000":'])
    def test_an_answer_nested_past_the_decoder_raises_nothing(self, opening: str) -> None:
        for depth in (900, 10_000, 100_000):
            entry = _answered("decompile_function", opening * depth)
            assert self._state(entry) in ("in part", "not")
            closed = opening * depth + "1" + {"[": "]"}.get(opening, "}") * depth
            entry = _answered("decompile_function", closed)
            assert self._state(entry) in ("in part", "not")
            assert unread_callees_violation(_found(_decompile("ev_0009", MAIN), entry))
            assert own_code_line(own_code_of_ledger([_index(), entry]))

    def test_an_answer_that_says_there_is_a_next_page_is_in_part(self) -> None:
        answer = {"code": self.PSEUDO, "truncated": True, "next_offset": 40}

        assert self._state(_answered("decompile_function", json.dumps(answer))) == "in part"

    def test_a_blanked_answer_counts_by_its_call(self) -> None:
        def blanked(tool: str, **args: Any) -> str:
            entry = _answered(tool, "", **args)
            return self._state(entry.model_copy(update={"truncated": True}))

        assert blanked("decompile_function") == "listed"
        assert blanked("decompile_function", page_size=60) == "in part"
        assert blanked("disassemble") == "in part"

    @pytest.mark.parametrize(
        ("last", "state"),
        [
            ("jmp 0x403000", "listed"),
            ("e9 fb 0f 00 00 jmp 0x403000", "in part"),
            ("eb fe jmp 0x402000", "in part"),
            ("mov eax, ebx", "in part"),
        ],
    )
    def test_a_range_ends_where_its_last_instruction_does(self, last: str, state: str) -> None:
        # Seven bytes stand between the last address and the end the index states.
        shown = _asm(SMALL, *["mov eax, ebx"] * 14, "nop") + f"\n{hex(SMALL + 0x39)}      {last}"

        assert self._state(_answered("disassemble", shown, SMALL), at=SMALL) == state

    def test_the_bytes_of_the_last_line_reach_the_end(self) -> None:
        shown = _asm(SMALL, *["mov eax, ebx"] * 14)
        shown += f"\n{hex(SMALL + 0x38)}  90 90 90 nop\n{hex(SMALL + 0x3B)}  e9 fb 0f 00 00 jmp 0x1"

        assert self._state(_answered("disassemble", shown, SMALL), at=SMALL) == "listed"

    def test_the_line_and_the_limitation_say_the_same(self) -> None:
        rows = [_index(), *(_decompile(f"ev_{n:04}", a) for n, a in enumerate(OWN, 4) if a != BIG)]

        def said(entry: LedgerEntry) -> tuple[str, str]:
            report = MalwareReport.model_construct(run_summary={}, limitation_inventory=None)
            (row,) = [
                r for r in inventory_rows(build_inventory(report, [*rows, entry])) if r.part == CODE
            ]
            return own_code_line(own_code_of_ledger([*rows, entry])), row.text

        line, text = said(_answered("decompile_function", self.PSEUDO[:40]))
        assert line.endswith(
            "4 listed by an agent in the answers read as code; not listed whole: 0x402000"
        )
        assert text.startswith(
            "Code read: in the answers read as code, 4 routines have listed code, 1 more is not "
            "listed whole; 1 of the 5"
        )
        line, text = said(_answered("disassemble", _asm(BIG, *["invalid"] * 64)))
        assert line.endswith(
            "4 listed by an agent in the answers read as code; not listed: 0x402000"
        )
        assert text.startswith(
            "Code read: in the answers read as code, 4 routines have listed code; 1 of the 5 "
            "functions"
        )


def _lines(form: str) -> Any:
    """A listing with one line of ``form`` per instruction; ``{n}`` counts them."""
    return lambda at, said: "\n".join(
        form.format(at=at + 4 * n, n=n, m=line.partition(" ")[0], o=line.partition(" ")[2], i=line)
        for n, line in enumerate(said)
    )


def _rows(row: Any) -> Any:
    return lambda at, said: json.dumps([row(at + 4 * n, line) for n, line in enumerate(said)])


# Forms a listing's lines are written in: with an address the reading finds.
ADDRESSED = {
    "place in the function": _lines("   {at:#018x} <+{n}>:\t{i}"),
    "named place": _lines("=> {at:#x} <f+{n}>:\t8d 44 24 00\t{i}"),
    "address in halves": _lines("00000000`{at:08x} 8d442400            {i}"),
    "brackets": _lines("[{at:#x}] {i}"),
    "capital mark": _lines("0X{at:X} {i}"),
    "index column": _lines("{n:4}  {at:#x}  {i}"),
    "table": _lines("| {at:#x} | 8d442400 | {m} | {o} |"),
    "commas": _lines('{at:#x},8d442400,{m},"{o}"'),
    "jump marks": _lines("│  ╭──< {at:#010x}      8d442400           {i}"),
    "jump marks behind": _lines("{at:#010x}  ,=<  8d442400  {i}"),
    "rows of cells": _rows(
        lambda at, i: {"address": hex(at), "mnemonic": i.split(" ")[0], "op_str": i[4:]}
    ),
    "a number for the address": _rows(lambda at, i: {"address": at, "opcode": i}),
    "a list of lines": _rows(lambda at, i: f"{at:#x} {i}"),
    "a list of lists": _rows(lambda at, i: [hex(at), i]),
}
# Forms it does not know, and code with no address to find.
UNADDRESSED = {
    "a stack machine": _lines("{n} LOAD_FAST {n} (x)"),
    "a lifted form": _lines("<{at:#x}> r0 <- r{n}"),
    "a key of its own": _rows(lambda at, i: {"offset": at, "text": f"r0 <- {i}"}),
}


class TestAListingInAFormOfItsOwn:
    """Tools nobody declared, each line form through every reader of the listing."""

    CODE = ("mov eax, ebx",) * 15 + ("ret",)

    def _entry(self, tool: str, form: Any) -> LedgerEntry:
        entry = _answered(tool, form(SMALL, self.CODE), SMALL)
        return entry.model_copy(update={"id": "ev_0004"})

    @pytest.mark.parametrize("tool", ["acme_disassemble_function", "acme_disassembly"])
    @pytest.mark.parametrize("form", ADDRESSED)
    def test_one_whose_addresses_are_read_is_listed(self, form: str, tool: str) -> None:
        entry = self._entry(tool, ADDRESSED[form])

        assert functions_listed(program_map([_index()]), [entry]).whole == {SMALL: ("ev_0004",)}
        found = _found(entry)
        assert found.own_read == 1 and SMALL not in _addresses(found)
        line = own_code_line(own_code_of_ledger([_index(), entry]))
        assert "1 listed by an agent in the answers read as code; not listed: " in line

    @pytest.mark.parametrize("form", UNADDRESSED)
    def test_one_it_does_not_know_is_in_part_and_never_not_listed(self, form: str) -> None:
        for tool in ("acme_disassemble_function", "acme_disassembly", "acme_decompile_function"):
            entry = self._entry(tool, UNADDRESSED[form])

            listed = functions_listed(program_map([_index()]), [entry])
            assert (listed.whole, listed.in_part) == ({}, {SMALL: ("ev_0004",)})
            message = unread_callees_violation(_found(entry)).message  # type: ignore[union-attr]
            assert "not listed whole, see [ev_0004]" in message
            line = own_code_line(own_code_of_ledger([_index(), entry]))
            assert "not listed whole: 0x404000; not listed: " in line

    @pytest.mark.parametrize("form", [*ADDRESSED, *UNADDRESSED])
    def test_the_functions_it_calls_are_asked_about(self, form: str) -> None:
        pack = _index(own={}, direct={}, names={}, calls={SMALL: [BIG, WIDE]})
        shape = {**ADDRESSED, **UNADDRESSED}[form]

        for tool in ("acme_disassemble_function", "acme_disassembly"):
            found = _found(self._entry(tool, shape), pack=pack)

            assert found.source == FROM_CALLS
            assert {BIG, WIDE} <= set(_addresses(found))

    def test_a_body_that_opens_with_its_brace_is_a_text(self) -> None:
        for body in ("{\n  a = 1;\n  return;\n}\n", "{\n  g();\n  return;\n}\n"):
            entry = _answered("acme_decompile_function", body, SMALL)
            assert functions_listed(program_map([_index()]), [entry]).whole == {SMALL: ("ev_0003",)}


class TestWhereNoCallIsKnown:
    def test_the_functions_the_index_lists_stand_in(self) -> None:
        pack = _index(own={}, direct={MAIN: 5, BIG: 20, WIDE: 3, PLAIN: 0})

        found = _found(_decompile("ev_0003", MAIN), pack=pack)

        assert found.source == FROM_INDEX
        assert _addresses(found) == [BIG, WIDE]
        message = unread_callees_violation(found).message  # type: ignore[union-attr]
        assert message.startswith("No call from the routines you read is known.")

    def test_with_nothing_in_the_index_it_still_says_why_it_was_not_put(self) -> None:
        found = _found(_decompile("ev_0003", MAIN), pack=_index(own={}, direct={}))

        assert found.not_run == NOT_RUN_NO_CALLS

    def test_where_calls_are_known_the_list_is_the_one_around_them(self) -> None:
        pack = _index(own={}, calls={MAIN: [WIDE]})

        found = _found(_decompile("ev_0003", MAIN), pack=pack)

        assert found.source == FROM_CALLS and _addresses(found) == [WIDE]


class TestTheQuestion:
    def test_it_states_counts_and_addresses_and_no_text_of_the_sample(self) -> None:
        question = unread_callees_violation(_found(_decompile("ev_0003", MAIN)))

        assert question is not None and question.advisory
        assert question.message == (
            "No answer read as code holds 4 of the 5 functions the file's function table "
            "places in the program's own code. Ranked by artefacts and texts, by power of two, "
            "then size: 0x402000 (20 artefact(s); 256 bytes); 0x403000 (3 artefact(s); 2304 "
            "bytes); 0x404000 (2 artefact(s); 64 bytes); 0x405000 (128 bytes). Decide whether "
            "any matters to this analysis: you may read any of them with your tools and add or "
            "change claims for what their code does with its values (names, paths, commands, "
            "constants), citing the entries that list it, or leave them unread and change "
            "nothing. This is asked once."
        )
        assert SECRET not in question.message

    @pytest.mark.parametrize(
        ("source", "held"),
        [
            (FROM_OWN_CODE, {}),
            (FROM_INDEX, {"own": {}, "direct": {BIG: 20}}),
            (FROM_INDEX, {"own": {}, "direct": {}, "calls": {BIG: [WIDE]}}),
            (FROM_CALLS, {"own": {}, "calls": {MAIN: [WIDE]}}),
        ],
        ids=["the program's own", "the index's rows", "heads alone", "calls"],
    )
    def test_every_form_of_it_says_when_the_index_is_kept_in_part(
        self, source: str, held: dict[str, Any]
    ) -> None:
        def asked(**more: Any) -> str:
            found = _found(_decompile("ev_0003", MAIN), pack=_index(**held, **more))
            assert found.source == source
            question = unread_callees_violation(found)
            assert question is not None
            return question.message

        part = asked(left_out={"rows": 7})
        assert part.count(INDEX_IN_PART) == 1
        assert part.replace(INDEX_IN_PART, "") == asked()

    def test_a_function_no_known_start_leads_to_is_said_to_be_one_none_is_known_to_reach(
        self,
    ) -> None:
        reason = CalleeToRead(BASE, (MAIN,), 1, None, None, 2).reason()
        assert reason.endswith("; no start is known to reach it")
        assert "none is known to reach" in INDEX_IN_PART

    @pytest.mark.parametrize("count", [1, CALLEES_SHOWN, 40, 300])
    def test_it_is_no_longer_than_the_question_about_calls(self, count: int) -> None:
        def ranked(own: bool) -> tuple[CalleeToRead, ...]:
            return tuple(
                CalleeToRead(BASE + 16 * n, (MAIN,), 1, MAIN, 1, 2, artefacts=9, own=own)
                for n in range(count)
            )

        new = CalleesFound(
            ranked(True), source=FROM_OWN_CODE, own_stated=400, library=30, put_before=1
        )
        today = unread_callees_violation(CalleesFound(ranked(False)))
        asked = unread_callees_violation(new)

        assert today is not None and asked is not None
        assert len(asked.message) <= len(today.message)

    def test_the_record_says_what_the_run_read_before_and_after(self) -> None:
        own = [_decompile("ev_0003", MAIN)]
        found = _found(*own)
        later = [_decompile("ev_0011", SMALL, agent="another")]

        record, answered = callees_asked_record(
            found, [*own, _decompile("ev_0010", BIG)], [_index()], job=later
        )

        assert record["read_after"] == [hex(BIG)]
        assert record["own_functions"] == {"stated": 5, "read_before": 1, "read_after": 3}
        assert answered is not None and answered.answered
        assert "read 1 before the question and 3 after it." in answered.message
        assert "1 another analyst read since (0x404000) and left 2 unread" in answered.message

    def test_the_record_never_calls_a_part_listed_one_left_unread(self) -> None:
        own = [_decompile("ev_0003", MAIN)]

        record, answered = callees_asked_record(
            _found(*own), [*own, _shown("ev_0010", BIG, BIG + 48)], [_index()]
        )

        assert record["in_part_after"] == [hex(BIG)]
        assert record["own_functions"]["in_part_after"] == 1
        assert answered is not None
        assert (
            "read 0 of those listed (none), 1 are not listed whole (0x402000)" in answered.message
        )
        assert "left 3 unread by its own choice" in answered.message
        assert "1 after it, and 1 more not listed whole." in answered.message


class _Analyst(BaseAnalyst):
    def __init__(self, name: str, entries: list[LedgerEntry]) -> None:
        super().__init__(llm=MagicMock(), name=name)
        self._evidence_entries = list(entries)
        self._keep_for_function_map(entries)
        self.pack_entries = [_index()]
        self.asked: list[str] = []

    def analyze(self, data: str) -> str:  # pragma: no cover - unused
        return ""

    def revise(self, *args: Any, **kwargs: Any) -> str:  # pragma: no cover - unused
        return ""

    def _invoke_llm_with_timeout(self, messages: list, timeout: float, **_: Any) -> str:
        self.asked.append(str(messages[-1].content))
        return "CLAIM: It decodes a buffer.\nEVIDENCE: [ev_0003]\nCONFIDENCE: 0.9"

    def check(self) -> None:
        isr = AgentISR(
            agent_id=self.name,
            domain="static",
            claims=[
                ClaimEvidence(
                    claim="It decodes a buffer.", evidence_ref="[ev_0003]", confidence=0.9
                )
            ],
        )
        with (
            patch.object(BaseAnalyst, "_turns_carry_tools", return_value=True),
            patch.object(BaseAnalyst, "_fits_the_window", return_value=True),
            patch.object(
                BaseAnalyst,
                "_answer_after_loop",
                lambda self, messages, timeout, **kw: self._invoke_llm_with_timeout(
                    kw.get("plain") or messages, timeout
                ),
            ),
        ):
            self._validate_isr(isr, "evidence")


class TestTheJob:
    def _team(self) -> tuple[_Analyst, _Analyst]:
        first = _Analyst("first", [_decompile("ev_0003", MAIN)])
        second = _Analyst("second", [_decompile("ev_0004", WIDE)])
        container = SimpleNamespace(analysts_built=lambda: [first, second])
        first._container = second._container = container
        return first, second

    def test_what_another_analyst_s_running_loop_read_counts(self) -> None:
        first, second = self._team()
        second._live_map_entries = [_decompile("ev_0005", BIG)]

        first.check()

        (asked,) = first.asked
        assert UNREAD_CALLEES_CODE in asked
        assert "holds 2 of the 5 functions" in asked
        assert hex(BIG) not in asked and hex(WIDE) not in asked

    def test_a_second_analyst_is_asked_about_the_same_ones_last(self) -> None:
        first, second = self._team()
        first.check()

        found = second._callees_put_to_others("job")

        assert found == {BIG, SMALL, PLAIN}
        second.check()
        assert "The last 3 were put to another analyst too." in second.asked[0]

    def test_the_run_s_ledger_the_analyst_was_briefed_with_counts(self) -> None:
        first, _second = self._team()
        earlier = _decompile("ev_0006", SMALL, agent="earlier")
        first.run_state_source = {"evidence_ledger": [earlier.model_dump(mode="json"), {"bad": 1}]}

        assert {e.id for e in first._others_code_entries()} == {"ev_0004", "ev_0006"}


class TestTheQuestionAndTheRunStateReadTheSameListings:
    def _team(self) -> tuple[_Analyst, _Analyst]:
        first = _Analyst("first", [_decompile("ev_0003", MAIN)])
        second = _Analyst("second", [_decompile("ev_0004", BIG), _decompile("ev_0005", WIDE)])
        container = SimpleNamespace(analysts_built=lambda: [first, second])
        for agent in (first, second):
            agent._container = container
            agent.run_state_source = {"evidence_ledger": [_index().model_dump(mode="json")]}
            agent.run_state_block = render_run_state(agent.run_state_source)
        return first, second

    def _line(self, agent: _Analyst) -> str:
        lines = current_run_state(agent).splitlines()
        return next(line for line in lines if line.startswith("program's own"))

    def test_the_line_counts_what_a_running_analyst_read(self) -> None:
        first, _second = self._team()

        first.check()

        assert "holds 2 of the 5 functions" in first.asked[0]
        assert self._line(first).endswith(
            "3 listed by an agent in the answers read as code; not listed: 0x404000, 0x405000"
        )
        assert "ledger: 2 entries (ev_0002–ev_0003)" in current_run_state(first)

    def test_an_agent_with_no_entry_of_its_own_reads_it_too(self) -> None:
        first, _second = self._team()
        first._evidence_entries, first._function_map_rows = [], []

        assert "2 listed by an agent in the answers read as code" in self._line(first)
        assert "ledger: 1 entries" in current_run_state(first)

    def test_a_listing_filed_between_the_two_changes_neither_until_the_next_call(self) -> None:
        first, second = self._team()
        first.check()
        second._live_map_entries = [_decompile("ev_0006", SMALL)]

        assert "3 listed by an agent in the answers read as code" in self._line(first)

        first._live_map_entries = [_decompile("ev_0007", PLAIN)]
        assert not [x for x in current_run_state(first).splitlines() if x.startswith("program's")]

    def test_the_block_is_the_briefed_one_where_nothing_was_read(self) -> None:
        first, second = self._team()
        for agent in (first, second):
            agent._evidence_entries, agent._function_map_rows = [], []

        assert current_run_state(first) is first.run_state_block


class TestWhatTheRunSays:
    def _ledger(self, *read: int) -> list[LedgerEntry]:
        return [_index(), *(_decompile(f"ev_{n:04}", a, RUNTIME) for n, a in enumerate(read, 3))]

    def test_the_run_state_names_the_unread_ones_once(self) -> None:
        rows = [e.model_dump(mode="json") for e in self._ledger(MAIN, WIDE)]

        lines = render_run_state({"evidence_ledger": rows}).splitlines()

        assert [line for line in lines if line.startswith("program's own")] == [
            "program's own functions: 5 stated by [ev_0002], 2 listed by an agent in the answers "
            "read as code; not listed: 0x402000, 0x404000, 0x405000"
        ]

    def test_it_says_nothing_when_all_are_read_or_none_is_stated(self) -> None:
        assert own_code_line(own_code_of_ledger(self._ledger(*OWN))) == ""
        unstated = [_index(own={}), _decompile("ev_0003", MAIN)]
        assert own_code_line(own_code_of_ledger(unstated)) == ""

    def test_the_line_is_bounded_and_counts_what_it_leaves_out(self) -> None:
        many = {BASE + 0x100 * n: 0x40 for n in range(1, 500)}

        line = own_code_line(own_code_of_ledger([_index(own=many, direct={})]))

        assert len(line) <= LINE_CHARS
        named = line.count("0x")
        assert line.endswith(f" and {499 - named} more")

    def test_one_listed_in_part_is_said_apart_in_the_line_and_the_limitation(self) -> None:
        def said(*rows: LedgerEntry) -> tuple[str, str]:
            report = MalwareReport.model_construct(run_summary={}, limitation_inventory=None)
            inventory = build_inventory(report, rows)
            (row,) = [r for r in inventory_rows(inventory) if r.part == CODE]
            return own_code_line(own_code_of_ledger(rows)), row.text

        line, text = said(*self._ledger(MAIN, WIDE), _shown("ev_0009", BIG, BIG + 48))
        assert line == (
            "program's own functions: 5 stated by [ev_0002], 2 listed by an agent in the answers "
            "read as code; not listed whole: 0x402000; not listed: 0x404000, 0x405000"
        )
        assert text == (
            "Code read: in the answers read as code, 2 routines have listed code, 1 more is not "
            "listed whole; 2 of the 5 "
            "functions of the program's own code have none, first by what they hold: "
            "0x404000, 0x405000; 1 more is not listed whole."
        )
        line, text = said(*self._ledger(MAIN, WIDE, SMALL, PLAIN), _shown("ev_0009", BIG, BIG + 48))
        assert line.endswith(
            "4 listed by an agent in the answers read as code; not listed whole: 0x402000"
        )
        assert text.endswith(
            "1 of the 5 functions of the program's own code is not listed whole, first by "
            "what they hold: 0x402000."
        )

    def test_the_bundle_s_reading_names_the_entries_of_a_part(self) -> None:
        code = own_code_of_ledger([*self._ledger(MAIN), _shown("ev_0009", BIG, BIG + 48)])

        held = {f.function.address: (f.listed_in, f.in_part) for f in code.functions}
        assert held[MAIN] == (("ev_0003",), False)
        assert held[BIG] == (("ev_0009",), True)
        assert held[WIDE] == ((), False)
        assert BIG not in [f.address for f in code.unread()]
        assert [f.function.address for f in code.read()] == [MAIN]

    def test_the_limitation_says_the_same_and_only_when_some_is_unread(self) -> None:
        def row(*read: int) -> Any:
            report = MalwareReport.model_construct(run_summary={}, limitation_inventory=None)
            inventory = build_inventory(report, self._ledger(*read))
            (found,) = [r for r in inventory_rows(inventory) if r.part == CODE]
            return found

        assert row(MAIN, WIDE).text == (
            "Code read: in the answers read as code, 2 routines have listed code; 3 of the 5 "
            "functions of the program's own "
            "code have none, first by what they hold: 0x402000, 0x404000."
        )
        assert row(MAIN, WIDE).printed
        assert not row(*OWN).printed

    def test_an_unread_runtime_function_is_no_unread_callee(self) -> None:
        entries = [_index(), _decompile("ev_0003", MAIN, RUNTIME, UNNAMED)]

        assert [u.address for u in unread_callees(entries)] == [UNNAMED]


HEAD = BASE + 0x10000  # calls others, and no known call reaches it


class TestTheHeadsOfCodeNobodyReaches:
    """Where no own functions are stated: functions that call others and nothing calls."""

    def _pack(
        self, calls: dict[int, list[int]], direct: dict[int, int] | None = None, **more: Any
    ) -> LedgerEntry:
        return _index(own={}, direct=direct or {}, calls=calls, names={}, **more)

    def _heads(self, found: CalleesFound) -> list[int]:
        return [c.address for c in found.ranked if c.head]

    def test_one_is_listed_where_no_call_from_a_routine_read_is_known(self) -> None:
        calls = {HEAD: [HEAD + 0x100, HEAD + 0x200], HEAD + 0x100: [HEAD + 0x300]}

        found = _found(
            _decompile("ev_0003", MAIN),
            pack=self._pack(calls, addresses_taken={hex(WIDE): [hex(HEAD)]}),
        )

        assert found.source == FROM_INDEX and _addresses(found) == [HEAD]
        message = unread_callees_violation(found).message  # type: ignore[union-attr]
        assert message.startswith(
            "No call from the routines you read is known, but the function index states functions "
            "no answer read as code holds: 0x410000 (no known call to it; calls 2; leads to 3 "
            "function(s), 3 of them unread and led to by nothing else; its address is taken in "
            "0x403000). Those with no known call to them are 1 of the 1 function(s)"
        )
        assert "through a register, a table or a pointer, or not at all" in message

    def test_the_question_is_put_where_only_heads_are_left(self) -> None:
        calls = {MAIN: [BIG], HEAD: [WIDE]}

        found = _found(
            _decompile("ev_0003", MAIN), _decompile("ev_0004", BIG), pack=self._pack(calls)
        )

        assert found.source == FROM_CALLS and self._heads(found) == [HEAD]
        message = unread_callees_violation(found).message  # type: ignore[union-attr]
        assert message.startswith("No unread function is known around the routines you read, but")

    def test_what_is_called_started_or_listed_is_no_head(self) -> None:
        calls = {MAIN: [BIG], WIDE: [SMALL], HEAD: [HEAD + 0x100]}

        def heads(*job: LedgerEntry, **more: Any) -> list[int]:
            pack = self._pack(calls, **more)
            return self._heads(_found(_decompile("ev_0003", MAIN), pack=pack, job=list(job)))

        assert heads() == [WIDE, HEAD]
        # Another analyst's listing calls it, holds it, or shows a part of it.
        assert heads(_decompile("ev_0009", PLAIN, HEAD)) == [WIDE]
        assert heads(_decompile("ev_0009", HEAD)) == [WIDE]
        assert heads(_shown("ev_0009", HEAD, HEAD + 8)) == [WIDE]
        assert heads(thread_starts=[{"started": hex(HEAD)}]) == [WIDE]

    def test_they_stand_by_what_only_they_lead_to(self) -> None:
        shared = [HEAD + 0x5000 + 0x10 * n for n in range(5)]
        calls = {
            WIDE: shared,
            SMALL: [*shared, HEAD + 0x100],
            HEAD: [HEAD + 0x200],
            HEAD + 0x200: [HEAD + 0x300, HEAD + 0x400],
        }

        found = _found(_decompile("ev_0003", MAIN), pack=self._pack(calls))

        assert [(c.address, c.alone, c.leads_to) for c in found.ranked] == [
            (HEAD, 3, 3),
            (SMALL, 1, 6),
            (WIDE, 0, 5),
        ]

    def test_one_that_leads_to_nothing_alone_is_listed_only_where_nothing_else_is(self) -> None:
        calls = {WIDE: [SMALL], HEAD: [SMALL]}

        alone = _found(_decompile("ev_0003", MAIN), pack=self._pack(calls))
        beside = _found(_decompile("ev_0003", MAIN), pack=self._pack({MAIN: [BIG], **calls}))

        assert self._heads(alone) == [WIDE, HEAD]
        assert _addresses(beside) == [BIG] and beside.heads == 2

    def test_a_full_list_keeps_its_functions_and_counts_the_heads(self) -> None:
        callees = [BASE + 0x2000 + 0x100 * n for n in range(20)]
        heads = {HEAD + 0x100 * n: [HEAD + 0x8000 + 0x100 * n] for n in range(9)}

        def ask(direct: dict[int, int]) -> CalleesFound:
            pack = self._pack({MAIN: callees, **heads}, direct)
            return _found(_decompile("ev_0003", MAIN), pack=pack)

        # A head that holds less takes the place of none that holds more.
        assert self._heads(ask(dict.fromkeys(callees, 3))) == []
        tied = ask({**dict.fromkeys(callees, 3), **dict.fromkeys(heads, 4)})
        assert len(self._heads(tied)) == HEADS_KEPT and tied.heads == 9
        assert {c.address for c in tied.ranked if not c.head} == set(callees)
        # The nearest of the rest keep their last places.
        assert not any(c.head for c in tied.ranked[CALLEES_SHOWN - 2 :])
        message = unread_callees_violation(tied).message  # type: ignore[union-attr]
        assert message.startswith("20 function(s) around the routines you read")
        assert "are 2 of the 9 function(s) that call others" in message
        assert "The first 10 of 20 are listed with their reasons" in message
        assert "the other 10, in rank order" in message
        # Functions nothing is tied to give way to more, which stand before them.
        idle = ask({})
        assert self._heads(idle) == _addresses(idle)[:HEADS_FOR_IDLE]

    def test_they_stand_by_what_they_hold_and_lead_to_alone(self) -> None:
        wide = [HEAD + 0x5000 + 0x10 * n for n in range(5)]
        calls = {WIDE: wide, HEAD: [HEAD + 0x100], SMALL: [HEAD + 0x200]}

        found = _found(
            _decompile("ev_0003", MAIN), pack=self._pack(calls, {HEAD + 0x100: 9, SMALL: 2})
        )

        # The one whose callee holds artefacts, then one with its own, then the one leading to most.
        heads = [(c.address, c.artefacts, c.reached) for c in found.ranked if c.head]
        assert heads == [(HEAD, 0, 9), (SMALL, 2, 0), (WIDE, 0, 0)]
        message = unread_callees_violation(found).message  # type: ignore[union-attr]
        assert "0x410000 (9 artefact(s) only through it; no known call to it; calls 1" in message
        assert "by their artefacts and those only through them, by power of two, then by" in message

    def test_beside_other_functions_at_most_a_few_are_listed_where_places_are_free(self) -> None:
        heads = {HEAD + 0x100 * n: [HEAD + 0x8000 + 0x100 * n] for n in range(9)}

        found = _found(_decompile("ev_0003", MAIN), pack=self._pack({MAIN: [BIG], **heads}))

        assert len(self._heads(found)) == HEADS_FOR_IDLE and len(found.ranked) == 5

    def test_a_head_takes_the_place_of_the_function_that_holds_least(self) -> None:
        # The first stands on the path to a routine read, before all that hold more.
        start, callees = BASE + 0x100, [BASE + 0x2000 + 0x100 * n for n in range(20)]
        calls = {start: [MAIN], MAIN: callees, HEAD: [WIDE + 0x8000]}
        pack = self._pack(
            calls,
            {start: 1, HEAD: 40, **dict.fromkeys(callees, 9)},
            thread_starts=[{"started": hex(start)}],
        )

        found = _found(_decompile("ev_0003", MAIN), pack=pack)

        reasons = found.ranked[: CALLEES_SHOWN - 2]
        assert start not in [c.address for c in reasons]
        assert [c.address for c in reasons if not c.head] == callees[:9]
        message = unread_callees_violation(found).message  # type: ignore[union-attr]
        assert "those with no known call take places of the ones holding least" in message

    def _beside(self, held: Iterable[int], heads: Iterable[int]) -> CalleesFound:
        """Callees that hold ``held`` artefacts each, and heads that hold ``heads``."""
        callees = {BASE + 0x2000 + 0x100 * n: n_held for n, n_held in enumerate(held)}
        alone = {HEAD + 0x100 * n: n_held for n, n_held in enumerate(heads)}
        calls = {MAIN: [*callees], **{at: [at + 0x8000] for at in alone}}
        return _found(_decompile("ev_0003", MAIN), pack=self._pack(calls, {**callees, **alone}))

    @pytest.mark.parametrize(
        ("held", "heads", "listed"),
        [
            # One that holds more than a function shown takes its place, though another holds more.
            ([61, *[3] * 19], [60], [0]),
            # Of as many by power of two, the one that holds more has the place.
            ([17] * 20, [16, 31], [1]),
            ([17] * 20, [40, 31], [0, 1]),
            # It takes the place of none that holds as much.
            ([17] * 20, [17], []),
        ],
    )
    def test_each_takes_the_place_of_one_that_holds_less(
        self, held: list[int], heads: list[int], listed: list[int]
    ) -> None:
        found = self._beside(held, heads)

        assert self._heads(found) == [HEAD + 0x100 * n for n in listed]

    def test_one_is_listed_beside_a_path_that_holds_nothing(self) -> None:
        path = [BASE + 0x100 * n for n in range(1, 13)]
        far = [BASE + 0x2000 + 0x100 * n for n in range(4)]
        calls = {a: [b] for a, b in zip(path, [*path[1:], MAIN], strict=True)}
        pack = self._pack(
            {**calls, MAIN: far, HEAD: [HEAD + 0x100]},
            {**dict.fromkeys(far, 501), HEAD: 500},
            thread_starts=[{"started": hex(path[0])}],
        )

        assert self._heads(_found(_decompile("ev_0003", MAIN), pack=pack)) == [HEAD]

    def test_where_none_is_listed_the_question_names_the_one_that_holds_most(self) -> None:
        found = self._beside([90] * 20, [9, 12])

        assert self._heads(found) == [] and found.heads == 2
        message = unread_callees_violation(found).message  # type: ignore[union-attr]
        assert (
            " Besides, 2 function(s) that call others are reached by no call the function index or "
            "a listing states; none is listed for that, and 0x410100 holds most: 12 artefact(s), "
            "those only through it included." in message
        )
        record, _answer = callees_asked_record(found, [_decompile("ev_0003", MAIN)])
        assert record["heads"] == {"known": 2, "shown": []}

    def test_the_ones_put_to_another_analyst_stand_last(self) -> None:
        heads = {HEAD + 0x100 * n: [HEAD + 0x8000 + 0x100 * n] for n in range(5)}
        put = {HEAD, HEAD + 0x100, HEAD + 0x200}

        for calls in ({MAIN: [BIG], **heads}, heads):
            found = _found(_decompile("ev_0003", MAIN), pack=self._pack(calls), put_to_others=put)

            assert self._heads(found)[:3] == [HEAD + 0x300, HEAD + 0x400, HEAD]
            assert found.heads_put_before == len(self._heads(found)) - 2
            message = unread_callees_violation(found).message  # type: ignore[union-attr]
            assert "put to another analyst too stand last among them: each may" in message

    def test_the_order_said_is_of_the_part_it_orders(self) -> None:
        pack = self._pack({MAIN: [BIG], HEAD: [WIDE]})

        with_heads = unread_callees_violation(_found(_decompile("ev_0003", MAIN), pack=pack))
        without = unread_callees_violation(
            _found(_decompile("ev_0003", MAIN), pack=self._pack({MAIN: [BIG]}))
        )

        assert with_heads is not None and without is not None
        said = "All but those with no known call to them are ranked first by whether"
        assert said in with_heads.message
        assert ". Ranked first by whether" in without.message

    def test_a_callee_that_only_looked_read_is_asked_about(self) -> None:
        pack = self._pack({MAIN: [BIG, WIDE, SMALL, PLAIN]}, {BIG: 5})
        own = [
            _decompile("ev_0003", MAIN),
            _shown("ev_0004", BIG, BIG + 8),
            _shown("ev_0005", WIDE, WIDE).model_copy(update={"output": '{"success": true}'}),
            _decompile("ev_0006", SMALL),
        ]

        found = _found(*own, pack=pack)

        assert _addresses(found) == [BIG, WIDE, PLAIN]
        message = unread_callees_violation(found).message  # type: ignore[union-attr]
        assert message.startswith(
            "3 function(s) around the routines you read have code none of your listings holds "
            "whole (1 of them asked for or partly shown already, see the entries named): callees"
        )
        assert "0x402000 (5 artefact(s); not listed whole, see [ev_0004]; called by" in message

    def test_the_row_says_which_were_read_in_part_or_by_another_since(self) -> None:
        own = [_decompile("ev_0003", MAIN)]
        pack = self._pack({MAIN: [BIG, SMALL], HEAD: [WIDE], HEAD + 0x100: [PLAIN]})
        found = _found(*own, pack=pack)
        now = [*own, _shown("ev_0004", BIG, BIG + 40), _shown("ev_0005", HEAD, HEAD + 8)]

        record, answered = callees_asked_record(
            found, now, [pack], job=[_decompile("ev_0006", HEAD + 0x100, agent="another")]
        )

        assert record["read_after"] == []
        assert record["in_part_after"] == [hex(HEAD), hex(BIG)]
        assert record["read_by_another_after"] == [hex(HEAD + 0x100)]
        assert answered is not None and "left 1 unread by its own choice" in answered.message

    def test_no_head_is_looked_for_where_the_program_s_own_code_is_stated(self) -> None:
        found = _found(_decompile("ev_0003", MAIN), pack=_index(calls={HEAD: [BIG]}))

        assert self._heads(found) == [] and found.heads == 0

    def test_the_record_says_which_were_shown(self) -> None:
        own = [_decompile("ev_0003", MAIN)]
        pack = self._pack({MAIN: [BIG], HEAD: [WIDE]})
        found = _found(*own, pack=pack)

        record, answered = callees_asked_record(found, [*own, _decompile("ev_0004", HEAD)], [pack])

        assert record["heads"] == {"known": 1, "shown": [hex(HEAD)]}
        assert record["read_after"] == [hex(HEAD)]
        assert answered is not None and "or that no known call reaches" in answered.message


@pytest.mark.parametrize("shape", ["heads", "cycles", "chain"])
def test_a_hostile_call_graph_costs_linear_time(shape: str) -> None:
    def run(size: int) -> Any:
        at = [HEAD + 0x10 * n for n in range(size)]
        shared = HEAD - 0x10
        calls: dict[int, Iterable[int]] = {
            "heads": {a: [shared] for a in at},
            "cycles": {a: [at[n ^ 1], shared] for n, a in enumerate(at[: size & ~1])},
            "chain": {a: [b, shared] for a, b in zip(at, at[1:], strict=False)},
        }[shape]
        pack = [_index(own={}, direct={}, calls=calls, names={})]  # type: ignore[arg-type]
        read = [_decompile("ev_0003", MAIN)]

        def ask() -> None:
            found = callees_to_read((), read, pack)
            assert found.heads == {"heads": size, "cycles": 0, "chain": 1}[shape]

        return ask

    assert_scales(run, 25_000, factor=4)


def test_the_cost_of_ranges_grows_with_what_they_show() -> None:
    def run(size: int) -> Any:
        own = {BASE + 0x100 * n: 0x100 for n in range(size // 64)}
        index = program_map([_index(own=own, direct={}, names={})])
        read = [_shown(f"ev_{n + 3:04}", a, a + 0x100) for n, a in enumerate(own)]
        return lambda: functions_listed(index, read)

    assert_scales(run, 16_000, factor=4)


@pytest.mark.parametrize(
    "piece",
    [
        "/*",
        '"',
        "'",
        "{",
        '"\\',
        "0x401000 ff ",
        "ff ",
        "a ",
        "a = ",
        "0x401000 invalid\n",
        " ",
        "-",
        "| ",
        "1 ",
        "0x401000 <",
        "[",
        "next ",
        "use ",
        "\n1 .a ",
        ")",
        "a) ",
        "a\n",
        "a<",
        "... ",
        "[... ",
        "] ",
        "void f(\n",
        "}",
        "{\n",
    ],
)
def test_a_hostile_listing_is_read_in_linear_time(piece: str) -> None:
    index = program_map([_index()])

    def run(size: int) -> Any:
        texts = iter([_answered("decompile_function", f"{n}{piece * size}") for n in range(400)])
        return lambda: functions_listed(index, [next(texts)])

    assert_scales(run, 20_000, factor=4)


def test_the_cost_grows_with_the_index_and_the_listings() -> None:
    def run(size: int) -> Any:
        own = {BASE + 0x100 * n: 0x80 for n in range(size // 15)}
        names = {BASE + 0x100 * n: f"n{n}" for n in range(size)}
        calls = {a: [a + 0x100, a + 0x200] for a in names}
        pack = [_index(own=own, direct={a: a % 97 for a in names}, names=names, calls=calls)]
        read = [_decompile(f"ev_{n + 3:04}", a) for n, a in enumerate(list(own)[::4])]

        def ask() -> None:
            found = callees_to_read((), read, pack)
            assert found.own_stated == len(own)
            own_code_line(own_code(program_map(pack), read))

        return ask

    assert_scales(run, 3000, factor=4)
