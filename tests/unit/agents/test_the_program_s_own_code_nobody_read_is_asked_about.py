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

    def test_one_listed_in_part_is_said_so_and_never_not_listed(self) -> None:
        found = _found(_decompile("ev_0003", MAIN), _shown("ev_0004", BIG, BIG + 0x40))

        assert _addresses(found) == [BIG, WIDE, SMALL, PLAIN]
        message = unread_callees_violation(found).message  # type: ignore[union-attr]
        assert message.startswith("No listing of this run holds 3 of the 5 functions")
        assert "program's own code; 1 more is listed in part. Ranked" in message
        assert "0x402000 (20 artefact(s); 256 bytes; listed in part in [ev_0004])" in message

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
            "No listing of this run holds 1 function(s) around the routines you read. Ranked"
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

        assert self._listed(asked("disassemble_function", "push rbp")) == {BIG}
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
            "No listing of this run holds 4 of the 5 functions the file's function table "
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
        assert "read 0 of those listed (none), 1 are listed in part (0x402000)" in answered.message
        assert "left 3 unread by its own choice" in answered.message
        assert "1 after it, and 1 more in part." in answered.message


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
        assert self._line(first).endswith("3 listed by an agent; not listed: 0x404000, 0x405000")
        assert "ledger: 2 entries (ev_0002–ev_0003)" in current_run_state(first)

    def test_an_agent_with_no_entry_of_its_own_reads_it_too(self) -> None:
        first, _second = self._team()
        first._evidence_entries, first._function_map_rows = [], []

        assert "2 listed by an agent" in self._line(first)
        assert "ledger: 1 entries" in current_run_state(first)

    def test_a_listing_filed_between_the_two_changes_neither_until_the_next_call(self) -> None:
        first, second = self._team()
        first.check()
        second._live_map_entries = [_decompile("ev_0006", SMALL)]

        assert "3 listed by an agent" in self._line(first)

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
            "program's own functions: 5 stated by [ev_0002], 2 listed by an agent; "
            "not listed: 0x402000, 0x404000, 0x405000"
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
            "program's own functions: 5 stated by [ev_0002], 2 listed by an agent; "
            "listed in part: 0x402000; not listed: 0x404000, 0x405000"
        )
        assert text == (
            "Code read: 3 routines have listed code; 2 of the 5 functions of the program's own "
            "code have none, first by what they hold: offsets 0x4000, 0x5000; 1 more is listed "
            "in part only."
        )
        line, text = said(*self._ledger(MAIN, WIDE, SMALL, PLAIN), _shown("ev_0009", BIG, BIG + 48))
        assert line.endswith("4 listed by an agent; listed in part: 0x402000")
        assert text.endswith(
            "1 of the 5 functions of the program's own code is listed in part only, first by "
            "what they hold: offset 0x2000."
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
            "Code read: 2 routines have listed code; 3 of the 5 functions of the program's own "
            "code have none, first by what they hold: offsets 0x2000, 0x4000."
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
            "no listing of this run holds: 0x410000 (no known call to it; calls 2; leads to 3 "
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

        tied = ask(dict.fromkeys(callees, 3))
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
