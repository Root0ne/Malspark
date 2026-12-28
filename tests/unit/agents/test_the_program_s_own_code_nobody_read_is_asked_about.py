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
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from malspark.agents.base_agent import BaseAnalyst
from malspark.agents.callees_question import (
    CALLEES_SHOWN,
    FROM_CALLS,
    FROM_INDEX,
    FROM_OWN_CODE,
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

    def test_the_texts_of_a_table_count_for_the_function_that_refers_to_it(self) -> None:
        rows = [
            {
                "function": hex(SMALL),
                "direct": 1,
                "text_tables": [{"at": "0x500000", "entries": 90, "texts": ["a"]}],
            },
            {"function": hex(BIG), "direct": 20},
        ]

        found = _found(_decompile("ev_0003", MAIN), pack=_index(rows=rows))

        assert _addresses(found)[:2] == [SMALL, BIG]


class TestWhatAListingHolds:
    def _listed(self, entry: LedgerEntry) -> set[int]:
        return set(functions_listed(program_map([_index()]), [entry]))

    def test_an_address_inside_a_function_and_an_offset_are_of_that_function(self) -> None:
        inside = LedgerEntry(
            id="ev_0003",
            tool="decompile_function",
            args={"address": hex(WIDE + 0x500 - BASE)},
            output="void renamed(void)\n{\n  return;\n}\n",
        )

        assert self._listed(inside) == {WIDE}

    def test_a_number_of_bytes_is_no_listing_of_the_function(self) -> None:
        part = LedgerEntry(
            id="ev_0003",
            tool="disassemble_bytes",
            args={"start_address": hex(WIDE), "length": "48"},
            output="0x403000 push rbp",
        )

        assert self._listed(part) == set()

    def test_an_undeclared_listing_counts_for_the_function_it_starts_at(self) -> None:
        def listing(at: int) -> LedgerEntry:
            return LedgerEntry(
                id="ev_0003", tool="acme_disassembly", args={"address": hex(at)}, output="push rbp"
            )

        assert self._listed(listing(WIDE)) == {WIDE}
        assert self._listed(listing(WIDE + 8)) == set()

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
        assert "read 1 before the question and 3 after it" in answered.message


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
