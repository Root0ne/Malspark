"""The material of a section written from the code that carries its subject.

One function's code is looked up by its address whichever tool listed it, alone or among
others; what a choice is made from and what the writer gets for it keep a given room and say
what they left out; and of a sandbox only what the sample's own processes did is told. Every
address, name and value here is made up for the test.
"""

from __future__ import annotations

import json
import re
from typing import Any

import pytest

from malspark.analysis.handed_calls import MADE_SAID
from malspark.core.spend import Price, price_step_chars
from malspark.reporting.composer import BELOW_THE_STEP
from malspark.reporting.models import FileHashes, MalwareReport, SampleIdentity
from malspark.reporting.subject_material import (
    CODE_CHARS_PER_TOKEN,
    SubjectSource,
    material_room,
)
from malspark.schemas.evidence import LedgerEntry
from tests.linear_cost import assert_scales

BASE = 0x400000
MAIN, SPREAD, WIPE, HELPER = (BASE + n * 0x1000 for n in range(1, 5))
UNLISTED = BASE + 0x9000
NAMES = {MAIN: "main", SPREAD: "spread", WIPE: "wipe", HELPER: "rt.start"}
SHARE, COPY = BASE + 0x8000, BASE + 0x8040
SHA = "7" * 64
SAMPLE = "C:\\t\\sample.exe"


def _report() -> MalwareReport:
    return MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256=SHA), file_name="sample.exe"),
        verdict="Malware",
        overall_confidence=0.9,
    )


def _index(**more: Any) -> LedgerEntry:
    data = {
        "image_base": hex(BASE),
        "rows": [
            {
                "function": hex(SPREAD),
                "offset": hex(SPREAD - BASE),
                "name": "spread",
                "direct": 3,
                "plain_strings": [
                    {"at": hex(SHARE), "text": "\\\\host\\share"},
                    {"at": hex(COPY), "text": "copy /y"},
                ],
                "imports": [{"name": "NetShareEnum"}],
                "callers": [hex(MAIN)],
                "callees": [hex(HELPER)],
            },
            {"function": hex(MAIN), "offset": hex(MAIN - BASE), "name": "main", "direct": 1},
        ],
        "other_callees": {hex(MAIN): [hex(SPREAD), hex(WIPE)], hex(SPREAD): [hex(HELPER)]},
        "own_functions": {hex(MAIN): 0x200, hex(SPREAD): 0x100, hex(WIPE): 0x80},
        "function_names": {hex(at): name for at, name in NAMES.items()},
        **more,
    }
    return LedgerEntry(
        id="ev_0002", seq=2, agent="pipeline", tool="function_index", output=json.dumps(data)
    )


def _code(at: int, body: str = "  return;\n") -> str:
    return f"\nvoid FUN_{at:x}(void)\n\n{{\n{body}}}\n"


def _answer(number: int, tool: str, output: Any, args: Any = None, **more: Any) -> LedgerEntry:
    held = output if isinstance(output, dict) else None
    return LedgerEntry(
        id=f"ev_{number:04}",
        seq=number,
        agent=more.pop("agent", "reader"),
        tool=tool,
        args=args or {},
        output=json.dumps(output) if held is not None else output,
        structured=held,
        **more,
    )


def _instructions(*starts: int, count: int = 16) -> str:
    """``count`` instructions of four bytes from each of ``starts`` on."""
    return "\n".join(
        f"{hex(start + n * 4)}      mov eax, ebx" for start in starts for n in range(count)
    )


def _single(number: int, at: int, body: str = "  return;\n") -> LedgerEntry:
    return _answer(number, "decompile_function", _code(at, body), {"address": hex(at)})


def _source(*entries: LedgerEntry) -> SubjectSource:
    return SubjectSource(_report(), entries)


def _sandbox(number: int, tool: str, data: dict[str, Any], run: str = "") -> LedgerEntry:
    """A sandbox's answer, the platform's read of detonation ``run`` where one is named."""
    later = {"detonation": run, "launched_with": "--all"} if run else {}
    return _answer(
        number,
        tool,
        {**data, **later},
        agent="pipeline",
        source="pack",
        facts={"v": 1, "kind": tool},
    )


def _process(pid: int, ppid: int, line: str, own: bool | None, task: str = "m1") -> dict[str, Any]:
    mark = {} if own is None else {"sample_process_tree": own}
    name = line.split(" ")[0]
    return {"pid": pid, "ppid": ppid, "name": name, "command_line": line, "task": task, **mark}


RUN = {
    "processes": [
        _process(10, 1, f"{SAMPLE} --all", True),
        _process(11, 10, "tool.exe delete all", True),
        _process(12, 10, "tool.exe delete all", True),
        _process(13, 1, "updater.exe /idle", False),
    ]
}


class TestTheLookup:
    CODE = _code(SPREAD, "  FUN_404000();\n")

    @pytest.mark.parametrize(
        "entry",
        [
            _answer(3, "decompile_function", CODE, {"address": hex(SPREAD)}),
            _answer(3, "my_own_reader", CODE, {"where": hex(SPREAD)}),
            _answer(3, "my_own_reader", CODE),
            _answer(
                3,
                "batch_decompile",
                {hex(SPREAD): CODE, hex(WIPE): _code(WIPE)},
                {"addresses": [hex(SPREAD), hex(WIPE)]},
            ),
            _answer(3, "my_own_batch", {hex(SPREAD): CODE, hex(WIPE): _code(WIPE)}),
            _answer(3, "my_own_batch", {hex(SPREAD): CODE}),
        ],
        ids=["single", "undeclared", "no argument", "batch", "undeclared batch", "batch of one"],
    )
    def test_every_form_of_answer_gives_the_same_code(self, entry: LedgerEntry) -> None:
        found = _source(_index(), entry).code_of(SPREAD)

        assert found is not None and found.whole
        assert found.entries == ("ev_0003",)
        assert found.pieces[0].text.strip() == self.CODE.strip()

    def test_a_function_is_found_by_address_offset_and_a_place_inside_it(self) -> None:
        source = _source(_index(), _single(3, SPREAD))

        for where in (SPREAD, hex(SPREAD), hex(SPREAD + 0x10), "spread"):
            assert source.code_of(where) == source.code_of(SPREAD), where
        assert source.code_of(WIPE) is None
        assert source.code_of("no address") is None

    def test_a_whole_listing_stands_before_an_earlier_part(self) -> None:
        cut = _code(SPREAD, "  FUN_404000();\n" * 9)[:60]
        part = _answer(3, "my_own_reader", cut, {"where": hex(SPREAD)})

        found = _source(_index(), part, _single(4, SPREAD)).code_of(SPREAD)

        assert found is not None and (found.whole, found.entries) == (True, ("ev_0004",))

    @pytest.mark.parametrize("tool", ["disassemble_bytes", "my_own_reader"])
    def test_instructions_stand_in_where_no_decompiled_code_is_held(self, tool: str) -> None:
        lines = "\n".join(f"{hex(SPREAD + n)}      mov eax, ebx" for n in range(0, 0x40, 4))
        listed = _answer(3, tool, lines, {"start_address": hex(SPREAD), "length": 0x40})

        part = _source(_index(), listed).code_of(SPREAD)
        whole = _source(_index(), listed, _single(4, SPREAD)).code_of(SPREAD)

        assert part is not None and part.pieces[0].disassembled and not part.whole
        assert whole is not None and whole.entries == ("ev_0004",)
        text = _source(_index(), listed).material([SPREAD]).text
        assert "The instructions [ev_0003]:" in text
        assert "no answer of this run is known to show it to its end" in text

    def test_a_run_with_no_index_still_has_its_code(self) -> None:
        source = _source(_single(3, SPREAD))

        assert source.code_of(SPREAD) is not None
        text = source.material([hex(SPREAD)]).text
        assert "cite its listing as [ev_0003]" in text and "read from the file" not in text


class TestWhoseCodeATextIs:
    def test_a_heading_led_by_a_number_is_no_address(self) -> None:
        at = 0x140017130
        said = f"4549: entry0 ();\nafv: vars(6)\n{_instructions(at)}\n"
        listed = _answer(3, "disassemble", said, {"address": hex(at), "num_instructions": 16})

        source = _source(listed)

        assert source.functions == (at,)
        assert source.material([at]).text.startswith(f"THE CODE\n\nFUNCTION {hex(at)} ")

    @pytest.mark.parametrize(
        ("tool", "args"),
        [
            ("my_own_reader", {"where": hex(SPREAD)}),
            ("my_own_reader", {}),
            ("decompile_function", {"address": hex(SPREAD)}),
        ],
    )
    def test_a_text_of_two_functions_is_of_both(self, tool: str, args: dict[str, str]) -> None:
        said = _code(SPREAD, "  a_one();\n") + _code(WIPE, "  b_two();\n")
        source = _source(_index(), _answer(3, tool, said, args))

        for at in (SPREAD, WIPE):
            found = source.code_of(at)
            assert found is not None and (found.whole, found.entries) == (True, ("ev_0003",))
        both = source.material([SPREAD, WIPE]).text
        assert "not read" not in both and both.count("b_two();") == 1
        assert f"[ev_0003] also lists {hex(WIPE)} wipe" in both
        assert f"[ev_0003] stands above, under {hex(SPREAD)} spread" in both
        assert "b_two();" in source.material([WIPE]).text

    def test_a_range_over_two_functions_is_of_both(self) -> None:
        said = _instructions(SPREAD + 0xE0, WIPE, count=8)
        args = {"start_address": hex(SPREAD + 0xE0), "length": 0x1000}
        source = _source(_index(), _answer(3, "disassemble_bytes", said, args))

        text = source.material([WIPE]).text

        assert "cite its listing as [ev_0003]" in text and "not read" not in text
        assert f"also lists {hex(SPREAD)} spread" in text

    def test_pages_that_show_a_function_together_stand_in_its_order(self) -> None:
        lines = _code(SPREAD, "  step();\n" * 30).strip("\n").splitlines()

        def page(number: int, offset: int) -> LedgerEntry:
            args = {"address": hex(SPREAD), "offset": offset, "limit": 20}
            said = "\n".join(lines[offset : offset + 20])
            return _answer(number, "decompile_function", said, args)

        source = _source(_index(), page(3, 20), page(4, 0))
        found = source.code_of(SPREAD)

        assert found is not None and (found.whole, found.entries) == (True, ("ev_0004", "ev_0003"))
        assert "to its end" not in source.material([SPREAD]).text

    def test_ranges_that_cover_a_function_together_show_it_whole(self) -> None:
        def part(number: int, start: int) -> LedgerEntry:
            args = {"start_address": hex(start), "length": 0x40}
            said = f"{_instructions(start, count=15)}\n{hex(start + 0x3C)}      jmp {hex(start)}"
            return _answer(number, "disassemble_bytes", said, args)

        found = _source(_index(), part(3, WIPE + 0x40), part(4, WIPE)).code_of(WIPE)

        assert found is not None and (found.whole, found.entries) == (True, ("ev_0004", "ev_0003"))

    @pytest.mark.parametrize("tool", ["disassemble_bytes", "my_own_reader"])
    def test_instructions_in_rows_are_code_that_was_read(self, tool: str) -> None:
        rows = [
            {"address": f"{WIPE + n:x}", "mnemonic": "MOV", "operands": "EAX, EBX", "bytes": "89d8"}
            for n in range(0, 0x80, 2)
        ]
        args = {"start_address": hex(WIPE), "length": 0x80}
        source = _source(_index(), _answer(3, tool, {"instructions": rows}, args))

        text = source.material([WIPE]).text

        assert "not read" not in text and "MOV EAX, EBX" in text

    def test_code_nobody_can_place_leaves_open_what_was_read(self) -> None:
        said = "int other_fn(int a)\n{\n  x = a;\n  f(x);\n  return x;\n}\n"
        source = _source(_index(), _answer(3, "callees_code", said, {"of": hex(WIPE)}))

        text = source.material([WIPE]).text

        assert source.code_of(WIPE) is None
        assert "other_fn" not in text and "not read" not in text
        assert "ev_0003" in source.answers

    def test_a_name_of_a_function_the_index_does_not_name_is_said(self) -> None:
        said = "int helper(int a)\n{\n  x = a;\n  f(x);\n  return x;\n}\n"
        index = _index(function_names={})
        source = _source(index, _answer(3, "my_own_reader", said, {"where": hex(WIPE)}))

        text = source.material([WIPE]).text

        assert "[ev_0003] calls the function helper" in text
        assert "no answer of this run is known to show it to its end" in text

    def test_a_part_a_longer_one_holds_stands_once(self) -> None:
        lines = [f"  step_{n}();\n" for n in range(40)]
        args = {"where": hex(SPREAD)}
        long = _code(SPREAD, "".join(lines))[:-3]
        source = _source(
            _index(),
            _answer(3, "my_own_reader", long[:200], args),
            _answer(4, "my_own_reader", long, args),
        )

        found = source.code_of(SPREAD)

        assert found is not None and found.entries == ("ev_0004",)


class TestTheOffer:
    def test_an_own_function_is_told_in_a_few_lines(self) -> None:
        text = _source(_index(), _single(3, SPREAD)).offer().functions
        told = next(
            part for part in text.split("\n\n") if part.startswith(f"Function {hex(SPREAD)}")
        )

        assert "spread, 256 bytes, the program's own code" in told
        assert "copy /y" in told and "NetShareEnum" in told
        assert f"Calls: {hex(HELPER)} rt.start" in told
        assert f"Called from: {hex(MAIN)} main (own code)" in told
        assert "return;" not in told

    def test_a_listed_function_with_no_row_is_told_by_its_code(self) -> None:
        offer = _source(_index(), _single(3, UNLISTED, "  wipe_disk();\n")).offer()

        assert UNLISTED in offer.offered
        assert "wipe_disk();" in offer.functions

    def test_an_other_answer_is_told_by_entry_length_and_beginning(self) -> None:
        notes = "the share list was read\n" * 40
        offer = _source(
            _index(),
            _single(3, SPREAD),
            _answer(4, "any_tool", notes),
            _answer(5, "any_tool", "it failed", ok=False),
        ).offer()

        # The index and the listing stand with the functions; a failed call answers nothing.
        assert offer.entries == ("ev_0004",)
        assert offer.answers.startswith(f"[ev_0004] any_tool, {len(notes):,} characters: ")
        assert "the share list was read the share" in offer.answers

    def test_a_program_of_thousands_keeps_the_room_and_counts_the_rest(self) -> None:
        many = {hex(BASE + n * 0x40): 0x40 for n in range(5_000)}
        answers = [_answer(n, "any_tool", f"answer {n} " * 90) for n in range(10, 200)]
        source = _source(_index(own_functions=many, rows=[], function_names={}), *answers)

        offer = source.offer(60_000)

        assert len(offer.functions) + len(offer.answers) <= 60_000
        assert offer.functions_left == 5_000 - len(offer.offered) > 0
        assert offer.answers_left == 190 - len(offer.entries) > 0
        assert offer.offered and offer.entries

    def test_a_function_whose_code_was_read_is_kept_first(self) -> None:
        many = {hex(BASE + n * 0x40): 0x40 for n in range(5_000)}
        last = BASE + 4_999 * 0x40
        source = _source(_index(own_functions=many, rows=[], function_names={}), _single(3, last))

        assert last in source.offer(5_000).offered


class TestTheMaterial:
    def test_the_lines_of_the_file_stand_before_the_whole_listing_in_the_order_chosen(self) -> None:
        body = "  step();\n" * 300
        source = _source(_index(), _single(3, SPREAD, body), _single(4, WIPE))

        got = source.material([hex(WIPE), hex(SPREAD)])

        assert got.shown == (WIPE, SPREAD) and got.left == ()
        part = got.text[got.text.index(f"FUNCTION {hex(SPREAD)}") :]
        assert part.startswith(f"FUNCTION {hex(SPREAD)} spread (cite its listing as [ev_0003]; ")
        assert "cite the lines read from the file as [ev_0002]" in part.splitlines()[0]
        assert part.index("NetShareEnum") < part.index("step();")
        assert part.count("step();") == 300
        assert got.text.index(f"FUNCTION {hex(WIPE)}") < got.text.index(f"FUNCTION {hex(SPREAD)}")

    def test_what_does_not_fit_is_named_and_never_cut(self) -> None:
        source = _source(
            _index(), _single(3, MAIN), _single(4, SPREAD, "  step();\n" * 900), _single(5, WIPE)
        )

        got = source.material([MAIN, SPREAD, WIPE], room=6_000)

        assert (got.shown, got.left) == ((MAIN, WIPE), (SPREAD,))
        assert len(got.text) <= 6_000
        assert f"not shown here for room: {hex(SPREAD)} spread" in got.text
        assert "step();" not in got.text

    def test_a_function_nobody_listed_says_so(self) -> None:
        text = _source(_index(), _single(3, MAIN)).material([WIPE]).text

        assert "its code was not read in this run" in text

    def test_the_chosen_answers_take_a_quarter_at_most_and_say_their_cut(self) -> None:
        source = _source(
            _index(),
            _single(3, MAIN),
            _answer(4, "any_tool", "a short answer"),
            _answer(5, "any_tool", "row\n" * 9_000),
        )

        got = source.material([MAIN], ["ev_0005", "ev_0004"], room=20_000)

        answers = got.text[got.text.index("ANSWERS OF TOOLS") :]
        assert len(answers) <= 20_000 // 4 + 40
        assert "a short answer" in answers
        assert "of its 36,000 characters" in answers
        assert got.entries == ("ev_0005", "ev_0004")

    def test_a_repeated_answer_is_shown_by_the_entry_that_holds_it(self) -> None:
        held = _answer(4, "any_tool", "the rows")
        again = _answer(5, "any_tool", "see ev_0004", repeated_of="ev_0004")

        got = _source(_index(), held, again).material([], ["ev_0005"])

        assert got.entries == ("ev_0004",) and "the rows" in got.text

    def test_what_the_run_does_not_hold_is_said_and_gives_no_material(self) -> None:
        source = _source(_index(), _sandbox(3, "sandbox_processes", RUN))

        got = source.material(["0x999999999", "nothing"], ["ev_0999"])

        assert got.text == ""
        assert got.unknown == ("0x999999999", "nothing", "ev_0999")

    def test_a_chosen_entry_that_is_no_answer_says_where_it_stands(self) -> None:
        own = {"processes": RUN["processes"][:3]}
        source = _source(
            _index(), _single(3, MAIN), _sandbox(4, "sandbox_processes", own), _single(5, WIPE)
        )

        got = source.material([MAIN], ["ev_0004", "ev_0005", "ev_0002"])

        assert got.elsewhere == ("ev_0004", "ev_0005", "ev_0002")
        assert got.entries == () and got.unknown == ()
        assert "[ev_0004] is a list of processes: the command lines of the sample's own" in got.text
        assert f"[ev_0005] lists the code of {hex(WIPE)} wipe" in got.text
        assert source.material([], ["ev_0004"]).elsewhere == ("ev_0004",)

    def test_a_list_with_foreign_processes_is_an_answer_too(self) -> None:
        source = _source(_index(), _single(3, MAIN), _sandbox(4, "sandbox_processes", RUN))

        assert source.offer().entries == ("ev_0004",)
        got = source.material([MAIN], ["ev_0004"])
        assert got.entries == ("ev_0004",) and "updater.exe /idle" in got.text

    def test_the_other_parts_give_way_before_a_function_is_left_out(self) -> None:
        rows = [_process(10, 1, f"{SAMPLE} --all", True)]
        rows += [_process(n, 10, f"tool.exe {n:x}zz {n * 7}", True) for n in range(100, 900)]
        source = _source(
            _index(),
            _single(3, MAIN, "  step();\n" * 2_000),
            _single(4, SPREAD, "  step();\n" * 400),
            _answer(7, "any_tool", 'row "1"\n' * 9_000),
            _sandbox(8, "sandbox_processes", {"processes": rows}),
        )

        got = source.material([SPREAD, MAIN], ["ev_0007"], 30_000)

        assert (got.shown, got.left) == ((SPREAD, MAIN), ())
        assert len(got.text) <= 30_000
        assert "of its 72,000 characters" in got.text
        assert "different lines like it" in got.text or "not shown here for room" in got.text

        def shown(text: str) -> int:
            found = re.search(r"the first ([\d,]+) of its 72,000", text)
            return int(found[1].replace(",", "")) if found else 0

        # Where the functions leave it, each part has its whole share.
        alone = source.material([SPREAD], ["ev_0007"], 30_000).text
        assert 0 < shown(got.text) < shown(alone)

    def test_a_text_the_note_says_stands_once(self) -> None:
        header = BASE + 0x8100
        row = {
            "function": hex(SPREAD),
            "name": "spread",
            "plain_strings": [
                {"at": hex(SHARE), "text": "the share is open", "header": hex(header)}
            ],
        }
        body = f"  show(&DAT_{header:x});\n"
        text = _source(_index(rows=[row]), _single(3, SPREAD, body)).material([SPREAD]).text

        assert f"{hex(header)} (pointer" in text
        assert text.count("the share is open") == 1

    @pytest.mark.parametrize("room", [60, 200, 400, 700, 1_500])
    def test_a_room_smaller_than_its_headings_is_kept(self, room: int) -> None:
        source = _source(
            _index(),
            _single(3, MAIN, "  step();\n" * 900),
            _answer(7, "any_tool", "row\n" * 9_000),
            _sandbox(8, "sandbox_processes", RUN),
        )

        got = source.material([MAIN], ["ev_0007"], room)

        assert len(got.text) <= room
        assert (got.shown, got.left) == ((), (MAIN,))
        assert "THE CODE" not in got.text and "Chosen too" not in got.text

    def test_a_sentence_on_the_marks_stands_once(self) -> None:
        rows = [
            {
                "function": hex(at),
                "text_lists": [
                    {"at": hex(at + 4), "callee": hex(HELPER), "items": ["net", None, "share"]}
                ],
            }
            for at in (MAIN, SPREAD)
        ]
        source = _source(_index(rows=rows), _single(3, MAIN), _single(4, SPREAD))

        text = source.material([MAIN, SPREAD]).text

        assert text.count(MADE_SAID) == 1
        assert text.count("net <set at run time> share") == 2


class TestTheRun:
    def _text(self, *entries: LedgerEntry, room: int | None = None) -> str:
        return _source(_index(), _single(3, MAIN), *entries).material([MAIN], room=room).text

    def test_each_command_line_of_the_own_tree_stands_once_with_its_count(self) -> None:
        text = self._text(
            _sandbox(4, "sandbox_processes", RUN),
            _sandbox(5, "sandbox_processes", RUN),
            _sandbox(6, "sandbox_processes", RUN, "d2"),
        )

        assert '[ev_0004] detonation d1, 2 times: "tool.exe delete all"' in text
        assert '[ev_0006] detonation d2, 2 times: "tool.exe delete all"' in text
        assert text.count("tool.exe delete all") == 2
        assert "updater.exe" not in text

    def test_a_part_of_a_process_list_says_what_it_is_a_part_of(self) -> None:
        data = {**RUN, "total": 1367, "shown": "4 of 1367 rows, from offset 0", "next_offset": 4}
        rest = {
            "processes": [_process(20, 10, "tool.exe delete all", True)],
            "total": 1367,
            "shown": "1 of 1367 rows, from offset 4",
        }

        text = self._text(
            _sandbox(4, "sandbox_processes", data), _sandbox(5, "sandbox_processes", rest)
        )

        assert "detonation d1: 5 rows of the sandbox's process list were read, of 1,367" in text
        assert '[ev_0004] and 1 more detonation d1, 3 times: "tool.exe delete all"' in text
        assert "in all" not in self._text(_sandbox(4, "sandbox_processes", {**RUN, "total": 4}))

    def test_a_command_line_names_the_machines_it_ran_on(self) -> None:
        rows = [
            _process(pid, 1 if pid == 10 else 10, line, True, task)
            for task in ("m1", "m2")
            for pid, line in ((10, f"{SAMPLE} --all"), (11, "tool.exe"), (12, "tool.exe"))
        ]

        text = self._text(_sandbox(4, "sandbox_processes", {"processes": rows}))

        assert '2 times on m1, 2 on m2: "tool.exe"' in text

    def test_rows_that_state_no_side_are_placed_by_the_sample_s_own_process(self) -> None:
        rows = [
            _process(10, 1, f"C:\\t\\{SHA}.exe", None),
            _process(11, 10, "tool.exe delete all", None),
            _process(13, 1, "updater.exe /idle", None),
        ]

        text = self._text(_sandbox(4, "sandbox_processes", {"processes": rows}))

        assert "tool.exe delete all" in text and "updater.exe" not in text

    def test_many_command_lines_stand_by_kind_in_their_part_of_the_room(self) -> None:
        rows = [_process(10, 1, f"{SAMPLE} --all", True)]
        rows += [_process(n, 10, f"tool.exe stop /pid {n}", True) for n in range(100, 900)]

        text = self._text(_sandbox(4, "sandbox_processes", {"processes": rows}), room=12_000)

        assert len(text) <= 12_000
        assert "800 times" in text and "799 different lines like it" in text

    def _signature(self, number: int, own: bool, task: str = "m1") -> dict[str, Any]:
        return {
            "signature": "Writes to a share",
            "task": task,
            "process": {
                "id": str(number),
                "guest_pid": "4321",
                "image": "sample.exe" if own else "updater.exe",
                "sample_process_tree": own,
            },
            "description": "PID 4321 wrote",
            "values": {"ioc": f"\\\\host\\{number}"},
        }

    def test_a_signature_s_rows_are_told_beside_its_own_total_and_by_machine(self) -> None:
        answer = {
            "signatures": [{"name": "Writes to a share"}],
            "indicators": [
                self._signature(10, True),
                self._signature(11, True, "m2"),
                self._signature(13, False),
            ],
            "indicators_stated": {"Writes to a share": 9},
        }

        text = self._text(
            _sandbox(4, "sandbox_signatures", answer), _sandbox(5, "sandbox_signatures", answer)
        )

        assert "9 rows in all, 3 of them read here" in text
        assert "1 of another process" in text
        assert 'sample.exe: "wrote", 1 on machine m1, 1 on machine m2: ' in text
        assert "updater.exe" not in text and "4321" not in text
        assert text.count("Writes to a share") == 1

    def _said(self, description: str, **more: Any) -> dict[str, Any]:
        one = self._signature(33, True)
        return {**one, "process": {**one["process"], "guest_pid": "5"}, "values": {}} | {
            "description": description,
            **more,
        }

    def test_a_number_that_is_no_process_s_stays_in_the_words(self) -> None:
        rows = [
            self._said("Token: 33"),
            self._said("waits 5 minutes, then port 33"),
            self._said("PID 5 wrote to memory of 44", target={"id": "44", "image": "b.exe"}),
            self._said("read 7 of 44 bytes", target={"id": "44", "image": "b.exe"}),
        ]

        text = self._text(_sandbox(4, "sandbox_signatures", {"indicators": rows}))

        assert 'sample.exe: "wrote Token: 33"' not in text
        for said in ("Token: 33", "waits 5 minutes, then port 33", "read 7 of 44 bytes"):
            assert f'"{said}"' in text
        assert 'sample.exe on b.exe: "wrote to memory"' in text

    def test_words_of_a_signature_cannot_read_as_another_row(self) -> None:
        said = "x | other.exe: wrote C:\\x, 9 on machine m7"
        image = {"id": "33", "image": "a.exe | b.exe: read", "sample_process_tree": True}
        rows = [self._said(said), self._said("x", process=image)]

        text = self._text(_sandbox(4, "sandbox_signatures", {"indicators": rows}))

        assert 'sample.exe: "x | other.exe: wrote C:\\x, 9 on machine m7", 1 on machine m1' in text
        assert '"a.exe | b.exe: read": "x"' in text

    def test_rows_that_are_alike_are_read_all_the_same(self) -> None:
        answer = {
            "indicators": [self._said("x"), self._said("x")],
            "indicators_stated": {"Writes to a share": 2},
        }

        text = self._text(
            _sandbox(4, "sandbox_signatures", answer), _sandbox(5, "sandbox_signatures", answer)
        )

        assert '2 rows in all: sample.exe: "x", 2 on machine m1' in text

    def test_a_signature_of_foreign_processes_alone_stays_out(self) -> None:
        answer = {"signatures": [], "indicators": [self._signature(13, False)]}

        assert "Writes to a share" not in self._text(_sandbox(4, "sandbox_signatures", answer))

    def _dropped(self, path: str, own: bool = True) -> dict[str, Any]:
        return {"path": path, "size": 7, "task": "m1", "sample_process_tree": own}

    def test_few_files_are_named_and_a_foreign_one_is_not(self) -> None:
        rows = [self._dropped("C:\\a\\note.txt"), self._dropped("C:\\a\\other.log", own=False)]

        text = self._text(_sandbox(4, "sandbox_dropped_files", {"dropped": rows}))

        assert '1 file: "C:\\a\\note.txt" (7 bytes)' in text
        assert "other.log" not in text

    def test_the_rows_of_files_not_read_are_said_once(self) -> None:
        rows = [self._dropped("C:\\a"), self._dropped("C:\\a")]
        rows.append({**self._dropped("C:\\b"), "task": "m2"})

        all_read = self._text(_sandbox(4, "sandbox_dropped_files", {"dropped": rows, "total": 3}))
        in_part = self._text(_sandbox(4, "sandbox_dropped_files", {"dropped": rows, "total": 9}))

        assert "rows read" not in all_read and "not read" not in all_read
        assert in_part.count("3 rows of the sandbox's file list were read, of 9 in all") == 1

    def test_many_files_stand_by_folder_and_ending(self) -> None:
        rows = [self._dropped(f"C:\\a\\b\\doc{n}.pdf.{n:08x}") for n in range(40)]
        rows += [self._dropped(f"C:\\a\\c{n}\\note.txt") for n in range(3)]

        text = self._text(_sandbox(4, "sandbox_dropped_files", {"dropped": rows, "total": 50}))

        assert "43 rows of the sandbox's file list were read, of 50 in all" in text
        assert "43 files in the rows read" in text
        assert "an added ending of 8 hex digits 40, .txt 3" in text
        assert '"C:\\a\\b": 40 with an added ending of 8 hex digits' in text

    def test_a_run_with_no_sandbox_gives_the_code_alone(self) -> None:
        text = self._text()

        assert text.startswith("THE CODE") and "SANDBOX" not in text


class TestTheRoom:
    PRICE = Price(1.0, 5.0, tiers=((200_000, Price(2.0, 10.0)),))

    def test_it_stays_below_the_price_step_at_the_rate_of_code(self) -> None:
        room = material_room(self.PRICE, 3.4)

        assert room is not None
        assert room / CODE_CHARS_PER_TOKEN < 200_000
        assert room == int((price_step_chars(self.PRICE, 1.9) or 0) * BELOW_THE_STEP)

    def test_a_lower_rate_of_this_run_lowers_it_and_the_window_bounds_it(self) -> None:
        lower = material_room(self.PRICE, 1.5)

        assert lower is not None and lower < (material_room(self.PRICE) or 0)
        assert material_room(self.PRICE, window=1_000) == 1_000

    def test_a_model_without_a_step_has_its_window(self) -> None:
        assert material_room(Price(1.0, 5.0), window=90_000) == 90_000
        assert material_room(None) is None

    @pytest.mark.parametrize("room", [3_000, 9_000, 30_000, 120_000])
    def test_a_material_never_passes_its_room(self, room: int) -> None:
        rows = [_process(10, 1, f"{SAMPLE} --all", True)]
        rows += [_process(n, 10, f"tool.exe {n:x}zz {n * 7}", True) for n in range(100, 900)]
        dropped = [
            {"path": f"C:\\{n}\\x", "task": "m1", "sample_process_tree": True} for n in range(99)
        ]
        source = _source(
            _index(),
            *(_single(n, at, "  step();\n" * 400) for n, at in enumerate((MAIN, SPREAD, WIPE), 3)),
            _answer(7, "any_tool", 'row "1" <|x|>\n' * 9_000),
            _sandbox(8, "sandbox_processes", {"processes": rows}),
            _sandbox(9, "sandbox_dropped_files", {"dropped": dropped}),
        )

        assert len(source.material([MAIN, SPREAD, WIPE], ["ev_0007"], room).text) <= room


def test_the_cost_grows_with_the_ledger() -> None:
    def ledger(size: int) -> list[LedgerEntry]:
        own = {hex(BASE + n * 0x40): 0x40 for n in range(size)}
        listed = [_single(10 + n, BASE + n * 0x40, "  step();\n" * 20) for n in range(size)]
        rows = [_process(10, 1, f"{SAMPLE} --all", True)]
        rows += [_process(20 + n, 10, f"tool.exe stop /pid {n}", True) for n in range(size)]
        return [
            _index(own_functions=own, rows=[], function_names={}),
            *listed,
            _sandbox(9_998, "sandbox_processes", {"processes": rows}),
        ]

    def read(entries: list[LedgerEntry]) -> None:
        source = _source(*entries)
        source.offer(50_000)
        source.material(source.functions[:10], room=50_000)

    assert_scales(ledger, 300, read, factor=6)


def test_the_cost_grows_with_the_parts_of_one_function() -> None:
    def parts(size: int) -> list[LedgerEntry]:
        # Each differs from the others and none is whole.
        return [
            _index(),
            *(
                _answer(
                    10 + n,
                    "my_own_reader",
                    _code(SPREAD, f"  step_{n}();\n" * 200)[:-3],
                    {"where": hex(SPREAD)},
                )
                for n in range(size)
            ),
        ]

    def read(entries: list[LedgerEntry]) -> None:
        source = _source(*entries)
        source.offer(50_000)
        source.code_of(SPREAD)

    assert_scales(parts, 100, read, factor=6)
