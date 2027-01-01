"""Beside a code listing stand first the calls its code hands a list of texts, each whole.

A decompiler writes such a list as many stores into its frame, in an order of its own. The
index read each one from the code, so it is said as one line, in its order, under what is
called; what the file does not fix stands as a number at its place, and where it comes from
once before the calls, one value and one call a line. A list is of a listing that names the
function, every text of the list and what is called.
"""

from __future__ import annotations

import json
import re
from typing import Any

import pytest

from malspark.agents.listing_notes import MAX_LISTS_CHARS, MAX_NOTE_CHARS, ListingNotes, lists_told
from malspark.analysis.handed_calls import MADE_SAID
from malspark.analysis.program_map import HandedList, MadeFrom, program_map
from malspark.schemas.evidence import LedgerEntry
from tests.linear_cost import assert_scales

BASE = 0x400000
F, RUN, OTHER = BASE + 0x1000, BASE + 0x2000, BASE + 0x3000
WORDS = ["program", "first part of it", "second part of it", "a third part of it"]
AT = {text: BASE + 0x9000 + 0x40 * n for n, text in enumerate(WORDS)}
SECOND = WORDS[2]


def _call(at: int = 0x1080, **changes: Any) -> dict[str, Any]:
    held = {
        "at": hex(BASE + at),
        "callee": hex(RUN),
        "before": ["program"],
        "entries": 3,
        "items": ["first part of it", None, {"made_from": [SECOND]}],
    }
    return held | changes


def _row(function: int, lists: list[dict[str, Any]], texts: list[str] = WORDS) -> dict[str, Any]:
    return {
        "function": hex(function),
        "plain_strings": [{"text": t, "at": hex(AT[t]), "length": len(t)} for t in texts],
        "text_lists": lists,
        "callees": [hex(RUN), hex(OTHER)],
    }


def _index(*rows: dict[str, Any], **changes: Any) -> LedgerEntry:
    data = {
        "image_base": hex(BASE),
        "rows": list(rows) or [_row(F, [_call()])],
        "function_names": {hex(RUN): "tool.run"},
    } | changes
    return LedgerEntry(
        id="ev_0024", tool="function_index", agent="pipeline", ok=True, output=json.dumps(data)
    )


def _notes(index: LedgerEntry | None = None) -> ListingNotes:
    held = program_map([index if index is not None else _index()])
    return ListingNotes(lambda: held, lambda: [])


def _listing(**args: Any) -> LedgerEntry:
    return LedgerEntry(id="ev_0100", tool="decompile_function", agent="static", ok=True, args=args)


def _code(*texts: str, function: int = F, callee: int | None = RUN) -> str:
    """A decompiled function that names ``texts`` by their addresses."""
    stores = "".join(f"  local_{n + 1}8 = &DAT_{AT[t]:08x};\n" for n, t in enumerate(texts))
    called = f"  FUN_{callee:08x}(&local_18, 3, 3);\n" if callee else ""
    return f"void FUN_{function:08x}(void)\n{{\n{stores}{called}}}"


USED = WORDS[:3]
CALLS = "Calls that are handed texts, the texts in their order."
HEAD = (
    "Values set at run time in 0x401000; each number is a value of its own, the same wherever it "
    "stands. In your own text say what it is, never its number:\n"
)
LINE = '0x401080 `program "first part of it" {1} {2}`\n'
MADE = (
    "{1}: where it comes from was not read\n"
    '{2}: what a call the index does not name gives back, given "second part of it"\n'
)
TO = "The calls of 0x401000:\nTo 0x402000 tool.run:\n"
SAID = f"{CALLS}\n{HEAD}{MADE}{TO}{LINE}"


def test_the_lists_stand_first_in_the_note_whole_and_in_order() -> None:
    note = _notes().note(_listing(), _code(*USED))
    assert f"cite [ev_0024] for it. {SAID}{MADE_SAID}. Where the texts of" in note
    assert note.count("in a call is a value set at run time") == 1


def test_the_lists_of_one_listing_are_in_the_order_of_their_calls() -> None:
    lists = [_call(0x10F0, items=[SECOND, "1"]), _call(0x1080)]
    note = _notes(_index(_row(F, lists))).note(_listing(), _code(*USED))
    # What is called is named once; a text the index has no address of is not looked for.
    second = '0x4010f0 `program "second part of it" 1 <1 more value not written here>`\n'
    assert f"{TO}{LINE}{second}" in note and note.count("tool.run") == 1


def test_the_calls_of_each_callee_stand_together() -> None:
    lists = [
        _call(at, callee=hex(to)) for at, to in ((0x1080, RUN), (0x1090, OTHER), (0x10A0, RUN))
    ]
    note = _notes(_index(_row(F, lists))).note(_listing(), _code(*USED, callee=None))
    assert re.findall(r"^(?:To 0x\w+|0x4010\w0)", note, re.MULTILINE) == [
        *("To 0x402000", "0x401080", "0x4010a0"),
        *("To 0x403000", "0x401090"),
    ]


@pytest.mark.parametrize(
    "text",
    [
        _code(USED[0], USED[2]),
        _code(*USED, function=OTHER),
        _code(*USED, callee=OTHER),
    ],
    ids=["a text is missing", "another function", "another call"],
)
def test_a_listing_that_does_not_hold_it_all_is_not_told(text: str) -> None:
    note = _notes().note(_listing(), text)
    assert "Texts: " in note and CALLS not in note


def test_a_listing_that_names_no_call_is_told() -> None:
    assert SAID in _notes().note(_listing(), _code(*USED, callee=None))


def test_a_page_of_a_long_listing_is_told_by_the_address_asked_for() -> None:
    page = _code(*USED).split("{\n", 1)[1]
    assert CALLS not in _notes().note(_listing(), page)
    assert SAID in _notes().note(_listing(address=hex(F)), page)
    # One that holds a part of the list is told nothing of it.
    rest = page.split("\n", 2)[2]
    assert CALLS not in _notes().note(_listing(address=hex(F)), rest)


def test_the_call_s_own_address_in_a_disassembly_is_enough() -> None:
    lines = [f"  {BASE + 0x1050 + n:x}: lea rax, [{hex(AT[t])}]" for n, t in enumerate(USED)]
    text = "\n".join([*lines, "  401080: call rbx"])
    assert SAID in _notes().note(_listing(), text)


def test_the_page_that_holds_the_call_says_where_the_list_stands_whole() -> None:
    """The texts of the list are named on the page before."""
    notes = _notes()
    page = f"  401078: lea rax, [{hex(AT[USED[2]])}]\n  401080: call 0x{RUN:x}"
    note = notes.note(_listing(), page)
    assert (
        "Calls handed texts this answer does not show, as where the listing goes on on another "
        "page: 0x401080 (whole in the row of 0x401000 in [ev_0024])."
    ) in note
    assert CALLS not in note
    # The list itself is still told beside a listing that holds all of it.
    lines = [f"  {BASE + 0x1050 + n:x}: lea rax, [{hex(AT[t])}]" for n, t in enumerate(USED)]
    whole = notes.note(_listing(), "\n".join([*lines, page]))
    assert SAID in whole and "does not show" not in whole


def test_what_a_call_was_given_and_the_index_did_not_read_is_said_in_its_place() -> None:
    items = [{"made_from": ["first part of it", None, SECOND]}, SECOND]
    row = _row(F, [_call(before=[None, "program"], items=items, entries=2)])
    note = _notes(_index(row)).note(_listing(), _code(*USED))
    assert (
        '{2}: what a call the index does not name gives back, given "first part of it", ?, '
        '"second part of it"\n'
    ) in note
    assert '`{1} program {2} "second part of it"`\n' in note


def test_a_text_the_listing_shows_counts_as_named() -> None:
    shown = _code(USED[1], USED[2]).replace("}", '  puts("program", "first part of it");\n}')
    assert SAID in _notes().note(_listing(), shown)


def test_a_quoted_text_may_run_on_and_double_its_backslashes() -> None:
    path = "C:\\a\\place of it"
    row = _row(F, [_call(items=[path, SECOND])])
    row["plain_strings"].append({"text": path, "at": "0x40a000", "length": len(path)})
    shown = _code(SECOND).replace("}", '  x = "C:\\\\a\\\\place of itthe next text";\n}')
    note = _notes(_index(row)).note(_listing(), shown)
    assert "To 0x402000 tool.run:\n0x401080 `program " in note
    # Within another text it is not shown.
    inside = shown.replace('"C:', '"at C:')
    assert CALLS not in _notes(_index(row)).note(_listing(), inside)


def test_a_text_a_result_was_made_from_need_not_be_shown() -> None:
    assert SAID in _notes().note(_listing(), _code(*USED[:2]))


def test_it_is_said_though_its_texts_were_told_before_and_then_once() -> None:
    notes = _notes(_index(_row(F, [_call()]), _row(OTHER, [])))
    before = notes.note(_listing(), _code(*USED, function=OTHER))
    assert "Texts: " in before and CALLS not in before
    after = notes.note(_listing(), _code(*USED))
    assert SAID in after and "Texts: " not in after
    # A text said above is named by its address there.
    assert (
        "Said beside an earlier answer above: the texts at 0x409000, 0x409040, 0x409080." in after
    )
    assert notes.note(_listing(), _code(*USED)) == ""


def test_two_listings_that_share_texts_are_each_told_their_own() -> None:
    notes = _notes(_index(_row(F, [_call()]), _row(OTHER, [_call(0x3080)])))
    one = notes.note(_listing(), _code(*USED))
    two = notes.note(_listing(), _code(*USED, function=OTHER))
    assert "0x401080 `" in one and "0x403080" not in one
    assert "0x403080 `" in two and "0x401080" not in two


def test_a_listing_that_writes_offsets() -> None:
    text = _code(*USED)
    for address in (F, RUN, *AT.values()):
        text = text.replace(f"{address:08x}", f"{address - BASE:08x}")
    note = _notes().note(_listing(), text)
    assert "read as offsets" in note
    assert 'To 0x402000 tool.run:\n0x401080 (offset 0x1080) `program "first part' in note


def _many(calls: int, functions: tuple[int, ...] = (F,)) -> tuple[ListingNotes, str, list[str]]:
    """Functions that each hand ``calls`` calls long texts, one listing of them all, and the
    texts."""
    texts = [f"text number {n:03d} " + "x" * 80 for n in range(60)]
    places = {t: BASE + 0x9000 + 0x100 * n for n, t in enumerate(texts)}
    rows = [
        _row(f, [_call(f - BASE + 0x80 + n, items=texts[n : n + 3]) for n in range(calls)], [])
        for f in functions
    ]
    rows[0]["plain_strings"] = [{"text": t, "at": hex(a)} for t, a in places.items()]
    heads = [f"void FUN_{f:08x}(void)" for f in functions]
    return (
        _notes(_index(*rows)),
        "\n".join([*heads, *(f"  &DAT_{a:08x};" for a in places.values())]),
        texts,
    )


def test_the_calls_take_no_room_from_the_other_parts() -> None:
    without, listing, _texts = _many(0)
    assert len(without.note(_listing(), listing)) <= MAX_NOTE_CHARS
    notes, listing, _texts = _many(50)
    note = notes.note(_listing(), listing)
    assert MAX_NOTE_CHARS < len(note) <= MAX_NOTE_CHARS + MAX_LISTS_CHARS


def test_the_calls_of_one_function_are_left_out_from_the_last_on_and_named() -> None:
    notes, listing, _texts = _many(50)
    note = notes.note(_listing(), listing)
    told = [int(at, 16) for at in re.findall(r"(0x4010\w\w) `", note)]
    assert told == list(range(BASE + 0x1080, BASE + 0x1080 + len(told))) and 10 < len(told) < 50
    first = BASE + 0x1080 + len(told)
    assert (
        f"Not shown here, and so not absent: the calls at {hex(first)}, {hex(first + 1)}, " in note
    )
    assert " in 0x401000, " in note
    # Where the conversation has no room for them, every one is.
    none = _many(3)[0].note(_listing(), listing, lists=0)
    assert "not absent: the calls at 0x401080, 0x401081, 0x401082 in 0x401000" in none


def test_every_function_listed_has_room_for_its_own_calls() -> None:
    alone, listing, _texts = _many(15)
    first = alone.note(_listing(), listing)
    both, listing, _texts = _many(15, (F, OTHER + 0x2000))
    note = both.note(_listing(), listing)
    assert [f"{hex(at)} `" in note for at in (0x40108E, 0x40508E)] == [True, True]
    assert "0x40108e `" in first and len(note) > MAX_LISTS_CHARS


def test_a_text_is_cut_only_where_the_calls_do_not_fit_whole() -> None:
    long = "a long text " * 60
    held = _index(_row(F, [_call(items=[long, SECOND], entries=2)]))
    assert f'`program "{long}" "second part of it"`\n' in _notes(held).note(
        _listing(), _code(*USED)
    )
    cut = _notes(held).note(_listing(), _code(*USED), lists=600)
    assert "(the first 200 of its 720 characters)" in cut


def test_what_a_mark_is_stands_once_in_a_conversation() -> None:
    notes = _notes(_index(_row(F, [_call()]), _row(OTHER, [_call(0x3080)])))
    assert MADE_SAID in notes.note(_listing(), _code(*USED))
    assert MADE_SAID not in notes.note(_listing(), _code(*USED, function=OTHER))
    # And not where nothing holds one.
    whole = _index(_row(F, [_call(items=[SECOND], entries=1)]))
    assert MADE_SAID not in _notes(whole).note(_listing(), _code(*USED))


@pytest.mark.parametrize(
    ("changes", "said"),
    [
        ({"callee": None}, "To a function the index does not name:\n0x401080 `program "),
        ({"callee": "CreateThing"}, "To CreateThing:\n0x401080 `program "),
        ({"slot": "0x40a000", "callee": None}, "Through 0x40a000:\n0x401080 `program "),
        ({"slot": "0x40a000", "callee": "Thing"}, "Through 0x40a000 Thing:\n0x401080 `"),
        ({"before": []}, 'tool.run:\n0x401080 `"first part of it" '),
        ({"before_left_out": 2}, "`program <2 more texts not written here> "),
        ({"items_left_out": 4, "entries": 7}, " <4 more values not written here>`"),
        ({"texts_shortened": 1}, " <1 text written in part>`"),
        ({"ends_at_null": True}, " {1} <or the end of the list> {2} <or the end"),
    ],
)
def test_what_is_called_and_what_is_left_out(changes: dict[str, Any], said: str) -> None:
    note = _notes(_index(_row(F, [_call(**changes)]))).note(_listing(), _code(*USED, callee=None))
    assert said in note


def test_the_map_reads_what_the_answer_states() -> None:
    items = ["a", None, 7, {"made_from": ["b", {"made_from": ["c"]}], "left_out": 2}, {}]
    broken = [{"at": "nowhere"}, "no cell", _call(0x10C0, items="no list", entries=None)]
    held = program_map([_index(_row(F, [_call(items=items, entries=5), *broken]))])
    made = MadeFrom(("b", MadeFrom(("c",))), 2)
    assert held.lists == (
        HandedList(0x401080, F, ("a", None, None, made, None), 5, ("program",), RUN),
        HandedList(0x4010C0, F, (), 0, ("program",), RUN),
    )
    assert held.lists[0].texts == {"a", "b", "c"}
    deep: Any = "x"
    for _ in range(40):
        deep = {"made_from": [deep]}
    assert program_map([_index(_row(F, [_call(items=[deep])]))]).lists[0].texts == frozenset()


def test_the_cost_grows_with_the_lists_and_the_listing() -> None:
    def build(size: int) -> tuple[ListingNotes, str]:
        texts = {f"text number {n:05d}": BASE + 0x100000 + 0x20 * n for n in range(size)}
        words = list(texts)
        row = _row(F, [_call(0x1080 + n, items=words[n : n + 2]) for n in range(size)], [])
        row["plain_strings"] = [{"text": t, "at": hex(a)} for t, a in texts.items()]
        code = "\n".join(f"  &DAT_{a:08x};" for a in texts.values())
        return _notes(_index(row)), f"void FUN_{F:08x}(void)\n{{\n{code}\n}}"

    assert_scales(build, 400, lambda held: held[0].note(_listing(), held[1]))


def test_a_value_is_said_once_in_a_conversation_and_keeps_its_number() -> None:
    came = {"value": 1, "handed_in": "rax"}
    lists = [
        _call(items=["first part of it", came, {"value": 2, "made_by": "GetThing"}]),
        _call(0x1090, items=[SECOND, {"value": 1}, None]),
    ]
    notes = _notes(_index(_row(F, lists)))
    one = notes.note(_listing(), _code(*USED[:2]))
    assert "{1}: an argument of this function, as it came in (rax)\n{2}: what GetThing" in one
    assert "{3}" not in one and '`program "first part of it" {1} {2}`\n' in one
    two = notes.note(_listing(), _code(USED[0], SECOND))
    assert (
        f"{HEAD}{{1}}: said above for 0x401000\n{{3}}: where it comes from was not read\n{TO}"
        '0x401090 `program "second part of it" {1} {3}`\n'
    ) in two
    assert "an argument of this function" not in two and MADE_SAID not in two


def test_a_value_is_said_again_where_the_conversation_lost_the_note_that_said_it() -> None:
    came, cleared = {"value": 1, "handed_in": "rax"}, [0]
    lists = [_call(items=["first part of it", came]), _call(0x1090, items=[SECOND, came])]
    held = program_map([_index(_row(F, lists))])
    notes = ListingNotes(lambda: held, lambda: [], cleared=lambda: cleared[0])
    assert "{1}: an argument of this function" in notes.note(_listing(), _code(*USED[:2]))
    cleared[0] += 1
    again = notes.note(_listing(), _code(USED[0], SECOND))
    assert "{1}: an argument of this function" in again and MADE_SAID in again
    assert "said above" not in again


def test_a_number_told_before_another_function_s_says_whose_it_is() -> None:
    """Of two calls of one function with one value, told apart by a call of another function
    whose first value has the same number."""
    came, other = {"value": 1, "handed_in": "rax"}, {"value": 1, "made_by": "GetOther"}
    first = _row(F, [_call(items=["first part of it", came]), _call(0x1090, items=[SECOND, came])])
    notes = _notes(_index(first, _row(OTHER, [_call(0x3080, items=[WORDS[3], other])])))
    one = notes.note(_listing(), _code(*USED[:2]))
    between = notes.note(_listing(), _code(USED[0], WORDS[3], function=OTHER))
    last = notes.note(_listing(), _code(USED[0], SECOND))
    assert "{1}: an argument" in one and "{1}: what GetOther gives back\n" in between
    assert f"{HEAD}{{1}}: said above for 0x401000\n{TO}0x401090 `" in last
    # One met only in what another was given is pointed to as well.
    made = {"made_by": "GetThing", "made_from": [came]}
    row = _row(F, [_call(items=["first part of it", came]), _call(0x1090, items=[SECOND, made])])
    notes = _notes(_index(row))
    notes.note(_listing(), _code(*USED[:2]))
    last = notes.note(_listing(), _code(USED[0], SECOND))
    assert "{1}: said above for 0x401000\n{2}: what GetThing gives back, given {1}\n" in last


def test_calls_without_a_value_are_said_of_their_function_too() -> None:
    row = _row(F, [_call(items=[SECOND], entries=1)])
    note = _notes(_index(row)).note(_listing(), _code(*USED))
    assert f'{CALLS}\n{TO}0x401080 `program "second part of it"`\n' in note


def test_what_a_maker_holds_is_said_once_a_function() -> None:
    made = [{"made_by": hex(OTHER), "made_from": [str(n)]} for n in range(3)]
    lists = [_call(items=["first part of it", *made[:2]]), _call(0x1090, items=[SECOND, made[2]])]
    maker = _row(OTHER, [], [WORDS[3]])
    notes = _notes(_index(_row(F, lists), maker))
    one = notes.note(_listing(), _code(*USED[:2]))
    assert '{1}: what 0x403000 (holds the text "a third part of it") gives back, given "0"' in one
    assert '{2}: what 0x403000 gives back, given "1"' in one
    # Nor in a later note of the same function.
    two = notes.note(_listing(), _code(USED[0], SECOND))
    assert '{3}: what 0x403000 gives back, given "2"' in two


def test_a_cut_text_counts_its_own_characters_alone() -> None:
    joined = {"made_by": hex(OTHER), "made_from": ["y" * 300, {"handed_in": "rax"}, "x" * 300]}
    early = {"made_by": hex(OTHER), "made_from": ["y" * 199, {"handed_in": "rbx"}, "x" * 300]}
    row = _row(F, [_call(items=[SECOND, joined, early], entries=3)])
    names = {hex(RUN): "tool.run", hex(OTHER): "runtime.concatstring3"}
    note = _notes(_index(row, function_names=names)).note(_listing(), _code(*USED), lists=1_000)
    assert "(the first 200 of its 600 characters)" in note
    # No number is cut in two, and none that is cut off is explained as shown.
    assert "(the first 199 of its 499 characters)" in note and "yyy{" not in note


def test_the_lines_a_quoted_row_is_read_by_hold_every_value_of_the_function() -> None:
    calls = [
        _call(0x1080 + n, items=[SECOND, *({"made_by": f"GetThing{n}{m}"} for m in range(23))])
        for n in range(2)
    ]
    (told,) = lists_told(program_map([_index(_row(F, calls))]))
    assert told.count("The calls of 0x401000: to 0x402000 tool.run: 0x") == 2
    assert told.endswith("\n{46}: what GetThing122 gives back")


def test_the_values_of_two_functions_stand_each_before_its_own_calls() -> None:
    notes = _notes(_index(_row(F, [_call()]), _row(OTHER, [_call(0x3080)])))
    note = notes.note(_listing(), _code(*USED) + _code(*USED, function=OTHER))
    places = [
        note.index(said)
        for said in ("time in 0x401000; ", "0x401080 `", "time in 0x403000; ", "0x403080 `")
    ]
    assert places == sorted(places)


def test_a_call_with_no_room_for_its_values_is_left_out_with_them() -> None:
    """The texts are cut first, then a call is left out; none stands without its values."""
    given = [{"made_by": "GetThing", "made_from": [f"text {n} " + "x" * 300]} for n in range(30)]
    lists = [_call(0x1080 + n, items=[SECOND, one]) for n, one in enumerate(given)]
    note = _notes(_index(_row(F, lists))).note(_listing(), _code(*USED))
    shown = re.findall(r"`program \"second part of it\" \{(\d+)\}", note)
    assert 5 < len(shown) < 30 and "not absent: the calls at " in note
    assert re.findall(r"\{(\d+)\}: what GetThing", note) == shown
    assert "(the first 200 of its 307 characters)" in note


def test_values_each_made_of_the_one_before_cost_what_the_calls_do() -> None:
    def build(size: int) -> tuple[ListingNotes, LedgerEntry]:
        made = [{"value": 1, "made_by": "GetThing"}]
        made += [
            {"value": n + 1, "made_by": "GetThing", "made_from": [{"value": n}]}
            for n in range(1, size)
        ]
        lists = [_call(0x1080 + n, items=[SECOND, one]) for n, one in enumerate(made)]
        return _notes(_index(_row(F, lists))), _index(_row(F, lists))

    def read(held: tuple[ListingNotes, LedgerEntry]) -> None:
        held[0].note(_listing(), _code(*USED))
        (told,) = lists_told(program_map([held[1]]))
        assert all(len(line) < 200 for line in told.split("\n"))

    assert_scales(build, 300, read)


def test_a_call_is_not_said_to_be_run() -> None:
    assert "as it is handed over" in MADE_SAID and "is run;" not in MADE_SAID


def test_the_mark_holds_for_a_value_the_code_chooses_between_fixed_texts() -> None:
    assert "made at run time" not in MADE_SAID
    assert "may be made, loaded, handed in or chosen among fixed texts while the" in MADE_SAID
    assert "the same number is the same value; two numbers may be equal or not" in MADE_SAID
    assert "or be fixed bytes that are no plain text" in MADE_SAID


def test_a_number_in_braces_that_a_text_holds_is_not_taken_for_a_value() -> None:
    row = _row(F, [_call(items=[SECOND, "{1}", "/h:{2}{x}"])])
    assert '`program "second part of it" "\\x7b1}" "/h:\\x7b2}{x}"`' in _notes(_index(row)).note(
        _listing(), _code(*USED)
    )
