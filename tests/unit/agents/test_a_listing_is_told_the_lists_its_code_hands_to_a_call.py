"""Beside a code listing stand first the lists of texts its code hands to a call, whole.

A decompiler writes such a list as many stores into its frame, in an order of its own. The
index read each one from the code, so it is said in its order, with the call and what is
called; what was not read is said as that. A list is of a listing that names the function,
every text of the list and what is called.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.agents.listing_notes import MAX_LISTS_CHARS, MAX_NOTE_CHARS, ListingNotes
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
SAID = (
    'Lists of texts one call is handed, in order: 0x401080 calls 0x402000 tool.run with "program" '
    'and the list "first part of it", (not read here), (the result of a call given '
    '"second part of it").'
)


def test_the_lists_stand_first_in_the_note_whole_and_in_order() -> None:
    note = _notes().note(_listing(), _code(*USED))
    assert f"cite [ev_0024] for it. {SAID} Texts: 0x409000" in note


def test_the_lists_of_one_listing_are_in_the_order_of_their_calls() -> None:
    lists = [_call(0x10F0, items=[SECOND, "1"]), _call(0x1080)]
    note = _notes(_index(_row(F, lists))).note(_listing(), _code(*USED))
    first, second = note.index("0x401080 calls 0x402000 tool.run"), note.index("0x4010f0 calls")
    # What is called is named once; a text the index has no address of is not looked for.
    assert first < second and '0x4010f0 calls 0x402000 with "program" and the list "second' in note
    assert note.count("tool.run") == 2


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
    assert "Texts: " in note and "Lists of texts" not in note


def test_a_listing_that_names_no_call_is_told() -> None:
    assert SAID in _notes().note(_listing(), _code(*USED, callee=None))


def test_a_page_of_a_long_listing_is_told_by_the_address_asked_for() -> None:
    page = _code(*USED).split("{\n", 1)[1]
    assert "Lists of texts" not in _notes().note(_listing(), page)
    assert SAID in _notes().note(_listing(address=hex(F)), page)
    # One that holds a part of the list is told nothing of it.
    rest = page.split("\n", 2)[2]
    assert "Lists of texts" not in _notes().note(_listing(address=hex(F)), rest)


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
        "Calls handed a list with texts this answer does not show, as where the listing goes on "
        "on another page: 0x401080 (whole in the row of 0x401000 in [ev_0024])."
    ) in note
    assert "Lists of texts" not in note
    # The list itself is still told beside a listing that holds all of it.
    lines = [f"  {BASE + 0x1050 + n:x}: lea rax, [{hex(AT[t])}]" for n, t in enumerate(USED)]
    whole = notes.note(_listing(), "\n".join([*lines, page]))
    assert SAID in whole and "does not show" not in whole
    none = _notes().note(_listing(), page, lists=0)
    assert "Not shown here: 1 list not all shown" in none


def test_what_a_call_was_given_and_the_index_did_not_read_is_said_in_its_place() -> None:
    items = [{"made_from": ["first part of it", None, SECOND]}, SECOND]
    row = _row(F, [_call(before=[None, "program"], items=items, entries=2)])
    note = _notes(_index(row)).note(_listing(), _code(*USED))
    assert (
        'with (not read here), "program" and the list (the result of a call given '
        '"first part of it", (not read here), "second part of it"), "second part of it".'
    ) in note


def test_a_text_the_listing_shows_counts_as_named() -> None:
    shown = _code(USED[1], USED[2]).replace("}", '  puts("program", "first part of it");\n}')
    assert SAID in _notes().note(_listing(), shown)


def test_a_quoted_text_may_run_on_and_double_its_backslashes() -> None:
    path = "C:\\a\\place of it"
    row = _row(F, [_call(items=[path, SECOND])])
    row["plain_strings"].append({"text": path, "at": "0x40a000", "length": len(path)})
    shown = _code(SECOND).replace("}", '  x = "C:\\\\a\\\\place of itthe next text";\n}')
    note = _notes(_index(row)).note(_listing(), shown)
    assert "0x401080 calls 0x402000 tool.run with" in note
    # Within another text it is not shown.
    inside = shown.replace('"C:', '"at C:')
    assert "Lists of texts" not in _notes(_index(row)).note(_listing(), inside)


def test_a_text_a_result_was_made_from_need_not_be_shown() -> None:
    assert SAID in _notes().note(_listing(), _code(*USED[:2]))


def test_it_is_said_though_its_texts_were_told_before_and_then_once() -> None:
    notes = _notes(_index(_row(F, [_call()]), _row(OTHER, [])))
    before = notes.note(_listing(), _code(*USED, function=OTHER))
    assert "Texts: " in before and "Lists of texts" not in before
    after = notes.note(_listing(), _code(*USED))
    assert SAID in after and "Texts: " not in after
    assert notes.note(_listing(), _code(*USED)) == ""


def test_two_listings_that_share_texts_are_each_told_their_own() -> None:
    notes = _notes(_index(_row(F, [_call()]), _row(OTHER, [_call(0x3080)])))
    one = notes.note(_listing(), _code(*USED))
    two = notes.note(_listing(), _code(*USED, function=OTHER))
    assert "0x401080 calls" in one and "0x403080" not in one
    assert "0x403080 calls" in two and "0x401080" not in two


def test_a_listing_that_writes_offsets() -> None:
    text = _code(*USED)
    for address in (F, RUN, *AT.values()):
        text = text.replace(f"{address:08x}", f"{address - BASE:08x}")
    note = _notes().note(_listing(), text)
    assert "read as offsets" in note
    assert '0x401080 (offset 0x1080) calls 0x402000 tool.run with "program" and the list' in note


def test_the_other_parts_keep_their_room() -> None:
    """The texts told and counted are those of a note without lists."""
    texts = [f"text number {n:03d} " + "x" * 80 for n in range(60)]
    places = {t: BASE + 0x9000 + 0x100 * n for n, t in enumerate(texts)}
    listing = "\n".join([f"void FUN_{F:08x}(void)", *(f"  &DAT_{a:08x};" for a in places.values())])
    row = _row(F, [], [])
    row["plain_strings"] = [{"text": t, "at": hex(a)} for t, a in places.items()]
    without = _notes(_index(row)).note(_listing(), listing)
    lists = [_call(0x1080 + n, items=texts[n : n + 3]) for n in range(50)]
    held = _index(row | {"text_lists": lists})
    note = _notes(held).note(_listing(), listing)
    texts_said = note.split(" Texts: ")[1].split(" Not shown here:")[0]
    assert texts_said == without.split(" Texts: ")[1].split(" Not shown here:")[0]
    assert len(without) <= MAX_NOTE_CHARS < len(note) <= MAX_NOTE_CHARS + MAX_LISTS_CHARS
    told = note.count(" with ")
    assert f"Not shown here: {50 - told} lists of texts, " in note
    # Where the conversation has no room for them they are counted.
    none = _notes(held).note(_listing(), listing, lists=0)
    assert "Not shown here: 50 lists of texts, " in none and len(none) <= MAX_NOTE_CHARS


def test_a_text_is_cut_only_where_the_list_does_not_fit_whole() -> None:
    long = "a long text " * 60
    held = _index(_row(F, [_call(items=[long, SECOND], entries=2)]))
    assert f'the list "{long}", "second part of it".' in _notes(held).note(_listing(), _code(*USED))
    cut = _notes(held).note(_listing(), _code(*USED), lists=600)
    assert "(the first 200 of its 720 characters)" in cut


@pytest.mark.parametrize(
    ("changes", "said"),
    [
        ({"callee": None}, '0x401080 makes a call with "program" and'),
        ({"callee": "CreateThing"}, '0x401080 calls CreateThing with "program" and'),
        ({"slot": "0x40a000", "callee": None}, '0x401080 calls through 0x40a000 with "program"'),
        ({"slot": "0x40a000", "callee": "Thing"}, "0x401080 calls through 0x40a000 Thing with"),
        ({"before": []}, "tool.run with the list"),
        ({"before_left_out": 2}, 'with "program", 2 more texts and the list'),
        ({"items_left_out": 4, "entries": 7}, '"second part of it") (4 more entries not written)'),
        ({"texts_shortened": 1}, '"second part of it") (1 text written in part)'),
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
