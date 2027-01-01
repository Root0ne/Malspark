"""Beside a listing, a function it calls that is none of the program's own is said with texts.

Its name may say nothing, while its own code refers to a text that says what it does. At most
two are quoted, as the called function's and never as the program's own act.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.agents.listing_notes import ListingNotes, _says_something
from malspark.analysis.program_map import program_map
from malspark.schemas.evidence import LedgerEntry
from tests.linear_cost import assert_scales

BASE = 0x400000
OWN = BASE + 0x1000
CALLED = [BASE + 0x2000 + 0x100 * n for n in range(40)]
_AT = iter(range(BASE + 0x9000, BASE + 0x9000 + 0x100 * 10_000, 0x100))


def _row(function: int, *texts: str, callees: list[int] | None = None) -> dict[str, Any]:
    return {
        "function": hex(function),
        "plain_strings": [{"text": text, "at": hex(next(_AT))} for text in texts],
        "callees": [hex(callee) for callee in callees or ()],
    }


def _notes(*rows: dict[str, Any], names: dict[int, str] | None = None) -> ListingNotes:
    data: dict[str, Any] = {
        "image_base": hex(BASE),
        "rows": [_row(OWN, callees=CALLED), *rows],
    }
    if names is not None:
        data["own_functions"] = {hex(OWN): 64}
        data["function_names"] = {hex(a): name for a, name in names.items()}
    entry = LedgerEntry(
        id="ev_0024", tool="function_index", agent="pipeline", ok=True, output=json.dumps(data)
    )
    held = program_map([entry])
    return ListingNotes(lambda: held, lambda: [])


def _note(notes: ListingNotes, *called: int, body: str = "", function: int = OWN) -> str:
    calls = "".join(f"  FUN_{address:08x}();\n" for address in called)
    text = f"void FUN_{function:08x}(void)\n{{\n{body}{calls}}}"
    entry = LedgerEntry(id="ev_1", tool="decompile_function", agent="static", ok=True)
    return notes.note(entry, text)


def test_a_name_that_says_nothing_stands_with_texts_of_that_function() -> None:
    notes = _notes(
        _row(CALLED[0], "x", "cipher: wrong key size", "%s:%d"), names={CALLED[0]: "a.b"}
    )
    note = _note(notes, CALLED[0])
    assert f'{hex(CALLED[0])} a.b (that function\'s texts: "cipher: wrong key size")' in note
    # Once a conversation, as every function.
    assert _note(notes, CALLED[0]) == ""


def test_a_program_without_names_is_told_them_too() -> None:
    note = _note(_notes(_row(CALLED[0], "cannot open file")), CALLED[0])
    assert f'Functions: {hex(CALLED[0])} (that function\'s texts: "cannot open file").' in note


def test_at_most_two_and_the_ones_that_say_most_first() -> None:
    shared = "a text that many share"
    rows = [_row(CALLED[0], "remove", shared, "no such key in store", "bad length of key " * 9)]
    texts = rows[0]["plain_strings"]
    rows += [{**_row(CALLED[n]), "plain_strings": [texts[1]]} for n in (1, 2, 3)]
    note = _note(_notes(*rows), CALLED[0])
    assert '(that function\'s texts: "no such key in store", "a text that many share")' in note


def test_a_long_text_is_cut_and_says_so() -> None:
    note = _note(_notes(_row(CALLED[0], "bad length of key " * 9)), CALLED[0])
    assert "(the first 80 of its 162 characters)" in note


def test_a_function_whose_texts_speak_goes_before_a_bare_name() -> None:
    names = {address: f"lib.f{n}" for n, address in enumerate(CALLED[:12])}
    notes = _notes(_row(CALLED[11], "cipher: wrong key size"), names=names)
    note = _note(notes, *CALLED[:12])
    assert note.index("lib.f11 (that function's texts") < note.index("lib.f0")
    left = ", ".join(map(hex, CALLED[7:11]))
    assert f"Not shown here, and so not absent: the functions {left}; " in note


def test_the_program_s_own_function_keeps_its_words() -> None:
    notes = _notes(_row(CALLED[0], "cipher: wrong key size"), names={OWN: "main.run"})
    assert "main.run (the program's own code)" in _note(notes, CALLED[0])


def test_one_that_is_named_and_not_called_there_is_not_said_with_texts() -> None:
    other = BASE + 0x8000
    notes = _notes(_row(other, "cipher: wrong key size"), names={other: "lib.other"})
    note = _note(notes, other)
    assert "lib.other" in note and "that function's texts" not in note


def test_a_text_the_listing_shows_or_names_is_not_said_again() -> None:
    row = _row(CALLED[0], "cipher: wrong key size", "no such key in store")
    at = row["plain_strings"][1]["at"]
    body = f'  puts("cipher: wrong key size");\n  puts({at});\n'
    assert "that function's texts" not in _note(_notes(row), CALLED[0], body=body)


@pytest.mark.parametrize(
    ("text", "says"),
    [
        ("Stat", True),
        ("unlock of unlocked lock", True),
        ("Unable to open %s", True),
        ("ключ не найден", True),
        ("x", False),
        ("nil", False),
        ("%s%02x", False),
        ("{name}: {value}", False),
        ("0123456789abcdefABCDEF:", False),
        ("ABCDEFGHIJKLMNOPQRSTUVWXYZ", False),
        ("aaaaaaaaaaaa", False),
        ("%Y-%m-%d %H:%M:%S", False),
        ("0x1f, 0x2e, 0x3d, word", False),
        ("", False),
    ],
)
def test_what_says_something(text: str, says: bool) -> None:
    assert bool(_says_something(text)) is says


def test_the_cost_grows_with_the_texts_and_the_functions() -> None:
    def build(size: int) -> tuple[ListingNotes, list[int]]:
        called = [BASE + 0x100000 + 0x10 * n for n in range(size)]
        rows = [_row(a, *(f"text {n} of {a} " + "%d" * 40 for n in range(5))) for a in called]
        return _notes(_row(OWN + 1, callees=called), *rows), called

    assert_scales(build, 150, lambda held: _note(held[0], *held[1], function=OWN + 1))


def test_a_function_without_a_name_or_a_text_is_said_with_imports_it_calls() -> None:
    def calling(at: int, *names: str) -> dict[str, Any]:
        return {**_row(at), "imports": [{"name": name} for name in names]}

    notes = _notes(calling(CALLED[0], "ReadIt", "WriteIt", "CloseIt", "OpenIt", "SeekIt"))
    note = _note(notes, CALLED[0])
    assert f"{hex(CALLED[0])} (that function calls " in note and " and 2 more imports)" in note
    # A format says nothing of what the function is, so its imports do.
    notes = _notes({**calling(CALLED[0], "ReadIt"), **_row(CALLED[0], "%s:%d")})
    assert "(that function calls " in _note(notes, CALLED[0])
    # One with a text that says something, or with a name, is said by that.
    notes = _notes(
        {**calling(CALLED[0], "ReadIt"), **_row(CALLED[0], "cannot open file")},
        calling(CALLED[1], "ReadIt"),
        names={CALLED[1]: "lib.read"},
    )
    assert "that function calls" not in _note(notes, *CALLED[:2])


def test_a_function_whose_texts_the_listing_shows_is_not_said_by_its_imports() -> None:
    # Said by them it would count as said, and its texts would stand beside no later listing.
    row = {**_row(CALLED[0], "cannot open file"), "imports": [{"name": "ReadIt"}]}
    notes = _notes(row)
    assert _note(notes, CALLED[0], body='  puts("cannot open file");\n') == ""
    assert "cannot open file" in _note(notes, CALLED[0])
