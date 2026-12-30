"""The note on which entries hold what a claim quotes names no entry that only searched for it.

A search's answer repeats the word it was asked for. Where it found nothing, that repetition is
all the entry holds of the word, and a note that the word "is in" the entry is false: a section
that read it wrote the word as a string of the file.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.pipeline.validation import EntryTexts, answer_holds, ledger_absences
from malspark.reporting.composer import _where_quoted
from malspark.schemas.evidence import LedgerEntry

CLAIM = 'The strings name "KeyName".'


def _entry(entry_id: str, answer: Any, **args: Any) -> LedgerEntry:
    return LedgerEntry(
        id=entry_id, agent="static", server="static", tool="t", output=json.dumps(answer), args=args
    )


def _note(*entries: LedgerEntry, claim: str = CLAIM) -> str:
    return _where_quoted(claim, EntryTexts.from_ledger(entries))


def _empty_search(answer: dict[str, Any]) -> LedgerEntry:
    entry = _entry("ev_0001", answer, pattern="KeyName")
    facts = {"v": 1, "kind": "strings", "rows": "/rows/*"}
    return entry.model_copy(update={"facts": facts, "structured": answer})


def _asks(entry: LedgerEntry, sentence: str) -> bool:
    """Whether a sentence that says the value is absent is asked about."""
    return bool(ledger_absences(sentence, EntryTexts.from_ledger([entry])))


@pytest.mark.parametrize("pattern", ["KeyName", "re:(?i)(other|KeyName)"])
def test_a_search_that_found_nothing_does_not_hold_the_word(pattern: str) -> None:
    nothing = _entry(
        "ev_0001", {"rows": [], "total_matched": 0, "pattern": pattern}, pattern=pattern
    )
    assert _note(nothing) == ""

    found = _entry("ev_0002", {"rows": [{"text": "KeyName"}]})
    note = _note(nothing, found)
    assert "ev_0002" in note
    assert "ev_0001" not in note


def test_a_search_for_it_or_another_that_found_the_other_does_not_hold_it() -> None:
    pattern = "re:(other|KeyName)"
    said = {"rows": [{"text": "another one"}], "total_matched": 1, "pattern": pattern}
    assert _note(_entry("ev_0001", said, pattern=pattern)) == ""


def test_a_search_that_found_it_among_strings_stored_without_a_gap_holds_it() -> None:
    pattern = "re:(other|KeyName)"
    said = {"rows": [{"text": "firstKeyNamelast"}], "total_matched": 1, "pattern": pattern}
    assert "ev_0001" in _note(_entry("ev_0001", said, pattern=pattern))


def test_a_lookup_of_the_value_that_says_something_of_it_holds_it() -> None:
    said = {"name": "KeyName", "seen": 4, "hosts": ["gate.example"]}
    assert "ev_0001" in _note(_entry("ev_0001", said, name="KeyName"))


@pytest.mark.parametrize(
    ("value", "asked", "field"),
    [
        ("gate.example", "https://gate.example/a/b.php", "url"),
        ("Software\\KeyName", "HKCU\\Software\\KeyName", "key"),
        ("KeyName", "lib.dll!KeyName", "name"),
        ("KeyName", "*KeyName*", "pattern"),
        ("KeyName", "strings a | grep KeyName", "command"),
        ("KeyName", "test -f b||grep KeyName a", "command"),
        ("KeyName", "strings a.exe| grep KeyName", "command"),
        ("KeyName", "| KeyName | 4 |", "row"),
    ],
)
def test_a_lookup_that_says_something_of_what_the_value_stands_in_holds_it(
    value: str, asked: str, field: str
) -> None:
    said = _entry("ev_0001", {field: asked, "seen": 4, "offsets": [4096]}, **{field: asked})
    assert "ev_0001" in _note(said, claim=f'It names "{value}".')
    assert _asks(said, f"`{value}` is not in the ledger.")


def test_an_item_asked_about_before_the_run_s_items_are_set_is_read_again() -> None:
    from types import SimpleNamespace

    from malspark.pipeline.nodes import with_item_texts

    before = EntryTexts.from_ledger([_entry("ev_0001", {"rows": []})])
    assert not answer_holds(before, "ev_0001", "KeyName")
    after = with_item_texts(before, SimpleNamespace())
    assert before._answered and not after._answered


def test_an_id_in_capitals_is_the_same_entry() -> None:
    held = EntryTexts.from_ledger(
        [_entry("ev_0001", {"name": "KeyName", "seen": 4}, name="KeyName")]
    )
    assert answer_holds(held, "EV_0001", "KeyName")


def test_a_repeat_holds_what_the_entry_it_repeats_holds() -> None:
    first = _entry("ev_0001", {"name": "KeyName", "seen": 4}, name="KeyName")
    again = first.model_copy(
        update={"id": "ev_0002", "args": {"evidence_id": "ev_0001"}, "repeated_of": "ev_0001"}
    )
    held = EntryTexts.from_ledger([first, again])
    assert [answer_holds(held, one, "KeyName") for one in ("ev_0001", "ev_0002")] == [True, True]

    empty = _empty_search({"pattern": "KeyName", "rows": [], "scanned": 7})
    again = empty.model_copy(
        update={"id": "ev_0002", "args": {"evidence_id": "ev_0001"}, "repeated_of": "ev_0001"}
    )
    held = EntryTexts.from_ledger([empty, again])
    assert [answer_holds(held, one, "KeyName") for one in ("ev_0001", "ev_0002")] == [False, False]


@pytest.mark.parametrize("beside", [{"compiled": r"\bKeyName\b"}, {"saved": "findKeyName1"}])
def test_a_declared_search_without_a_row_holds_nothing(beside: dict[str, str]) -> None:
    empty = _empty_search({"pattern": "KeyName", "rows": [], "scanned": 7, **beside})
    assert _note(empty) == ""
    assert not _asks(empty, "`KeyName` is not in the ledger.")
    assert not _asks(empty, "`KeyName` is not shown in [ev_0001].")


def test_what_a_failed_call_says_stands_in_its_entry() -> None:
    said = "no archive: KeyName is no header"
    failed = _entry("ev_0001", said).model_copy(update={"ok": False, "error": said})
    note = _note(failed)
    assert "ev_0001" in note


def test_a_search_that_found_the_word_holds_it() -> None:
    said = {"rows": [{"text": "KeyName"}], "total_matched": 1, "pattern": "KeyName"}
    assert "ev_0001" in _note(_entry("ev_0001", said, pattern="KeyName"))


def test_no_more_than_four_entries_are_named_and_the_searches_take_no_place() -> None:
    searches = [
        _entry(f"ev_{at:04d}", {"rows": [], "pattern": "KeyName"}, pattern="KeyName")
        for at in range(1, 6)
    ]
    found = [_entry(f"ev_{at:04d}", {"rows": ["KeyName"], "n": at}) for at in range(6, 12)]
    note = _note(*searches, *found)
    assert [f"ev_{at:04d}" in note for at in range(1, 12)] == [False] * 5 + [True] * 4 + [False] * 2
