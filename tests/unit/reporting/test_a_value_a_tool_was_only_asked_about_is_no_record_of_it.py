"""A value the analysis states is published on an entry that records it, never on one whose
answer only repeats the question for it, and never on a call that failed.

A plain-text answer often names what it was asked ("No strings matching 'X' found.") and a
failure does so too ("timeout while searching X"). Neither says anything of the sample. The
publish route's one scan of a row's cited entries reads the line's form
(``pipeline.asked_values``): a match printed by itself, a row of places and names, a statement of
a listing record the value; any other line that names what the call asked for is the question
again. The refusal says which of the two it was. What a call did not ask for is read as before,
and an entry that shows the value keeps it whatever another cited entry only repeats.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.pipeline.validation import EntryTexts
from malspark.reporting.models import HostIdentifier
from malspark.reporting.stated_host_values import (
    IN_A_FAILED_CALL,
    INSIDE_A_LONGER_RUN,
    ONLY_IN_ITS_CALL,
    UNHELD_WORDS,
    read_stated,
    scan_cited,
    stated_refusal,
    with_held_in,
)
from malspark.schemas.evidence import LedgerEntry

MUTEX = r"Global\QwzxLock77"
PATH = r"C:\ProgramData\Qwzx\agent7.dat"
KEY = r"HKCU\Software\Qwzx\State"


def _entry(answer: Any, args: dict[str, Any], *, ref: str = "ev_0001", ok: bool = True) -> Any:
    output = answer if isinstance(answer, str) else json.dumps(answer)
    return LedgerEntry(id=ref, tool="any_tool", args=args, output=output, ok=ok)


def _refused(value: str, kind: str, *entries: Any) -> str:
    row = HostIdentifier(
        kind=kind, value=value, use="creates/writes", evidence_refs=[one.id for one in entries]
    )
    with_held_in([row], EntryTexts.from_ledger(entries), None)
    return stated_refusal(read_stated(row, None), "Malware")


class TestAnAnswerThatOnlyRepeatsTheQuestion:
    @pytest.mark.parametrize(
        ("value", "kind", "answer"),
        [
            (MUTEX, "mutex", f"No strings matching '{MUTEX}' found."),
            (MUTEX, "mutex", f'No references to "{MUTEX}"'),
            (MUTEX, "mutex", f"No matches.\nPattern: '{MUTEX}'"),
            (PATH, "file path", f"Searching {PATH} ... 0 results"),
            (PATH, "file path", f"path: {PATH}\nhits: 0"),
            (KEY, "registry key", f"The key {KEY} does not exist."),
            (MUTEX, "mutex", {"result": f"No strings matching '{MUTEX}' found."}),
            (MUTEX, "mutex", {"q": MUTEX, "message": f"No match for '{MUTEX}'", "count": 0}),
            (MUTEX, "mutex", [{"type": "text", "text": f"No strings matching '{MUTEX}'."}]),
        ],
    )
    def test_it_publishes_nothing_and_the_refusal_says_why(
        self, value: str, kind: str, answer: Any
    ) -> None:
        assert _refused(value, kind, _entry(answer, {"q": value})) == UNHELD_WORDS[ONLY_IN_ITS_CALL]

    def test_a_pattern_that_asks_for_this_or_that_is_a_question_too(self) -> None:
        asked = {"pattern": r"Global\\QwzxLock77|Local\\Other"}
        assert _refused(MUTEX, "mutex", _entry(f'"{MUTEX}" has no match', asked))

    def test_a_repeat_is_read_as_the_call_whose_answer_it_holds(self) -> None:
        first = _entry(f"No strings matching '{MUTEX}' found.", {"q": MUTEX})
        repeat = LedgerEntry(
            id="ev_0002", tool="any_tool", output="served", repeated_of="ev_0001", args={"n": 1}
        )
        row = HostIdentifier(
            kind="mutex", value=MUTEX, use="creates/writes", evidence_refs=["ev_0002"]
        )
        assert scan_cited(EntryTexts.from_ledger([first, repeat]), row).held == ()


class TestAnAnswerThatRecordsWhatItWasAsked:
    @pytest.mark.parametrize(
        ("value", "kind", "answer"),
        [
            (MUTEX, "mutex", f'0x140012a0  "{MUTEX}"'),
            (MUTEX, "mutex", f'Searching for "{MUTEX}" ...\n0x140012a0  "{MUTEX}"\n1 result'),
            (MUTEX, "mutex", MUTEX),
            (MUTEX, "mutex", f'- "{MUTEX}"'),
            (MUTEX, "mutex", f'sample.exe:"{MUTEX}"'),
            (PATH, "file path", f"0x140012a0  {PATH}"),
            (MUTEX, "mutex", {"decoded": MUTEX, "errors": []}),
            (MUTEX, "mutex", {"q": MUTEX, "hits": [{"address": "0x1400", "string": MUTEX}]}),
            (PATH, "file path", {"process": PATH, "command_line": f"{PATH} --run", "modules": []}),
        ],
    )
    def test_it_is_published(self, value: str, kind: str, answer: Any) -> None:
        assert _refused(value, kind, _entry(answer, {"q": value})) == ""

    def test_a_listing_asked_for_by_name_that_writes_it_in_its_code(self) -> None:
        code = (
            "void take_lock(void)\n{\n"
            f'  h = CreateMutexW((LPSECURITY_ATTRIBUTES)0x0,0,L"{MUTEX}");\n}}\n'
        )
        assert _refused(MUTEX, "mutex", _entry(code, {"uses": MUTEX})) == ""

    def test_a_sentence_of_an_answer_nobody_asked_for_the_value(self) -> None:
        assert _refused(PATH, "file path", _entry(f"opened {PATH} for writing", {})) == ""

    def test_a_question_for_a_part_of_it(self) -> None:
        said = f'found mutex "{MUTEX}" in the data'
        assert _refused(MUTEX, "mutex", _entry(said, {"q": "QwzxLock77"})) == ""


class TestACallThatFailed:
    @pytest.mark.parametrize(
        "args", [{"q": PATH}, {}], ids=["asked for the value", "did not ask for it"]
    )
    @pytest.mark.parametrize("answer", [f"could not open {PATH}", f"0x140012a0  {PATH}"])
    def test_it_holds_nothing_and_the_refusal_says_so(
        self, args: dict[str, Any], answer: str
    ) -> None:
        said = _refused(PATH, "file path", _entry(answer, args, ok=False))
        assert said == UNHELD_WORDS[IN_A_FAILED_CALL]

    def test_another_cited_entry_still_holds_the_value(self) -> None:
        failed = _entry(f"could not open {PATH}", {"q": PATH}, ok=False)
        other = _entry(f"0x140012a0  {PATH}", {}, ref="ev_0002")
        assert _refused(PATH, "file path", failed, other) == ""


def test_an_entry_that_shows_the_value_in_a_run_keeps_it_beside_a_repeated_question() -> None:
    name = r"Global\QwzxLockSeventySeven"
    listing = f'undefined8 f(void)\n{{\n  g("first text{name}second text");\n  return 0;\n}}\n'
    shows = _entry(listing, {"address": "0x1400"})
    repeats = _entry(f"No strings matching '{name}' found.", {"q": name}, ref="ev_0002")
    row = HostIdentifier(
        kind="mutex", value=name, use="creates/writes", evidence_refs=["ev_0002", "ev_0001"]
    )
    alone = scan_cited(EntryTexts.from_ledger([shows]), row)
    both = scan_cited(EntryTexts.from_ledger([shows, repeats]), row)

    assert alone.unheld_as == INSIDE_A_LONGER_RUN
    assert alone.inside == ("ev_0001",)
    assert both == alone
