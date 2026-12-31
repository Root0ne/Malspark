"""A line that names what its call asked for, and is not told apart, is used against no reader.

The platform reads a record of the value, or tells the line not apart
(``pipeline.asked_values``). Each surface takes the side on which it states nothing false. The
export publishes on a record alone, and its refusal says no more than was read. A ground of the
verdict that denies the value, a sentence that calls it absent and a rewrite that calls it not
shown are held to the line as to any other that writes the value, whatever it says of it: a line
that says that none was found may speak of one file, section or kind alone. Every value is made up.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.pipeline.validation import (
    EntryTexts,
    _call_echoes,
    _parses_as_json,
    answer_holds,
    cited_id_violations,
    ledger_absence_contradictions,
    wrong_entry_citations,
)
from malspark.reporting.models import HARM, HARMLESS, HostIdentifier
from malspark.reporting.section_agreement import (
    CLAIM_LED,
    REWRITE_LOSES_HELD_VALUE_CODE,
    SECTION_5,
    Passage,
    agreement_violations,
)
from malspark.reporting.stated_host_values import read_stated, stated_refusal, with_held_in
from malspark.reporting.verdict_grounds import Record
from malspark.schemas.evidence import LedgerEntry, entry_ids_in

NAME = "vssadmin"
COMMAND = f"{NAME} delete shadows /all /quiet"
# What a string search prints for ``{"filter": "vssadmin"}``: the strings it found, no address.
LISTED = f"{COMMAND}\ncmd /c {NAME} resize shadowstorage /for=c:"
NONE_FOUND = [
    f"No strings matching '{NAME}' found.",
    f"Searching for {NAME} ... 0 results",
]
# Answers that hold the name on lines that deny something else, each with what to copy of it.
DENIES_ANOTHER = {
    "a note on each row": f"{COMMAND}  (no references)\ncmd /c {NAME} resize  (no references)",
    "a count on each row": f"1. {COMMAND} - 0 references\n2. cmd /c {NAME} list - 0 references",
    "a column of none": f"{COMMAND}  xrefs: none\ncmd /c {NAME} list  xrefs: none",
    "a string that says so": f"  14f0 {NAME} not found, use wmic\n  1520 {COMMAND} || echo none",
    "a found line of a script": f'a.ps1:12:Write-Host "{NAME} not found"\na.ps1:14:{COMMAND}; none',
    "no other": f"0x140012a0 runs {COMMAND}\n0x140033f0\nNo other matches for '{NAME}'.",
    "two searches": f"0 results for bcdedit; 3 for {NAME}\n{COMMAND} - 0 references",
    "one section": f"No strings matching '{NAME}' found in .text\n.rdata: {COMMAND} (none)",
    "of the value": f"runs {COMMAND}\nNo references to '{NAME}'",
}
AT = "0x140012a0"
NO_MATCH = f"No matches for '{NAME}'"
# Answers a line of which denies the name of one file, section, kind or way of search, beside what
# may be a find of it elsewhere; with the words of that find to copy, "" where there are none.
DENIES_ONE_PLACE: dict[str, tuple[Any, str]] = {
    "a file": (f"a.dll:\n{NO_MATCH}\nb.dll:\n{AT}\n0x140033f0", AT),
    "a section": (f"[.text]\n{NO_MATCH}\n[.rdata]\n{AT}", AT),
    "a section, with rows": (
        f".text\n  0 matches for {NAME}\n.rdata\n  2 matches\n  {AT} delete shadows /all",
        f"{AT} delete shadows /all",
    ),
    "the ASCII strings": (f"No ASCII strings matching '{NAME}'\n2 wide strings at {AT}", ""),
    "the ASCII strings, with a row": (
        f"No ASCII strings matching '{NAME}' found.\nUnicode strings:\n  {AT}  (16 characters)",
        AT,
    ),
    "the strings, with a row": (
        f"No strings matching '{NAME}' found.\nUnicode strings:\n  {AT}  (16 characters)",
        AT,
    ),
    "the exports": (
        f"No exported functions matching '{NAME}'\nImported functions: 1 at 0x140020000",
        "",
    ),
    "the imports": (f"No imports matching '{NAME}'\nStrings: 2 at {AT}, 0x140033f0", ""),
    "the symbols": (f"No symbols named {NAME}\n1 string at {AT}", ""),
    "exact matches": (f"No exact matches for '{NAME}'.\n2 close matches:\n{AT}\n0x140033f0", ""),
    "one page": (f"page 1 of 3\n{NO_MATCH}", ""),
    "a search cut short": (f"{NO_MATCH}\nsearch stopped after 5 s, 12% read", ""),
    "a second sentence": (f"{NO_MATCH}.\nIt is written as a wide string at {AT}.", AT),
    "a string of the file": (f"list of strings\nNo results for {NAME}\nkernel32.dll", ""),
    "one string of a record": ({"strings": [f"No results for {NAME}"], "count": 1}, ""),
    "a section of a record": (
        {".text": {"message": NO_MATCH}, ".rdata": {"hits": [AT, "0x140033f0"]}},
        "",
    ),
    "the ASCII strings of a record": (
        {"ascii": f"No ASCII strings matching '{NAME}'", "wide": [AT]},
        "",
    ),
    "two blocks": (
        [{"type": "text", "text": NO_MATCH}, {"type": "text", "text": f"wide: {AT}"}],
        AT,
    ),
}
MUTEX = r"Global\QwzxLock77"
PATH = r"C:\ProgramData\Qwzx\agent7.exe"
KEY = r"HKCU\Software\Qwzx\State"
NO_RECORD = (
    "a cited entry names it only in its answer to a call that asked for it, in a place this check "
    "does not read as a record"
)


def _entry(answer: Any, args: dict[str, Any], *, ref: str = "ev_0001", ok: bool = True) -> Any:
    output = answer if isinstance(answer, str) else json.dumps(answer)
    return LedgerEntry(id=ref, tool="any_tool", args=args, output=output, ok=ok)


def _asked(answer: Any, value: Any = NAME, **more: Any) -> EntryTexts:
    return EntryTexts.from_ledger([_entry(answer, {"filter": value}, **more)])


def _ground(entries: EntryTexts, says: str, **more: Any) -> str:
    row = {"says": says, "entries": ["ev_0001"], "points": HARM, "shows": "", **more}
    return Record(entries, "").held(row).reason


class TestTheGroundsOfTheVerdict:
    @pytest.mark.parametrize("answer", [LISTED, {"result": LISTED}], ids=["plain", "one text"])
    def test_a_denial_of_a_name_a_filtered_listing_holds_is_refused(self, answer: Any) -> None:
        said = f'Its strings hold no "{NAME}".'
        reason = _ground(_asked(answer), said, points=HARMLESS, absent=NAME)
        assert "and ev_0001 holds it" in reason

    @pytest.mark.parametrize("answer", [LISTED, {"result": LISTED}], ids=["plain", "one text"])
    @pytest.mark.parametrize(
        "said",
        [f'Its strings hold the command "{COMMAND}".', f'It runs "{NAME}" to delete the copies.'],
    )
    def test_a_true_ground_on_that_listing_stands(self, answer: Any, said: str) -> None:
        assert _ground(_asked(answer), said, shows=COMMAND) == ""

    def test_a_question_for_this_or_that_is_read_the_same_way(self) -> None:
        entries = EntryTexts.from_ledger([_entry(LISTED, {"filter": f"{NAME}|bcdedit"})])
        said = f'Its strings hold no "{NAME}".'
        assert _ground(entries, said, points=HARMLESS, absent=NAME)
        assert _ground(entries, f'It runs "{NAME}".', shows=COMMAND) == ""

    @pytest.mark.parametrize("answer", NONE_FOUND)
    def test_a_short_answer_that_says_none_bears_the_denial(self, answer: str) -> None:
        said = f'Its strings hold no "{NAME}".'
        assert _ground(_asked(answer), said, points=HARMLESS, absent=NAME) == ""

    def test_a_line_that_says_none_leaves_the_others_as_they_are(self) -> None:
        answer = f"No strings matching '{NAME}' in .data found.\n  cmd /c {NAME} resize"
        said = f'Its strings hold no "{NAME}".'
        assert _ground(_asked(answer), said, points=HARMLESS, absent=NAME)
        assert _ground(_asked(answer), f'It runs "{NAME}".', shows=f"cmd /c {NAME} resize") == ""

    @pytest.mark.parametrize("answer", DENIES_ANOTHER.values(), ids=DENIES_ANOTHER)
    def test_a_line_that_denies_something_else_is_no_denial_of_the_name(self, answer: str) -> None:
        said = f'Its strings hold no "{NAME}".'
        for given in (answer, {"result": answer}, {"strings": answer.split("\n"), "count": 2}):
            entries = _asked(given)
            assert "and ev_0001 holds it" in _ground(entries, said, points=HARMLESS, absent=NAME)
            assert _ground(entries, f'It runs "{NAME}".', shows=COMMAND) == ""

    @pytest.mark.parametrize("row", [f"{COMMAND} (no references)", f"{COMMAND} || echo not found"])
    def test_nor_is_the_one_row_of_a_record(self, row: str) -> None:
        entries = _asked({"strings": [row], "count": 1})
        said = f'Its strings hold no "{NAME}".'
        assert "and ev_0001 holds it" in _ground(entries, said, points=HARMLESS, absent=NAME)
        assert _ground(entries, f'It runs "{NAME}".', shows=COMMAND) == ""

    @pytest.mark.parametrize(
        ("answer", "shows"), DENIES_ONE_PLACE.values(), ids=DENIES_ONE_PLACE.keys()
    )
    def test_a_line_that_denies_it_of_one_place_is_no_denial(self, answer: Any, shows: str) -> None:
        said = f'Its strings hold no "{NAME}".'
        for args in ({"filter": NAME}, {"pattern": NAME, "limit": 50}, {"q": f"{NAME}|bcdedit"}):
            entries = EntryTexts.from_ledger([_entry(answer, args)])
            assert "and ev_0001 holds it" in _ground(entries, said, points=HARMLESS, absent=NAME)
            if shows:
                true = f'It runs "{NAME}" to delete the copies.'
                assert _ground(entries, true, shows=shows) == ""

    def test_a_count_that_is_not_none_is_no_denial(self) -> None:
        said = f'Its strings hold no "{NAME}".'
        reason = _ground(
            _asked(f"912 runs were read for {NAME}"), said, points=HARMLESS, absent=NAME
        )
        assert "and ev_0001 holds it" in reason


class TestASentenceThatCallsItAbsent:
    SAID = f"`{NAME}` is not in the evidence [ev_0001]."

    @pytest.mark.parametrize("answer", [LISTED, {"result": LISTED}], ids=["plain", "one text"])
    def test_a_filtered_listing_that_holds_it_contradicts_it(self, answer: Any) -> None:
        (found,) = ledger_absence_contradictions({"body": self.SAID}, _asked(answer))
        assert "ev_0001" in found.message and NAME in found.message

    @pytest.mark.parametrize("answer", DENIES_ANOTHER.values(), ids=DENIES_ANOTHER)
    def test_so_does_one_that_denies_something_else(self, answer: str) -> None:
        for given in (answer, {"result": answer}, {"strings": answer.split("\n"), "count": 2}):
            (found,) = ledger_absence_contradictions({"body": self.SAID}, _asked(given))
            assert "ev_0001" in found.message and NAME in found.message

    @pytest.mark.parametrize(
        "answer", [one for one, _shows in DENIES_ONE_PLACE.values()], ids=DENIES_ONE_PLACE.keys()
    )
    def test_so_does_one_that_denies_it_of_one_place(self, answer: Any) -> None:
        for args in ({"filter": NAME}, {"pattern": NAME, "limit": 50}, {"q": f"{NAME}|bcdedit"}):
            entries = EntryTexts.from_ledger([_entry(answer, args)])
            (found,) = ledger_absence_contradictions({"body": self.SAID}, entries)
            assert "ev_0001" in found.message and NAME in found.message

    def test_a_failed_call_does_not(self) -> None:
        entries = _asked(LISTED, ok=False)
        assert ledger_absence_contradictions({"body": self.SAID}, entries) == []


class TestARewriteThatCallsItNotShown:
    SAID = "The sample deletes the copies with helperTool.exe [ev_0001]."
    REWRITE = (
        "The sample deletes the copies [ev_0001]; helperTool.exe is not shown in the listings "
        "read [ev_0004]."
    )

    def _refused(self, answer: str, *, ok: bool = True) -> bool:
        def _passage(name: str, text: str, kind: str) -> Passage:
            cites = frozenset(entry_ids_in(text))
            return Passage(
                id=name, label=name, text=text, kind=kind, cites=cites, write=lambda _said: None
            )

        entries = EntryTexts.from_ledger(
            [
                _entry(answer, {"filter": "helperTool.exe"}, ok=ok),
                _entry({"rows": ["a plain line"]}, {}, ref="ev_0004"),
            ]
        )
        source = _passage("impact", "The tool is not shown in the listings [ev_0004].", SECTION_5)
        step = _passage("execution_flow.1", self.SAID, CLAIM_LED)
        row = {
            "passage": step.id,
            "sentence": self.SAID,
            "decision": "rewrite",
            "rewrite": self.REWRITE,
            "sources": [source.id],
        }
        asked = agreement_violations(
            {"sentences": [row]}, [source, step], ["ev_0001", "ev_0004"], None, entries
        )
        return REWRITE_LOSES_HELD_VALUE_CODE in [one.code for one in asked]

    @pytest.mark.parametrize(
        "answer",
        ["cmd /c helperTool.exe --purge /quiet", "0x140012a0  helperTool.exe"],
        ids=["not told apart", "a record"],
    )
    def test_is_refused_where_an_entry_may_hold_it(self, answer: str) -> None:
        assert self._refused(answer)

    @pytest.mark.parametrize(
        "answer", ["timeout while searching helperTool.exe", "0x140012a0  helperTool.exe"]
    )
    def test_is_applied_where_the_call_failed(self, answer: str) -> None:
        assert not self._refused(answer, ok=False)


class TestTheExport:
    def _refusal(self, value: str, kind: str, answer: Any) -> str:
        row = HostIdentifier(
            kind=kind, value=value, use="creates/writes", evidence_refs=["ev_0001"]
        )
        with_held_in([row], _asked(answer, value), None)
        return stated_refusal(read_stated(row, None), "Malware")

    @pytest.mark.parametrize(
        ("value", "kind", "answer"),
        [
            (PATH, "file path", f"cmd /c start {PATH} --silent"),
            (PATH, "file path", f"{PATH} created by a.exe"),
            (KEY, "registry key", f"{KEY} REG_SZ 1"),
            (MUTEX, "mutex", f'"{MUTEX}" -> sub_401000 (call)'),
        ],
    )
    def test_a_sentence_not_told_apart_is_refused_with_what_was_read(
        self, value: str, kind: str, answer: str
    ) -> None:
        assert self._refusal(value, kind, answer) == NO_RECORD
        # The same line is no ground to say that the entry does not hold the value.
        assert answer_holds(_asked(answer, value), "ev_0001", value, denied=True)

    @pytest.mark.parametrize(
        "answer",
        [
            f'0x0 "{MUTEX}"',
            f'0x00000000 "{MUTEX}"',
            f'-1 "{MUTEX}"',
            f'"{MUTEX}"\n0 matches',
            f'Pattern:\n"{MUTEX}"\nNo matches found.',
            f'0x140012a0 not found ["{MUTEX}"]\n0x140033f0 not found ["{MUTEX}"]',
            f'void f(void)\n{{\n  g(1); // no use of ("{MUTEX}")\n  return;\n}}\n',
            f'void f(void)\n{{\n  /* looked for\n  h("{MUTEX}");\n  */\n  return;\n}}\n',
        ],
        ids=[
            "address zero",
            "eight zeros",
            "minus one",
            "a count of none below",
            "a sentence of none below",
            "two lines led by an address",
            "a comment behind a statement",
            "inside a comment of several lines",
        ],
    )
    def test_a_line_that_may_say_none_is_not_published(self, answer: str) -> None:
        assert self._refusal(MUTEX, "mutex", answer) == NO_RECORD

    @pytest.mark.parametrize(
        "answer",
        [
            f'  14f0 "{MUTEX}"',
            f'   4d "other"\n  14f0 "{MUTEX}"',
            f'src/lock.c:12: h = CreateMutexW(0,0,L"{MUTEX}");',
            f'C:\\src\\lock.c:12:5: return take("{MUTEX}");',
            f'setup.ini:7: "{MUTEX}"',
            f'rule_a sample.exe\n0x12a0:$s1: "{MUTEX}"',
            f'void f(void)\n{{\n  h("{MUTEX}"); // the lock\n  return;\n}}\n',
        ],
        ids=[
            "an offset",
            "a list of offsets",
            "a found statement",
            "a found return",
            "a found text",
            "a match of a rule",
            "a noted call",
        ],
    )
    def test_a_row_that_records_it_is(self, answer: str) -> None:
        assert self._refusal(MUTEX, "mutex", answer) == ""

    @pytest.mark.parametrize(
        "place",
        [
            *("notes.txt:12:", "main.c:7:", "config.json:3:5:", "app.cfg:1:", "strings.log:90:"),
            *("./out/strings.txt:12:", "C:\\w\\a.txt:12:", "drop.ps1:12:", "0x12a0:$s1: "),
        ],
    )
    def test_so_is_what_a_search_found_whatever_the_file_is_called(self, place: str) -> None:
        for answer in (f"{place}{PATH}", {"result": f"{place}{PATH}\n{place}other"}):
            assert self._refusal(PATH, "file path", answer) == ""

    @pytest.mark.parametrize(
        "listed",
        [
            f"{MUTEX}\nfile not found\nkernel32.dll",
            f'"{MUTEX}"\n"Local\\Other"\n"module not found"\n"key not found"',
        ],
    )
    def test_a_value_alone_in_a_list_with_a_string_that_says_none_is(self, listed: str) -> None:
        for answer in (listed, {"result": listed}):
            assert self._refusal(MUTEX, "mutex", answer) == ""

    @pytest.mark.parametrize(
        "answer",
        [
            f'lock.c:12: // CreateMutexW(0,0,L"{MUTEX}");',
            f'lock.c:12: no use of "{MUTEX}";',
            f'lock.c:0 "{MUTEX}" not found;',
            f'  face "{MUTEX}"',
            f'  1400 "{MUTEX}" 0',
        ],
    )
    def test_a_row_of_either_shape_that_is_none_is_not(self, answer: str) -> None:
        assert self._refusal(MUTEX, "mutex", answer) == NO_RECORD


class TestAQuestionAboutACitation:
    ROW = {"kind": "mutex", "value": MUTEX, "evidence_refs": ["ev_0001"]}

    def _found(self, answer: str, *, ok: bool = True) -> Any:
        entries = EntryTexts.from_ledger(
            [
                _entry(answer, {"filter": MUTEX}, ok=ok),
                _entry(f'0x140012a0  "{MUTEX}"', {}, ref="ev_0002"),
            ]
        )
        (found,) = wrong_entry_citations({"identifiers": [self.ROW]}, entries)
        return found

    def test_it_says_what_was_read_of_a_line_not_told_apart(self) -> None:
        found = self._found(f"{MUTEX} -> sub_401000 (call)")
        assert (
            "; ev_0001 names it only in its answer to a call that asked for it, in a place this "
            "check does not read as a record; it was found whole in ev_0002" in found.message
        )
        (label,) = found.labels
        assert "ev_0001 names it only in its answer to a call that asked for it" in label

    def test_no_reader_is_told_that_the_line_repeats_the_question(self) -> None:
        found = self._found(f"{MUTEX} created by a.exe")
        assert "repeats" not in found.message + "".join(found.labels)

    def test_no_mark_says_that_the_value_is_not_in_an_entry_that_names_it(self) -> None:
        def _label(answer: str) -> str:
            entries = EntryTexts.from_ledger(
                [
                    _entry(answer, {"q": "QZ-4471"}),
                    _entry("row QZ-4471 here", {}, ref="ev_0002"),
                ]
            )
            rows = {"commands": [{"id": "QZ-4471", "purpose": "x", "evidence_refs": ["ev_0001"]}]}
            (found,) = cited_id_violations(rows, entries)
            return str(found.labels[0])

        assert _label("QZ-4471 seen in the listing") == (
            '"QZ-4471" was not found whole in ev_0001; ev_0001 names it only in its answer to a '
            "call that asked for it; ev_0002 (any_tool) holds it"
        )
        assert _label("nothing here") == '"QZ-4471" is not in ev_0001; ev_0002 (any_tool) holds it'


def test_what_a_call_gave_is_read_once_for_every_value_it_asked_for() -> None:
    names = [f"qwzx_{number:04d}.dll" for number in range(50)]
    entries = _asked("\n".join(f"open {name} failed" for name in names), names)
    echoes = _call_echoes(entries, "ev_0001")
    kept = _parses_as_json.cache_info().currsize
    assert all(answer_holds(entries, "ev_0001", name) for name in names)
    assert _call_echoes(entries, "ev_0001") is echoes
    # A plain answer is read without each of them, and none of those texts is kept.
    assert _parses_as_json.cache_info().currsize == kept


def test_a_number_a_call_gives_as_its_limit_asks_for_nothing() -> None:
    answer = "it sleeps 4919 ms between two tries"
    row = {"body": "It waits `4919` ms [ev_0001]."}
    for args in ({"limit": 4919}, {"options": {"depth": 4919.0}}):
        entries = EntryTexts.from_ledger(
            [_entry(answer, args), _entry("0x401000  4919", {}, ref="ev_0002")]
        )
        assert wrong_entry_citations(row, entries, prose=("body",)) == []
