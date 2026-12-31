"""An answer in plain text records a value it was asked for, or is not told apart.

"No strings matching 'X' found." writes X as surely as "0x140012a0  X" does. The two are told
apart by the form of the line (``pipeline.asked_values``): a line records the value where the
value stands alone, where only places and names stand beside it, or where it is a statement of
code. Every other line that names it is running text about it, in whatever language and manner
a tool writes, and is left out for that value. A JSON answer that is one text in an envelope is
read the same way; a record keeps its rows. What the call did not ask for is never touched.
"""

from __future__ import annotations

import json
import time

import pytest

from malspark.pipeline.asked_values import (
    asked_for,
    asked_texts,
    says_more_than_the_question,
    without_the_question,
)

MUTEX = r"Global\QwzxLock77"
PATH = r"C:\ProgramData\Qwzx\agent7.dat"

# A line that records the value, in each of the forms.
RECORDS = [
    # Alone.
    MUTEX,
    f'"{MUTEX}"',
    f"- {MUTEX}",
    f'[3] "{MUTEX}"',
    f"12: '{MUTEX}'",
    # A row: places and names beside it.
    f"0x140012a0  {MUTEX}",
    f'1400b63af: "{MUTEX}"',
    f"00401000 {MUTEX}",
    f"3  0x00001234 0x140012a0 17 18 .rdata utf-16le {MUTEX}",
    f'sample.exe:"{MUTEX}"',
    f"| 0x140012a0 | {MUTEX} |",
    f"0x140012a0  {MUTEX}  17",
    f"str.fcn_140012a0 {MUTEX}",
    f"  14f0 {MUTEX}",
    f"sample.exe: 4d0 {MUTEX}",
    f"0x12a0:$s1: {MUTEX}",
    f"0x12a0:17:$lock: {MUTEX}",
    f"$s1: {MUTEX}",
    # What a search over files found, behind its place: the value alone, a row, a statement.
    f"notes.txt:12:{MUTEX}",
    f'./out/config.json:3:5: "{MUTEX}"',
    f"c:\\w\\setup.ini:120:{MUTEX}",
    f"strings.log:9:  14f0 {MUTEX}",
    f'lock.c:12: h = CreateMutexW(0,0,L"{MUTEX}");',
    f'src/lock.c:12:5:   if (take("{MUTEX}")) return 1;',
]
# A line that says that none of the value was found.
SAYS_NONE = [
    f"No strings matching '{MUTEX}' found.",
    f'No entries for the name "{MUTEX}"',
    f"Searching for {MUTEX} ... 0 results",
    f"matches for {MUTEX}: 0",
    f"No results were found for {MUTEX}.",
    f"  0 lines match '{MUTEX}'",
    f"No matching strings for {MUTEX}!",
    f"no strings that contain {MUTEX}",
    f"Searched for {MUTEX}: no matches found",
    f"search for '{MUTEX}' not found",
]
# One that is not told apart: it may record the value or say none.
NOT_TOLD_APART = [
    f"{MUTEX} was created by a.exe",
    f"cmd /c start {MUTEX} --silent",
    f"{MUTEX} REG_SZ 1",
    f"{MUTEX} -> sub_401000 (call)",
    f'0x0 "{MUTEX}"',
    f'0x00000000 "{MUTEX}"',
    f'-1 "{MUTEX}"',
    f"face {MUTEX}",
    f'lock.c:12: no use of ("{MUTEX}");',
    f"Suche nach {MUTEX}: nichts gefunden",
    f"'{MUTEX}' için eşleşme yok",
    f"{MUTEX}: 0",
    f"{MUTEX}:",
    f"{MUTEX} = []",
    f"{MUTEX} ()",
    f"{MUTEX} ...",
    f"{MUTEX}?",
    f"[-] {MUTEX}",
    f"[x] not there {MUTEX}",
    f"\u274c {MUTEX}",
    f"\u2717 {MUTEX}",
    f"0x80070002: {MUTEX}",
    f"0x2 {MUTEX}",
    f"{MUTEX}  0",
    f"query={MUTEX}",
    f"Function 0x140012a0 does not use {MUTEX}",
    # It denies something else beside the value.
    f"{MUTEX}  (no references)",
    f"1. {MUTEX} - 0 references",
    f"{MUTEX}  xrefs: none",
    f"{MUTEX}  xref count: 0",
    f"{MUTEX} not found, use Local",
    f'drop.ps1:12:Write-Host "{MUTEX} not found"',
    f"No other matches for '{MUTEX}'.",
    f"No strings but {MUTEX}",
    f"0 results for other; 3 for {MUTEX}",
    f"0 results for other and 3 for {MUTEX}",
    f"{MUTEX}: found, other: not found",
    f"No matches for {MUTEX} or other: 0",
    f'No references to "{MUTEX}"',
    f"No symbols for {MUTEX}",
    f"0 results for imports of {MUTEX}",
    f"result of {MUTEX}: 0",
    # Of one place, or in what the value names.
    f"Searching {MUTEX} ... 0 results",
    f"No strings matching '{MUTEX}' found in .data",
    f"No strings found in {MUTEX}",
    # Of one kind of it.
    f"No exact match for {MUTEX}",
    f"No ASCII strings matching '{MUTEX}' found.",
    # Behind a file: a count of none, a field.
    f"notes.txt:0:{MUTEX}",
    f"notes.txt:12: path={MUTEX}",
    # A word beside the place, which no form tells from "missing"; a statement no mark closes.
    f"0x140012a0 hit0_0 {MUTEX}",
    f'140012a0  ds  "{MUTEX}"',
    f'0x140012a0 string "{MUTEX}"',
    f'lock.py:12:open("{MUTEX}", "w")',
    f'lock.c-12-  h = CreateMutexW(0,0,L"{MUTEX}");',
]


@pytest.mark.parametrize("line", RECORDS)
def test_a_line_that_records_the_value_stays(line: str) -> None:
    text = f"header\n{line}\nfooter"
    assert without_the_question(text, [MUTEX]) == text


@pytest.mark.parametrize("line", [*SAYS_NONE, *NOT_TOLD_APART])
def test_a_line_that_records_nothing_is_left_out(line: str) -> None:
    assert without_the_question(f"header\n{line}\nfooter", [MUTEX]) == "header\n\nfooter"


@pytest.mark.parametrize("none", ["0 matches", "No matches found.", "hits: 0"])
def test_a_value_alone_is_the_question_where_another_line_says_none(none: str) -> None:
    for text in (f"{MUTEX}\n{none}", f'Pattern:\n"{MUTEX}"\n{none}'):
        assert MUTEX not in without_the_question(text, [MUTEX])
    # A row, and a value alone below a heading that ends in a colon, stay.
    row = f"0x140012a0  {MUTEX}\n{none}"
    assert without_the_question(row, [MUTEX]) == row
    listed = f"No other matches:\n{MUTEX}"
    assert without_the_question(listed, [MUTEX]) == listed


@pytest.mark.parametrize("beside", ["kernel32.dll", "0x140012a0  other", "3 rows"])
def test_a_value_alone_in_a_list_is_a_row_whatever_another_row_says(beside: str) -> None:
    text = f"{MUTEX}\nfile not found\n{beside}"
    assert without_the_question(text, [MUTEX]) == text
    answer = json.dumps({"result": text})
    assert without_the_question(answer, [MUTEX]) == answer


def test_the_case_of_the_value_does_not_matter() -> None:
    assert without_the_question(f"no match for {MUTEX.upper()}", [MUTEX]) == ""


def test_a_line_that_holds_the_value_only_inside_a_longer_word_is_no_line_about_it() -> None:
    text = f"no match for {MUTEX}Extra"
    assert without_the_question(text, [MUTEX]) == text


def test_a_text_that_does_not_name_the_value_is_returned_as_it_is() -> None:
    text = "no strings found"
    assert without_the_question(text, [MUTEX]) is text


def test_the_rest_of_a_line_can_be_kept_for_other_values() -> None:
    text = f"no match for {MUTEX}, dropped other.bin"
    rest = without_the_question(text, [MUTEX], value_alone=True)
    assert MUTEX.lower() not in rest
    assert "dropped other.bin" in rest


def test_a_row_of_a_longer_text_the_call_asked_for_records_each_part_of_it() -> None:
    asked = asked_texts({"q": f"{MUTEX} --run"})
    row = f"searched {MUTEX} --run\n0x140012a0  {MUTEX} --run"
    rest = without_the_question(row, [MUTEX], asked)
    assert rest == f"\n0x140012a0  {MUTEX} --run"
    # What the call did not write is a word beside the value as any other.
    assert without_the_question(row, [MUTEX]) == "\n"
    # A search for this or that is written whole by its own echo.
    either = asked_texts({"q": f"{MUTEX}|other"})
    assert without_the_question(f"{MUTEX}|other", [MUTEX], either) == ""


class TestAListingOfCode:
    def test_a_statement_that_passes_the_value_records_it(self) -> None:
        text = (
            "void f(void)\n{\n"
            f'  h = CreateMutexW((LPSECURITY_ATTRIBUTES)0x0,0,L"{MUTEX}");\n'
            "  if (h == (HANDLE)0x0) {\n    return;\n  }\n}\n"
        )
        assert without_the_question(text, [MUTEX]) == text

    def test_an_instruction_that_refers_to_the_value_records_it(self) -> None:
        text = (
            "0x140001000  push rbx\n"
            f'0x140001002  lea rdx, [rip+0x20] ; "{MUTEX}"\n'
            "0x140001009  call rax\n"
        )
        assert without_the_question(text, [MUTEX]) == text

    def test_a_comment_that_repeats_the_question_does_not(self) -> None:
        text = f"// references to {MUTEX}: none\nvoid f(void)\n{{\n  return;\n}}\n"
        assert MUTEX not in without_the_question(text, [MUTEX])

    def test_nor_does_one_behind_a_statement_or_over_several_lines(self) -> None:
        for comment in (
            f'  g(1); // no use of ("{MUTEX}")',
            f'  /* looked for\n  h("{MUTEX}");\n  */',
            f'  g("//", 1); /* h("{MUTEX}"); */',
        ):
            text = f"void f(void)\n{{\n{comment}\n  return;\n}}\n"
            assert MUTEX not in without_the_question(text, [MUTEX])
        # A text that writes a comment's opening is none.
        text = f'void f(void)\n{{\n  g("/*", "{MUTEX}");\n  return;\n}}\n'
        assert without_the_question(text, [MUTEX]) == text

    def test_two_lines_led_by_an_address_that_say_none_are_no_listing(self) -> None:
        text = f'0x140012a0 not found ["{MUTEX}"]\n0x140033f0 not found ["{MUTEX}"]'
        assert MUTEX not in without_the_question(text, [MUTEX])

    def test_a_quoted_value_in_running_text_is_no_code(self) -> None:
        text = f'nothing uses ("{MUTEX}")\nand that is all'
        assert MUTEX not in without_the_question(text, [MUTEX])


class TestAJsonAnswer:
    @pytest.mark.parametrize(
        "answer",
        [
            {"result": f"No strings matching '{MUTEX}' found."},
            {"ok": True, "result": f"No strings matching '{MUTEX}' found.", "count": 0},
            [{"type": "text", "text": f"No strings matching '{MUTEX}' found."}],
            {"content": [{"type": "text", "text": f"No strings matching '{MUTEX}' found."}]},
            {"status": "done", "message": f"No strings matching '{MUTEX}' found.", "hits": []},
        ],
        ids=["envelope", "flags beside", "text block", "blocks in a field", "message of a record"],
    )
    def test_a_sentence_that_repeats_the_question_is_left_out(self, answer: object) -> None:
        assert MUTEX not in without_the_question(json.dumps(answer), [MUTEX]).replace("\\\\", "\\")

    @pytest.mark.parametrize(
        "answer",
        [
            {"decoded": MUTEX, "errors": []},
            {"hits": [{"address": "0x140012a0", "string": MUTEX}]},
            {"process": "a.exe", "command_line": f"a.exe --lock {MUTEX}"},
            {"strings": ["no match", f"no match for {MUTEX}"], "total": 2},
        ],
        ids=["decoded", "row", "field of a record", "strings of the file"],
    )
    def test_a_record_of_the_value_stays(self, answer: object) -> None:
        text = json.dumps(answer)
        assert without_the_question(text, [MUTEX]) == text

    def test_a_tool_whose_own_rows_are_empty_records_nothing(self) -> None:
        text = json.dumps({"searched": MUTEX, "in": "strings", "rows": []})
        assert MUTEX not in without_the_question(text, [MUTEX], found_nothing=True).replace(
            "\\\\", "\\"
        )

    def test_a_document_that_writes_a_key_twice_is_read_as_a_text(self) -> None:
        text = '{"a": "Qwzx77", "a": "none"}'
        assert without_the_question(text, ["Qwzx77"]) == ""


class TestWhatACallAskedFor:
    def test_an_argument_at_any_depth_asks(self) -> None:
        asked = asked_texts({"options": [{"needle": MUTEX}], "limit": 5})
        assert asked_for(asked, [MUTEX])
        assert not asked_for(asked, [PATH])

    def test_a_regular_expression_asks_for_what_it_matches(self) -> None:
        asked = asked_texts({"pattern": r"Global\\QwzxLock77|agent7\.dat"})
        assert asked_for(asked, [MUTEX])
        assert asked_for(asked, ["agent7.dat"])

    def test_a_number_a_call_gives_does_not(self) -> None:
        assert asked_texts({"limit": 100, "options": [2.5, True, None]}) == ()
        assert asked_for(asked_texts({"value": "100"}), ["100"])

    def test_a_part_of_the_value_does_not(self) -> None:
        assert not asked_for(asked_texts({"q": "QwzxLock77"}), [MUTEX])

    def test_nor_does_a_longer_value(self) -> None:
        assert not asked_for(asked_texts({"q": f"{MUTEX}Extra"}), [MUTEX])

    def test_a_call_without_arguments_asks_for_nothing(self) -> None:
        assert asked_texts(None) == ()
        assert not asked_for((), [MUTEX])


class TestWhetherAnAnswerSaysMore:
    ASKED = asked_texts({"address": "0x140012a0"})

    def test_a_listing_about_the_argument_does(self) -> None:
        text = "function at 0x140012a0\n  0x140012a8  call rax\n"
        assert says_more_than_the_question(text, ["0x140012a0"], self.ASKED)

    def test_an_address_the_call_did_not_give_does(self) -> None:
        text = "0x140012a0 is called from 0x140033f0 twice"
        assert says_more_than_the_question(text, ["0x140012a0"], self.ASKED)

    @pytest.mark.parametrize(
        "text",
        [
            "No function found at 0x140012a0",
            "References to 0x140012a0:\nNo references found.",
            "path: 0x140012a0\nhits: 0",
        ],
    )
    def test_a_repeated_question_does_not(self, text: str) -> None:
        assert not says_more_than_the_question(text, ["0x140012a0"], self.ASKED)


@pytest.mark.parametrize(
    "unit",
    [
        f"no match for {MUTEX} ",
        f"0x140012a0 {MUTEX}\n",
        f'"{MUTEX}',
        f'("{MUTEX}", ',
        f"[{MUTEX}] ( ",
        "a._" * 5 + MUTEX,
        "|>* " * 5 + MUTEX,
        "0x1 " * 5 + MUTEX,
        f"14f0 {MUTEX}\n",
        f'a.c:1: f("{MUTEX}");\n',
        f'0x140012a0 mov [ "{MUTEX}\n',
        f'f("/*{MUTEX}',
        f"/* {MUTEX}\n",
        "a.c:1: " + "a b " * 5 + MUTEX,
        f"{MUTEX}\n0 matches\n",
        "no matches found for the string " * 5 + MUTEX,
        f"no strings matching {MUTEX} ...",
        f"matches for {MUTEX} " + "." * 50 + "\n",
        "no match " + " " * 50 + MUTEX,
        f"{MUTEX}\nfile not found\na row\n",
        f"no matches for {MUTEX}\nmov matches\n",
        f"notes.txt:12:{MUTEX}\n",
        "a.b:" * 10 + MUTEX,
        "$s1 " * 5 + MUTEX,
    ],
)
def test_the_reading_stays_linear(unit: str) -> None:
    def _seconds(times: int) -> float:
        text = unit * times
        best = 1e9
        for _ in range(3):
            begun = time.perf_counter()
            without_the_question(text, [MUTEX])
            best = min(best, time.perf_counter() - begun)
        return best

    # Ten times the text in no more than some thirty times the time.
    assert _seconds(20_000) < 30 * max(_seconds(2_000), 1e-3)
