"""A reader of a text costs the text's length, whatever run of characters it holds.

A model's line, a sample's string and a tool's listing may hold a run of any
length: spaces, empty lines, letters with no dot after them. Each reader here
reads such a run once and not from each of its characters.
"""

from __future__ import annotations

from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest

from malspark.agents import base_agent
from malspark.analysis.evidence_roots import _SERVED_NAME, _quoted
from malspark.pipeline import validation
from malspark.pipeline.claim_drops import _stated_decimals
from malspark.pipeline.debate_facts import read_analysts_field, read_marks
from malspark.pipeline.run_state import RUN_STATE_BEGIN
from malspark.reporting import sentence_ends
from malspark.reporting.detection_signatures import _IMAGE_RE
from malspark.reporting.renderers.markdown import _DECLARED_NAME_RE, _defanged_text
from malspark.reporting.section_agreement import _without_unread_clauses
from malspark.tools.errors import code_for_text
from tests.linear_cost import assert_scales_grown


def _pieces(text: str) -> list[str]:
    # What the reader keeps of a text it has read is no part of the measure.
    sentence_ends._emphasis_of.cache_clear()
    return sentence_ends.pieces(text)


def _absence(text: str) -> Any:
    return validation._stated_absent(text, 0, len("T1059"))


def _absences(text: str) -> list[Any]:
    index = validation._AbsenceIndex(text)
    return [
        validation._stated_absent(text, found.start(), found.end(), index)
        for found in validation.TECHNIQUE_RE.finditer(text)
    ]


def _statements(size: int, behind: str) -> str:
    one = "T1059 is not asserted. [a]" + behind
    return one * (size // len(one)) + ", but"


def _library_only(text: str) -> bool:
    return validation._is_library_only(SimpleNamespace(claim=text, evidence_ref=""))


def _numbered(text: str) -> list[str]:
    return validation._stated_spellings(text, numbers=True)


def _decided(text: str) -> dict[str, tuple[str, str]]:
    return validation.read_retry_drop_answers(text, ["C1", "C2"])


def _without_run_state(text: str) -> dict[str, str]:
    agent = SimpleNamespace(_evidence_entries=[])
    return base_agent.cited_entry_texts(agent, ["ev_0001"], [text])


_CALLEE = "the routine at 0x10, called by the read routine at 0x20"

# A reader, the text of a size it is measured on, and the size to start from.
_READERS: dict[str, tuple[Callable[[str], Any], Callable[[int], str]]] = {
    "a program's name among dots": (_IMAGE_RE.search, lambda n: "." * n),
    "a program's name among words": (_IMAGE_RE.search, lambda n: "run " * (n // 4)),
    "the names of a field": (read_analysts_field, lambda n: f"[analysts: a{' ' * n}b]"),
    "the mark that ends a line": (
        lambda text: read_marks([text]),
        lambda n: f"A line [blocking: why]{' ' * n}and more",
    ),
    "the list number of a line": (_stated_decimals, lambda n: "a" + "\n" * n + "b"),
    "a URL of one long word": (_defanged_text, lambda n: "https://h.example.com/" + "a" * n),
    "the name a listing declares, in letters": (_DECLARED_NAME_RE.search, lambda n: "a" * n),
    "the name a listing declares, before spaces": (
        _DECLARED_NAME_RE.search,
        lambda n: "a" * (n // 2) + " " * (n // 2),
    ),
    "the sentences of a line with emphasis": (_pieces, lambda n: "*a.* " * (n // 5)),
    "the sentences of a line with one open mark": (_pieces, lambda n: "*" + "._ " * (n // 3)),
    "the cause a failure's text names": (code_for_text, lambda n: "not a " + "a-" * (n // 2)),
    "what follows a statement of absence": (
        _absence,
        lambda n: "T1059 is not asserted" + " " * n + "x",
    ),
    "the sentence ends after a statement of absence": (
        _absence,
        lambda n: "T1059 is not asserted; x" + " (a. B). C" * (n // 10),
    ),
    "a statement of absence before open brackets": (
        _absence,
        lambda n: "T1059 is not asserted (" + "(a. B" * (n // 5),
    ),
    "a statement of absence before closed quotes and brackets": (
        _absence,
        lambda n: "T1059 is not asserted. [a]" + ' "a. (B)" \u201cC\u201d' * (n // 13),
    ),
    "statements of absence before closed signs": (
        _absences,
        lambda n: _statements(n, " (a. B.) (a. B) [a] {a} 'a' `a` **a** _a_ \u201ea\u201c"),
    ),
    "statements of absence before open signs": (
        _absences,
        lambda n: _statements(n, " (a. B [a {a \"a 'a `a **a _a \u201ea \u00aba"),
    ),
    "statements of absence before stray signs": (
        _absences,
        lambda n: _statements(n, " a. B) a] a} a\" a' a` a** a_ a\u201c a\u00bb"),
    ),
    "statements of absence before one long run of a sign": (
        _absences,
        lambda n: _statements(n // 2, "") + " a" + "*" * (n // 4) + " a" + "." * (n // 4) + ")",
    ),
    "a claim of a library's use, before spaces": (_library_only, lambda n: f"uses a{' ' * n}b"),
    "a claim of a library's use, before open brackets": (
        _library_only,
        lambda n: "uses a" + " (" * (n // 2),
    ),
    "the joins of a claim's libraries": (
        validation._LIBRARY_JOINS.split,
        lambda n: "a.dll" + " " * n + "b.dll",
    ),
    "the literal values beside open brackets": (validation.literal_values, lambda n: "[" * n),
    "the words that withhold a value": (
        validation._reads_withheld,
        lambda n: "withheld " + "un" * (n // 2),
    ),
    "the negations before each word that withholds": (
        validation._reads_withheld,
        lambda n: "withheld " * (n // 9),
    ),
    "the spellings of a name": (validation.library_spellings, lambda n: "a" * n + "!"),
    "the spellings of a number": (_numbered, lambda n: "0x" + "a" * n + "!"),
    "the operands of a word that only begins as a compare": (
        validation.compared_operands,
        lambda n: "cmp." * (n // 4),
    ),
    "a statement that an entry holds one line": (
        validation._HOLDS_ONE_LINE_RE.search,
        lambda n: "holds only" + " " * n + "x",
    ),
    "the tokens of a subject": (validation._subject_tokens, lambda n: "\u201d" + "\u201c" * n),
    "the operators of a pattern": (
        validation._names_alternatives,
        lambda n: "'" + "\\'" * (n // 2),
    ),
    "the decisions of a retry's answer": (_decided, lambda n: "KEEP C1: a" + "." * n + "b"),
    "the clauses that cite an entry": (
        lambda text: validation._citing_clauses(text, "ev_0001"),
        lambda n: "ev_0001" + " " * n + "x",
    ),
    "tool-call tags nothing ends": (
        base_agent.strip_tool_call_scaffolding,
        lambda n: "<tool_call" * (n // 10),
    ),
    "fences nothing closes": (
        base_agent.strip_tool_call_scaffolding,
        lambda n: "```json\n{" * (n // 9),
    ),
    "the label of a field line": (
        base_agent._FIELD_LINE_RE.match,
        lambda n: "EVIDENCE" + " " * n + "x",
    ),
    "the label of a claim's tail": (
        base_agent._FIELD_LABEL_AS_TAIL_RE.match,
        lambda n: "EVIDENCE" + " " * n + "x",
    ),
    "the number of a confidence": (
        base_agent._CONFIDENCE_NUMBER_RE.match,
        lambda n: "7" * n + ", 7",
    ),
    "the rule that ends a technique line": (
        base_agent.read_technique_line,
        lambda n: "T1059 " + "-" * n + "x",
    ),
    "the label after a value": (
        lambda text: base_agent._LABEL_AFTER_VALUE_RE.split(text, maxsplit=1),
        lambda n: "high" + " " * n + "x",
    ),
    "run-state blocks nothing ends": (
        _without_run_state,
        lambda n: RUN_STATE_BEGIN * (n // len(RUN_STATE_BEGIN)),
    ),
    "the platform's clause on an unread callee": (
        _without_unread_clauses,
        lambda n: _CALLEE * (n // len(_CALLEE)),
    ),
    "the values a text quotes": (lambda text: list(_quoted(text)), lambda n: "\u201c" * n),
    "the names a served row quotes": (_SERVED_NAME.findall, lambda n: '"' + '\\"' * (n // 2)),
}


@pytest.mark.parametrize("reader", _READERS)
def test_a_reader_costs_its_text_s_length(reader: str) -> None:
    call, text = _READERS[reader]
    assert_scales_grown(text, 1_000, call)


def test_the_readers_read_past_the_run() -> None:
    gap = " " * 5_000
    assert read_analysts_field(f"[analysts: a{gap},{gap}b and{gap}c]") == ["a", "b", "c"]
    [mark] = read_marks([f"A line [not blocking: why]{gap}.{gap}"])
    assert (mark.blocking, mark.reason) == (False, "why")
    # Of a run of empty lines and the number after it nothing is a stated value.
    assert _stated_decimals("7 keys" + "\n" * 5_000 + "2. and 9 more") == {"7", "9"}
    found = _IMAGE_RE.search("C:\\" + "." * 5_000 + "\\a b.exe.dll x")
    assert found is not None and found.group(1) == "a b.exe.dll"
    named = _DECLARED_NAME_RE.search(f"9{'1' * 5_000}  int 7FUN_1{gap}(int a)")
    assert named is not None and named.group(1) == "FUN_1"
    long_path = "a" * 5_000
    assert _defanged_text(f"see {long_path} and c2.example.com/{long_path}") == (
        f"see {long_path} and c2[.]example[.]com/{long_path}"
    )


def test_a_mark_nothing_closes_hides_nothing_after_it() -> None:
    assert validation.literal_values("[open\n[ev_0001] a.example.com [b.example.com") == [
        "a.example.com",
        "b.example.com",
    ]
    assert validation._subject_tokens("a \u201c b \u201cc d\u201d \u201c e\n\u201cf\u201d") == [
        "a",
        "\u201c b \u201cc d\u201d",
        "e",
        "\u201cf\u201d",
    ]
    assert list(_quoted("`a\n'b' 'cd' \u201ce \"f\" \u201cg\u201d h")) == ["cd", 'e "f" \u201cg']
    assert _without_unread_clauses(
        f"{_CALLEE}; {_CALLEE}, has no listed code (decompiled or disassembled), {_CALLEE}"
    ) == (f"{_CALLEE}; , {_CALLEE}")
    # The clause as it reads since it names the answers read as code: whole, to its last word.
    named = "(decompiled or disassembled) in the answers read as code"
    assert _without_unread_clauses(f"{_CALLEE}, has no listed code {named}; more") == "; more"
    call = '```json\n{"name": "a", "arguments": {}}\n```'
    for kept in ("<tool_call and no more", "```json\n{ and no more"):
        assert base_agent.strip_tool_call_scaffolding(f"{call}Text. {kept}") == f"Text. {kept}"
    assert validation.compared_operands("cmp.cmp.x; cmp eax, 0x10") == {16}
    assert _decided("KEEP C1: a.b... c. WITHDRAW C2: d") == {
        "C1": ("KEEP", "a.b... c"),
        "C2": ("WITHDRAW", "d"),
    }
    assert not validation._reads_withheld("withheld, but never really quite unpublished")
    assert validation._reads_withheld("withheld, but never so very really quite unpublished")


def test_emphasis_is_read_on_its_own_line_of_each_text() -> None:
    assert sentence_ends.pieces("*Drops e.g.* a file.") == ["*Drops e.g.*", "a file."]
    # The mark opens on the line before, so it closes nothing here.
    for text, ends in (
        ("*Opens\nDrops a file.* It runs.", False),
        ("Opens\n*Drops a file.* It runs.", True),
    ):
        assert sentence_ends.ends_sentence(text, text.index(".*")) is ends
    # A mark with no letter or digit after it has opened no words.
    assert not sentence_ends.ends_sentence("*...* a", 3)
