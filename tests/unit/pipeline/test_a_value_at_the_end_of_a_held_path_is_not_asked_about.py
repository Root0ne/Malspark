r"""A value that closes a path its cited entry writes is held by that entry, for the question alone.

An entry that records ``C:\Work\files\quill.dat`` holds the file name ``quill.dat``, and one
that records ``C:\Work\report.txt.a1b2c3d4`` holds the extension ``.a1b2c3d4``: a sentence or a
row that states either and cites the entry is right, and is not sent to another one. What is no
end of a path is asked about as before: a step in the middle, a word a name only contains, a
host under a longer host, a value the record cuts off.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.pipeline.validation import (
    CITATION_WRONG_ENTRY_CODE,
    STATED_VALUE_UNHELD_CODE,
    EntryTexts,
    stated_value_violations,
    wrong_entry_citations,
)
from malspark.reporting.unread_denials import denies_value
from malspark.schemas.evidence import LedgerEntry
from tests.linear_cost import assert_scales


def _entry(entry_id: str, output: str, tool: str = "strings", **call: Any) -> LedgerEntry:
    return LedgerEntry(
        id=entry_id, agent="pipeline", server="pipeline", tool=tool, output=output, args=call
    )


def _strings(entry_id: str, *values: str) -> LedgerEntry:
    return _entry(entry_id, json.dumps({"strings": list(values)}))


def _wrong(sentence: str, *entries: LedgerEntry) -> list[str]:
    texts = EntryTexts.from_ledger(list(entries))
    return [v.code for v in wrong_entry_citations({"body": sentence}, texts, prose=("body",))]


def _row(value: str, *entries: LedgerEntry) -> list[str]:
    row = {"kind": "string", "value": value, "evidence_refs": ["ev_0010"]}
    texts = EntryTexts.from_ledger(list(entries))
    return [v.code for v in stated_value_violations({"identifiers": [row]}, texts)]


HELD = [
    ("quill.dat", r"C:\Work\files\quill.dat"),
    ("quill.dat", r"\??\C:\Work\quill.dat"),
    ("quill.dat", "/opt/work/quill.dat"),
    ("quill.dat", r"copy C:\Work\quill.dat, then stop"),
    # A command recorded inside quotes of its own, its backslashes written twice.
    ("quill.dat", r'set to "C:\\Work\\files\\quill.dat"'),
    (".a1b2c3d4", r"C:\Work\report.txt.a1b2c3d4"),
    (r"C:\Work\files\quill.dat", r'set to "C:\\Work\\files\\quill.dat"'),
    (r"files\quill.dat", r'set to "C:\\Work\\files\\quill.dat"'),
    ("a1b2c3d4", r"C:\Work\report.txt.a1b2c3d4"),
    (".quilled", "/srv/share/table.xlsx.quilled"),
]
ASKED = [
    # A step in the middle, and a name that goes on.
    ("quillmark", r"C:\quillmark\files\a.dat"),
    ("quill.dat", r"C:\Work\quill.dat.bak"),
    (r"C:\Work\quill.dat", r'"C:\\Work\\quill.dat.bak"'),
    (r"files\quill.dat", r'"C:\\myfiles\\quill.dat"'),
    # Inside a word, or behind one.
    ("quill", r"C:\Work\tranquill"),
    ("quill.dat", r"C:\Work\myquill.dat"),
    # A host under a longer one, a host of a URL and a server's name.
    ("example.com", "evil.example.com"),
    (".example", "https://quill.example"),
    ("quillhost", r"\\quillhost"),
    # An extension with no path around it.
    (".a1b2c3d4", "report.txt.a1b2c3d4"),
    # Too short to tell.
    (".dat", r"C:\Work\files\quill.dat"),
]


def _other_holds(value: str) -> LedgerEntry:
    return _strings("ev_0020", value)


@pytest.mark.parametrize(("value", "text"), HELD)
def test_a_value_that_closes_a_path_is_held_by_its_entry(value: str, text: str) -> None:
    cited = _strings("ev_0010", text)

    assert _wrong(f"It writes `{value}` [ev_0010].", cited, _other_holds(value)) == []
    assert _row(value, cited) == []
    # The same path in plain text, whose backslashes are its own.
    assert _row(value, _entry("ev_0010", f"path {text}")) == []


@pytest.mark.parametrize(("value", "text"), ASKED)
def test_a_value_that_closes_no_path_is_asked_about(value: str, text: str) -> None:
    cited = _strings("ev_0010", text)

    found = _wrong(f"It holds `{value}` [ev_0010].", cited, _other_holds(value))

    assert found == [CITATION_WRONG_ENTRY_CODE]


def test_a_denial_another_entry_contradicts_is_asked_about() -> None:
    host = "quill.example"
    cited = _strings("ev_0010", "connect", "a.dll")
    flow = _entry("ev_0020", json.dumps({"tcp": [{"host": host, "port": 443}]}), "flows")
    said = f"It is a string, and no flow to `{host}` was observed in either detonation [ev_0010]."

    assert _wrong(said, cited, flow) == [CITATION_WRONG_ENTRY_CODE]


@pytest.mark.parametrize(
    ("value", "text"),
    [
        ("50000", r"HKLM\Software\Run\50000"),
        ("50000", "/srv/www/50000"),
        ("12345", r"C:\a\v1.12345"),
        ("49152", "https://quill.example/id/49152"),
        ("0x4000", "/srv/www/0x4000"),
    ],
)
def test_a_number_at_the_end_of_a_path_is_no_number_the_entry_states(value: str, text: str) -> None:
    assert _row(value, _strings("ev_0010", text)) == [STATED_VALUE_UNHELD_CODE]


@pytest.mark.parametrize("value", [r"C:\x\quill.dat", r"x\quill.dat"])
@pytest.mark.parametrize(
    "answer",
    [
        {"message": 'no match for "C:\\\\x\\\\quill.dat"'},
        {"error": 'cannot open "C:\\\\x\\\\quill.dat": no such file'},
    ],
)
def test_a_query_the_answer_repeats_in_words_holds_nothing(
    value: str, answer: dict[str, str]
) -> None:
    cited = _entry("ev_0010", json.dumps(answer), "look", path=r"C:\x\quill.dat")
    asked_for_another = _entry("ev_0010", json.dumps(answer), "look", path="/srv")

    said = f"It writes `{value}` [ev_0010]."
    assert _wrong(said, cited, _other_holds(value)) == [CITATION_WRONG_ENTRY_CODE]
    assert _wrong(said, asked_for_another, _other_holds(value)) == []


def test_a_path_only_the_call_wrote_holds_nothing() -> None:
    asked = r"C:\Work\report.txt.a1b2c3d4"
    cited = _entry("ev_0010", json.dumps({"path": asked, "found": 0}), "search", path=asked)

    assert _row(".a1b2c3d4", cited) == [STATED_VALUE_UNHELD_CODE]


@pytest.mark.parametrize(
    "sentence",
    [
        "None of the seven rows names V.",
        "None of the rows lists the string 'V'.",
        "None of its 12 network rows shows a process V.",
        "The import table is limited to a.dll, b.dll and c.dll (153 imports), with no networking "
        "library and no V runtime import.",
        "The import table is a complete list of three DLLs (a, b, c) with no V runtime import.",
    ],
)
def test_a_sentence_that_denies_the_value_in_these_forms_denies_it(sentence: str) -> None:
    assert denies_value(sentence.replace("V", "quill.dll"), "quill.dll")


@pytest.mark.parametrize(
    "sentence",
    [
        # Something else of the value is denied, which takes the value for a thing there is.
        "None of the seven rows lists a benign parent of V.",
        "None of the seven rows names the process V started.",
        "None of the seven rows shows a second copy of V.",
        "None of the seven rows lists a hash for V.",
        "None of the seven rows names the key V writes to HKCU.",
        "None of the seven rows shows a signature on the V file.",
        "None of the seven network rows names a process of V.",
        "None of the other rows names V.",
        # What was seen elsewhere may contradict it.
        "It is a string in the binary, and no flow to V was observed in either detonation.",
        # A table that was not read denies nothing.
        "The import table is not read, with no V import.",
        "The import table is truncated, with no V import.",
        "The import table holds names not resolved here, with no V import.",
        "The import table is limited to the part shown, with no V import.",
        "None of the seven network rows names a process other than V.",
        "None of the seven network rows shows the file V was dropped.",
        "None of the seven network rows names a process, but V is listed.",
        "None of the seven network rows names a process that V started, and V is listed.",
        "The report says it is a string, and no flow to V was observed.",
        "The log states: it is a string, and no flow to V was observed.",
        "It is a string in the binary, and no flow to V was observed after the first minute.",
        "The import table is limited to a.dll, with no library except V.",
        "The import table is limited to a.dll, with no networking library and V.",
        "The chain was not verified, and the sandbox labels the signer 'V'.",
        "The call is not the first, and after it returns the code prints 'V'.",
    ],
)
def test_a_sentence_that_leaves_the_value_open_states_it(sentence: str) -> None:
    assert not denies_value(sentence.replace("V", "quill.dll"), "quill.dll")


@pytest.mark.parametrize("piece", ["\\quill.dat.bak ", "\\\\", "a.b"])
def test_the_cost_grows_with_the_entry(piece: str) -> None:
    def _call(entries: EntryTexts) -> None:
        row = {"kind": "string", "value": "quill.dat", "evidence_refs": ["ev_0010"]}
        stated_value_violations({"identifiers": [row]}, entries)

    assert_scales(
        lambda n: EntryTexts.from_ledger([_strings("ev_0010", "C:" + piece * n)]), 300_000, _call
    )


@pytest.mark.parametrize(
    "head", ["None of the rows names ", "The import table is limited to ", "It is a string, "]
)
def test_the_cost_of_a_denial_grows_with_the_sentence(head: str) -> None:
    assert_scales(
        lambda n: head + "a.dll, with no b and no " * n + "quill.dll",
        2000,
        lambda text: denies_value(text, "quill.dll"),
    )
