"""Where one indicator value ends in the evidence, and where it only seems to.

``whole_value_in`` is the corroboration question's reading of the run's own
evidence: does this value appear there as a value, rather than as a slice of
something longer the run recorded. It treated ``/``, ``\\`` and ``:`` as part of
a label, so a host written inside a URL, a host written before its port, a
mailbox after ``mailto:`` and an address at the end of a sentence were all
reported as appearing nowhere — and the row was withheld from the bundle with a
sentence saying nothing corroborates it.

Both directions are pinned here, because the widening is only worth having if
the slice it was protecting against is still refused.
"""

from __future__ import annotations

import json

import pytest

from malspark.agents._indicator_denylists import first_holders, whole_value_in

# Every haystack below is lowercased, because the corpus reaches this function
# lowercased and the function lowercases only the value it is asked about.
MAILBOX = "operator@example.org"
HOST = "gate.example.org"
ADDRESS = "185.220.101.1"
DIGEST = "a" * 32


FOUND: list[tuple[str, str]] = [
    # A boundary that is not a value character at all.
    (HOST, f"the sandbox reached {HOST} on port 443"),
    (HOST, f"({HOST})"),
    (HOST, f'"{HOST}"'),
    # A full stop, a colon or a comma that nothing continues.
    (MAILBOX, f"the dropper mailed {MAILBOX}."),
    (HOST, f"{HOST}: {ADDRESS}"),
    (HOST, f"{HOST}, a.example.org"),
    (ADDRESS, f"it called {ADDRESS}."),
    # A scheme's colon, and the slashes after it.
    (MAILBOX, f"the link was mailto:{MAILBOX}"),
    (HOST, f"ssh:{HOST}"),
    (HOST, f"http://{HOST}/gate"),
    (HOST, f"ssh://{HOST}"),
    (HOST, f"https://{HOST}"),
    # A port, and a colon between two values.
    (HOST, f"{HOST}:443"),
    (HOST, f"{ADDRESS}:{HOST}"),
    (ADDRESS, f"{ADDRESS}:8080 was reached"),
    # A separator inside a path, either way round, for a value with parts.
    ("x.exe", "the dropper wrote /tmp/x.exe"),
    ("x.exe", "the dropper wrote c:\\windows\\temp\\x.exe"),
    (HOST, f"http://{HOST}/a/b?q=1"),
    ("evil.exe", "the dropper wrote c:\\tmp\\evil.exe"),
    ("global\\zararli", "opened mutex global\\zararli now"),
    # A bare component, free-standing, is found the way it always was.
    ("system32", "the sample wrote system32 twice"),
    ("8080", "the port was 8080 all along"),
    ("temp", "it unpacked into temp, then ran"),
    # A value written straight after a two-character escape in a tool's JSON.
    (HOST, f'"a\\n{HOST}"'),
    (HOST, f'"a\\t{HOST}"'),
    ("system32", '"a\\nsystem32"'),
    (HOST, f'"{HOST}\\nb"'),
]

NOT_FOUND: list[tuple[str, str]] = [
    # A longer label the value is only the front, the back or the middle of.
    (HOST, f"not{HOST}"),
    (HOST, f"sub.{HOST}"),
    (HOST, f"{HOST}.tr"),
    (HOST, f"xn--{HOST}"),
    (HOST, f"{HOST}s"),
    # A longer address the value is a slice of.
    ("1.2.3.4", "the host was 11.2.3.45"),
    ("168.1.1", "the host was 192.168.1.1"),
    ("185.220.101.1", "the host was 185.220.101.11"),
    # A digest the value is the prefix of.
    (DIGEST[:16], f"md5 {DIGEST}"),
    # A mailbox inside a longer local part.
    (MAILBOX, f"x{MAILBOX}"),
    ("example.org", f"{MAILBOX}"),
    # A longer path the value is written inside.
    ("x.exe", "the dropper wrote /tmp/prefix-x.exe"),
    ("/tmp/x", "the dropper wrote /tmp/xyz"),
    # A bare single component between two parts of a compound value. Every one
    # of these appears in half the paths a sandbox writes down, and this
    # function is the second-source bar for the kinds that carry them.
    ("system32", "c:\\windows\\system32\\a.dll"),
    ("8080", "10.0.0.5:8080"),
    ("temp", "c:\\windows\\temp\\x"),
    ("zararlimutex", "c:\\zararlimutex\\x"),
    ("run", "hklm\\software\\microsoft\\windows\\currentversion\\run"),
    ("windows", "c:/windows/system32"),
    # A path separator is not a two-character escape, whatever letter follows.
    ("ew\\evil.com", "c:\\new\\evil.com"),
    ("ew\\evil.com", "\\\\server\\new\\evil.com"),
    ("emp\\x.exe", "c:\\temp\\x.exe"),
]


@pytest.mark.parametrize(("literal", "haystack"), FOUND)
def test_the_value_is_found(literal: str, haystack: str) -> None:
    assert whole_value_in(literal, haystack)


@pytest.mark.parametrize(("literal", "haystack"), NOT_FOUND)
def test_the_slice_is_not_found(literal: str, haystack: str) -> None:
    assert not whole_value_in(literal, haystack)


def test_nothing_is_found_for_an_empty_value() -> None:
    assert not whole_value_in("", "anything at all")


def test_a_second_occurrence_is_read_when_the_first_is_a_slice() -> None:
    """The scan does not stop at the first place the characters appear."""
    assert whole_value_in(HOST, f"not{HOST} and then {HOST}")


# One character, a letter and the mark written on it, a Cyrillic, a Greek and a German letter.
@pytest.mark.parametrize("letter", ["é", "e\u0301", "я", "ο", "ß"])
@pytest.mark.parametrize("value", [HOST, "qwzxlock77"])
def test_a_letter_of_another_alphabet_goes_on_through_a_value(letter: str, value: str) -> None:
    for text in (f"it opened {letter}{value} twice", f"it opened {value}{letter}, twice"):
        assert not whole_value_in(value, text), text
        assert first_holders([value], [text]) == {}, text
    # The same letter apart from it changes nothing.
    assert whole_value_in(value, f"{letter} {value} {letter}")
    assert first_holders([value], [f"{letter} {value} {letter}"]) == {value: 0}


@pytest.mark.parametrize("letter", ["é", "я"])
def test_so_does_one_a_stored_text_writes_by_its_number(letter: str) -> None:
    for name in (f"{letter}{HOST}", f"{HOST}{letter}"):
        text = json.dumps({"host": name}).lower()
        assert "\\u" in text
        assert not whole_value_in(HOST, text)
        assert first_holders([HOST], [text]) == {}


def test_a_control_character_written_by_its_number_still_ends_a_value() -> None:
    text = json.dumps({"host": f"{HOST}\x00\x01"})
    assert whole_value_in(HOST, text)
    assert first_holders([HOST], [text]) == {HOST: 0}


@pytest.mark.parametrize(
    "text",
    [
        f"程序连接{HOST}并下载",
        f"プログラムは{HOST}に接続する",
        f"프로그램이 {HOST}에 연결",
        f"โปรแกรมติดต่อ{HOST}แล้ว",
        # A vowel sign and a tone mark end the word before it, each a mark on its letter.
        f"โปรแกรมติดต่อที่{HOST}แล้ว",
        f"接続先か\u3099{HOST}",
        f"see “{HOST}”—then",
        f"«{HOST}»",
    ],
)
def test_a_script_without_capitals_is_written_against_a_value(text: str) -> None:
    # Such a script puts no space beside a foreign word: its letter says nothing of the end.
    assert whole_value_in(HOST, text)
    assert first_holders([HOST], [text]) == {HOST: 0}
