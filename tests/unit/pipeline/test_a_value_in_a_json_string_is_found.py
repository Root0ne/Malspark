"""A value inside a string of a JSON answer is found as that string reads.

An answer that is JSON writes a line break inside a string as an escape, and one more level of
escapes for each JSON document it carries as a string. A value that stands alone on a line there
touches the letters of the escapes as the answer is stored; read decoded, once for each level the
text really has, it stands whole. Every reader that asks whether an entry holds a value reads it
so: the questions about a citation and a stated value, and what decides on a publication. A value
inside a longer run is held by none of them, a path's backslashes are no line breaks, and an
answer that only repeats its own call holds nothing at any level.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from malspark.pipeline.validation import (
    EntryTexts,
    Haystack,
    echoed_argument_citations,
    stated_value_violations,
    wrong_entry_citations,
)
from malspark.reporting.launch_echo import _read_holds
from malspark.reporting.ledger_projection import tool_sightings
from malspark.reporting.renderers.stix_renderer import second_source_reads
from malspark.reporting.row_entries import SearchedAnswers
from malspark.reporting.stated_host_values import scan_cited
from malspark.schemas.evidence import LedgerEntry
from tests.linear_cost import assert_scales_grown

# Invented values.
NAME = "KeyName"
VALUES = [
    ("mutex", NAME),
    ("path", r"C:\Temp\new\my.dat"),
    ("registry_key", r"HKCU\Software\Acme"),
    ("domain", "gatehost.example"),
]
LEVELS = pytest.mark.parametrize("level", [1, 2, 3])


def _at_level(answer: Any, level: int) -> str:
    """``answer`` as JSON, carried as a string by a further document for each level above one."""
    text = json.dumps(answer, indent=1)
    for number in range(level - 1):
        block = {"type": "text", "text": text}
        text = json.dumps({"content": [block]} if number % 2 else {"result": text})
    return text


def _entry(entry_id: str, output: str, **fields: Any) -> LedgerEntry:
    return LedgerEntry(
        id=entry_id, agent="static", server="static", tool="t", output=output, **fields
    )


def _texts(*outputs: str) -> EntryTexts:
    return EntryTexts.from_ledger(
        [_entry(f"ev_{at:04d}", text) for at, text in enumerate(outputs, start=1)]
    )


def _held(text: str, value: str) -> bool:
    texts = _texts(text)
    assert (texts.holding(value) == ["ev_0001"]) == texts.holds("ev_0001", value)
    return texts.holds("ev_0001", value)


def _scanned(text: str, value: str, kind: str = "mutex") -> bool:
    row = SimpleNamespace(value=value, kind=kind, evidence_refs=["ev_0001"])
    return scan_cited(_texts(text), row).held == ("ev_0001",)


class TestAValueAloneOnALineIsHeld:
    @LEVELS
    @pytest.mark.parametrize(
        "said",
        [
            f"first\n{NAME}\nlast",
            f"first\r\n{NAME}\r\nlast",
            f"first\t{NAME}\tlast",
            f'first "{NAME}" last',
            f"{NAME}\nlast",
            f"first\n{NAME}",
            f"\u00e9 \u2014 first\n{NAME}\nlast",
        ],
    )
    def test_at_each_level_the_text_has(self, said: str, level: int) -> None:
        assert _held(_at_level({"text": said}, level), NAME)

    @LEVELS
    @pytest.mark.parametrize("value", [value for _kind, value in VALUES])
    def test_whatever_the_value_is(self, value: str, level: int) -> None:
        assert _held(_at_level({"rows": [f"first\n{value}\nlast"]}, level), value)

    @LEVELS
    def test_behind_the_dots_of_a_listing(self, level: int) -> None:
        text = _at_level({"stdout": f".\n..\nother.dat\n{NAME}\nlast.dat"}, level)
        assert _held(text, NAME)
        assert _seen(text, NAME)
        assert _published_on(text, NAME)

    @LEVELS
    def test_a_citation_of_the_entry_is_not_asked_about(self, level: int) -> None:
        texts = _texts(
            _at_level({"text": f"first\n{NAME}\nlast"}, level), json.dumps({"name": NAME})
        )
        body = {"body": f'It writes "{NAME}" [ev_0001].'}
        assert wrong_entry_citations(body, texts, prose=("body",)) == []

        row = {"items": [{"key": "name", "value": NAME, "evidence_refs": ["ev_0001"]}]}
        assert stated_value_violations(row, texts) == []

    @LEVELS
    def test_a_key_stated_under_another_name_of_its_hive_is_held(self, level: int) -> None:
        stated = r"HKEY_CURRENT_USER\Software\Acme"
        row = {"items": [{"key": "key", "value": stated, "evidence_refs": ["ev_0001"]}]}

        texts = _texts(_at_level({"text": "first\nHKCU\\Software\\Acme\nlast"}, level))
        assert stated_value_violations(row, texts) == []
        texts = _texts(_at_level({"text": "first\nHKLM\\Software\\Acme\nlast"}, level))
        assert len(stated_value_violations(row, texts)) == 1

    @LEVELS
    @pytest.mark.parametrize("beside", ["\n", "\0", "\f", "\b", "é"])
    def test_the_evidence_of_the_run_holds_a_digest(self, beside: str, level: int) -> None:
        digest = "ab12" * 16
        text = _at_level({"text": f"first{beside}{digest}{beside}last"}, level).lower()
        assert Haystack([text]).holds_token(digest)
        for longer in (f"a{digest}", f"{digest}0"):
            text = _at_level({"text": f"first{beside}{longer}{beside}last"}, level).lower()
            assert not Haystack([text]).holds_token(digest)

    @LEVELS
    def test_the_evidence_of_the_run_holds_it(self, level: int) -> None:
        text = _at_level({"text": f"first\n{NAME}\nlast"}, level)
        assert Haystack([text.lower()]).holds_value(NAME.lower())
        assert not Haystack([text.lower()]).holds_value(f"n{NAME}".lower())
        # No more than its own spelling: what else a library is called is not asked here.
        listed = _at_level({"text": "first\nacme.dll\nlast"}, level)
        assert not Haystack([listed]).holds_value("acme")
        assert _read_holds([(text, text.lower())], {}, NAME)

    @LEVELS
    def test_the_entry_is_offered_as_one_that_holds_it_whole(self, level: int) -> None:
        texts = _texts(
            json.dumps({"note": "none of it"}), _at_level({"text": f"first\n{NAME}\nlast"}, level)
        )
        body = {"body": f'It writes "{NAME}" [ev_0001].'}
        (asked,) = wrong_entry_citations(body, texts, prose=("body",))
        assert "found whole in ev_0002 (t)" in asked.message
        assert "longer run" not in asked.message


def _seen(text: str, value: str) -> bool:
    seen, *_ = tool_sightings([_entry("ev_0001", text)], [("mutex", value)])
    return any(seen.values())


def _published_on(text: str, value: str) -> bool:
    """Whether the entry counts as a second source of ``value``."""
    report = SimpleNamespace(
        judge_indicators=[SimpleNamespace(value=value, kind="mutex", type="mutex")],
        evidence_index=[],
        sections=[],
        static=None,
        network=None,
        dynamic=None,
    )
    return any(read.holds for read in second_source_reads(report, [_entry("ev_0001", text)]))


class TestAPublicationReadsItSo:
    @LEVELS
    @pytest.mark.parametrize(("kind", "value"), VALUES)
    def test_each_reader_finds_the_value(self, kind: str, value: str, level: int) -> None:
        text = _at_level({"text": f"first\n{value}\nlast"}, level)
        ledger = [_entry("ev_0001", text), _entry("ev_0002", json.dumps({"note": "none of it"}))]

        assert _scanned(text, value, "file_path" if kind == "path" else kind)
        report = SimpleNamespace(
            judge_indicators=[SimpleNamespace(value=value, kind=kind, type=kind)],
            evidence_index=[],
            sections=[],
            static=None,
            network=None,
            dynamic=None,
        )
        assert [read.holds for read in second_source_reads(report, ledger)] == [[value.lower()]]
        seen, *_ = tool_sightings(ledger, [(kind, value)])
        assert list(seen.values()) == [[("ev_0001", "t")]]
        assert SearchedAnswers.of(ledger).holding(kind, value) == ["ev_0001"]


class TestNothingElseIsHeld:
    @LEVELS
    @pytest.mark.parametrize(
        "said",
        [
            f"first\nx{NAME}\nlast",
            f"first\n{NAME}2\nlast",
            f"first\n{NAME}_a\nlast",
            f"first\n\u00e9{NAME}\nlast",
            f"first\n{NAME}\u202elast",
        ],
    )
    def test_a_value_inside_a_longer_run(self, said: str, level: int) -> None:
        text = _at_level({"text": said}, level)
        assert not _held(text, NAME)
        assert not _scanned(text, NAME)
        assert not _seen(text, NAME)
        if level > 1:
            assert not _published_on(text, NAME)

    @LEVELS
    def test_what_stands_beside_such_a_run_is_still_read(self, level: int) -> None:
        text = _at_level({"text": f"first\n\u00e9x {NAME}\nC:\\new\\a.dat other.dat\nlast"}, level)
        for value in (NAME, "other.dat"):
            assert _held(text, value)
            assert _seen(text, value)
            assert _published_on(text, value)
        assert not _seen(text, "ew")

    @LEVELS
    @pytest.mark.parametrize("value", [f"n{NAME}", "nlast"])
    def test_the_letter_of_an_escape_is_no_part_of_a_value(self, value: str, level: int) -> None:
        text = _at_level({"text": f"first\n{NAME}\nlast"}, level)
        assert not _held(text, value)
        assert not _scanned(text, value)

    @pytest.mark.parametrize(
        "text",
        [
            r"It is started from C:\new\table here.",
            r'{"path": "C:\new\table"}',
            json.dumps({"result": r'{"path": "C:\new\table"}'}),
            json.dumps({"path": r"C:\new\table"}),
            _at_level({"path": r"C:\new\table"}, 3),
            json.dumps({"note": "x\ny", "text": r"It is started from C:\new\table here."}),
        ],
    )
    def test_a_path_keeps_its_backslashes(self, text: str) -> None:
        assert _held(text, r"C:\new\table")
        assert not _held(text, "ew")
        assert not _held(text, "able")

    def test_a_text_cut_short_is_read_as_stored(self) -> None:
        assert not _held('{"text": "first\\nKeyName\\nlast", "more": "', NAME)

    @LEVELS
    def test_a_key_is_no_value_of_its_own(self, level: int) -> None:
        assert not _scanned(_at_level({NAME: "first\nlast"}, level), NAME)

    @LEVELS
    def test_a_question_an_answer_repeats_is_no_find(self, level: int) -> None:
        said = {"pattern": NAME, "matches": [], "note": "none\nfound"}
        entry = _entry("ev_0001", _at_level(said, level), args={"pattern": NAME})
        row = SimpleNamespace(value=NAME, kind="mutex", evidence_refs=["ev_0001"])

        assert scan_cited(EntryTexts.from_ledger([entry]), row).held == ()
        assert SearchedAnswers.of([entry]).holding("mutex", NAME) == []

    @LEVELS
    def test_a_row_written_as_json_is_a_row_whatever_it_repeats(self, level: int) -> None:
        row = SimpleNamespace(value=NAME, kind="mutex", evidence_refs=["ev_0001"])
        for rows in (
            [json.dumps({"name": NAME, "pid": 4})],
            [{"line": json.dumps({"name": NAME})}],
        ):
            entry = _entry("ev_0001", _at_level({"rows": rows}, level), args={"name": NAME})
            assert scan_cited(EntryTexts.from_ledger([entry]), row).held == ("ev_0001",)

        longer = f"open x {NAME} y"
        said = _at_level({"rows": [json.dumps({"pattern": longer})]}, level)
        texts = EntryTexts.from_ledger([_entry("ev_0001", said, args={"pattern": longer})])
        body = {"body": f'It writes "{NAME}" [ev_0001].'}
        assert echoed_argument_citations(body, texts, prose=("body",)) == []

    @LEVELS
    def test_a_value_a_call_was_given_in_a_text_is_no_find(self, level: int) -> None:
        text = _at_level({"text": f"first\n{NAME}\nlast"}, level)
        entry = _entry("ev_0001", text, args={"script": text})

        assert SearchedAnswers.of([entry]).holding("mutex", NAME) == []
        seen, *_ = tool_sightings([entry], [("mutex", NAME)])
        assert list(seen.values()) == [[]]

    @LEVELS
    def test_a_sentence_that_denies_the_value_is_not_asked_about(self, level: int) -> None:
        texts = _texts(
            json.dumps({"note": "none of it"}), _at_level({"text": f"first\n{NAME}\nlast"}, level)
        )
        body = {"body": f'No row names "{NAME}" [ev_0001].'}
        assert wrong_entry_citations(body, texts, prose=("body",)) == []


class TestTheReadingIsBounded:
    @pytest.mark.parametrize(
        "text",
        ["[" * 200_000, '{"a": ' * 100_000, json.dumps({"r": "[" * 100_000}), '"\\ud800"'],
        ids=["lists", "objects", "lists in a string", "half a surrogate pair"],
    )
    def test_a_hostile_text_raises_nothing(self, text: str) -> None:
        assert not _held(text, NAME)
        assert not _scanned(text, NAME)

    @pytest.mark.parametrize("depth", [900, 5_000, 200_000])
    def test_nor_does_one_nested_past_reading_in_a_string(self, depth: int) -> None:
        said = {"pattern": NAME, "text": f"first\n{NAME}\nlast", "r": "[" * depth + "]" * depth}
        entry = _entry("ev_0001", json.dumps(said), args={"pattern": NAME})
        texts = EntryTexts.from_ledger([entry])
        body = {"body": f'It writes "{NAME}" [ev_0001].'}

        assert texts.holds("ev_0001", NAME)
        assert echoed_argument_citations(body, texts, prose=("body",)) == []
        row = SimpleNamespace(value=NAME, kind="mutex", evidence_refs=["ev_0001"])
        assert scan_cited(texts, row).held == ("ev_0001",)

    @pytest.mark.parametrize("line", [f"first {NAME}x\n", "C:\\new\\", "\\\\\\n", "%a", "\\n\n"])
    def test_a_long_text_is_read_in_linear_time(self, line: str) -> None:
        assert_scales_grown(
            lambda size: _at_level({"rows": [line * size, [line] * size]}, 2),
            200,
            lambda text: _texts(text).holding(NAME),
        )
