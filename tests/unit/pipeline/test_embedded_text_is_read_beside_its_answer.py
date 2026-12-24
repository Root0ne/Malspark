"""What an answer is is read from its own text, and what was read from both.

A tool server may embed a text beside its own. The entry keeps the two apart
(``output``, ``embedded_text``): a check that asks what the answer is (a code
listing, a failure, a count of values) reads it as it reads the same answer
with nothing beside it, and a check that searches what was read, or shows it
to a model or a reader, takes both, the answer's own first.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from malspark.agents.answer_blocks import texts_in
from malspark.agents.evidence_recorder import seeded_repeat_guard
from malspark.agents.judge_agent import question_evidence
from malspark.agents.ledger_reads import LedgerReads
from malspark.agents.run_evidence_corpus import RunEvidenceCorpus, beside_key
from malspark.pipeline.exit_branches import _listings
from malspark.pipeline.nodes import _what_the_run_saw
from malspark.pipeline.validation import (
    EntryTexts,
    _answer_failed,
    held_only_in_its_echo,
    ledger_absence_contradictions,
    misstated_entry_contents,
)
from malspark.reporting.composer import _bundle_text, code_compared_values
from malspark.reporting.evidence_bundles import _filter_tool_outputs, value_entries
from malspark.reporting.ledger_projection import tool_sightings
from malspark.reporting.ledger_report import MAX_TEXT_CHARS, build_sections
from malspark.reporting.models import EvidenceIndexRow, MalwareReport
from malspark.reporting.renderers.markdown import _evidence_body
from malspark.reporting.renderers.stix_renderer import _entry_text
from malspark.schemas.evidence import LedgerEntry, build_entry, read_text
from tests.linear_cost import assert_scales

NOTE = "[embedded text, file:///r/notes.txt]\nbeside.example.net"
IMAGE_LINE = "[image content, image/png, 3 bytes; not shown as text]"
CODE = "undefined4 FUN_00401000(void)\n\n{\n  return 1;\n}\n"


def _entry(output: str, embedded: str = "", *, seq: int = 1, **over: Any) -> LedgerEntry:
    fields: dict[str, Any] = {
        "entry_id": f"ev_{seq:04d}",
        "seq": seq,
        "agent": "static",
        "tool": "look",
        "args": {},
        "server": "kit",
        "output": output,
        "documents": embedded,
    }
    return build_entry(**{**fields, **over})


def _corpus(entry: LedgerEntry, lines: str = "") -> RunEvidenceCorpus:
    corpus = RunEvidenceCorpus(1_000_000)
    corpus.remember(entry.id, entry.tool, entry.output)
    beside = "\n".join(part for part in (lines, entry.embedded_text) if part)
    corpus.remember(beside_key(entry.id), entry.tool, beside)
    return corpus


def _echo(entry: LedgerEntry) -> str:
    texts = EntryTexts.from_ledger([entry])
    value = "asked.example.net"
    return held_only_in_its_echo(texts, entry.id, lambda text: value in text, [value])


class TestWhatTheAnswerIs:
    @pytest.mark.parametrize(
        ("output", "over", "reads", "alone"),
        [
            (json.dumps(CODE), {}, lambda e: [text for _f, text in _listings(e)], [CODE]),
            (json.dumps({"code": CODE}), {}, _listings, []),
            ("Error: no such file", {}, _answer_failed, True),
            (
                '{"query": "asked.example.net", "rows": []}',
                {"args": {"query": "asked.example.net"}},
                _echo,
                "echo_free_holds_none",
            ),
        ],
        ids=["a listing as a JSON string", "a code field", "an error line", "an echo"],
    )
    def test_it_is_read_as_with_nothing_beside_it(
        self, output: str, over: dict[str, Any], reads: Any, alone: Any
    ) -> None:
        plain, beside = _entry(output, **over), _entry(output, NOTE, **over)
        # As a tool whose kind is declared files it: the line is not read there.
        for entry in (plain, beside):
            entry.ok = True

        assert reads(plain) == alone == reads(beside)

    def test_every_other_field_is_the_answer_s_own(self) -> None:
        plain, beside = _entry('{"rows": 3}').model_dump(), _entry('{"rows": 3}', NOTE).model_dump()

        assert beside.pop("embedded_text") == NOTE
        assert beside == plain and "embedded_text" not in plain

    def test_a_bound_on_the_entry_holds_both(self) -> None:
        entry = _entry("nine rows", "w" * 100, max_chars=50)

        assert entry.output == "nine rows" and entry.truncated
        assert len(entry.output) + len(entry.embedded_text) == 50


def _said_empty(entry: LedgerEntry, corpus: Any) -> list[str]:
    texts = EntryTexts.from_ledger([entry], corpus)
    said = {"text": f"The look answer [{entry.id}] holds no entries."}
    return [violation.message for violation in misstated_entry_contents(said, texts)]


class TestWhatAnEntryHolds:
    @pytest.mark.parametrize("with_corpus", [True, False], ids=["corpus", "stored"])
    @pytest.mark.parametrize(
        ("output", "embedded", "lines", "held"),
        [
            ('{"registry": [], "total": 0}', "", "", 0),
            ('{"registry": [], "total": 0}', "", IMAGE_LINE, 0),
            ('{"registry": [], "total": 0}', "", "[4,980 more such blocks]", 0),
            ('{"registry": [], "total": 0}', NOTE, "", 1),
            ('{"registry": [], "total": 0}', NOTE, IMAGE_LINE, 1),
            ('{"registry": [], "total": 0}', '[embedded text]\n{"rows": []}', "", 0),
            ('{"registry": ["a"], "total": 0}', f"{NOTE}\n{NOTE}\nmore", IMAGE_LINE, 4),
            (IMAGE_LINE, "", "", 0),
            ("No matches found.", "", "", 0),
            ("No matches found.", NOTE, IMAGE_LINE, 1),
        ],
        ids=[
            "none",
            "image",
            "blocks",
            "text",
            "both",
            "empty text",
            "two texts",
            "only image",
            "one line of prose",
            "prose and text",
        ],
    )
    def test_its_values_are_the_answer_s_and_each_embedded_text_s(
        self, output: str, embedded: str, lines: str, held: int, with_corpus: bool
    ) -> None:
        entry = _entry(output, embedded)
        said = _said_empty(entry, _corpus(entry, lines) if with_corpus else None)

        assert len(said) == (1 if held else 0)
        assert not held or f"holds {held} values" in said[0]

    def test_a_text_ends_before_the_lines_of_the_blocks_behind_it(self) -> None:
        two = f"{NOTE}\n[embedded text]\n{{}}\n{IMAGE_LINE}\n[7 more such blocks]"

        assert texts_in(two) == ["beside.example.net", "{}"]
        assert texts_in(f"{IMAGE_LINE}\nthe server's own words") == [
            f"{IMAGE_LINE}\nthe server's own words"
        ]

    def test_the_lines_that_name_a_block_are_read_in_linear_time(self) -> None:
        assert_scales(lambda n: f"{NOTE}\n{IMAGE_LINE}\n[embedded text" * n, 40_000, texts_in)

    def test_a_repeat_holds_what_its_holder_holds(self) -> None:
        first = _entry('{"rows": []}', NOTE)
        again = _entry("answered before", seq=2, repeated_of=first.id)
        texts = EntryTexts.from_ledger([first, again])

        assert texts.parts[again.id] == texts.parts[first.id] == ('{"rows": []}', NOTE)
        assert texts.answer_of(again.id) == '{"rows": []}'

    def test_a_corpus_that_kept_one_of_the_two_leaves_the_other_to_the_store(self) -> None:
        entry = _entry('{"rows": []}', NOTE)
        for key, text in ((entry.id, entry.output), (beside_key(entry.id), NOTE)):
            corpus = RunEvidenceCorpus(1_000)
            corpus.remember(key, "look", text)
            assert EntryTexts.from_ledger([entry], corpus).parts[entry.id] == (entry.output, NOTE)


class TestWhatASentenceSaysOfTheAnswer:
    """A question about the answer is asked of it alone, whatever stands beside it."""

    @pytest.mark.parametrize("beside", ["", "beside.example.net", "CreateRemoteThread"])
    @pytest.mark.parametrize(
        ("args", "output", "sentence", "contradicted"),
        [
            (
                {},
                {"imports": ["ReadFile"], "strings": ["CreateRemoteThread"]},
                "is not listed in the import table",
                False,
            ),
            (
                {},
                {"imports": ["CreateRemoteThread"], "strings": []},
                "is not listed in the import table",
                True,
            ),
            (
                {"pattern": "CreateRemoteThread"},
                {"pattern": "CreateRemoteThread", "matches": []},
                "is not in the ledger",
                False,
            ),
        ],
        ids=["another part", "the part", "a search that found nothing"],
    )
    def test_it_is_contradicted_as_with_nothing_beside_it(
        self, args: dict[str, Any], output: Any, sentence: str, contradicted: bool, beside: str
    ) -> None:
        if beside == "CreateRemoteThread" and args:
            contradicted = True  # The entry holds the value now, outside its echo.
        entry = _entry(
            json.dumps(output), f"[embedded text]\n{beside}" if beside else "", args=args
        )
        said = {"body": f"`CreateRemoteThread` {sentence} [{entry.id}]."}
        for corpus in (None, _corpus(entry, IMAGE_LINE)):
            texts = EntryTexts.from_ledger([entry], corpus)
            assert bool(ledger_absence_contradictions(said, texts)) is contradicted


class TestWhatWasRead:
    def test_every_search_finds_what_the_embedded_text_holds(self) -> None:
        entry = _entry('{"path": "C:\\\\own"}', NOTE)
        value = "beside.example.net"
        container = SimpleNamespace(get_evidence_corpus=lambda: None)

        assert _what_the_run_saw(container, [entry])[0] == [entry.output, NOTE]
        assert EntryTexts.from_ledger([entry]).holds(entry.id, value)
        assert value in question_evidence([entry])[entry.id].text
        assert LedgerReads([entry]).lookup(entry.id) == f"{entry.output}\n{NOTE}"
        seen, _apart = tool_sightings([entry], [("domain", value)])
        assert list(seen.values()) == [[(entry.id, "look")]]
        for corpus in (None, _corpus(entry)):
            # The answer's own JSON is still read for the strings it states.
            assert value in _entry_text(entry, corpus)
            assert "c:\\own" in _entry_text(entry, corpus).lower().splitlines()

    def test_a_later_identical_call_is_answered_with_both(self) -> None:
        entry = _entry("nine rows", NOTE)

        guard = seeded_repeat_guard([entry])

        assert guard.recorded_answer("look", {}) == (entry.id, f"nine rows\n{NOTE}")


class TestTheSectionWriters:
    def _report(self, *entries: LedgerEntry) -> MalwareReport:
        report = MalwareReport.model_construct(sections=[])
        report.technical_evidence = {"static": [e.to_captured().model_dump() for e in entries]}
        report.evidence_index = [
            EvidenceIndexRow(id=e.id, agent=e.agent, tool=e.tool) for e in entries
        ]
        return report

    def test_a_captured_row_carries_it_only_where_there_is_one(self) -> None:
        captured = _entry("nine rows", NOTE).to_captured()

        assert (captured.output, captured.embedded_text) == ("nine rows", NOTE)
        assert LedgerEntry.from_captured(captured).embedded_text == NOTE
        assert "embedded_text" not in _entry("nine rows").to_captured().model_dump()

    def test_a_value_only_the_embedded_text_holds_names_its_entry(self) -> None:
        report = self._report(_entry("nine rows", NOTE))

        assert value_entries(report, ["beside.example.net"]) == {"beside.example.net": ["ev_0001"]}

    def test_a_writer_is_shown_both_and_the_code_is_read_from_the_answer(self) -> None:
        code = "void f(int x)\n{\n  switch (x) {\n  case 1:\n    a();\n  case 2:\n    b();\n  }\n}"
        beside = code.replace("x)", "y)")
        rows = {"static": [_entry(code, beside, tool="decompile_function").to_captured()]}
        rows = {"static": [row.model_dump() for row in rows["static"]]}

        picked = _filter_tool_outputs(rows, "commands")
        shown = _bundle_text("commands", {"tool_outputs": picked})

        assert code in shown and beside in shown and shown.index(code) < shown.index(beside)
        compared = code_compared_values({"tool_outputs": picked}, None)
        assert [found.subject for found in compared] == ["x"]

    def test_what_stands_beside_a_batch_is_an_item_and_its_functions_are_not(self) -> None:
        captured = _entry(
            json.dumps({"0x401000": CODE, "0x402000": CODE}), NOTE, tool="batch_decompile"
        ).to_captured()
        captured.facts = {"v": 1, "kind": "decompile_batch"}

        (item,) = _filter_tool_outputs({"static": [captured.model_dump()]}, "commands")

        assert read_text(item) == NOTE


def _section(entries: list[LedgerEntry], key: str = "tool_look") -> Any:
    (section,) = [s for s in build_sections(entries) if s.key == key]
    return section


class TestTheReport:
    def test_it_stands_after_a_text_answer_in_one_block(self) -> None:
        section = _section([_entry("nine rows", NOTE)])

        assert section.kind == "text" and section.text == f"nine rows\n\n{NOTE}"

    def test_it_is_a_fenced_block_under_a_table(self) -> None:
        section = _section([_entry('[{"name": "a"}]', f"{NOTE}\n# *heading*")])

        assert section.kind == "table" and section.rows == [["a"]]
        body = "\n".join(_evidence_body(section))
        assert body.endswith(f"```\n{NOTE}\n# *heading*\n```")
        assert body.index("| a |") < body.index("[embedded text")

    def test_a_sentence_of_the_platform_still_stands_above_the_table(self) -> None:
        section = _section([_entry('[{"name": "a"}]', NOTE)])
        section.text = f"Only a page.\n\n{section.text}"

        body = "\n".join(_evidence_body(section))

        assert body.startswith("Only a page.") and body.endswith(f"```\n{NOTE}\n```")

    def test_texts_of_several_calls_share_the_room_and_the_rest_are_named(self) -> None:
        rows = [
            _entry(json.dumps([{"name": str(n)}]), f"[embedded text]\n{n}" + "w" * 1_500, seq=n)
            for n in range(1, 6)
        ]

        section = _section(rows)

        assert len(section.rows) == 5 and section.text.count("[embedded text]") == 2
        assert "carries it under ev_0003, ev_0004, ev_0005." in section.text
        assert len(section.text) < MAX_TEXT_CHARS + 200

    def test_a_long_one_is_cut_and_says_where_it_is_whole(self) -> None:
        section = _section([_entry('{"rows": 3}', "[embedded text]\n" + "w" * 9_000)])

        assert "characters; the evidence endpoint carries it whole under ev_0001" in section.text

    def test_a_text_no_section_prints_brings_nothing_beside_it(self) -> None:
        section = _section([_entry("nine rows"), _entry("ten rows", NOTE, seq=2)])

        assert section.text == "nine rows" and section.evidence_ids == ["ev_0001", "ev_0002"]
