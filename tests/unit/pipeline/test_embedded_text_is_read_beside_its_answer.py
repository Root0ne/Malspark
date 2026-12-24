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

from malspark.agents.answer_blocks import read_apart, texts_in
from malspark.agents.evidence_recorder import seeded_repeat_guard
from malspark.agents.judge_agent import question_evidence
from malspark.agents.ledger_reads import LedgerReads
from malspark.agents.run_evidence_corpus import RunEvidenceCorpus, beside_key
from malspark.pipeline.exit_branches import _listings
from malspark.pipeline.nodes import _what_the_run_saw
from malspark.pipeline.validation import (
    EntryTexts,
    _answer_failed,
    cited_id_violations,
    echoed_argument_citations,
    held_only_in_its_echo,
    ledger_absence_contradictions,
    misstated_entry_contents,
)
from malspark.reporting.composer import _bundle_text, code_compared_values
from malspark.reporting.evidence_bundles import _filter_tool_outputs, value_entries
from malspark.reporting.launch_echo import launch_echoed
from malspark.reporting.ledger_projection import tool_sightings
from malspark.reporting.ledger_report import MAX_TEXT_CHARS, build_sections
from malspark.reporting.models import EvidenceIndexRow, MalwareReport
from malspark.reporting.renderers.markdown import _evidence_body
from malspark.reporting.renderers.stix_renderer import _entry_text
from malspark.reporting.stated_host_values import _command_lines_of
from malspark.schemas.evidence import LedgerEntry, build_entry, read_text
from tests.linear_cost import assert_scales

NOTE = "[embedded text, file:///r/notes.txt]\nbeside.example.net"
APART = ("beside.example.net", "[embedded text, file:///r/notes.txt]")
IMAGE_LINE = "[image content, image/png, 3 bytes; not shown as text]"
LINK_LINE = "[resource_link content, text/csv, size not stated, at a:b; not shown as text]"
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


def _echo(entry: LedgerEntry, corpus: Any = None) -> str:
    texts = EntryTexts.from_ledger([entry], corpus)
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

    def test_a_text_stands_apart_from_the_lines_of_the_blocks_around_it(self) -> None:
        texts = f"{NOTE}\n[embedded text]\n{{\n\n}}"
        lines = f"{IMAGE_LINE}\n[7 more such blocks]"
        names = "[embedded text, file:///r/notes.txt]\n[embedded text]"

        # The model reads the lines first; the job's store keeps them last.
        for beside in (f"{lines}\n{texts}", f"{texts}\n{lines}"):
            assert texts_in(beside) == ["beside.example.net", "{\n\n}"]
            assert read_apart(beside) == ("beside.example.net", "{\n\n}", f"{lines}\n{names}")
        assert (read_apart(lines), read_apart("")) == ((lines,), ())
        assert texts_in(f"{IMAGE_LINE}\nthe server's own words") == [
            f"{IMAGE_LINE}\nthe server's own words"
        ]

    def test_the_lines_that_name_a_block_are_read_in_linear_time(self) -> None:
        assert_scales(lambda n: f"{NOTE}\n{IMAGE_LINE}\n[embedded text" * n, 40_000, texts_in)
        assert_scales(lambda n: f"{IMAGE_LINE}\n" * n + f"{NOTE}\n" * n, 40_000, read_apart)

    def test_a_repeat_holds_what_its_holder_holds(self) -> None:
        first = _entry('{"rows": []}', NOTE)
        again = _entry("answered before", seq=2, repeated_of=first.id)
        texts = EntryTexts.from_ledger([first, again])

        assert texts.parts[again.id] == texts.parts[first.id] == ('{"rows": []}', *APART)
        assert texts.answer_of(again.id) == '{"rows": []}'

    def test_a_corpus_that_kept_one_of_the_two_leaves_the_other_to_the_store(self) -> None:
        entry = _entry('{"rows": []}', NOTE)
        for key, text in ((entry.id, entry.output), (beside_key(entry.id), NOTE)):
            corpus = RunEvidenceCorpus(1_000)
            corpus.remember(key, "look", text)
            read = EntryTexts.from_ledger([entry], corpus)
            assert read.parts[entry.id] == (entry.output, *APART)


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


class TestEachTextIsReadByItself:
    """A text embedded beside an answer is read as an answer of the same text is."""

    ASKED = "asked.example.net"

    @pytest.mark.parametrize("lines", ["", IMAGE_LINE], ids=["alone", "beside an image"])
    @pytest.mark.parametrize(
        ("rows", "reads"),
        [([], "echo_free_holds_none"), ([{"name": ASKED}], "")],
        ids=["it found nothing", "it found it"],
    )
    def test_an_echo_of_the_call_is_told_from_a_match(
        self, rows: list[Any], reads: str, lines: str
    ) -> None:
        args = {"query": self.ASKED}
        document = json.dumps({**args, "rows": rows})
        beside = _entry("One document.", f"[embedded text]\n{document}", args=args)

        assert _echo(_entry(document, args=args)) == reads
        assert _echo(beside) == _echo(beside, _corpus(beside, lines)) == reads

    def test_a_process_row_s_command_line_is_read(self) -> None:
        row = {"pid": 4, "ppid": 1, "command_line": "a.exe -k b.dat"}
        document = json.dumps({"processes": [row]})
        beside = _entry("One document.", f"[embedded text, application/json]\n{document}")

        for entry in (_entry(document), beside):
            texts = EntryTexts.from_ledger([entry])
            assert _command_lines_of(texts, entry.id) == [("a.exe", "-k", "b.dat")]

    def test_a_launch_text_it_repeats_is_the_request_s_word(self) -> None:
        launch = {"launched_with": "-host asked.example.net"}
        document = f"[embedded text]\n{json.dumps(launch)}"

        def _said(output: str, embedded: str = "") -> list[str]:
            entry = _entry(output, embedded, agent="pipeline", tool="sandbox_signatures")
            entry.source, entry.structured = "pack", {**launch, "detonation": "d2"}
            return launch_echoed(entry, [self.ASKED], lambda value, text: value in text)

        assert _said(json.dumps(launch)) == _said("{}", document) == [self.ASKED]
        assert _said("{}", f"{document}\n[embedded text]\n{self.ASKED}") == []


class TestAValueOnlyTheCallHolds:
    """A sentence that takes a value of the call's own arguments for the answer's is asked about."""

    ARGS = {"query": "find secret phrase now"}

    def _asked(self, embedded: str = "", lines: str = "") -> list[bool]:
        output = json.dumps({**self.ARGS, "rows": ["other"]})
        entry = _entry(output, embedded, args=self.ARGS, tool="search_strings")
        said = {"body": f'The file holds "secret phrase" [{entry.id}].'}
        corpora = [_corpus(entry, lines), *([] if lines else [None])]
        found = [
            echoed_argument_citations(said, EntryTexts.from_ledger([entry], corpus))
            for corpus in corpora
        ]
        assert all("is not in the answer of ev_0001" in v.message for one in found for v in one)
        return [bool(one) for one in found]

    @pytest.mark.parametrize(
        ("embedded", "lines"),
        [
            ("", ""),
            ("", IMAGE_LINE),
            ("", LINK_LINE),
            ("[embedded text]\nplain notes", ""),
            ("[embedded text]\nplain notes", IMAGE_LINE),
            (f"[embedded text]\n{json.dumps({**ARGS, 'rows': []})}", IMAGE_LINE),
        ],
        ids=["alone", "image", "link", "text", "text and image", "a document that repeats it"],
    )
    def test_nothing_that_stands_beside_the_answer_keeps_the_question_back(
        self, embedded: str, lines: str
    ) -> None:
        assert all(self._asked(embedded, lines))

    @pytest.mark.parametrize(
        "beside",
        ["the secret phrase stands here", "a secret phrases list", '{"rows": ["secret phrase"]}'],
        ids=["whole", "inside a longer text", "in a document's row"],
    )
    def test_it_is_not_asked_where_an_embedded_text_holds_the_value(self, beside: str) -> None:
        assert not any(self._asked(f"[embedded text]\n{beside}"))


class TestTheCodeAnEntryHolds:
    IDS = (3, 17, 21, 40, 55)

    def _switch(self, *ids: int, over: str = "x") -> str:
        cases = "".join(f"  case {n}:\n    f{n}();\n    break;\n" for n in ids)
        return f"void run(int {over})\n{{\n  switch ({over}) {{\n{cases}  }}\n}}\n"

    def _asked(self, cited: LedgerEntry, ids: tuple[int, ...] = IDS) -> list[str]:
        rows = [{"id": str(n), "name": f"c{n}", "evidence_refs": [cited.id]} for n in ids]
        other = _entry(self._switch(*self.IDS), seq=2, tool="decompile_function")
        texts = EntryTexts.from_ledger([cited, other])
        return [violation.message for violation in cited_id_violations({"commands": rows}, texts)]

    @pytest.mark.parametrize("beside", ["", "plain notes", "if (x == 5) { y(); }"])
    def test_an_own_listing_in_a_form_not_read_keeps_the_question_back(self, beside: str) -> None:
        listing = _entry(
            "a listing in a form of its own",
            f"[embedded text]\n{beside}" if beside else "",
            tool="decompile_function",
        )
        assert self._asked(listing) == []

    def test_a_number_only_the_embedded_code_compares_is_held(self) -> None:
        for ids, asked in ((self.IDS, False), ((3, 17, 21), True)):
            document = f"[embedded text, text/x-c]\n{self._switch(*ids)}"
            cited = _entry('{"written": true}', document, tool="write_listing")
            assert bool(self._asked(cited)) is asked
        assert self._asked(_entry('{"written": true}', "[embedded text]\nnotes", tool="write"))

    def test_two_texts_are_two_expressions(self) -> None:
        code = self._switch(*self.IDS)
        cited = _entry(code, f"[embedded text]\n{self._switch(*self.IDS, 60)}")
        texts = EntryTexts.from_ledger([cited])

        assert texts.compares(cited.id) == (frozenset(self.IDS), frozenset((*self.IDS, 60)))
        # Which of the two the code chooses by is not told, so neither is named.
        assert texts.choosing(self.IDS) == {}

    def test_an_address_beside_an_answer_about_another_is_not_the_answer_s(self) -> None:
        def _asked(output: Any, embedded: str = "") -> bool:
            entry = _entry(json.dumps(output), embedded, args={"address": "0x401000"})
            said = {"body": "0x401000 is not in the ledger."}
            return bool(ledger_absence_contradictions(said, EntryTexts.from_ledger([entry])))

        none = {"address": "0x401000", "callers": []}
        assert not _asked(none)
        assert not _asked(none, "[embedded text]\nmap of 0x402000")
        assert _asked({"address": "0x401000", "callers": ["0x402000"]})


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

    @pytest.mark.parametrize("lines", ["", IMAGE_LINE], ids=["alone", "beside an image"])
    def test_an_embedded_document_is_read_for_the_strings_it_states(self, lines: str) -> None:
        path = "C:\\ProgramData\\V\u00e9ndor\\cache.bin"
        entry = _entry("one record", f"[embedded text]\n{json.dumps({'path': path})}")

        for corpus in (None, _corpus(entry, lines)):
            assert path.lower() in _entry_text(entry, corpus).lower().splitlines()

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
