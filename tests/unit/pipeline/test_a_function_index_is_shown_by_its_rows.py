"""A function index is shown to a model by its rows, never whole.

The index of a large program takes most of a megabyte. A question that cites it
shows the rows of the functions the citing claims name, by any form of an
address, by a name or by a text they quote, the program's own code first; where
they name none, the program's own functions. A read of it that names no page
answers what fits its bound and says how to read on. A page is the stored
answer byte for byte, and a check reads the whole of it.

Every value is synthetic.
"""

from __future__ import annotations

import asyncio
import json
import re
from types import SimpleNamespace
from typing import Any

import pytest

from malspark.agents.base_agent import cited_entry_texts
from malspark.agents.judge_agent import question_evidence
from malspark.agents.ledger_reads import LedgerReads, index_reader
from malspark.agents.tool_answer_clearing import INDEX_READ_CHARS, read_evidence_tool
from malspark.pipeline.index_lines import OWN_LINE_CHARS
from malspark.pipeline.index_shown import (
    INDEX_SHOWN_CHARS,
    SHOWN_BY_ROWS_MARK,
    index_read,
    index_shown,
)
from malspark.pipeline.triage_pack import INDEX_TOOL, PIPELINE, render_pack
from malspark.schemas.evidence import LedgerEntry, build_entry, format_entry_id
from malspark.schemas.isr_models import AgentISR, ClaimEvidence
from malspark.schemas.stix_models import Bundle
from malspark.tools.artefact_index import FUNCTION_LISTS_ABSENT, SELF
from malspark.tools.index_answer import kept_within, left_out_of
from tests.linear_cost import assert_ratio

BASE = 0x400000
OWN = 30
INDEX_ID = "ev_0002"
TECHNIQUE = "T1070.004"


def _row(at: int, text: str, **more: Any) -> dict[str, Any]:
    return {
        "function": hex(BASE + at),
        "offset": hex(at),
        "direct": 1,
        "imports": [],
        "resolved": [],
        "decoded_strings": [],
        "plain_strings": [{"text": text, "at": hex(0x900000 + at), "sources": [SELF]}],
        "capa": [],
        "callers": [],
        "callees": [],
        "indirect": {"artefacts": 0, "through": 0},
        **more,
    }


def _data(rows: int, own: int = OWN) -> dict[str, Any]:
    """An index of ``rows`` other functions and ``own`` of the program's own, one text each."""
    library = [_row(0x1000 + 0x10 * i, f"library text {i:05d} " + "x" * 60) for i in range(rows)]
    mine = [_row(0x800000 + 0x10 * i, f"own text {i:03d} " + "y" * 60) for i in range(own)]
    listed = [row["function"] for row in mine]
    return {
        "tool": INDEX_TOOL,
        "image_base": hex(BASE),
        "functions_known": rows + own + 1,
        "function_sources": {"entry point": 1},
        "function_lists": FUNCTION_LISTS_ABSENT,
        "undecoded_functions": 0,
        "unplaced": {},
        "other_callees": {hex(BASE + 0x900): [hex(BASE + 0x1000)]},
        "rows": [*library, *mine],
        "total": rows + own,
        "own_functions": dict.fromkeys(listed, 64),
        "function_names": {at: f"main.runStep{i:03d}" for i, at in enumerate(listed)},
    }


def _entry(data: Any, seq: int = 2) -> LedgerEntry:
    return build_entry(
        entry_id=format_entry_id(seq),
        seq=seq,
        agent=PIPELINE,
        tool=INDEX_TOOL,
        args={},
        server=PIPELINE,
        output=data if isinstance(data, str) else json.dumps(data),
        ok=True,
        error=None,
        stage="triage_pack",
    )


@pytest.fixture(scope="module")
def large() -> LedgerEntry:
    entry = _entry(_data(2_500))
    assert len(entry.output) > 700_000
    return entry


def _claim(text: str, ref: str = f"[{INDEX_ID}]") -> ClaimEvidence:
    return ClaimEvidence(claim=text, evidence_ref=ref, confidence=0.6, technique_id=TECHNIQUE)


def _rows(text: str) -> list[str]:
    return [line.split(" ")[1].rstrip(":") for line in text.split("\n") if line.startswith("- 0x")]


def _at(offset: int) -> str:
    return hex(BASE + offset)


def _shown(entry: LedgerEntry, *said: str, **more: Any) -> str:
    return index_shown(entry, entry.output, list(said), **more)


class TestTheRowsAreThoseTheClaimsName:
    def test_three_functions_named_are_their_three_rows_with_the_own_code_first(
        self, large: LedgerEntry
    ) -> None:
        text = _shown(large, "0x401000 calls FUN_00401010, then 0xc00020 writes a file")
        assert _rows(text) == [_at(0x800020), _at(0x1000), _at(0x1010)]
        assert f"[{INDEX_ID}] {text}".split("\n")[0] == render_pack([large], 0).split("\n")[0]
        assert text.split("\n")[-1] == (
            "functions of this index named by the claims that cite it: 3, shown here: 3; "
            f"functions it lists: 2530; read_evidence with evidence_id {INDEX_ID}, an offset and "
            "a limit gives the stored answer page by page, where this turn offers it."
        )

    @pytest.mark.parametrize(
        "said",
        [
            "the routine 0x401230 does it",
            "the routine FUN_00401230 does it",
            "the routine sub_401230 does it",
            "the routine at offset 0x1230 does it",
            'the routine that refers to "library text 00035" does it',
            "the routine 401230 does it",
            "the routine 00401230 does it",
            "the routine at offset 1230 does it",
        ],
        ids=[
            "address",
            "FUN_",
            "sub_",
            "offset",
            "quoted text",
            "digits",
            "zeros",
            "offset digits",
        ],
    )
    def test_each_form_the_platform_reads_finds_the_function(
        self, large: LedgerEntry, said: str
    ) -> None:
        assert _rows(_shown(large, said)) == [_at(0x1230)]

    @pytest.mark.parametrize("name", ["main.runStep007", "`main.runStep007()`", "runStep007"])
    def test_a_name_finds_it_too(self, large: LedgerEntry, name: str) -> None:
        assert _rows(_shown(large, f"The routine {name}, once started, does it.")) == [
            _at(0x800070)
        ]

    def test_a_number_that_is_no_address_names_nothing(self, large: LedgerEntry) -> None:
        text = _shown(large, "It waits 1230 seconds and writes 401235 bytes in 2026")
        assert "name no function this index knows" in text

    @pytest.mark.parametrize("name", ["operator new", "main.Map[go.shape.int,go.shape.string]"])
    @pytest.mark.parametrize("mark", ["", "`", '"'])
    def test_a_name_of_several_words_finds_it(self, name: str, mark: str) -> None:
        data = _data(2_500)
        data["function_names"][_at(0x800070)] = name
        text = _shown(_entry(data), f"The routine {mark}{name}{mark} takes the memory.")
        assert _rows(text) == [_at(0x800070)]

    @pytest.mark.parametrize("whole", [True, False], ids=["whole", "a part"])
    def test_a_text_quoted_as_the_pack_writes_it_finds_its_function(self, whole: bool) -> None:
        text = 'cmd /c "del %s"\r\nping -n 3 C:\\Temp\\'
        data = _data(2_500)
        data["rows"][7] = _row(0x1070, text)
        entry = _entry(data)
        line = next(x for x in render_pack([entry], 0).split("\n") if x.startswith("- 0x401070:"))
        written = line[line.index('"') : line.rindex('"') + 1]
        assert "\\r\\n" in written and '\\"' in written
        said = written if whole else f'"{written[8:-9]}"'
        assert _rows(_shown(entry, f"It writes {said} to a script.")) == [_at(0x1070)]

    def test_a_named_row_longer_than_the_room_is_shown_within_a_bound(self) -> None:
        data = _data(2_500)
        many = [{"name": f"kernel32.dll!Function{i:05d}", "sources": [SELF]} for i in range(9_000)]
        data["rows"][7]["imports"] = many
        text = _shown(_entry(data), "0x401070 and 0x401080 do it")
        assert _rows(text) == [_at(0x1070), _at(0x1080)]
        assert "cite it: 2, shown here: 2; " in text
        line = next(x for x in text.split("\n") if x.startswith("- 0x401070:"))
        assert '"kernel32.dll!Function00000", "kernel32.dll!Function00001"' in line
        assert re.search(r'" and 8,?\d{3} more; ', line) and len(line) <= OWN_LINE_CHARS
        assert len(text) <= INDEX_SHOWN_CHARS

    def test_the_cost_of_a_text_full_of_marks_is_linear(self, large: LedgerEntry) -> None:
        def shows(count: int) -> Any:
            return lambda: _shown(large, '\\"' * count)

        assert_ratio(shows(8_000), shows(64_000), 8 * 2.5, what="eight times the marks")

    def test_a_row_the_entry_was_kept_without_is_not_called_empty(self) -> None:
        whole = _data(500, own=2_000)
        kept = kept_within(whole, 200_000)
        assert kept is not None
        cut = left_out_of(kept)["rows"]
        entry, held = _entry(kept), {row["function"] for row in kept["rows"]}
        gone = next(at for at in kept["own_functions"] if at not in held)
        said = f"{cut:,} rows left out of the entry for its byte budget"
        question = _shown(entry, f"{gone} does it")
        assert f"\n- named, with no row kept here ({said}): {gone} " in question
        assert f"functions it lists: {len(kept['rows'])}; {said}; " in question
        for text in (_shown(entry, "It does it"), index_read(entry, entry.output, room=60_000)):
            assert text is not None and "\n- own functions with no row kept here (" in text
            assert text.split("\n")[-1].count(said) == 1
        pack = render_pack([entry], 0)
        assert said in pack
        for text in (question, pack):
            assert "no artefact of their own" not in text

    def test_a_named_function_with_no_row_is_named_with_its_calls(self, large: LedgerEntry) -> None:
        text = _shown(large, "0x400900 starts it")
        assert _rows(text) == []
        assert "\n- named, with no artefact of their own: 0x400900 (called by 0, calls 1)\n" in text
        assert "named by the claims that cite it: 1, shown here: 1; " in text

    def test_where_none_is_named_the_own_functions_stand_as_the_pack_orders_them(
        self, large: LedgerEntry
    ) -> None:
        text = _shown(large, "The program deletes its file")
        assert _rows(text) == [_at(0x800000 + 0x10 * i) for i in range(OWN)]
        assert "the claims citing it name no function this index knows; 30 of the " in text
        assert ", first all 30 that are the program's own code; " in text
        pack = render_pack([large], 0).split("\n")
        assert [line for line in text.split("\n") if line.startswith("- 0x")] == pack[1 : OWN + 1]

    def test_with_no_own_function_the_first_rows_stand(self) -> None:
        text = _shown(_entry(_data(2_500, own=0)), "The program deletes its file")
        assert _rows(text)[:2] == [_at(0x1000), _at(0x1010)]
        assert "own code" not in text
        assert INDEX_SHOWN_CHARS * 0.9 < len(text) <= INDEX_SHOWN_CHARS

    def test_the_bound_holds_and_what_it_leaves_out_is_counted(self, large: LedgerEntry) -> None:
        said = " ".join(_at(0x1000 + 0x10 * i) for i in range(1_000))
        text = _shown(large, said)
        assert INDEX_SHOWN_CHARS * 0.9 < len(text) <= INDEX_SHOWN_CHARS
        assert f"cite it: 1000, shown here: {len(_rows(text))}; " in text

    def test_a_line_that_stands_above_is_counted_and_not_repeated(self, large: LedgerEntry) -> None:
        said = "0x401000 and 0x401010 do it"
        lines = _shown(large, said).split("\n")
        above = next(line for line in lines if line.startswith("- 0x401000"))
        text = _shown(large, said, above=f"pack\n{above}\nend")
        assert _rows(text) == [_at(0x1010)]
        assert "cite it: 2, shown here: 1, standing in the pack above: 1; " in text

    def test_the_reader_s_own_index_tool_is_named_where_it_holds_one(
        self, large: LedgerEntry
    ) -> None:
        text = _shown(large, "0x401000 does it", tool="any_index_tool")
        assert " and any_index_tool one function by its address, where this turn offers them." in (
            text
        )

    def test_an_index_with_no_readable_rows_is_cut_at_the_bound_and_says_so(self) -> None:
        text = _shown(_entry("no rows here " * 10_000), "0x401000 does it")
        assert len(text) <= INDEX_SHOWN_CHARS
        assert text.split("\n")[-1].startswith("the first ")
        assert "of the 130,000 characters of this function index are shown here" in text

    def test_the_cost_is_linear_in_the_index(self) -> None:
        def shows(count: int) -> Any:
            entry = _entry(_data(count))
            said = [f'{_at(0x1000 + 0x10 * i)} writes "library text {i:05d}"' for i in range(40)]
            return lambda: _shown(entry, *said)

        assert_ratio(shows(500), shows(4_000), 8 * 2.5, what="an index of eight times the rows")

    def test_the_cost_is_linear_in_the_claims(self, large: LedgerEntry) -> None:
        def shows(count: int) -> Any:
            said = [f"{_at(0x1000 + 0x10 * (i % 2_000))} is called" for i in range(count)]
            return lambda: _shown(large, *said)

        assert_ratio(shows(4_000), shows(32_000), 8 * 2.5, what="eight times the claims")


def _bundle() -> Bundle:
    return Bundle.model_validate({"objects": []})


class _Llm:
    def __init__(self, answer: Any) -> None:
        self.answer, self.sent = json.dumps(answer), ""

    async def ainvoke(self, messages: list[Any]) -> Any:
        self.sent = str(messages[1].content)
        return SimpleNamespace(content=self.answer)


def _question(
    ledger: list[LedgerEntry],
    claim: ClaimEvidence,
    row: str = "",
    *,
    cited: str = INDEX_ID,
    **more: Any,
) -> tuple[Any, str]:
    from malspark.agents.judge_agent import JudgeAgent

    said = {"id": TECHNIQUE, "decision": "keep", "reason": "the code does it"}
    llm = _Llm([{**said, "evidence_id": cited, "row": row}])
    review = asyncio.run(
        JudgeAgent(llm=llm).decide_techniques(  # type: ignore[arg-type]
            _bundle(),
            {"reverser": AgentISR(agent_id="reverser", domain="static", claims=[claim])},
            reports={"reverser": "r"},
            evidence_texts=question_evidence(ledger, SimpleNamespace(text_for=lambda _id: "")),
            ledger=ledger,
            **more,
        )
    )
    return review, llm.sent


class TestTheTechniqueQuestion:
    def test_shows_the_rows_of_the_named_functions_under_a_heading_that_says_so(
        self, large: LedgerEntry
    ) -> None:
        _review, sent = _question(
            [large], _claim("0x401000 deletes the file, then 0x401010 and 0xc00020 end")
        )
        assert _rows(sent) == [_at(0x800020), _at(0x1000), _at(0x1010)]
        assert SHOWN_BY_ROWS_MARK in sent
        assert len(sent) < INDEX_SHOWN_CHARS * 2

    def test_every_other_entry_stands_whole_beside_it(self, large: LedgerEntry) -> None:
        body = "DeleteFileW(lpPath);\n" * 3_000
        code = LedgerEntry(
            id="ev_0003", agent="reverser", tool="decompile_function", output=body.strip()
        )
        claim = _claim("0x401000 deletes the file", f"[{INDEX_ID}] [ev_0003]")
        _review, sent = _question([large, code], claim)
        assert body.strip() in sent and _rows(sent) == [_at(0x1000)]

    def test_a_check_still_reads_the_whole_index(self, large: LedgerEntry) -> None:
        texts = question_evidence([large], SimpleNamespace(text_for=lambda _id: ""))
        assert texts[INDEX_ID].text == large.output
        claim = _claim("0x401000 deletes the file")
        notes = []
        for row in ("library text 02400", "a text no row holds"):
            review, sent = _question([large], claim, row)
            assert row not in sent
            notes.append(review.decisions[0].check_finding)
        held, unheld = ("not found there" in note for note in notes)
        assert (held, unheld) == (False, True)

    def test_an_index_that_fits_the_bound_stands_as_it_is_stored(self) -> None:
        small = _entry(_data(20, own=3))
        assert len(small.output) <= INDEX_SHOWN_CHARS
        _review, sent = _question([small], _claim("0x401000 deletes the file"))
        assert SHOWN_BY_ROWS_MARK not in sent
        assert all(json.dumps(row["callers"]) in sent for row in _data(20, own=3)["rows"])
        assert sent.count("library text") == 20

    def test_a_row_that_stands_in_the_pack_above_may_be_quoted(self, large: LedgerEntry) -> None:
        pack = render_pack([large], 0)
        row = next(line for line in pack.split("\n") if line.startswith("- 0xc00020"))
        again = large.model_copy(
            update={"id": "ev_0009", "seq": 9, "output": "", "repeated_of": INDEX_ID}
        )
        for ledger, cited in (([large], INDEX_ID), ([large, again], "ev_0009")):
            claim = _claim("0xc00020 deletes the file", f"[{cited}]")
            review, sent = _question(ledger, claim, row, cited=cited, facts_block=pack)
            assert "standing in the pack above: 1" in sent
            assert "not found there" not in review.decisions[0].check_finding


class TestTheTurnsAfterTheLoop:
    def _texts(self, large: LedgerEntry, said: list[Any], **more: Any) -> dict[str, str]:
        agent = SimpleNamespace(
            tools=[], pack_ledger_ids=[], _evidence_entries=[large], name="reverser"
        )
        return cited_entry_texts(agent, [INDEX_ID], [], said=said, **more)

    @pytest.mark.parametrize("summary_lines", [True, False], ids=["own turn", "a debate's"])
    def test_a_cited_index_is_shown_by_the_rows_its_claims_name(
        self, large: LedgerEntry, summary_lines: bool
    ) -> None:
        said = [_claim("0x401000, 0x401010 and 0xc00020 do it"), _claim("0x401020", "[ev_0009]")]
        text = self._texts(large, said, summary_lines=summary_lines)[INDEX_ID]
        assert _rows(text) == [_at(0x800020), _at(0x1000), _at(0x1010)]
        assert f"({SHOWN_BY_ROWS_MARK})" in text.split("\n")[0]
        assert len(text) <= INDEX_SHOWN_CHARS + 500

    def test_a_line_of_the_debate_names_them_too(self, large: LedgerEntry) -> None:
        text = self._texts(large, [f"- 0x401010 is no such routine [{INDEX_ID}]"])[INDEX_ID]
        assert _rows(text) == [_at(0x1010)]


class _Sizer:
    """The guardrail as the tool reads it: a bound on an answer's characters."""

    def __init__(self, room: int) -> None:
        self._max_output_chars, self._context_budget = room, None

    def _apply_output_guardrail(self, text: str, _names: Any, room: Any = None) -> str:
        assert len(text) <= self._max_output_chars
        return text


class TestAReadThatNamesNoPage:
    def _read(self, entry: LedgerEntry, sizer: Any = None, tool: str = "", **args: Any) -> str:
        reads = LedgerReads([entry], sizer=sizer)
        held = read_evidence_tool(reads._stored_answer, sizer, by_rows=index_reader(reads, tool))
        return str(held.invoke({"evidence_id": INDEX_ID, **args}))

    def test_answers_the_own_functions_first_and_says_how_to_read_on(
        self, large: LedgerEntry
    ) -> None:
        text = self._read(large, tool="any_index_tool")
        assert INDEX_READ_CHARS * 0.9 < len(text) <= INDEX_READ_CHARS
        rows = _rows(text)
        assert rows[: OWN + 1] == [*(_at(0x800000 + 0x10 * i) for i in range(OWN)), _at(0x1000)]
        assert f"{len(rows)} of the 2530 functions this index lists are shown here" in text
        assert f"read_evidence with evidence_id {INDEX_ID}, offset 0 and a limit" in text
        assert text.endswith("; any_index_tool gives one function by its address.")

    def test_the_tool_of_the_run_s_ledger_answers_so_too(self, large: LedgerEntry) -> None:
        text = str(LedgerReads([large]).tool.invoke({"evidence_id": INDEX_ID}))
        assert len(text) <= INDEX_READ_CHARS and _rows(text)[0] == _at(0x800000)

    def test_a_page_is_the_stored_answer_byte_for_byte(self, large: LedgerEntry) -> None:
        page = self._read(large, offset=1_000, limit=5_000)
        assert large.output[1_000:6_000] in page

    def test_an_index_that_fits_is_given_as_it_is_stored(self) -> None:
        small = _entry(_data(20, own=3))
        assert self._read(small) == small.output

    @pytest.mark.parametrize("room", [6_000, 20_000])
    def test_a_smaller_room_gets_fewer_rows_and_still_says_how_to_read_on(
        self, large: LedgerEntry, room: int
    ) -> None:
        text = self._read(large, _Sizer(room))
        assert len(text) <= room and _rows(text)
        assert "offset 0 and a limit gives the stored answer from its start" in text

    def test_no_other_entry_is_read_by_rows(self) -> None:
        body = "x" * (INDEX_READ_CHARS * 2)
        other = LedgerEntry(id=INDEX_ID, agent=PIPELINE, tool="strings", output=body)
        assert self._read(other) == body
