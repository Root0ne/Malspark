"""A claim says which of its cited entries it gives for an absence, and that is what is read.

The ids after ``NOT IN:`` on the evidence line are cited to say that something
is not in them. The technique's sources, its corroboration and the judge's
summary read the statement first; the words of a claim are read only where it
states nothing. Every id, name and sentence here is made up for the test.
"""

from __future__ import annotations

import json
import logging
from types import SimpleNamespace

import pytest

from malspark.agents.base_agent import (
    _FURTHER_TURN_FORMAT,
    _FURTHER_TURN_FORMAT_WITHOUT_TECHNIQUES,
    _REVISION_ISR_FORMAT,
    _REVISION_ISR_FORMAT_WITHOUT_TECHNIQUES,
    BaseAnalyst,
    evidence_ref_text,
    parse_structured_claims,
)
from malspark.agents.findings_block import parse_findings_block
from malspark.agents.prompt_fragments import (
    CLAIM_FORMAT_FRAGMENT,
    CLAIM_FORMAT_WITHOUT_TECHNIQUE_FRAGMENT,
    EVIDENCE_LINE_RULE,
)
from malspark.analysis.chunk_merger import merge_chunk_isrs
from malspark.analysis.stated_absence import absences_of, stated_absences
from malspark.pipeline.claim_drops import changed_anywhere, unchanged_in_substance
from malspark.pipeline.evidence_summary import summarise
from malspark.pipeline.nodes import answer_with_retry_additions
from malspark.pipeline.validation import (
    ABSENCE_NOT_STATED_CODE,
    RetryDrops,
    absence_not_stated_violations,
    asked_in_this_mode,
    corroboration,
    parse_violations,
    retry_drop_question,
    technique_absence_sources,
    technique_sources,
)
from malspark.reporting.ledger_report import _evidence_cited
from malspark.schemas.evidence import LedgerEntry
from malspark.schemas.isr_models import AgentISR, ClaimEvidence, Finding
from tests.linear_cost import assert_scales

TID = "T1547.001"
LEDGER = [
    LedgerEntry(
        id="ev_0002",
        tool="strings",
        args={},
        output='{"strings": ["CurrentVersion\\\\Run"]}',
        structured={"strings": ["CurrentVersion\\Run"]},
    ),
    LedgerEntry(
        id="ev_0003",
        tool="sandbox_processes",
        args={},
        output=json.dumps({"processes": [{"pid": 84, "name": "a.exe"}]}),
        structured={"processes": [{"pid": 84, "name": "a.exe"}]},
    ),
]


def _isr(claim: str, ref: str, agent: str = "static") -> AgentISR:
    return AgentISR(
        agent_id=agent,
        domain=agent,
        claims=[ClaimEvidence(claim=claim, evidence_ref=ref, confidence=0.6, technique_id=TID)],
        revision_round=0,
    )


@pytest.mark.parametrize(
    "line",
    [
        "string at 0x4010 [ev_0002]; NOT IN: [ev_0007], [ev_0008]",
        "string at 0x4010 [ev_0002]; not in: [ev_0007] and the capture [ev_0008]",
        "string at 0x4010 [ev_0002]\n**NOT IN:** the listing [ev_0007], nor [ev_0008]",
        "string at 0x4010 [ev_0002] **Not In**: ev_0007 ev_0008",
        "string at 0x4010 [ev_0002]. `NOT IN:` [EV_0007] (imports), [ev_0008] (exports)",
        "string at 0x4010 [ev_0002] NOT IN : [ev_0007, ev_0008]",
    ],
)
def test_the_ids_after_the_label_are_cited_for_an_absence(line: str) -> None:
    assert stated_absences(line) == {"ev_0007", "ev_0008"}


def test_an_id_on_both_sides_is_support() -> None:
    assert stated_absences("[ev_0002], [ev_0007]; NOT IN: [ev_0007], [ev_0008]") == {"ev_0008"}


def test_a_sandbox_item_is_named_as_an_entry_is() -> None:
    assert stated_absences("[ev_0002]; NOT IN: net:4, [proc:84]") == {"net:4", "proc:84"}


def test_a_line_may_say_that_none_of_its_ids_is_cited_for_an_absence() -> None:
    assert stated_absences("[ev_0002]; NOT IN: NONE") == frozenset()


@pytest.mark.parametrize(
    ("line", "absent"),
    [
        ("NOT IN: [ev_0007]; string at 0x4010 [ev_0002]", {"ev_0007"}),
        ("NOT IN: [ev_0007]. The string stands at 0x4010 [ev_0002]", {"ev_0007"}),
        ("[ev_0001]; NOT IN: [ev_0007]; IN: [ev_0002]", {"ev_0007"}),
        ("[ev_0001]\nNOT IN: [ev_0007]\nstring at 0x4010 [ev_0002]", {"ev_0007"}),
        # A list of ids alone goes on, whatever parts it.
        ("[ev_0002]; NOT IN: [ev_0007]; [ev_0008]", {"ev_0007", "ev_0008"}),
        ("NOT IN: [ev_0007]; string [ev_0002]; NOT IN: [ev_0008]", {"ev_0007", "ev_0008"}),
        ("a string seen NOT IN: [ev_0007]", {"ev_0007"}),
    ],
)
def test_a_label_governs_its_own_part_of_the_line(line: str, absent: set[str]) -> None:
    assert stated_absences(line) == absent


def test_none_is_said_by_the_word_alone() -> None:
    assert stated_absences("NOT IN: NONE. String at 0x4010 [ev_0002]") == frozenset()
    assert stated_absences("NOT IN: none; string at 0x4010 [ev_0002]") == frozenset()
    assert stated_absences("[ev_0002]; NOT IN: none of the writes [ev_0007]") == {"ev_0007"}


def test_capitals_in_a_sentence_are_no_label() -> None:
    assert stated_absences("the name is NOT IN: [ev_0007], it is in [ev_0002]") is None
    assert stated_absences("the name NOT IN: the table, seen in [ev_0002]") is None


@pytest.mark.parametrize(
    "line",
    [
        "string at 0x4010 [ev_0002]",
        "the name is not in: [ev_0007], it is in [ev_0002]",
        'string "NOT IN: a" [ev_0002]',
        "NOT IN: the import table",
        "WHERE id NOT IN (1, 2) [ev_0002]",
        "",
    ],
)
def test_a_line_without_the_label_states_nothing(line: str) -> None:
    assert stated_absences(line) is None


def test_the_label_is_found_in_linear_time() -> None:
    units = (
        *("NOT IN ", "NOT IN: ", "not in: ", '"', "'a", "* _`", "\t", "NOT \t"),
        *("; NOT IN: [ev_0001]", "; [ev_0001]", " is NOT IN: [ev_0001]", "NOT IN: none. "),
    )
    assert_scales(
        lambda n: ["NOT IN: a" + unit * (n // len(unit)) for unit in units],
        50_000,
        lambda lines: [stated_absences(line) for line in lines],
    )


def test_every_claim_format_says_how() -> None:
    for text in (
        CLAIM_FORMAT_FRAGMENT,
        CLAIM_FORMAT_WITHOUT_TECHNIQUE_FRAGMENT,
        _REVISION_ISR_FORMAT,
        _REVISION_ISR_FORMAT_WITHOUT_TECHNIQUES,
        _FURTHER_TURN_FORMAT,
        _FURTHER_TURN_FORMAT_WITHOUT_TECHNIQUES,
    ):
        assert text.count(EVIDENCE_LINE_RULE) == 1
    unread = AgentISR(agent_id="a", domain="a", claims=[], revision_round=0)
    unread.note_parse(unparsed_answer="prose")
    for techniques in (True, False):
        (asked,) = parse_violations(unread, techniques=techniques)
        assert EVIDENCE_LINE_RULE in asked.message
    # The example it shows reads as the rule says.
    assert stated_absences(EVIDENCE_LINE_RULE.partition("for example: ")[2]) == {"ev_0007"}


def test_the_label_is_read_from_a_claim_as_written() -> None:
    block = (
        "CLAIM: A Run key string stands in the file.\n{lines}CONFIDENCE: 0.6\nTECHNIQUE: {tid}\n"
    )
    for lines in (
        "EVIDENCE: [ev_0002]; NOT IN: [ev_0003]\n",
        "EVIDENCE: [ev_0002]\nNOT IN: [ev_0003]\n",
        # No EVIDENCE line: the ids and the label the sentence carries are the line.
        "It is a string [ev_0002].\nNOT IN: [ev_0003]\n",
    ):
        (claim,) = parse_structured_claims(block.format(lines=lines, tid=TID))
        assert absences_of(claim) == {"ev_0003"}
        assert "ev_0002" in claim.evidence_ref


def test_a_cut_line_keeps_what_it_states(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("malspark.agents.base_agent.evidence_ref_width", lambda: 40)
    line = f"{'x' * 60} [ev_0002]; NOT IN: [ev_0007]"
    assert stated_absences(evidence_ref_text(line)) == {"ev_0007"}
    assert "ev_0002" in evidence_ref_text(line)
    # A cut after the label leaves its own ids after it.
    line = f"[ev_0002]; NOT IN: {'x' * 60} [ev_0007]"
    assert stated_absences(evidence_ref_text(line)) == {"ev_0007"}
    # What stands after the ids it states for an absence is still support.
    line = f"NOT IN: [ev_0007]; string {'x' * 60} [ev_0002]"
    assert stated_absences(evidence_ref_text(line)) == {"ev_0007"}
    assert "[ev_0002]" in evidence_ref_text(line)
    # So does the statement that none is.
    line = f"string {'x' * 60} [ev_0002]; NOT IN: NONE"
    assert stated_absences(evidence_ref_text(line)) == frozenset()
    # A line that states nothing is cut and completed as it always was.
    line = f"{'x' * 60} [ev_0002]"
    assert evidence_ref_text(line) == f"{'x' * 40}… [ev_0002]"


def test_a_stated_absence_is_no_support_whatever_the_words_say() -> None:
    isrs = {"static": _isr("A Run key string stands in the file.", "[ev_0002]; NOT IN: [ev_0003]")}
    assert technique_absence_sources(isrs, LEDGER) == {TID: ["ev_0003"]}
    held = technique_sources(isrs, LEDGER)[TID]
    assert held["ev_0003"] == ("unplaced", ())
    row = corroboration(isrs, LEDGER)[TID]
    assert row["absence_sources"] == ["ev_0003"]
    assert row["support"] == "unobserved"
    assert "ev_0003" in summarise(isrs, LEDGER, {TID: row}).partition("absence")[2]


def test_a_listing_that_holds_rows_can_be_cited_for_an_absence() -> None:
    isrs = {"static": _isr("The key name stands in no string.", "NOT IN: [ev_0002]")}
    assert technique_absence_sources(isrs, LEDGER) == {TID: ["ev_0002"]}
    assert technique_sources(isrs, LEDGER)[TID]["ev_0002"] == ("unplaced", ())


def test_a_claim_that_states_its_absences_is_not_read_by_its_words() -> None:
    said = "The sandbox recorded no second write; process 84 wrote the Run key."
    for ref in ("[ev_0003]; NOT IN: NONE", "[ev_0003]; NOT IN: [ev_0002]"):
        isrs = {"static": _isr(said, ref)}
        assert technique_sources(isrs, LEDGER)[TID]["ev_0003"][0] == "run"
        assert "ev_0003" not in technique_absence_sources(isrs, LEDGER).get(TID, [])


def test_a_source_another_claim_cites_for_the_behaviour_stays_evidence() -> None:
    isrs = {
        "static": _isr("A Run key string stands in the file.", "[ev_0002]; NOT IN: [ev_0003]"),
        "dynamic": _isr("Process 84 wrote the Run key.", "[ev_0003]", "dynamic"),
    }
    assert technique_absence_sources(isrs, LEDGER) == {}
    assert technique_sources(isrs, LEDGER)[TID]["ev_0003"][0] == "run"


class TestAFindingStatesItToo:
    @staticmethod
    def _read(extra: str) -> Finding:
        answer = (
            '```malspark-findings\n{"findings": [{"title": "A Run key string", '
            f'"technique_ids": ["{TID}"], "evidence_ids": ["ev_0002", "ev_0003"]{extra}}}]}}\n```'
        )
        (finding,) = parse_findings_block(answer).findings
        return finding

    def test_the_list_is_read(self) -> None:
        finding = self._read(', "not_in_ids": ["ev_0003"]')
        isr = AgentISR(agent_id="a", domain="a", claims=[], findings=[finding], revision_round=0)
        assert technique_absence_sources({"a": isr}, LEDGER) == {TID: ["ev_0003"]}
        assert technique_sources({"a": isr}, LEDGER)[TID]["ev_0003"] == ("unplaced", ())

    def test_a_finding_that_says_nothing_is_stored_as_before(self) -> None:
        finding = self._read("")
        assert absences_of(finding) is None
        assert "not_in_ids" not in finding.model_dump()

    def test_no_shape_of_it_costs_the_finding(self) -> None:
        assert self._read(', "not_in_ids": "[ev_0003]"').not_in_ids == ["ev_0003"]
        assert self._read(', "not_in_ids": {"a": 1}').not_in_ids is None
        assert self._read(', "not_in_ids": [1, "ev_0003"]').not_in_ids == ["ev_0003"]

    @pytest.mark.parametrize("empty", ["[]", '""', "null", "[1]", '"the import table"', "[[]]"])
    def test_an_empty_or_unreadable_list_states_nothing(self, empty: str) -> None:
        finding = self._read(f', "not_in_ids": {empty}')
        assert finding.not_in_ids is None
        assert absences_of(finding) is None
        assert finding.evidence_ids == ["ev_0002", "ev_0003"]

    @pytest.mark.parametrize("none", ['["NONE"]', '"NONE"', '"none"', '["None"]'])
    def test_none_is_a_statement_and_no_id(self, none: str) -> None:
        finding = self._read(f', "not_in_ids": {none}')
        assert absences_of(finding) == frozenset()
        assert finding.evidence_ids == ["ev_0002", "ev_0003"]

    def test_the_report_marks_the_id_beside_the_others(self) -> None:
        assert _evidence_cited(self._read(', "not_in_ids": ["ev_0003"]')) == [
            "ev_0002",
            "not in: ev_0003",
        ]
        assert _evidence_cited(self._read("")) == ["ev_0002", "ev_0003"]

    def test_an_id_it_marks_and_does_not_list_is_still_cited(self) -> None:
        assert self._read(', "not_in_ids": ["ev_0004"]').evidence_ids == [
            "ev_0002",
            "ev_0003",
            "ev_0004",
        ]


class TestTheOpenCaseIsAsked:
    def _asked(self, claim: str, ref: str) -> list[str]:
        return [v.message for v in absence_not_stated_violations(_isr(claim, ref), LEDGER)]

    def test_a_denial_over_one_run_observation_is_asked(self) -> None:
        (message,) = self._asked(
            "A Run key string is present; process 84 did not write it.", "[ev_0002], [ev_0003]"
        )
        assert "ev_0003" in message
        assert "NOT IN:" in message
        # What it asks: does the entry show the technique, never whether anything is missing.
        assert f"show {TID}?" in message
        assert "NOT IN: NONE" in message

    def test_a_claim_the_answer_decides_nothing_for_is_not(self) -> None:
        # No negation, nothing observed, a negation in quoted text, or the label.
        assert not self._asked("Process 84 wrote the Run key.", "[ev_0003]")
        assert not self._asked("The string is not encrypted.", "[ev_0002]")
        assert not self._asked('Process 84 printed "not found".', "[ev_0003]")
        assert not self._asked("Process 84 did not write it.", "[ev_0002]; NOT IN: [ev_0003]")
        assert not self._asked("Process 84 did not stop there.", "[ev_0003]; NOT IN: NONE")

    def test_it_opens_no_turn_of_its_own(self) -> None:
        asked = absence_not_stated_violations(
            _isr("Process 84 did not write it.", "[ev_0003]"), LEDGER
        )
        assert [v.code for v in asked] == [ABSENCE_NOT_STATED_CODE]
        assert asked[0].question_only
        assert asked_in_this_mode(asked) == []


def test_a_label_after_a_blank_line_goes_on_with_the_evidence() -> None:
    (claim,) = parse_structured_claims(
        "CLAIM: The sample sets a Run key.\nCONFIDENCE: 0.6\nTECHNIQUE: T1547.001\n"
        "EVIDENCE: string at 0x4010 [ev_0002]\n\nNOT IN: [ev_0003]\n\nThat is all I found."
    )

    assert stated_absences(claim.evidence_ref) == {"ev_0003"}
    assert "That is all" not in claim.evidence_ref


@pytest.mark.parametrize(
    "line",
    [
        "[ev_0002] [d2/net:4]",
        "[ev_0002]; NOT IN: [d2/net:4]",
        "[ev_0002] [ev_0040]",
        "[ev_0002] [proc:9]",
    ],
)
def test_a_revision_that_cites_one_more_source_is_a_change(line: str) -> None:
    said = "The sample beacons to c2.example.net."
    before, after = _isr(said, "[ev_0002]"), _isr(said, line)
    assert changed_anywhere(before, after)
    assert not unchanged_in_substance(before, after)


def test_a_sandbox_item_is_one_source_however_it_is_written() -> None:
    said = "The sample beacons to c2.example.net."
    before = _isr(said, "[ev_0002] [d2/net:4]")
    assert unchanged_in_substance(before, _isr(said, "[EV_0002], [D2/NET:4]"))
    # The same item of another detonation is another source.
    assert not unchanged_in_substance(before, _isr(said, "[ev_0002] [net:4]"))


def test_a_revision_that_cites_an_entry_for_an_absence_now_is_a_change() -> None:
    said = "The sample sets a Run key."
    before = _isr(said, "[ev_0002], [ev_0003]")
    after = _isr(said, "[ev_0002]; NOT IN: [ev_0003]")

    assert changed_anywhere(before, after)
    assert not unchanged_in_substance(before, after)
    assert unchanged_in_substance(after, _isr(said, "[ev_0002] NOT IN: [ev_0003]"))


@pytest.mark.parametrize(
    "sentence",
    [
        "Not in: any run did the sample connect [ev_0009].",
        "Not in: the resources, which I could not open; see [ev_0009] for the packer.",
        "Not in: none of the runs did it connect [ev_0009].",
    ],
)
def test_a_sentence_that_opens_with_the_label_s_words_is_no_evidence(sentence: str) -> None:
    (claim,) = parse_structured_claims(
        "CLAIM: The sample sets a Run key.\nCONFIDENCE: 0.6\nTECHNIQUE: T1547.001\n"
        f"EVIDENCE: string [ev_0002]\n\n{sentence}"
    )

    assert claim.evidence_ref == "string [ev_0002]"


def test_a_denial_in_words_stays_one_beside_another_part_s_statement() -> None:
    said = "The sample sets a Run key."
    merged = merge_chunk_isrs(
        [
            _isr(said, "[ev_0002]; no write was observed in [ev_0003]"),
            _isr(said, "[ev_0002]; NOT IN: NONE"),
        ]
    )

    assert technique_sources({"static": merged}, LEDGER)[TID]["ev_0003"] == ("unplaced", ())


@pytest.mark.parametrize(
    ("in_force", "retried"),
    [
        ("[ev_0002]; NOT IN: [ev_0003]", "[ev_0002], [ev_0003]"),
        ("[ev_0002], [ev_0003]", "[ev_0002]; NOT IN: [ev_0003]"),
    ],
)
def test_a_retry_that_differs_only_in_the_label_adds_no_claim(in_force: str, retried: str) -> None:
    said = "The sample sets a Run key."

    combined = answer_with_retry_additions(_isr(said, in_force), _isr(said, retried), 1)

    assert [c.evidence_ref for c in combined.claims] == [in_force]


@pytest.mark.parametrize(
    ("not_in", "line"),
    [
        (["ev_0003"], "EVIDENCE: [ev_0002]; NOT IN: [ev_0003]"),
        (["NONE"], "EVIDENCE: [ev_0002], [ev_0003]; NOT IN: NONE"),
        (None, "EVIDENCE: [ev_0002], [ev_0003]"),
    ],
)
def test_a_dropped_finding_is_shown_with_what_it_states(
    not_in: list[str] | None, line: str
) -> None:
    finding = Finding(title="Run key", evidence_ids=["ev_0002", "ev_0003"], not_in_ids=not_in)

    asked = retry_drop_question(RetryDrops(findings=(finding,)))

    assert line in [row.strip() for row in asked.splitlines()]


@pytest.mark.parametrize(
    "written",
    [
        "[ev_0002]; NOT IN: [ev_0003]",
        "[ev_0002]; NOT IN: NONE",
        "[ev_0002], [proc:84]; NOT IN: NONE",
        "[ev_0002]",
    ],
)
def test_a_kept_claim_stands_as_its_analyst_wrote_it(written: str) -> None:
    kept_line = "string 'Updater' at 0x4010 [ev_0002], [ev_0003]"
    first = _isr(
        "The sample writes the value Updater under the Run key at every single start.", kept_line
    )
    retried = _isr("The sample writes a value under the Run key at every single start.", written)
    kept = first.claims[0]

    (claim,) = BaseAnalyst._with_restored_claims(
        SimpleNamespace(name="static", logger=logging.getLogger(__name__)),  # type: ignore[arg-type]
        first,
        retried,
        [kept],
        RetryDrops(claims=((kept, ("Updater",)),), findings=()),
        {id(kept)},
    )

    assert claim.claim == kept.claim
    assert claim.evidence_ref == kept_line
