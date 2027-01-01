"""A technique the judge keeps or maps after its verdict is published on one row of one entry.

The question asks for the entry and the row that show the act, and offers the
code the claiming analyst read on the same routine and did not cite. A keep or
a map whose row does not stand is not published, and neither is a technique the
answer leaves out; the report says why and the judge's own words stay stored.
A question that had no answer at all withholds only a technique nothing cited
for could have shown.

Every value is synthetic.
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest

from malspark.agents.judge_agent import (
    TECHNIQUE_ANSWER_FORM,
    TECHNIQUE_MAP_FORM,
    TECHNIQUE_QUESTION_NOT_ASKED,
    JudgeAgent,
    TechniqueReading,
    _without_doubted,
    question_evidence,
    read_technique_answer,
    technique_question_text,
)
from malspark.extractors.act_rows import NO_ROW_CODE, ActRows
from malspark.extractors.capability_matrix import build_capability_matrix, judge_questions
from malspark.reporting.judge_decision import judge_decision
from malspark.reporting.models import FileHashes, MalwareReport, SampleIdentity
from malspark.reporting.renderers.markdown import MarkdownRenderer
from malspark.reporting.section_agreement import judge_passages, prompt_text
from malspark.reporting.technique_limits import limits_of
from malspark.schemas.evidence import LedgerEntry
from malspark.schemas.isr_models import (
    JUDGE_NOT_ANSWERED_MARKER,
    JUDGE_UNCONFIRMED_TECHNIQUE_MARKER,
    NO_ANSWER_AND_NO_ROW_REASON,
    AgentISR,
    ClaimEvidence,
)
from malspark.schemas.stix_models import Bundle, CheckedDecision, TechniqueDecision, TechniqueReview

IN_BUNDLE = "T1112"  # Modify Registry
HIDES = "T1027"  # Obfuscated Files or Information: claimed on a rule match alone
DELETES = "T1070.004"  # File Deletion: claimed on code
CHECKED = "T1041"  # Exfiltration Over C2 Channel: passed to a lookup, on no claim
ROW = "DeleteFileW(lpPath);"
RUN = {"processes": [{"pid": 12, "name": "a.exe", "command_line": "a.exe --send C:\\x"}]}
SEEN = {
    "indicators": [
        {
            "signature": "Erases",
            "description": "file deleted",
            "process": {"id": 1, "image": "a.exe"},
        }
    ]
}
SENDS = "The beacon sends the host data it collected out over its command and control channel"


def _code(eid: str, start: int, body: str, agent: str = "reverser") -> LedgerEntry:
    return LedgerEntry(
        id=eid,
        agent=agent,
        tool="decompile_function",
        args={"address": hex(start)},
        output=f"void FUN_{start:08x}(LPCWSTR lpPath)\n{{\n  {body}\n}}\n",
    )


def _ledger() -> list[LedgerEntry]:
    rules = {"capabilities": [{"rule": "hide data", "attck": [f"X [{HIDES}]"]}]}
    return [
        LedgerEntry(
            id="ev_0001", agent="static", tool="capa", output=json.dumps(rules), structured=rules
        ),
        _code("ev_0002", 0x401000, ROW),
        _code("ev_0003", 0x401000, "send(s, host_data, 64, 0);"),
        _code("ev_0004", 0x402000, "FUN_00401000(lpPath);"),
        _code("ev_0005", 0x401000, "Other(lpPath);\nXOR AL, BL", agent="static"),
        LedgerEntry(
            id="ev_0006",
            agent="reverser",
            tool="any_validator",
            args={"ids": [CHECKED]},
            output='{"invalid": []}',
        ),
        LedgerEntry(
            id="ev_0007",
            agent="dynamic",
            tool="sandbox_processes",
            output=json.dumps(RUN),
            structured=RUN,
        ),
        LedgerEntry(
            id="ev_0008",
            agent="dynamic",
            tool="sandbox_signatures",
            output=json.dumps(SEEN),
            structured=SEEN,
        ),
    ]


def _claim(text: str, tid: str, ref: str) -> ClaimEvidence:
    return ClaimEvidence(claim=text, evidence_ref=ref, confidence=0.6, technique_id=tid)


def _isrs() -> dict[str, AgentISR]:
    return {
        "reverser": AgentISR(
            agent_id="reverser",
            domain="static",
            claims=[
                _claim("The sample writes a registry value", IN_BUNDLE, "[ev_0002]"),
                _claim("The sample hides its data in obfuscated form", HIDES, "[ev_0001]"),
                _claim("The sample deletes the file at its path", DELETES, "[ev_0002]"),
            ],
        )
    }


def _bundle(review: TechniqueReview | None = None) -> Bundle:
    bundle = Bundle.model_validate(
        {
            "objects": [
                {
                    "type": "attack-pattern",
                    "id": "attack-pattern--0f1e2d3c-4b5a-4968-8776-655443332211",
                    "name": "Modify Registry",
                    "external_references": [
                        {"source_name": "mitre-attack", "external_id": IN_BUNDLE}
                    ],
                }
            ]
        }
    )
    bundle.x_malspark_technique_review = review
    return bundle


def _row(tid: str, entry: str = "", row: str = "", decision: str = "keep", **more: Any) -> Any:
    said = {"id": tid, "decision": decision, "reason": "the code does it", **more}
    return {**said, **({"evidence_id": entry} if entry else {}), **({"row": row} if row else {})}


class _Llm:
    def __init__(self, answer: Any) -> None:
        self.answer = answer
        self.sent = ""

    async def ainvoke(self, messages: list[Any]) -> Any:
        self.sent = str(messages[1].content)
        if isinstance(self.answer, BaseException):
            raise self.answer
        return MagicMock(content=self.answer)


def _asked(answer: Any, **kwargs: Any) -> tuple[TechniqueReview, str]:
    llm = _Llm(json.dumps(answer) if isinstance(answer, list) else answer)
    ledger = _ledger()
    review = asyncio.run(
        JudgeAgent(llm=llm).decide_techniques(  # type: ignore[arg-type]
            _bundle(),
            _isrs(),
            reports={"reverser": "r"},
            evidence_texts=question_evidence(ledger, SimpleNamespace(text_for=lambda _id: "")),
            ledger=ledger,
            **kwargs,
        )
    )
    assert review is not None
    return review, llm.sent


def _report(review: TechniqueReview | None) -> tuple[dict[str, Any], dict[str, Any], MalwareReport]:
    cells, mappings = build_capability_matrix(
        stix_output=_bundle(review).model_dump(), isr_reports=_isrs(), ledger=_ledger()
    )
    report = MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64), file_name="s.exe"),
        capability_matrix=cells,
        ttp_mappings=mappings,
    )
    return {c.technique_id: c for c in cells}, {m.technique_id: m for m in mappings}, report


class TestAKeep:
    def test_on_a_row_of_code_is_published_and_rests_on_that_entry(self) -> None:
        review, _ = _asked([_row(DELETES, "ev_0003", "send(s, host_data, 64, 0);")])
        cells, published, _report_ = _report(review)

        assert cells[DELETES].not_published == ""
        assert "the judge names a row of ev_0003" in cells[DELETES].note
        assert {"ev_0002", "ev_0003"} <= set(published[DELETES].evidence_ids)

    @pytest.mark.parametrize(
        ("entry", "row", "why"),
        [
            ("", "", "it named no entry"),
            ("ev_0001", "hide data", "ev_0001 is a rule match"),
            ("ev_0099", "x", "ev_0099 is not in this run's ledger"),
        ],
        ids=["no row", "a rule match", "an entry nobody filed"],
    )
    def test_on_no_row_that_shows_it_is_not_published_and_says_why(
        self, entry: str, row: str, why: str
    ) -> None:
        review, _ = _asked([_row(HIDES, entry, row), _row(DELETES, "ev_0002", ROW)])
        cells, published, report = _report(review)

        assert HIDES not in published and DELETES in published
        said = f"the judge kept it and named no row that shows the act ({why})"
        assert cells[HIDES].not_published == said
        assert f"not published: {said}" in MarkdownRenderer().render(report)

    def test_the_judge_s_words_stay_stored_beside_the_check_s(self) -> None:
        review, _ = _asked([_row(HIDES, "ev_0001", "hide data")])

        (kept,) = review.decisions
        assert (kept.decision, kept.reason) == ("keep", "the code does it")
        assert (kept.evidence_id, kept.row) == ("ev_0001", "hide data")
        assert kept.declined_by_check == NO_ROW_CODE

    def test_a_row_not_found_in_code_is_published_and_told_as_the_judge_s_copy(self) -> None:
        review, _ = _asked([_row(DELETES, "ev_0002", "EraseEverything(lpPath);")])
        cells, published, report = _report(review)

        assert DELETES in published
        assert "ev_0002, which was not found there as quoted" in cells[DELETES].note
        said = "the row as the judge copied it: `EraseEverything(lpPath);`"
        assert said in MarkdownRenderer().render(report)
        assert "EraseEverything" not in cells[DELETES].note

    @pytest.mark.parametrize(
        ("row", "stands"),
        [
            ("Erases: a.exe (process 7): file deleted", True),
            ("Erases: a.exe (process 1), seen 3 times", False),
        ],
        ids=["its event", "its name alone"],
    )
    def test_a_row_not_found_beside_signatures_stands_where_it_tells_an_event(
        self, row: str, stands: bool
    ) -> None:
        cells, published, _report_ = _report(_asked([_row(DELETES, "ev_0008", row)])[0])

        assert (DELETES in published) is stands
        said = cells[DELETES].note if stands else cells[DELETES].not_published
        why = "which was not found there as quoted" if stands else "was not found in ev_0008"
        assert why in said and "ev_0008" in said

    def test_a_long_copy_is_cut_in_print_and_kept_whole(self) -> None:
        copied = f"{ROW} (the path is {'x' * 5_000})"
        cells, _published, report = _report(_asked([_row(DELETES, "ev_0002", copied)])[0])

        assert cells[DELETES].judge_row == copied
        printed = MarkdownRenderer().render(report)
        assert f"copied it: `{ROW} (the path is xxx" in printed and "x" * 201 not in printed

    def test_the_words_around_a_line_of_code_are_the_judge_s(self) -> None:
        review, _ = _asked([_row(DELETES, "ev_0002", f"{ROW}  (the path is set just before)")])
        cells, _published, _report_ = _report(review)

        assert cells[DELETES].note.endswith("the judge names a row of ev_0002")
        assert cells[DELETES].judge_row == f"{ROW}  (the path is set just before)"

    def test_a_row_of_another_entry_shown_for_it_is_cited_there(self) -> None:
        review, _ = _asked([_row(DELETES, "ev_0002", "send(s, host_data, 64, 0);")])
        cells, published, _report_ = _report(review)

        (kept,) = review.decisions
        assert (kept.evidence_id, kept.declined_by_check) == ("ev_0003", "")
        note = "the judge names a row of ev_0003, which it gave as a row of ev_0002"
        assert note in cells[DELETES].note
        assert limits_of(cells[DELETES].note) == []
        assert "ev_0003" in published[DELETES].evidence_ids


class TestAMap:
    def test_on_a_row_of_code_is_published(self) -> None:
        said = _row(CHECKED, "ev_0003", "send(s, host_data, 64, 0);", "map")
        review, _ = _asked([{**said, "evidence_ids": ["ev_0003"], "reason": SENDS}])

        assert "ev_0003" in _report(review)[1][CHECKED].evidence_ids

    def test_a_row_of_another_entry_on_the_routine_takes_the_named_one_s_place(self) -> None:
        said = _row(CHECKED, "ev_0002", "send(s, host_data, 64, 0);", "map")
        review, _ = _asked([{**said, "evidence_ids": ["ev_0002"], "reason": SENDS}])

        (mapped,) = review.checked_decisions
        assert (mapped.decision, mapped.evidence_id) == ("map", "ev_0003")
        assert _report(review)[1][CHECKED].evidence_ids == ["ev_0003"]

    def test_on_a_row_not_found_beside_signatures_is_not(self) -> None:
        said = _row(CHECKED, "ev_0008", "Erases: a.exe (process 7): file deleted", "map")
        review, _ = _asked([{**said, "evidence_ids": ["ev_0008"], "reason": SENDS}])
        cells, published, _report_ = _report(review)

        assert CHECKED not in published
        assert "(the row it copied was not found in ev_0008)" in cells[CHECKED].not_published

    @pytest.mark.parametrize(("decision", "stays"), [("map", False), ("keep", True)])
    def test_read_of_a_broken_answer_is_asked_again_where_its_row_would_not_do(
        self, decision: str, stays: bool
    ) -> None:
        row = _row(CHECKED, "ev_0008", "Erases: a.exe (process 7): file deleted", decision)
        kind = CheckedDecision if decision == "map" else TechniqueDecision
        said = kind(technique_id=row.pop("id"), **row)
        reading = TechniqueReading([said], [], doubted=frozenset({CHECKED}))

        read = _without_doubted(reading, [CHECKED], ActRows(_ledger()))
        assert (read.decisions, read.unread) == (([said], []) if stays else ([], [CHECKED]))

    def test_on_a_row_found_nowhere_is_not_and_keeps_the_row(self) -> None:
        said = _row(CHECKED, "ev_0003", "SendEverything(host);", "map")
        review, _ = _asked([{**said, "evidence_ids": ["ev_0003"], "reason": SENDS}])
        cells, published, report = _report(review)

        assert CHECKED not in published
        assert cells[CHECKED].not_published == (
            "the judge mapped it and named no row that shows the act "
            "(the row it copied was not found in ev_0003)"
        )
        assert "copied it: `SendEverything(host);`" in MarkdownRenderer().render(report)

    def test_on_a_line_that_stands_and_says_nothing_it_stands_with_the_remark(self) -> None:
        said = _row(CHECKED, "ev_0005", "XOR AL, BL (the loop over what is sent)", "map")
        review, _ = _asked([{**said, "evidence_ids": ["ev_0005"], "reason": SENDS}])
        cells, published, _report_ = _report(review)

        assert CHECKED in published
        assert "ev_0005, which was not found there as quoted" in cells[CHECKED].note

    def test_on_a_record_told_otherwise_it_stands_with_the_remark(self) -> None:
        said = _row(CHECKED, "ev_0007", "a.exe and b.exe both send the file out", "map")
        review, _ = _asked([{**said, "evidence_ids": ["ev_0007"], "reason": SENDS}])
        cells, published, _report_ = _report(review)

        assert CHECKED in published
        assert "ev_0007, which was not found there as quoted" in cells[CHECKED].note

    def test_on_a_rule_match_is_not_and_says_why(self) -> None:
        said = _row(CHECKED, "ev_0001", "hide data", "map")
        review, _ = _asked([{**said, "evidence_ids": ["ev_0001"], "reason": SENDS}])
        cells, published, _report_ = _report(review)

        assert review.checked_decisions[0].declined_by_check == NO_ROW_CODE
        assert CHECKED not in published
        assert cells[CHECKED].not_published == (
            "the judge mapped it and named no row that shows the act (ev_0001 is a rule match)"
        )


class TestNoDecision:
    def test_a_technique_left_out_of_an_answer_is_not_published(self) -> None:
        review, _ = _asked([_row(HIDES, "ev_0002", ROW)])
        cells, published, _report_ = _report(review)

        assert HIDES in published and DELETES not in published
        assert cells[DELETES].not_published == JUDGE_NOT_ANSWERED_MARKER

    @pytest.mark.parametrize(
        ("answer", "kwargs", "unanswered"),
        [
            (RuntimeError("down"), {}, "the question failed"),
            (TimeoutError(), {}, "the question timed out"),
            ("I cannot tell.", {}, "the answer named none"),
            ("", {"verdict_timed_out": True}, TECHNIQUE_QUESTION_NOT_ASKED),
        ],
        ids=["failed", "timed out", "unreadable", "never put"],
    )
    def test_a_question_with_no_answer_withholds_what_nothing_cited_could_show(
        self, answer: Any, kwargs: dict[str, Any], unanswered: str
    ) -> None:
        review, _ = _asked(answer, **kwargs)
        cells, published, _report_ = _report(review)

        assert str(review.unanswered).startswith(unanswered)
        assert {IN_BUNDLE, DELETES} <= set(published) and HIDES not in published
        assert JUDGE_UNCONFIRMED_TECHNIQUE_MARKER in cells[DELETES].note
        assert cells[HIDES].not_published == NO_ANSWER_AND_NO_ROW_REASON


class TestTheQuestion:
    def test_the_form_says_that_code_need_not_have_run(self) -> None:
        _review, sent = _asked([_row(DELETES, "ev_0002", ROW)])

        assert (
            "A line of code counts whether or not a run executed it; say so in the reason, and "
            "do not drop the technique for it." in sent
        )

    def test_the_forms_ask_for_the_entry_and_the_row(self) -> None:
        _review, sent = _asked([_row(DELETES, "ev_0002", ROW)])

        assert sent.endswith(TECHNIQUE_ANSWER_FORM + "\n" + TECHNIQUE_MAP_FORM)
        for form in (TECHNIQUE_ANSWER_FORM, TECHNIQUE_MAP_FORM):
            assert '"evidence_id"' in form and '"row"' in form
        assert (
            "a routine that only starts another routine nobody read shows no act by itself"
            in " ".join(TECHNIQUE_ANSWER_FORM.split())
        )

    def test_the_code_read_on_the_routine_is_offered_by_id(self) -> None:
        questions, _not_asked = judge_questions(_bundle().model_dump(), _isrs(), ledger=_ledger())
        text = technique_question_text(questions)
        offered = {q.technique_id: [o.entry_id for o in q.offered] for q in questions}

        # The claiming analyst's own reads: one of the same routine, one that refers to it.
        assert offered[DELETES] == ["ev_0003", "ev_0004"]
        assert "also read by reverser and not cited: ev_0003 (decompile_function, " in text
        assert "ev_0004 (decompile_function, refers to " in text
        assert "Name one of these if it shows the act." in text

    def test_the_text_of_code_on_the_same_routine_is_shown_and_of_a_caller_is_not(self) -> None:
        _review, sent = _asked([_row(DELETES, "ev_0002", ROW)])

        assert "send(s, host_data, 64, 0);" in sent
        assert "FUN_00401000(lpPath);" not in sent

    def test_the_offered_text_never_takes_the_room_of_a_cited_one(self) -> None:
        from malspark.agents.judge_agent import _with_offered

        questions, _not_asked = judge_questions(_bundle().model_dump(), _isrs(), ledger=_ledger())
        known = question_evidence(_ledger(), SimpleNamespace(text_for=lambda _id: ""))
        cited = {"ev_0002": known["ev_0002"]}

        shown, taken = _with_offered(questions, cited, known, 10)

        assert (shown, taken) == (cited, 0)
        assert "ev_0003" in _with_offered(questions, cited, known, None)[0]


class TestTheFreeLine:
    def test_the_entry_and_the_quoted_row_lead_the_reason(self) -> None:
        (kept,) = read_technique_answer(
            f'{DELETES}: keep: ev_0002 "{ROW}" it deletes the file', [DELETES]
        )

        assert (kept.evidence_id, kept.row) == ("ev_0002", ROW)

    def test_an_entry_the_reason_only_speaks_of_is_not_the_one_named(self) -> None:
        (kept,) = read_technique_answer(f"{DELETES}: keep: seen in ev_0002", [DELETES])

        assert (kept.evidence_id, kept.row) == ("", "")


class TestTheReadersOfTheMatrix:
    def test_the_sections_round_is_told_the_technique_is_not_published(self) -> None:
        review, _ = _asked([_row(HIDES, "ev_0001", "hide data"), _row(DELETES, "ev_0002", ROW)])
        report = _report(review)[2]
        decision = judge_decision(report)
        by_id = {t.technique_id: t for t in decision.techniques}

        assert by_id[DELETES].published and not by_id[HIDES].published
        assert "named no row that shows the act" in by_id[HIDES].said
        told = prompt_text(judge_passages(decision))
        assert "no row of an entry shows the act is not published either" in told

    def test_the_replay_reads_the_answer_back_from_the_matrix(self) -> None:
        from scripts.replay.rules import _stored_review

        said = _row(CHECKED, "ev_0001", "hide data", "map")
        for answer in (
            [_row(HIDES, "ev_0001", "hide data"), _row(DELETES, "ev_0002", ROW)],
            [_row(DELETES, "ev_0002", "EraseEverything(lpPath);")],
            [{**said, "evidence_ids": ["ev_0001"], "reason": SENDS}],
            RuntimeError("down"),
        ):
            review, _ = _asked(answer)
            cells, published, report = _report(review)
            stored = SimpleNamespace(report=report.model_dump())
            read = _stored_review(SimpleNamespace(stored=stored, name=lambda *_said: None))
            again, published_again, _again = _report(read)

            assert set(published_again) == set(published)
            for tid, cell in cells.items():
                assert again[tid].not_published == cell.not_published, tid
                assert again[tid].note == cell.note, tid
                assert again[tid].judge_row == cell.judge_row, tid


class TestAReviewWrittenWithoutRows:
    STORED = {
        "asked": [HIDES, DELETES],
        "decisions": [{"technique_id": HIDES, "decision": "keep", "reason": "the rule says it"}],
    }

    def test_loads_and_dumps_as_it_did(self) -> None:
        dumped = TechniqueReview.model_validate(self.STORED).model_dump()

        assert json.dumps(dumped) == json.dumps(self.STORED)

    def test_its_keeps_stay_published_and_what_it_skipped_is_only_unconfirmed(self) -> None:
        cells, published, _report_ = _report(TechniqueReview.model_validate(self.STORED))

        assert {HIDES, DELETES} <= set(published)
        assert cells[HIDES].note == "kept by the judge when asked (the rule says it)"
        assert JUDGE_UNCONFIRMED_TECHNIQUE_MARKER in cells[DELETES].note
