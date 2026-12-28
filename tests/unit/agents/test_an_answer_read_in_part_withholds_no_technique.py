"""An answer about the techniques that is cut or broken costs only what it cannot be read for.

The judge copies a line of code into a JSON string, so an answer may hold an
unescaped quotation mark, a raw line break or a lone backslash, and the output
limit may end it anywhere. Each row object is read by itself, by its fields
where it does not parse. A technique whose decision cannot be read stands as
one of a question that had no answer: published as not confirmed where an entry
cited for it can show an act, and never told as left out by the judge.

Every value is synthetic.
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from typing import Any

import pytest

from malspark.agents.judge_agent import (
    JudgeAgent,
    question_evidence,
    read_technique_answer,
    technique_reading,
)
from malspark.extractors.capability_matrix import build_capability_matrix
from malspark.reporting.judge_decision import judge_decision
from malspark.reporting.models import FileHashes, MalwareReport, SampleIdentity
from malspark.reporting.section_agreement import judge_passages, prompt_text
from malspark.schemas.evidence import LedgerEntry
from malspark.schemas.isr_models import (
    JUDGE_ANSWER_UNREAD_NOTE,
    JUDGE_NOT_ANSWERED_MARKER,
    JUDGE_UNCONFIRMED_TECHNIQUE_MARKER,
    UNREAD_ANSWER_AND_NO_ROW_REASON,
    AgentISR,
    ClaimEvidence,
)
from malspark.schemas.stix_models import Bundle, TechniqueReview
from tests.linear_cost import assert_scales_grown

RUNS = "T1059.003"  # Windows Command Shell
DELETES = "T1070.004"  # File Deletion
LISTS = "T1057"  # Process Discovery
STOPS = "T1489"  # Service Stop
HIDES = "T1027"  # Obfuscated Files or Information: claimed on a rule match alone
IN_BUNDLE = "T1112"  # Modify Registry: in the verdict, asked about for its claim's words

CLAIMS = {
    RUNS: ("The sample runs a command in the Windows command shell", 'WinExec("cmd.exe /c x", 0);'),
    DELETES: ("The sample deletes the file at its path", 'DeleteFileW(L"C:\\\\Users\\\\a.txt");'),
    LISTS: ("The sample lists the running processes", "CreateToolhelp32Snapshot(2, 0);"),
    STOPS: ("The sample stops services by name", "ControlService(svc, 1, &status);"),
}
ENTRY = {tid: f"ev_{n:04d}" for n, tid in enumerate(CLAIMS, 1)}


def _code(eid: str, line: str) -> LedgerEntry:
    text = f"void FUN_{eid[3:]}(void)\n{{\n  {line}\n  Next(1);\n}}\n"
    return LedgerEntry(id=eid, agent="reverser", tool="decompile_function", output=text)


def _ledger() -> list[LedgerEntry]:
    rules = {"capabilities": [{"rule": "hide data", "attck": [f"X [{HIDES}]"]}]}
    return [
        *(_code(ENTRY[tid], line) for tid, (_said, line) in CLAIMS.items()),
        LedgerEntry(
            id="ev_0008", agent="static", tool="capa", output=json.dumps(rules), structured=rules
        ),
        _code("ev_0009", "RegSetValueExW(key, name, 0, 1, data, size);"),
    ]


def _isrs(*more: ClaimEvidence) -> dict[str, AgentISR]:
    claims = [
        ClaimEvidence(claim=said, evidence_ref=f"[{ENTRY[tid]}]", confidence=0.6, technique_id=tid)
        for tid, (said, _line) in CLAIMS.items()
    ]
    return {"reverser": AgentISR(agent_id="reverser", domain="static", claims=[*claims, *more])}


UNDESCRIBED = ClaimEvidence(
    claim="It does something else", evidence_ref="[ev_0009]", confidence=0.6, technique_id=IN_BUNDLE
)
ON_A_RULE = ClaimEvidence(
    claim="The sample hides its data in obfuscated form",
    evidence_ref="[ev_0008]",
    confidence=0.6,
    technique_id=HIDES,
)


def _bundle(review: TechniqueReview | None = None) -> Bundle:
    pattern = {
        "type": "attack-pattern",
        "id": "attack-pattern--0f1e2d3c-4b5a-4968-8776-655443332211",
        "name": "Modify Registry",
        "external_references": [{"source_name": "mitre-attack", "external_id": IN_BUNDLE}],
    }
    bundle = Bundle.model_validate({"objects": [pattern]})
    bundle.x_malspark_technique_review = review
    return bundle


def _rows(decision: str = "keep") -> list[dict[str, str]]:
    return [
        {
            "id": tid,
            "decision": decision,
            "evidence_id": ENTRY[tid],
            "row": line,
            "reason": "the code does it",
        }
        for tid, (_said, line) in CLAIMS.items()
    ]


def _whole(indent: int | None = None) -> str:
    return json.dumps(_rows(), indent=indent)


def _raw_row(tid: str, line: str) -> str:
    """The whole answer with the row of ``tid`` written as ``line``, its characters as they are."""
    said = _whole()
    written = json.dumps(CLAIMS[tid][1])
    assert written in said
    return said.replace(written, f'"{line}"')


class _Llm:
    def __init__(self, answer: str, stopped: str) -> None:
        self.answer, self.stopped = answer, stopped

    async def ainvoke(self, _messages: list[Any]) -> Any:
        return SimpleNamespace(
            content=self.answer,
            response_metadata={"finish_reason": self.stopped},
            usage_metadata=None,
            additional_kwargs={},
            tool_calls=[],
        )


def _published(
    answer: str, *more: ClaimEvidence, stopped: str = "stop", ledger: list[Any] | None = None
) -> tuple[TechniqueReview, dict[str, Any], set[str], MalwareReport]:
    held = _ledger() if ledger is None else ledger
    review = asyncio.run(
        JudgeAgent(llm=_Llm(answer, stopped)).decide_techniques(  # type: ignore[arg-type]
            _bundle(),
            _isrs(*more),
            reports={"reverser": "r"},
            evidence_texts=question_evidence(held, SimpleNamespace(text_for=lambda _id: "")),
            ledger=held,
        )
    )
    assert review is not None
    cells, mappings = build_capability_matrix(
        stix_output=_bundle(review).model_dump(), isr_reports=_isrs(*more), ledger=held
    )
    report = MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64), file_name="s.exe"),
        capability_matrix=cells,
        ttp_mappings=mappings,
    )
    by_id = {c.technique_id: c for c in cells}
    return review, by_id, {m.technique_id for m in mappings}, report


BROKEN = {
    "unescaped quotation marks": _raw_row(RUNS, 'WinExec("cmd.exe /c x", 0);'),
    "a raw line break": _raw_row(LISTS, "CreateToolhelp32Snapshot(2,\n 0);"),
    "a lone backslash": _raw_row(DELETES, 'DeleteFileW(L\\"C:\\Users\\a.txt\\");'),
    "one object a line": "\n".join(json.dumps(row) for row in _rows()),
    "objects with commas and no brackets": ",\n".join(json.dumps(row) for row in _rows()),
    "a missing closing bracket": _whole().rstrip().removesuffix("]"),
    "in a fence, after prose": f"Here [1] is what I decide:\n```json\n{_whole()[:-1]}\n```",
}


class TestABrokenAnswer:
    @pytest.mark.parametrize("answer", BROKEN.values(), ids=BROKEN.keys())
    def test_costs_no_technique_it_decides(self, answer: str) -> None:
        review, cells, published, _report = _published(answer)

        assert set(CLAIMS) <= published
        assert {d.technique_id: d.decision for d in review.decisions} == dict.fromkeys(
            CLAIMS, "keep"
        )
        for tid in CLAIMS:
            assert f"the judge names a row of {ENTRY[tid]}" in cells[tid].note
            assert "not found" not in cells[tid].note

    def test_a_drop_beside_a_broken_row_is_a_drop(self) -> None:
        kept = _raw_row(RUNS, 'WinExec("cmd.exe /c x", 0);')
        at = kept.index(STOPS)
        answer = kept[:at] + kept[at:].replace('"keep"', '"drop"', 1)

        _review, _cells, published, _report = _published(answer)

        assert STOPS not in published and RUNS in published

    def test_what_a_copied_row_holds_of_the_answer_s_own_keys_is_that_row_s_text(self) -> None:
        answer = '[{"id": "T1057", "decision": "keep", "evidence_id": "ev_0003", "row": "'
        answer += 'f({"id": "T1489", "decision": "drop"})", "reason": "it lists"}]'

        decisions = read_technique_answer(answer, [LISTS, STOPS])

        assert [(d.technique_id, d.decision, d.evidence_id) for d in decisions] == [
            (LISTS, "keep", "ev_0003")
        ]

    def test_an_answer_keyed_by_the_technique_is_read_too(self) -> None:
        rows = ",\n".join(
            f'"{r["id"]}": {{"decision": "keep", "evidence_id": "{r["evidence_id"]}", '
            f'"row": "Say("a", 1)", "reason": "x"}}'
            for r in _rows()
        )

        decisions = read_technique_answer(f"{{{rows}}}", list(CLAIMS))

        assert [d.technique_id for d in decisions] == list(CLAIMS)

    def test_a_row_whose_decision_is_no_one_word_is_not_told_as_left_out(self) -> None:
        rows = _rows()
        rows[0]["decision"] = "keep it, or drop it"

        review, cells, published, _report = _published(json.dumps(rows))

        assert review.unread == [RUNS] and RUNS in published
        assert JUDGE_ANSWER_UNREAD_NOTE in cells[RUNS].note


class TestACutAnswer:
    def _cut(self, *more: ClaimEvidence) -> Any:
        whole = _whole()
        return _published(whole[: int(len(whole) * 0.7)], *more, stopped="length")

    def test_costs_no_technique(self) -> None:
        review, cells, published, _report = self._cut()

        assert set(CLAIMS) <= published
        # Beside the one an analyst claims, one only a rule's answer names.
        assert review.unread == [STOPS, HIDES]
        assert cells[STOPS].note.endswith(
            f"{JUDGE_ANSWER_UNREAD_NOTE}; {JUDGE_UNCONFIRMED_TECHNIQUE_MARKER}"
        )
        assert JUDGE_ANSWER_UNREAD_NOTE not in cells[RUNS].note

    @pytest.mark.parametrize("indent", [None, 1], ids=["one line", "indented"])
    @pytest.mark.parametrize("share", [n / 10 for n in range(1, 10)])
    def test_wherever_it_ends(self, share: float, indent: int | None) -> None:
        whole = _whole(indent)
        _review, cells, published, _report = _published(
            whole[: int(len(whole) * share)], stopped="length"
        )

        assert set(CLAIMS) <= published
        assert not any("named no entry" in (c.not_published or "") for c in cells.values())

    @pytest.mark.parametrize(
        "rest", ['"row": "WinExec(", "evidence_id": "ev_00', '"evidence_id": "ev_0001", "row": "']
    )
    def test_a_keep_cut_inside_its_entry_or_before_its_row_is_not_read(self, rest: str) -> None:
        read = technique_reading(
            f'[{{"id": "{RUNS}", "decision": "keep", {rest}', [RUNS], cut=True, rows_asked=True
        )

        assert (read.decisions, read.unread) == ([], [RUNS])

    def test_a_technique_of_the_verdict_after_the_cut_stands(self) -> None:
        review, cells, published, _report = self._cut(UNDESCRIBED)

        assert IN_BUNDLE in review.asked and IN_BUNDLE in published
        assert cells[IN_BUNDLE].not_published == ""

    def test_one_nothing_cited_for_could_show_is_withheld_and_says_what_happened(self) -> None:
        review, cells, published, report = self._cut(ON_A_RULE)

        assert HIDES not in published and review.without_a_row == [HIDES]
        assert cells[HIDES].not_published == UNREAD_ANSWER_AND_NO_ROW_REASON
        decision = judge_decision(report)
        assert not {t.technique_id: t for t in decision.techniques}[HIDES].published
        assert "no row of an entry shows the act is not published either" in prompt_text(
            judge_passages(decision)
        )

    def test_the_replay_reads_it_back_from_the_matrix(self) -> None:
        from scripts.replay.rules import _stored_review

        review, cells, published, report = self._cut(ON_A_RULE)
        stored = SimpleNamespace(report=report.model_dump())
        read = _stored_review(SimpleNamespace(stored=stored, name=lambda *_said: None))
        again, mappings = build_capability_matrix(
            stix_output=_bundle(read).model_dump(), isr_reports=_isrs(ON_A_RULE), ledger=_ledger()
        )

        assert sorted(read.unread) == sorted(review.unread) and read.unanswered is None
        assert {m.technique_id for m in mappings} == published
        for cell in again:
            assert cell.note == cells[cell.technique_id].note
            assert cell.not_published == cells[cell.technique_id].not_published

    def test_a_free_text_answer_names_what_it_was_cut_in_as_unread(self) -> None:
        lines = f'{RUNS}: drop: a side effect\n{DELETES}: keep: ev_0002 "Dele'

        read = technique_reading(lines, [RUNS, DELETES, LISTS], cut=True, rows_asked=True)

        assert [(d.technique_id, d.decision) for d in read.decisions] == [(RUNS, "drop")]
        assert read.unread == [DELETES, LISTS]


class TestAWholeAnswer:
    def test_that_leaves_a_technique_out_says_so(self) -> None:
        review, cells, published, _report = _published(json.dumps(_rows()[:-1]))

        assert review.unread == [] and "unread" not in review.model_dump()
        assert STOPS not in published
        assert cells[STOPS].not_published == JUDGE_NOT_ANSWERED_MARKER

    def test_that_names_no_entry_says_so(self) -> None:
        rows = _rows()
        del rows[0]["evidence_id"], rows[0]["row"]

        _review, cells, published, _report = _published(json.dumps(rows))

        assert RUNS not in published and "it named no entry" in cells[RUNS].not_published

    def test_closed_before_the_output_limit_is_whole(self) -> None:
        said = json.dumps(_rows()[:-1]) + "\nI looked at each of them and"

        read = technique_reading(said, list(CLAIMS), cut=True, rows_asked=True)

        assert len(read.decisions) == 3 and read.unread == []


def test_an_empty_ledger_checks_no_row() -> None:
    review, _cells, published, _report = _published(_whole(), ledger=[])

    assert not review.rows_asked
    assert set(CLAIMS) <= published


def test_reading_a_broken_answer_is_linear_in_it() -> None:
    def build(size: int) -> str:
        row = '{"id": "T1057", "decision": "keep", "evidence_id": "ev_0003", "row": "F("a", 1)"}'
        return "[" + ",\n".join([row] * (size * 4))

    assert_scales_grown(build, 20, lambda said: technique_reading(said, [LISTS], cut=True))
