"""The judge is told of its sources what they hold and what was read of them.

The evidence summary gives each agent's number for a technique from its answer
in force: a revised claim's number and not the one it replaced, the highest of
separate claims with how many there are, and no agent that withdrew its claim.
A technique only an earlier wording names says so. A source whose place could
not be read is not said to show nothing, a claim that cites nothing is one
analyst's claim, the ledger's span ends at its highest id, and a list of
imports speaks of the import table alone.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.analysis.corroboration import NO_BEHAVIOUR_SOURCE, support_sentence
from malspark.pipeline.evidence_summary import collect, summarise
from malspark.pipeline.revision_merge import merge_revision
from malspark.pipeline.run_state import render_run_state
from malspark.pipeline.validation import UNGROUNDED_TECHNIQUE_CODE, ungrounded_technique_note
from malspark.reporting.composer import _SYSTEM
from malspark.reporting.renderers.markdown import support_words
from malspark.schemas.isr_models import (
    AgentISR,
    ClaimEvidence,
    Finding,
    carried_beside_marker,
)
from tests.linear_cost import assert_scales

TASK = "T1053.005"


def _claim(text: str, confidence: float, tid: str | None = TASK, **more: Any) -> ClaimEvidence:
    return ClaimEvidence(
        claim=text, evidence_ref="[ev_0003]", confidence=confidence, technique_id=tid, **more
    )


def _isr(*claims: ClaimEvidence, agent: str = "static", findings: Any = ()) -> AgentISR:
    return AgentISR(agent_id=agent, domain=agent, claims=list(claims), findings=list(findings))


def _line(*isrs: AgentISR, tid: str = TASK) -> str:
    text = summarise({isr.agent_id: isr for isr in isrs})
    return next((line for line in text.splitlines() if line.startswith(f"- {tid}")), "")


def _numbered(claim: ClaimEvidence, number: int) -> ClaimEvidence:
    claim.note_number(str(number))
    claim.note_block(number - 1)
    return claim


def _revised(first: AgentISR, answer: str, *claims: ClaimEvidence) -> AgentISR:
    """``first`` with the revision ``claims`` merged in, as the debate merges it."""
    revision = _isr(*claims)
    revision.revision_round = 1
    merged = merge_revision(first, revision, answer, revision_round=1).merged
    return revision if merged is None else merged


class TestTheNumberIsTheOneOfTheClaimInForce:
    def test_one_claim_gives_its_number(self) -> None:
        assert _line(_isr(_claim("It creates a task", 0.55))).endswith("static (0.55)")

    @pytest.mark.parametrize(("before", "after"), [(0.55, 0.95), (0.95, 0.4)])
    def test_a_revised_claim_gives_the_revised_number(self, before: float, after: float) -> None:
        text = "The sample creates the task UpdaterOne at 0x401230"
        first = _isr(_numbered(_claim(text, before), 1))
        merged = _revised(first, "", _numbered(_claim(text, after), 1))

        assert _line(merged).endswith(f"static ({after:.2f})")

    @pytest.mark.parametrize(("before", "after"), [(0.55, 0.95), (0.95, 0.4)])
    def test_a_later_wording_beside_an_earlier_one_gives_its_number(
        self, before: float, after: float
    ) -> None:
        earlier = _claim("It creates UpdaterOne at 0x401230", before)
        earlier.carried_beside = carried_beside_marker(1, 2, ["0x401230"])

        line = _line(_isr(earlier, _claim("It creates UpdaterOne", after)))

        assert line.endswith(f"static ({after:.2f})")

    def test_a_technique_only_the_earlier_wording_names_says_so(self) -> None:
        earlier = _claim("It creates UpdaterOne at 0x401230", 0.55)
        earlier.carried_beside = carried_beside_marker(1, 2, ["0x401230"])

        line = _line(_isr(earlier, _claim("A task is not shown", 0.7, None)))

        assert line.endswith(
            "static (0.55 in an earlier wording of a claim; its later wording does not name it)"
        )

    def test_two_separate_claims_give_the_higher_number_and_their_range(self) -> None:
        isr = _isr(_claim("The strings name a task", 0.55), _claim("A run created it", 0.95))

        assert _line(isr).endswith("static (0.95; 2 claims, 0.55 to 0.95)")
        assert collect({"static": isr})[TASK] == [("static", 0.95)]

    def test_two_claims_of_one_number_give_it_once(self) -> None:
        isr = _isr(_claim("The strings name a task", 0.6), _claim("A run created it", 0.6))

        assert _line(isr).endswith("static (0.60)")

    def test_a_finding_that_restates_a_claim_is_no_second_statement(self) -> None:
        same = Finding(title="Task", technique_ids=[TASK], confidence=0.55)
        higher = Finding(title="Task run", technique_ids=[TASK], confidence=0.9)
        unnumbered = Finding(title="Task", technique_ids=[TASK])
        claim = _claim("The strings name a task", 0.55)

        assert _line(_isr(claim, findings=[same])).endswith("static (0.55)")
        assert _line(_isr(claim, findings=[same, higher, unnumbered])).endswith(
            "static (0.90; 1 claim and 1 finding, 0.55 to 0.90)"
        )


class TestAWithdrawnClaimIsNoSource:
    FIRST = "The sample creates the task UpdaterOne at 0x401230"
    OTHER = "It resolves the imports of its loader at 0x409990"

    def _withdrawn(self) -> AgentISR:
        first = _isr(
            _numbered(_claim(self.FIRST, 0.8), 1), _numbered(_claim(self.OTHER, 0.7, "T1106"), 2)
        )
        return _revised(
            first,
            "WITHDRAW CLAIM 1: no run shows it",
            _numbered(_claim(self.OTHER, 0.7, "T1106"), 2),
        )

    def test_a_technique_no_one_holds_is_not_listed(self) -> None:
        merged = self._withdrawn()

        assert _line(merged) == ""
        assert _line(merged, tid="T1106")

    def test_the_source_that_still_holds_it_stands_alone(self) -> None:
        line = _line(self._withdrawn(), _isr(_claim("A run created it", 0.9), agent="dynamic"))

        assert "1 source(s) — dynamic (0.90)" in line


def test_the_numbers_are_read_in_linear_time() -> None:
    def summed(size: int) -> Any:
        claims = [_claim(f"It creates task {n}", 0.5 + (n % 5) / 10) for n in range(size)]
        for n, claim in enumerate(claims[:-1]):
            if n % 2:
                claim.carried_beside = carried_beside_marker(1, n + 2, [])
        isrs = {"static": _isr(*claims)}
        return lambda: collect(isrs)

    assert_scales(summed, 500)


class TestASourceThatWasNotPlacedIsNotSaidToShowNothing:
    def test_the_judge_and_the_table_say_no_root_could_be_read(self) -> None:
        kinds = {"unplaced": 5}
        clause = "no root could be read from 5 of them, so what they show is not counted"

        for said in (
            support_sentence("unobserved", kinds, 5),
            support_words("unobserved", kinds, 5, 0),
        ):
            assert clause in said
            assert NO_BEHAVIOUR_SOURCE not in said

    def test_with_every_source_placed_the_clause_stands(self) -> None:
        assert support_sentence("capability", {"artefact": 2}, 2).endswith(NO_BEHAVIOUR_SOURCE)


class TestAClaimThatCitesNothingIsOneAnalystsClaim:
    @staticmethod
    def _row(tid: str = "T1083", **more: str) -> dict[str, str]:
        return {
            "code": UNGROUNDED_TECHNIQUE_CODE,
            "message": f"TECHNIQUE {tid} cites no evidence id from this run.",
            **more,
        }

    def test_the_analyst_its_claims_and_the_other_sources_are_named(self) -> None:
        traced = {"T1083": {"sources": ["ev_0002", "ev_0005", "ev_0007"]}}
        traced["T1083"]["absence_sources"] = ["ev_0007"]

        assert ungrounded_technique_note({"triage": [self._row()]}, traced) == (
            "1 claim of triage naming T1083 cites no evidence from this run (other claims or "
            "rule matches for T1083 rest on 2 sources)"
        )

    def test_a_technique_nothing_cites_says_so(self) -> None:
        rows = {"triage": [self._row(), self._row()]}

        assert ungrounded_technique_note(rows, {"T1083": {"sources": []}}) == (
            "2 claims of triage naming T1083 cite no evidence from this run (nothing else in "
            "the run cites any for T1083)"
        )

    def test_each_analyst_and_the_one_a_row_was_handed_up_from_is_counted_apart(self) -> None:
        rows = {"triage": [self._row()], "static": [self._row(route="helper")]}

        assert ungrounded_technique_note(rows) == (
            "1 claim of triage naming T1083 cites no evidence from this run; "
            "1 claim of helper naming T1083 cites no evidence from this run"
        )


def test_the_ledger_s_span_ends_at_its_highest_id() -> None:
    rows = [
        {"id": f"ev_{n:04d}", "tool": "strings", "agent": "static", "ok": True, "result": "x"}
        for n in (1, 2, 5, 4, 3)
    ]

    assert "ledger: 5 entries (ev_0001–ev_0005)" in render_run_state({"evidence_ledger": rows})


def test_a_complete_list_speaks_of_the_import_table_alone() -> None:
    assert "absent from the binary" not in _SYSTEM
    assert "absent from the import table; the program may still load it while it runs" in _SYSTEM
