"""The judge is told of its sources what they hold and what was read of them.

The evidence summary gives each agent's number for a technique from its answer
in force: a revised claim's number and not the one it replaced, the highest of
separate claims with how many there are, and no agent that withdrew its claim.
A technique only an earlier wording claims says so. A source placed nowhere is
not said to show nothing, a claim that cites nothing is one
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
from malspark.pipeline.validation import (
    UNGROUNDED_TECHNIQUE_CODE,
    corroboration,
    technique_roots,
    ungrounded_technique_note,
)
from malspark.reporting.composer import _SYSTEM
from malspark.reporting.renderers.markdown import support_words
from malspark.schemas.evidence import LedgerEntry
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

    @pytest.mark.parametrize(
        ("later", "tid"),
        [
            ("A task is not shown", None),
            (f"{TASK} is not asserted", None),
            (f"It resolves its imports; {TASK} is not asserted", "T1106"),
        ],
    )
    def test_a_technique_only_the_earlier_wording_claims_says_so(
        self, later: str, tid: str | None
    ) -> None:
        earlier = _claim("It creates UpdaterOne at 0x401230", 0.55)
        earlier.carried_beside = carried_beside_marker(1, 2, ["0x401230"])

        line = _line(_isr(earlier, _claim(later, 0.7, tid)))

        assert line.endswith(
            "static (0.55 in an earlier wording of a claim; its later wording does not claim it)"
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
    CLAUSE = "what such a citation shows is not counted"

    @pytest.mark.parametrize(
        ("support", "kinds", "counted"),
        [
            ("unobserved", {"unplaced": 1}, "1 source: 1 citation not tied to a row of the record"),
            (
                "unobserved",
                {"unplaced": 5},
                "5 sources: 5 citations not tied to a row of the record",
            ),
            (
                "capability",
                {"artefact": 2, "unplaced": 1},
                "3 sources: 2 artefacts of the file (names, strings, tables or index rows), "
                "1 citation not tied to a row of the record",
            ),
        ],
    )
    def test_the_judge_and_the_table_say_what_is_not_counted(
        self, support: str, kinds: dict[str, int], counted: str
    ) -> None:
        total = sum(kinds.values())

        assert support_sentence(support, kinds, total).endswith(f": {counted}; {self.CLAUSE}")
        assert f"{counted}; {self.CLAUSE}" in support_words(support, kinds, total, 0)

    def test_with_every_source_placed_the_clause_stands(self) -> None:
        assert support_sentence("capability", {"artefact": 2}, 2).endswith(NO_BEHAVIOUR_SOURCE)

    PROCESSES = LedgerEntry(
        id="ev_0003",
        tool="sandbox_processes",
        structured={"processes": [{"pid": 84, "command_line": "rundll32.exe x.dll,#1"}]},
        agent="pipeline",
    )
    RULES = LedgerEntry(
        id="ev_0005",
        tool="capa",
        structured={"capabilities": [{"rule": "set value", "attck": ["T1112"]}]},
        agent="pipeline",
    )

    def _told(self, text: str, ref: str, entry: LedgerEntry) -> str:
        """The judge's line on the one claim, which cites ``entry`` alone."""
        claim = ClaimEvidence(claim=text, evidence_ref=ref, confidence=0.6, technique_id=TASK)
        isrs = {"dynamic": _isr(claim, agent="dynamic")}
        row = corroboration(isrs, [entry])[TASK]
        assert row["source_kinds"] == {"unplaced": 1}
        text = summarise(isrs, [entry], {TASK: row})
        return next(line for line in text.splitlines() if line.startswith(f"- {TASK}"))

    def test_a_placed_run_source_cited_for_an_absence_is_not_said_to_be_unread(self) -> None:
        said = "Process 84 (rundll32.exe x.dll,#1) created no task."
        ref = "NOT IN: [ev_0003]"
        isrs = {"dynamic": _isr(_claim(said, 0.6), agent="dynamic")}
        assert technique_roots(isrs, [self.PROCESSES])[TASK].roots, "its root is read"

        line = self._told(said, ref, self.PROCESSES)

        assert self.CLAUSE in line
        assert NO_BEHAVIOUR_SOURCE not in line and "could be read" not in line

    def test_a_rule_entry_whose_rows_do_not_name_the_technique_reads_the_same(self) -> None:
        line = self._told("A rule was run over the task code.", "[ev_0005]", self.RULES)

        assert self.CLAUSE in line
        assert NO_BEHAVIOUR_SOURCE not in line and "could be read" not in line


class TestAClaimThatCitesNothingIsOneAnalystsClaim:
    @staticmethod
    def _row(tid: str = "T1083", **more: str) -> dict[str, str]:
        return {
            "code": UNGROUNDED_TECHNIQUE_CODE,
            "message": f"TECHNIQUE {tid} cites no evidence id from this run.",
            **more,
        }

    OPENING = "that cite no evidence from this run"
    COUNTED = ", with what else is counted for the technique in brackets"

    def test_an_analyst_s_techniques_are_listed_with_what_else_is_counted(self) -> None:
        rows = [self._row("T1486"), self._row(), self._row("T1055"), self._row("T1055")]
        traced = {
            "T1486": {"sources": ["ev_0002"]},
            "T1083": {"sources": []},
            "T1055": {
                "sources": ["ev_0002", "ev_0005", "ev_0007"],
                "absence_sources": ["ev_0007"],
            },
        }

        assert ungrounded_technique_note({"triage": rows}, traced) == (
            f"claims of triage {self.OPENING}{self.COUNTED}: T1486 (1 source), "
            "T1083 (no other source), T1055 (2 claims; 2 sources)"
        )

    def test_a_technique_whose_others_are_cited_for_an_absence_has_no_brackets(self) -> None:
        absent = {"sources": ["ev_0007"], "absence_sources": ["ev_0007"]}
        rows = {"triage": [self._row(), self._row("T1055")]}

        assert ungrounded_technique_note(rows, {"T1083": absent}) == (
            f"claims of triage {self.OPENING}: T1083, T1055"
        )
        assert ungrounded_technique_note(
            rows, {"T1083": absent, "T1055": {"sources": ["ev_0002", "ev_0003"]}}
        ) == (f"claims of triage {self.OPENING}{self.COUNTED}: T1083, T1055 (2 sources)")

    def test_each_analyst_and_the_one_a_row_was_handed_up_from_is_listed_apart(self) -> None:
        rows = {"triage": [self._row()], "static": [self._row(route="helper"), self._row()]}

        assert ungrounded_technique_note(rows) == (
            f"claims of triage {self.OPENING}: T1083; of helper: T1083; of static: T1083"
        )
        assert ungrounded_technique_note(rows, {"T1083": {"sources": ["ev_0002"]}}) == (
            f"claims of triage {self.OPENING}{self.COUNTED}: T1083 (1 source); "
            "of helper: T1083 (1 source); of static: T1083 (1 source)"
        )

    def test_a_row_that_names_no_analyst_is_listed_without_one(self) -> None:
        assert ungrounded_technique_note([self._row(), self._row()]) == (
            f"claims {self.OPENING}: T1083 (2 claims)"
        )
        assert ungrounded_technique_note([self._row(agent="static"), self._row()]) == (
            f"claims of static {self.OPENING}: T1083; of an analyst not named: T1083"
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
