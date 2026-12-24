"""What a debate's record says is what happened in it.

A spend ceiling reached after a round measured an agreement ends the debate and
leaves the agreement as measured. A count is told only to an analyst a round
gave it to, a page's length is no count, an analyst that only filed an entry
changed no claim, and a ruling the platform could not read is quoted as such,
not said to be missing.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest

from malspark.agents.judge_agent import JudgeAgent
from malspark.analysis.run_summary import RunSummaryBuilder
from malspark.core.config import Settings
from malspark.core.container import ServiceContainer
from malspark.pipeline.debate_facts import (
    fact_atoms,
    ledger_count_facts,
    ledger_stated,
    line_round_facts,
    round_facts_text,
)
from malspark.pipeline.limit_rulings import mark_claims, read_rulings
from malspark.pipeline.mediation_models import (
    AGREEMENT_UNREADABLE_NOTE,
    CONTRADICTIONS_BLOCK_MISSING_NOTE,
    MediatorVerdict,
)
from malspark.pipeline.nodes import _ledger_stated_lines, make_negotiation_node
from malspark.pipeline.routing import SPEND_CEILING, debate_route
from malspark.pipeline.state import AgentArgument
from malspark.pipeline.stopped_run import stopped_run_summary
from tests.linear_cost import assert_scales
from tests.unit.pipeline.test_degraded_mode_at_the_judge_node import _run as _judged
from tests.unit.pipeline.test_degraded_mode_at_the_judge_node import _state
from tests.unit.pipeline.test_no_consensus_among_the_silent import _container, _isr

AGENTS = ["alpha", "beta"]


def _measured(**over: Any) -> dict[str, Any]:
    """A debate that held two mediations and measured an agreement in each."""
    line = "[analysts: STATIC] STATIC claim 1 is disputed. [blocking: x]"
    return {
        "iteration_count": 2,
        "is_consensus": False,
        "consensus_applicable": True,
        "confidence_history": [0.5, 0.7],
        "discussion_history": [
            AgentArgument(agent_name="Mediator", finding=f"m{n}", contradictions=[line])
            for n in range(2)
        ],
        "reports": {},
        "isr_reports": {"static": _isr("static", 1), "dynamic": _isr("dynamic", 1)},
        **over,
    }


def _at_the_ceiling(state: dict[str, Any]) -> dict[str, Any]:
    container = _container((AgentArgument(agent_name="Mediator", finding="x"), True))
    meter = SimpleNamespace(exhausted=lambda: True)
    with patch("malspark.pipeline.nodes._spend_meter", return_value=meter):
        return asyncio.run(make_negotiation_node(container)(state))


class TestTheCeilingEndsTheDebateAndKeepsWhatWasMeasured:
    @pytest.mark.parametrize("consensus", [True, False])
    def test_the_agreement_stands_and_the_reason_is_the_ceiling(self, consensus: bool) -> None:
        state = _measured(is_consensus=consensus)

        after = {**state, **_at_the_ceiling(state)}

        assert after["is_consensus"] is consensus
        assert after["consensus_applicable"] is True
        assert debate_route(after, max_rounds=5) == ("judge", SPEND_CEILING)
        said = RunSummaryBuilder(start_time=0.0).set_negotiation(after, max_iterations=5).build()
        assert said.negotiation.termination_reason == SPEND_CEILING
        assert said.negotiation.final_confidence == 0.7
        assert "no agreement was measured" not in said.to_markdown()

    @pytest.mark.parametrize("consensus", [True, False])
    def test_the_judge_s_run_summary_says_it(self, consensus: bool) -> None:
        state = _measured(is_consensus=consensus)

        update = _judged({**_state([]), **state, **_at_the_ceiling(state)})

        said = update["run_summary"]["negotiation"]
        assert said["termination_reason"] == SPEND_CEILING
        assert said["final_confidence"] == 0.7

    def test_a_stopped_run_s_summary_says_it(self) -> None:
        container = ServiceContainer(Settings(_env_file=None), mock=True)  # type: ignore[call-arg]
        state = _measured()

        after = {**state, **_at_the_ceiling(state)}

        summary = stopped_run_summary(after, container, note="stopped")

        assert summary["negotiation"]["termination_reason"] == SPEND_CEILING

    def test_a_ceiling_before_any_mediation_measured_nothing(self) -> None:
        state = _measured(iteration_count=0, confidence_history=[], discussion_history=[])

        update = _at_the_ceiling(state)

        assert update["consensus_applicable"] is False
        assert update["is_consensus"] is None


class _Reasoned:
    """A model whose mediation text is fixed."""

    def __init__(self, text: str) -> None:
        self.text = text

    async def ainvoke(self, *_args: Any, **_kwargs: Any) -> Any:
        from langchain_core.messages import AIMessage

        return AIMessage(content=self.text)


def _mediated(written: str) -> tuple[AgentArgument, bool]:
    """A mediation whose text is ``written``, beside a transcription that says 0.95."""
    judge = JudgeAgent(llm=_Reasoned(f"The reports agree.\n{written}"))  # type: ignore[arg-type]

    async def transcribed(*_args: Any, **_kwargs: Any) -> MediatorVerdict:
        return MediatorVerdict(contradictions=[], resolution_summary="s", confidence=0.95)

    with patch.object(judge, "_extract_mediator_verdict", side_effect=transcribed):
        return asyncio.run(
            judge.mediate(
                {"static": "a", "dynamic": "b"},
                [],
                isr_reports={"static": _isr("static", 1), "dynamic": _isr("dynamic", 1)},
            )
        )


class TestTheAgreementIsTheMediatorsOwnNumber:
    @pytest.mark.parametrize(
        ("written", "score", "agreed"),
        [
            ("CONTRADICTIONS: NONE", 0.0, False),
            ("CONTRADICTIONS: NONE\nagreement_confidence: 0.40", 0.4, False),
            ("CONTRADICTIONS: NONE\nagreement_confidence: 0.90", 0.9, True),
        ],
    )
    def test_a_transcription_s_number_is_never_read(
        self, written: str, score: float, agreed: bool
    ) -> None:
        argument, consensus = _mediated(written)

        assert argument.confidence_score == score
        assert consensus is agreed
        assert f"Confidence: {score:.2f}" in argument.finding
        assert argument.note == (AGREEMENT_UNREADABLE_NOTE if "agreement" not in written else "")

    def test_a_number_that_cannot_be_read_is_said_to_be_none(self) -> None:
        """The first digit of "0,85" is no score, and the 0.00 beside it no measurement."""
        argument, consensus = _mediated("CONTRADICTIONS: NONE\nagreement_confidence: 0,85")

        assert consensus is False
        assert argument.note == AGREEMENT_UNREADABLE_NOTE

    def test_the_run_summary_repeats_every_note_of_a_mediation(self) -> None:
        both = f"{CONTRADICTIONS_BLOCK_MISSING_NOTE} {AGREEMENT_UNREADABLE_NOTE}"
        state = _measured()
        state["discussion_history"][-1].note = both

        said = RunSummaryBuilder(start_time=0.0).set_negotiation(state, max_iterations=5).build()

        assert said.negotiation.mediation_notes == [both]


SCAN = {"id": "ev_0007", "tool": "scan", "structured": {"matches": []}}
ONE = "[analysts: ALPHA] ALPHA reports 3 matches against 0 hits in ev_0007. [blocking: x]"
BOTH = (
    "[analysts: ALPHA, BETA] ALPHA reports 3 matches while BETA has 0 hits, ev_0007. [blocking: x]"
)


def _told(first: str, revised: list[str]) -> dict[str, Any]:
    facts = ledger_count_facts([first], {}, [SCAN], AGENTS)
    return {
        "discussion_history": [
            AgentArgument(agent_name="Mediator", finding="m", ledger_facts=facts)
        ],
        "evidence_ledger": [SCAN],
        "isr_reports": {},
        "revision_rounds": [{"round": 1, "revised": revised}],
    }


class TestALineIsToldOnceEveryAnalystItNamesHeardTheCount:
    def _stated(self, state: dict[str, Any], line: str) -> list[str]:
        now = AgentArgument(agent_name="Mediator", finding="n", contradictions=[line])
        return [said for said, _facts in _ledger_stated_lines(state, AGENTS, now)]  # type: ignore[arg-type]

    def test_an_analyst_that_never_heard_it_is_still_to_be_asked(self) -> None:
        assert self._stated(_told(ONE, ["alpha"]), ONE) == [ONE]
        assert self._stated(_told(ONE, ["alpha"]), BOTH) == []

    def test_a_round_that_did_not_revise_it_told_it_nothing(self) -> None:
        assert self._stated(_told(BOTH, ["alpha"]), BOTH) == []
        assert self._stated(_told(BOTH, ["alpha", "beta"]), BOTH) == [BOTH]

    def test_a_mediation_no_round_followed_told_nobody(self) -> None:
        state = _told(ONE, ["alpha"])
        state["revision_rounds"] = []

        assert self._stated(state, ONE) == []

    def test_a_line_whose_names_were_not_read_asks_for_every_analyst(self) -> None:
        line = "ALPHA reports 3 matches against 0 hits in ev_0007. [blocking: x]"

        assert self._stated(_told(line, ["alpha", "beta"]), line) == []


PAGED = {"strings": [f"s{n}" for n in range(100)], "total": 250, "truncated": True}


class TestAPageSLengthIsNoCount:
    LINE = (
        "[analysts: ALPHA] ALPHA says 100 strings while BETA says 250 strings, ev_0001. "
        "[blocking: x]"
    )

    @pytest.mark.parametrize(
        "structured",
        [
            PAGED,
            {**PAGED, "truncated": False},
            {"strings": PAGED["strings"], "next_offset": 100},
            {"strings": PAGED["strings"], "offset": 50},
        ],
        ids=["truncated", "total", "next", "start"],
    )
    def test_it_is_stated_as_the_page_s_and_settles_nothing(self, structured: Any) -> None:
        ledger = [{"id": "ev_0001", "tool": "strings", "structured": structured}]

        facts = ledger_count_facts([self.LINE], {}, ledger, AGENTS)

        assert "strings = 100 items on this page" in facts[0]
        assert ledger_stated([self.LINE], {}, ledger, AGENTS, facts) == []

    @pytest.mark.parametrize(
        "structured",
        [
            {"strings": PAGED["strings"]},
            {"strings": PAGED["strings"], "total": 100, "truncated": False},
            {"strings": [{"text": "x", "truncated": True}] * 100},
        ],
        ids=["alone", "whole", "a row's own flag"],
    )
    def test_a_whole_list_s_length_is_a_count_as_before(self, structured: Any) -> None:
        ledger = [{"id": "ev_0001", "tool": "strings", "structured": structured}]

        facts = ledger_count_facts([self.LINE], {}, ledger, AGENTS)

        assert ("ev_0001", "strings = 100 items") in fact_atoms(facts)
        assert ledger_stated([self.LINE], {}, ledger, AGENTS, facts)


class TestAnAnalystThatOnlyFiledChangedNoClaim:
    def _record(self, changed: set[str]) -> dict[str, Any]:
        lines = line_round_facts(
            [BOTH],
            [],
            AGENTS,
            AGENTS,
            {},
            lambda name, _ids, _places: name in changed,
            AGENTS,
            {"alpha": ["ev_0099"]},
        )
        return {"lines": lines, "filed": {"alpha": ["ev_0099"]}}

    def test_the_router_counts_it_and_the_mediator_is_told_what_it_did(self) -> None:
        record = self._record(set())

        assert record["lines"][0]["changed"] == ["alpha"]
        said = round_facts_text(record)
        assert "changed a claim of its answer in the round: none." in said
        assert "Entries the round filed: alpha: ev_0099." in said

    def test_a_changed_claim_is_said(self) -> None:
        said = round_facts_text(self._record({"beta"}))

        assert "changed a claim of its answer in the round: beta." in said

    def test_a_record_without_the_key_reads_as_it_did(self) -> None:
        record = self._record(set())
        del record["lines"][0]["claims_changed"]

        assert "changed a claim of its answer in the round: alpha." in round_facts_text(record)


class TestARulingNotReadIsSaidOnceAndQuoted:
    LINES = [f"[analysts: STATIC] STATIC claim {n} is disputed. [blocking: x]" for n in range(1, 5)]

    def _said(self, answer: str) -> list[str]:
        isrs = {"static": _isr("static", 4)}
        return mark_claims(self.LINES, read_rulings(answer, 4), isrs, ["static"], 3).sentences

    def test_each_line_says_what_the_answer_wrote_on_it(self) -> None:
        said = self._said(
            "L1: UPHELD: a\nL1: NOT UPHELD: b\n"
            "L2: PARTIALLY UPHELD: c\nL3 (static claim 3): UPHELD: d"
        )

        assert [s for s in said if "L1" in s] == [
            "The mediator's answer gave two different rulings on blocking line L1; "
            "neither is read, and the claims it names stand with no ruling."
        ]
        (second,) = [s for s in said if "line L2" in s]
        assert "could not read as a ruling" in second
        assert "PARTIALLY UPHELD: c" in second and "gave no ruling" not in second
        (third,) = [s for s in said if "line L3" in s]
        assert "(static claim 3): UPHELD: d" in third and "gave no ruling" not in third
        (fourth,) = [s for s in said if "line L4" in s]
        assert "gave no ruling on it" in fourth

    def test_a_ruling_read_beside_words_on_the_line_is_read(self) -> None:
        rulings = read_rulings("L1 cites ev_0001.\nL1: UPHELD: a", 4)

        assert rulings[1].upheld and rulings.unread == {}

    def test_the_answer_is_read_in_linear_time(self) -> None:
        def reading(n: int) -> Any:
            text = "L1 (" + "* " * n + "\n" + "L2 x\n" * n
            return lambda: read_rulings(text, 4)

        assert_scales(reading, 4000)
