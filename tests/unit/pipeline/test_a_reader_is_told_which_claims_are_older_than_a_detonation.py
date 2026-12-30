"""The readers of a claim are told, once a group, which detonation it was written before.

The sentence says what holds whatever the detonations before returned: an observation the
claim states cannot be of the later one.

The mediator and the judge under an answer's heading, a revising analyst over a peer's report
or the claims quoted of it, a writer of the report over the list of claims and over its
section's own. Without such a claim every one of these inputs is what it was. Every value is
synthetic.
"""

from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import patch

import pytest

from malspark.agents.judge_agent import (
    MEDIATOR_HUMAN_CLOSING,
    JudgeAgent,
    mediation_reports_text,
    verdict_reports_text,
)
from malspark.pipeline import detonations as dt
from malspark.pipeline.detonation_scope import (
    FILE_SCOPE_NOTE,
    MARKED_ABOVE,
    MEDIATION_SCOPE_NOTE,
    WRITER_SCOPE_NOTE,
    answer_mark,
    list_mark,
    note_read,
    note_reported,
)
from malspark.pipeline.state import AgentArgument
from malspark.providers.detonation_requests import ACCEPTED
from malspark.reporting.claims_head import claims_list_lines, claims_scope_line
from malspark.reporting.composer import _SYSTEM, _bundle_text
from malspark.reporting.narrative_agent import claims_in_force_lines
from malspark.schemas.isr_models import AgentISR, ClaimEvidence
from tests.linear_cost import assert_scales_grown
from tests.unit.agents.test_a_first_mediation_asks_for_every_contradiction_now import _judge
from tests.unit.pipeline.test_further_detonations_run_between_steps import _container, _request
from tests.unit.pipeline.test_the_judge_and_the_peers_read_the_answer_in_force import (
    _Analyst,
    _round,
    _state,
)
from tests.unit.reporting.test_every_claim_in_force_is_printed_and_every_writer_sees_it import (
    FLAG,
    FLAGS,
    _author,
    _Model,
)

ALL = (
    "Every claim of this answer was written before detonation 2 was reported: what it says was "
    "or was not observed in this run's sandbox cannot be of that detonation. What is read from "
    "the file itself is tied to no detonation."
)
SOME = ALL.replace("Every claim of this answer was", "Claims 1-3 and 5 were").replace(
    "what it says", "what they say"
)


def _isr(name: str, *older: list[str]) -> AgentISR:
    return AgentISR(
        agent_id=name,
        domain=name,
        claims=[
            ClaimEvidence(
                claim=f"Routine {n} writes value{n}.",
                evidence_ref=f"[ev_{n:04d}]",
                confidence=0.6,
                written_before=before,
            )
            for n, before in enumerate(older, 1)
        ],
    )


D2 = ["d2"]


class TestTheMark:
    def test_an_answer_all_older_is_named_whole_and_a_part_of_one_by_number(self) -> None:
        assert answer_mark(_isr("static", D2, D2)) == ALL
        assert answer_mark(_isr("static", D2, D2, D2, [], D2)) == SOME

    def test_none_older_and_no_answer_say_nothing(self) -> None:
        assert answer_mark(_isr("static", [], [])) == ""
        assert answer_mark(_isr("static")) == "" == answer_mark(None)

    def test_one_its_analyst_had_a_turn_to_read_is_named_only_where_it_is_asked_for(self) -> None:
        isr = _isr("dynamic", D2, D2)
        note_read(isr, D2)
        assert answer_mark(isr) == ""
        assert answer_mark(isr, read_too=True) == ALL

    def test_each_group_names_its_detonations(self) -> None:
        said = answer_mark(_isr("static", ["d2", "d3"], ["d2", "d3"], ["d3"], []))
        assert said.startswith("Claims 1 and 2 were written before detonations 2 and 3 were ")
        assert "this run's sandbox cannot be of those detonations. " in said
        assert "Claim 3 was written before detonation 3 was reported: what it says " in said
        assert "this run's sandbox cannot be of that detonation. " in said
        assert said.count(FILE_SCOPE_NOTE) == 1 and said.endswith(FILE_SCOPE_NOTE)

    def test_only_the_claims_an_excerpt_quotes_are_named(self) -> None:
        isr = _isr("static", D2, D2, D2)
        assert answer_mark(isr, (2,)).startswith("Claim 2 was written before detonation 2 ")
        assert answer_mark(_isr("static", D2, []), (2,)) == ""

    def test_a_claim_of_several_techniques_is_one_number(self) -> None:
        isr = _isr("static", D2, [])
        first = isr.claims[0].model_copy(update={"technique_id": "T1027"})
        second = isr.claims[0].model_copy(update={"technique_id": "T1140"})
        for claim in (first, second):
            claim.note_block(0)
        isr.claims[1].note_block(1)
        isr.claims = [first, second, isr.claims[1]]
        assert answer_mark(isr).startswith("Claim 1 was ")

    def test_a_list_names_each_analyst_s_claims(self) -> None:
        said = list_mark([("static", 1, ("d2",)), ("static", 2, ()), ("triage", 4, ("d2",))])
        assert said.startswith("static claim 1 and triage claim 4 were written before detonation 2")
        assert said.endswith(WRITER_SCOPE_NOTE)
        assert said.count(FILE_SCOPE_NOTE) == 1
        assert list_mark([("static", 2, ())]) == "" == list_mark([])

    def test_a_list_all_older_is_named_whole_without_numbers(self) -> None:
        rows = [("static", 1, ("d2",)), ("triage", 4, ("d2",))]
        said = list_mark(rows)
        assert said == f"{ALL.replace('of this answer', 'in force')} {WRITER_SCOPE_NOTE}"

    def test_a_list_under_the_mark_of_the_claims_in_force_only_names_its_own(self) -> None:
        rows = [("static", 1, ("d2",)), ("triage", 4, ("d2",))]
        older = "written before detonation 2 was reported"
        assert list_mark(rows, above=True) == f"Every claim listed here was {older} {MARKED_ABOVE}."
        assert list_mark([*rows, ("triage", 5, ())], above=True) == (
            f"static claim 1 and triage claim 4 were {older} {MARKED_ABOVE}."
        )

    def test_its_cost_is_linear_in_the_claims(self) -> None:
        assert_scales_grown(lambda n: _isr("static", *([D2, []] * n)), 50, answer_mark)


class TestWhatTheDetonationsBeforeReturned:
    """The sentence counts no detonation before: any of them may have returned nothing."""

    def _mark(self, container: Any) -> str:
        isr = _isr("static", [], [])
        asyncio.run(dt.carry_out(container, {"isr_reports": {"static": isr}}, "negotiation"))
        return answer_mark(isr)

    def test_one_between_that_returned_nothing(self) -> None:
        container = _container()
        _request(container, 1, "dynamic", "-unknown", "d2", ACCEPTED)
        _request(container, 2, "dynamic", "-a", "d3", ACCEPTED)
        assert self._mark(container) == ALL.replace("detonation 2", "detonation 3")
        assert [r.reported for r in container.detonations] == [True, False, True]

    def test_the_job_s_own_that_returned_nothing(self) -> None:
        container = _container()
        container.detonations[0].report = None
        _request(container, 1, "dynamic", "-a", "d2", ACCEPTED)
        assert self._mark(container) == ALL
        assert [r.reported for r in container.detonations] == [False, True]

    def test_three_that_all_reported(self) -> None:
        container = _container()
        _request(container, 1, "dynamic", "-a", "d2", ACCEPTED)
        _request(container, 2, "dynamic", "-b", "d3", ACCEPTED)
        assert self._mark(container) == ALL.replace(
            "detonation 2 was", "detonations 2 and 3 were"
        ).replace("that detonation", "those detonations")

    def test_a_report_the_user_supplied_says_nothing(self) -> None:
        # Its record is the job's own detonation; its provider makes no other.
        container = _container()
        container.detonations[0].report = {"supplied": True}
        assert self._mark(container) == ""


class TestTheMediatorAndTheJudge:
    REPORTS = {"static": "The static text.", "dynamic": "The dynamic text."}

    def _isrs(self, older: list[str]) -> dict[str, AgentISR]:
        return {"static": _isr("static", older, older), "dynamic": _isr("dynamic", [])}

    @pytest.mark.parametrize("text", [mediation_reports_text, verdict_reports_text])
    def test_the_mark_stands_once_under_the_answer_s_heading(self, text: Any) -> None:
        said = text(self.REPORTS, self._isrs(D2))
        assert f"--- STATIC ANALYST ---\n{ALL}\nThe static text." in said
        assert "--- DYNAMIC ANALYST ---\nThe dynamic text." in said
        assert said.count(ALL) == 1
        assert said.replace(f"{ALL}\n", "") == text(self.REPORTS, self._isrs([]))

    def test_a_claim_left_standing_after_its_analyst_read_it_is_marked_for_the_judge(self) -> None:
        isrs = self._isrs(D2)
        note_read(isrs["static"], D2)
        assert mediation_reports_text(self.REPORTS, isrs) == mediation_reports_text(
            self.REPORTS, self._isrs([])
        )
        assert verdict_reports_text(self.REPORTS, isrs) == verdict_reports_text(
            self.REPORTS, self._isrs(D2)
        )

    def test_the_mediator_is_told_what_it_means_only_where_it_reads_one(self) -> None:
        def _asked(older: list[str]) -> list[str]:
            seen: list[list[Any]] = []
            with (
                patch.object(JudgeAgent, "_question_room", return_value=None),
                patch.object(JudgeAgent, "_context_budget", return_value=None),
                patch.object(JudgeAgent, "_built_cap_tokens", return_value=0),
            ):
                asyncio.run(
                    _judge(seen).mediate(
                        reports={"static": "text"},
                        history=[],
                        isr_reports={"static": _isr("static", older)},
                        reputation_asked=True,
                    )
                )
            return [str(getattr(m, "content", m)) for m in seen[0][:2]]

        marked, plain = _asked(D2), _asked([])
        assert marked[0] == plain[0]
        assert marked[1].endswith(MEDIATOR_HUMAN_CLOSING)
        assert marked[1].count(MEDIATION_SCOPE_NOTE) == 1
        assert marked[1].replace(f"{ALL}\n", "").replace(f"{MEDIATION_SCOPE_NOTE} ", "") == plain[1]


class TestARevisingAnalyst:
    LINE = (
        "[analysts: static, network] Network claim 2 [ev_0002] says Routine 2 writes nothing. "
        "[blocking: they differ]"
    )

    def _peers(self, older: list[str], *, named: bool) -> dict[str, str]:
        agents = {name: _Analyst(name) for name in ("static", "network")}
        isrs = {"static": _isr("static", []), "network": _isr("network", older, older)}
        mediation = AgentArgument(
            agent_name="Mediator",
            finding="revise",
            **({"revise": ["static"], "contradictions": [self.LINE]} if named else {}),
        )
        _round(agents, _state(isr_reports=isrs, discussion_history=[mediation]))
        return agents["static"].peers[0]

    def test_a_whole_report_is_headed_by_the_mark(self) -> None:
        plain = self._peers([], named=False)["network"]
        assert self._peers(D2, named=False)["network"] == f"{ALL}\n{plain}"

    def test_an_excerpt_names_the_claims_it_quotes(self) -> None:
        plain, marked = self._peers([], named=True), self._peers(D2, named=True)
        one = ALL.replace("Every claim of this answer", "Claim 2")
        assert "Claim 2 quoted" in plain["network"]
        assert marked["network"] == f"{one}\n{plain['network']}"
        # Still the excerpt the prompt heads as one.
        assert marked["network"].claims == (2,)  # type: ignore[attr-defined]


class TestAWriterOfTheReport:
    def _isrs(self, older: list[str]) -> dict[str, AgentISR]:
        isr = _isr("static", older, older)
        isr.claims[0].claim = FLAGS
        return {"static": isr}

    def _prompt(self, older: list[str], **options: Any) -> str:
        llm = _Model(FLAG)
        _author(llm, self._isrs(older), **options)
        return str(llm.sent[0][1].content)

    def test_a_section_reads_it_over_the_list_and_over_its_own_claims(self) -> None:
        head, _, bundle = self._prompt(D2).partition("The evidence for the cli_flags section")
        assert head.count("Every claim in force was written before detonation 2") == 1
        assert head.count(WRITER_SCOPE_NOTE) == 1 and WRITER_SCOPE_NOTE not in bundle
        named = "static claim 1 was written before detonation 2 was reported"
        assert bundle.count(f"{named} {MARKED_ABOVE}.") == 1
        assert "written before detonation" not in self._prompt([])

    def test_every_writer_is_told_of_a_claim_left_standing_after_its_analyst_read_it(self) -> None:
        unread, read = self._isrs(D2), self._isrs(D2)
        note_read(read["static"], D2)
        assert claims_scope_line(read) == claims_scope_line(unread) != ""
        assert claims_in_force_lines(read) == claims_in_force_lines(unread)
        prompts = []
        for isrs in (read, unread):
            llm = _Model(FLAG)
            _author(llm, isrs)
            prompts.append(str(llm.sent[0][1].content))
        assert prompts[0] == prompts[1]

    def test_the_mark_stands_whole_where_the_head_says_none(self) -> None:
        bundle = {"claims": [{"claim": "x", "written_before": ("static", 1, ("d2",))}]}
        assert WRITER_SCOPE_NOTE in _bundle_text("cli_flags", bundle)
        assert WRITER_SCOPE_NOTE not in _bundle_text("cli_flags", bundle, marked_above=True)

    # The mark takes its room from the list, and what the list leaves is counted with it.
    @pytest.mark.parametrize("long", [False, True])
    def test_a_small_window_holds_the_prompt_with_the_mark_in_it(self, long: bool) -> None:
        isrs = self._isrs(D2)
        if long:
            isrs["static"].claims[0].claim = FLAGS + " It reads the value." * 2_000
        isrs["static"].claims.extend(_isr("static", *([D2, []] * 200)).claims)
        llm = _Model(FLAG)
        _answer, composer = _author(llm, isrs, window_tokens=8_000, output_cap=1000)
        prompt = str(llm.sent[0][1].content)
        assert len(claims_scope_line(isrs)) > 500 and claims_scope_line(isrs) in prompt
        room = composer._room_chars()
        assert room is not None and len(_SYSTEM) + len(prompt) <= room
        if not long:
            # The list gives way, never the section's own claim.
            assert FLAGS in prompt.partition("section follows.")[2]

    def test_a_small_window_keeps_it_where_the_list_gives_way(self) -> None:
        isrs = self._isrs(D2)
        isrs["static"].claims.extend(_isr("static", *([D2] * 700)).claims)
        llm = _Model(FLAG)
        _author(llm, isrs, window_tokens=8_000, output_cap=1000)
        prompt = str(llm.sent[0][1].content)
        assert "more claims of the run are not listed here" in prompt
        head, _, bundle = prompt.partition("The evidence for the cli_flags section")
        assert "Every claim in force was written before detonation 2" in head
        # And over the section's own claims, whichever of them it is shown whole.
        assert "static claim 1 was written before detonation 2 was reported" in bundle

    def test_the_narrative_round_reads_it_over_its_claims(self) -> None:
        marked, plain = (claims_in_force_lines(self._isrs(older)) for older in (D2, []))
        assert "Every claim in force was written before detonation 2" in marked[1]
        assert [marked[0], *marked[2:]] == plain

    def test_a_claim_the_list_leaves_out_is_not_named(self) -> None:
        isrs = self._isrs(D2)
        isrs["static"].claims[0].carried_beside = "claim 2 of the answer the round-1 revision"
        assert len(claims_list_lines(isrs)) == 1
        assert claims_scope_line(isrs).startswith("static claim 2 was ")


def test_a_note_on_the_state_reaches_every_reader() -> None:
    isrs = {"static": _isr("static", []), "triage": _isr("triage", [])}
    note_reported(isrs, "d2")
    texts = {"static": "s", "triage": "t"}
    assert mediation_reports_text(texts, isrs).count(ALL) == 2
    assert claims_scope_line(isrs).startswith("Every claim in force was ")
