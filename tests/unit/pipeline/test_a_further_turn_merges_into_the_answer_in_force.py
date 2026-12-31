"""The turn after a further detonation is merged into the answer in force.

It is a delta, as a debate revision is: a claim it does not write stays, one
it writes again is replaced, one it withdraws goes with its reason, and each
change leaves the record a revision leaves.

Every host, address and sentence here is made up for the test.
"""

from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from langchain_core.messages import AIMessage

from malspark.agents.base_agent import BaseAnalyst, read_claim_blocks
from malspark.pipeline.detonations import (
    FURTHER_TURN_KEY,
    _directive,
    _merged_outcome,
    merged_further_answer,
)
from malspark.pipeline.nodes import make_revision_node, revision_decided_nothing
from malspark.providers.detonation import DetonationRecord
from malspark.schemas.isr_models import (
    AgentISR,
    Artifact,
    Finding,
    OpenQuestion,
    carried_note,
)
from tests.unit.agents.test_a_further_turn_is_told_no_negotiation import NEGOTIATION_WORDS


def _block(sentence: str, number: int) -> str:
    return (
        f"CLAIM {number}: {sentence}\nEVIDENCE: [ev_0001]\nCONFIDENCE: 0.8\nTECHNIQUE: NONE\n---\n"
    )


def _isr(text: str) -> AgentISR:
    isr = AgentISR(agent_id="dynamic", domain="dynamic", claims=read_claim_blocks(text).claims)
    isr.note_answer_text(text)
    return isr


KEY = "The sample writes the Run key value `Qx7Camp`."
HOST = "The sample contacts one.example.net on port 8080."
ADDED = "Started with the password, the sample encrypts the user's files."


def _claims(update: dict) -> list[str]:
    return [c.claim for c in update["isr_reports"]["dynamic"].claims]


def test_a_turn_that_adds_one_claim_keeps_every_other_in_force() -> None:
    answer = _block(ADDED, 3)

    update = merged_further_answer(
        "dynamic", _isr(_block(KEY, 1) + _block(HOST, 2)), _isr(answer), answer
    )

    assert _claims(update) == [KEY, HOST, ADDED]
    report = update["revised_reports"]["dynamic"]
    assert KEY in report and ADDED in report


def test_a_claim_it_withdraws_is_out_with_its_reason_on_the_record() -> None:
    answer = _block(ADDED, 3) + "WITHDRAW CLAIM 2: the second run never connected.\n"

    update = merged_further_answer(
        "dynamic", _isr(_block(KEY, 1) + _block(HOST, 2)), _isr(answer), answer
    )

    assert _claims(update) == [KEY, ADDED]
    said = " ".join(update["revision_replacements"])
    assert "After a further detonation: " in said and "the second run never connected" in said


def test_a_value_it_corrects_is_on_the_record_as_the_further_turn_s() -> None:
    corrected = HOST.replace("8080", "8443")
    answer = _block(corrected, 2)

    update = merged_further_answer(
        "dynamic", _isr(_block(KEY, 1) + _block(HOST, 2)), _isr(answer), answer
    )

    assert _claims(update) == [KEY, corrected]
    (row,) = update["dropped_claims"]
    assert row["missing"] == ["8080"] and row[FURTHER_TURN_KEY] == "true"


def test_a_first_answer_with_nothing_in_force_stands_as_written() -> None:
    answer = _block(ADDED, 1)

    update = merged_further_answer("dynamic", None, _isr(answer), answer)

    assert _claims(update) == [ADDED]
    assert "dropped_claims" not in update


class TestAnAnswerNoClaimIsReadIn:
    IN_FORCE = _block(KEY, 1) + _block(HOST, 2)

    def _turn(self, answer: str) -> tuple[dict, str]:
        in_force = _isr(self.IN_FORCE)
        turn = _isr(answer)
        assert turn.claims == []
        update = merged_further_answer("dynamic", in_force, turn, answer)
        return update, _merged_outcome("dynamic", in_force, turn, update)

    def test_a_placeholder_leaves_every_claim_in_force_and_says_so(self) -> None:
        update, outcome = self._turn("No dynamic data available for sample x.")

        assert _claims(update) == [KEY, HOST]
        assert outcome == "no claim could be read in its answer; the answer in force stands"
        (said,) = update["revision_replacements"]
        assert "The dynamic analyst's further turn holds no claim the platform could read" in said

    def test_what_it_withdraws_goes_with_its_reason(self) -> None:
        update, outcome = self._turn("WITHDRAW CLAIM 2: the second run never connected.\n")

        assert _claims(update) == [KEY]
        assert "the second run never connected" in " ".join(update["revision_replacements"])
        assert outcome.endswith("stands but for 1 claim(s) it withdrew")


class _Analyst(BaseAnalyst):
    """An analyst whose revision is ``answer`` and whose next replies are ``replies``."""

    def __init__(self, answer: str, replies: list[str]) -> None:
        super().__init__(llm=MagicMock(), name="dynamic_r2")
        self.pack_ledger_ids = ["ev_0001"]
        self._budget_records = [{"agent": "dynamic_r2"}]
        self._answer = answer
        self._replies = list(replies)
        self.questions: list[str] = []

    def analyze(self, data: str) -> str:  # pragma: no cover - unused
        return ""

    def revise(self, *args: Any, **kwargs: Any) -> str:  # pragma: no cover - unused
        return ""

    def revise_isr(self, *args: Any, **kwargs: Any) -> tuple[str, AgentISR]:
        return self._answer, self._text_to_isr(self._capture_findings(self._answer), args[-1])

    def _invoke_llm_with_timeout(self, messages: list, timeout: float, **_: Any) -> str:
        self.questions.append(str(messages[-1].content))
        reply = self._replies.pop(0)
        self._record_usage(AIMessage(content=reply))
        return reply


class TestAnAnswerThatOnlyWithdraws:
    """It is whole in the form it is asked for: it is asked nothing and does what it says."""

    WITHDRAWS = "WITHDRAW CLAIM 1: the second run never wrote it.\n"
    # What a question for the whole answer would bring: the claim that stays.
    REPLY = _block(HOST, 2)

    def _analyst(self) -> _Analyst:
        return _Analyst(self.WITHDRAWS, [self.REPLY])

    def test_a_further_turn_takes_the_claim_out_and_says_so(self) -> None:
        analyst, in_force = self._analyst(), _isr(_block(KEY, 1) + _block(HOST, 2))

        with patch("malspark.agents.base_agent.validity_check_available", return_value=True):
            text, turn = analyst.safe_revise_isr("DATA", "OWN", {}, "FB", 0, further_turn=True)
        update = merged_further_answer("dynamic", in_force, turn, text)

        assert analyst.questions == []
        assert not revision_decided_nothing(turn)
        assert _claims(update) == [HOST]
        assert "the second run never wrote it" in " ".join(update["revision_replacements"])
        outcome = _merged_outcome("dynamic", in_force, turn, update)
        assert outcome.endswith("stands but for 1 claim(s) it withdrew")

    def test_a_debate_round_takes_the_claim_out_and_says_so(self) -> None:
        analyst, first = self._analyst(), _block(KEY, 1) + _block(HOST, 2)
        container = MagicMock()
        container.is_mock = False
        container.agent_registry.list_agents.return_value = ["dynamic"]
        container.analyst_keys.return_value = ["dynamic"]
        container.agent_role.side_effect = lambda n: n
        container.config.llm.parallel_analysts = False
        container.get_agent.return_value = analyst
        container.load_chunked.return_value = [MagicMock(content="data")]
        container.load_data.return_value = "data"
        state = {
            "file_hash": "abc",
            "iteration_count": 1,
            "discussion_history": [],
            "reports": {"dynamic": first},
            "isr_reports": {"dynamic": _isr(first)},
        }

        with patch("malspark.agents.base_agent.validity_check_available", return_value=True):
            out = asyncio.run(make_revision_node(container)(state))

        assert analyst.questions == []
        assert _claims(out) == [HOST]
        assert "the second run never wrote it" in " ".join(out["revision_replacements"])
        assert KEY not in out["revised_reports"]["dynamic"].split("withdrew")[0]

    def test_an_answer_that_ended_at_the_output_cap_is_still_asked(self) -> None:
        analyst = self._analyst()

        assert analyst._only_withdraws(self.WITHDRAWS)
        analyst._last_answer_cut = (4096, self.WITHDRAWS)
        assert not analyst._only_withdraws(self.WITHDRAWS)

    @pytest.mark.parametrize("left_out", ["", "EVIDENCE: [ev_0001]\n", "CONFIDENCE: 0.8\n"])
    def test_a_claim_begun_under_words_that_are_no_heading_is_asked_about_and_kept(
        self, left_out: str
    ) -> None:
        later = HOST.replace("one.", "nine.")
        begun = _block(later, 2).replace("CLAIM 2:", "**Corrected finding:**")
        begun = begun.replace(left_out, "")
        analyst = _Analyst("WITHDRAW CLAIM 2: wrong host.\n\n" + begun, [_block(later, 2)])
        in_force = _isr(_block(KEY, 1) + _block(HOST, 2))

        with patch("malspark.agents.base_agent.validity_check_available", return_value=True):
            text, turn = analyst.safe_revise_isr("DATA", "OWN", {}, "FB", 0, further_turn=True)
        update = merged_further_answer("dynamic", in_force, turn, text)

        assert len(analyst.questions) == 1
        assert _claims(update) == [KEY, later]

    @pytest.mark.parametrize(
        "answer",
        [
            WITHDRAWS,
            WITHDRAWS + "\nWITHDRAW CLAIM 2: wrong host.\n",
            WITHDRAWS + "\n| Claim | Status |\n| --- | --- |\n| 1 | withdrawn, no evidence |\n",
            WITHDRAWS + "Confidence: unchanged\n",
            WITHDRAWS + "\n---\nConfidence: unchanged\nTechnique: unchanged\n",
            WITHDRAWS + "The rest of my answer stands.\n",
            WITHDRAWS + "DISPUTES:\n- The overlay is no payload.\nEvidence: [ev_0001]\n",
        ],
    )
    def test_an_answer_that_begins_no_claim_is_asked_nothing(self, answer: str) -> None:
        assert self._analyst()._only_withdraws(answer)

    @pytest.mark.parametrize(
        "answer",
        [
            "WITHDRAW CLAIM 2: Corrected claim: the host is nine.example.",
            "WITHDRAW CLAIM 2: wrong host. **Corrected finding:** the host is nine.example.",
            "WITHDRAW CLAIM 2: wrong host. **Corrected finding:** `nine.example` is the host.",
            "WITHDRAW CLAIM 2: wrong host, it is nine.example.\nEVIDENCE: [ev_0002] nine.example",
            "WITHDRAW CLAIM 2: wrong host, it is nine.example.\n\nCONFIDENCE: 0.8",
            "- WITHDRAW CLAIM 2 \u2014 revised finding \u2014 the host is nine.example.\n",
        ],
    )
    def test_a_corrected_finding_on_the_withdraw_line_is_asked_about_and_kept(
        self, answer: str
    ) -> None:
        later = HOST.replace("one.", "nine.")
        analyst = _Analyst(answer, [_block(later, 2)])
        in_force = _isr(_block(KEY, 1) + _block(HOST, 2))

        with patch("malspark.agents.base_agent.validity_check_available", return_value=True):
            text, turn = analyst.safe_revise_isr("DATA", "OWN", {}, "FB", 0, further_turn=True)
        update = merged_further_answer("dynamic", in_force, turn, text)

        assert len(analyst.questions) == 1
        assert _claims(update) == [KEY, later]

    @pytest.mark.parametrize(
        "reason",
        [
            "the entry was misread",
            "the entry was misread. [ev_0002] lists another process; nothing writes the key.",
            "superseded by claim 1.",
            "superseded: see claim 1",
            "replaced. Claim 1 states it.",
            "superseded; duplicate of claim 1.",
            "superseded: covered by claim 1.",
            "superseded. Now stated in claim 1.",
            "replaced: no entry shows the key.",
            "corrected. The call failed.",
            "corrected finding: see claim 1.",
            "wrong host. Corrected finding: none.",
            "the corrected listing shows no such host.",
            "wrong host.\nCONFIDENCE: unchanged",
        ],
    )
    def test_a_reason_stays_a_reason(self, reason: str) -> None:
        answer = f"WITHDRAW CLAIM 2: {reason}\n"

        assert self._analyst()._only_withdraws(answer)

    def test_a_withdrawal_not_read_exactly_is_still_asked_about(self) -> None:
        analyst = _Analyst("WITHDRAW the first claim, it was misread.", [_block(HOST, 2)])

        with patch("malspark.agents.base_agent.validity_check_available", return_value=True):
            analyst.safe_revise_isr("DATA", "OWN", {}, "FB", 0, further_turn=True)

        assert len(analyst.questions) == 1

    def test_a_withdrawal_of_a_claim_not_in_force_is_recorded_as_such(self) -> None:
        answer = "WITHDRAW CLAIM 9: it was misread.\n"

        update = merged_further_answer("dynamic", _isr(_block(KEY, 1)), _isr(answer), answer)

        assert _claims(update) == [KEY]
        (said,) = [s for s in update["revision_replacements"] if "claim 9" in s]
        assert "withdrew claim 9, which its answer in force does not hold: it was misread" in said
        assert said.endswith("nothing is taken out for it.")

    def test_the_rest_of_the_answer_stays_when_its_last_claim_goes(self) -> None:
        in_force = _isr(_block(KEY, 1)).model_copy(
            update={
                "artifacts": [Artifact(kind="mutexes", value="Qx7Camp")],
                "findings": [Finding(title="A second stage", detail="It is packed.")],
                "open_questions": [
                    OpenQuestion(question="Which host answers?", why_open="needs_sandbox_run")
                ],
                "dissent_items": ["The key is no persistence."],
            }
        )

        update = merged_further_answer("dynamic", in_force, _isr(self.WITHDRAWS), self.WITHDRAWS)

        stands = update["isr_reports"]["dynamic"]
        assert stands.claims == []
        assert [a.value for a in stands.artifacts] == ["Qx7Camp"]
        assert [f.title for f in stands.findings] == ["A second stage"]
        assert [q.question for q in stands.open_questions] == ["Which host answers?"]
        assert stands.dissent_items == ["The key is no persistence."]
        # The withdrawn claim is in no text of the answer that stands.
        assert KEY not in update["revised_reports"]["dynamic"]


def test_a_claim_it_leaves_alone_is_marked_with_the_further_turn() -> None:
    answer = _block(ADDED, 3)

    update = merged_further_answer(
        "dynamic", _isr(_block(KEY, 1) + _block(HOST, 2)), _isr(answer), answer
    )

    kept = update["isr_reports"]["dynamic"].claims[0]
    assert carried_note(kept) == (
        "carried forward: the further turn neither wrote it again nor withdrew it"
    )
    said = " ".join(update["revision_replacements"])
    assert "round-0" not in said and "round-0" not in update["revised_reports"]["dynamic"]


def test_the_turn_is_told_what_its_answer_does_to_the_claims_in_force() -> None:
    record = DetonationRecord(ordinal=2, origin="agent", arguments="--key k1", report={})

    asked = _directive([record])

    assert "Your answer keeps every claim you do not write again, as it is." in asked
    assert "under its own number (CLAIM <n>:)" in asked
    assert asked.endswith("with a line WITHDRAW CLAIM <n>: <reason>.")
    for word in NEGOTIATION_WORDS:
        assert word not in asked, word
