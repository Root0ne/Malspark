"""What an analyst still states after its validation turn stays, and what leaves is recorded.

A claim withdrawn and written again was not given up; a question that did not
fit the window changes nothing of how the others are settled; the artifacts of
the first answer are kept as its open questions are; and a reply to the
report question that is not taken leaves the kept answer as it ended.

Every sentence and value here is made up for the test.
"""

from __future__ import annotations

import logging
from typing import Any
from unittest.mock import MagicMock, patch

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage

from malspark.agents.base_agent import BaseAnalyst, _unwritten_artifacts
from malspark.pipeline.validation import (
    ANALYST_CUT_CODE,
    ANALYST_FEEDBACK_CLOSING_BY_NUMBER,
    RETRY_DROP_KEPT,
    RetryDrops,
    validation_metrics,
)
from malspark.schemas.isr_models import AgentISR, Artifact


def _claim(sentence: str, number: int | None = None, cites: str = "ev_0001") -> str:
    head = "CLAIM:" if number is None else f"CLAIM {number}:"
    return (
        f"{head} {sentence}\nEVIDENCE: [{cites}] strings\nCONFIDENCE: 0.8\nTECHNIQUE: T1027\n---\n"
    )


def _block(n: int, number: int | None = None, cites: str = "ev_0001") -> str:
    return _claim(f"The file carries configuration string number {n}.", number, cites)


# A claim that names no value and no technique.
PLAIN = "CLAIM: {}\nEVIDENCE: [ev_0001] strings\nCONFIDENCE: 0.8\nTECHNIQUE: NONE\n---\n"
# Claim 3 cites an entry this run does not have: it is the one asked about.
FIRST = _block(1) + _block(2) + _block(3, cites="ev_0099")


class _Analyst(BaseAnalyst):
    def __init__(self, replies: list[str]) -> None:
        super().__init__(llm=MagicMock(), name="static_r2")
        self.pack_ledger_ids = ["ev_0001"]
        self._replies = list(replies)
        self.questions: list[str] = []
        self._budget_records = [{"agent": "static_r2"}]

    def analyze(self, data: str) -> str:  # pragma: no cover - unused
        return ""

    def revise(self, *args: Any, **kwargs: Any) -> str:  # pragma: no cover - unused
        return ""

    def _invoke_llm_with_timeout(self, messages: list, timeout: float, **_: Any) -> str:
        self.questions.append(str(messages[-1].content))
        reply = self._replies.pop(0)
        self._record_usage(AIMessage(content=reply))
        return reply


def _check(
    analyst: _Analyst,
    first: str = FIRST,
    *,
    cut: bool = False,
    artifacts: tuple[Artifact, ...] = (),
) -> AgentISR:
    isr = analyst._text_to_isr(first, 0)
    analyst._artifacts_buffer.extend(artifacts)
    if cut:
        analyst._last_answer_cut = (4096, first)
    with (
        patch("malspark.agents.base_agent.validity_check_available", return_value=True),
        patch.object(BaseAnalyst, "_fits_the_window", return_value=not cut),
    ):
        return analyst._validate_isr(isr, "evidence")


def _numbers(isr: AgentISR) -> list[str]:
    return [c.claim[-2:] for c in isr.claims]


def _rows(analyst: _Analyst, record: str) -> list[dict[str, str]]:
    return [row for row in analyst.drain_unparsed_answers() if row.get("record") == record]


class TestAClaimWithdrawnAndWrittenAgain:
    AGAIN = _block(3, number=3) + "WITHDRAW CLAIM 3: the old citation was wrong.\n"

    def test_it_stays_when_no_whole_answer_comes(self) -> None:
        analyst = _Analyst([self.AGAIN])

        result = _check(analyst)

        assert _numbers(result) == ["1.", "2.", "3."]
        assert _rows(analyst, "retry_withdrawn") == []

    def test_it_stays_when_written_again_in_other_words_under_its_number(self) -> None:
        again = _claim("The third string is part of the configuration.", 3)
        analyst = _Analyst([again + "WITHDRAW CLAIM 3: the old wording was wrong.\n"])

        result = _check(analyst)

        assert _numbers(result) == ["1.", "2.", "3."]
        assert _rows(analyst, "retry_withdrawn") == []

    def test_it_stays_when_the_first_answer_is_kept_over_the_whole_one(self) -> None:
        analyst = _Analyst([self.AGAIN, _block(1) + _block(3)])

        result = _check(analyst)

        assert len(analyst.questions) == 2
        assert _numbers(result) == ["1.", "2.", "3."]
        assert _rows(analyst, "retry_withdrawn") == []


class TestAWithdrawalUnderNumbersWrittenAnew:
    # The retry takes claim 2 out and numbers the claims it keeps from 1.
    RENUMBERED = _block(1, 1) + _block(3, 2) + "WITHDRAW CLAIM 2: it was misread.\n"

    def test_it_stands_where_the_whole_answer_leaves_the_claim_out(self) -> None:
        analyst = _Analyst([self.RENUMBERED, _block(1) + _block(3)])

        result = _check(analyst)

        assert "2." not in _numbers(result)
        (row,) = _rows(analyst, "retry_withdrawn")
        assert row["reason"] == "it was misread."

    def test_it_stands_where_no_whole_answer_comes(self) -> None:
        analyst = _Analyst([self.RENUMBERED])

        result = _check(analyst)

        assert "2." not in _numbers(result)
        assert len(_rows(analyst, "retry_withdrawn")) == 1


def test_a_withdrawal_that_is_set_aside_is_on_the_record() -> None:
    again = _claim("The third string is part of the configuration.", 3)
    analyst = _Analyst([again + "WITHDRAW CLAIM 3: the old wording was wrong.\n"])

    result = _check(analyst)

    assert _numbers(result) == ["1.", "2.", "3."]
    (row,) = _rows(analyst, "retry_withdrawal_set_aside")
    assert "still writes it: the claim stands" in row["sentence"]
    metrics = validation_metrics(0, [], unparsed_answers=[row])
    assert [r["reason"] for r in metrics["retry_withdrawals_set_aside"]] == [
        "the old wording was wrong."
    ]
    assert "unparsed_answers" not in metrics


def test_a_claim_withdrawn_as_a_repeat_is_not_stated_by_the_claim_it_repeats() -> None:
    kept = "The routine at 0x401000 decrypts the table with the key 0x5a."
    repeat = "The key 0x5a is what 0x401000 reads the table with."
    first = _claim(kept) + _claim(repeat) + _block(3, cites="ev_0099")
    doubted = _claim(kept, 1) + _claim(kept, 1) + "WITHDRAW CLAIM 2: it repeats claim 1.\n"
    analyst = _Analyst([doubted, _claim(kept) + _block(3) + _block(4)])

    result = _check(analyst, first)

    assert repeat not in [c.claim for c in result.claims]
    (row,) = _rows(analyst, "retry_withdrawn")
    assert row["reason"] == "it repeats claim 1."


def test_a_length_question_that_does_not_fit_leaves_the_drops_to_be_settled() -> None:
    analyst = _Analyst([_block(3) + _block(8) + _block(9), "KEEP C1: it holds\nKEEP C2: it holds"])

    result = _check(analyst, cut=True)

    retry_question, drops_question = analyst.questions
    assert retry_question.rstrip().endswith(ANALYST_FEEDBACK_CLOSING_BY_NUMBER)
    assert "configuration string number 1." in drops_question
    assert sorted(_numbers(result)) == ["1.", "2.", "3.", "8.", "9."]
    assert [row["state"] for row in _rows(analyst, "retry_drop")] == [RETRY_DROP_KEPT] * 2
    (cut,) = [v for v in analyst.validation_findings if v.code == ANALYST_CUT_CODE]
    assert cut.asked is False


def test_the_first_answer_s_artifacts_stay_when_a_whole_retry_is_kept() -> None:
    analyst = _Analyst([_block(1) + _block(2) + _block(3)])

    result = _check(analyst, artifacts=(Artifact(kind="hashes", value="abc"),))

    assert result.claims[2].evidence_ref == "[ev_0001] strings"
    assert [a.value for a in result.artifacts] == ["abc"]


def test_an_artifact_the_retry_corrects_or_writes_again_stands_once() -> None:
    before = [
        Artifact(kind="hashes", label="payload", value="abc"),
        Artifact(kind="iocs", label="first host", value="one.example.net"),
        Artifact(kind="iocs", label="hosts", value="two.example.net"),
        Artifact(kind="iocs", label="hosts", value="three.example.net"),
        Artifact(kind="imports", label="payload", rows=[["one"]]),
    ]
    own = [
        Artifact(kind="hashes", label="payload", value="def"),
        Artifact(kind="iocs", label="the host", value="one.example.net", source="static"),
        Artifact(kind="iocs", label="hosts", value="four.example.net"),
    ]

    # A label two artifacts bear says of neither that it was corrected.
    assert _unwritten_artifacts(before, own) == before[2:]


def test_a_plain_claim_the_retry_words_anew_is_not_asked_about() -> None:
    def isr(*sentences: str) -> AgentISR:
        return _Analyst([])._text_to_isr("".join(PLAIN.format(s) for s in sentences), 0)

    first = isr("The sample is a loader.", "The sample keeps a log.")
    retried = isr("The sample acts as a loader.", "The sample hides its window.")

    drops = BaseAnalyst._with_unwritten_plain_claims(
        first, retried, RetryDrops(claims=(), findings=()), []
    )

    assert [claim.claim for claim, _missing in drops.claims] == ["The sample keeps a log."]


class _Replying:
    def __init__(self, answer: str) -> None:
        self._answer = answer

    async def ainvoke(self, _messages: list[Any], **_kwargs: Any) -> AIMessage:
        return AIMessage(content=self._answer)


class _Nudged(BaseAnalyst):
    """Only the fields the report question touches."""

    def __init__(self, answer: str) -> None:
        self.name = "static"
        self.logger = logging.getLogger("test.kept_answer")
        self.llm = _Replying(answer)
        self.token_ledger = None

    def analyze(self, data: str) -> str:  # pragma: no cover - unused
        return ""

    def revise(self, *args: Any, **kwargs: Any) -> str:  # pragma: no cover - unused
        return ""


class TestAReplyThatIsNotTaken:
    # A report whose second claim stands under a heading that is not read.
    PART = _block(1, 1) + _block(2, 2).replace("CLAIM 2:", "CLAIM 2.")

    def _settled(self, content: str, reply: str) -> tuple[str, _Nudged]:
        analyst = _Nudged(reply)
        analyst._last_answer_cut = (4096, content)
        analyst._last_answer_ended = True
        turns = [
            SystemMessage(content="You are an analyst."),
            HumanMessage(content="Analyse."),
            AIMessage(content=content),
        ]
        return analyst._settle_final_answer(content, turns, 60, 1.0, 40), analyst

    def test_the_report_kept_stays_cut_as_it_was(self) -> None:
        answer, analyst = self._settled(self.PART, _block(1, 1))

        assert answer == self.PART
        assert analyst._last_answer_cut == (4096, self.PART)
        assert analyst._last_answer_ended is True

    def test_so_does_an_answer_that_is_no_report(self) -> None:
        answer, analyst = self._settled("Let me read more:", "I will read more:")

        assert answer == "Let me read more:"
        assert analyst._last_answer_cut == (4096, "Let me read more:")

    def test_a_reply_taken_brings_its_own_ending(self) -> None:
        answer, analyst = self._settled(self.PART, _block(1, 1) + _block(2, 2))

        assert answer == _block(1, 1) + _block(2, 2)
        assert analyst._last_answer_cut is None and analyst._last_answer_ended is False
