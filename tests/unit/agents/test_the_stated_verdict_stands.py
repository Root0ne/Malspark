"""The verdict the judge gave is the verdict the run publishes.

The judge is asked at most twice. Whatever becomes of the second call (an
error, a spend ceiling, an answer that states no verdict), it never replaces a
verdict the first answer stated, nor does a word nobody can read unless that
verdict was Benign and the word is not; the choice between the two is one table. An answer
that states its verdict beside the assessment, beside an object the bundle
cannot hold, on a line of its own or inside a wrapper is read as stated.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from langchain_core.messages import AIMessage

from malspark.agents.judge_agent import (
    AGENT_CEILING_ANSWER,
    SPEND_CEILING_ANSWER,
    VERDICT_AGENT_CEILING_CODE,
    VERDICT_FALLBACK_CODE,
    VERDICT_RETRY_FAILED_CODE,
    VERDICT_TIMEOUT_CODE,
    JudgeAgent,
    JudgeVerdict,
    retry_failed_reason,
    verdict_line_in,
)
from malspark.core.cancellation import JobCancelled
from malspark.core.exceptions import AgentLoopCancelled
from malspark.core.spend import AgentCeilingStop, SpendCeilingStop
from malspark.llm.context_window import CHARS_PER_TOKEN, PROBED, ContextBudget, WindowFact
from malspark.pipeline.outcome import (
    INCONCLUSIVE_VERDICT,
    VERDICT_READ_STATED,
    decide_from_bundle,
    read_stated_verdict,
    stated_confidence,
    verdict_reading,
)
from malspark.schemas.isr_models import AgentISR, ClaimEvidence
from malspark.schemas.judgement import JudgeAssessment, SeverityVerdict, read_assessment
from malspark.schemas.stix_models import Bundle
from tests.linear_cost import assert_scales

MALWARE = {
    "type": "malware",
    "id": "malware--1",
    "name": "x",
    "is_family": False,
    "malware_types": ["dropper"],
}
# No evidence grounds it, so a whole first answer is still asked about once.
UNGROUNDED = {
    "type": "indicator",
    "id": "indicator--1",
    "pattern": "[domain-name:value='evil.example']",
    "pattern_type": "stix",
    "indicator_types": ["malicious-activity"],
}
ASSESSMENT = {
    "verdict": "Malware",
    "confidence": 0.9,
    "severity": {"rating": "High", "rationale": "injects"},
    "malware_category": "loader",
}
FIRST = {"type": "bundle", "x_malspark_assessment": ASSESSMENT, "objects": [MALWARE, UNGROUNDED]}
# A malware object the bundle cannot hold: its required ``is_family`` is no truth value.
REFUSED = {**MALWARE, "is_family": {"no": "truth value"}}
MALWARE_ONLY = {"type": "bundle", "objects": [MALWARE]}
CLAIMS = {
    "static": AgentISR(
        agent_id="static",
        domain="static",
        claims=[
            ClaimEvidence(
                claim="it injects into another process",
                evidence_ref="[ev_0001] capa",
                confidence=0.8,
                technique_id="T1055",
            )
        ],
    )
}


class _Llm:
    """Answers in turn; an answer that is an exception is raised."""

    def __init__(self, *answers: Any) -> None:
        self._answers = list(answers)
        self.calls: list[list[Any]] = []
        # The output cap each call was held to, ``None`` for the model's own.
        self.held: list[int | None] = []

    async def ainvoke(self, messages: list[Any], **kwargs: Any) -> Any:
        self.calls.append(list(messages))
        self.held.append(kwargs.get("max_tokens"))
        answer = self._answers.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        return AIMessage(content=answer if isinstance(answer, str) else json.dumps(answer))


async def _verdict(*answers: Any, judge: JudgeAgent | None = None) -> JudgeVerdict:
    judge = judge or JudgeAgent(_Llm(*answers))  # type: ignore[arg-type]
    return await judge.give_verdict(
        {"static": "loader injecting"},
        [],
        CLAIMS,
        evidence_corpus={"nothing"},
        ledger_ids=["ev_0001"],
        sandbox_report=None,
    )


def _codes(verdict: JudgeVerdict) -> list[str]:
    return [v.code for v in verdict.violations]


def _failure(verdict: JudgeVerdict) -> str:
    (row,) = [v for v in verdict.violations if v.code == VERDICT_RETRY_FAILED_CODE]
    return row.message


def _assert_first_stands(verdict: JudgeVerdict) -> None:
    assert decide_from_bundle(verdict.bundle) == "Malware"
    assert stated_confidence(verdict.bundle) == 0.9
    assert verdict.bundle.x_malspark_assessment.severity.rating == "High"  # type: ignore[union-attr]
    assert verdict.bundle.x_malspark_fallback_verdict is None
    assert not {VERDICT_TIMEOUT_CODE, VERDICT_AGENT_CEILING_CODE, VERDICT_FALLBACK_CODE} & set(
        _codes(verdict)
    )


class TestAnErrorOnTheSecondCall:
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "error", [RuntimeError("503 from the provider"), AgentLoopCancelled("closed")]
    )
    async def test_is_a_failed_retry(self, error: Exception) -> None:
        verdict = await _verdict(FIRST, error)

        _assert_first_stands(verdict)
        assert type(error).__name__ in _failure(verdict)
        # The class of the failure and never its text, which can carry a credential.
        assert str(error) not in _failure(verdict)

    @pytest.mark.asyncio
    async def test_after_a_first_answer_in_prose_the_prose_is_read(self) -> None:
        verdict = await _verdict("Verdict: Malware. It injects.", RuntimeError("503"))

        assert decide_from_bundle(verdict.bundle) == "Malware"
        assert VERDICT_FALLBACK_CODE in _codes(verdict)
        assert "RuntimeError" in _failure(verdict)

    @pytest.mark.asyncio
    async def test_a_cancel_of_the_job_still_stops_the_job(self) -> None:
        with pytest.raises(JobCancelled):
            await _verdict(FIRST, JobCancelled("the operator cancelled"))

    @pytest.mark.asyncio
    async def test_an_error_on_the_first_call_is_still_the_caller_s(self) -> None:
        with pytest.raises(RuntimeError):
            await _verdict(RuntimeError("503"))


class TestTheJobSSpendCeiling:
    SAID = "the job's spend ceiling of 1.0000 USD is reached"

    @pytest.mark.asyncio
    async def test_on_the_second_call_the_first_bundle_stands(self) -> None:
        verdict = await _verdict(FIRST, SpendCeilingStop(self.SAID))

        _assert_first_stands(verdict)
        assert f"it was not made: {self.SAID}" in _failure(verdict)

    @pytest.mark.asyncio
    async def test_met_after_the_second_call_was_sent_it_is_not_called_unmade(self) -> None:
        # A reading turn of the call was answered and the turn after it is refused.
        stop = SpendCeilingStop(self.SAID)
        stop.sent = True

        verdict = await _verdict(FIRST, stop)

        _assert_first_stands(verdict)
        said = _failure(verdict)
        assert f"it was asked and no answer came: {self.SAID}" in said
        assert "it was not made" not in said
        assert retry_failed_reason(verdict.violations) == said

    @pytest.mark.asyncio
    async def test_on_the_first_call_the_analysts_techniques_are_kept(self) -> None:
        verdict = await _verdict(SpendCeilingStop(self.SAID))

        assert decide_from_bundle(verdict.bundle) == INCONCLUSIVE_VERDICT
        assert [o.name for o in verdict.bundle.objects if o.type == "attack-pattern"] == ["T1055"]
        (row,) = [v for v in verdict.violations if v.code == VERDICT_AGENT_CEILING_CODE]
        assert row.message == self.SAID
        assert SPEND_CEILING_ANSWER in verdict.bundle.model_dump_json()

    @pytest.mark.asyncio
    async def test_an_agent_s_own_ceiling_keeps_its_own_mark(self) -> None:
        verdict = await _verdict(AgentCeilingStop("agent judge reached its ceiling", "judge"))

        assert AGENT_CEILING_ANSWER in verdict.bundle.model_dump_json()


class TestARetryInAFullWindow:
    CAP = 8000

    def _judge(self, *answers: Any, left: int) -> tuple[JudgeAgent, _Llm]:
        """A judge whose window leaves its second call ``left`` output tokens."""
        llm = _Llm(*answers)
        judge = JudgeAgent(llm)  # type: ignore[arg-type]

        def _room(fixed_chars: int, cap_tokens: int, rate: float | None = None) -> int:
            del fixed_chars, cap_tokens
            return left * CHARS_PER_TOKEN if llm.calls else 10**6

        judge._question_room = _room  # type: ignore[method-assign]
        judge._output_cap = lambda: SimpleNamespace(tokens=self.CAP)  # type: ignore[method-assign]
        return judge, llm

    @pytest.mark.asyncio
    async def test_without_room_for_an_answer_is_not_sent_and_that_is_recorded(self) -> None:
        judge, llm = self._judge(FIRST, FIRST, left=100)
        verdict = await _verdict(judge=judge)

        assert len(llm.calls) == 1
        assert verdict.retries == 0
        _assert_first_stands(verdict)
        assert "leaves no room for an answer" in _failure(verdict)

    @pytest.mark.asyncio
    async def test_a_first_answer_in_prose_is_read_when_none_follows(self) -> None:
        judge, llm = self._judge("Verdict: Malware. It injects.", left=0)
        verdict = await _verdict(judge=judge)

        assert len(llm.calls) == 1
        assert decide_from_bundle(verdict.bundle) == "Malware"
        assert VERDICT_FALLBACK_CODE in _codes(verdict)

    @pytest.mark.asyncio
    async def test_with_less_room_than_the_cap_is_sent_held_to_it(self) -> None:
        judge, llm = self._judge("I cannot tell.", FIRST, left=2000)
        verdict = await _verdict(judge=judge)

        assert llm.held == [None, 2000]
        _assert_first_stands(verdict)
        assert VERDICT_RETRY_FAILED_CODE not in _codes(verdict)

    @pytest.mark.asyncio
    async def test_with_the_whole_cap_free_is_sent_as_ever(self) -> None:
        judge, llm = self._judge(FIRST, FIRST, left=self.CAP)
        verdict = await _verdict(judge=judge)

        assert llm.held == [None, None]
        assert VERDICT_RETRY_FAILED_CODE not in _codes(verdict)

    @pytest.mark.asyncio
    async def test_the_room_is_what_the_learned_window_leaves(self) -> None:
        probe, sent = self._judge("I cannot tell.", FIRST, left=self.CAP)
        await _verdict(judge=probe)
        size = sum(len(m.content) for m in sent.calls[1])
        judge, llm = self._judge("I cannot tell.", FIRST, left=0)
        del judge._question_room

        def _budget() -> ContextBudget:
            window = size // CHARS_PER_TOKEN + 2000 if llm.calls else 10**6
            return ContextBudget(WindowFact(window, PROBED, "test"))

        judge._context_budget = _budget  # type: ignore[method-assign]
        await _verdict(judge=judge)

        assert llm.held[0] is None
        assert llm.held[1] in (1999, 2000)

    @pytest.mark.asyncio
    async def test_the_cap_the_spend_ceiling_admits_is_never_raised(self) -> None:
        """A retry that reads evidence grows after it was found to fit."""
        judge, llm = self._judge("I cannot tell.", FIRST, left=0)
        left = iter([2000, 500])
        judge._output_left = lambda turns, **_: next(left)  # type: ignore[method-assign]
        judge._spend_admits = lambda *_args, **_kwargs: 600  # type: ignore[method-assign]
        await _verdict(judge=judge)

        assert llm.held == [600, 600]


class TestARetryThatStatesNoVerdict:
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "retry",
        [
            {"type": "bundle", "objects": []},
            {"type": "bundle", "objects": [MALWARE]},
            {
                "type": "bundle",
                "x_malspark_assessment": {"severity": {"rating": "High", "rationale": "r"}},
                "objects": [MALWARE],
            },
        ],
    )
    async def test_never_replaces_one_that_states_it(self, retry: dict[str, Any]) -> None:
        verdict = await _verdict(FIRST, retry)

        _assert_first_stands(verdict)
        assert "no verdict" in _failure(verdict)

    @pytest.mark.asyncio
    async def test_nor_one_the_words_of_a_first_answer_that_was_no_bundle_state(self) -> None:
        verdict = await _verdict("Verdict: Malware. It injects.", "I cannot tell.")

        assert decide_from_bundle(verdict.bundle) == "Malware"
        assert VERDICT_FALLBACK_CODE in _codes(verdict)
        assert _codes(verdict).count(VERDICT_RETRY_FAILED_CODE) == 1

    @pytest.mark.asyncio
    async def test_a_word_nobody_can_read_is_no_verdict_to_keep(self) -> None:
        """The later bundle is the judge's correction, and its objects decide."""
        written = {**MALWARE_ONLY, "x_malspark_assessment": {"verdict": "Not malware"}}
        verdict = await _verdict(written, MALWARE_ONLY)

        assert decide_from_bundle(verdict.bundle) == "Malware"
        assert VERDICT_RETRY_FAILED_CODE not in _codes(verdict)


class TestARetryInAWordNobodyCanRead:
    @staticmethod
    def _stating(verdict: Any) -> dict[str, Any]:
        return {**FIRST, "x_malspark_assessment": {**ASSESSMENT, "verdict": verdict}}

    @pytest.mark.asyncio
    @pytest.mark.parametrize("word", ["Malware (loader)", "unknown", "Not malware"])
    async def test_never_displaces_a_readable_verdict(self, word: str) -> None:
        verdict = await _verdict(FIRST, self._stating(word))

        _assert_first_stands(verdict)
        assert repr(word) in _failure(verdict)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("nothing", [[], {}, None, "", "null", "N/A"])
    async def test_a_field_left_without_an_answer_states_nothing(self, nothing: Any) -> None:
        verdict = await _verdict(FIRST, self._stating(nothing))

        _assert_first_stands(verdict)
        assert "no verdict" in _failure(verdict)

    @pytest.mark.asyncio
    async def test_a_readable_one_replaces_it(self) -> None:
        verdict = await _verdict(self._stating("Not malware"), FIRST)

        _assert_first_stands(verdict)
        assert VERDICT_RETRY_FAILED_CODE not in _codes(verdict)

    @pytest.mark.asyncio
    async def test_of_two_readable_ones_the_later_is_the_judge_s(self) -> None:
        verdict = await _verdict(FIRST, self._stating("Benign"))

        assert decide_from_bundle(verdict.bundle) == "Benign"
        assert VERDICT_RETRY_FAILED_CODE not in _codes(verdict)


class TestAVerdictOnlyTheRetryStates:
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "retry",
        [
            "Verdict: Malware. It injects.",
            {"type": "bundle", "x_malspark_assessment": ASSESSMENT, "objects": "none"},
        ],
        ids=["prose", "JSON that is no bundle"],
    )
    @pytest.mark.parametrize("objects", [[], [MALWARE]], ids=["over nothing", "over an object"])
    async def test_is_published(self, retry: Any, objects: list[Any]) -> None:
        verdict = await _verdict({"type": "bundle", "objects": objects}, retry)

        assert decide_from_bundle(verdict.bundle) == "Malware"
        # The word goes into the first bundle, whose objects stand.
        assert verdict.bundle.x_malspark_fallback_verdict is None
        assert [o.type for o in verdict.bundle.objects] == ["malware"] * len(objects)
        assert "verdict.assessment_relocated" in verdict.fed_back
        assert VERDICT_RETRY_FAILED_CODE not in _codes(verdict)

    @pytest.mark.asyncio
    async def test_the_objects_of_the_first_do_not_outvote_it(self) -> None:
        verdict = await _verdict({"type": "bundle", "objects": [MALWARE]}, "Verdict: Benign.")

        assert decide_from_bundle(verdict.bundle) == "Benign"

    @pytest.mark.asyncio
    async def test_what_the_retry_states_with_it_goes_along(self) -> None:
        verdict = await _verdict(MALWARE_ONLY, {"bundle": FIRST})

        _assert_first_stands(verdict)
        assert VERDICT_RETRY_FAILED_CODE not in _codes(verdict)
        assert [o.type for o in verdict.bundle.objects] == ["malware"]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("word", ["Not malware", None], ids=["unreadable", "none"])
    async def test_the_first_s_confidence_is_not_the_retry_s(self, word: str | None) -> None:
        """A number put on another word or on none belongs to no verdict."""
        first = {**MALWARE_ONLY, "x_malspark_assessment": {**ASSESSMENT, "verdict": word}}
        verdict = await _verdict(first, "Verdict: Malware.")

        assert decide_from_bundle(verdict.bundle) == "Malware"
        assert stated_confidence(verdict.bundle) is None
        assert verdict.bundle.x_malspark_assessment.severity.rating == "High"  # type: ignore[union-attr]


class TestAVerdictOnlyTheFirstStates:
    @pytest.mark.asyncio
    async def test_goes_into_the_retry_s_bundle(self) -> None:
        cut = json.dumps(FIRST)[:-40]
        verdict = await _verdict(cut, MALWARE_ONLY)

        _assert_first_stands(verdict)
        assert [o.type for o in verdict.bundle.objects] == ["malware"]
        assert "verdict.assessment_relocated" in verdict.fed_back
        assert VERDICT_RETRY_FAILED_CODE not in _codes(verdict)
        # Checked again with the verdict in it.
        assert "verdict.unstated" not in _codes(verdict)


# The answers the judge can give, by what they are. Each whole one carries an
# indicator the run saw, named after the turn that wrote it, and one it did not
# see, which is asked about and dropped.
_SEEN = "[domain-name:value='seen.example']"


def _whole(turn: str, assessment: Any, *objects: dict[str, Any], **beside: Any) -> str:
    seen = {**UNGROUNDED, "id": "indicator--2", "name": turn, "pattern": _SEEN}
    bundle: dict[str, Any] = {"type": "bundle", "objects": [*objects, seen, UNGROUNDED], **beside}
    if assessment is not None:
        bundle["x_malspark_assessment"] = assessment
    return json.dumps(bundle)


def _cut(assessment: dict[str, Any]) -> str:
    """An answer its output cap ended after the assessment closed."""
    written = json.dumps({"type": "bundle", "x_malspark_assessment": assessment})
    return written[:-1] + ', "objects": [{"type": "malw'


def _said(verdict: str, confidence: float, **more: Any) -> dict[str, Any]:
    return {"verdict": verdict, "confidence": confidence, **more}


def _answers(turn: str) -> dict[str, Any]:
    # Each of the three JSON answers that are no bundle contradicts itself, so
    # that the judge is asked about it.
    wrapped = _said("Benign", 0.7, severity={"rating": "High", "rationale": "r"})
    alone = _said("Malware", 0.6, malware_category="benign")
    beside = {"x_malspark_assessment": {"malware_category": "benign"}, "verdict": "Malware"}
    return {
        "whole malware": _whole(turn, _said("Malware", 0.9), MALWARE),
        "whole suspicious": _whole(turn, _said("Suspicious", 0.9)),
        "whole benign": _whole(turn, _said("Benign", 0.9)),
        "whole unreadable": _whole(turn, _said("Malicious", 0.9)),
        "silent malware": _whole(turn, None, MALWARE),
        "silent indicator": _whole(turn, None),
        "silent empty": json.dumps({"type": "bundle", "objects": []}),
        "field line": "Verdict: Malware. It injects.",
        "sentence": "After all this the verdict is Benign.",
        "prose": "I need more time.",
        "cut after": _cut(_said("Suspicious", 0.8)),
        "cut before": '{"type": "bundle", "objects": [{"type": "malw',
        "wrapped": json.dumps({"bundle": {"x_malspark_assessment": wrapped, "objects": []}}),
        "alone": json.dumps({"x_malspark_assessment": alone}),
        "bare": json.dumps({"type": "bundle"}),
        "top level": json.dumps({"verdict": "Malware"}),
        "timeout": TimeoutError("no answer"),
        "error": RuntimeError("503"),
        "empty": "",
        "leaf unread": _cut(_said("Malware", 85)),
        "top level alone": json.dumps({"type": "bundle", **beside}),
        "word for assessment": _whole(turn, "Malware", MALWARE),
        "unreadable top level": _whole(turn, None, MALWARE, verdict="Malicious"),
    }


# What the run publishes, by the first answer (the row) and the second (the
# column, in the order of ``_answers``): the verdict's letter, the tenth of its
# confidence ("-" for none) and whose objects: the first's (f), the second's
# (s), a fallback's over the text (t) or none (0).
_STANDS = {
    "whole malware": """
        M9s S9s B9s M9f M9f M9f M9f  M9f M9f M9f S8t M9f B7t M6t M9f M9f  M9f M9f
        M9f M-t M9f M9f M9f""",
    "whole suspicious": """
        M9s S9s B9s S9f S9f S9f S9f  S9f S9f S9f S8t S9f B7t M6t S9f S9f  S9f S9f
        S9f M-t S9f S9f S9f""",
    "whole benign": """
        M9s S9s B9s S-s B9f B9f B9f  B9f B9f B9f S8t B9f B7t M6t B9f B9f  B9f B9f
        B9f M-t B9f M-s S-s""",
    "whole unreadable": """
        M9s S9s B9s S-s M-s S-s S-0  M-f S-f S-f S8f S-f B7f M6f S-f M-f  S-f S-f
        S-f M-f M-f M-s S-s""",
    "silent malware": """
        M9s S9s B9s S-s M-s S-s S-0  M-f M-f M-f S8f M-f B7f M6f M-f M-f  M-f M-f
        M-f M-f M-f M-s S-s""",
    "silent indicator": """
        M9s S9s B9s S-s M-s S-s S-0  M-f S-f S-f S8f S-f B7f M6f S-f M-f  S-f S-f
        S-f M-f M-f M-s S-s""",
    "silent empty": """
        M9s S9s B9s S-s M-s S-s S-0  M-0 S-0 S-0 S80 S-0 B70 M60 S-0 M-0  S-0 S-0
        S-0 M-0 M-0 M-s S-s""",
    "field line": """
        M9s S9s B9s M-s M-s M-s M-0  M-t B-t M-t S8t M-t B7t M6t M-t M-t  M-t M-t
        M-t M-t M-t M-s M-s""",
    "sentence": """
        M9s S9s B9s S-s M-s S-s S-0  M-t B-t S-t S8t S-t B7t M6t S-t S-t  S-t S-t
        S-t M-t M-t M-s S-s""",
    "prose": """
        M9s S9s B9s S-s M-s S-s S-0  M-t B-t S-t S8t S-t B7t M6t S-t S-t  S-t S-t
        S-t M-t M-t M-s S-s""",
    "cut after": """
        M9s S9s B9s S8s S8s S8s S80  M-t B-t S8t S8t S8t B7t M6t S8t S8t  S8t S8t
        S8t M-t S8t S8s S8s""",
    "cut before": """
        M9s S9s B9s S-s M-s S-s S-0  M-t B-t S-t S8t S-t B7t M6t S-t S-t  S-t S-t
        S-t M-t M-t M-s S-s""",
    "wrapped": """
        M9s S9s B9s S-s B7s B7s B70  M-t B-t B7t S8t B7t B7t M6t B7t B7t  B7t B7t
        B7t M-t B7t M-s S-s""",
    "alone": """
        M9s S9s B9s M6s M6s M6s M60  M-t B-t M60 S8t M60 B7t M60 M60 M60  M60 M60
        M60 M-t M60 M6s M6s""",
    "bare": """
        M9s S9s B9s S-s M-s S-s S-0  M-t B-t S-t S8t S-t B7t M60 S-0 S-t  S-0 S-0
        S-0 M-t M-0 M-s S-s""",
    "top level": """
        M9s S9s B9s M-s M-s M-s M-0  M-t B-t M-t S8t M-t B7t M6t M-t M-t  M-t M-t
        M-t M-t M-t M-s M-s""",
    "leaf unread": """
        M9s S9s B9s M-s M-s M-s M-0  M-t B-t M-t S8t M-t B7t M6t M-t M-t  M-t M-t
        M-t M-t M-t M-s M-s""",
    "top level alone": """
        M9s S9s B9s M-s M-s M-s M-0  M-t B-t M-0 S8t M-0 B7t M60 M-0 M-0  M-0 M-0
        M-0 M-t M-0 M-s M-s""",
    "word for assessment": """
        M9s S9s B9s S-s M-s S-s S-0  M-f M-f M-f S8f M-f B7f M6f M-f M-f  M-f M-f
        M-f M-f M-f M-s S-s""",
    "unreadable top level": """
        M9s S9s B9s S-s M-s S-s S-0  M-f S-f S-f S8f S-f B7f M6f S-f M-f  S-f S-f
        S-f M-f M-f M-s S-s""",
}


async def _published(first: Any, second: Any) -> str:
    """What the run publishes of the two answers, as ``_STANDS`` writes it."""
    llm = _Llm(first, second)
    verdict = await JudgeAgent(llm).give_verdict(  # type: ignore[arg-type]
        {"static": "loader injecting"},
        [],
        CLAIMS,
        evidence_corpus={"seen.example"},
        ledger_ids=["ev_0001"],
        sandbox_report=None,
    )
    assert len(llm.calls) == 2
    names = {getattr(o, "name", None) for o in verdict.bundle.objects}
    if verdict.bundle.x_malspark_fallback_verdict is not None:
        whose = "t"
    else:
        whose = "f" if "first" in names else "s" if "second" in names else "0"
    confidence = stated_confidence(verdict.bundle)
    tenth = "-" if confidence is None else str(round(confidence * 10))
    return f"{decide_from_bundle(verdict.bundle)[0]}{tenth}{whose}"


class TestWhichOfTheTwoAnswersStands:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("first", list(_STANDS))
    async def test_is_one_table(self, first: str) -> None:
        answer = _answers("first")[first]
        seconds = _answers("second")
        found = {kind: await _published(answer, second) for kind, second in seconds.items()}

        assert found == dict(zip(seconds, _STANDS[first].split(), strict=True))

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("first", "second", "stands"),
        [
            pytest.param("silent malware", "Verdict: Malicious.", "M-f", id="unreadable prose"),
            pytest.param("silent malware", '{"verdict": "Malicious"}', "M-f", id="unreadable JSON"),
            pytest.param(
                "silent malware", "Verdict: Malware.\nVerdict: Benign.", "M-f", id="two verdicts"
            ),
            pytest.param("field line", "silent malware", "M-s", id="prose, then a silent bundle"),
            pytest.param("Verdict: pending.", "silent malware", "M-s", id="no word, then a bundle"),
            pytest.param("field line", "whole unreadable", "M-s", id="prose, then no word"),
            pytest.param("silent malware", "alone", "M6f", id="an assessment alone"),
            pytest.param("silent malware", "bare", "M-f", id="a bundle without objects"),
            pytest.param(
                "silent malware",
                '{"type": "bundle", "verdict": "Malicious"}',
                "M-f",
                id="without objects, unreadable",
            ),
            pytest.param(
                "silent malware",
                'Final verdict:\n```json\n{"type": "bundle", "objects": [',
                "M-f",
                id="a fence after the label",
            ),
            pytest.param(
                'Final verdict:\n```json\n{"type": "bundle", "objects": [',
                "silent malware",
                "M-s",
                id="a fence after the label first",
            ),
            pytest.param(
                "silent malware",
                '{"type": "bundle", "objects": [{"description": "A note.\nVerdict: Benign.\n',
                "M-f",
                id="a line inside the bundle's strings",
            ),
            pytest.param(
                "silent malware", '{"verdict": "Benign (low)"}', "M-f", id="a qualified value"
            ),
            pytest.param("cut after", "Verdict: Benign.", "B-t", id="cut, then another verdict"),
            pytest.param("cut after", "sentence", "B-t", id="cut, then another in a sentence"),
            pytest.param(
                "silent indicator",
                "I cannot confirm that the\nverdict is malware.",
                "S-f",
                id="a wrapped sentence",
            ),
        ],
    )
    async def test_where_the_words_are_not_what_they_seem(
        self, first: str, second: str, stands: str
    ) -> None:
        answers, others = _answers("first"), _answers("second")

        assert await _published(answers.get(first, first), others.get(second, second)) == stands


UNREAD_LEAF = _cut(_said("Malware", 85))
WRAPPED_UNREAD_LEAF = {
    "bundle": {"type": "bundle", "x_malspark_assessment": _said("Malware", 85), "objects": []}
}
SILENT = "it answered a bundle that states no verdict"


class TestALeafThatCouldNotBeRead:
    """It keeps its row whichever answer stands, or gives the verdict that does."""

    @staticmethod
    def _rows(verdict: JudgeVerdict) -> list[tuple[str, bool]]:
        code = "verdict.assessment_unreadable"
        return [(v.path, v.asked) for v in verdict.violations if v.code == code]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("first", "second"),
        [
            pytest.param(UNREAD_LEAF, TimeoutError("no answer"), id="a timeout"),
            pytest.param(UNREAD_LEAF, RuntimeError("503"), id="a call error"),
            pytest.param(UNREAD_LEAF, SpendCeilingStop("the ceiling is reached"), id="a ceiling"),
            pytest.param(UNREAD_LEAF, "", id="an empty answer"),
            pytest.param(UNREAD_LEAF, "I need more time.", id="prose"),
            pytest.param(UNREAD_LEAF, MALWARE_ONLY, id="put into the retry's bundle"),
            pytest.param(MALWARE_ONLY, UNREAD_LEAF, id="put into the first bundle"),
            pytest.param(FIRST, UNREAD_LEAF, id="the retry stands"),
        ],
    )
    async def test_is_recorded_once_as_not_asked(self, first: Any, second: Any) -> None:
        verdict = await _verdict(first, second)

        assert decide_from_bundle(verdict.bundle) == "Malware"
        assert stated_confidence(verdict.bundle) is None
        assert self._rows(verdict) == [("x_malspark_assessment.confidence", False)]

    @pytest.mark.asyncio
    async def test_is_recorded_where_the_retry_was_not_sent(self) -> None:
        judge = JudgeAgent(_Llm(UNREAD_LEAF))  # type: ignore[arg-type]
        judge._output_left = lambda turns, **_: 0  # type: ignore[method-assign]
        verdict = await _verdict(judge=judge)

        assert verdict.retries == 0
        assert self._rows(verdict) == [("x_malspark_assessment.confidence", False)]

    @pytest.mark.asyncio
    async def test_one_the_judge_was_shown_is_not_called_unasked(self) -> None:
        verdict = await _verdict(WRAPPED_UNREAD_LEAF, MALWARE_ONLY)

        assert decide_from_bundle(verdict.bundle) == "Malware"
        assert self._rows(verdict) == [("x_malspark_assessment.confidence", True)]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("first", "second"),
        [(UNREAD_LEAF, FIRST), (UNREAD_LEAF, "Verdict: Benign."), (FIRST, "I need more time.")],
        ids=["another bundle", "another line", "none unread"],
    )
    async def test_of_an_answer_nothing_is_taken_from_is_not_recorded(
        self, first: Any, second: Any
    ) -> None:
        assert self._rows(await _verdict(first, second)) == []

    @pytest.mark.asyncio
    @pytest.mark.parametrize("own", [True, False], ids=["its own value", "none of its own"])
    @pytest.mark.parametrize("retry_gives", [True, False], ids=["the retry gives", "the first"])
    async def test_is_absent_only_where_the_bundle_holds_no_value(
        self, own: bool, retry_gives: bool
    ) -> None:
        """The verdict goes into a bundle that may state that field itself."""
        gives = _cut({"verdict": "Malware", "severity": "none"})
        severity = {"severity": {"rating": "High", "rationale": "injects"}}
        takes = {**MALWARE_ONLY, "x_malspark_assessment": severity if own else {}}
        verdict = await _verdict(*((takes, gives) if retry_gives else (gives, takes)))

        assessment = verdict.bundle.x_malspark_assessment
        assert assessment is not None and assessment.verdict == "Malware"
        assert (assessment.severity is not None) is own
        assert self._rows(verdict) == ([] if own else [("x_malspark_assessment.severity", False)])

    @pytest.mark.asyncio
    @pytest.mark.parametrize("given", [True, False], ids=["supplied", "not supplied"])
    @pytest.mark.parametrize("retry_gives", [True, False], ids=["the retry gives", "the first"])
    async def test_is_not_called_absent_where_the_other_answer_supplies_it(
        self, given: bool, retry_gives: bool
    ) -> None:
        """The bundle that takes the verdict wrote the leaf itself, and nobody can read it."""
        severity = {"severity": {"rating": "High", "rationale": "injects"}}
        gives = _cut(_said("Malware", 0.8, **(severity if given else {})))
        takes = {**MALWARE_ONLY, "x_malspark_assessment": {"severity": "none"}}
        verdict = await _verdict(*((takes, gives) if retry_gives else (gives, takes)))

        assessment = verdict.bundle.x_malspark_assessment
        assert assessment is not None and assessment.verdict == "Malware"
        assert (assessment.severity is not None) is given
        # The first answer's leaf was put to the judge; the retry's was not.
        absent = [("x_malspark_assessment.severity", retry_gives)]
        assert self._rows(verdict) == ([] if given else absent)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("retry_gives", [True, False], ids=["the retry gives", "the first"])
    @pytest.mark.parametrize(
        ("path", "leaf"),
        [
            ("family.evidence_ids", {"family": {"name": "Qakbot", "evidence_ids": 5}}),
            ("severity.rationale", {"severity": {"rating": "High", "rationale": 5}}),
        ],
    )
    async def test_an_empty_default_is_no_value(
        self, path: str, leaf: dict[str, Any], retry_gives: bool
    ) -> None:
        """A list or a text the schema fills in empty is still a leaf left absent."""
        gives = _cut({"verdict": "Malware", **leaf})
        verdict = await _verdict(*((MALWARE_ONLY, gives) if retry_gives else (gives, MALWARE_ONLY)))

        assert self._rows(verdict) == [(f"x_malspark_assessment.{path}", False)]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("own", [True, False], ids=["the first's own", "the retry's"])
    async def test_a_confidence_of_zero_is_a_value(self, own: bool) -> None:
        """The retry's number goes with its verdict, whatever the first wrote there."""
        first = {**MALWARE_ONLY, "x_malspark_assessment": {"confidence": 85}}
        gives = _cut({"verdict": "Malware"} if own else _said("Malware", 0.0))
        verdict = await _verdict(first, gives)

        assert stated_confidence(verdict.bundle) == (None if own else 0.0)
        absent = [("x_malspark_assessment.confidence", True)]
        assert self._rows(verdict) == (absent if own else [])

    @pytest.mark.asyncio
    async def test_is_a_degradation_reason_of_the_run(self) -> None:
        from malspark.agents.judge_postprocess import ASSESSMENT_UNREADABLE_REASON
        from malspark.pipeline.nodes import make_judge_node
        from malspark.schemas.evidence import EvidenceCounter
        from tests.unit.pipeline.test_a_fallback_verdict_assesses_nothing import _Container, _state

        container = _Container(EvidenceCounter())
        judge = container.get_judge_agent(role="judge")
        judge.give_verdict = AsyncMock(
            return_value=await _verdict(UNREAD_LEAF, TimeoutError("no answer"))
        )
        update = await make_judge_node(container)(_state())

        assert (
            f"{ASSESSMENT_UNREADABLE_REASON}: x_malspark_assessment.confidence"
            in update["degradation_reasons"]
        )


class TestAWordInPlaceOfTheAssessment:
    """Nobody can read it as the judge's verdict: a first Benign gives way to any but Benign."""

    @staticmethod
    def _bundle(word: Any) -> dict[str, Any]:
        return {**MALWARE_ONLY, "x_malspark_assessment": word}

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "first",
        [{**FIRST, "x_malspark_assessment": _said("Benign", 0.9)}, "Verdict: Benign."],
        ids=["a bundle", "a line"],
    )
    @pytest.mark.parametrize("word", ["Malware", "Suspicious", "Not malware", ["Malware"]])
    async def test_a_first_benign_gives_way(self, first: Any, word: Any) -> None:
        verdict = await _verdict(first, self._bundle(word))

        assert decide_from_bundle(verdict.bundle) == "Malware"
        assert stated_confidence(verdict.bundle) is None
        assert VERDICT_RETRY_FAILED_CODE not in _codes(verdict)

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("first", "confidence"),
        [
            ({**FIRST, "x_malspark_assessment": _said("Benign", 0.9)}, 0.9),
            ("Verdict: Benign.", None),
        ],
        ids=["a bundle", "a line"],
    )
    @pytest.mark.parametrize("objects", [[MALWARE], [UNGROUNDED]], ids=["malware", "indicator"])
    @pytest.mark.parametrize(
        "word",
        [
            "Benign",
            "**benign**.",
            ["Benign"],
            ["Benign", 0.9],
            [["Benign"]],
            ["Benign", ["benign"]],
        ],
    )
    async def test_a_benign_said_twice_is_benign(
        self, first: Any, confidence: float | None, objects: list[Any], word: Any
    ) -> None:
        retry = {**self._bundle(word), "objects": objects}
        verdict = await _verdict(first, retry)

        assert decide_from_bundle(verdict.bundle) == "Benign"
        assert stated_confidence(verdict.bundle) == confidence
        # The word is named: as how the retry failed, or under the verdict put over it.
        code = VERDICT_RETRY_FAILED_CODE if confidence else "verdict.unrecognised"
        (row,) = [v for v in verdict.violations if v.code == code]
        assert "where x_malspark_assessment takes an object" in row.message

    @pytest.mark.asyncio
    @pytest.mark.parametrize("first", ["Verdict: Benign.", _said("Benign", 0.9)])
    @pytest.mark.parametrize("value", [0.9, 0, 1, True, False, [0.9], [True, 3]])
    async def test_a_number_is_no_word_and_is_said_to_be_there(
        self, first: Any, value: Any
    ) -> None:
        whole = {**FIRST, "x_malspark_assessment": first}
        verdict = await _verdict(first if isinstance(first, str) else whole, self._bundle(value))

        assert decide_from_bundle(verdict.bundle) == "Benign"
        code = "verdict.unrecognised" if isinstance(first, str) else VERDICT_RETRY_FAILED_CODE
        (row,) = [v for v in verdict.violations if v.code == code]
        said = json.dumps(value, separators=(",", ":"))
        assert f"writes {said} where x_malspark_assessment takes an object" in row.message

    @pytest.mark.asyncio
    @pytest.mark.parametrize("first", ["Verdict: Benign.", _said("Benign", 0.9)])
    @pytest.mark.parametrize("value", [[["N/A"]], [{"confidence": 0.9}]])
    async def test_what_writes_no_verdict_there_is_nothing(self, first: Any, value: Any) -> None:
        whole = {**FIRST, "x_malspark_assessment": first}
        retry = self._bundle(value)
        verdict = await _verdict(first if isinstance(first, str) else whole, retry)

        assert decide_from_bundle(verdict.bundle) == "Benign"
        assert "verdict.unrecognised" not in _codes(verdict)
        if not isinstance(first, str):
            assert SILENT in _failure(verdict)

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "value",
        [
            ["Malware", 0.9],
            [{"label": "Malware"}, 0.9],
            [[1, "bad"]],
            ["Benign", "Malware"],
            ["Benign", 0.9, "not sure"],
            [{"was": "Benign"}, 0.9],
            ["Benign", False],
            [["Benign"], [True, 0.9]],
        ],
    )
    async def test_a_list_that_holds_text_is_one(self, value: Any) -> None:
        first = {**FIRST, "x_malspark_assessment": _said("Benign", 0.9)}
        verdict = await _verdict(first, self._bundle(value))

        assert decide_from_bundle(verdict.bundle) == "Malware"

    @pytest.mark.asyncio
    @pytest.mark.parametrize("nothing", ["N/A", None, [], {}, [{"malware_category": "loader"}]])
    async def test_a_field_left_without_one_does_not_displace_it(self, nothing: Any) -> None:
        first = {**FIRST, "x_malspark_assessment": _said("Benign", 0.9)}
        verdict = await _verdict(first, self._bundle(nothing))

        assert decide_from_bundle(verdict.bundle) == "Benign"
        assert SILENT in _failure(verdict)

    @pytest.mark.asyncio
    async def test_another_first_verdict_stands_and_the_word_is_named(self) -> None:
        verdict = await _verdict(FIRST, self._bundle("Benign"))

        _assert_first_stands(verdict)
        assert "it writes 'Benign' where x_malspark_assessment takes an object" in _failure(verdict)


class TestTheRetrySOwnWordUnderAnotherVerdict:
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("written", "named"),
        [
            ({"verdict": "Not malware"}, "states the verdict 'Not malware', which is not one of"),
            ("Benign", "writes 'Benign' where x_malspark_assessment takes an object"),
        ],
        ids=["an unknown word", "a word for the assessment"],
    )
    async def test_is_named_in_the_row_and_recorded(self, written: Any, named: str) -> None:
        published: list[dict[str, Any]] = []
        retry = {**MALWARE_ONLY, "x_malspark_assessment": written}
        judge = JudgeAgent(_Llm("Verdict: Malware. It injects.", retry))  # type: ignore[arg-type]
        judge._container = MagicMock(event_sink=lambda kind, data: published.append(data))
        # The stand-in container knows no window: the retry is sent.
        judge._output_left = lambda turns, **_: None  # type: ignore[method-assign]
        verdict = await _verdict(judge=judge)

        assert decide_from_bundle(verdict.bundle) == "Malware"
        (row,) = [v for v in verdict.violations if v.code == "verdict.unrecognised"]
        assert named in row.message
        assert row.asked is False
        (put,) = [d for d in published if d.get("code") == "verdict.assessment_relocated"]
        assert named in put["message"]

    @pytest.mark.asyncio
    async def test_a_retry_that_writes_none_has_no_such_row(self) -> None:
        verdict = await _verdict("Verdict: Malware. It injects.", MALWARE_ONLY)

        assert decide_from_bundle(verdict.bundle) == "Malware"
        assert "verdict.unrecognised" not in _codes(verdict)


class TestHowARetryFailedIsSaid:
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("second", "said"),
        [
            ({"type": "bundle", "verdict": "Malware"}, "it answered a bundle without objects"),
            ({"type": "bundle"}, "it answered a bundle without objects"),
            ("", "it answered with no text"),
            (" \n", "it answered with no text"),
            ("I need more time.", "it answered with text that is not a JSON bundle"),
            ({"verdict": "Malware"}, "it answered JSON that is not a bundle"),
            ({"type": "bundle", "x_malspark_assessment": "Malware"}, "it writes 'Malware' where"),
        ],
    )
    @pytest.mark.parametrize("first", ["whole", "Verdict: Benign."])
    async def test_in_what_it_answered(self, first: str, second: Any, said: str) -> None:
        benign = {**FIRST, "x_malspark_assessment": _said("Benign", 0.9)}
        verdict = await _verdict(benign if first == "whole" else first, second)

        assert decide_from_bundle(verdict.bundle) == "Benign"
        assert said in _failure(verdict)


CONDITION = "If the verdict is malware, I need a malware object."


class TestAStatementInAnotherForm:
    """ "If the verdict is ..." names a verdict; it neither displaces an answer nor stands in."""

    @pytest.mark.asyncio
    async def test_does_not_displace_what_the_first_wrote(self) -> None:
        first = {**MALWARE_ONLY, "x_malspark_assessment": {"verdict": "Not malware"}}
        verdict = await _verdict(first, "I did not say the verdict is malware.")

        assert decide_from_bundle(verdict.bundle) == INCONCLUSIVE_VERDICT
        assert read_stated_verdict(verdict.bundle).written == "Not malware"

    @pytest.mark.asyncio
    @pytest.mark.parametrize("first", [CONDITION, {"answer": CONDITION}])
    @pytest.mark.parametrize("failed", [RuntimeError("503"), TimeoutError("no answer")])
    async def test_does_not_stand_in_for_a_retry_that_failed(
        self, first: Any, failed: Exception
    ) -> None:
        verdict = await _verdict(first, failed)

        assert decide_from_bundle(verdict.bundle) == INCONCLUSIVE_VERDICT
        # Nothing the first answer stated was kept, and the row does not say so.
        assert "states no verdict that could be read" in _failure(verdict)

    @pytest.mark.asyncio
    async def test_a_silent_bundle_replaces_it(self) -> None:
        verdict = await _verdict(
            "I cannot conclude the verdict is malware.", {"type": "bundle", "objects": []}
        )

        assert decide_from_bundle(verdict.bundle) == INCONCLUSIVE_VERDICT

    @pytest.mark.asyncio
    async def test_a_word_nobody_can_read_is_named_where_the_json_writes_it(self) -> None:
        verdict = await _verdict(MALWARE_ONLY, {"verdict": "Malicious"})

        assert "'Malicious'" in _failure(verdict)

    @pytest.mark.parametrize(
        ("text", "word"),
        [
            ("Verdict: Malware", "Malware"),
            ("**Verdict**: Malware. It injects.", "Malware"),
            ("- **Final verdict:** *benign*", "Benign"),
            ("## 3. Our overall verdict = suspicious;", "Suspicious"),
            ("> The final verdict - Malware", "Malware"),
            ('I looked again.\n  My verdict \u2014 "Malware".\nThat is all.', "Malware"),
            ("Verdict: Malware.\nVerdict: malware", "Malware"),
            ("Verdict: `Malware`", "Malware"),
            ("- `Verdict`: `benign`. It is signed.", "Benign"),
            ("`Verdict: Malware.`", "Malware"),
            ('{"type": "bundle", "objects": []}\nVerdict: Benign.', "Benign"),
            ("```json\n{}\n```\nVerdict: Benign.", "Benign"),
            ("Verdict: Malware.\nVerdict: Benign.", None),
            ("Verdict: Malicious.", None),
            ("Verdict:\nMalware", None),
            ("Verdict: Malware (loader)", None),
            ("Verdict: malware, or is it benign?", None),
            ("Verdict: malware?", None),
            ("Verdict: malware-free.", None),
            ("Verdict: not malware.", None),
            ("Verdict: Malware.exe was dropped", None),
            ("The verdict is Malware.", None),
            ("I looked again. Verdict: Malware.", None),
            ("Previous verdict: Benign.", None),
            ("Verdict: `malware`-free", None),
            ("Verdict: `Malware`.exe was dropped", None),
            ("Verdict: `not malware`", None),
            ("```Verdict: Benign.```", None),
            ("```\nVerdict: Benign.\n```", None),
            ('{"note": "read this:\nVerdict: Benign.\n"}', None),
            ('{"objects": [{"note": "cut\nVerdict: Benign.\n', None),
            ('{"objects": []} Verdict: Benign.', None),
        ],
    )
    def test_only_a_field_line_outside_the_json_states_one(
        self, text: str, word: str | None
    ) -> None:
        assert verdict_line_in(text) == word

    @pytest.mark.parametrize(
        ("unit", "size"),
        [
            ("- ", 3_000_000),
            ("1. ", 3_000_000),
            ("verdict: ", 1_000_000),
            ("` ", 3_000_000),
            ("Verdict: malware\n", 20_000),
            ("```\n", 100_000),
            ("{ ", 1_500_000),
            ('{"a": "b"} ', 20_000),
        ],
    )
    def test_the_text_is_read_in_linear_time(self, unit: str, size: int) -> None:
        def _read(size: int) -> Any:
            text = unit * size
            return lambda: verdict_line_in(text)

        assert_scales(_read, size)


class TestAVerdictInTheTextAroundTheBundle:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("word", ["Malware", "Benign"])
    async def test_is_read_into_a_bundle_that_states_none(self, word: str) -> None:
        answer = f"Verdict: {word}.\n{json.dumps(MALWARE_ONLY)}"
        verdict = await _verdict(answer, answer)

        assert decide_from_bundle(verdict.bundle) == word
        assert "verdict.assessment_relocated" in verdict.fed_back
        assert "verdict.unstated" not in _codes(verdict)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("said", ["Verdict: Benign.\nVerdict: Suspicious.", CONDITION])
    async def test_two_words_or_another_form_leave_it_as_it_is(self, said: str) -> None:
        answer = f"{said}\n{json.dumps(MALWARE_ONLY)}"
        verdict = await _verdict(answer, answer)

        assert decide_from_bundle(verdict.bundle) == "Malware"
        assert "verdict.unstated" in _codes(verdict)

    @pytest.mark.asyncio
    async def test_the_bundle_s_own_readable_verdict_wins(self) -> None:
        verdict = await _verdict(f"Verdict: Benign.\n{json.dumps(FIRST)}", FIRST)

        assert decide_from_bundle(verdict.bundle) == "Malware"


LOOSE_SEVERITY = SeverityVerdict.model_construct(rating=5, rationale=None)
FAMILY = {"name": "Qakbot", "confidence": 0.4, "evidence_ids": ["ev_0001"]}


class TestTheAssessmentAVerdictIsPutInto:
    """A fresh object of the parts, each as it was: nothing is refused, folded or lost."""

    @pytest.mark.parametrize("word", ["Malware", " malware.", "Not malware", ["Malware"], 1, True])
    @pytest.mark.parametrize(
        ("own", "stood_in"),
        [
            pytest.param(None, None, id="no assessment at all"),
            pytest.param({"verdict": "Malicious", "confidence": 0.9}, None, id="its own number"),
            pytest.param({}, _said("Malware", 0.0), id="a confidence of zero"),
            pytest.param({}, _said("Malware", 85), id="a confidence nobody can read"),
            pytest.param({"severity": {"rating": "Catastrophic"}}, {}, id="an unknown rating"),
            pytest.param({}, {"severity": LOOSE_SEVERITY}, id="a severity never validated"),
            pytest.param({"family": FAMILY}, {"malware_category": "loader"}, id="a part of each"),
            pytest.param({"family": FAMILY}, {"family": {"name": "x"}}, id="a family in both"),
            pytest.param({"malware_category": ""}, {"malware_category": ""}, id="empty text"),
            pytest.param({"note": "a"}, {"other": "b"}, id="a key the schema has no field for"),
        ],
    )
    def test_is_what_a_copy_with_the_parts_put_over_it_would_be(
        self, own: dict[str, Any] | None, stood_in: dict[str, Any] | None, word: Any
    ) -> None:
        def _read(written: dict[str, Any] | None) -> JudgeAssessment | None:
            if written is None or "severity" not in written:
                return None if written is None else read_assessment(written)[0]
            return JudgeAssessment(**written)

        before, giver = _read(own), _read(stood_in)
        bundle = Bundle(objects=[], x_malspark_assessment=before)
        held = None if before is None else before.model_dump(warnings=False)
        given = {k: v for k, v in dict(giver or {}).items() if v is not None}
        copied = (before or JudgeAssessment()).model_copy(
            update={"confidence": None, **given, "verdict": word}
        )

        row = JudgeAgent._put_verdict(bundle, word, "elsewhere", giver)

        put = bundle.x_malspark_assessment
        assert type(put) is JudgeAssessment and put is not before
        # The parts themselves, not equal ones: nothing was read again.
        assert all(value is getattr(copied, name) for name, value in put)
        assert put.model_dump(warnings=False) == copied.model_dump(warnings=False)
        assert before is None or before.model_dump(warnings=False) == held
        assert row.code == "verdict.assessment_relocated"

    def test_names_every_field_of_the_schema(self) -> None:
        full = JudgeAssessment(
            verdict="Suspicious",
            severity={"rating": "High"},
            malware_category="loader",
            family=FAMILY,
            confidence=0.5,
        )
        assert set(JudgeAssessment.model_fields) == full.model_fields_set
        bundle = Bundle(objects=[])

        JudgeAgent._put_verdict(bundle, "Malware", "elsewhere", full)

        put = bundle.x_malspark_assessment
        assert put is not None
        assert put.model_dump() == {**full.model_dump(), "verdict": "Malware"}


class TestAVerdictStatedBesideTheAssessment:
    @pytest.mark.asyncio
    async def test_beside_an_object_the_schema_refused(self) -> None:
        answer = {"type": "bundle", "verdict": "Malware", "objects": [REFUSED]}
        verdict = await _verdict(answer, answer)

        assert decide_from_bundle(verdict.bundle) == "Malware"
        assert verdict_reading(verdict.bundle) == VERDICT_READ_STATED
        assert "verdict.assessment_relocated" in verdict.fed_back
        # Read before the answer is checked: it is never told it states none.
        assert "verdict.unstated" not in {*verdict.fed_back, *_codes(verdict)}

    @pytest.mark.asyncio
    async def test_as_an_object_it_is_read_for_its_own_verdict(self) -> None:
        answer = {"type": "bundle", "verdict": {"verdict": "Malware"}, "objects": []}
        verdict = await _verdict(answer, answer)

        assert decide_from_bundle(verdict.bundle) == "Malware"
        assert verdict_reading(verdict.bundle) == VERDICT_READ_STATED

    @pytest.mark.asyncio
    async def test_an_object_without_one_leaves_the_bundle_s_objects_deciding(self) -> None:
        answer = {"type": "bundle", "verdict": {"label": "Benign"}, "objects": [MALWARE]}
        verdict = await _verdict(answer, answer)

        assert decide_from_bundle(verdict.bundle) == "Malware"
        assert "verdict.unstated" in _codes(verdict)

    @pytest.mark.asyncio
    async def test_it_is_a_statement_a_silent_retry_does_not_replace(self) -> None:
        answer = {"type": "bundle", "verdict": "Malware", "objects": [REFUSED]}
        verdict = await _verdict(answer, {"type": "bundle", "objects": []})

        assert decide_from_bundle(verdict.bundle) == "Malware"

    @pytest.mark.asyncio
    async def test_a_readable_one_wins_over_an_unreadable_word_in_the_assessment(self) -> None:
        answer = {
            "type": "bundle",
            "verdict": "Malware",
            "x_malspark_assessment": {"verdict": "Malicious", "confidence": 0.9},
            "objects": [],
        }
        verdict = await _verdict(answer, answer)

        assert decide_from_bundle(verdict.bundle) == "Malware"
        # The number was given for the other word.
        assert stated_confidence(verdict.bundle) is None

    @pytest.mark.asyncio
    async def test_the_assessment_s_own_verdict_wins(self) -> None:
        answer = {**FIRST, "verdict": "Benign", "objects": [MALWARE]}
        verdict = await _verdict(answer, answer)

        assert decide_from_bundle(verdict.bundle) == "Malware"

    @pytest.mark.asyncio
    async def test_a_word_nobody_knows_is_not_guessed_at(self) -> None:
        answer = {"type": "bundle", "verdict": "Not malware", "objects": [MALWARE]}
        verdict = await _verdict(answer, answer)

        assert decide_from_bundle(verdict.bundle) == INCONCLUSIVE_VERDICT


class TestABundleWithoutObjects:
    @pytest.mark.asyncio
    async def test_is_an_empty_set(self) -> None:
        answer = {"type": "bundle", "x_malspark_assessment": {**ASSESSMENT, "verdict": "Benign"}}
        verdict = await _verdict(answer, answer)

        assert verdict.bundle.x_malspark_fallback_verdict is None
        assert verdict_reading(verdict.bundle) == VERDICT_READ_STATED
        assert decide_from_bundle(verdict.bundle) == "Benign"
        assert VERDICT_FALLBACK_CODE not in _codes(verdict)

    @pytest.mark.asyncio
    async def test_one_that_only_says_it_is_a_bundle_is_too(self) -> None:
        verdict = await _verdict({"type": "bundle"}, {"type": "bundle"})

        assert verdict.bundle.x_malspark_fallback_verdict is None
        assert decide_from_bundle(verdict.bundle) == INCONCLUSIVE_VERDICT


class TestAnAnswerWrappedInAnotherObject:
    """JSON that is not the bundle is read as the text it is, with what it states."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("answer", "confidence"),
        [
            ({"bundle": FIRST}, 0.9),
            ({"name": "x", "arguments": FIRST}, 0.9),
            ({"answer": "Verdict: Malware. It injects."}, None),
        ],
        ids=["under a key", "a tool call", "prose"],
    )
    async def test_its_verdict_is_published(
        self, answer: dict[str, Any], confidence: float | None
    ) -> None:
        verdict = await _verdict(answer, answer)

        assert decide_from_bundle(verdict.bundle) == "Malware"
        assert VERDICT_FALLBACK_CODE in _codes(verdict)
        assert stated_confidence(verdict.bundle) == confidence

    @pytest.mark.asyncio
    @pytest.mark.parametrize("word", ["Malicious", "Malware"])
    async def test_a_verdict_beside_the_wrapped_bundle_does_not_hide_it(self, word: str) -> None:
        answer = {"verdict": word, "bundle": FIRST}
        verdict = await _verdict(answer, answer)

        assert decide_from_bundle(verdict.bundle) == "Malware"
        assert stated_confidence(verdict.bundle) == 0.9

    @pytest.mark.asyncio
    async def test_a_retry_that_is_a_verdict_alone_does_not_cost_the_first_bundle(self) -> None:
        verdict = await _verdict(FIRST, {"verdict": "Malware"})

        _assert_first_stands(verdict)
        assert "malware" in [o.type for o in verdict.bundle.objects]
        assert "not a bundle" in _failure(verdict)

    @pytest.mark.asyncio
    async def test_a_silent_retry_does_not_replace_it(self) -> None:
        verdict = await _verdict({"bundle": FIRST}, {"type": "bundle", "objects": []})

        assert decide_from_bundle(verdict.bundle) == "Malware"
        # Its verdict stands in the retry's bundle: the retry did not fail.
        assert VERDICT_RETRY_FAILED_CODE not in _codes(verdict)
        assert "verdict.assessment_relocated" in verdict.fed_back


class TestWhenNoAnswerStatesAVerdict:
    @pytest.mark.asyncio
    async def test_an_object_set_that_decides_nothing_is_inconclusive(self) -> None:
        answer = {"type": "bundle", "objects": []}
        verdict = await _verdict(answer, answer)

        assert decide_from_bundle(verdict.bundle) == INCONCLUSIVE_VERDICT

    @pytest.mark.parametrize(
        ("kinds", "decided"),
        [(["malware"], "Malware"), (["indicator"], "Suspicious"), (["note"], "Suspicious")],
    )
    def test_an_object_set_that_decides_keeps_deciding(
        self, kinds: list[str], decided: str
    ) -> None:
        bundle = SimpleNamespace(objects=[SimpleNamespace(type=kind) for kind in kinds])

        assert decide_from_bundle(bundle) == decided
