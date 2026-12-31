"""``reporting.verdict_grounds``: asked at the start of the report node, changing nothing else.

The judge is the platform's own over a scripted model, so what is compared is every request it
sent and everything the judge node and the report node leave on the state.
"""

from __future__ import annotations

import asyncio
import json
import re
import time
import uuid
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, Mock, patch

import pytest
from langchain_core.messages import AIMessage, SystemMessage
from pydantic import BaseModel

from malspark.agents.judge_agent import JudgeAgent
from malspark.core.spend import SpendCeilingStop
from malspark.pipeline.nodes import grounds_of, make_judge_node, make_report_node
from malspark.pipeline.stopped_run import partial_report, stopped_run_summary
from malspark.pipeline.validation import EntryTexts, ValidationTally
from malspark.reporting.verdict_grounds import (
    GROUNDS_CALL,
    GROUNDS_SYSTEM,
    NOT_YET,
    UNREADABLE,
    Record,
    ask_for_grounds,
)
from malspark.schemas.evidence import EvidenceCounter
from tests.unit.agents.test_the_judges_calls_may_read_the_ledger import _bundle_json
from tests.unit.pipeline.test_degraded_mode_at_the_judge_node import _Container, _state
from tests.unit.pipeline.test_the_report_node_lists_the_claims_its_body_leaves_out import (  # noqa: F401
    container as reporting_container,
)
from tests.unit.pipeline.test_what_is_served_is_the_final_report import _state as _report_state

# The state's second entry is a listing that calls the function the ground names.
HOLDS = {
    "says": 'Its code calls "WriteProcessMemory".',
    "entries": ["ev_0002"],
    "shows": "{ WriteProcessMemory(); }",
    "points": "harm",
}
AGAINST = {
    **HOLDS,
    "says": 'It has a function "FUN_00007777".',
    "shows": "void FUN_00007777(void)",
    "points": "harmless",
}
WRONG = {**HOLDS, "says": 'Its code calls "OpenOtherThing".'}
# What the run measures of itself, which differs between any two runs.
MEASURED = ("duration", "seconds", "tokens", "stage", "generated", "time", "created", "modified")


@pytest.fixture
def reporting(request: pytest.FixtureRequest) -> Any:
    return request.getfixturevalue("reporting_container")


# An answer that never comes.
HANGS: Any = object()


class _Llm:
    """Answers the verdict with prose first, then the bundle; the grounds from a list."""

    def __init__(self, *grounds: Any) -> None:
        self.grounds = list(grounds)
        self.calls: list[list[tuple[str, str]]] = []

    async def ainvoke(self, messages: list[Any], **_kwargs: Any) -> Any:
        said = [(type(one).__name__, str(one.content)) for one in messages]
        self.calls.append(said)
        if said[0][1] == GROUNDS_SYSTEM:
            answer = self.grounds.pop(0)
            if isinstance(answer, BaseException):
                raise answer
            if answer is HANGS:
                await asyncio.Event().wait()
            if isinstance(answer, AIMessage):
                return answer
            return AIMessage(content=json.dumps({"answers": answer}))
        verdicts = [one for one in self.calls if one[0][1] == said[0][1]]
        return AIMessage(content="It is harmful." if len(verdicts) == 1 else _bundle_json())

    def asked(self) -> list[list[tuple[str, str]]]:
        return [one for one in self.calls if one[0][1] == GROUNDS_SYSTEM]

    def others(self) -> list[list[tuple[str, str]]]:
        return [one for one in self.calls if one[0][1] != GROUNDS_SYSTEM]


def _judged(on: bool, *grounds: Any) -> tuple[dict[str, Any], _Llm, Any]:
    """What the judge node leaves, the model, and the report node's container."""
    container = _Container(EvidenceCounter())
    llm = _Llm(*grounds)
    judge = JudgeAgent(llm=llm)  # type: ignore[arg-type]
    judge.evidence_counter = EvidenceCounter()
    container._judge_agent_cache["judge"] = judge
    container.config.reporting.verdict_grounds = on
    # The ids an export mints, the same in every run.
    minted = (uuid.UUID(int=number, version=4) for number in range(1, 10_000))
    with patch("uuid.uuid4", side_effect=lambda: next(minted)):
        left = asyncio.run(make_judge_node(container)(_state([])))
    return left, llm, container


def _merged(left: dict[str, Any]) -> dict[str, Any]:
    """The run's state once the judge node has returned ``left``."""
    judged = _state([])
    ledger = [one.model_dump(mode="json") for one in judged["evidence_ledger"]]
    ledger += left["evidence_ledger"]
    return {**_report_state(), **judged, **left, "evidence_ledger": ledger}


def _writer(writes: Any) -> Any:
    """A narrator or a composer that calls ``writes`` and writes nothing."""
    writer = MagicMock(degradations=[], unwritten="", llm=None, token_ledger=None)
    writer.validation_tally = ValidationTally()
    writer.round_timeout.return_value = None
    writer.generate = writer.compose = writes
    return writer


def _reported(
    reporting: Any,
    left: dict[str, Any],
    judging: Any,
    within: float | None = None,
    cancel_once: Any = None,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """The state the report node is handed, and what it leaves; ``None`` where it is stopped
    after ``within`` seconds. The job is cancelled as soon as ``cancel_once`` says so."""

    async def run() -> Any:
        task = asyncio.create_task(node(state))  # type: ignore[arg-type]
        while cancel_once is not None and not task.done():
            await asyncio.sleep(0.01)
            if cancel_once():
                task.cancel()
                break
        return await asyncio.wait_for(task, within)

    reporting.config.reporting.verdict_grounds = judging.config.reporting.verdict_grounds
    reporting.grounds_to_ask = getattr(judging, "grounds_to_ask", None)
    reporting.get_judge_agent.return_value = judging._judge_agent_cache["judge"]
    reporting.report_in_progress = None
    reporting.get_evidence_corpus.return_value = None
    state = _merged(left)
    stage = next(step for step in reporting.active_profile().stages if step.kind == "report")
    node = make_report_node(reporting, stage=stage, announces=False)
    try:
        return state, asyncio.run(run())
    except TimeoutError:
        return state, None


def _both(reporting: Any, on: bool, *grounds: Any) -> tuple[dict[str, Any], dict[str, Any], _Llm]:
    """What the judge node and then the report node leave, and the model."""
    left, llm, judging = _judged(on, *grounds)
    _held, result = _reported(reporting, left, judging)
    assert result is not None
    return left, result, llm


def _same(value: Any) -> Any:
    """``value`` without what the run measures of itself and the grounds' own keys."""
    if isinstance(value, dict):
        return {
            key: _same(held)
            for key, held in value.items()
            if key != "verdict_grounds" and not any(word in str(key) for word in MEASURED)
        }
    if isinstance(value, (list, tuple)):
        return [_same(one) for one in value]
    if isinstance(value, BaseModel):
        return _same(value.model_dump(mode="json"))
    if isinstance(value, Mock):
        return "a stand-in"
    return value


def _numbered(value: Any) -> str:
    """``value`` as text, each id an export mints as the number of its first place."""
    ids: dict[str, str] = {}
    text = json.dumps(_same(value), sort_keys=True)
    text = re.sub(r"\d{4}-\d\d-\d\dT[\d:.]+(?:Z|\+00:00)", "a time", text)
    return re.sub(
        r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}",
        lambda found: ids.setdefault(found.group(), f"id {len(ids)}"),
        text,
    )


ANSWERS: dict[str, tuple[Any, ...]] = {
    "grounds that hold": ([HOLDS],),
    "grounds against it alone": ([AGAINST], []),
    "a ground that fails twice": ([WRONG], [WRONG]),
    "an answer that states another verdict": (
        [{**AGAINST, "verdict": "Benign", "severity": "None", "confidence": 0}],
        [],
    ),
    "no answer": (RuntimeError("the connection was lost"),),
    "an answer with no JSON": (AIMessage(content="It rests on the strings."),),
}


class TestTheVerdictCannotMove:
    def test_the_judge_node_asks_nothing_and_leaves_the_same(self) -> None:
        """A run stopped while the question waits has its verdict in the state."""
        off, llm_off, _off = _judged(False)
        on, llm_on, _on = _judged(True, HANGS)
        assert llm_on.calls == llm_off.calls and len(llm_on.calls) >= 2
        assert off.keys() == on.keys()
        for key in off:
            assert _same(on[key]) == _same(off[key]), key
        assert "verdict_grounds" not in off["run_summary"]
        assert on["run_summary"]["verdict_grounds"] == {"answered": False, "why": NOT_YET}

    @pytest.mark.parametrize("grounds", ANSWERS.values(), ids=ANSWERS)
    def test_the_report_rounds_are_handed_the_same(
        self, reporting: Any, monkeypatch: Any, grounds: Any
    ) -> None:
        handed: list[Any] = []

        async def written(report: Any, *args: Any, **kwargs: Any) -> None:
            kwargs.pop("evidence")
            handed.append(_same([report.model_dump(mode="json"), args, kwargs]))

        async def checked(_agent: Any, report: Any, **kwargs: Any) -> Any:
            kwargs.pop("evidence_texts")
            handed.append(_same([report.model_dump(mode="json"), kwargs]))
            raise RuntimeError("no more is needed")

        reporting.get_narrative_agent.return_value = _writer(written)
        reporting.get_report_composer.return_value = _writer(written)
        reporting.config.reporting.statement_check = "question"
        monkeypatch.setattr("malspark.reporting.statement_round.check_statements", checked)

        _left, off, _llm = _both(reporting, False)
        given = handed.copy()
        handed.clear()
        _left, on, llm = _both(reporting, True, *grounds)
        assert llm.asked()
        assert len(given) == 3 and handed == given
        assert on.keys() == off.keys() and "verdict_grounds" not in str(off)
        for key in ("stix_bundle_extended", "malware_report"):
            assert _numbered(on[key]) == _numbered(off[key]), key


class TestAStoppedRunKeepsItsVerdict:
    @pytest.mark.parametrize("ends", ["the job's time ends", "the job is cancelled"])
    def test_while_the_question_hangs(self, reporting: Any, ends: str) -> None:
        cancelled = ends == "the job is cancelled"
        left, llm, judging = _judged(True, HANGS)
        if cancelled:
            with pytest.raises(asyncio.CancelledError):
                _reported(reporting, left, judging, cancel_once=llm.asked)
        else:
            _held, result = _reported(reporting, left, judging, within=1.0)
            assert result is None
        assert llm.asked()
        assert left["final_decision"] == "Malware"
        state = _merged(left)
        note = "the run was stopped"
        summary = stopped_run_summary(state, reporting, note=note)
        report = partial_report(state, reporting, note=note)
        assert report is not None and report["verdict"] == "Malware"
        for said in (summary, report["run_summary"]):
            assert said["verdict_grounds"] == {"answered": False, "why": NOT_YET}
        assert "verdict_grounds" not in report

    def test_one_stopped_after_the_answer_says_so_in_both_records(self, reporting: Any) -> None:
        left, _llm, judging = _judged(True, [HOLDS])

        async def hangs(*_args: Any, **_kwargs: Any) -> None:
            await asyncio.Event().wait()

        reporting.get_narrative_agent.return_value = _writer(hangs)
        state, result = _reported(reporting, left, judging, within=2.0)
        assert result is None
        summary = stopped_run_summary(state, reporting, note="stopped")
        report = partial_report(state, reporting, note="stopped")
        assert report is not None and len(report["verdict_grounds"]["standing"]) == 1
        assert summary["verdict_grounds"] == report["run_summary"]["verdict_grounds"]
        assert summary["verdict_grounds"]["answered"] is True


class TestWhatItLeaves:
    def test_the_grounds_reach_the_report_and_both_summaries(self, reporting: Any) -> None:
        _left, result, _llm = _both(reporting, True, [HOLDS, AGAINST])
        report = result["malware_report"]
        assert [one.points_to for one in grounds_of(report).standing] == ["harm", "harmless"]
        assert report["verdict_grounds"]["standing"][0]["shows"] == HOLDS["shows"]
        for summary in (result["run_summary"], report["run_summary"]):
            assert summary["verdict_grounds"]["answered"] is True

    def test_the_question_holds_the_verdict_and_what_it_was_decided_from(
        self, reporting: Any
    ) -> None:
        _left, _result, llm = _both(reporting, True, [HOLDS])
        (request,) = llm.asked()
        assert "it does harm" in request[1][1] and "static findings" in request[1][1]

    def test_the_line_the_judge_was_shown_counts_as_the_entrys(
        self, reporting: Any, monkeypatch: Any
    ) -> None:
        line = "[ev_0002] listing: 1 function of 35 read"
        monkeypatch.setattr("malspark.pipeline.nodes.pack_text", lambda *_args, **_more: line)
        summed = {**HOLDS, "says": "It has 35 functions.", "shows": "1 function of 35 read"}
        _left, result, llm = _both(reporting, True, [summed])
        (request,) = llm.asked()
        assert line in request[1][1] and "sum entries up" in request[1][1]
        # The scripted model binds no tool, so the question names none.
        assert "read_evidence" not in request[1][1]
        (ground,) = result["malware_report"]["verdict_grounds"]["standing"]
        assert (ground["shows"], ground["from_summary"]) == (summed["shows"], True)

    @pytest.mark.parametrize(
        ("answer", "why"),
        [
            (RuntimeError("127.0.0.1:9"), "the question failed (RuntimeError)"),
            (
                AIMessage(
                    content=json.dumps({"answers": [HOLDS]}),
                    response_metadata={"stop_reason": "max_tokens", "finish_reason": "length"},
                ),
                "the answer was cut off at its output limit",
            ),
            (
                AIMessage(content="It rests on the strings."),
                "the answer holds no list of grounds",
            ),
        ],
        ids=["lost", "cut off", "no JSON"],
    )
    def test_no_answer_is_said_and_leaves_no_grounds(
        self, reporting: Any, answer: Any, why: str
    ) -> None:
        _left, result, _llm = _both(reporting, True, answer)
        assert "verdict_grounds" not in result["malware_report"]
        assert result["run_summary"]["verdict_grounds"]["why"] == why

    def test_past_the_spend_ceiling_it_is_not_sent(self, reporting: Any, monkeypatch: Any) -> None:
        def admits(_self: Any, kind: str, *_args: Any, **_kwargs: Any) -> None:
            if kind == GROUNDS_CALL:
                raise SpendCeilingStop("the spend ceiling is exhausted")

        monkeypatch.setattr(JudgeAgent, "_spend_admits", admits)
        _left, result, llm = _both(reporting, True, [HOLDS])
        assert not llm.asked()
        why = result["run_summary"]["verdict_grounds"]["why"]
        assert why == "not asked: the spend ceiling is exhausted"

    @pytest.mark.parametrize("tokens", [1_500, 8_000, 200_000])
    def test_a_window_too_small_for_an_answer_is_not_asked(
        self, reporting: Any, monkeypatch: Any, tokens: int
    ) -> None:
        """A local model's window may not hold the question; the report is as without it."""
        window = SimpleNamespace(tokens=200_000)
        budget = SimpleNamespace(derives=True, chars_per_token=4, window=window)
        monkeypatch.setattr(JudgeAgent, "_context_budget", lambda _self: budget)

        def report(on: bool) -> tuple[dict[str, Any], _Llm]:
            window.tokens = 200_000
            left, llm, judging = _judged(on, [HOLDS])
            window.tokens = tokens
            _held, result = _reported(reporting, left, judging)
            assert result is not None
            return result, llm

        (off, _llm), (on, llm) = report(False), report(True)
        said = on["run_summary"]["verdict_grounds"]
        assert _numbered(on["malware_report"]) == _numbered(off["malware_report"])
        if tokens == 1_500:
            assert not llm.asked() and "verdict_grounds" not in on["malware_report"]
            assert said["why"] == "not asked: it leaves no room for an answer in the model's window"
        else:
            assert len(llm.asked()) == 1 and said["answered"] is True

    @pytest.mark.parametrize(("cap", "asked"), [(400, 1), (1_024, 0), (8_000, 0)])
    def test_an_answer_shorter_than_the_least_needs_no_more_room_than_its_cap(
        self, monkeypatch: Any, cap: int, asked: int
    ) -> None:
        judge, llm = self._with_room_for(monkeypatch, [500], cap)
        turns = [SystemMessage(content=GROUNDS_SYSTEM)]
        text, why = asyncio.run(
            judge.answer_after_the_verdict(turns, ledger=[], call=GROUNDS_CALL, what="The question")
        )
        assert len(llm.calls) == asked and bool(text) is bool(asked)
        assert bool(asked) or why.startswith("not asked: it leaves no room for an answer")

    def test_the_question_back_is_not_sent_into_a_full_window(self, monkeypatch: Any) -> None:
        judge, llm = self._with_room_for(monkeypatch, [9_000, 500], 8_000)

        async def send(turns: list[Any]) -> tuple[str, str]:
            answered: tuple[str, str] = await judge.answer_after_the_verdict(
                turns, ledger=[], call=GROUNDS_CALL, what="The question"
            )
            return answered

        record = Record(EntryTexts.from_ledger([], None))
        grounds, said = asyncio.run(ask_for_grounds(send, "Why?", "Malicious", record))
        assert len(llm.asked()) == 1 and said["answered"] is True
        assert said["second"] == "not asked: it leaves no room for an answer in the model's window"
        assert grounds is not None and len(grounds.left_out) == 1

    @staticmethod
    def _with_room_for(monkeypatch: Any, left: list[int], cap: int) -> tuple[JudgeAgent, _Llm]:
        """A judge of the output cap ``cap`` whose window leaves ``left`` tokens, call by call."""
        llm = _Llm([WRONG], [WRONG])
        judge = JudgeAgent(llm=llm)  # type: ignore[arg-type]
        room = iter(left)
        monkeypatch.setattr(judge, "_output_left", lambda _turns, **_: next(room))
        capped = SimpleNamespace(tokens=cap, sentence="")
        monkeypatch.setattr(judge, "_output_cap", lambda: capped)
        return judge, llm

    @pytest.mark.parametrize(
        ("limit", "ran", "mean", "asked"),
        [
            (None, 9_000.0, 40.0, True),
            (3_600, 600.0, 40.0, True),
            (3_600, 3_300.0, 40.0, False),
            (3_600, 3_300.0, None, True),
            (3_600, 3_700.0, None, False),
        ],
        ids=["no limit", "room", "too little", "nothing measured", "none left"],
    )
    def test_a_job_whose_time_would_not_hold_it_beside_the_report_is_not_asked(
        self, reporting: Any, limit: Any, ran: float, mean: Any, asked: bool
    ) -> None:
        """Two calls of the question and ten of the report, at 40 seconds a call."""
        left, llm, judging = _judged(True, [HOLDS])
        reporting.config.job_timeout = limit
        reporting.planned_report_calls.return_value = (8, 2)

        async def writes(*_args: Any, **_kwargs: Any) -> None:
            return None

        reporting.get_narrative_agent.return_value = _writer(writes)
        reporting.get_generation_rates.return_value.mean_call_seconds.return_value = mean
        left["run_started_at"] = time.time() - ran
        _held, result = _reported(reporting, left, judging)
        assert result is not None and len(llm.asked()) == int(asked)
        said = result["run_summary"]["verdict_grounds"]
        assert said["answered"] is asked
        if not asked:
            assert said["why"].startswith("not asked: the job's time limit leaves ")
            needs = int(12 * (mean or 0))
            assert said["why"].endswith(f"and the question and the report may take {needs}")

    def test_a_run_taken_up_again_without_the_question_says_so(self, reporting: Any) -> None:
        left, llm, judging = _judged(True, [HOLDS])
        judging.grounds_to_ask = None
        _held, result = _reported(reporting, left, judging)
        assert result is not None and not llm.asked()
        said = result["run_summary"]["verdict_grounds"]
        assert (said["answered"], said["why"]) == (
            False,
            "the run was taken up again without the question",
        )


class TestAVerdictThatIsNotAskedAbout:
    """The bundle says why, in words that are true of the state the run ended in."""

    def test_a_judge_that_timed_out(self, reporting: Any, monkeypatch: Any) -> None:
        async def lost(*_args: Any, **_kwargs: Any) -> Any:
            raise TimeoutError("waited")

        monkeypatch.setattr(JudgeAgent, "give_verdict", lost)
        left, result, llm = _both(reporting, True, [HOLDS])
        assert not llm.calls
        said = left["run_summary"]["verdict_grounds"]
        assert said == {"answered": False, "why": "the judge did not answer (TimeoutError)"}
        assert result["malware_report"]["run_summary"]["verdict_grounds"] == said

    def test_a_verdict_the_platform_put_in_its_place(self, monkeypatch: Any) -> None:
        monkeypatch.setattr(
            "malspark.pipeline.nodes.verdict_for_run",
            lambda *_args, **_kwargs: ("Suspicious", "nothing read the sample"),
        )
        self._is_not_asked("the verdict is the platform's and not the judge's")

    def test_an_answer_that_could_not_be_read_whole(self, monkeypatch: Any) -> None:
        monkeypatch.setitem(_Llm.ainvoke.__globals__, "_bundle_json", lambda: "It is harmful.")
        self._is_not_asked(UNREADABLE)

    @staticmethod
    def _is_not_asked(why: str) -> None:
        left, llm, judging = _judged(True)
        assert left["run_summary"]["verdict_grounds"] == {"answered": False, "why": why}
        assert getattr(judging, "grounds_to_ask", None) is None and not llm.asked()


def test_it_is_asked_unless_it_is_turned_off() -> None:
    from malspark.core.config import ReportingConfig

    assert ReportingConfig().verdict_grounds is True


def test_the_meter_refuses_the_question_once_the_ceiling_is_reached() -> None:
    from malspark.core.spend import ASIDE_KINDS, TAIL_KINDS, SpendMeter

    assert GROUNDS_CALL in ASIDE_KINDS and GROUNDS_CALL not in TAIL_KINDS
    meter = SpendMeter(0.0)
    with pytest.raises(SpendCeilingStop):
        meter.admit(
            kind=GROUNDS_CALL, model="claude-haiku-5-5", prompt_chars=4_000, cap_tokens=1_000
        )


MODEL = "claude-haiku-5-5"
# Little enough for the calls of the report stage to be held.
CEILING = 0.1


def _spent(ceiling: float, *, question: int | None) -> tuple[Any, list[int | None], float]:
    """A meter at the start of the report stage, what the calls after it are held to, and what
    the question itself cost; ``question`` is its prompt, ``None`` for none."""
    from malspark.core.spend import SpendMeter

    meter = SpendMeter(ceiling)
    meter.plan_tail({"verdict": (MODEL, 1, 60_000, 32_000), "report": (MODEL, 4, 60_000, 32_000)})

    def call(kind: str, chars: int, answer: int) -> tuple[int | None, float]:
        slot = object()
        bound = meter.admit(
            kind=kind, model=MODEL, prompt_chars=chars, cap_tokens=32_000, slot=slot, holdable=True
        )
        usage = {"input_tokens": chars // 4, "output_tokens": answer}
        charged = meter.settle(usage, MODEL, kind) or {}
        meter.release(slot)
        return bound, float(charged.get("priced_usd") or 0.0)

    call("verdict", 120_000, 5_000)
    meter.begin_stage()
    cost = 0.0
    if question is not None:
        try:
            _bound, cost = call(GROUNDS_CALL, question, 9_000)
        except SpendCeilingStop:
            pass
    held = [call(kind, 80_000, 3_000)[0] for kind in ("report", "statement", "report", "report")]
    return meter, held, cost


def test_the_calls_after_it_are_held_as_without_it_but_for_what_it_spent() -> None:
    _meter, held, cost = _spent(CEILING, question=40_000)
    _other, plain, _none = _spent(CEILING - cost, question=None)
    assert cost > 0 and any(plain)
    assert held == pytest.approx(plain, abs=1)


def test_a_refused_question_exhausts_nothing() -> None:
    """At the start of the report stage no other kind is planned, which read as nothing fits."""
    asked, held, cost = _spent(0.60, question=8_000_000)
    plain, without, _none = _spent(0.60, question=None)
    assert (cost, held) == (0.0, without)
    assert not asked.exhausted() and not plain.exhausted()
    assert GROUNDS_CALL in str(asked.last_refusal())


@pytest.mark.parametrize("held", [None, {}, {"standing": 3}, "text"])
def test_an_unreadable_record_is_none(held: Any) -> None:
    assert grounds_of({"verdict_grounds": held}) is None
