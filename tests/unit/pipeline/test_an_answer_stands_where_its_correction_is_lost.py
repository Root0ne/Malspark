"""An answer whose correction could not be had is kept, where its caller asks for that.

The report's rounds ask once for a correction. Whenever it brings no answer,
whatever the reason, the loop ends with the answer it already has: the caller is
told why, a finding that was never sent is marked as not asked, and one that was
sent stands as asked. A finding that is kept is published with the answer, an
answer that breaks its schema is still not written, and the run says which of
the two happened to the correction. A cancellation, a request the provider calls
malformed and an error of this program outside the model call are raised, as
every failure is without the callback and for the first call.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import json
from collections.abc import Callable
from typing import Any

import anthropic
import httpx
import openai
import pytest
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.outputs import ChatGeneration, ChatResult

from malspark.agents.ledger_reads import LedgerReads
from malspark.agents.tool_answer_clearing import READ_EVIDENCE_TOOL
from malspark.core.cancellation import JobCancelled
from malspark.core.spend import SpendCeilingStop, SpendMeter
from malspark.core.token_ledger import TokenLedger
from malspark.llm import transient
from malspark.llm.context_window import OutputCap, record_built_cap
from malspark.llm.fallback import FallbackChatModel
from malspark.llm.generation_rate import ModelCallDeadline, note_pieces
from malspark.llm.transient import attach_retry_recorder, with_transient_retries
from malspark.pipeline.validation import (
    CITATION_WRONG_ENTRY_CODE,
    UNGROUNDED_CAPABILITY_CODE,
    Violation,
    retry_with_feedback,
    retry_with_feedback_sync,
)
from malspark.reporting.composer import ReportComposer, _HostIdentifiersOut
from malspark.reporting.narrative_agent import NarrativeAgent
from malspark.reporting.question_round import answer_questions
from malspark.reporting.section_agreement import (
    UNKNOWN_SOURCE_CODE,
    VERBATIM_SHOWN,
    ask_section_agreement,
)
from tests.unit.reporting.test_a_kept_wrong_citation_is_marked_with_its_holder import (
    KEYWORD,
    _report,
    _summary,
    _texts,
)
from tests.unit.reporting.test_a_question_asked_of_the_run_is_answered import (
    LEDGER,
    QUESTIONS,
    _reply,
)
from tests.unit.reporting.test_a_refused_row_with_no_turn_left_names_its_sentence import (
    SUMMARY,
    _refused,
)
from tests.unit.reporting.test_a_section_sentence_is_asked_against_the_judge_s_decision import (
    OTHER,
    report_of,
)
from tests.unit.reporting.test_an_empty_cut_is_not_asked_at_the_same_cap import (
    _WHOLE,
    _Answers,
)

_REQUEST = httpx.Request("POST", "http://127.0.0.1:8080/v1")
FOUND = Violation(code=UNGROUNDED_CAPABILITY_CODE, message="nothing shows it", path="purpose")


def _asynchronous(run: Callable[[list[Any]], Any], **kwargs: Any) -> Any:
    async def _run(turns: list[Any]) -> Any:
        return run(turns)

    return asyncio.run(
        retry_with_feedback(
            _run, [HumanMessage(content="q")], [lambda _p: [FOUND]], parse=str, **kwargs
        )
    )


def _synchronous(run: Callable[[list[Any]], Any], **kwargs: Any) -> Any:
    return retry_with_feedback_sync(
        run, [HumanMessage(content="q")], [lambda _p: [FOUND]], parse=str, **kwargs
    )


def _refused_at(call: int) -> tuple[Callable[[list[Any]], Any], list[int]]:
    """A producer whose ``call``-th question the ceiling refuses, and the questions put to it."""
    asked: list[int] = []

    def _run(turns: list[Any]) -> Any:
        asked.append(len(turns))
        if len(asked) == call:
            raise SpendCeilingStop("nothing is left for it")
        return f"answer {len(asked)}"

    return _run, asked


def _status(
    code: int, message: str = "", *, sdk: Any = openai, why: str = "", **headers: str
) -> Exception:
    body = {"error": {"message": message, "code": why}} if message or why else None
    named = {name.replace("_", "-"): value for name, value in headers.items()}
    response = httpx.Response(code, request=_REQUEST, headers=named)
    return sdk.APIStatusError(message or "no", response=response, body=body)


def _gemini(code: int, message: str = "no", *, wrapped: bool = False) -> Exception:
    """Google's own error, or LangChain's around it."""
    from google.genai import errors
    from langchain_google_genai.chat_models import ChatGoogleGenerativeAIError

    kind = errors.ServerError if code >= 500 else errors.ClientError
    bare = kind(code, {"error": {"code": code, "message": message, "status": "X"}})
    if not wrapped:
        return bare
    outer = ChatGoogleGenerativeAIError(f"Error calling model: {bare}")
    outer.__cause__ = bare
    return outer


_FULL = "This model's maximum context length is 32768 tokens. Your messages have 40000 tokens."
_FULL_SAID = (
    "longer than the request that was answered, and does not fit the model's context window"
)
LOST: dict[str, tuple[Exception, str]] = {
    "connection": (
        openai.APIConnectionError(request=_REQUEST),
        "the connection to the model was lost",
    ),
    "time": (ModelCallDeadline("past its deadline"), "the model did not answer in time"),
    "rate": (_status(429), "the provider is rate limiting (HTTP 429)"),
    "overload": (_status(529), "the provider failed (HTTP 529)"),
    "gemini 503": (_gemini(503), "the provider failed (HTTP 503)"),
    "gemini 503 wrapped": (_gemini(503, wrapped=True), "the provider failed (HTTP 503)"),
    "gemini 429": (_gemini(429), "the provider is rate limiting (HTTP 429)"),
    "gemini 429 wrapped": (_gemini(429, wrapped=True), "the provider is rate limiting (HTTP 429)"),
    "402": (_status(402), "the provider asks for payment (HTTP 402)"),
    "402 insufficient": (_status(402, "Insufficient credits"), "asks for payment (HTTP 402)"),
    "402 more": (
        _status(402, "This request requires more credits, or fewer max_tokens."),
        "asks for payment (HTTP 402)",
    ),
    "400 credit": (
        _status(400, "Your credit balance is too low to access the API.", sdk=anthropic),
        "the credit or quota at the provider is used up (HTTP 400)",
    ),
    "429 told not": (_status(429, sdk=anthropic, x_should_retry="false"), "rate limiting"),
    "500 told not": (_status(500, sdk=anthropic, x_should_retry="false"), "failed (HTTP 500)"),
    "529 told not": (_status(529, sdk=anthropic, x_should_retry="false"), "failed (HTTP 529)"),
    "501": (_status(501), "the provider failed (HTTP 501)"),
    "520": (_status(520), "the provider failed (HTTP 520)"),
    "524": (_status(524), "the provider failed (HTTP 524)"),
    "401": (_status(401), "the provider refused the credential (HTTP 401)"),
    "403": (_status(403), "the provider refused the request (HTTP 403)"),
    "404": (_status(404), "the provider does not serve this model (HTTP 404)"),
    "408": (_status(408), "the provider timed out (HTTP 408)"),
    "409": (_status(409), "the provider refused the request (HTTP 409)"),
    "content 400": (
        _status(400, why="content_filter"),
        "the provider refused the request as an error (HTTP 400)",
    ),
    "content policy 400": (
        _status(400, why="content_policy_violation"),
        "the provider refused the request as an error (HTTP 400)",
    ),
    **{
        f"a gateway's own code: {code}": (
            _status(400, why=code),
            "the provider refused the request as an error (HTTP 400)",
        )
        for code in ("content_filter_violation", "azure.content_filtered", "prompt_safety_block")
    },
    "content 422": (
        _status(422, why="content_filter"),
        "the provider refused the request as an error (HTTP 422)",
    ),
    "content 403": (
        _status(403, why="content_filter"),
        "the provider refused the request (HTTP 403)",
    ),
    "error with no status": (
        openai.APIError("no", request=_REQUEST, body=None),
        "the model's client reported an error (APIError)",
    ),
    "413": (_status(413), "the provider refused the request (HTTP 413)"),
    "window": (_status(400, _FULL), _FULL_SAID),
    "gemini window wrapped": (
        _gemini(400, "input exceeds the maximum number of tokens allowed", wrapped=True),
        _FULL_SAID,
    ),
}


def _noted(failure: Exception) -> Exception:
    """``failure`` as one that left a model's own call."""
    failure.malspark_call_failed = True  # type: ignore[attr-defined]
    return failure


LOST["connection of a plain client"] = (
    _noted(ConnectionError("refused")),
    "the connection to the model was lost",
)

RAISED: dict[str, BaseException] = {
    "program": ValueError("a fault of ours"),
    "connection of the program's own": ConnectionError("refused"),
    "setting that names a refusal": _status(400, why="invalid_safety_settings"),
    "setting of a filter": _status(400, why="unsupported_content_filter_config"),
    "malformed": _status(400),
    "malformed, told again": _status(400, sdk=anthropic, x_should_retry="true"),
    "malformed field": _status(422),
    "gemini malformed": _gemini(400, wrapped=True),
    "cancelled": asyncio.CancelledError(),
    "job cancelled": JobCancelled("x"),
    "cancelled in a thread": _noted(concurrent.futures.CancelledError()),
}


def _failing(failure: BaseException) -> Callable[[list[Any]], Any]:
    """A producer that answers once and whose correction ends in ``failure``."""
    asked: list[int] = []

    def _run(_turns: list[Any]) -> Any:
        asked.append(1)
        if len(asked) == 2:
            raise failure
        return "answer"

    return _run


@pytest.mark.parametrize("loop", [_asynchronous, _synchronous])
class TestTheLoop:
    def test_ends_with_the_answer_before_the_refused_question(self, loop: Any) -> None:
        run, asked = _refused_at(2)
        shown: list[Violation] = []
        refused: list[str] = []

        answer, left, retries = loop(run, on_feedback=shown.extend, on_uncorrected=refused.append)

        assert (answer, retries, len(asked)) == ("answer 1", 0, 2)
        assert refused == ["it was not asked again: nothing is left for it"]
        assert shown == [], "a finding no model was sent is not counted as shown"
        assert [(v.code, v.asked) for v in left] == [(FOUND.code, False)]

    def test_a_question_that_is_paid_for_is_asked_as_before(self, loop: Any) -> None:
        run, _asked = _refused_at(99)
        shown: list[Violation] = []
        refused: list[str] = []

        answer, left, retries = loop(run, on_feedback=shown.extend, on_uncorrected=refused.append)

        assert (answer, retries, refused) == ("answer 2", 1, [])
        assert shown == [FOUND]
        assert [v.asked for v in left] == [True]

    def test_without_the_callback_the_refusal_is_raised(self, loop: Any) -> None:
        run, _asked = _refused_at(2)

        with pytest.raises(SpendCeilingStop):
            loop(run)

    def test_the_first_question_s_refusal_is_raised_with_it_too(self, loop: Any) -> None:
        run, _asked = _refused_at(1)
        refused: list[str] = []

        with pytest.raises(SpendCeilingStop):
            loop(run, on_uncorrected=refused.append)

        assert refused == []

    @pytest.mark.parametrize(
        ("failure", "said"),
        list(LOST.values()),
        ids=list(LOST),
    )
    def test_a_question_the_provider_failed_was_asked(
        self, loop: Any, failure: Exception, said: str
    ) -> None:
        shown: list[Violation] = []
        lost: list[str] = []

        answer, left, retries = loop(
            _failing(failure), on_feedback=shown.extend, on_uncorrected=lost.append
        )

        assert (answer, retries) == ("answer", 0)
        assert shown == [FOUND]
        assert [v.asked for v in left] == [True]
        (why,) = lost
        assert why.startswith("its correction was asked and no answer came: ") and said in why

    @pytest.mark.parametrize(
        "failure",
        list(RAISED.values()),
        ids=list(RAISED),
    )
    def test_any_other_failure_is_raised_with_it_too(
        self, loop: Any, failure: BaseException
    ) -> None:
        lost: list[str] = []

        with pytest.raises(type(failure)):
            loop(_failing(failure), on_uncorrected=lost.append)

        assert lost == []

    def test_without_the_callback_a_provider_s_failure_is_raised(self, loop: Any) -> None:
        with pytest.raises(openai.APIConnectionError):
            loop(_failing(openai.APIConnectionError(request=_REQUEST)))


def _meter(ceiling: float = 0.03) -> SpendMeter:
    """10 USD a million output tokens, and one answer of 1,000 tokens measured and paid."""
    meter = SpendMeter(
        ceiling,
        {"priced-model": {"input_usd_per_mtok": 0.0, "output_usd_per_mtok": 10.0}},
        table={},
    )
    meter.settle({"input_tokens": 0, "output_tokens": 1_000}, "priced-model")
    return meter


def _charged(content: str) -> AIMessage:
    """An answer of 1,900 tokens: of the 2,000 the ceiling has left, 100 remain after it."""
    return AIMessage(
        content=content,
        response_metadata={"finish_reason": "stop"},
        usage_metadata={"input_tokens": 0, "output_tokens": 1_900, "total_tokens": 1_900},
    )


class TestAReportSection:
    @staticmethod
    def _section(first: str) -> tuple[Any, ReportComposer, _Answers]:
        llm = _Answers(_charged(first), _charged(_WHOLE))
        composer = ReportComposer(
            llm=llm,  # type: ignore[arg-type]
            section_max_tokens=8192,
            token_ledger=TokenLedger(spend=_meter()),
            model_label="priced-model",
        )
        written = asyncio.run(
            composer._invoke(
                [HumanMessage(content="x")],
                _HostIdentifiersOut,
                section="host_identifiers",
                validators=[lambda _p: [FOUND]],
            )
        )
        return written, composer, llm

    def test_is_written_with_its_findings(self) -> None:
        written, composer, llm = self._section(_WHOLE)

        assert len(llm.caps) == 1, "the correction was refused before it was sent"
        assert isinstance(written, _HostIdentifiersOut)
        assert [item.value for item in written.identifiers] == ["state.example.bin"]
        rows = [r for r in composer.validation_tally.unresolved if r["code"] == FOUND.code]
        assert [r.get("asked") for r in rows] == ["false"]
        (said,) = [d for d in composer.degradations if "not asked again" in d]
        assert said.startswith("report section 'host_identifiers' is written with its findings;")
        assert "under the spend ceiling" in said

    def test_that_breaks_its_schema_is_not_written_and_says_it_was_not_asked(self) -> None:
        written, composer, llm = self._section('{"identifiers": [{"purpose": "x"}]}')

        assert len(llm.caps) == 1
        assert written is None
        (said,) = [d for d in composer.degradations if "not asked again" in d]
        assert said.startswith("report section 'host_identifiers' is missing:")
        assert "under the spend ceiling" in said


class TestTheNarrative:
    @staticmethod
    def _round(first: str) -> tuple[Any, NarrativeAgent, _Answers]:
        llm = _Answers(_charged(first), _charged(first))
        agent = NarrativeAgent(
            llm=llm,  # type: ignore[arg-type]
            token_ledger=TokenLedger(spend=_meter()),
            model_label="priced-model",
            output_cap=8192,
        )
        written = asyncio.run(
            agent.generate(
                _report(),
                citable_ids=["ev_0102", "ev_0105", "ev_0107", "ev_0109"],
                evidence=_texts(),
            )
        )
        return written, agent, llm

    def test_stands_with_its_findings(self) -> None:
        written, agent, llm = self._round(_summary(f"It stops on `{KEYWORD}` [ev_0105]."))

        assert len(llm.caps) == 1
        assert written is not None and KEYWORD in written.executive_summary
        rows = [
            r for r in agent.validation_tally.unresolved if r["code"] == CITATION_WRONG_ENTRY_CODE
        ]
        assert [r.get("asked") for r in rows] == ["false"]
        (said,) = agent.degradations
        assert said.startswith("The narrative round's answer stands with its findings")
        assert "it was not asked again:" in said and "under the spend ceiling" in said

    def test_that_breaks_its_schema_is_not_written_and_says_it_was_not_asked(self) -> None:
        written, agent, llm = self._round(json.dumps({"executive_summary": "Short."}))

        assert len(llm.caps) == 1
        assert written is None
        assert agent.degradations == [], "the report node prints it, once"
        assert agent.unwritten.startswith(
            "the report model's answer did not fit its schema, and it was not asked again: "
        )


class _CutCorrection(BaseChatModel):
    """Answers with ``first``, and streams nine tenths of every later answer before it is cut."""

    first: str = ""
    model_name: str = "priced-model"
    caps: list[Any] = []

    @property
    def _llm_type(self) -> str:
        return "cut-correction"

    def _generate(self, messages: Any, stop: Any = None, run_manager: Any = None, **kwargs: Any):
        self.caps.append(kwargs.get("max_tokens"))
        if len(self.caps) == 1:
            return ChatResult(generations=[ChatGeneration(message=_charged(self.first))])
        failure = openai.APIConnectionError(request=_REQUEST)
        note_pieces(failure, int(0.9 * (self.caps[-1] or 8192)))
        raise failure


async def _section(agent: NarrativeAgent) -> tuple[bool, list[str], list[dict[str, str]]]:
    composer = ReportComposer(
        llm=agent.llm,
        section_max_tokens=8192,
        token_ledger=agent.token_ledger,
        model_label="priced-model",
    )
    composer.ledger_reads = agent.ledger_reads
    written = await composer._invoke(
        [HumanMessage(content="x")],
        _HostIdentifiersOut,
        section="host_identifiers",
        validators=[lambda _p: [FOUND]],
    )
    rows = composer.validation_tally.unresolved
    return written is not None, composer.degradations, rows


async def _narrative(agent: NarrativeAgent) -> tuple[bool, list[str], list[dict[str, str]]]:
    written = await agent.generate(
        _report(), citable_ids=["ev_0102", "ev_0105", "ev_0107", "ev_0109"], evidence=_texts()
    )
    unwritten = [agent.unwritten] if agent.unwritten else []
    return (
        written is not None,
        [*agent.degradations, *unwritten],
        agent.validation_tally.unresolved,
    )


async def _questions(agent: NarrativeAgent) -> tuple[bool, list[str], list[dict[str, str]]]:
    done = await answer_questions(agent, _report(), QUESTIONS, ledger=LEDGER)
    # The first question's answer passed every check.
    return done.answers[0].outcome == "out_of_scope", done.degradations, done.tally.unresolved


async def _agreement(agent: NarrativeAgent) -> tuple[bool, list[str], list[dict[str, str]]]:
    report = report_of(OTHER)
    report.executive_summary = SUMMARY
    done = await ask_section_agreement(agent, report)
    return bool(done.summary[VERBATIM_SHOWN]), done.degradations, done.tally.unresolved


ROUNDS = {
    "section": (_section, _WHOLE, '{"identifiers": [{"purpose": "x"}]}'),
    "narrative": (
        _narrative,
        _summary(f"It stops on `{KEYWORD}` [ev_0105]."),
        '{"executive_summary": "Short."}',
    ),
    "questions": (
        _questions,
        json.dumps({"answers": [_reply(1, "out_of_scope"), _reply(2, "limited_negative")]}),
        "no object at all",
    ),
    "agreement": (_agreement, json.dumps(_refused()), "no object at all"),
}


@pytest.fixture
def _in_text(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(transient, "_wait_for", lambda *_a, **_k: 0.0)
    for module in ("composer", "narrative_agent"):
        monkeypatch.setattr(
            f"malspark.reporting.{module}.structured_output_supported_for_llm", lambda _l: False
        )


class _ReadsThenAnswers(BaseChatModel):
    """Answers with ``first``; its correction reads the ledger, and has a turn to come."""

    first: str = ""
    model_name: str = "priced-model"
    asked: list[int] = []

    @property
    def _llm_type(self) -> str:
        return "reads-then-answers"

    def bind_tools(self, tools: Any, **kwargs: Any) -> Any:
        return self.bind(**kwargs)

    def _generate(self, messages: Any, stop: Any = None, run_manager: Any = None, **kwargs: Any):
        self.asked.append(len(messages))
        said = _charged(self.first if len(self.asked) == 1 else "")
        if len(self.asked) > 1:
            said.tool_calls = [
                {"name": READ_EVIDENCE_TOOL, "args": {"evidence_id": "ev_0001"}, "id": "c1"}
            ]
        return ChatResult(generations=[ChatGeneration(message=said)])


@pytest.mark.usefixtures("_in_text")
class TestACorrectionAskedInPart:
    """What the ceiling refuses is a later request of a correction already sent."""

    @staticmethod
    def _is_said_as_asked(agent: NarrativeAgent) -> None:
        stands, degradations, rows = asyncio.run(_section(agent))

        assert stands
        said = _said(degradations)
        assert "its correction was asked and no answer came: a report call of" in said
        assert "under the spend ceiling" in said and "not asked again" not in said
        assert rows and all("asked" not in row for row in rows)

    def test_the_next_model_of_the_list(self) -> None:
        ledger = TokenLedger(spend=_meter(0.06))
        first, second = (
            record_built_cap(
                with_transient_retries(_CutCorrection)(first=_WHOLE, caps=[]),
                OutputCap(8192, "as built"),
            )
            for _ in range(2)
        )
        for model in (first, second):
            attach_retry_recorder(model, ledger, "reporter")
        labels = ["a/priced-model", "b/priced-model"]
        chain = FallbackChatModel(models=[first, second], labels=labels, agent="reporter")

        self._is_said_as_asked(
            NarrativeAgent(llm=chain, token_ledger=ledger, model_label="priced-model")
        )

        assert (len(first.caps), len(second.caps)) == (2, 0)

    def test_the_turn_after_a_read(self) -> None:
        llm = _ReadsThenAnswers(first=_WHOLE, asked=[])
        ledger = TokenLedger(spend=_meter(0.05))
        agent = NarrativeAgent(llm=llm, token_ledger=ledger, model_label="priced-model")
        agent.ledger_reads = LedgerReads(LEDGER)

        self._is_said_as_asked(agent)

        assert len(llm.asked) == 2


def _ask(name: str, first: str, meter: SpendMeter | None) -> tuple[Any, _CutCorrection]:
    ledger = TokenLedger(spend=meter)
    llm = with_transient_retries(_CutCorrection)(first=first, caps=[])
    attach_retry_recorder(llm, ledger, "reporter")
    agent = NarrativeAgent(
        llm=llm, token_ledger=ledger, model_label="priced-model", output_cap=8192
    )
    return asyncio.run(ROUNDS[name][0](agent)), llm


def _said(degradations: list[str]) -> str:
    (said,) = [d for d in degradations if "correction was asked" in d]
    return said


@pytest.mark.usefixtures("_in_text")
@pytest.mark.parametrize("name", list(ROUNDS))
class TestACutCorrection:
    def test_whose_repeat_is_refused_leaves_the_paid_answer(self, name: str) -> None:
        # 5,000 output tokens are left: the answer, its correction, and no repeat of it.
        meter = _meter(0.06)

        (stands, degradations, rows), llm = _ask(name, ROUNDS[name][1], meter)

        assert len(llm.caps) == 2, "the answer and one correction, not repeated"
        assert meter.spent() <= 0.06
        assert stands
        said = _said(degradations)
        assert "the connection to the model was lost, and it was not repeated: " in said
        assert "under the spend ceiling of 0.0600 USD" in said
        assert rows and all("asked" not in row for row in rows)

    def test_that_fails_for_good_with_no_ceiling_leaves_the_answer(self, name: str) -> None:
        (stands, degradations, rows), llm = _ask(name, ROUNDS[name][1], None)

        assert len(llm.caps) == 4, "the answer, and its correction three times"
        assert stands
        said = _said(degradations)
        assert "the connection to the model was lost" in said and "ceiling" not in said
        assert rows and all("asked" not in row for row in rows)

    def test_of_an_unreadable_answer_leaves_nothing_and_says_why(self, name: str) -> None:
        (stands, degradations, _rows), _llm = _ask(name, ROUNDS[name][2], _meter(0.06))

        assert not stands
        said = _said(degradations)
        assert "the connection to the model was lost" in said
        assert "stands" not in said and "written with" not in said
        if name in ("questions", "agreement"):
            assert "answer could not be read, and its correction was asked" in said


@pytest.mark.usefixtures("_in_text")
class TestTheAgreementsRecord:
    def _message(self, ceiling: float) -> str:
        (_stands, _degradations, rows), _llm = _ask(
            "agreement", ROUNDS["agreement"][1], _meter(ceiling)
        )
        (row,) = [r for r in rows if r["code"] == UNKNOWN_SOURCE_CODE]
        assert "No turn was left" not in row["message"]
        assert f"the row's sentence of executive_summary: {SUMMARY!r}" in row["message"]
        return row["message"]

    def test_names_the_ceiling_where_it_was_not_asked_again(self) -> None:
        message = self._message(0.03)
        assert "It was not asked again: " in message and "under the spend ceiling" in message

    def test_names_the_failure_where_it_was(self) -> None:
        message = self._message(0.06)
        assert "Its correction was asked and no answer came: the connection" in message
