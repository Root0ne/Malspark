"""A correction whose reply cannot be read, or holds nothing, brought no answer.

A gateway answers with HTTP 200 and an error in the body, an HTML page, half a
JSON object or a broken event of a stream, and the client raises an error that
names no provider. What counts is where it came from: an error that left the
model's own call leaves the answer before it standing, and one of this program
outside that call is raised. A reply with neither text nor a tool call in it is
no answer either, where an answer stands before it; a first one is read as any
answer that does not fit. Driven through the real clients on an in-memory
transport.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from typing import Any

import anthropic
import httpx
import pytest
from langchain_core.callbacks import BaseCallbackHandler
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, HumanMessage

from malspark.agents.ledger_reads import LedgerReads
from malspark.agents.tool_answer_clearing import READ_EVIDENCE_TOOL
from malspark.core.config import Settings
from malspark.core.token_ledger import TokenLedger
from malspark.llm import transient
from malspark.llm.answer_text import says_nothing
from malspark.llm.anthropic_provider import AnthropicProvider
from malspark.llm.fallback import FallbackChatModel
from malspark.llm.openai_provider import OpenAIProvider
from malspark.pipeline.validation import (
    UNGROUNDED_CAPABILITY_CODE,
    Violation,
    retry_with_feedback,
)
from malspark.reporting.composer import ReportComposer, _HostIdentifiersOut
from malspark.reporting.narrative_agent import NarrativeAgent
from malspark.reporting.round_clock import correction_held
from tests.linear_cost import assert_scales
from tests.unit.reporting.test_a_question_asked_of_the_run_is_answered import LEDGER
from tests.unit.reporting.test_an_empty_cut_is_not_asked_at_the_same_cap import _WHOLE

FOUND = Violation(code=UNGROUNDED_CAPABILITY_CODE, message="nothing shows it", path="purpose")
KEY = "x" * 24
Reply = Callable[[], httpx.Response]
# Words of a reply, never printed: a gateway can quote the request in them.
QUOTED = "quoted-by-the-gateway"
# How often a long reasoning repeats its near-end: a reading of some 20 ms.
LINEAR_FROM = 100_000


@pytest.fixture(autouse=True)
def _in_text(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(transient, "_wait_for", lambda *_a, **_k: 0.0)
    for module in ("composer", "narrative_agent"):
        monkeypatch.setattr(
            f"malspark.reporting.{module}.structured_output_supported_for_llm", lambda _l: False
        )


def _json(body: Any, status: int = 200) -> Reply:
    return lambda: httpx.Response(status, json=body)


def _text(text: str, kind: str = "application/json") -> Reply:
    return lambda: httpx.Response(200, text=text, headers={"content-type": kind})


def _error(status: int, **error: Any) -> Reply:
    return _json({"error": {"message": QUOTED, **error}}, status)


def _completion(message: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": "c",
        "object": "chat.completion",
        "created": 1,
        "model": "m",
        "choices": [
            {
                "index": 0,
                "finish_reason": "stop",
                "message": {"role": "assistant", "content": "", **message},
            }
        ],
        "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
    }


def _events(*choices: list[dict[str, Any]]) -> Reply:
    chunk = {"id": "c", "object": "chat.completion.chunk", "created": 1, "model": "m"}
    said = "".join(f"data: {json.dumps({**chunk, 'choices': one})}\n\n" for one in choices)
    return _text(said + "data: [DONE]\n\n", "text/event-stream")


def _streamed(content: str | None, end: str = "stop", **delta: Any) -> Reply:
    return _events(
        [{"index": 0, "delta": {"role": "assistant", "content": content, **delta}}],
        [{"index": 0, "delta": {}, "finish_reason": end}],
    )


def _openai(*replies: Reply, streaming: bool = False) -> tuple[Any, list[int]]:
    """The platform's model for an OpenAI-compatible endpoint, and the requests it was sent."""
    asked: list[int] = []

    def _answer(_request: httpx.Request) -> httpx.Response:
        asked.append(1)
        return replies[min(len(asked), len(replies)) - 1]()

    transport = httpx.MockTransport(_answer)
    settings = Settings(_env_file=None, llm={"openai": {"api_key": KEY}})
    model = OpenAIProvider(settings).build_model(
        model="gpt-4o",
        temperature=0.0,
        base_url="https://gateway.example.test/v1",
        streaming=streaming,
        http_client=httpx.Client(transport=transport),
        http_async_client=httpx.AsyncClient(transport=transport),
    )
    return model, asked


def _section(llm: Any, **kwargs: Any) -> tuple[Any, list[str]]:
    composer = ReportComposer(llm=llm, section_max_tokens=8192, **kwargs)
    written = asyncio.run(
        composer._invoke(
            [HumanMessage(content="x")],
            _HostIdentifiersOut,
            section="host_identifiers",
            validators=[lambda _p: [FOUND]],
        )
    )
    return written, composer.degradations


UNREADABLE = "the call to the model failed before an answer could be read ({})"
# Said too of a stream whose body holds no event: nothing in it can be told from
# a stream that ended at once.
EMPTY = "the model's reply to it was empty"
BOTH: dict[str, tuple[Reply, str, str]] = {
    "an error in the body": (
        _error(200, code=502),
        UNREADABLE.format("ValueError"),
        EMPTY,
    ),
    "a rate limit in the body": (
        _error(200, code=429),
        UNREADABLE.format("ValueError"),
        EMPTY,
    ),
    "a page": (
        _text(f"<html>{QUOTED}</html>", "text/html"),
        UNREADABLE.format("ValueError"),
        EMPTY,
    ),
    "half an object": (
        _text('{"id": "c", "choi'),
        UNREADABLE.format("JSONDecodeError"),
        EMPTY,
    ),
    "no choices": (
        _json({**_completion({}), "choices": None}),
        UNREADABLE.format("TypeError"),
        EMPTY,
    ),
    "a content refusal as 400": (
        _error(400, code="content_filter"),
        "the provider refused the request as an error (HTTP 400)",
        "the provider refused the request as an error (HTTP 400)",
    ),
    "a content refusal as 403": (
        _error(403, code="content_filter"),
        "the provider refused the request (HTTP 403)",
        "the provider refused the request (HTTP 403)",
    ),
}
STREAMED: dict[str, tuple[Reply, str]] = {
    "a broken event": (
        _text('data: {"id": "c", "choi\n\ndata: [DONE]\n\n', "text/event-stream"),
        UNREADABLE.format("JSONDecodeError"),
    ),
    "an error event": (
        _text(
            f'data: {{"error": {{"message": "{QUOTED}", "code": 502}}}}\n\n', "text/event-stream"
        ),
        "the provider failed (HTTP 502)",
    ),
}
CASES = [
    *(pytest.param(False, reply, said, id=name) for name, (reply, said, _s) in BOTH.items()),
    *(
        pytest.param(True, reply, said, id=f"{name}, streamed")
        for name, (reply, _w, said) in BOTH.items()
    ),
    *(pytest.param(True, reply, said, id=name) for name, (reply, said) in STREAMED.items()),
]


@pytest.mark.parametrize(("streaming", "reply", "said"), CASES)
def test_a_section_stands(streaming: bool, reply: Reply, said: str) -> None:
    first = _streamed(_WHOLE) if streaming else _json(_completion({"content": _WHOLE}))
    llm, asked = _openai(first, reply, streaming=streaming)

    written, degradations = _section(llm)

    assert len(asked) == 2
    assert isinstance(written, _HostIdentifiersOut)
    assert degradations == [
        "report section 'host_identifiers' is written with its findings; "
        f"its correction was asked and no answer came: {said}"
    ]


def _whole(content: str | None, end: str = "stop", **message: Any) -> Reply:
    body = _completion({"content": content, **message})
    body["choices"][0]["finish_reason"] = end
    return _json(body)


CUT = "the model's reply to it was cut at the token limit with no text written"
REFUSED = "the model refused to answer it ({})"
NOTHING: dict[str, tuple[bool, Reply, str]] = {
    "refused by its filter": (
        False,
        _whole("", "content_filter"),
        REFUSED.format("content_filter"),
    ),
    "refused beside the text": (False, _whole(None, refusal=QUOTED), REFUSED.format("refusal")),
    "a stream its filter ended": (
        True,
        _streamed("", "content_filter"),
        REFUSED.format("content_filter"),
    ),
    "no choice in the list": (False, _json({**_completion({}), "choices": []}), EMPTY),
    "empty": (False, _whole(""), EMPTY),
    "null": (False, _whole(None), EMPTY),
    "blanks": (False, _whole(" \n\t "), EMPTY),
    "reasoning only": (False, _whole("", reasoning_content="It may be so."), EMPTY),
    "reasoning only, in the text": (False, _whole("<think>It may be so.</think>\n"), EMPTY),
    "reasoning cut at the limit": (False, _whole("", "length", reasoning_content="It"), CUT),
    "reasoning cut at the limit, in the text": (False, _whole("<think>It may", "length"), CUT),
    "a stream of no choice": (True, _events([], []), EMPTY),
    "a stream that ends at once": (True, _events(), EMPTY),
    "an empty stream": (True, _streamed(""), EMPTY),
    "a stream of null": (True, _streamed(None), EMPTY),
    "a stream of blanks": (True, _streamed(" \n"), EMPTY),
    "a stream of reasoning only": (True, _streamed(None, reasoning_content="It may."), EMPTY),
    "a stream cut at the limit": (True, _streamed(None, "length"), CUT),
}
EMPTIES = [pytest.param(*row, id=name) for name, row in NOTHING.items()]


@pytest.mark.parametrize("name", ["section", "narrative", "questions", "agreement"])
@pytest.mark.parametrize(("streaming", "reply", "said"), EMPTIES)
def test_an_empty_correction_leaves_the_answer(
    name: str, streaming: bool, reply: Reply, said: str
) -> None:
    from tests.unit.pipeline.test_an_answer_stands_where_its_correction_is_lost import (
        ROUNDS,
        _said,
    )

    ask, first, _broken = ROUNDS[name]
    llm, asked = _openai(
        _streamed(first) if streaming else _whole(first), reply, streaming=streaming
    )
    agent = NarrativeAgent(llm=llm, token_ledger=TokenLedger(), model_label="m", output_cap=8192)

    stands, degradations, rows = asyncio.run(ask(agent))

    assert len(asked) == 2
    assert stands
    assert _said(degradations).rstrip(".").endswith(f"no answer came: {said}")
    assert rows and all("asked" not in row for row in rows), "each finding was asked"


def test_a_reply_of_thinking_blocks_alone_is_empty() -> None:
    thinking = {"type": "thinking", "thinking": "It may be so.", "signature": "s"}
    text = {"type": "text", "text": "{}"}

    with pytest.raises(transient.EmptyReply):
        transient.answer_held(AIMessage(content=[thinking]))
    for content in ([thinking, text], "<think>a</think> {}", "<think>a</think>b<think>c</think>"):
        reply = AIMessage(content=content)
        assert transient.answer_held(reply) is reply


def test_a_refusal_with_text_beside_it_is_read_as_its_text() -> None:
    refused = {"stop_reason": "refusal"}
    with pytest.raises(transient.EmptyReply, match=r"refused to answer it \(refusal\)"):
        transient.answer_held(AIMessage(content="", response_metadata=refused))
    reply = AIMessage(content="{}", response_metadata=refused)
    assert transient.answer_held(reply) is reply


def test_reasoning_with_no_end_is_text_where_no_limit_cut_it() -> None:
    reply = AIMessage(content="<think>a {}", response_metadata={"finish_reason": "stop"})

    assert transient.answer_held(reply) is reply


@pytest.mark.parametrize("end", ["</think>", "</think> {}", ""])
def test_a_long_reasoning_is_read_in_linear_time(end: str) -> None:
    assert_scales(
        lambda size: AIMessage(content="<think>" + "</think <think>" * size + end),
        LINEAR_FROM,
        says_nothing,
    )


def test_an_empty_correction_of_a_model_list_leaves_the_answer() -> None:
    for reply in (NOTHING["no choice in the list"][1], NOTHING["empty"][1]):
        llm, _asked = _openai(_whole(_WHOLE), reply)

        written, (said,) = _section(
            FallbackChatModel(models=[llm], labels=["a/m"], agent="reporter")
        )

        assert isinstance(written, _HostIdentifiersOut)
        assert said.endswith(EMPTY)


def test_an_empty_correction_of_a_cut_section_leaves_what_is_said_of_the_cut() -> None:
    llm, asked = _openai(_whole(_WHOLE[:60], "length"), _whole(""))

    written, (said,) = _section(llm)

    assert len(asked) == 2
    assert written is None
    assert "reached the output cap of 8192 tokens and was cut off" in said
    assert f"its correction was asked and no answer came: {EMPTY}" in said


@pytest.mark.parametrize("message", [{"content": "no object at all"}, {"content": "{}"}])
def test_a_correction_that_does_not_fit_is_read_as_before(message: dict[str, Any]) -> None:
    llm, _asked = _openai(_whole(_WHOLE), _whole(**message))

    _written, degradations = _section(llm)

    assert not any("no answer came" in said for said in degradations)


def test_a_correction_that_is_a_tool_call_is_read() -> None:
    call = {
        "id": "c1",
        "type": "function",
        "function": {"name": "_HostIdentifiersOut", "arguments": _WHOLE},
    }
    llm, asked = _openai(_whole(_WHOLE), _whole(None, "tool_calls", tool_calls=[call]))

    written, degradations = _section(llm)

    assert len(asked) == 2
    assert isinstance(written, _HostIdentifiersOut)
    assert degradations == []


class TestAnEmptyFirstReply:
    @pytest.mark.parametrize("reply", [_whole(""), _whole(None), _whole(" ")])
    def test_is_asked_again_as_an_answer_that_does_not_fit(self, reply: Reply) -> None:
        llm, asked = _openai(reply, _whole(_WHOLE))

        written, degradations = _section(llm)

        assert len(asked) == 2
        assert isinstance(written, _HostIdentifiersOut)
        assert degradations == []

    @pytest.mark.parametrize(
        ("streaming", "reply", "raised"),
        [
            (False, NOTHING["no choice in the list"][1], IndexError),
            (True, NOTHING["a stream that ends at once"][1], ValueError),
        ],
    )
    def test_with_no_message_is_raised(
        self, streaming: bool, reply: Reply, raised: type[Exception]
    ) -> None:
        llm, asked = _openai(reply, streaming=streaming)

        with pytest.raises(raised) as error:
            _section(llm)

        assert type(error.value) is raised
        assert len(asked) == 1

    def test_twice_is_a_section_that_does_not_fit(self) -> None:
        llm, _asked = _openai(_whole(""))

        written, (said,) = _section(llm)

        assert written is None
        assert "is missing: its answer did not fit the schema" in said
        assert said.endswith(f"its correction was asked and no answer came: {EMPTY}")


def test_an_empty_reply_is_an_answer_where_none_can_stand() -> None:
    async def _run(turns: list[Any]) -> Any:
        return "answer" if len(turns) == 1 else ""

    answer, _left, retries = asyncio.run(
        retry_with_feedback(_run, [HumanMessage(content="q")], [lambda _p: [FOUND]], parse=str)
    )

    assert (answer, retries) == ("", 1)


def test_an_index_error_of_this_program_is_no_empty_reply() -> None:
    with pytest.raises(IndexError) as error:
        [][0]  # noqa: B018

    assert transient.answer_lost(error.value) is None


@pytest.mark.parametrize("streaming", [False, True])
def test_a_malformed_request_ends_the_round(streaming: bool) -> None:
    first = _streamed(_WHOLE) if streaming else _json(_completion({"content": _WHOLE}))
    llm, _asked = _openai(
        first, _error(400, type="invalid_request_error", param="tools"), streaming=streaming
    )

    with pytest.raises(Exception, match="400"):
        _section(llm)


def test_a_section_stands_where_a_model_of_a_list_was_asked() -> None:
    llm, _asked = _openai(_json(_completion({"content": _WHOLE})), _error(200, code=502))

    written, (said,) = _section(FallbackChatModel(models=[llm], labels=["a/m"], agent="reporter"))

    assert isinstance(written, _HostIdentifiersOut)
    assert said.endswith(UNREADABLE.format("ValueError"))


def _event(kind: str, **body: Any) -> str:
    return f"event: {kind}\ndata: {json.dumps({'type': kind, **body})}\n\n"


def _claude_streamed(text: str) -> str:
    message = {
        "id": "m",
        "type": "message",
        "role": "assistant",
        "model": "m",
        "content": [],
        "stop_reason": None,
        "stop_sequence": None,
        "usage": {"input_tokens": 1, "output_tokens": 1},
    }
    return "".join(
        [
            _event("message_start", message=message),
            _event("content_block_start", index=0, content_block={"type": "text", "text": ""}),
            _event("content_block_delta", index=0, delta={"type": "text_delta", "text": text}),
            _event("content_block_stop", index=0),
            _event(
                "message_delta",
                delta={"stop_reason": "end_turn", "stop_sequence": None},
                usage={"output_tokens": 1},
            ),
            _event("message_stop"),
        ]
    )


def _anthropic(*replies: tuple[int, str, str]) -> tuple[Any, list[int]]:
    """The platform's Claude model on a transport of the client library its SDK is built on."""
    settings = Settings(_env_file=None, llm={"anthropic": {"api_key": KEY}})
    model = AnthropicProvider(settings).build_model(
        model="claude-haiku-4-5", temperature=0.0, max_tokens=8192, streaming=True
    )
    flavour = __import__(anthropic.DefaultAsyncHttpxClient.__mro__[1].__module__.split(".")[0])
    asked: list[int] = []

    def _answer(_request: Any) -> Any:
        asked.append(1)
        status, text, kind = replies[min(len(asked), len(replies)) - 1]
        return flavour.Response(status, text=text, headers={"content-type": kind})

    model.__dict__["_async_client"] = anthropic.AsyncAnthropic(
        api_key=KEY,
        max_retries=0,
        http_client=flavour.AsyncClient(transport=flavour.MockTransport(_answer)),
    )
    return model, asked


_EVENTS = "text/event-stream"


@pytest.mark.parametrize(
    "reply",
    [
        pytest.param(
            _claude_streamed("x").replace('"type": "text_delta"', '"type": "text_del', 1),
            id="a broken event",
        ),
        pytest.param("event: message_start\ndata: {\n\n", id="a broken first event"),
    ],
)
def test_a_section_stands_on_the_other_client(reply: str) -> None:
    llm, asked = _anthropic((200, _claude_streamed(_WHOLE), _EVENTS), (200, reply, _EVENTS))

    written, (said,) = _section(llm)

    assert len(asked) == 2
    assert isinstance(written, _HostIdentifiersOut)
    assert said.endswith(UNREADABLE.format("JSONDecodeError"))


class _Refuses(BaseCallbackHandler):
    """A callback of this program that fails before the second request, or after its reply."""

    raise_error = True
    run_inline = True

    def __init__(self, where: str) -> None:
        self.where = where
        self.calls = 0

    def on_chat_model_start(self, *_args: Any, **_kwargs: Any) -> None:
        self.calls += 1
        if self.calls == 2 and self.where == "before":
            raise ValueError("a fault of ours")

    def on_llm_end(self, *_args: Any, **_kwargs: Any) -> None:
        if self.calls == 2 and self.where == "after":
            raise ValueError("a fault of ours")


class TestAnErrorOfThisProgramIsRaised:
    @pytest.mark.parametrize("where", ["before", "after"])
    def test_of_what_builds_the_request_or_reads_the_reply(self, where: str) -> None:
        llm, asked = _openai(_json(_completion({"content": "answer"})))
        turns = 0
        lost: list[str] = []

        async def _run(messages: list[Any]) -> Any:
            nonlocal turns
            turns += 1

            async def _call() -> Any:
                if turns == 2 and where == "before":
                    raise ValueError("a fault of ours")
                reply = await llm.ainvoke(messages)
                if turns == 2:
                    raise ValueError("a fault of ours")
                return reply

            return await transient.retry_on_connection_error(_call)

        with pytest.raises(ValueError, match="a fault of ours"):
            asyncio.run(
                retry_with_feedback(
                    correction_held(_run),
                    [HumanMessage(content="q")],
                    [lambda _p: [FOUND]],
                    parse=str,
                    on_uncorrected=lost.append,
                )
            )

        assert lost == []
        assert len(asked) == (1 if where == "before" else 2)

    @pytest.mark.parametrize("where", ["before", "after"])
    def test_of_a_callback(self, where: str) -> None:
        llm, _asked = _openai(_json(_completion({"content": _WHOLE})))
        llm.callbacks = [_Refuses(where)]

        with pytest.raises(ValueError, match="a fault of ours"):
            _section(llm)

    def test_of_a_ledger_read_inside_the_retried_call(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        read = {
            "id": "c1",
            "type": "function",
            "function": {
                "name": READ_EVIDENCE_TOOL,
                "arguments": json.dumps({"evidence_id": "ev_0001"}),
            },
        }
        llm, asked = _openai(
            _json(_completion({"content": _WHOLE})), _json(_completion({"tool_calls": [read]}))
        )
        composer = ReportComposer(llm=llm, section_max_tokens=8192)
        composer.ledger_reads = LedgerReads(LEDGER)

        def _fails(*_args: Any, **_kwargs: Any) -> str:
            raise ValueError("a fault of ours")

        monkeypatch.setattr(LedgerReads, "read", _fails)

        with pytest.raises(ValueError, match="a fault of ours"):
            asyncio.run(
                composer._invoke(
                    [HumanMessage(content="x")],
                    _HostIdentifiersOut,
                    section="host_identifiers",
                    validators=[lambda _p: [FOUND]],
                )
            )
        assert len(asked) == 2

    def test_of_a_model_list_s_own_code(self, monkeypatch: pytest.MonkeyPatch) -> None:
        llm, asked = _openai(_json(_completion({"content": _WHOLE})))
        chain = FallbackChatModel(models=[llm], labels=["a/m"], agent="reporter")
        readable = FallbackChatModel._readable_by

        def _fails(self: Any, index: int, messages: Any) -> Any:
            if asked:
                raise ValueError("a fault of ours")
            return readable(self, index, messages)

        monkeypatch.setattr(FallbackChatModel, "_readable_by", _fails)

        with pytest.raises(ValueError, match="a fault of ours"):
            _section(chain)


class _Unwrapped(BaseChatModel):
    """A model of an adapter that uses none of the platform's class wrappers."""

    asked: list[int] = []

    @property
    def _llm_type(self) -> str:
        return "unwrapped"

    def _generate(self, messages: Any, stop: Any = None, run_manager: Any = None, **kwargs: Any):
        self.asked.append(1)
        raise KeyError(QUOTED)


def test_any_adapter_s_model_is_read_alike() -> None:
    for ask in (
        lambda llm: llm.invoke("q"),
        lambda llm: asyncio.run(llm.ainvoke("q")),
    ):
        with pytest.raises(KeyError) as raised:
            ask(_Unwrapped(asked=[]))

        assert transient.answer_lost(raised.value) == (UNREADABLE.format("KeyError"), True)
    assert transient.answer_lost(KeyError(QUOTED)) is None


@pytest.mark.parametrize("name", ["narrative", "questions", "agreement"])
def test_every_other_round_keeps_its_answer(name: str) -> None:
    from tests.unit.pipeline.test_an_answer_stands_where_its_correction_is_lost import (
        ROUNDS,
        _said,
    )

    ask, first, _broken = ROUNDS[name]
    llm, asked = _openai(_json(_completion({"content": first})), _error(200, code=502))
    agent = NarrativeAgent(llm=llm, token_ledger=TokenLedger(), model_label="m", output_cap=8192)

    stands, degradations, _rows = asyncio.run(ask(agent))

    assert len(asked) == 2
    assert stands
    assert _said(degradations).endswith(f"no answer came: {UNREADABLE.format('ValueError')}.")
