"""A Claude stream that runs out before its closing event is a dropped connection.

Anthropic ends every answer with a ``message_delta`` naming its
``stop_reason``. A proxy or a restarted server can end the response cleanly
before it, and the pieces joined so far read as a whole answer. It is raised
as the connection error the other adapters raise, so it is asked again,
charged, and handed to the next model of a list.
"""

from __future__ import annotations

import json
from typing import Any

import httpx2
import openai
import pytest

from malspark.core.config import Settings
from malspark.llm import transient
from malspark.llm.anthropic_provider import AnthropicProvider, with_complete_streams
from tests.unit.llm.anthropic_wire import MODEL, install, message, streamed

WHOLE = message(
    [{"type": "text", "text": "CLAIM: it reads a file"}],
    stop="end_turn",
    usage={"input_tokens": 40, "output_tokens": 6},
)


def _cut(answer: dict[str, Any]) -> bytes:
    """The stream of ``answer`` as far as its last piece, and nothing after it."""
    return streamed(answer).split(b"event: message_delta")[0]


class _Server:
    def __init__(self, *bodies: bytes) -> None:
        self.bodies = list(bodies)
        self.sent: list[dict[str, Any]] = []

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        self.sent.append(json.loads(request.content))
        body = self.bodies[min(len(self.sent), len(self.bodies)) - 1]
        return httpx2.Response(200, headers={"content-type": "text/event-stream"}, content=body)


@pytest.fixture(autouse=True)
def _no_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(transient, "_wait_for", lambda *_a, **_k: 0.0)


def _model(monkeypatch: pytest.MonkeyPatch, server: _Server) -> Any:
    install(monkeypatch, server)  # type: ignore[arg-type]
    settings = Settings(_env_file=None, llm={"anthropic": {"api_key": "test-value"}})
    return AnthropicProvider(settings).build_model(MODEL, 0.0, max_tokens=64, streaming=True)


def test_a_cut_stream_is_raised_and_not_read_as_an_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    server = _Server(_cut(WHOLE))
    with pytest.raises(openai.APIConnectionError) as caught:
        _model(monkeypatch, server).invoke("go")
    assert len(server.sent) == transient.DEFAULT_ATTEMPTS
    assert getattr(caught.value, transient.PIECES_ATTRIBUTE, 0) > 0, "what streamed is charged"


@pytest.mark.asyncio
async def test_an_async_cut_stream_is_asked_again(monkeypatch: pytest.MonkeyPatch) -> None:
    server = _Server(_cut(WHOLE), streamed(WHOLE))
    answer = await _model(monkeypatch, server).ainvoke("go")
    assert answer.text == "CLAIM: it reads a file"
    assert len(server.sent) == 2
    assert server.sent[0] == server.sent[1]


def test_a_whole_stream_is_the_answer_it_was(monkeypatch: pytest.MonkeyPatch) -> None:
    server = _Server(streamed(WHOLE))
    answer = _model(monkeypatch, server).invoke("go")
    assert answer.response_metadata["stop_reason"] == "end_turn"
    assert len(server.sent) == 1


def test_a_closing_event_that_gives_no_reason_closes_the_answer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A proxy that leaves the reason null still sent the whole answer."""
    server = _Server(streamed({**WHOLE, "stop_reason": None}))
    answer = _model(monkeypatch, server).invoke("go")
    assert answer.text == "CLAIM: it reads a file"
    assert len(server.sent) == 1


class _Chunked:
    """A chat class streaming two pieces and no closing event."""

    stream_usage = True

    def _stream(self, *_args: Any, **_kwargs: Any) -> Any:
        yield "a piece"
        yield "another piece"

    async def _astream(self, *_args: Any, **_kwargs: Any) -> Any:
        yield "a piece"


class TestWhatIsNotJudged:
    def test_a_stream_its_reader_closed(self) -> None:
        pieces = with_complete_streams(_Chunked)()._stream([])
        assert next(pieces) == "a piece"
        pieces.close()

    def test_a_stream_asked_for_without_usage(self) -> None:
        pieces = with_complete_streams(_Chunked)()._stream([], stream_usage=False)
        assert list(pieces) == ["a piece", "another piece"]

    def test_the_same_stream_with_usage_is_judged(self) -> None:
        with pytest.raises(openai.APIConnectionError):
            list(with_complete_streams(_Chunked)()._stream([]))
