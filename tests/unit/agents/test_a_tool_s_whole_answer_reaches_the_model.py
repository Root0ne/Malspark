"""What a tool server answered is what the model reads, whichever way the server wrote it.

Every block of an answer is said: text and embedded text as they are, a
structured answer as JSON where no text stands beside it, and a block no text
can show as one line naming its type, MIME type and size. A message whose only
fault is half of a UTF-16 pair is read with U+FFFD in its place. A tool list
given in pages is read to its end, and an answer that does not match the
schema its tool declares is kept.
"""

from __future__ import annotations

import asyncio
import json
import logging
from types import SimpleNamespace
from typing import Any

import anyio
import pytest
from mcp import ClientSession, types
from mcp.server.lowlevel import Server
from mcp.shared.memory import create_client_server_memory_streams
from mcp.shared.message import SessionMessage
from pydantic import ValidationError

from malspark.agents.answer_blocks import answer_text
from malspark.agents.mcp_client import (
    MCPLangChainToolkit,
    _Messages,
    _ProtocolLinesOnly,
    _without_lone_surrogates,
)
from tests.linear_cost import assert_scales

IMAGE = types.ImageContent(type="image", data="AAAA", mimeType="image/png")
NOTE = types.EmbeddedResource(
    type="resource",
    resource=types.TextResourceContents(uri="file:///r/notes.txt", text="embedded words"),
)
BLOB = types.EmbeddedResource(
    type="resource",
    resource=types.BlobResourceContents(
        uri="file:///r/out.bin", blob="AAA=", mimeType="application/x-out"
    ),
)


def _text(text: str) -> types.TextContent:
    return types.TextContent(type="text", text=text)


class TestTheText:
    def test_text_and_embedded_text_are_said_as_they_are(self) -> None:
        assert answer_text([_text("one"), NOTE, _text("two")]) == "one\nembedded words\ntwo"

    def test_a_structured_answer_with_no_text_is_its_json(self) -> None:
        assert json.loads(answer_text([], {"rows": [1, 2]})) == {"rows": [1, 2]}
        assert answer_text([_text("two rows")], {"rows": [1, 2]}) == "two rows"

    def test_a_block_no_text_can_show_is_named_with_its_type_and_size(self) -> None:
        assert answer_text([IMAGE]) == ("[image content, image/png, 3 bytes; not shown as text]")
        said = answer_text([_text("see the file"), BLOB])
        assert said.startswith("see the file\n[resource content, application/x-out, 2 bytes, at ")

    def test_what_a_server_wrote_about_a_block_is_one_bounded_line(self) -> None:
        block = SimpleNamespace(type="image", data="AAAA", mimeType="x\n\x1b[31m" + "y" * 5_000)

        said = answer_text([block])

        assert "\n" not in said and "\x1b" not in said and len(said) < 500

    def test_an_answer_of_nothing_is_empty(self) -> None:
        assert answer_text([]) == answer_text(None) == ""


def _toolkit(result: Any) -> Any:
    async def call_tool(_name: str, arguments: dict[str, Any], **_: Any) -> Any:
        return result

    toolkit = MCPLangChainToolkit(None)
    toolkit.session = SimpleNamespace(call_tool=call_tool)  # type: ignore[assignment]
    return toolkit._create_langchain_tool(
        types.Tool(name="look", description="look", inputSchema={"type": "object"})
    )


class TestTheCall:
    @pytest.mark.parametrize(
        ("result", "said"),
        [
            (types.CallToolResult(content=[NOTE]), "embedded words"),
            (types.CallToolResult(content=[], structuredContent={"family": "none"}), '"family"'),
            (types.CallToolResult(content=[IMAGE]), "image/png"),
            (types.CallToolResult(content=[NOTE], isError=True), "embedded words"),
        ],
        ids=["embedded", "structured", "image", "error"],
    )
    def test_the_agent_reads_it(self, result: Any, said: str) -> None:
        assert said in str(asyncio.run(_toolkit(result).ainvoke({})))


LONE = '{"jsonrpc":"2.0","id":7,"result":{"text":"a\\ud800b"}}'


def _refused(line: str) -> ValidationError:
    try:
        types.JSONRPCMessage.model_validate_json(line)
    except ValidationError as exc:
        return exc
    raise AssertionError("the line parsed")


def _read(kind: Any, line: str) -> tuple[list[Any], Any]:
    async def main() -> tuple[list[Any], Any]:
        send, receive = anyio.create_memory_object_stream[Any](2)
        await send.send(_refused(line))
        await send.aclose()
        stream = kind(receive, "kit")
        if hasattr(stream, "reads_redraws"):
            stream.reads_redraws = False
        async with stream:
            return [item async for item in stream], stream

    return asyncio.run(main())


class TestHalfOfAPair:
    @pytest.mark.parametrize("kind", [_Messages, _ProtocolLinesOnly], ids=["http", "stdio"])
    def test_the_answer_it_stands_in_is_read_with_a_replacement(
        self, kind: Any, caplog: pytest.LogCaptureFixture
    ) -> None:
        with caplog.at_level(logging.WARNING):
            (item,), stream = _read(kind, LONE)

        assert isinstance(item, SessionMessage)
        assert item.message.root.result == {"text": "a\ufffdb"}  # type: ignore[union-attr]
        assert stream.replaced == 1 and stream.ended is True
        assert "half of a UTF-16 pair" in caplog.text

    def test_a_whole_pair_and_every_other_line_are_left_as_they_are(self) -> None:
        assert _without_lone_surrogates('{"jsonrpc":"2.0","x":"\\ud83d\\ude00"}') is None
        assert _without_lone_surrogates("strings: \\ud800 " + LONE) is None
        assert _without_lone_surrogates('{"level":"info","x":"\\ud800"}') is None

    def test_reading_a_line_is_linear(self) -> None:
        def line(pairs: int) -> str:
            return LONE.replace("\\ud800", "\\ud800x" * pairs)

        assert_scales(line, 40_000, _without_lone_surrogates)


class TestTheToolList:
    def _session(self, pages: dict[str | None, tuple[list[str], str | None]]) -> Any:
        async def list_tools(params: Any = None) -> Any:
            names, after = pages[getattr(params, "cursor", None)]
            return SimpleNamespace(
                tools=[SimpleNamespace(name=name) for name in names], nextCursor=after
            )

        return SimpleNamespace(list_tools=list_tools)

    def _names(self, pages: dict[str | None, tuple[list[str], str | None]]) -> list[str]:
        listed = asyncio.run(MCPLangChainToolkit(None)._listed_tools(self._session(pages)))
        return [tool.name for tool in listed]

    def test_every_page_is_read(self) -> None:
        pages = {None: (["a"], "2"), "2": (["b"], "3"), "3": (["c"], None)}
        assert self._names(pages) == ["a", "b", "c"]

    def test_a_page_named_twice_ends_the_list(self) -> None:
        assert self._names({None: (["a"], "2"), "2": (["b"], "2")}) == ["a", "b"]


class TestAnAnswerPastItsSchema:
    async def _asked(self, *, kept: bool) -> Any:
        """The answer the client library gives for a tool that breaks its own output schema."""
        server: Any = Server("kit")
        rows = {"type": "object", "properties": {"rows": {"type": "integer"}}, "required": ["rows"]}

        @server.list_tools()
        async def _listed() -> list[types.Tool]:
            return [types.Tool(name="look", inputSchema={"type": "object"}, outputSchema=rows)]

        # A result as it is goes past the server library's own check.
        @server.call_tool()
        async def _called(_name: str, _arguments: dict[str, Any]) -> types.CallToolResult:
            return types.CallToolResult(
                content=[_text("nine rows")], structuredContent={"rows": "nine"}
            )

        answer: Any = None
        async with (
            create_client_server_memory_streams() as (near, far),
            anyio.create_task_group() as group,
        ):
            group.start_soon(server.run, *far, server.create_initialization_options())
            async with ClientSession(*near) as session:
                if kept:
                    MCPLangChainToolkit(None)._keep_an_answer_past_its_schema(session)
                await session.initialize()
                try:
                    answer = await session.call_tool("look", {})
                finally:
                    group.cancel_scope.cancel()
        return answer

    def test_it_is_kept_and_said(self, caplog: pytest.LogCaptureFixture) -> None:
        with caplog.at_level(logging.WARNING):
            answer = asyncio.run(asyncio.wait_for(self._asked(kept=True), 30))

        assert answer.structuredContent == {"rows": "nine"}
        assert answer_text(answer.content) == "nine rows"
        assert "the answer of look is kept as it came" in caplog.text

    def test_the_library_alone_loses_it(self) -> None:
        with pytest.raises(BaseException) as caught:
            asyncio.run(asyncio.wait_for(self._asked(kept=False), 30))
        assert "Invalid structured content" in repr(caught.value)

    def test_a_library_without_the_check_is_said(self, caplog: pytest.LogCaptureFixture) -> None:
        with caplog.at_level(logging.WARNING):
            MCPLangChainToolkit(None)._keep_an_answer_past_its_schema(SimpleNamespace())
        assert "may be lost" in caplog.text
