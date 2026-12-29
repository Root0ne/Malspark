"""A number a model wrote inside quotes of its own is read as that number, and said to be.

Only for an argument whose schema takes a number, and only where the quotes
hold a number and nothing else. An argument that takes text alone keeps its
quotes, which may be part of what it searches for.
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from typing import Any

import pytest
from langchain_core.tools import StructuredTool
from mcp.types import CallToolResult, TextContent

from malspark.agents.evidence_recorder import (
    REPAIRED_NOTICE,
    ArgumentRepairs,
    EvidenceRecorder,
    RepeatGuard,
    record_tools,
)
from malspark.agents.mcp_client import MCPLangChainToolkit
from malspark.agents.null_arguments import unquoted_numbers
from malspark.providers.server_guard import ServerGuard
from malspark.schemas.evidence import EvidenceCounter
from malspark.tools.errors import SERVER_RESTING

EITHER = {"anyOf": [{"type": "integer"}, {"type": "string"}, {"type": "null"}], "default": None}
SCHEMA = {
    "type": "object",
    "properties": {
        "rva": EITHER,
        "length": {"type": "integer"},
        "ratio": {"type": "number"},
        "needle": {"type": "string"},
        "listed": {"type": ["integer", "string"]},
    },
}


class _Session:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    async def call_tool(self, name: str, arguments: dict[str, Any], **_: Any) -> Any:
        self.calls.append(dict(arguments))
        return CallToolResult(content=[TextContent(type="text", text="ok")], isError=False)


def _recorded(
    repairs: ArgumentRepairs | None = None, guard: ServerGuard | None = None
) -> tuple[Any, _Session, EvidenceRecorder]:
    session = _Session()
    toolkit = MCPLangChainToolkit(None, guard=guard)
    toolkit.session = session  # type: ignore[assignment]
    attached = toolkit._create_langchain_tool(
        SimpleNamespace(name="read", description="r", inputSchema=SCHEMA, annotations=None)
    )
    recorder = EvidenceRecorder("static", counter=EvidenceCounter())
    (tool,) = record_tools([attached], recorder, RepeatGuard(), repairs=repairs)
    return tool, session, recorder


def _call(tool: Any, args: dict[str, Any]) -> str:
    return str(asyncio.run(tool.ainvoke(args)))


@pytest.mark.parametrize(
    ("argument", "written", "sent"),
    [
        ("rva", '"0x1f0"', "0x1f0"),
        ("rva", '"496"', "496"),
        ("listed", '"0X1F0"', "0X1F0"),
        ("length", '"32"', 32),
        ("length", '"0x20"', 32),
        ("length", '"-4"', -4),
        ("ratio", '"0.5"', 0.5),
        ("ratio", '"0xfffff80001234567"', float(0xFFFFF80001234567)),
        ("ratio", '"9007199254740993"', float(9007199254740993)),
    ],
)
def test_the_number_is_sent_and_the_repair_recorded(argument: str, written: str, sent: Any) -> None:
    tool, session, recorder = _recorded()

    answer = _call(tool, {argument: written})

    assert session.calls == [{argument: sent}]
    assert type(session.calls[0][argument]) is type(sent)
    said = f"Repaired in this call: `{argument}` was read as the number inside its"
    assert said in answer
    (entry,) = recorder.entries
    assert entry.args[argument] == sent
    assert entry.args_repaired is True
    assert json.loads(str(entry.args_raw)) == {argument: written}


@pytest.mark.parametrize(
    "written",
    ['"http"', '"0x"', '"12 34"', '""12""', '"12', "'12'", '"0x1g"', '"1e5"', '"\u0661"', "12"],
)
def test_anything_else_stays_as_written(written: str) -> None:
    tool, session, recorder = _recorded()

    answer = _call(tool, {"rva": written})

    assert session.calls == [{"rva": written}]
    assert "Repaired" not in answer
    (entry,) = recorder.entries
    assert (entry.args_repaired, entry.args_raw) == (False, None)


@pytest.mark.parametrize("written", ['"443"', '"0x401000"', '"a text"'])
def test_an_argument_that_takes_text_alone_keeps_its_quotes(written: str) -> None:
    tool, session, recorder = _recorded()

    _call(tool, {"needle": written})

    assert session.calls == [{"needle": written}]
    assert recorder.entries[0].args_repaired is False


def test_a_call_that_was_not_sent_is_not_said_to_have_been() -> None:
    guard = ServerGuard("code", failures_to_open=1)
    guard.failed("the server did not answer in time")
    tool, session, recorder = _recorded(guard=guard)

    answer = _call(tool, {"length": '"5"'})

    assert session.calls == []
    assert SERVER_RESTING in answer
    assert "Repaired in this call: `length` was read as the number inside its quotes." in answer
    assert "sent:" not in answer
    assert recorder.entries[0].args_repaired is True


def test_a_tool_of_the_platform_is_read_the_same() -> None:
    def page(limit: int, text: str = "") -> str:
        """One page."""
        return f"{limit!r} {text}"

    recorder = EvidenceRecorder("static", counter=EvidenceCounter())
    (tool,) = record_tools([StructuredTool.from_function(page)], recorder, RepeatGuard())

    answer = str(tool.invoke({"limit": '"5"', "text": '"5"'}))

    assert '5 "5"' in answer
    assert recorder.entries[0].args == {"limit": 5, "text": '"5"'}


def test_a_call_that_was_closed_off_too_is_still_known_as_one() -> None:
    repairs = ArgumentRepairs()
    repairs.note("read", {"rva": '"0x10"'}, '{"rva": "\\"0x10\\""')
    tool, session, recorder = _recorded(repairs)

    answer = _call(tool, {"rva": '"0x10"'})

    assert session.calls == [{"rva": "0x10"}]
    assert REPAIRED_NOTICE.strip() in answer
    assert recorder.entries[0].args_raw == '{"rva": "\\"0x10\\""'


def test_a_number_longer_than_any_a_tool_takes_is_left_as_written() -> None:
    args = {"length": '"' + "1" * 1_000_000 + '"'}
    assert unquoted_numbers(args, _recorded()[0].args_schema) == (args, ())
