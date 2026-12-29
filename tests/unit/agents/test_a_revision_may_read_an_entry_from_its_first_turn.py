"""A turn whose request names ledger entries by id offers ``read_evidence`` from its first request.

A revision's lines, cited entries and peer claims name entries by id, most of
them no call of its own. A first pass keeps the tool list it always had, and
a question asked after a loop sends the loop's own list, so it goes on over
the conversation the provider has cached.
"""

from __future__ import annotations

import logging
from typing import Any

import pytest
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, ToolMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_core.utils.function_calling import convert_to_openai_tool

from malspark.agents import base_agent
from malspark.agents.base_agent import BaseAnalyst
from malspark.agents.tool_answer_clearing import READ_EVIDENCE_TOOL
from malspark.pipeline.nodes import _peer_entries_read, _round_convergence, _round_line_facts
from malspark.schemas.evidence import LedgerEntry
from malspark.schemas.isr_models import AgentISR
from tests.unit.agents.test_old_tool_answers_are_cleared import (
    REPORT,
    _Container,
    _lookup,
    _settings,
    _window,
)
from tests.unit.llm import test_a_question_continues_the_loop_s_cached_conversation as cached

PEER_ANSWER = "int FUN_00405750(void) { return 7; }"
BOTH = ["lookup", READ_EVIDENCE_TOOL]


class _Reader(BaseChatModel):
    """Calls ``read_evidence`` for ``wanted`` once where it is offered, then reports."""

    wanted: str = "ev_0003"
    binds: bool = True
    reads_again: bool = True
    seen: list = []

    def _generate(
        self, messages: Any, stop: Any = None, run_manager: Any = None, **kwargs: Any
    ) -> ChatResult:
        tools = [t["function"]["name"] for t in kwargs.get("tools") or []]
        self.seen.append((list(messages), tools))
        read = any(isinstance(m, ToolMessage) for m in messages)
        if READ_EVIDENCE_TOOL in tools and self.reads_again and not read:
            call = {"name": READ_EVIDENCE_TOOL, "args": {"evidence_id": self.wanted}, "id": "c0"}
            turn = AIMessage(content="", tool_calls=[call])
        else:
            turn = AIMessage(content=REPORT)
        return ChatResult(generations=[ChatGeneration(message=turn)])

    @property
    def _llm_type(self) -> str:
        return "reader"

    def bind_tools(self, tools: Any, **_: Any) -> Any:
        if not self.binds:
            raise NotImplementedError("no tools here")
        return self.bind(tools=[convert_to_openai_tool(t) for t in tools])


class _Analyst(BaseAnalyst):
    def _system_prompt(self, fallback: Any, tools: Any = None) -> str:
        return "You are a static analyst."

    def analyze(self, data: str) -> str:  # pragma: no cover - not exercised
        return ""

    def revise(self, *args: Any, **kwargs: Any) -> str:
        from langchain_core.messages import HumanMessage, SystemMessage

        said = [SystemMessage(content="You are a static analyst."), HumanMessage(content=args[3])]
        return self.revision_answer(said)

    def _validate_isr(self, isr: AgentISR, *_args: Any, **_kwargs: Any) -> AgentISR:
        return isr


def _agent(model: _Reader, *, tools: bool = True) -> _Analyst:
    agent = _Analyst(llm=model, name="static")
    agent.logger = logging.getLogger("test.revision.read")
    agent.run_state_block = "sample: c"
    agent.run_state_source = {
        "evidence_ledger": [
            LedgerEntry(
                id="ev_0003", seq=3, agent="reverser", tool="decompile", output=PEER_ANSWER
            ).model_dump()
        ]
    }
    agent._container = _Container(_window(1_000_000))
    agent.tools = [_lookup(10)] if tools else []
    return agent


def _revise(model: _Reader, *, tools: bool = True) -> tuple[_Analyst, str]:
    agent = _agent(model, tools=tools)
    with _settings():
        text, _isr = agent.safe_revise_isr("", "", {}, "Your claim 1 is contested [ev_0003].", 1)
    return agent, text


def test_a_revision_offers_it_from_its_first_request_and_reads_a_peer_s_entry() -> None:
    model = _Reader(seen=[])

    agent, text = _revise(model)

    assert [tools for _sent, tools in model.seen] == [BOTH, BOTH]
    answer = next(m for m in model.seen[-1][0] if isinstance(m, ToolMessage))
    assert PEER_ANSWER in str(answer.content)
    assert "CLAIM" in text
    (row,) = agent._evidence_entries
    assert (row.tool, row.repeated_of) == (READ_EVIDENCE_TOOL, "ev_0003")


def test_a_first_pass_keeps_its_tool_list() -> None:
    model = _Reader(seen=[])
    agent = _agent(model)
    with _settings():
        agent.execute_tool_loop([("system", "s"), ("human", "Analyse.")])

    assert model.seen
    assert all(tools == ["lookup"] for _sent, tools in model.seen)


def test_a_first_pass_after_a_revision_keeps_its_own_list() -> None:
    model = _Reader(seen=[])
    agent, _text = _revise(model)
    model.seen.clear()
    with _settings():
        agent.execute_tool_loop([("system", "s"), ("human", "Analyse.")])

    assert model.seen
    assert all(tools == ["lookup"] for _sent, tools in model.seen)


@pytest.mark.parametrize(
    ("task", "offered"),
    [("Does ev_0003 hold the key?", BOTH), ("Which function writes the file?", ["lookup"])],
)
def test_a_delegated_task_that_names_an_entry_offers_it(task: str, offered: list[str]) -> None:
    model = _Reader(seen=[])
    agent = _agent(model)
    with _settings():
        agent.answer_task(task)

    assert model.seen[0][1] == offered


def test_an_analyst_with_no_tools_revises_in_one_call_that_names_none() -> None:
    model = _Reader(seen=[])

    _agent_, text = _revise(model, tools=False)

    assert [tools for _sent, tools in model.seen] == [[]]
    assert READ_EVIDENCE_TOOL not in "".join(str(m.content) for m in model.seen[0][0])
    assert "CLAIM" in text


def test_a_model_that_binds_no_tool_revises_in_one_call_that_names_none() -> None:
    model = _Reader(seen=[], binds=False)

    agent, text = _revise(model)

    assert [tools for _sent, tools in model.seen] == [[]]
    assert READ_EVIDENCE_TOOL not in "".join(str(m.content) for m in model.seen[0][0])
    assert any("could not bind its tools" in r for r in agent.degradation_reasons)
    assert "CLAIM" in text


def test_the_request_is_measured_with_the_tool_it_carries() -> None:
    model = _Reader(seen=[], reads_again=False)
    agent = _agent(model)
    with _settings():
        agent.execute_tool_loop([("system", "s"), ("human", "Analyse.")])
    alone = agent._definitions_sent()

    revised, _text = _revise(model)

    assert revised._definitions_sent() > alone > 0


class TestAQuestionAfterTheLoopSendsItsList:
    """On the wire: the question's request goes on over what the loop cached."""

    def _run(self, monkeypatch: pytest.MonkeyPatch, *, first: bool) -> tuple[list[Any], list[Any]]:
        original = BaseAnalyst.execute_tool_loop

        def loop(self: Any, messages: Any, **kwargs: Any) -> str:
            if not kwargs.get("asked"):
                kwargs["names_entries"] = first
            return original(self, messages, **kwargs)

        monkeypatch.setattr(base_agent.BaseAnalyst, "execute_tool_loop", loop)
        _wire, sent, questions = cached._run(monkeypatch, 1)
        return sent, questions

    @pytest.mark.parametrize("first", [True, False])
    def test_one_tool_list_and_one_cached_prefix(
        self, monkeypatch: pytest.MonkeyPatch, first: bool
    ) -> None:
        sent, questions = self._run(monkeypatch, first=first)

        names = {tuple(t["name"] for t in body["tools"]) for body in [*sent, *questions]}
        assert names == {("lookup", READ_EVIDENCE_TOOL) if first else ("lookup",)}
        cache = cached._Cache()
        for body in sent:
            cache.send(body)
        whole = len(cached._canonical(sent[-1], len(sent[-1]["messages"])))
        assert cache.send(questions[0]) == (whole, 0)


def test_an_entry_read_back_is_none_the_round_filed() -> None:
    read = {
        "id": "ev_0010",
        "agent": "static",
        "tool": READ_EVIDENCE_TOOL,
        "args": {"evidence_id": "ev_0003"},
        "output": PEER_ANSWER,
        "repeated_of": "ev_0003",
    }
    new = {"id": "ev_0011", "agent": "static", "tool": "decompile", "output": "FUN_00406000"}
    isr = AgentISR(agent_id="static", domain="static", claims=[])

    record = _facts([read, new], isr)

    assert record["filed"] == {"static": ["ev_0011"]}
    assert _facts([read], isr)["lines"][0]["changed"] == []


def test_a_peer_s_entry_read_back_is_one_the_round_showed() -> None:
    ledger = [
        LedgerEntry(id="ev_0001", seq=1, agent="pipeline", tool="identity"),
        LedgerEntry(id="ev_0002", seq=2, agent="static", tool="decompile"),
        LedgerEntry(id="ev_0003", seq=3, agent="reverser", tool="decompile"),
    ]
    reads = [
        {"id": f"ev_001{n}", "agent": "static", "tool": READ_EVIDENCE_TOOL, "repeated_of": of}
        for n, of in enumerate(["ev_0001", "ev_0002", "ev_0003", "ev_0003"])
    ]
    state: Any = {"evidence_ledger": ledger}

    assert _peer_entries_read(state, reads, {"static", "reverser"}) == {"static": ["ev_0003"]}
    assert _peer_entries_read(state, [], {"static", "reverser"}) == {}


def test_a_read_back_is_no_call_that_excuses_moving_towards_a_peer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from malspark.pipeline import nodes

    seen: list[dict[str, int]] = []
    monkeypatch.setattr(
        nodes, "convergence_flags", lambda _b, _a, _r, calls, *_x, **_k: seen.append(calls) or []
    )
    read = {"id": "ev_0010", "agent": "static", "tool": READ_EVIDENCE_TOOL}
    _round_convergence({}, {}, {}, [], [{**read, "repeated_of": "ev_0003"}])  # type: ignore[typeddict-item]
    _round_convergence({}, {}, {}, [], [{**read, "tool": "decompile"}])  # type: ignore[typeddict-item]

    assert seen == [{}, {"static": 1}]


def _facts(rows: list[dict[str, Any]], isr: AgentISR) -> dict[str, Any]:
    line = "[analysts: static] 0x5750 returns 7 [ev_0003]. [blocking: ev_0003 says so]"
    known: dict[str, Any] = {
        "contested": [line],
        "places": [],
        "asked": ["static"],
        "revised": ["static"],
        "shown": {},
        "participants": ["static"],
        "round_ledger": rows,
        "before": {"static": isr},
        "after": {"static": isr},
    }
    return _round_line_facts(**known)
