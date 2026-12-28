"""An identical call is pointed at its last answer only where running it could tell nothing new.

That is a call of a tool known to be read-only, whose last answer is settled,
with no call that may change state on its server since. Everything else runs as
often as it is asked: a pending answer, a failure, a call of a tool nothing
says is read-only. The third equal answer in a row is told to the model as a
fact. An answer the conversation had no room for whole is compared as the tool
gave it, however little of it was shown. A loop that keeps collecting them ends
as stalled: soon where the calls are known to change nothing and their answers
are finished. For any other tool, for a pending answer and for one with a number
as its status it takes one call's 32nd equal answer and the time the platform
itself would wait for a sandbox.
"""

from __future__ import annotations

import json
import re
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest
from langchain_core.tools import StructuredTool
from pydantic import BaseModel

from malspark.agents.base_agent import (
    repeatable_earlier_entries,
    repeatable_entries_of_this_round,
    settled_chunk_entries,
)
from malspark.agents.evidence_recorder import (
    EvidenceRecorder,
    RepeatGuard,
    awaits_its_answer,
    holds_a_settled_answer,
    record_tools,
    seeded_repeat_guard,
    usual_wait,
)
from malspark.agents.mcp_client import (
    TRUNCATION_MARKER,
    MCPLangChainToolkit,
    with_structured_content,
)
from malspark.agents.tool_answer_clearing import read_evidence_tool, same_page
from malspark.agents.tool_pinning import (
    READ_ONLY_METADATA_KEY,
    SERVER_HINTS_METADATA_KEY,
    SERVER_METADATA_KEY,
)
from malspark.core.config import Settings
from malspark.llm import context_window as cw
from malspark.schemas.evidence import EvidenceCounter, LedgerEntry, build_entry
from tests.linear_cost import assert_scales


class _Args(BaseModel):
    item: str = ""


def _tool(name: str, answers: Any, calls: list[str], *, server: str, read_only: bool | None) -> Any:
    left = iter(answers) if isinstance(answers, list) else None

    def _run(item: str = "") -> str:
        calls.append(name)
        answer = answers if left is None else next(left)
        if isinstance(answer, Exception):
            raise answer
        return str(answer)

    metadata: dict[str, Any] = {SERVER_METADATA_KEY: server}
    if read_only is not None:
        metadata[READ_ONLY_METADATA_KEY] = read_only
    return StructuredTool.from_function(
        func=_run,
        name=name,
        description=name,
        args_schema=_Args,
        infer_schema=False,
        metadata=metadata,
    )


def _loop(
    *tools: Any, guard: RepeatGuard | None = None, counter: EvidenceCounter | None = None
) -> tuple[dict[str, Any], EvidenceRecorder, RepeatGuard]:
    recorder = EvidenceRecorder("static", counter=counter or EvidenceCounter())
    guard = guard or RepeatGuard()
    return {t.name: t for t in record_tools(list(tools), recorder, guard)}, recorder, guard


ASK = {"item": "a"}
WAIT = 900.0


class _Clock:
    """A clock the test moves."""

    now = 0.0

    def __call__(self) -> float:
        return self.now


def _polls(guard: RepeatGuard, clock: _Clock, tool: Any, *, every: float, turns: int) -> list[str]:
    """What a loop reads that makes one call a turn, ``every`` seconds apart, until it ends."""
    answers: list[str] = []
    while not guard.ending_the_loop() and len(answers) < turns:
        clock.now += every
        answers.append(tool.invoke(ASK))
        guard.turn_passed()
    return answers


class TestWhatIsPointedAt:
    def test_a_settled_read_only_answer_nothing_changed_since(self) -> None:
        calls: list[str] = []
        tools, recorder, _guard = _loop(
            _tool("read", "nine rows", calls, server="s", read_only=True)
        )

        answers = [tools["read"].invoke(ASK) for _ in range(3)]

        assert calls == ["read"] * 2
        assert "the result is in [ev_0001]" in answers[2]
        assert "no call that may change what the tool reads has run since" in answers[2]
        assert recorder.entries[2].repeated_of == "ev_0001"

    def test_it_runs_again_after_a_call_that_may_change_its_server(self) -> None:
        calls: list[str] = []
        tools, _recorder, _guard = _loop(
            _tool("read", ["old", "old", "new"], calls, server="s", read_only=True),
            _tool("write", "done", calls, server="s", read_only=None),
        )

        tools["read"].invoke(ASK)
        tools["read"].invoke(ASK)
        tools["write"].invoke(ASK)
        after = tools["read"].invoke(ASK)

        assert calls == ["read", "read", "write", "read"]
        assert "new" in after

    def test_a_change_by_another_agent_of_the_job_counts_too(self) -> None:
        calls: list[str] = []
        counter = EvidenceCounter()
        tools, _r, _g = _loop(
            _tool("read", "rows", calls, server="s", read_only=True), counter=counter
        )
        others, _r, _g = _loop(
            _tool("write", "done", calls, server="s", read_only=False), counter=counter
        )

        tools["read"].invoke(ASK)
        tools["read"].invoke(ASK)
        others["write"].invoke(ASK)
        tools["read"].invoke(ASK)

        assert calls == ["read", "read", "write", "read"]

    def test_a_change_on_another_server_does_not(self) -> None:
        calls: list[str] = []
        tools, _recorder, _guard = _loop(
            _tool("read", "rows", calls, server="s", read_only=True),
            _tool("write", "done", calls, server="other", read_only=None),
        )

        tools["read"].invoke(ASK)
        tools["read"].invoke(ASK)
        tools["write"].invoke(ASK)
        tools["read"].invoke(ASK)

        assert calls == ["read", "read", "write"]


PENDING = json.dumps({"task": 4, "status": "running"})
REPORTED = json.dumps({"task": 4, "status": "reported", "score": 7})


class TestWhatRunsHoweverOftenItIsAsked:
    def test_a_pending_answer_and_the_answer_after_it_arrives(self) -> None:
        calls: list[str] = []
        waits = RepeatGuard.LONG_ENDS_AT * 2
        tools, _recorder, guard = _loop(
            _tool("poll", [PENDING] * waits + [REPORTED], calls, server="s", read_only=True)
        )

        answers = [tools["poll"].invoke(ASK) for _ in range(waits + 1)]

        assert len(calls) == waits + 1
        assert '"score": 7' in answers[-1] and "in a row" not in answers[-1]
        assert "the same answer 3 times in a row, the first in [ev_0001]" in answers[2]
        assert "call another tool" not in answers[2], "asking again is how it is fetched"
        assert (guard.refused_repeats, guard.stalled) == (0, 0)
        assert guard.ending_the_loop() is False

    def test_a_failure(self) -> None:
        calls: list[str] = []
        gone = ConnectionError("not listening")
        tools, _recorder, _guard = _loop(
            _tool("read", [gone, gone, gone, "rows"], calls, server="s", read_only=True)
        )

        answers = [tools["read"].invoke(ASK) for _ in range(4)]

        assert calls == ["read"] * 4
        assert "rows" in answers[3]

    @pytest.mark.parametrize("read_only", [None, False], ids=["undeclared", "may-change"])
    def test_a_call_that_may_change_state(self, read_only: bool | None) -> None:
        calls: list[str] = []
        tools, recorder, guard = _loop(
            _tool("step", "stepped", calls, server="s", read_only=read_only)
        )

        answers = [tools["step"].invoke(ASK) for _ in range(5)]

        assert calls == ["step"] * 5
        assert all(entry.repeated_of is None for entry in recorder.entries)
        assert not any("will not be run" in answer for answer in answers)
        assert guard.refused_repeats == 0


class TestAStall:
    def _failing(self) -> Any:
        """A read that raises the same each time: it runs however often it is asked."""
        gone = [ConnectionError("not listening")] * (RepeatGuard.ENDS_AT * 2)
        return _tool("read", gone, [], server="s", read_only=True)

    def test_the_third_equal_answer_is_said_and_the_loop_ends_on_a_stated_count(self) -> None:
        tools, _recorder, guard = _loop(self._failing())

        answers = []
        while not guard.ending_the_loop():
            answers.append(tools["read"].invoke(ASK))

        assert "in a row" not in answers[1]
        assert "the same answer 3 times in a row, the first in [ev_0001]" in answers[2]
        assert "ends this analysis" in answers[-2]
        # Two answers before the third, then the stated count of them.
        assert len(answers) == RepeatGuard.ENDS_AT + 2

    @pytest.mark.parametrize(
        ("answer", "read_only"),
        [
            ("stepped", None),
            ("stepped", False),
            (PENDING, True),
            (PENDING, None),
            ("Status: malicious", True),
            ('{"id": 4, "status": 1}', True),
            ('{"id": 4, "status": "1"}', True),
            ('{"task": {"state": 2}}', True),
            ('{"id": 4, "phase": 1}', True),
            ("Status: 1", True),
            (ConnectionError("busy, retry later"), True),
            (ConnectionError("not listening"), None),
        ],
        ids=[
            "undeclared",
            "may-change",
            "pending",
            "pending-undeclared",
            "read-as-pending",
            "number",
            "number-as-text",
            "number-within",
            "number-as-phase",
            "number-in-prose",
            "pending-failure",
            "undeclared-failure",
        ],
    )
    def test_any_other_call_ends_the_loop_after_its_count_and_the_platform_s_wait(
        self, answer: Any, read_only: bool | None
    ) -> None:
        calls: list[str] = []
        clock = _Clock()
        guard = RepeatGuard(wait_seconds=WAIT, clock=clock)
        tools, _recorder, _guard = _loop(
            _tool("step", [answer] * 60, calls, server="s", read_only=read_only), guard=guard
        )

        # The wait is over long before the count is.
        answers = _polls(guard, clock, tools["step"], every=WAIT, turns=60)

        assert len(calls) == len(answers) == RepeatGuard.LONG_ENDS_AT == 32, "nothing was refused"
        assert "the same answer 32 times in a row, the first in [ev_0001]" in answers[-1]
        assert "ends this analysis" in answers[-2]
        assert not any("ends this analysis" in said for said in answers[:-2])
        assert guard.stalled == 0

    def test_a_failure_with_a_number_as_its_status_ends_the_loop_on_the_short_count(self) -> None:
        gone = [ConnectionError("HTTP status: 403")] * 40
        tools, _recorder, guard = _loop(_tool("read", gone, [], server="s", read_only=True))

        answers = []
        while not guard.ending_the_loop():
            answers.append(tools["read"].invoke(ASK))

        assert len(answers) == RepeatGuard.ENDS_AT + 2

    def test_a_service_slower_than_the_count_is_waited_for(self) -> None:
        clock = _Clock()
        guard = RepeatGuard(wait_seconds=WAIT, clock=clock)
        tools, _recorder, _guard = _loop(
            _tool("poll", PENDING, [], server="s", read_only=True), guard=guard
        )

        answers = _polls(guard, clock, tools["poll"], every=WAIT / 50, turns=40)
        assert len(answers) == 40 and not any("ends this" in said for said in answers)

        answers = _polls(guard, clock, tools["poll"], every=WAIT / 50, turns=40)
        # The first poll the whole wait lies behind says it, and the next one ends the loop.
        assert len(answers) == 12
        assert ["ends this analysis" in said for said in answers] == [False] * 10 + [True] * 2

    def test_a_wait_that_is_over_ends_nothing_before_the_count(self) -> None:
        clock = _Clock()
        guard = RepeatGuard(wait_seconds=WAIT, clock=clock)
        tools, _recorder, _guard = _loop(
            _tool("poll", PENDING, [], server="s", read_only=True), guard=guard
        )

        answers = _polls(guard, clock, tools["poll"], every=WAIT, turns=31)

        assert len(answers) == 31 and guard.ending_the_loop() is False

    @pytest.mark.parametrize("every", [WAIT, WAIT / 50], ids=["by-the-count", "by-the-wait"])
    def test_several_tasks_polled_in_one_turn_are_each_waited_for_and_warned_a_turn_before(
        self, every: float
    ) -> None:
        clock = _Clock()
        guard = RepeatGuard(wait_seconds=WAIT, clock=clock)
        tools, _recorder, _guard = _loop(
            _tool("poll", PENDING, [], server="s", read_only=True), guard=guard
        )

        turns: list[list[str]] = []
        while not guard.ending_the_loop() and len(turns) < 100:
            clock.now += every
            turns.append([tools["poll"].invoke({"item": item}) for item in "abcd"])
            guard.turn_passed()

        assert len(turns) >= 32
        warned = [any("ends this analysis" in said for said in turn) for turn in turns]
        assert warned == [False] * (len(turns) - 2) + [True] * 2

    def test_one_call_made_many_times_in_one_turn_never_ends_it_there(self) -> None:
        clock = _Clock()
        guard = RepeatGuard(wait_seconds=WAIT, clock=clock)
        tools, _recorder, _guard = _loop(
            _tool("poll", PENDING, [], server="s", read_only=True), guard=guard
        )

        for _ in range(40):
            clock.now += WAIT
            answer = tools["poll"].invoke(ASK)
        assert "ends this analysis" in answer and guard.ending_the_loop() is False
        guard.turn_passed()
        tools["poll"].invoke(ASK)

        assert guard.ending_the_loop() is True

    def test_a_task_whose_answer_changes_starts_every_count_and_wait_again(self) -> None:
        clock = _Clock()
        guard = RepeatGuard(wait_seconds=WAIT, clock=clock)
        moved = json.dumps({"task": 5, "status": "processing"})
        tools, _recorder, _guard = _loop(
            _tool("poll", PENDING, [], server="s", read_only=True),
            _tool("other", [PENDING] * 30 + [moved] * 40, [], server="s", read_only=True),
            guard=guard,
        )

        turns = 0
        while not guard.ending_the_loop() and turns < 100:
            turns += 1
            clock.now += WAIT
            tools["poll"].invoke(ASK)
            tools["other"].invoke(ASK)
            guard.turn_passed()

        assert turns == 30 + 32

    def test_a_percentage_that_moves_is_a_new_answer(self) -> None:
        clock = _Clock()
        guard = RepeatGuard(wait_seconds=WAIT, clock=clock)
        moving = [f"{n / 2}% done" for n in range(50)]
        tools, _recorder, _guard = _loop(
            _tool("poll", moving, [], server="s", read_only=True), guard=guard
        )

        answers = _polls(guard, clock, tools["poll"], every=WAIT, turns=50)

        assert len(answers) == 50 and not any("in a row" in answer for answer in answers)

    def test_the_wait_is_the_longest_the_platform_itself_has_for_a_sandbox(self) -> None:
        sandbox = Settings(_env_file=None).sandbox
        blocks = (sandbox.cape2, sandbox.triage, sandbox.rest)
        assert sandbox.longest_wait_seconds() == max(b.timeout_seconds for b in blocks) == 900
        sandbox.cape2.timeout_seconds = 1200
        assert sandbox.longest_wait_seconds() == 1200

        settings = SimpleNamespace(sandbox=sandbox)
        clock = _Clock()
        guard = RepeatGuard(clock=clock)
        tools, _recorder, _guard = _loop(
            _tool("poll", PENDING, [], server="s", read_only=True), guard=guard
        )
        with patch("malspark.core.config.get_settings", lambda: settings):
            answers = _polls(guard, clock, tools["poll"], every=20, turns=100)

        # The first poll and sixty more are 1200 seconds, and one is the last.
        assert len(answers) == 62

    def test_the_counts_of_the_two_kinds_are_apart(self) -> None:
        clock = _Clock()
        guard = RepeatGuard(wait_seconds=0, clock=clock)
        tools, _recorder, _guard = _loop(
            self._failing(), _tool("step", "stepped", [], server="s", read_only=None), guard=guard
        )

        for _ in range(RepeatGuard.ENDS_AT + 1):
            tools["read"].invoke(ASK)
            stepped = tools["step"].invoke(ASK)
            guard.turn_passed()

        assert guard.stalled == RepeatGuard.ENDS_AT - 1
        assert "ends this analysis" not in stepped, "one more of these does not end it"

    def test_anything_new_starts_both_counts_again(self) -> None:
        tools, _recorder, guard = _loop(
            self._failing(),
            _tool("rows", "nine rows", [], server="s", read_only=True),
            _tool("other", ["one", "two"], [], server="s", read_only=True),
        )

        for _ in range(RepeatGuard.ENDS_AT + 1):
            tools["read"].invoke(ASK)
            tools["rows"].invoke(ASK)
        assert guard.stalled == guard.refused_repeats == RepeatGuard.ENDS_AT - 1
        answer = tools["other"].invoke(ASK)

        assert "in a row" not in answer
        assert (guard.stalled, guard.refused_repeats) == (0, 0)
        refused = tools["rows"].invoke(ASK)
        assert "in [ev_0002]" in refused and "ends this analysis" not in refused
        assert guard.ending_the_loop() is False


class _Room:
    """A conversation of a real window, whose tool answers a real guardrail cuts to its room."""

    def __init__(self, tokens: int, *, cap: int = 0) -> None:
        self.budget = cw.ContextBudget(cw.WindowFact(tokens, cw.PROBED, "props"), reply_tokens=8192)
        self.kit = MCPLangChainToolkit(max_output_chars=cap, context_budget=self.budget)
        self.held = 0

    def tool(self, answers: Any, calls: list[str], *, read_only: bool | None) -> Any:
        tool = _tool("ask", answers, calls, server="s", read_only=read_only)
        given = tool.func
        tool.func = lambda item="": self.kit._apply_output_guardrail(given(item))
        return tool

    def loop(self, tool: Any, guard: RepeatGuard | None = None) -> tuple[Any, Any, RepeatGuard]:
        recorder, guard = EvidenceRecorder("static"), guard or RepeatGuard()
        (recorded,) = record_tools([tool], recorder, guard, context_budget=self.budget)
        return recorded, recorder, guard

    def ask(self, tool: Any, args: dict[str, Any] | None = None) -> str:
        """One turn: the call, and the conversation weighed with its answer in it."""
        answer = str(tool.invoke(args or ASK))
        self.weighs(self.held + len(answer))
        return answer

    def weighs(self, chars: int) -> None:
        self.held = chars
        self.budget.note_conversation("static", chars)


LONG_TEXT = "".join(f"row {n} of the answer\n" for n in range(6_000))
LONG_PENDING = json.dumps({"status": "running", "log": [f"{n} " * 40 for n in range(1_000)]})
DONE_ROWS = [{"row": n, "status": "completed", "note": "x" * 60} for n in range(1_200)]
RUNNING_ROW = {"row": 1_200, "status": "running", "note": "x" * 60}


class TestAnAnswerCutToItsRoom:
    """The room shrinks with every turn, so one answer is shown shorter each time."""

    @pytest.mark.parametrize(
        ("answer", "read_only", "second"),
        [(LONG_TEXT, None, True), (LONG_TEXT, False, True), (LONG_PENDING, True, False)],
        ids=["undeclared", "may-change", "pending"],
    )
    def test_the_model_is_told_and_the_guard_s_own_count_ends_the_loop(
        self, answer: str, read_only: bool | None, second: bool
    ) -> None:
        calls: list[str] = []
        room, clock = _Room(200_000), _Clock()
        tool, recorder, guard = room.loop(
            room.tool(answer, calls, read_only=read_only),
            RepeatGuard(wait_seconds=WAIT, clock=clock),
        )

        answers: list[str] = []
        while not guard.ending_the_loop() and len(answers) < 40:
            clock.now += WAIT
            # Old answers leave the conversation, never as much as comes in.
            room.weighs(room.held * 9 // 10)
            answers.append(room.ask(tool))
            guard.turn_passed()

        assert all(entry.truncated for entry in recorder.entries), "every one was cut"
        assert len({entry.chars_dropped for entry in recorder.entries}) > 20, "each to its room"
        assert ("the second call to ask" in answers[1]) is second
        assert "the same answer 3 times in a row, the first in [ev_0001]" in answers[2]
        assert len(calls) == len(answers) == RepeatGuard.LONG_ENDS_AT
        assert "ends this analysis" in answers[-2] and "ends this analysis" not in answers[-3]

    def test_it_is_told_before_a_smaller_room_is_gone(self) -> None:
        calls: list[str] = []
        room = _Room(32_000)
        tool, _recorder, _guard = room.loop(room.tool(LONG_TEXT, calls, read_only=None))

        answers: list[str] = []
        while not room.budget.out_of_room("static") and len(answers) < 40:
            answers.append(room.ask(tool))

        assert "the second call to ask" in answers[1]
        told = [f"the same answer {n} times in a row" in a for n, a in enumerate(answers, 1)]
        assert len(answers) > 4 and all(told[2:-1])
        assert "in a row" not in answers[-1], "none of the last answer was shown"

    def test_a_settled_read_only_one_is_pointed_at_where_most_of_it_is_held(self) -> None:
        calls: list[str] = []
        room = _Room(200_000)
        tool, recorder, _guard = room.loop(room.tool(LONG_TEXT, calls, read_only=True))

        answers = [room.ask(tool) for _ in range(3)]

        first, second = recorder.entries[:2]
        assert len(calls) == 2 and first.chars_dropped < second.chars_dropped
        assert "the answer above is also in [ev_0001]" in answers[1]
        assert "the result is in [ev_0001]" in answers[2]
        assert "that answer is complete" not in answers[2], "what the ledger shows was cut"
        assert "that answer was finished, though it was cut to fit" in answers[2]

    @pytest.mark.parametrize(
        ("answer", "tokens"),
        [
            ({"rows": [*DONE_ROWS, RUNNING_ROW]}, 128_000),
            ([*DONE_ROWS, RUNNING_ROW], 128_000),
            ([RUNNING_ROW, *DONE_ROWS], 128_000),
            ({"rows": [*DONE_ROWS, RUNNING_ROW]}, 1_000_000),
        ],
        ids=["object-last-row", "list-last-row", "list-first-row", "it-fits"],
    )
    def test_a_pending_one_is_asked_again_wherever_it_says_so(
        self, answer: Any, tokens: int
    ) -> None:
        calls: list[str] = []
        room = _Room(tokens)
        given = [json.dumps(answer)] * 3 + ['{"status": "completed", "score": 7}']
        tool, recorder, _guard = room.loop(room.tool(given, calls, read_only=True))

        answers = [room.ask(tool) for _ in range(4)]

        assert not [a for a in answers if "It was not run again" in a]
        assert len(calls) == 4 and '"score": 7' in answers[3]
        assert {entry.truncated for entry in recorder.entries[:3]} == {tokens < 1_000_000}
        assert "the same answer 3 times in a row" in answers[2]
        assert "For something new" not in answers[2], "a pending answer is steered nowhere"

    def test_a_pending_one_says_how_long_such_a_call_took_before_in_the_run(self) -> None:
        calls: list[str] = []
        counter = EvidenceCounter()
        clock = _Clock()
        waiting, done = '{"status": "running"}', '{"status": "completed"}'
        with patch("malspark.agents.evidence_recorder.time.monotonic", clock):
            for minutes in (3, 5, 9):
                first, _recorder, _guard = _loop(
                    _tool(
                        "task", [waiting, waiting, waiting, done], calls, server="s", read_only=True
                    ),
                    counter=counter,
                )
                for _ in range(3):
                    untold = first["task"].invoke({"item": str(minutes)})
                    clock.now += minutes * 20
                first["task"].invoke({"item": str(minutes)})
                if minutes == 3:
                    assert "Earlier in this run" not in untold, "nothing is known yet"
            other, _recorder, _guard = _loop(
                _tool("task", waiting, calls, server="s", read_only=True),
                _tool("else", waiting, calls, server="s", read_only=True),
                counter=counter,
            )
            told, unknown = [], []
            for _ in range(4):
                told.append(other["task"].invoke(ASK))
                unknown.append(other["else"].invoke(ASK))
                clock.now += 20

        assert calls.count("task") == 16, "no call is refused"
        assert "Earlier in this run" not in told[1]
        assert told[2].endswith(
            " Earlier in this run 3 calls of task that were pending had their finished answer "
            "5 minutes after they were first made, the longest 9 minutes; this call was first "
            "made 40 seconds ago."
        )
        assert not any("Earlier in this run" in answer for answer in unknown)

    def test_one_finished_wait_is_said_as_one(self) -> None:
        assert usual_wait("task", [], 5.0) == ""
        assert usual_wait("task", [61.0], 1.0) == (
            " Earlier in this run one call of task that was pending had its finished answer "
            "61 seconds after it was first made; this call was first made 1 second ago."
        )

    def test_one_whose_server_says_beside_its_text_that_it_runs_is_pending(self) -> None:
        calls: list[str] = []
        room = _Room(128_000)
        tool = room.tool(LONG_TEXT, calls, read_only=True)
        cut = tool.func

        def _with_its_structure(item: str = "") -> str:
            cw.note_answer_structure({"status": "running"})
            return str(cut(item))

        tool.func = _with_its_structure
        recorded, _recorder, _guard = room.loop(tool)

        answers = [room.ask(recorded) for _ in range(3)]

        assert len(calls) == 3
        assert "It was not run again" not in answers[2]

    def test_one_whose_server_says_so_in_a_structure_too_large_to_carry_is_pending(self) -> None:
        calls: list[str] = []
        room = _Room(128_000)
        ready = {"status": "completed", "score": 7}
        given = [{"status": "running", "rows": DONE_ROWS}] * 3 + [ready]
        tool = _tool(
            "ask", "Report of task 4; see the structured result.", calls, server="s", read_only=True
        )
        short = tool.func

        def _beside_a_structure(item: str = "") -> str:
            structure = given[len(calls)]
            text = room.kit._apply_output_guardrail(short(item))
            cw.note_answer_structure(structure)
            return with_structured_content(text, structure, 40_000)

        tool.func = _beside_a_structure
        recorded, recorder, _guard = room.loop(tool)

        answers = [room.ask(recorded) for _ in range(4)]

        assert not [a for a in answers if "It was not run again" in a]
        assert len(calls) == 4
        assert [entry.structured for entry in recorder.entries] == [None, None, None, ready]

    def test_one_whose_json_text_says_nothing_of_a_structure_that_runs_is_pending(self) -> None:
        calls: list[str] = []
        tool = _tool("ask", '{"task": 4}', calls, server="s", read_only=True)
        short = tool.func
        said = [{"task": 4, "state": "running"}] * 3 + [{"task": 4, "state": "completed"}]

        def _with_its_structure(item: str = "") -> str:
            cw.note_answer_structure(said[len(calls)])
            return str(short(item))

        tool.func = _with_its_structure
        recorded, recorder, _guard = _loop(tool)

        answers = [recorded["ask"].invoke(ASK) for _ in range(4)]

        assert len(calls) == 4
        assert not [a for a in answers if "It was not run again" in a]
        assert "For something new" not in answers[2]
        # The entry keeps the text's structure, which is what the model read.
        assert [entry.structured for entry in recorder.entries] == [{"task": 4}] * 4

    @pytest.mark.parametrize("nothing", [False, True], ids=["less", "nothing"])
    def test_one_shown_longer_than_before_is_the_one_named_from_then_on(
        self, nothing: bool
    ) -> None:
        calls: list[str] = []
        room = _Room(200_000)
        full = room.budget.tool_budget_chars()
        tool, recorder, _guard = room.loop(room.tool(LONG_TEXT, calls, read_only=True))
        room.weighs(full - (900 if nothing else 60_000))
        room.ask(tool)
        room.budget._no_room.clear()
        room.weighs(0)

        answers = [room.ask(tool) for _ in range(2)]

        assert len(recorder.entries[1].output) > len(recorder.entries[0].output)
        assert "is also in" not in answers[0]
        assert "gave the same answer as in [ev_0001], which holds less of it" in answers[0]
        assert "the result is in [ev_0002]" in answers[1]

    def test_two_answers_that_differ_past_the_cut_are_not_equal(self) -> None:
        calls: list[str] = []
        room = _Room(1_000_000, cap=4_000)
        given = [f"{LONG_TEXT}{n}" for n in range(4)]
        tool, recorder, guard = room.loop(room.tool(given, calls, read_only=True))

        answers = [room.ask(tool) for _ in range(2)]

        assert len({entry.output for entry in recorder.entries}) == 1, "they are shown the same"
        assert "second call" not in answers[1]
        assert guard.equal_answers("ask", ASK, given[1]) == 2
        assert guard.equal_answers("ask", ASK, given[2]) == 1

    def test_an_answer_that_first_fitted_and_then_did_not_is_the_same(self) -> None:
        room = _Room(200_000)
        tool, recorder, _guard = room.loop(room.tool(LONG_TEXT[:60_000], [], read_only=None))

        room.ask(tool)
        room.weighs(room.budget.tool_budget_chars() - 60_000)
        second = room.ask(tool)

        assert [entry.truncated for entry in recorder.entries] == [False, True]
        assert "the answer above is also in [ev_0001]" in second

    @pytest.mark.parametrize("page", [{}, {"offset": 100}], ids=["whole", "a-page"])
    def test_an_entry_read_again_is_the_same_however_much_is_shown(
        self, page: dict[str, int]
    ) -> None:
        room = _Room(200_000)
        reader = read_evidence_tool(lambda _id: LONG_TEXT, room.kit)
        tool, recorder, guard = room.loop(reader)
        recorder.record(tool="ask", args={}, server="s", output=LONG_TEXT)

        answers = []
        while not guard.ending_the_loop() and len(answers) < 40:
            room.weighs(room.held * 9 // 10)
            answers.append(room.ask(tool, {"evidence_id": "ev_0001", **page}))

        assert len(answers[0]) > len(answers[1]) > len(answers[2])
        assert "the same answer 3 times in a row" in answers[2]
        assert len(answers) == RepeatGuard.ENDS_AT + 2

    def test_a_page_that_reaches_further_than_any_before_it_is_a_new_answer(self) -> None:
        room = _Room(200_000)
        full = room.budget.tool_budget_chars()
        tool, recorder, guard = room.loop(read_evidence_tool(lambda _id: LONG_TEXT, room.kit))
        recorder.record(tool="ask", args={}, server="s", output=LONG_TEXT)

        def _page(left: int) -> str:
            room.weighs(full - left)
            return room.ask(tool, {"evidence_id": "ev_0001", "offset": 100})

        growing = [_page(left) for left in (10_000, 20_000, 30_000, 40_000)]
        assert len(growing[0]) < len(growing[1]) < len(growing[2]) < len(growing[3])
        assert not [page for page in growing if "in a row" in page or "second call" in page]
        assert guard.stalled == 0

        # Up to the furthest end shown it is the same page, also after a shorter one.
        after = [_page(left) for left in (30_000, 20_000, 40_000)]
        assert "the second call to read_evidence" in after[0]
        assert "the same answer 3 times in a row" in after[1]
        assert "the same answer 4 times in a row" in after[2]
        assert guard.stalled == 2

        assert "in a row" not in _page(50_000)
        assert guard.stalled == 0

    def test_a_page_that_was_cut_ends_where_it_was_shown(self) -> None:
        page = "[read_evidence: bytes 100-110 of 900 of the stored answer]\n0123456789"

        whole, cut = same_page(page, page), same_page(page, page[:-4] + TRUNCATION_MARKER)

        assert whole[0] == cut[0] and (whole[1], cut[1]) == (110, 106)
        assert same_page(page, "a summary of the page")[1] == 0

    @pytest.mark.parametrize("tokens", [32_000, 200_000])
    def test_no_page_is_cut_however_full_the_conversation_is(self, tokens: int) -> None:
        room = _Room(tokens)
        full = room.budget.tool_budget_chars()
        tool, recorder, _guard = room.loop(read_evidence_tool(lambda _id: LONG_TEXT, room.kit))
        recorder.record(tool="ask", args={}, server="s", output=LONG_TEXT)

        for percent in range(90, 100):
            room.weighs(full * percent // 100)
            page = room.ask(tool, {"evidence_id": "ev_0001", "offset": 100})
            if room.budget.out_of_room("static"):
                assert (tokens, percent) == (32_000, 99), "no room for any answer"
                assert "bytes 100-" not in page
                continue
            said = re.search(r"bytes 100-(\d+) of .*the next page starts at offset (\d+)\]\n", page)

            assert said is not None and not recorder.entries[-1].truncated, percent
            assert said.group(1) == said.group(2)
            shown = page[said.end() : page.index("\n<<end of tool output")]
            assert shown == LONG_TEXT[100 : int(said.group(1))], percent

    def test_two_pages_are_two_answers(self) -> None:
        room = _Room(200_000)
        tool, recorder, guard = room.loop(read_evidence_tool(lambda _id: LONG_TEXT, room.kit))
        recorder.record(tool="ask", args={}, server="s", output=LONG_TEXT)

        for offset in range(0, 60_000, 2_000):
            args = {"evidence_id": "ev_0001", "offset": offset, "limit": 2_000}
            assert "in a row" not in room.ask(tool, args)

        assert (guard.stalled, guard.refused_repeats) == (0, 0)


class TestAnEarlierLoopsCalls:
    def _earlier(self, server: str) -> LedgerEntry:
        return build_entry(
            entry_id="ev_0003",
            seq=3,
            agent="static",
            tool="read",
            args=dict(ASK),
            server=server,
            output="earlier rows",
        )

    def test_a_change_drops_an_earlier_chunk_s_answer_too(self) -> None:
        calls: list[str] = []
        tools, _recorder, _guard = _loop(
            _tool("read", "rows now", calls, server="s", read_only=True),
            _tool("write", "done", calls, server="s", read_only=None),
            guard=seeded_repeat_guard([self._earlier("s")]),
        )

        tools["write"].invoke(ASK)
        answer = tools["read"].invoke(ASK)

        assert calls == ["write", "read"]
        assert "rows now" in answer

    def test_it_stands_while_nothing_changed(self) -> None:
        calls: list[str] = []
        tools, _recorder, _guard = _loop(
            _tool("read", "rows now", calls, server="s", read_only=True),
            guard=seeded_repeat_guard([self._earlier("s")]),
        )

        assert "earlier rows" in tools["read"].invoke(ASK)
        assert calls == []


class TestAnEarlierCallCutBeforeItSaidItRuns:
    """The entry holds what the cut left; a later loop is seeded by the whole answer."""

    @pytest.mark.parametrize("last", ["running", "completed"])
    def test_a_later_chunk_round_or_question_makes_it_again_only_while_it_runs(
        self, last: str
    ) -> None:
        room = _Room(128_000)
        # Of so many fields the guardrail keeps the head of the text.
        fields = {f"field_{n}": "x" * 60 for n in range(2_000)}
        tool = room.tool(json.dumps({**fields, "status": last}), [], read_only=True)
        recorded, recorder, _guard = room.loop(tool)
        room.ask(recorded)
        (entry,) = recorder.entries
        assert entry.truncated and holds_a_settled_answer(entry), "the entry alone reads as settled"
        agent = SimpleNamespace(
            name=entry.agent,
            tools=[tool],
            evidence_counter=recorder.counter,
            run_state_source={"evidence_ledger": [entry.model_dump(mode="json")]},
            _evidence_entries=[entry],
        )

        seeded = [
            settled_chunk_entries(agent, [entry]),
            repeatable_earlier_entries(agent),
            repeatable_entries_of_this_round(agent),
        ]

        kept = 0 if last == "running" else 1
        assert [len(entries) for entries in seeded] == [kept] * 3

    @pytest.mark.parametrize(
        ("text", "structure", "kept"),
        [
            ('{"state": "running"}', None, 0),
            ('{"phase": "scanning"}', None, 0),
            ('{"done": false, "task": 4}', None, 0),
            ('{"data": {"status": "queued"}}', None, 0),
            ('{"task": 4}', {"task": 4, "state": "running"}, 0),
            ('{"state": "completed", "rows": 2}', None, 1),
            ('{"task": 4}', {"task": 4, "state": "completed"}, 1),
        ],
    )
    def test_an_unfinished_answer_is_never_handed_on_wherever_it_says_so(
        self, text: str, structure: dict[str, Any] | None, kept: int
    ) -> None:
        tool = _tool("ask", text, [], server="s", read_only=True)
        short = tool.func

        def _answer(item: str = "") -> str:
            if structure is not None:
                cw.note_answer_structure(structure)
            return str(short(item))

        tool.func = _answer
        recorded, recorder, _guard = _loop(tool)
        recorded["ask"].invoke(ASK)
        (entry,) = recorder.entries
        agent = SimpleNamespace(
            name=entry.agent,
            tools=[tool],
            evidence_counter=recorder.counter,
            run_state_source={"evidence_ledger": [entry.model_dump(mode="json")]},
            _evidence_entries=[entry],
        )

        seeded = [
            settled_chunk_entries(agent, [entry]),
            repeatable_earlier_entries(agent),
            repeatable_entries_of_this_round(agent),
        ]

        assert [len(entries) for entries in seeded] == [kept] * 3


class TestWhatAwaitsItsAnswer:
    @pytest.mark.parametrize(
        ("output", "waits"),
        [
            ('{"status": "running"}', True),
            ('{"data": {"attributes": {"state": "queued"}}}', True),
            ('{"done": false}', True),
            ('{"message": "analysis still running, try again later"}', True),
            ("The report is not ready yet.", True),
            ("Status: running", True),
            ("scan state = Extracting, 3 files", True),
            ("The current phase is unpacking.", True),
            ("processing", True),
            ("Submitted as task 4.", True),
            ("started", True),
            ("Waiting for a machine", True),
            ("Scanning section .text", True),
            ("40% done", True),
            ("99.5 percent of the file read", True),
            ('{"progress": 40}', True),
            ('{"task": {"scan_percent": "12.5%"}}', True),
            ('{"message": "Status: running"}', True),
            ("Status: completed, nine rows", False),
            ("state is done", False),
            ("100% done", False),
            ("A process was running at 0x401000", False),
            ('{"progress": 100}', False),
            ('{"progress": "100%"}', False),
            ('{"progress": null, "in_progress": false}', False),
            ('{"status": "completed"}', False),
            ('{"done": true, "rows": []}', False),
            ('{"rows": [1, 2]}', False),
            ("nine rows", False),
            # A status that is only a number is no phase; a step of several is.
            ("HTTP status: 200", False),
            ("exit status is 0", False),
            ("exit status = 0xC0000005.", False),
            ('{"http_status": "200"}', False),
            ('{"message": "HTTP status: 200, nine rows"}', False),
            ("Stage: 2 of 5", True),
            ("Stage: 2/5", True),
            # A progress is read wherever it stands, but for the whole one of finished work.
            ('{"status": "ok", "progress": 40}', True),
            ('{"status": "success", "id": 4, "progress": "40%"}', True),
            ('{"status": "ok", "progress_percent": 40}', True),
            ('{"tasks": [{"id": 4, "progress": 40}]}', True),
            ('[{"progress": 40}]', True),
            ('{"status": "completed", "progress": "1.0"}', False),
            ('{"status": "completed", "progress": "1%"}', True),
            ('{"status": "running", "progress": 0.5}', True),
            ('{"progress": 1.0}', True),
            ('{"status": "ok", "progress": 1}', False),
            ('{"status": "ok", "progress": "1"}', False),
            ('{"status": "ok", "progress": 0}', True),
            ('{"status": "ok", "progress": "0"}', True),
            ('{"status": "ok", "progress": 0.4}', True),
            ('{"status": "ok", "progress": "0.4"}', True),
            # A share of something is no progress of the work.
            ('{"status": "ok", "percent": 12}', False),
            ('{"status": "completed", "progress": 1.0}', False),
            ('{"state": "found", "match_percentage": 87}', False),
            ('{"sections": [{"name": ".text", "percent": 45.2}]}', False),
            ('{"sections": [{"use": {"percent": 45.2}}]}', False),
            ('{"status": "ok", "in_progress": true}', True),
            ('{"status": "running", "progress": 100}', True),
            ('{"tasks": [{"status": "running", "progress": 40}]}', True),
            ('{"status": "ok", "task": {"progress": 40}}', True),
        ],
    )
    def test_it_is_read_off_the_answer(self, output: str, waits: bool) -> None:
        entry = build_entry(
            entry_id="ev_0001", seq=1, agent="a", tool="t", args={}, server=None, output=output
        )

        assert awaits_its_answer(entry) is waits

    @pytest.mark.parametrize(
        ("output", "waits"),
        [
            ("GET /x failed, HTTP status: 403", False),
            ("read stopped at 12% of the file", False),
            ("Status: malicious", False),
            ("starting the engine failed", False),
            ('{"error": "HTTP status: 403"}', False),
            ('{"error": "stopped at 12% of the file", "progress": 12}', False),
            ('{"error": "failed", "status": "error"}', False),
            ("busy, retry later", True),
            ('{"error": "the report is not ready yet"}', True),
        ],
    )
    def test_a_failure_is_pending_by_its_words_of_waiting_alone(
        self, output: str, waits: bool
    ) -> None:
        entry = build_entry(
            entry_id="ev_0001",
            seq=1,
            agent="a",
            tool="t",
            args={},
            server=None,
            output=output,
            ok=False,
            error=output,
        )

        assert awaits_its_answer(entry) is waits

    @pytest.mark.parametrize(
        ("output", "settled"),
        [
            ('{"rows": [{"percent": 45.2}]}', True),
            ('{"status": "completed", "progress": 1.0}', True),
            ('{"progress": 40}', False),
            ('{"status": "ok", "progress": 40}', False),
            ('{"status": "ok", "progress": 0}', False),
            ('{"status": "ok", "progress": 0.4}', False),
            # A number as a status says nothing of whether the work is over.
            ('{"status": "1"}', False),
            ('{"phase": 1}', False),
            ('{"stage": "2"}', False),
            ('{"state": 3}', False),
            ("Phase: 1", False),
            ('{"stage": "completed", "rows": 2}', True),
            ("Status: 1", False),
            ("HTTP status: 200, nine rows", False),
            ("nine rows", True),
        ],
    )
    def test_only_an_answer_of_finished_work_is_handed_back(
        self, output: str, settled: bool
    ) -> None:
        entry = build_entry(
            entry_id="ev_0001", seq=1, agent="a", tool="t", args={}, server=None, output=output
        )

        assert holds_a_settled_answer(entry) is settled
        assert holds_a_settled_answer(entry, deep=True) is settled

    def test_a_code_listing_is_content_and_not_a_message(self) -> None:
        listing = "int f(void)\n{\n  state = 3;\n  return state;\n}\n"
        entry = build_entry(
            entry_id="ev_0001", seq=1, agent="a", tool="t", args={}, server=None, output=listing
        )

        assert awaits_its_answer(entry) is False

    def test_a_pending_text_is_asked_again_by_every_agent_of_the_job(self) -> None:
        calls: list[str] = []
        counter = EvidenceCounter()
        first, _r, _g = _loop(
            _tool("poll", "Status: running", calls, server="s", read_only=True), counter=counter
        )
        second, _r, _g = _loop(
            _tool("poll", "Status: completed", calls, server="s", read_only=True), counter=counter
        )

        first["poll"].invoke(ASK)

        assert "completed" in second["poll"].invoke(ASK)
        assert calls == ["poll", "poll"]

    def test_so_is_one_that_runs_by_a_structure_its_entry_does_not_hold(self) -> None:
        calls: list[str] = []
        counter = EvidenceCounter()
        poll = _tool("poll", "See the structured result.", calls, server="s", read_only=True)
        short = poll.func

        def _beside_a_structure(item: str = "") -> str:
            cw.note_answer_structure({"status": "running"})
            return str(short(item))

        poll.func = _beside_a_structure
        poll.metadata[SERVER_HINTS_METADATA_KEY] = {"readOnlyHint": True, "idempotentHint": True}
        first, _r, _g = _loop(poll, counter=counter)
        second, _r, _g = _loop(poll, counter=counter)

        first["poll"].invoke(ASK)
        second["poll"].invoke(ASK)

        assert calls == ["poll", "poll"]

    def test_reading_it_is_linear(self) -> None:
        def reading(rows: int) -> Any:
            entry = LedgerEntry(
                id="ev_0001", tool="t", structured={"rows": [{"n": n} for n in range(rows)]}
            )
            return lambda: awaits_its_answer(entry)

        assert_scales(reading, 2000)
