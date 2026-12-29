"""A revision that takes something back in prose is asked once which claim it means.

No sentence of prose takes a claim out: the analyst's own ``WITHDRAW`` lines
do, written in the revision or in its answer to the question. A claim it does
not name stands.

Every address, name and sentence here is made up for the test.
"""

from __future__ import annotations

import asyncio
import time
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest

from malspark.agents.base_agent import BaseAnalyst, read_claim_blocks
from malspark.pipeline.taken_back import (
    ANSWERED_HEAD,
    TAKE_OUT_RULE,
    answered_lines,
    take_out_rule,
    taken_back_in_prose,
    with_claims_taken_back,
    with_take_out_rule,
)
from malspark.schemas.isr_models import AgentISR
from tests.linear_cost import assert_ratio


def _block(sentence: str) -> str:
    return f"CLAIM: {sentence}\nEVIDENCE: [ev_0001]\nCONFIDENCE: 0.8\nTECHNIQUE: NONE\n---\n"


def _isr(text: str, revision_round: int = 0) -> AgentISR:
    isr = AgentISR(
        agent_id="static",
        domain="static",
        claims=read_claim_blocks(text).claims,
        revision_round=revision_round,
    )
    isr.note_answer_text(text)
    return isr


KEY = "Routine 0x401000 reads the key at 0x406000."
QUIET = "The sandbox recorded no file written by the sample."
SLEEP = "Routine 0x40a000 sleeps 60 seconds."
IN_FORCE = _block(KEY) + _block(QUIET)


class _Agent:
    name = "static"

    def __init__(self, reply: Any) -> None:
        self.reply = reply
        self.asked: list[str] = []

    def claims_it_takes_back(self, question: str) -> Any:
        self.asked.append(question)
        return self.reply


@pytest.mark.parametrize(
    "line",
    [
        "My earlier claim 2 is withdrawn.",
        "- **Round-0 claim 2 (no file written): withdrawn.** The second run writes one.",
        "I withdraw my statement that no file was written.",
        "Old claim 2 said no file was written. Withdrawn.",
        'I retract the "no file written" wording.',
        "CLAIM 4: The second run writes a file, and I withdraw my earlier claim.",
    ],
)
def test_the_analysts_own_words_are_found(line: str) -> None:
    assert len(taken_back_in_prose(line)) == 1


@pytest.mark.parametrize(
    "line",
    [
        "Triage claim 4 was withdrawn.",
        "I withdraw my dispute of claim 4.",
        "WITHDRAW CLAIM 2: the second run writes a file.",
        "EVIDENCE: [ev_0002] (my earlier claim is withdrawn)",
        "The routine withdraws its handle.",
        "My claim 2 stands.",
    ],
)
def test_other_words_are_not(line: str) -> None:
    assert taken_back_in_prose(line) == ()


def test_each_withdrawal_after_the_quoted_words_is_found() -> None:
    line = "My claim 3 is withdrawn. The import list shows the call. My claim 7 is withdrawn too."

    first, second = taken_back_in_prose(line)

    assert first == "My claim 3 is withdrawn."
    assert second.endswith("My claim 7 is withdrawn too.")


def test_a_sentence_whose_claim_a_line_takes_out_is_settled() -> None:
    line = "WITHDRAW CLAIM 2: wrong.\n"

    assert taken_back_in_prose("My claim 2 is withdrawn.\n" + line) == ()
    assert taken_back_in_prose("My claims 1 is withdrawn, claim 2 too.\n" + line) != ()


def test_the_claims_it_names_are_put_after_its_text_as_lines() -> None:
    text = _block(SLEEP) + "My earlier claim on files is withdrawn.\n"
    agent = _Agent("WITHDRAW CLAIM 2: the second run writes one.\nWITHDRAW CLAIM 9: none such.")

    answered, revision = with_claims_taken_back(agent, (text, _isr(text, 1)), _isr(IN_FORCE), 1)

    assert len(agent.asked) == 1
    assert f"1. {KEY}" in agent.asked[0] and f"2. {QUIET}" in agent.asked[0]
    assert "- My earlier claim on files is withdrawn." in agent.asked[0]
    assert answered.startswith(text.rstrip())
    assert f"{ANSWERED_HEAD}\nWITHDRAW CLAIM 2: the second run writes one.\n" in answered
    assert "CLAIM 9" not in answered
    assert [c.claim for c in revision.claims] == [SLEEP]


@pytest.mark.parametrize("reply", ["NONE", "", "My claim 2 is withdrawn.", None, MagicMock()])
def test_with_no_claim_named_the_revision_is_as_written(reply: Any) -> None:
    text = _block(SLEEP) + "My earlier claim 2 is withdrawn.\n"
    result = (text, _isr(text, 1))

    assert with_claims_taken_back(_Agent(reply), result, _isr(IN_FORCE), 1) is result


def test_nothing_is_asked_where_no_claim_would_stand_or_nothing_is_taken_back() -> None:
    for text in (
        IN_FORCE + "My earlier claim 2 is withdrawn.\n",
        _block(SLEEP) + "My claim 2 stands.\n",
        "My earlier claim 2 is withdrawn.\n",
    ):
        agent = _Agent("WITHDRAW CLAIM 2: wrong.")
        result = (text, _isr(text, 1))

        assert with_claims_taken_back(agent, result, _isr(IN_FORCE), 1) is result
        assert agent.asked == [], text


def test_a_question_that_fails_leaves_the_revision_as_written() -> None:
    text = _block(SLEEP) + "My earlier claim 2 is withdrawn.\n"
    agent = MagicMock()
    agent.claims_it_takes_back.side_effect = RuntimeError("no connection")
    result = (text, _isr(text, 1))

    assert with_claims_taken_back(agent, result, _isr(IN_FORCE), 1) is result


def test_a_range_names_only_claims_of_the_list() -> None:
    assert answered_lines("WITHDRAW CLAIMS 2-4: wrong.", [1, 3, 4, 7]) == (
        "WITHDRAW CLAIM 3: wrong.",
        "WITHDRAW CLAIM 4: wrong.",
    )


def test_the_rule_is_told_where_a_claim_is_in_force() -> None:
    assert with_take_out_rule("Revise.", _isr(IN_FORCE)) == f"Revise.\n\n{TAKE_OUT_RULE}"
    assert with_take_out_rule("Revise.", None) == "Revise."
    assert with_take_out_rule("Revise.", _isr("")) == "Revise."


def _round(
    line: str, text: str, reply: str = "NONE", in_force: str = IN_FORCE
) -> tuple[MagicMock, dict[str, Any]]:
    """One revision round over ``line``: the analyst as it was called, and the node's update."""
    from malspark.core.config import MEDIATOR_AGENT_NAME
    from malspark.pipeline.nodes import make_revision_node
    from malspark.pipeline.state import AgentArgument

    container = MagicMock()
    container.is_mock = False
    container.agent_registry.list_agents.return_value = ["static"]
    container.analyst_keys.return_value = ["static"]
    container.agent_role.side_effect = lambda n: n
    container.config.llm.parallel_analysts = False
    agent = MagicMock()
    revision = _isr(text, 1)
    revision.dissent_items = [
        row[2:] for row in text.partition("DISPUTES:\n")[2].splitlines() if row.startswith("- ")
    ]
    agent.safe_revise_isr.return_value = (text, revision)
    agent.claims_it_takes_back.return_value = reply
    container.get_agent.return_value = agent
    container.load_chunked.return_value = [MagicMock(content="data")]
    container.load_data.return_value = "data"
    state = {
        "file_hash": "abc",
        "iteration_count": 1,
        "discussion_history": [
            AgentArgument(
                agent_name=MEDIATOR_AGENT_NAME,
                finding="revise",
                contradictions=[line],
                revise=["static"],
            )
        ],
        "reports": {"static": in_force},
        "isr_reports": {"static": _isr(in_force)},
    }
    return agent, asyncio.run(make_revision_node(container)(state))


OPEN_LINE = "[analysts: STATIC ANALYST] which files? [blocking: open.]"
NAMING_LINE = "[analysts: STATIC ANALYST] STATIC claim 2 names no run. [blocking: open.]"


def _claims(out: dict[str, Any]) -> list[str]:
    return [c.claim for c in out["isr_reports"]["static"].claims]


def test_the_revision_node_tells_the_rule_and_asks() -> None:
    text = _block(SLEEP) + "My earlier claim on files is withdrawn.\n"

    agent, out = _round(OPEN_LINE, text, "WITHDRAW CLAIM 2: the second run writes one.")

    assert agent.safe_revise_isr.call_args.args[3].endswith(TAKE_OUT_RULE)
    assert _claims(out) == [KEY, SLEEP]
    assert "withdrew claim 2" in " ".join(out["revision_replacements"])


class TestAClaimABlockingLineNames:
    """What the round tells of such a claim is what its merge does with it."""

    def _told(self, text: str) -> tuple[str, list[str]]:
        agent, out = _round(NAMING_LINE, text)
        return agent.safe_revise_isr.call_args.args[3], _claims(out)

    def test_the_rule_says_it_is_taken_out_where_nothing_answers_the_line(self) -> None:
        told, claims = self._told(_block(SLEEP) + "My claim 2 stands.\nDISPUTES: NONE\n")

        assert claims == [KEY, SLEEP]
        assert "as it is, except claim 2, which a blocking line" in told
        assert "or it is taken out. To take one out, write a line WITHDRAW CLAIM" in told

    @pytest.mark.parametrize(
        "answer", [_block(QUIET), "DISPUTES:\n- My claim 2 stands: both runs show it.\n"]
    )
    def test_each_answer_the_rule_offers_keeps_it(self, answer: str) -> None:
        told, claims = self._told(_block(SLEEP) + answer)

        assert "write it again, or name it by its number in your DISPUTES section" in told
        assert sorted(claims) == sorted([KEY, QUIET, SLEEP])

    def test_the_question_does_not_list_it(self) -> None:
        text = _block(SLEEP) + "My earlier claim on files is withdrawn.\n"

        agent, out = _round(NAMING_LINE, text)

        (question,) = agent.claims_it_takes_back.call_args.args
        assert f"1. {KEY}" in question and QUIET not in question
        assert _claims(out) == [KEY, SLEEP]

    def test_nothing_is_asked_where_the_line_leaves_no_claim_standing(self) -> None:
        text = _block(SLEEP) + "My earlier claim on files is withdrawn.\n"
        line = NAMING_LINE.replace("claim 2", "claim 1")

        agent, _out = _round(line, text, in_force=_block(QUIET))

        agent.claims_it_takes_back.assert_not_called()


def test_the_rule_asks_for_the_claims_that_change_and_says_once_that_the_others_stay() -> None:
    for said in (take_out_rule(), take_out_rule([2]), take_out_rule([2, 5])):
        assert said.startswith(
            "Write a claim only where you change it, add it or answer a blocking line with it. "
            "Your answer keeps every claim of your original report that you do not write again"
        )
        assert said.count("do not write again") == 1
        assert said.count("WITHDRAW CLAIM <n>: <reason>") == 1


def test_the_rule_names_every_claim_a_line_may_take_out() -> None:
    said = take_out_rule([2, 5, 7])

    assert "except claims 2, 5 and 7, which a blocking line" in said
    assert "write each again" in said
    assert take_out_rule() == TAKE_OUT_RULE and "except" not in TAKE_OUT_RULE


class TestTheQuestion:
    TEXT = _block(SLEEP) + _block("The second run writes one file.") + "My claim 2 is withdrawn.\n"

    def _asked(self, agent: Any) -> str:
        with_claims_taken_back(agent, (self.TEXT, _isr(self.TEXT, 1)), _isr(IN_FORCE), 1)
        (question,) = agent.asked
        return question

    def test_it_shows_the_claims_of_the_revision_without_numbers(self) -> None:
        question = self._asked(_Agent("NONE"))

        assert (
            f"The claims your revision writes:\n- {SLEEP}\n- The second run writes one file.\n\n"
        ) in question
        assert f"\n1. {KEY}\n2. {QUIET}\n" in question
        assert "do not fit" not in question

    def test_a_claim_with_several_techniques_is_shown_once(self) -> None:
        agent = _Agent("NONE")
        text = self.TEXT.replace("TECHNIQUE: NONE", "TECHNIQUE: T1027, T1140", 1)

        with_claims_taken_back(agent, (text, _isr(text, 1)), _isr(IN_FORCE), 1)

        assert agent.asked[0].count(SLEEP) == 1

    def test_claims_past_the_agents_room_are_left_out_from_the_end(self) -> None:
        own = [f"Routine 0x40b{at:03x} writes the block {at} of the buffer." for at in range(9)]
        text = "".join(_block(claim) for claim in own) + "My claim 2 is withdrawn.\n"

        def _shown(room: int) -> tuple[str, list[str]]:
            agent = _Agent("NONE")
            agent._input_room_chars = lambda _text: room  # type: ignore[attr-defined]
            with_claims_taken_back(agent, (text, _isr(text, 1)), _isr(IN_FORCE), 1)
            return agent.asked[0], [claim for claim in own if claim in agent.asked[0]]

        whole, every = _shown(10_000)
        cut, some = _shown(len(whole) - 100)
        bare, none = _shown(10)

        assert every == own and "do not fit" not in whole
        assert 0 < len(some) < len(own) and some == own[: len(some)]
        assert len(cut) <= len(whole) - 100
        assert f"({len(own) - len(some)} claim(s) your revision writes do not fit here.)" in cut
        assert none == [] and "(9 claim(s) your revision writes do not fit here.)" in bare
        assert all(f"2. {QUIET}" in question for question in (whole, cut, bare))

    def test_nothing_is_asked_where_findings_are_only_recorded(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        settings = SimpleNamespace(validation=SimpleNamespace(feedback="record_only"))
        monkeypatch.setattr("malspark.core.config.get_settings", lambda: settings)
        agent = _Agent("WITHDRAW CLAIM 2: wrong.")
        result = (self.TEXT, _isr(self.TEXT, 1))

        assert with_claims_taken_back(agent, result, _isr(IN_FORCE), 1) is result
        assert agent.asked == []


class _Analyst(BaseAnalyst):
    """The real call over a scripted model."""

    def __init__(self, reply: Any) -> None:
        super().__init__(llm=MagicMock(), name="static")
        self._reply = reply
        self.turns: list[list[Any]] = []

    def analyze(self, data: str) -> str:  # pragma: no cover - unused
        return ""

    def revise(self, *args: Any, **kwargs: Any) -> str:  # pragma: no cover - unused
        return ""

    def _invoke_llm_with_timeout(self, messages: list, timeout: float | None, **_: Any) -> str:
        self.turns.append(list(messages))
        if isinstance(self._reply, Exception):
            raise self._reply
        return str(self._reply)


class TestTheAnalystsOwnCall:
    TEXT = _block(SLEEP) + "My earlier claim 2 is withdrawn.\n"

    def _answered(self, analyst: _Analyst) -> tuple[Any, Any]:
        result = (self.TEXT, _isr(self.TEXT, 1))
        return with_claims_taken_back(analyst, result, _isr(IN_FORCE), 1), result

    def test_its_answer_is_put_after_the_text(self) -> None:
        analyst = _Analyst("WITHDRAW CLAIM 2: the second run writes one.")

        (text, _revision), _result = self._answered(analyst)

        assert text.endswith("WITHDRAW CLAIM 2: the second run writes one.\n")
        ((system, human),) = analyst.turns
        assert "You wrote the sentences and the claims quoted below." in system.content
        assert f"- {SLEEP}" in human.content and f"2. {QUIET}" in human.content

    def test_a_failed_call_leaves_the_revision_as_written(self) -> None:
        analyst = _Analyst(RuntimeError("no connection"))

        answered, result = self._answered(analyst)

        assert answered is result and len(analyst.turns) == 1

    def test_too_little_time_left_asks_nothing(self) -> None:
        analyst = _Analyst("WITHDRAW CLAIM 2: wrong.")
        analyst._last_loop_deadline = time.monotonic() + 0.5

        answered, result = self._answered(analyst)

        assert answered is result and analyst.turns == []

    def test_a_run_that_only_records_asks_nothing(self, monkeypatch: pytest.MonkeyPatch) -> None:
        settings = SimpleNamespace(validation=SimpleNamespace(feedback="record_only"))
        analyst = _Analyst("WITHDRAW CLAIM 2: wrong.")
        monkeypatch.setattr("malspark.core.config.get_settings", lambda: settings)

        answered, result = self._answered(analyst)

        assert answered is result and analyst.turns == []


@pytest.mark.parametrize(
    "text",
    [
        "I withdraw my claim 2. ",
        "then withdraw ",
        "my claim 2 ",
        "WITHDRAW CLAIM 2: x\nmy claim 3 is withdrawn\n",
        '. " withdrawn my ',
    ],
)
def test_the_reading_costs_its_length(text: str) -> None:
    small, large = text * 2_000, text * 8_000

    assert_ratio(lambda: taken_back_in_prose(small), lambda: taken_back_in_prose(large), 8)
