"""A revision that takes something back in prose is asked once which claim it means.

No sentence of prose takes a claim out: the analyst's own ``WITHDRAW`` lines
do, written in the revision or in its answer to the question. A claim it does
not name stands.

Every address, name and sentence here is made up for the test.
"""

from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import MagicMock

import pytest

from malspark.agents.base_agent import read_claim_blocks
from malspark.pipeline.taken_back import (
    ANSWERED_HEAD,
    TAKE_OUT_RULE,
    answered_lines,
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


def test_the_revision_node_tells_the_rule_and_asks() -> None:
    from malspark.core.config import MEDIATOR_AGENT_NAME
    from malspark.pipeline.nodes import make_revision_node
    from malspark.pipeline.state import AgentArgument

    text = _block(SLEEP) + "My earlier claim on files is withdrawn.\n"
    container = MagicMock()
    container.is_mock = False
    container.agent_registry.list_agents.return_value = ["static"]
    container.analyst_keys.return_value = ["static"]
    container.agent_role.side_effect = lambda n: n
    container.config.llm.parallel_analysts = False
    agent = MagicMock()
    agent.safe_revise_isr.return_value = (text, _isr(text, 1))
    agent.claims_it_takes_back.return_value = "WITHDRAW CLAIM 2: the second run writes one."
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
                contradictions=["[analysts: STATIC ANALYST] which files? [blocking: open.]"],
                revise=["static"],
            )
        ],
        "reports": {"static": IN_FORCE},
        "isr_reports": {"static": _isr(IN_FORCE)},
    }

    out = asyncio.run(make_revision_node(container)(state))

    assert TAKE_OUT_RULE in agent.safe_revise_isr.call_args.args[3]
    assert [c.claim for c in out["isr_reports"]["static"].claims] == [KEY, SLEEP]
    assert "withdrew claim 2" in " ".join(out["revision_replacements"])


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
