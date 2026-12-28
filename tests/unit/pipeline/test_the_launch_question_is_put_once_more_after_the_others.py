"""On the first negotiation's entry the sandbox's reader is asked once more about the job's launch.

Its own stage ended before the agents beside it had answered. Where their
claims name options the file holds and no request is on the record, the
question is put again with the entries those claims cite, before the pending
detonations are carried out, so a request filed in it is carried out on the
same entry. With any of that missing the step is entered as it always was.
Every value is made up.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest

from malspark.agents.base_agent import BaseAnalyst
from malspark.agents.own_question import OWN_QUESTION_RECORD, claims_naming
from malspark.analysis.option_texts import OptionTexts
from malspark.pipeline import detonations as dt
from malspark.pipeline import nodes
from malspark.providers.detonation_requests import ACCEPTED, REFUSED, REQUEST_TOOL
from malspark.schemas.evidence import EvidenceCounter
from malspark.schemas.isr_models import AgentISR, ClaimEvidence
from tests.unit.agents.holder_shapes import (
    Holder,
    Provider,
    Scripted,
    answer,
    call,
    first_detonation,
    held_tool,
    last_question,
)
from tests.unit.analysis.test_the_file_s_option_texts_are_read_from_the_pack import strings_entry
from tests.unit.pipeline.test_further_detonations_run_between_steps import _container, _request


def _claims(*texts: str, cited: str = "[ev_0004]") -> AgentISR:
    return AgentISR(
        agent_id="static",
        domain="static",
        claims=[ClaimEvidence(claim=t, evidence_ref=cited, confidence=0.8) for t in texts],
    )


@pytest.fixture(autouse=True)
def _the_input_is_at_hand(monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setattr(nodes, "_revision_input", lambda s, c, n: nodes.RevisionInput(text="raw"))

    def _brief(agent: Any, state: Any, container: Any) -> None:
        agent.pack_entries = nodes.pack_entries(state.get("evidence_ledger") or [])
        agent.run_state_source = state

    monkeypatch.setattr(nodes, "brief_agent", _brief)
    with patch.object(BaseAnalyst, "_fits_the_window", lambda *_a: True):
        yield


def _job(script: list[Any]) -> tuple[Any, Holder, dict[str, Any]]:
    """A job whose reader of the sandbox answered beside an agent that names an option."""
    job = _container()
    counter = EvidenceCounter()
    for _ in range(6):
        counter.next_id()
    job.get_evidence_counter = lambda: counter
    job.sample_path, job.is_mock = "/samples/given.bin", False
    job.get_sandbox_provider = lambda: Provider()
    job.detonations = [first_detonation()]

    async def _detonate(record: Any) -> None:
        record.report, record.submit_returned = {"behavior": {"processes": []}}, True
        record.launch = {"honoured": True}

    job.detonator = _detonate
    agent = Holder(Scripted(script=script, seen=[]), [held_tool(job)], job)
    agent._budget_records = []
    # The stage's loop is long over; its time and steps are not this turn's.
    agent._last_loop_deadline, agent._last_loop_steps_known = 0.0, True
    agent._last_loop_steps_left = 0
    job._agent_cache = {"dynamic": agent}
    job.get_agent = lambda name: agent
    state = {
        "evidence_ledger": [
            strings_entry("--key WORD", "--place FOLDER").model_dump(mode="json"),
            {"id": "ev_0004", "agent": "static", "tool": "read_any", "output": "compares a word"},
        ],
        "isr_reports": {
            "dynamic": answer(),
            "static": _claims("The start value is compared with --key."),
        },
    }
    return job, agent, state


def _enter(job: Any, state: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    """What the first negotiation returns, and the state its own work was given."""
    given: list[Any] = []

    async def _negotiation(state: Any) -> dict[str, Any]:
        given.append(state)
        return {}

    async def _no_turn(*_a: Any) -> dict[str, Any]:
        return {}

    with patch.object(dt, "further_turns", _no_turn):
        entered = dt.on_entry(job, "negotiation", _negotiation, first_negotiation=True)
        return asyncio.run(entered(state)), given[0]


def test_a_request_filed_in_it_is_carried_out_on_the_same_entry() -> None:
    job, agent, state = _job([call(REQUEST_TOOL, "--key k1 --place p1"), "Filed."])
    in_force = state["isr_reports"]["dynamic"]
    out, given = _enter(job, state)

    said = last_question(agent.llm.seen)
    assert said.startswith(
        "One more question, about the job's own detonation, now that the other agents have "
        "answered; it is asked once.\n"
    )
    assert "that name some of these options, at most 5 named: ev_0004.\n" in said
    (request,) = job.detonation_requests
    assert request.state == ACCEPTED and "(negotiation)" in request.answer
    assert [r.name for r in job.detonations] == ["d1", "d2"] and job.detonations[1].reported
    # The turn's call and the platform's reads of the new report go out once, with the step.
    tools = [row["tool"] for row in out["evidence_ledger"]]
    assert tools.count(REQUEST_TOOL) == 1 and "sandbox_processes" in tools
    assert len(given["evidence_ledger"]) == len(out["evidence_ledger"]) + 2
    records = [r for r in out["budget_records"]["dynamic"] if OWN_QUESTION_RECORD in r]
    assert records[0][OWN_QUESTION_RECORD]["requests"] == ["r1"]
    assert given["isr_reports"]["dynamic"] is in_force and "isr_reports" not in out


def test_it_is_put_once_and_not_asking_leaves_the_run_as_it_was() -> None:
    job, agent, state = _job(["No.", "No."])
    out, _given = _enter(job, state)
    assert len(agent.llm.seen) == 1 and job.detonation_requests == []
    assert len(job.detonations) == 1 and "evidence_ledger" not in out
    _enter(job, state)
    assert len(agent.llm.seen) == 1


def test_the_question_at_the_end_of_its_own_stage_does_not_use_it_up() -> None:
    job, agent, state = _job(["No.", "No."])
    agent._own_question_asked_job = "job-1"
    _enter(job, state)
    assert len(agent.llm.seen) == 1


@pytest.mark.parametrize(
    "shape",
    [
        "a request on the record",
        "launched with arguments",
        "no claim names an option",
        "the claim cites nothing",
        "the claim cites an entry the ledger does not hold",
        "the others had answered before it was briefed",
        "it has no answer in force",
        "it holds no request tool",
        "the further turns were given",
    ],
)
def test_with_one_fact_missing_the_step_is_entered_as_it_was(shape: str) -> None:
    job, agent, state = _job(["No."])
    if shape == "a request on the record":
        _request(job, 1, "static", "-a", "d1", ACCEPTED)
    elif shape == "launched with arguments":
        job.detonations[0].arguments = "--key k1"
    elif shape == "no claim names an option":
        state["isr_reports"]["static"] = _claims("The sample is packed.")
    elif shape == "the claim cites nothing":
        state["isr_reports"]["static"] = _claims("It takes --key.", cited="the entry stub")
    elif shape == "the claim cites an entry the ledger does not hold":
        state["isr_reports"]["static"] = _claims("It takes --key.", cited="[ev_0077]")
    elif shape == "the others had answered before it was briefed":
        agent.run_state_source = {"isr_reports": {"static": state["isr_reports"]["static"]}}
    elif shape == "it has no answer in force":
        del state["isr_reports"]["dynamic"]
    elif shape == "it holds no request tool":
        agent.tools = []
    elif shape == "the further turns were given":
        job._further_turns_given = True
    out, given = _enter(job, state)
    assert agent.llm.seen == [] and out == {} and given is state


def test_a_refused_request_leaves_it_open_and_a_failure_costs_nothing() -> None:
    job, agent, state = _job(["No."])
    _request(job, 1, "dynamic", "-a", "", REFUSED)
    with patch.object(Holder, "ask_after_the_others", side_effect=RuntimeError("gone")):
        out, given = _enter(job, state)
    assert out == {} and given["isr_reports"] == state["isr_reports"]
    job._further_turns_given, agent.run_state_source = False, {}
    _enter(job, state)
    assert len(agent.llm.seen) == 1


def test_the_claims_that_name_the_most_options_come_first() -> None:
    texts = OptionTexts(texts=("--key WORD", "--place FOLDER", "-q", "Usage: prog"))
    reports = {
        "a": _claims("The key is stored.", cited="[ev_0001]"),
        "b": _claims("It takes --key and --place.", cited="[ev_0002] [ev_0003]"),
        "c": _claims("A q in a word, Usage: prog, monkeys.", cited="[ev_0004]"),
    }
    held = {"ev_0001", "ev_0002", "ev_0003", "ev_0004"}
    assert claims_naming(reports, reports, texts, held) == ("ev_0002", "ev_0003", "ev_0001")
    assert claims_naming({"x": SimpleNamespace()}, ["x", "y"], texts, held) == ()
