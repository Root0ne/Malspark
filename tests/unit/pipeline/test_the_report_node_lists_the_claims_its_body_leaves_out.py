"""The report node reads the composed body against the claims in force and lists what it leaves out.

Driven through the node, the way a run reaches it: a claim in force that the
body neither cites nor discusses is on the stored report, counted in its run
summary, and printed in the served markdown under its label.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

import pytest

from malspark.reporting.models import MalwareReport, TechnicalAnalysis, TechnicalSubsection
from malspark.reporting.renderers import MarkdownRenderer
from malspark.schemas.evidence import LedgerEntry
from malspark.schemas.isr_models import AgentISR, ClaimEvidence
from tests.stages import paper_profile
from tests.unit.pipeline.test_what_is_served_is_the_final_report import _state

CLAIM = "FUN_0x4a10 refuses to run on a host whose table length exceeds 0x600."


@pytest.fixture
def container() -> Any:
    fake = MagicMock()
    fake.agent_registry.list_agents.return_value = ["static"]
    fake.analyst_keys.return_value = ["static"]
    fake.agent_role.side_effect = lambda n: n
    fake.is_mock = False
    fake.config.reporting.enabled = True
    fake.config.llm.parallel_analysts = False
    fake.config.negotiation.max_iterations = 3
    fake.active_profile.return_value = paper_profile(["static"], parallel=False)
    fake.get_narrative_agent.return_value = None
    fake.get_report_composer.return_value = None
    fake.get_static_provider.return_value.capabilities.provides_evidence = False
    return fake


@pytest.mark.asyncio
async def test_a_claim_the_body_leaves_out_is_stored_counted_and_printed(container: Any) -> None:
    from malspark.pipeline.nodes import make_report_node

    state = _state()
    state["isr_reports"] = {
        "static": AgentISR(
            agent_id="static",
            domain="static",
            claims=[ClaimEvidence(claim=CLAIM, evidence_ref="[ev_0001]", confidence=0.8)],
        )
    }
    stage = next(step for step in container.active_profile().stages if step.kind == "report")
    node = make_report_node(container, stage=stage, announces=False)

    result = await node(state)  # type: ignore[arg-type]

    stored = MalwareReport.model_validate(result["malware_report"])
    (row,) = stored.claims_not_discussed
    assert (row.agent, row.claim_number, row.claim) == ("static", 1, CLAIM)
    assert stored.run_summary["claims_not_discussed"] == 1
    served = MarkdownRenderer().render(stored)
    (held,) = stored.claims_in_force
    assert (held.agent, held.claim_number, held.claim) == ("static", 1, CLAIM)
    assert "### 13.1 Claims in force, analyst by analyst" in served
    assert "1 claim is in force, and the body does not discuss 1 of them." in served
    assert "**static claim 1** (confidence 0.80; " in served


@pytest.mark.asyncio
async def test_a_line_the_claim_quotes_is_looked_for_in_the_run_s_entries(container: Any) -> None:
    from malspark.pipeline.nodes import make_report_node

    state = _state()
    state["evidence_ledger"] = [
        LedgerEntry(
            id="ev_0001", agent="static", server="s", tool="read", output="limit (table) = 0x600"
        )
    ]
    quoted = '[ev_0001] "limit (table) = 0x600"; [ev_0001] "limit (table) = 0x700"'
    claim = ClaimEvidence(claim=CLAIM, evidence_ref=quoted, confidence=0.8)
    state["isr_reports"] = {"static": AgentISR(agent_id="static", domain="static", claims=[claim])}
    stage = next(step for step in container.active_profile().stages if step.kind == "report")

    result = await make_report_node(container, stage=stage, announces=False)(state)  # type: ignore[arg-type]

    (held,) = MalwareReport.model_validate(result["malware_report"]).claims_in_force
    assert [line.state for line in held.quoted_lines] == ["found", "not found"]


@pytest.mark.asyncio
@pytest.mark.parametrize("fails", [False, True])
async def test_the_statements_without_an_entry_are_listed_after_the_agreement_round(
    container: Any, monkeypatch: pytest.MonkeyPatch, fails: bool
) -> None:
    from malspark.pipeline import nodes
    from malspark.reporting import unnamed_statements

    class _Composer:
        async def compose(self, report: Any, *_args: Any, **_kwargs: Any) -> Any:
            body = TechnicalSubsection(title="Discovery", body="It lists files. It runs [ev_0001].")
            report.technical_analysis = TechnicalAnalysis(discovery=body)
            return report

    async def _agreed(report: Any, *_args: Any, **_kwargs: Any) -> None:
        body = report.technical_analysis.discovery
        body.body = body.body.replace("lists files", "lists drives")

    container.get_report_composer.return_value = _Composer()
    monkeypatch.setattr(nodes, "_ask_section_agreement", _agreed)
    read = unnamed_statements.unnamed_statements

    def _read(*args: Any, **kwargs: Any) -> Any:
        if fails:
            raise ValueError("unread")
        return read(*args, **kwargs)

    monkeypatch.setattr(unnamed_statements, "unnamed_statements", _read)
    state = _state()
    state["evidence_ledger"] = [
        LedgerEntry(id="ev_0001", agent="static", server="s", tool="read", output="a table")
    ]
    stage = next(step for step in container.active_profile().stages if step.kind == "report")

    node = nodes.make_report_node(container, stage=stage, announces=False)
    result = await node(state)  # type: ignore[arg-type]

    listed = MalwareReport.model_validate(result["malware_report"]).statements_without_entry
    assert [one.statement for one in listed] == ([] if fails else ["It lists drives."])


@pytest.mark.asyncio
@pytest.mark.parametrize("fails", [False, True])
async def test_what_the_analysis_left_open_leaves_the_prose_before_it_is_read(
    container: Any, monkeypatch: pytest.MonkeyPatch, fails: bool
) -> None:
    from malspark.pipeline import nodes
    from malspark.reporting import open_points

    class _Composer:
        async def compose(self, report: Any, *_args: Any, **_kwargs: Any) -> Any:
            body = TechnicalSubsection(title="Discovery", body="It runs [ev_0001].")
            report.technical_analysis = TechnicalAnalysis(discovery=body)
            return report

    async def _agreed(report: Any, *_args: Any, **_kwargs: Any) -> None:
        report.technical_analysis.discovery.body += " The callers were not read."

    container.get_report_composer.return_value = _Composer()
    monkeypatch.setattr(nodes, "_ask_section_agreement", _agreed)
    if fails:
        monkeypatch.setattr(open_points, "places_of", MagicMock(side_effect=ValueError("unread")))
    state = _state()
    state["evidence_ledger"] = [
        LedgerEntry(id="ev_0001", agent="static", server="s", tool="read", output="a table")
    ]
    stage = next(step for step in container.active_profile().stages if step.kind == "report")

    result = await nodes.make_report_node(container, stage=stage, announces=False)(state)  # type: ignore[arg-type]

    stored = MalwareReport.model_validate(result["malware_report"])
    assert stored.technical_analysis is not None
    said = "The callers were not read."
    assert (said in stored.technical_analysis.discovery.body) is fails
    assert [row.text for row in stored.open_points] == ([] if fails else [said])
    # The list of statements without an entry is read off the text that is printed.
    assert [row.statement for row in stored.statements_without_entry] == ([said] if fails else [])
