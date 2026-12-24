"""A built-in analyst's revision says which claims its reader turned away, as a first answer does.

A claim whose CONFIDENCE cannot be read is counted on the revision's ISR, so
the validation turn asks about it and the merge withdraws nothing by rule
while it is open: the claim left unread may be the claim a line names.

Every sentence here is made up for the test.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

import pytest

from malspark.agents.dynamic_analyst import DynamicAnalyst
from malspark.agents.network_analyst import NetworkAnalyst
from malspark.agents.static_analyst import StaticAnalyst
from malspark.pipeline.revision_merge import claims_left_unread_of, merge_revision
from malspark.schemas.isr_models import AgentISR, ClaimEvidence

RUN_KEY = "The sample writes a Run key for the current user."
MUTEX = "The sample creates the mutex `Qx7Camp`."
REVISION = (
    f"CLAIM: {RUN_KEY}\nEVIDENCE: [ev_0001]\nCONFIDENCE: 7/10\nTECHNIQUE: NONE\n---\n"
    f"CLAIM: {MUTEX}\nEVIDENCE: [ev_0002]\nCONFIDENCE: 0.8\nTECHNIQUE: NONE\n---\n"
    "DISPUTES:\n- The static analyst's reading of the overlay is not supported.\n"
)


class _FixedLLM:
    def __init__(self, content: str) -> None:
        self._content = content

    def invoke(self, *_args: object, **_kwargs: object) -> MagicMock:
        return MagicMock(content=self._content)

    def __call__(self, *_args: object, **_kwargs: object) -> MagicMock:
        return MagicMock(content=self._content)


def _revised(cls: Any, name: str) -> AgentISR:
    analyst = cls(llm=_FixedLLM(REVISION), name=name, tools=[])
    _text, isr = analyst.revise_isr(
        original_data="raw data",
        own_report="the report",
        peer_reports={"other": "a peer's report"},
        mediator_feedback="1. [BLOCKING] claim 1 cites nothing.",
        revision_round=1,
    )
    return isr


@pytest.mark.parametrize(
    ("cls", "name"),
    [
        (StaticAnalyst, "StaticAnalyst"),
        (DynamicAnalyst, "DynamicAnalyst"),
        (NetworkAnalyst, "NetworkAnalyst"),
    ],
)
class TestEachBuiltInAnalyst:
    def test_the_unread_confidence_is_counted_and_quoted(self, cls: Any, name: str) -> None:
        isr = _revised(cls, name)

        assert [c.claim for c in isr.claims] == [MUTEX]
        assert list(isr.confidence_unreadable) == ["7/10"]
        assert "began 2 claim(s)" in isr.claims_unread_reason
        assert isr.revision_round == 1 and len(isr.dissent_items) == 1

    def test_the_claim_it_may_be_is_held_and_not_withdrawn_by_rule(
        self, cls: Any, name: str
    ) -> None:
        in_force = AgentISR(
            agent_id=name,
            domain="static",
            claims=[
                ClaimEvidence(claim=text, evidence_ref="[ev_0001]", confidence=0.8)
                for text in (RUN_KEY, MUTEX)
            ],
        )
        isr = _revised(cls, name)

        merge = merge_revision(
            in_force,
            isr,
            REVISION,
            1,
            named={1: [(1, True)]},
            claims_unread=claims_left_unread_of(isr),
        )

        assert merge.withdrawn_by_rule == ()
        assert merge.merged is not None
        assert RUN_KEY in [c.claim for c in merge.merged.claims]
