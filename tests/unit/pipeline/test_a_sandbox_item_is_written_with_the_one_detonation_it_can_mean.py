"""An item id that only one later detonation can be meant by is written with that detonation.

A later detonation's item is ``d2/proc:9``; ``proc:9`` names the first
detonation's. Where the first report holds no such item and the claim leaves
open no other detonation, the platform writes it in as it reads the answer: on
the EVIDENCE line and in the brackets of the claim's sentence, once, so the
item check, the corroboration record and the report look one id up and none
decides which report it is of. Everything else the analyst wrote stays as
written, and an id that stays open is asked about as written.

Every sentence and id here is made up for the test.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

import pytest

from malspark.agents.base_agent import BaseAnalyst
from malspark.analysis import sandbox_sections as ss
from malspark.pipeline.validation import (
    UNISSUED_EVIDENCE_CODE,
    complete_item_citations,
    corroboration,
    validate_isr,
)
from malspark.schemas.evidence import LedgerEntry
from malspark.schemas.isr_models import AgentISR, ClaimEvidence


def _index(number: int, pids: list[int], detonation: str = "") -> LedgerEntry:
    report = {"behavior": {"processes": [{"pid": p, "process_name": "x.exe"} for p in pids]}}
    structured: dict[str, Any] = dict(ss.section_index(report))
    if detonation:
        structured |= {"detonation": detonation, "launched_with": "-p x"}
    return LedgerEntry(
        id=f"ev_{number:04d}",
        tool=ss.SECTIONS_TOOL,
        agent="pipeline",
        source="pack",
        facts={"v": 1, "kind": ss.SECTIONS_KIND},
        structured=structured,
    )


# proc:4 is the first detonation's and d2's, proc:9 d2's alone, proc:7 d2's and d3's,
# proc:8 d3's alone, proc:5 none's.
PACK = [_index(1, [4]), _index(2, [4, 7, 9], "d2"), _index(3, [7, 8], "d3")]


def _written(evidence: str, text: str, pack: list[LedgerEntry] = PACK) -> tuple[str, str]:
    claim = ClaimEvidence(claim=text, evidence_ref=evidence, confidence=0.6)
    complete_item_citations(AgentISR(agent_id="a", domain="static", claims=[claim]), pack)
    return claim.evidence_ref, claim.claim


class TestWhatIsWritten:
    def test_the_line_and_the_brackets_of_the_sentence(self) -> None:
        assert _written(
            "handle table; [ev_0001],  [PROC:9]", "It  starts x.exe [proc:9 ; ev_0002]."
        ) == ("handle table; [ev_0001],  [d2/PROC:9]", "It  starts x.exe [d2/proc:9 ; ev_0002].")

    def test_an_id_outside_the_brackets_of_the_sentence_stays_as_written(self) -> None:
        text = "It opens proc:9 (proc:9) [see proc:9]"

        assert _written("[proc:9]", text) == ("[d2/proc:9]", text)

    def test_a_settled_id_beside_an_open_one(self) -> None:
        assert _written("[proc:9], [proc:7]", "It starts x.exe [proc:7, proc:9]") == (
            "[d2/proc:9], [proc:7]",
            "It starts x.exe [proc:7, d2/proc:9]",
        )

    @pytest.mark.parametrize(
        ("evidence", "text", "line"),
        [
            ("[proc:7]", "in d3 it starts x.exe", "[d3/proc:7]"),
            ("[d2/proc:9], [proc:7]", "it starts x.exe", "[d2/proc:9], [d2/proc:7]"),
            ("d2: [proc:9], d3: [proc:7]", "it starts x.exe", "d2: [d2/proc:9], d3: [d3/proc:7]"),
            ("[proc:9]", "unlike d1, d2 starts x.exe", "[d2/proc:9]"),
        ],
    )
    def test_the_detonation_the_claim_names_settles_it(
        self, evidence: str, text: str, line: str
    ) -> None:
        assert _written(evidence, text) == (line, text)


class TestWhatStaysAsWritten:
    @pytest.mark.parametrize(
        ("evidence", "text"),
        [
            # The first detonation's own item, whatever detonation the claim names.
            ("[proc:4]", "in d2 it starts x.exe [proc:4]"),
            ("[d2/proc:9], [d3/proc:8]", "it starts x.exe"),
            ("[proc:5]", "it starts x.exe [proc:5]"),
            ("[proc:7]", "it starts x.exe"),
            ("[proc:7]", "in d2 and in d3 it starts x.exe"),
            # One id written after one name and after another.
            ("", "d2 starts it [proc:7] and d3 starts it [proc:7]"),
            # The claim names only a detonation that does not hold the item.
            ("[proc:8]", "in d2 it starts x.exe"),
            ("[proc:8]", "in d1 it starts x.exe"),
            # It names one this run does not have.
            ("[proc:8]", "in d4 it starts x.exe"),
            ("d3: [d3/proc:7], d4: [proc:8]", "it starts x.exe"),
        ],
    )
    def test_an_id_that_is_not_settled(self, evidence: str, text: str) -> None:
        assert _written(evidence, text) == (evidence, text)

    def test_every_id_of_a_run_with_one_detonation(self) -> None:
        said = ("[proc:9], [proc:4]", "in d2 it starts x.exe [proc:9]")

        assert _written(*said, PACK[:1]) == said
        assert _written(*said, []) == said


class _Analyst(BaseAnalyst):
    def __init__(self) -> None:
        super().__init__(llm=MagicMock(), name="reverser")
        self.pack_entries = list(PACK)

    def analyze(self, data: str) -> str:  # pragma: no cover - unused
        return ""

    def revise(self, *args: Any, **kwargs: Any) -> str:  # pragma: no cover - unused
        return ""


ANSWER = (
    "CLAIM 1: It starts x.exe [proc:9].\nEVIDENCE: [proc:9], [proc:7]\nCONFIDENCE: 0.8\n"
    "TECHNIQUE: T1055, T1106\n---\n"
)


@pytest.mark.parametrize("revision_round", [0, 2])
def test_an_answer_and_a_revised_one_are_read_with_it_written_in(revision_round: int) -> None:
    analyst = _Analyst()
    for isr in (
        analyst._text_to_isr(ANSWER, revision_round),
        analyst._parsed_isr(analyst._read_claims(ANSWER), ANSWER, "static", revision_round),
    ):
        assert [(c.claim, c.evidence_ref) for c in isr.claims] == [
            ("It starts x.exe [d2/proc:9].", "[d2/proc:9], [proc:7]")
        ] * 2
        # The answer is shown back as the analyst wrote it.
        assert isr.answer_text.strip() == ANSWER.strip()


def test_every_reader_then_finds_the_item() -> None:
    isr = _Analyst()._text_to_isr(ANSWER.replace(", [proc:7]", ""), 0)
    asked = validate_isr(isr, ledger_ids=["ev_0001"], issued=3, items=ss.item_index_of(PACK))
    row = corroboration({"static": isr}, PACK)["T1055"]

    assert asked == []
    assert row["sources"] == ["d2/proc:9"]
    assert not [why for why in row["roots_not_read"] if "not an item" in why]


def test_an_open_id_is_asked_about_alone() -> None:
    isr = _Analyst()._text_to_isr(ANSWER, 0)
    (found,) = validate_isr(isr, ledger_ids=["ev_0001"], issued=3, items=ss.item_index_of(PACK))

    assert (found.code, found.subject) == (UNISSUED_EVIDENCE_CODE, "proc:7")
    assert "d2/proc:7, d3/proc:7." in found.message
    assert "proc:9" not in found.message
