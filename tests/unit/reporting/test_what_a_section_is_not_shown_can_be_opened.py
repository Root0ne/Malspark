"""What a selected request leaves out can be opened, is checked, and comes with a correction.

A claim's label reads the claim as an entry's id reads the entry; the checks read the section's
whole material, whatever its request shows; and a correction that names a claim or an entry the
request holds in part brings it along.
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest
from pydantic import BaseModel

from malspark.agents.ledger_reads import LedgerReads
from malspark.agents.tool_answer_clearing import THE_RUNS_LEDGER, unknown_evidence_message
from malspark.pipeline.validation import Violation
from malspark.reporting.composer import (
    _FENCE_CHARS,
    ASKED_ABOUT_CHARS,
    ASKED_ABOUT_HEADING,
    ReportComposer,
    _Request,
    names_label,
)
from malspark.reporting.models import FileHashes, MalwareReport, SampleIdentity
from malspark.reporting.section_selection import Answer, Claim, Material, select
from malspark.schemas.evidence import LedgerEntry

LEDGER = [LedgerEntry(id="ev_0001", agent="static", tool="decode", output="a decoded block")]
CLAIMS = 200
# A claim the window of these requests has no room for: named by its label alone.
UNSEEN = 50


def _isrs() -> dict[str, Any]:
    rows = [
        SimpleNamespace(
            claim=f"The sample writes value_{n} at 0x40{n:04x}. " + "It goes on so. " * 20,
            evidence_ref="ev_0001",
        )
        for n in range(CLAIMS)
    ]
    return {"static": SimpleNamespace(claims=rows)}


def _report() -> MalwareReport:
    return MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="e" * 64)), verdict="Malware"
    )


class _Model:
    """Answers every call with a text, and keeps the turns of each."""

    def __init__(self) -> None:
        self.calls: list[list[Any]] = []

    async def ainvoke(self, messages: list[Any], **_: Any) -> Any:
        self.calls.append(list(messages))
        return SimpleNamespace(content=json.dumps({"text": "An example."}))


def _composer(**options: Any) -> ReportComposer:
    options = {"window_tokens": 16_000, "output_cap": 1000, **options}
    return ReportComposer(llm=_Model(), per_section_timeout=30, **options)  # type: ignore[arg-type]


def _composed(**options: Any) -> ReportComposer:
    composer = _composer(**options)
    composer.ledger_reads = LedgerReads(LEDGER, tally={"reads": 0, "by_call": {}})
    with patch(
        "malspark.reporting.composer.structured_output_supported_for_llm", return_value=False
    ):
        asyncio.run(composer.compose(_report(), isr_reports=_isrs(), facts_block="Facts"))
    return composer


class TestAClaimIsReadByItsLabel:
    @pytest.mark.parametrize("label", ["static claim 3", "[static claim 3]", " Static  Claim 3"])
    def test_whole_as_a_section_shown_it_has_it(self, label: str) -> None:
        reads = _composed().ledger_reads

        said = reads.read({"evidence_id": label})
        assert said.startswith('- [static claim 3] "The sample writes value_2 at 0x400002.')
        assert "…" not in said and "ev_0001" in said

    def test_a_label_of_no_claim_is_an_unknown_id(self) -> None:
        reads = _composed().ledger_reads

        said = reads.read({"evidence_id": "static claim 900"})
        assert unknown_evidence_message("static claim 900", THE_RUNS_LEDGER) in said
        assert said == LedgerReads(LEDGER).read({"evidence_id": "static claim 900"})

    def test_an_entry_is_read_as_without_claims(self) -> None:
        reads = _composed().ledger_reads

        for args in ({"evidence_id": "ev_0001"}, {"evidence_id": "ev_0009"}):
            assert reads.read(args) == LedgerReads(LEDGER).read(args)

    def test_a_page_of_it_and_the_guardrail_that_sizes_every_answer(self) -> None:
        def _short(text: str, *_: Any) -> str:
            return text[:40]

        reads = LedgerReads(LEDGER, sizer=SimpleNamespace(_apply_output_guardrail=_short))
        reads.claims = {"static claim 1": lambda: "x" * 90}
        assert reads.read({"evidence_id": "static claim 1"}) == "x" * 40
        reads = LedgerReads(LEDGER)
        reads.claims = {"static claim 1": lambda: "ab" * 50}
        page = reads.read({"evidence_id": "static claim 1", "offset": 90, "limit": 10})
        assert page.endswith("ab" * 5) and page.count("ab") == 5

    def test_the_count_knows_it_as_found(self) -> None:
        reads = _composed().ledger_reads
        asks = iter(["static claim 3", "static claim 900", ""])

        async def _send(turns: list[Any]) -> Any:
            wanted = next(asks)
            calls = [{"name": "read_evidence", "args": {"evidence_id": wanted}, "id": "c"}]
            return SimpleNamespace(content="done", tool_calls=calls if wanted else [])

        asyncio.run(reads.answer(_send, [], what="section"))
        assert (reads.tally["reads"], reads.tally["unfound"]) == (2, 1)


class TestTheChecksReadTheWholeMaterial:
    def test_whatever_the_request_shows(self) -> None:
        cut, whole = _composed(), _composed(window_tokens=0)
        sent = {
            str(call[1].content).split("The evidence for the ", 1)[1].split(" section", 1)[0]: str(
                call[1].content
            )
            for call in reversed(cut.llm.calls)  # type: ignore[attr-defined]
        }
        last = f"value_{UNSEEN - 1} at "

        assert any(last not in text for text in sent.values())
        assert cut._shown == whole._shown and cut._claims_shown == whole._claims_shown
        assert cut._compared == whole._compared
        # In both directions: what the request leaves out is known, what nothing states is not.
        known = " ".join(cut._claims_shown["introduction"])
        assert last in known and "value_9999" not in known


class _Out(BaseModel):
    text: str = ""


def _corrected(message: str, **options: Any) -> tuple[str, str]:
    """The first request and the question of a section one check asks about once."""
    composer = _composer(**options)
    asked = [False]

    def _check(_answer: Any) -> list[Violation]:
        found = [] if asked[0] else [Violation("section.example", message)]
        asked[0] = True
        return found

    with patch(
        "malspark.reporting.composer.structured_output_supported_for_llm", return_value=False
    ):
        asyncio.run(
            composer._author(
                "introduction", _report(), _isrs(), _Out, "Write it.", validators=[_check]
            )
        )
    first, second = composer.llm.calls  # type: ignore[attr-defined]
    return str(first[1].content), str(second[-1].content)


class TestACorrectionBringsWhatItNames:
    def test_a_claim_the_request_shows_in_part(self) -> None:
        line = f"[static claim {UNSEEN}]"
        first, question = _corrected(f"Compare the sentence with static claim {UNSEEN}.")

        assert f"value_{UNSEEN - 1} at" not in first
        assert question.startswith(ASKED_ABOUT_HEADING + f'\n- {line} "The sample writes')
        assert question.count("\n- [static claim ") == 1

    def test_nothing_where_the_request_held_everything(self) -> None:
        first, question = _corrected(
            f"Compare the sentence with static claim {CLAIMS}.", window_tokens=0
        )

        assert ASKED_ABOUT_HEADING not in question
        assert f"[static claim {CLAIMS}]" in first

    def test_the_rows_of_an_entry_nearest_to_the_question(self) -> None:
        body = "\n".join(f"  mov eax, part_{n}_{'x' * 12}" for n in range(4_000))
        answers = [
            Answer(f'- "listing" ["0x40{n}000"] (cite as "ev_000{n}")', body) for n in (1, 2)
        ]
        material = Material(claims=[Claim("static claim 1", "- [static claim 1] x", "x", "")])
        material = Material(claims=material.claims, answers=answers)
        shown = select(material, 6_000, frame=_FENCE_CHARS)
        request = _Request([], "", material, shown, 60_000)

        said = request.about(f"ev_0002 does not hold part_3210_{'x' * 12} at 0x402000.", 6_000)
        assert said.startswith(ASKED_ABOUT_HEADING)
        assert "part_3210_" in said and "ev_0001" not in said and " of " in said
        assert len(said) <= ASKED_ABOUT_CHARS
        assert request.about("Nothing here names anything.", 6_000) == ""
        assert request.about("ev_0002 does not hold it.", 59_990) == ""

    def test_a_label_is_not_another_one_s_beginning(self) -> None:
        assert names_label("see static claim 12 and static claim 1.", "static claim 1")
        assert not names_label("see static claim 12.", "static claim 1")
