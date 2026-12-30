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
from malspark.pipeline.limit_rulings import Ruling, ruling_note
from malspark.pipeline.validation import EntryTexts, Violation, command_value_violations
from malspark.reporting.claim_coverage import OBJECTION_KIND, UPHELD_KIND
from malspark.reporting.composer import (
    _FENCE_CHARS,
    ASKED_ABOUT_CHARS,
    ASKED_ABOUT_HEADING,
    CLAIMS_BY_OPENING_HEADING,
    HELD_KIND,
    ReportComposer,
    _claims_by_label,
    _material,
    _Request,
    code_compared_values,
    names_label,
)
from malspark.reporting.composer_pro import check_value_violations, shown_claim_texts
from malspark.reporting.evidence_bundles import _claims_text
from malspark.reporting.models import FileHashes, MalwareReport, SampleIdentity
from malspark.reporting.section_selection import Answer, Claim, Material, select
from malspark.schemas.evidence import LedgerEntry
from malspark.schemas.isr_models import AgentISR, ClaimEvidence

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


RULING = ruling_note(3, Ruling(1, True, "The listing shows the wait the claim denies."))


def _noted_isrs(count: int = 60) -> dict[str, AgentISR]:
    """Claims each kind of note stands on, by turns."""
    notes: list[dict[str, Any]] = [
        {"limit_rulings": [RULING]},
        {"carried_since_round": 1, "carried_contested_by": ["L2 (round 2)"]},
        {"added_by_retry_in_round": 2},
        {"written_before": ["d2"]},
    ]
    claims = [
        ClaimEvidence(
            claim=f"The sample writes value_{n} at 0x40{n:04x}. "
            + ("The routine 0xb984 has not been read. " if n % 5 == 0 else "")
            + "It goes on so. " * 20,
            evidence_ref="ev_0001",
            confidence=0.8,
            **notes[n % 4],
        )
        for n in range(1, count + 1)
    ]
    return {"static  one": AgentISR(agent_id="static  one", domain="static", claims=claims)}


def _held() -> EntryTexts:
    code = LedgerEntry(
        id="ev_0002",
        agent="static",
        tool="decompile_function",
        args={"address": "0xb984"},
        output="void FUN_0000b984(void) { build(); }",
        parsed={"address": "0xb984", "code": "void FUN_0000b984(void) { build(); }"},
    )
    return EntryTexts.from_ledger([*LEDGER, code], None)


class TestWhatStandsOnAClaimGoesWithEveryFormOfIt:
    """An objection, a ruling, a carried claim, one a retry added, one older than a detonation
    and one that denies what the ledger holds."""

    SAID = (
        "objection L1 (round 3), which the mediator upheld, names it",
        "objection L2 (round 2) names it; carried forward unwritten since round 1",
        "added by a tool-less retry, round 2",
    )

    def _prompt(self, **options: Any) -> tuple[str, ReportComposer]:
        composer = _composer(**options)
        composer.ledger_reads = LedgerReads(LEDGER, tally={"reads": 0, "by_call": {}})
        with patch(
            "malspark.reporting.composer.structured_output_supported_for_llm", return_value=False
        ):
            asyncio.run(composer.compose(_report(), isr_reports=_noted_isrs(), evidence=_held()))
        calls = composer.llm.calls  # type: ignore[attr-defined]
        sent = [str(call[1].content) for call in calls]
        return next(t for t in sent if "for the introduction section" in t), composer

    def test_by_its_opening(self) -> None:
        prompt, _composer_ = self._prompt(window_tokens=10_000)
        openings = prompt.split(CLAIMS_BY_OPENING_HEADING)[1].split("\n- ")[1:]
        shown = [row for row in openings if row.startswith("[static  one claim ")]

        assert len(shown) > 8
        for row in shown:
            number = int(row.split("]")[0].rpartition(" ")[2])
            if number % 4 < 3:
                assert f"({self.SAID[number % 4]})" in row
            if "0xb984 has not been read" in row:
                assert "a decompile of 0xb984 is in ev_0002" in row

    def test_by_its_label(self) -> None:
        prompt, _composer_ = self._prompt(window_tokens=6_000)
        line = next(r for r in prompt.split("\n") if "more claims of this section are not" in r)

        for kind in (UPHELD_KIND, OBJECTION_KIND, "added by a tool-less retry", HELD_KIND):
            assert f". {kind[0].upper()}{kind[1:]}: " in line
        # Which claims are older than a detonation is said over them all, whole or not.
        assert prompt.count("written before detonation 2 was reported") == 2

    def test_read_by_its_label_it_is_the_line_a_section_shown_it_whole_has(self) -> None:
        whole, composer = self._prompt(window_tokens=0)

        for number in (3, 4, 5, 6):
            lead = f'- [static  one claim {number}] "'
            line = [r for r in whole.split("\n") if r.startswith(lead)][-1]
            read = composer.ledger_reads.read({"evidence_id": f"static  one claim {number}"})
            assert read.split("\n")[0] == line
            older = "static  one claim 3 was written before detonation 2 was reported"
            assert (older in read) == (number == 3)
        assert "UPHELD: The listing shows the wait the claim denies." in composer.ledger_reads.read(
            {"evidence_id": "static one claim 4"}
        )

    def test_brought_by_a_correction(self) -> None:
        bundle = {"claims": _claims_text(_report(), _noted_isrs())}
        material = _material(bundle, _held(), None)
        request = _Request([], "", material, select(material, 4_000), 60_000)

        said = request.about("Compare static  one claim 55 and static  one claim 56.", 6_000)
        assert "static  one claim 55 was written before detonation 2 was reported" in said
        assert "a decompile of 0xb984 is in ev_0002" in said and RULING in said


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

    def test_the_code_a_question_reads_that_the_request_did_not_show(self) -> None:
        cases = "\n".join(f"  case 0x{n:x}: run_{n}(); break;" for n in range(0x10, 0x16))
        code = f"void f(int a) {{\n  switch (a) {{\n{cases}\n  }}\n}}\n" + "  step();\n" * 4_000
        for cited in ({"entry": "ev_0007"}, {"entry": ""}, {}):
            bundle = {
                "tool_outputs": [
                    {"tool": "listing", "symbol": f"0x0040{n}000", "output": code, **cited}
                    if n == 3
                    else {"tool": "listing", "symbol": f"0x0040{n}000", "output": "step();\n" * 999}
                    for n in range(1, 9)
                ]
            }
            rows = [{"id": f"0x{n:x}"} for n in range(0x10, 0x15)]
            (found,) = command_value_violations({"commands": rows}, code_compared_values(bundle))
            material = _material(bundle, None, None)
            request = _Request([], "", material, select(material, 0), 60_000)

            assert 'The code of this section at "listing [0x00403000]' in found.message
            assert "you were shown" not in found.message
            assert ("ev_0007" in found.message) == (cited == {"entry": "ev_0007"})
            said = request.about(found.message, 6_000)
            assert "case 0x15" in said and '["0x00403000"]' in said and "0x00402000" not in said

    def test_a_check_s_question_names_the_claim_it_reads(self) -> None:
        claim = "Routine 0x5000 exits when GetSystemInfo reports fewer than 7 processors."
        bundle = {"claims": [{"label": "static claim 7", "claim": claim, "evidence_ref": ""}]}
        payload = {"body": "Routine 0x5000 runs a host check."}
        (found,) = check_value_violations(payload, shown_claim_texts(bundle))
        material = _material(bundle, None, None)
        request = _Request([], "", material, select(material, 0), 60_000)

        assert "names code of which static claim 7 states a check: " in found.message
        assert f'- [static claim 7] "{claim}' in request.about(found.message, 6_000)
        (plain,) = check_value_violations(payload, [claim])
        assert "names code of which a claim of this section states a check: " in plain.message

    def test_a_label_is_not_another_one_s_beginning(self) -> None:
        assert names_label("see static claim 12 and static claim 1.", "static claim 1")
        assert not names_label("see static claim 12.", "static claim 1")


class TestAClaimReadWholeSaysWhatDeniesIt:
    """A claim in force another one denies something of says so wherever it is read whole."""

    def _isrs(self) -> dict[str, Any]:
        rows = _isrs()
        denial = SimpleNamespace(
            claim=f"The routine never writes value_{UNSEEN - 1}.", evidence_ref="ev_0002"
        )
        carried = ClaimEvidence(
            claim=f"It reads value_{UNSEEN - 2}.",
            evidence_ref="ev_0002",
            confidence=0.9,
            carried_since_round=1,
        )
        noted = AgentISR(agent_id="network", domain="network", claims=[carried])
        return {**rows, "peer": SimpleNamespace(claims=[denial]), "network": noted}

    MARK = (
        " (compare peer claim 1: a clause with a negation there names a value, host or file "
        "name of this claim)"
    )

    def test_by_its_label(self) -> None:
        read = _claims_by_label(_report(), self._isrs(), None, None)

        assert read[f"static claim {UNSEEN}"]().endswith(self.MARK)
        assert "(compare" not in read["peer claim 1"]()
        # What the platform writes beside a claim is no denial of the analyst's.
        assert "neither wrote it again nor withdrew it" in read["network claim 1"]()
        assert "(compare" not in read[f"static claim {UNSEEN - 1}"]()

    def test_in_a_correction(self) -> None:
        isrs = self._isrs()
        with patch(f"{__name__}._isrs", lambda: isrs):
            _first, question = _corrected(f"Compare it with static claim {UNSEEN}.")

        line = next(row for row in question.split("\n") if row.startswith("- [static claim "))
        assert line.endswith(self.MARK)
