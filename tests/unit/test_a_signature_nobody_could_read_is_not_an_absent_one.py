"""A signing check that could not read the file says so, and no reader takes it for "unsigned"."""

from __future__ import annotations

from typing import Any

import pytest

from malspark.pipeline import triage_pack
from malspark.pipeline.conditions import StageContext, TriageFacts, evaluate
from malspark.pipeline.nodes import stage_context
from malspark.reporting.ledger_projection import _signing_from_ledger
from malspark.reporting.models import SignatureInfo
from malspark.reporting.renderers.markdown import signed_words
from malspark.schemas.evidence import EvidenceCounter
from tests.unit._ledger_helpers import entry

SCHEMES = ("authenticode", "apk", "macho")
REASON = "the header could not be read"


def _signing(answer: dict[str, Any]) -> SignatureInfo:
    return _signing_from_ledger([entry("signing_info", answer, EvidenceCounter())])


@pytest.mark.parametrize("scheme", SCHEMES)
class TestAnAnswerThatReadNothing:
    def test_the_report_says_not_checked_and_why(self, scheme: str) -> None:
        signing = _signing({"format": "x", scheme: {"present": None, "reason": REASON}})

        assert signing.is_signed is False and signing.evidence_id is None
        assert signed_words(signing) == f"not checked: {REASON}"

    def test_the_pack_line_says_unknown_and_why(self, scheme: str) -> None:
        line = triage_pack._signature({"format": "x", scheme: {"present": None, "reason": REASON}})

        assert line == f"unknown ({REASON})"

    def test_the_pack_s_fact_is_not_known(self, scheme: str) -> None:
        answer = {"format": "x", scheme: {"present": None, "reason": REASON}}

        assert triage_pack._carries_signature(answer) is None


class TestWhatWasReadIsSaidAsBefore:
    def test_a_file_that_carries_none(self) -> None:
        answer = {"format": "pe", "authenticode": {"present": False}}

        assert signed_words(_signing(answer)) == "no"
        assert triage_pack._signature(answer) == "none in the file"
        assert triage_pack._carries_signature(answer) is False

    def test_a_format_with_no_signing_scheme(self) -> None:
        answer = {"format": "elf", "applicable": False}

        assert signed_words(_signing(answer)) == "not checked"
        assert triage_pack._carries_signature(answer) is False

    def test_an_answer_under_all_three_schemes(self) -> None:
        answer = {
            "authenticode": {"present": True},
            "apk": {"present": False},
            "macho": {"present": None, "reason": REASON},
        }

        assert signed_words(_signing(answer)) == "present, not verified"
        assert triage_pack._carries_signature(answer) is True

    def test_a_check_that_did_not_answer_is_not_known(self) -> None:
        assert triage_pack._carries_signature(None) is None


class TestTheReasonIsText:
    def test_it_stays_one_bounded_line(self) -> None:
        reason = "a\nb " + "x" * 5000
        said = signed_words(
            _signing({"format": "pe", "authenticode": {"present": None, "reason": reason}})
        )

        assert said.startswith("not checked: a b x")
        assert "\n" not in said and len(said) < 400


class TestACondition:
    def _ctx(self, present: bool | None) -> StageContext:
        return StageContext(triage=TriageFacts(has_signature=present))

    def test_not_known_is_neither_signed_nor_unsigned(self) -> None:
        ctx = self._ctx(None)

        assert evaluate("triage.has_signature", ctx) is False
        assert evaluate("triage.has_signature == False", ctx) is False
        assert evaluate("triage.has_signature == None", ctx) is True
        assert evaluate("not triage.has_signature", ctx) is False
        assert evaluate("triage.has_signature != True", ctx) is True

    @pytest.mark.parametrize(
        ("expr", "holds"),
        [
            ("not (triage.has_signature or size > 5)", False),
            ("not (triage.has_signature and size > 5)", True),
            ("(not triage.has_signature) or size == 0", True),
            ("not triage.has_signature and size == 0", False),
            ("(not triage.has_signature) == True", False),
            ("triage.has_signature in (True, False)", False),
        ],
    )
    def test_another_operand_decides_where_it_can(self, expr: str, holds: bool) -> None:
        assert evaluate(expr, self._ctx(None)) is holds

    @pytest.mark.parametrize("present", [True, False])
    def test_a_known_answer_reads_as_it_did(self, present: bool) -> None:
        assert evaluate("not triage.has_signature", self._ctx(present)) is not present

    def test_the_fact_survives_the_state(self) -> None:
        facts = TriageFacts(has_signature=None)

        assert TriageFacts.from_dict(facts.to_dict()).has_signature is None
        assert TriageFacts.from_dict({}).has_signature is False

    @pytest.mark.parametrize("state", [{}, {"triage_facts": {}}, {"triage_facts": None}])
    def test_without_the_pack_nothing_checked_the_signing(self, state: dict) -> None:
        ctx = stage_context(state)

        assert ctx.triage.has_signature is None
        assert evaluate("not triage.has_signature", ctx) is False
        assert evaluate("triage.has_signature != True", ctx) is True

    def test_facts_a_stored_run_holds_read_as_they_did(self) -> None:
        assert stage_context({"triage_facts": {"entries": 3}}).triage.has_signature is False
