"""The three questions about a claim's technique ask only what the claim leaves open.

A rejected id the catalogue revoked is offered its successor; a mention that
stands beside a negation it does not belong to is no absence; a claim in the
plural of its technique's name, or in two words of one line of its card,
describes the technique.

Every sentence here is made up for the test.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.pipeline.validation import (
    ABSENCE_CLAIM_CODE,
    CLAIM_DOES_NOT_DESCRIBE_CODE,
    _another_technique_s_word,
    _closes_a_bracket,
    absence_claim_violation,
    behaviour_pattern,
    described_by_its_words,
    validate_isr,
)
from malspark.schemas.isr_models import AgentISR, ClaimEvidence
from malspark.tools import knowledge
from tests.linear_cost import assert_scales_grown

PE = {"platform": "windows", "file_type": "pe"}


def _claim(text: str, technique: str) -> ClaimEvidence:
    return ClaimEvidence(
        claim=text, evidence_ref="[ev_0004] listing", confidence=0.8, technique_id=technique
    )


def _found(text: str, technique: str) -> dict[str, str]:
    isr = AgentISR(agent_id="static", domain="static", claims=[_claim(text, technique)])
    return {v.code: v.message for v in validate_isr(isr, attck=knowledge, sample=PE)}


class _Catalogue:
    """The catalogue with a ranking of its own, so no test reads the corpus."""

    def __init__(self, *ranked: str) -> None:
        self.ranked = ranked

    def __getattr__(self, name: str) -> Any:
        return getattr(knowledge, name)

    def resolve_technique(self, _text: str, _k: int = 5) -> dict[str, Any]:
        return {"candidates": [{"technique_id": one} for one in self.ranked]}


def _rejected(technique: str, *ranked: str) -> str:
    isr = AgentISR(
        agent_id="static",
        domain="static",
        claims=[_claim("The sample stops the endpoint protection service.", technique)],
    )
    (found,) = [
        v
        for v in validate_isr(isr, attck=_Catalogue(*ranked), sample=PE)
        if v.code == "attck.unknown_id"
    ]
    return found.message


class TestARejectedId:
    @pytest.mark.parametrize("ranked", [(), ("T1489", "T1569.002"), ("T1685", "T1489")])
    def test_a_revoked_one_is_offered_its_successor_alone(self, ranked: tuple[str, ...]) -> None:
        assert _rejected("T1562.001", *ranked).endswith(
            ". Its successor is T1685 Disable or Modify Tools. Use it, or omit the technique id."
        )

    def test_a_ranked_one_of_the_successor_s_family_stands_beside_it(self) -> None:
        assert _rejected("T1562.001", "T1489", "T1685.001").endswith(
            ". Its successor is T1685 Disable or Modify Tools, and the closest to the claim in "
            "its family: T1685.001. Use one of them, or omit the technique id."
        )

    def test_one_the_catalogue_never_had_is_offered_the_closest(self) -> None:
        assert _rejected("T1059.999", "T1489", "T1685").endswith(
            ". The closest real techniques are T1489, T1685. Use one of them, or omit the "
            "technique id."
        )


class TestANegationOfSomethingElse:
    @pytest.mark.parametrize(
        ("text", "technique"),
        [
            ("The run (no arguments) starts PowerShell with an encoded command.", "T1059.001"),
            (
                "The routine (reached in the second mode only, when no copy of the sample is "
                "installed) registers a scheduled task.",
                "T1053.005",
            ),
            ("The task (not signed (see the header)) creates a scheduled task.", "T1053.005"),
            (
                "The sample calls kernel32 directly for its threads; "
                "the listing does not show injection.",
                "T1106",
            ),
        ],
    )
    def test_is_not_asked_about(self, text: str, technique: str) -> None:
        assert absence_claim_violation(_claim(text, technique), technique, knowledge) is None

    @pytest.mark.parametrize(
        ("text", "technique"),
        [
            ("The run shows no PowerShell (the policy blocks it).", "T1059.001"),
            ("The run (as listed) starts no PowerShell.", "T1059.001"),
            # The claim says nothing else of the sample than that.
            ("The sample does not inject into another process.", "T1106"),
            # A sentence before the denial that says nothing of the technique.
            ("The DLL was examined. No injection was found.", "T1106"),
            ("Static review finished; no process injection, no native calls.", "T1106"),
            ("The import table lists VirtualAlloc. No injection was found.", "T1106"),
            ("Review of the file is complete. No encryption was found.", "T1140"),
            ("The sample was run twice; it does not show packing.", "T1622"),
            # The mark of an enumeration closes no bracket.
            ("The sample does not 1) inject into a process.", "T1055"),
            ("The sample does not a) persist or b) survive a reboot.", "T1547"),
            # The other technique's own claim is denied by its own word.
            ("The sample opens a process; the listing does not show injection.", "T1055"),
        ],
    )
    def test_a_denial_of_the_behaviour_is_still_asked_about(
        self, text: str, technique: str
    ) -> None:
        found = absence_claim_violation(_claim(text, technique), technique, knowledge)

        assert found is not None and found.code == ABSENCE_CLAIM_CODE

    def test_an_aside_ends_where_its_bracket_does(self) -> None:
        assert _closes_a_bracket("The run (", " arguments) starts ")
        assert not _closes_a_bracket("The run (", " sign (of any kind) of ")
        assert not _closes_a_bracket("The run (d1) shows ", " sign of a) ")
        assert not _closes_a_bracket("The run shows ", " a) sign of ")

    def test_the_reading_is_linear(self) -> None:
        pattern = behaviour_pattern("T1106", knowledge)

        def build(size: int) -> str:
            return "The calls (none) are direct (( ; " * size

        assert_scales_grown(
            build, 50, lambda text: _another_technique_s_word("T1106", text, pattern)("injection")
        )


class TestAClaimInItsTechniquesWords:
    @pytest.mark.parametrize(
        ("text", "technique"),
        [
            ("The sample enumerates the shares of each host it reaches.", "T1135"),
            ("The desktop wallpaper is changed at the end of the run.", "T1491.001"),
        ],
    )
    def test_describes_it(self, text: str, technique: str) -> None:
        assert CLAIM_DOES_NOT_DESCRIBE_CODE not in _found(text, technique)

    @pytest.mark.parametrize(
        ("text", "technique"),
        [
            ("The sample reads the system language.", "T1135"),
            ("The sample changes a file's time.", "T1491.001"),
            # Two words of a line of ten say nothing of it.
            ("It is hard to tell what the sample does.", "T1027"),
        ],
    )
    def test_another_behaviour_is_still_asked_about(self, text: str, technique: str) -> None:
        assert CLAIM_DOES_NOT_DESCRIBE_CODE in _found(text, technique)

    def test_a_sibling_s_word_of_the_parent_s_line_is_not_a_sub_technique_s(self) -> None:
        # The parent's card says what starts at sign-in; "startup" names the sibling's folder.
        text = "The value is written so that it runs at startup."

        assert described_by_its_words(text, "T1547.001")
        assert not described_by_its_words(text, "T1547.008")
