"""An analyst's claim reaches the sections its technique is of, whatever words it uses.

A claim that a scanner was told to skip a folder names none of the evasion section's words,
so the section's writer was not shown it and denied the act. The technique the analyst listed
and its tactic now route the claim first; the section's words route the rest as before.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest

from malspark.reporting.composer import CLAIMS_LEFT_OUT, _bundle_text, _fitted
from malspark.reporting.evidence_bundles import TECHNIQUES, bundle_for
from malspark.reporting.models import FileHashes, MalwareReport, SampleIdentity
from malspark.reporting.section_room import claims_fitting, shared_width
from malspark.schemas.isr_models import AgentISR, ClaimEvidence

SKIP = "The sample tells the scanner to skip a folder."


def _isrs(*claims: tuple[str, str | None]) -> dict[str, Any]:
    return {
        "static": AgentISR(
            agent_id="static",
            domain="static",
            confidence_score=0.8,
            claims=[
                ClaimEvidence(
                    claim=text, evidence_ref="[ev_0002]", confidence=0.8, technique_id=technique
                )
                for text, technique in claims
            ],
        )
    }


def _shown(section: str, *claims: tuple[str, str | None]) -> list[dict[str, Any]]:
    report = MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="d" * 64)),
        generated_at=datetime(2026, 1, 1, tzinfo=UTC),
    )
    return bundle_for(section, report, {}, _isrs(*claims))["claims"]


@pytest.mark.parametrize(
    ("technique", "sections"),
    [
        ("T1564.012", {"evasion_antiforensics"}),
        ("T1685", {"evasion_antiforensics"}),
        ("T1547.001", {"persistence_detail"}),
        ("T1053.005", {"persistence_detail"}),
        ("T1057", {"discovery"}),
        ("T1105", {"communications", "command_and_control"}),
        # Of the evasion tactic, and written about in a section of its own.
        ("T1027.002", {"packing_obfuscation"}),
        ("T1486", {"encryption_scheme"}),
        ("T9999", set()),
        (None, set()),
    ],
)
def test_a_claim_no_word_places_goes_where_its_technique_is_of(
    technique: str | None, sections: set[str]
) -> None:
    every = (
        "packing_obfuscation",
        "encryption_scheme",
        "discovery",
        "persistence_detail",
        "evasion_antiforensics",
        "communications",
        "command_and_control",
        "ransom_note",
        "string_resolution",
    )
    assert {s for s in every if _shown(s, (SKIP, technique))} == sections


def test_the_words_route_a_claim_as_before_and_the_order_stands() -> None:
    shown = _shown(
        "evasion_antiforensics",
        ("It hides by a masquerade of a system file.", None),
        ("It opens a window.", None),
        (SKIP, "T1564.012"),
        ("It clears a syslog.", "T1057"),
    )
    assert [c["claim"][:8] for c in shown] == ["It hides", "The samp", "It clear"]


def test_what_routes_a_claim_is_not_printed_to_the_writer() -> None:
    shown = _shown("evasion_antiforensics", (SKIP, "T1564.012"))
    assert shown[0][TECHNIQUES] == ("T1564.012",)
    text = _bundle_text("evasion_antiforensics", {"claims": shown})
    assert SKIP in text and "T1564" not in text and TECHNIQUES not in text


def _room_for(added: int, tools: int, room: int) -> tuple[dict[str, Any], int | None]:
    """The evasion section's bundle with claims a word routes, ``added`` claims its technique
    alone routes, long, and ``tools`` answers, as ``room`` characters show it."""
    own = [("It hides by a masquerade of a system file.", None)] * 5
    long = [(f"{SKIP} {'It goes on. ' * 40}", "T1564.012")] * added
    outputs = [{"tool": "some_list", "output": f"{n} " + "row " * 2000} for n in range(tools)]
    bundle = {"claims": _shown("evasion_antiforensics", *own, *long), "tool_outputs": outputs}
    return _fitted(bundle, None, room)


@pytest.mark.parametrize("window", [32_000, 200_000])
def test_the_added_claims_leave_the_tool_answers_their_room(window: int) -> None:
    room = window * 2
    before, narrow = _room_for(0, 9, room)
    after, width = _room_for(60, 9, room)
    assert narrow is not None and width is not None

    def _tool_text(shown: dict[str, Any], at: int) -> int:
        return sum(min(len(t["output"]), at) for t in shown["tool_outputs"])

    even = room // (len(before["claims"]) + 9)
    assert _tool_text(after, width) >= 0.9 * _tool_text(before, even)
    left_out = after.get(CLAIMS_LEFT_OUT, 0)
    assert len(after["claims"]) + left_out == 65
    # The claims its own words route are all there, and what is left out is said.
    assert [c["claim"] for c in after["claims"][:5]] == [c["claim"] for c in before["claims"]]
    text = _bundle_text("evasion_antiforensics", after, None, width)
    assert (f"- {left_out} more analyst claims are not shown" in text) is bool(left_out)
    assert len(text) - len(_bundle_text("evasion_antiforensics", after, None, -1)) <= room


def test_claims_all_left_out_are_counted_aloud() -> None:
    claims = _shown("evasion_antiforensics", *[(f"{SKIP} {'On. ' * 100}", "T1564.012")] * 30)
    outputs = [{"tool": "some_list", "output": "row " * 5000}] * 10
    shown, width = _fitted({"claims": claims, "tool_outputs": outputs}, None, 8_000)
    assert shown["claims"] == [] and shown[CLAIMS_LEFT_OUT] == 30
    text = _bundle_text("evasion_antiforensics", shown, None, width)
    assert "- 30 more analyst claims are not shown" in text


def test_a_short_text_is_charged_its_own_length() -> None:
    assert shared_width([10, 10, 10, 1000], 130) == 100
    assert shared_width([1000, 1000], 100) == 50
    assert shared_width([10, 20], 100) >= 20
    assert shared_width([], 100) == 0 == shared_width([5], 0)
    # No tool answer to leave room to: every claim is shown.
    assert claims_fitting([10], [500] * 9, [], 100) == 9
    assert claims_fitting([10], [500] * 9, [5000], 1000) == 1
