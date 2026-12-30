"""An analyst's claim reaches the sections its technique is of, whatever words it uses.

A claim that a scanner was told to skip a folder names none of the evasion section's words,
so the section's writer was not shown it and denied the act. The technique the analyst listed
and its tactic now route the claim first; the section's words route the rest as before.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest

from malspark.reporting.composer import (
    _FENCE_CHARS,
    SelectedFrame,
    _bundle_text,
    _material,
    _selected_text,
)
from malspark.reporting.evidence_bundles import TECHNIQUES, bundle_for
from malspark.reporting.models import FileHashes, MalwareReport, SampleIdentity
from malspark.reporting.section_selection import Material, Selection, select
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


def _room_for(added: int, tools: int, room: int) -> tuple[dict[str, Any], Material, Selection]:
    """The evasion section's bundle with claims a word routes, ``added`` claims its technique
    alone routes, long, and ``tools`` answers, as ``room`` characters show it."""
    own = [("It hides by a masquerade of a system file.", None)] * 5
    long = [(f"{SKIP} {'It goes on. ' * 40}", "T1564.012")] * added
    outputs = [{"tool": "some_list", "output": f"{n} " + "row " * 2000} for n in range(tools)]
    bundle = {"claims": _shown("evasion_antiforensics", *own, *long), "tool_outputs": outputs}
    material = _material(bundle, None, None)
    return bundle, material, select(material, room, frame=_FENCE_CHARS)


@pytest.mark.parametrize("window", [16_000, 32_000, 200_000])
def test_the_added_claims_leave_the_tool_answers_their_room(window: int) -> None:
    room = window * 2
    _bundle, _whole, before = _room_for(0, 9, room)
    bundle, material, after = _room_for(60, 9, room)

    def _tool_text(shown: Selection, at: int) -> int:
        texts = [
            answer.body if given is None else given[0]
            for answer, given in zip(material.answers, shown.answers, strict=True)
        ]
        return sum(min(len(text), at) for text in texts)

    # An even share of the room among the five claims and the nine answers.
    even = room // (5 + 9)
    assert _tool_text(after, 10**6) >= 0.9 * _tool_text(before, even)
    named = len(after.claims) + len(after.openings)
    text = _selected_text(SelectedFrame.of("evasion_antiforensics", bundle), material, after)
    assert (f"- {65 - named} more claim" in text) is bool(65 - named)
    # The claims its own words route stand first where they are shown.
    if len(after.claims) == 65:
        assert after.claims[:5] == [claim.line for claim in material.claims[:5]]
    bare = _selected_text(SelectedFrame.of("evasion_antiforensics", bundle), material, Selection())
    assert len(text) - len(bare) <= room


def test_claims_all_left_out_are_counted_aloud() -> None:
    claims = _shown("evasion_antiforensics", *[(f"{SKIP} {'On. ' * 100}", "T1564.012")] * 30)
    outputs = [{"tool": "some_list", "output": "row " * 5000}] * 10
    bundle = {"claims": claims, "tool_outputs": outputs}
    material = _material(bundle, None, None)
    shown = select(material, 0)
    assert shown.claims == [] and shown.openings == []
    text = _selected_text(SelectedFrame.of("evasion_antiforensics", bundle), material, shown)
    assert "- 30 more claims of this section are not shown" in text
