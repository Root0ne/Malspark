"""An analyst's claim reaches the sections its technique is of, whatever words it uses.

A claim that a scanner was told to skip a folder names none of the evasion section's words,
so the section's writer was not shown it and denied the act. The technique the analyst listed
and its tactic now route the claim first; the section's words route the rest as before.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest

from malspark.reporting.composer import _bundle_text
from malspark.reporting.evidence_bundles import TECHNIQUES, bundle_for
from malspark.reporting.models import FileHashes, MalwareReport, SampleIdentity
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
