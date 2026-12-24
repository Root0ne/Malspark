"""Two chunks' claims are one only where they carry one technique and one sentence.

Every sentence here is made up for the test.
"""

from __future__ import annotations

import pytest

from malspark.analysis.chunk_merger import merge_chunk_isrs
from malspark.analysis.stated_absence import stated_absences
from malspark.schemas.isr_models import AgentISR, ClaimEvidence


def _isr(*claims: ClaimEvidence) -> AgentISR:
    return AgentISR(agent_id="static", domain="static", claims=list(claims))


def _claim(
    text: str, cites: str, tid: str | None = "T1027", confidence: float = 0.8
) -> ClaimEvidence:
    return ClaimEvidence(claim=text, evidence_ref=cites, confidence=confidence, technique_id=tid)


def test_two_findings_under_one_technique_both_stay() -> None:
    one = _claim("The routine at 0x401000 decodes the strings with RC4.", "[ev_0001]")
    two = _claim("The resource section holds a second packed file.", "[ev_0002]", confidence=0.6)

    merged = merge_chunk_isrs([_isr(one), _isr(two)])

    assert [c.claim for c in merged.claims] == [one.claim, two.claim]


def test_one_sentence_in_two_parts_is_one_claim_citing_what_both_cite() -> None:
    low = _claim("The strings are  encoded.", "[ev_0002] strings", confidence=0.6)
    high = _claim("The strings are encoded.", "[ev_0001] strings", confidence=0.9)

    (claim,) = merge_chunk_isrs([_isr(low), _isr(high)]).claims

    assert claim.confidence == 0.9
    assert claim.evidence_ref == "[ev_0001] strings, [ev_0002]"


def test_an_evidence_line_in_words_keeps_its_words() -> None:
    kept = _claim("The strings are encoded.", "the decoded configuration", confidence=0.9)
    other = _claim("The strings are encoded.", "[ev_0002], [ev_0003], [ev_0002]", confidence=0.6)

    (claim,) = merge_chunk_isrs([_isr(kept), _isr(other)]).claims

    assert claim.evidence_ref == "the decoded configuration, [ev_0002], [ev_0003]"


def test_a_part_that_cites_no_more_leaves_the_evidence_line_as_it_is() -> None:
    kept = _claim("The strings are encoded.", "[EV_0001] strings; ", confidence=0.9)
    other = _claim("The strings are encoded.", "[ev_0001]", confidence=0.6)

    (claim,) = merge_chunk_isrs([_isr(kept), _isr(other)]).claims

    assert claim.evidence_ref == kept.evidence_ref


def test_one_sentence_under_two_techniques_is_two_claims() -> None:
    text = "The strings are encoded."

    merged = merge_chunk_isrs(
        [_isr(_claim(text, "[ev_0001]")), _isr(_claim(text, "[ev_0001]", "T1140"))]
    )

    assert {c.technique_id for c in merged.claims} == {"T1027", "T1140"}


@pytest.mark.parametrize(
    ("kept", "other", "joined", "absent"),
    [
        (
            "[ev_0001]",
            "[ev_0002] NOT IN: [ev_0003]",
            "[ev_0001], [ev_0002]; NOT IN: [ev_0003]",
            {"ev_0003"},
        ),
        ("", "NOT IN: [ev_0003]", "NOT IN: [ev_0003]", {"ev_0003"}),
        ("[ev_0001]", "[ev_0001]; NOT IN: none", "[ev_0001]; NOT IN: NONE", set()),
        # What is added after a label is out from under it, or under one of its own.
        (
            "[ev_0001]; NOT IN: [ev_0003]",
            "[ev_0002]; NOT IN: [ev_0004]",
            "[ev_0001]; NOT IN: [ev_0003]; also [ev_0002]; NOT IN: [ev_0004]",
            {"ev_0003", "ev_0004"},
        ),
        (
            "[ev_0001]; NOT IN: [ev_0003]",
            "[ev_0002]",
            "[ev_0001]; NOT IN: [ev_0003]; also [ev_0002]",
            {"ev_0003"},
        ),
        ("strings; NOT IN:", "[ev_0002]", "strings; NOT IN:; also [ev_0002]", None),
        # A line that states nothing takes back nothing the other states.
        (
            "[ev_0001]; NOT IN: [ev_0003]",
            "[ev_0003]",
            "[ev_0001]; NOT IN: [ev_0003]",
            {"ev_0003"},
        ),
        (
            "[ev_0001], [ev_0003]",
            "[ev_0002]; NOT IN: [ev_0003]",
            "[ev_0002]; NOT IN: [ev_0003]; also [ev_0001]",
            {"ev_0003"},
        ),
        # One that states of its own ids and cites the entry for what is there does.
        (
            "[ev_0001]; NOT IN: [ev_0003]",
            "[ev_0003]; NOT IN: [ev_0004]",
            "[ev_0001]; NOT IN: [ev_0003]; also [ev_0003]; NOT IN: [ev_0004]",
            {"ev_0004"},
        ),
    ],
)
def test_an_entry_cited_for_an_absence_stays_cited_for_it(
    kept: str, other: str, joined: str, absent: set[str] | None
) -> None:
    first = _claim("The strings are encoded.", kept, confidence=0.9)
    second = _claim("The strings are encoded.", other, confidence=0.6)

    (claim,) = merge_chunk_isrs([_isr(first), _isr(second)]).claims

    assert claim.evidence_ref == joined
    assert stated_absences(joined) == absent
