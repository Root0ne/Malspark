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
        # The word NONE speaks of its own line's ids and is not carried over.
        ("[ev_0001]", "[ev_0001]; NOT IN: none", "[ev_0001]", None),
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
        # The label in another spelling, with no id after it, takes in no id either.
        ("strings; NOT_IN:", "[ev_0002]", "strings; NOT_IN:; also [ev_0002]", None),
        ("strings; NOT  IN:", "[ev_0002]", "strings; NOT  IN:; also [ev_0002]", None),
        ("strings; NOT IN :", "[ev_0002]", "strings; NOT IN :; also [ev_0002]", None),
        ("strings; **NOT IN**:", "[ev_0002]", "strings; **NOT IN**:; also [ev_0002]", None),
        (
            "strings; NOT_IN: the import table",
            "[ev_0002]",
            "strings; NOT_IN: the import table; also [ev_0002]",
            None,
        ),
        # A line that states nothing and negates nothing cites its ids for what is there.
        (
            "[ev_0001]; NOT IN: [ev_0003]",
            "[ev_0003]",
            "[ev_0001]; NOT IN: [ev_0003]; also [ev_0003]",
            set(),
        ),
        # The kept line's own words stay.
        (
            "string 'evil.example' at 0x4010 [ev_0001], [ev_0003]",
            "[ev_0002]; NOT IN: [ev_0003]",
            "string 'evil.example' at 0x4010 [ev_0001], [ev_0003], [ev_0002]",
            None,
        ),
        # So does one that states of its own ids and cites the entry for what is there.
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


@pytest.mark.parametrize(
    ("silent", "stating"),
    [
        ("[ev_0002]; no write was observed in [ev_0003]", "[ev_0002]; NOT IN: NONE"),
        ("no match in [ev_0001]", "[ev_0002]; NOT IN: [ev_0003]"),
        ("[ev_0002]; the write is unobserved in [ev_0003]", "[ev_0002]; NOT IN: NONE"),
        ('"no write was observed" [ev_0003]', "[ev_0002]; NOT IN: NONE"),
        ("`not found` in [ev_0003]", "[ev_0002]; NOT IN: NONE"),
    ],
)
@pytest.mark.parametrize("silent_first", [True, False])
@pytest.mark.parametrize("silent_confidence", [0.9, 0.5])
def test_a_line_that_denies_in_words_is_not_joined_to_one_that_states(
    silent: str, stating: str, silent_first: bool, silent_confidence: float
) -> None:
    text = "The strings are encoded."
    parts = [_isr(_claim(text, silent, confidence=silent_confidence)), _isr(_claim(text, stating))]

    merged = merge_chunk_isrs(parts if silent_first else parts[::-1])

    assert {c.evidence_ref for c in merged.claims} == {silent, stating}


@pytest.mark.parametrize(
    "text", ["The sample does not encode its strings.", "A write of the strings is unobserved."]
)
def test_a_sentence_that_denies_is_not_joined_to_one_that_states(text: str) -> None:
    merged = merge_chunk_isrs(
        [_isr(_claim(text, "[ev_0001]")), _isr(_claim(text, "[ev_0002]; NOT IN: [ev_0001]"))]
    )

    assert [c.evidence_ref for c in merged.claims] == ["[ev_0001]", "[ev_0002]; NOT IN: [ev_0001]"]


def test_a_later_part_joins_the_claim_it_is_one_with() -> None:
    text = "The strings are encoded."
    first = _claim(text, "no match in [ev_0001]", confidence=0.9)
    second = _claim(text, "[ev_0002]; NOT IN: [ev_0003]", confidence=0.8)
    third = _claim(text, "[ev_0004]; NOT IN: [ev_0005]", confidence=0.6)

    merged = merge_chunk_isrs([_isr(first), _isr(second), _isr(third)])

    assert [c.evidence_ref for c in merged.claims] == [
        "no match in [ev_0001]",
        "[ev_0002]; NOT IN: [ev_0003]; also [ev_0004]; NOT IN: [ev_0005]",
    ]


@pytest.mark.parametrize(
    ("denying", "plain"),
    [
        ("no write was observed in [ev_0003]", "[ev_0002]"),
        ("[ev_0002]; no write was observed in [ev_0003]", "[ev_0002]"),
        ("[ev_0002]; the write is unobserved in [ev_0003]", "[ev_0002], [ev_0004]"),
        ("`not found` in [ev_0003]", "string at 0x4010 [ev_0002]"),
        # Cited for what is there by one part and for what is not by the other.
        ("no write was observed in [ev_0003]", "[ev_0003]"),
        ("no match in [ev_0003]", "no match in [ev_0002]"),
    ],
)
@pytest.mark.parametrize("denying_first", [True, False])
@pytest.mark.parametrize("denying_confidence", [0.9, 0.5])
def test_a_line_that_denies_in_words_keeps_its_words_beside_a_silent_one(
    denying: str, plain: str, denying_first: bool, denying_confidence: float
) -> None:
    text = "The strings are encoded."
    parts = [_isr(_claim(text, denying, confidence=denying_confidence)), _isr(_claim(text, plain))]

    merged = merge_chunk_isrs(parts if denying_first else parts[::-1])

    assert {c.evidence_ref for c in merged.claims} == {denying, plain}


def test_two_lines_that_deny_of_the_same_entries_are_one_claim() -> None:
    text = "The strings are encoded."
    first = _claim(text, "no match in [ev_0003]", confidence=0.9)
    second = _claim(text, "nothing was observed in [ev_0003]", confidence=0.6)

    (claim,) = merge_chunk_isrs([_isr(first), _isr(second)]).claims

    assert claim.evidence_ref == first.evidence_ref


def test_a_sentence_that_denies_joins_the_ids_of_two_silent_lines() -> None:
    text = "The sample does not encode its strings."

    parts = [_isr(_claim(text, "[ev_0001]")), _isr(_claim(text, "[ev_0002]"))]

    (claim,) = merge_chunk_isrs(parts).claims

    assert claim.evidence_ref == "[ev_0001], [ev_0002]"


@pytest.mark.parametrize(
    ("quoting", "other", "joined"),
    [
        (
            '[ev_0002] "The file was not found."',
            "[ev_0003]",
            '[ev_0002] "The file was not found.", [ev_0003]',
        ),
        (
            '[ev_0002] "if (x) {", "no match"; string at 0x4010',
            "[ev_0002]; NOT IN: [ev_0003]",
            '[ev_0002] "if (x) {", "no match"; string at 0x4010; NOT IN: [ev_0003]',
        ),
    ],
)
def test_what_an_entry_s_quotation_says_denies_nothing(
    quoting: str, other: str, joined: str
) -> None:
    text = "The strings are encoded."
    merged = merge_chunk_isrs(
        [_isr(_claim(text, quoting, confidence=0.9)), _isr(_claim(text, other, confidence=0.5))]
    )
    assert [c.evidence_ref for c in merged.claims] == [joined]


def test_a_denial_after_an_entry_s_quotation_is_the_analyst_s() -> None:
    text = "The strings are encoded."
    denying = '[ev_0002] "return 0;"; no write was observed in [ev_0003]'
    merged = merge_chunk_isrs([_isr(_claim(text, denying)), _isr(_claim(text, "[ev_0002]"))])
    assert {c.evidence_ref for c in merged.claims} == {denying, "[ev_0002]"}
