"""A claim whose every cited entry is a failed tool call is flagged, never dropped.

"The list_exports answer records what it read from the sample [ev_0068]"
cited a call that answered ``{"tool_error": ...}`` and stood as any claim
did: grounding reads token overlap, and a tool's name is in its own error
text. Such a claim is now flagged (``cites_only_failed_calls``) once the run's
ledger is known, and the flag travels to the judge's summary, the upstream
findings and the ATT&CK table. The claim, its id and its publication are
unchanged. Where a cited entry records a call nobody made (a lookup withheld, a
step without a server), the note says that and never calls it failed.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from types import SimpleNamespace

import pytest

from malspark.pipeline.validation import mark_claims_citing_only_failed_calls
from malspark.schemas.isr_models import (
    CALLS_NOT_MADE_MARKER,
    FAILED_CALLS_MARKER,
    FAILED_OR_NOT_MADE_MARKER,
    AgentISR,
    ClaimEvidence,
    claim_summary_line,
)
from tests.linear_cost import assert_ratio


def _entry(ident: str, ok: bool) -> SimpleNamespace:
    return SimpleNamespace(id=ident, ok=ok)


def _not_made(ident: str) -> SimpleNamespace:
    why = "not run: the server is withheld; no lookup was made"
    return SimpleNamespace(id=ident, ok=False, error=why, output=why)


def _claim(text: str, ref: str, tid: str | None = None) -> ClaimEvidence:
    return ClaimEvidence(claim=text, evidence_ref=ref, confidence=0.6, technique_id=tid)


LEDGER = [_entry("ev_0067", True), _entry("ev_0068", False), _entry("ev_0069", False)]


def _isr(*claims: ClaimEvidence) -> AgentISR:
    return AgentISR(agent_id="reverser", domain="reverser", claims=list(claims))


def test_only_a_claim_whose_every_cited_entry_failed_is_flagged() -> None:
    isr = _isr(
        _claim("The list_exports answer records what it read", "[ev_0068]"),
        _claim("Two failed reads", "ev_0068, ev_0069"),
        _claim("One failed, one answered", "ev_0068 ev_0067"),
        _claim("Cites an entry the ledger does not hold", "ev_0099"),
        _claim("Cites nothing", "the strings"),
    )
    flagged = mark_claims_citing_only_failed_calls({"reverser": isr}, LEDGER)
    assert flagged == ["reverser claim 1", "reverser claim 2"]
    assert [c.cites_only_failed_calls for c in isr.claims] == [True, True, False, False, False]
    # Kept exactly as written.
    assert isr.claims[0].claim == "The list_exports answer records what it read"


def test_a_claim_citing_a_sandbox_item_or_another_reference_is_not_flagged() -> None:
    isr = _isr(
        _claim("Beacons to the host", "ev_0068, net:3"),
        _claim("Spawns a child [proc:84]", "ev_0068"),
        _claim("Reads its strings", "ev_0068; the strings listing"),
        _claim("Two failed reads, bracketed", "[ev_0068], [ev_0069]."),
    )
    flagged = mark_claims_citing_only_failed_calls({"reverser": isr}, LEDGER)
    assert flagged == ["reverser claim 4"]
    assert [c.cites_only_failed_calls for c in isr.claims] == [False, False, False, True]


def test_the_flag_is_said_beside_the_claim_and_absent_from_an_unflagged_dump() -> None:
    claim = _claim("Reads the exports", "ev_0068", "T1106")
    plain = claim_summary_line(1, claim)
    assert FAILED_CALLS_MARKER not in plain
    assert "cites_only_failed_calls" not in json.loads(claim.model_dump_json())
    claim.cites_only_failed_calls = True
    assert claim_summary_line(1, claim) == plain.replace(
        "| Evidence: ev_0068", f"| Evidence: ev_0068 ({FAILED_CALLS_MARKER})"
    )
    assert json.loads(claim.model_dump_json())["cites_only_failed_calls"] is True


def test_the_attack_table_notes_a_technique_resting_only_on_such_claims() -> None:
    from malspark.extractors.capability_matrix import build_capability_matrix

    failed = _claim("Reads the exports", "ev_0068", "T1106")
    failed.cites_only_failed_calls = True
    answered = _claim("Reads the exports again", "ev_0067", "T1106")
    alone, published = build_capability_matrix(
        stix_output=None, isr_reports={"reverser": _isr(failed)}
    )
    both, published_both = build_capability_matrix(
        stix_output=None, isr_reports={"reverser": _isr(failed, answered)}
    )
    note = next(c.note for c in alone if c.technique_id == "T1106")
    assert FAILED_CALLS_MARKER in note
    assert all(FAILED_CALLS_MARKER not in c.note for c in both if c.technique_id == "T1106")
    # Published either way.
    assert [m.technique_id for m in published] == [m.technique_id for m in published_both]
    assert "T1106" in [m.technique_id for m in published]


MARKERS = (FAILED_CALLS_MARKER, CALLS_NOT_MADE_MARKER, FAILED_OR_NOT_MADE_MARKER)
MIXED_LEDGER = [*LEDGER, _not_made("ev_0070"), _not_made("ev_0071")]


@pytest.mark.parametrize(
    ("ref", "marker"),
    [
        ("ev_0068, ev_0069", FAILED_CALLS_MARKER),
        ("ev_0070", CALLS_NOT_MADE_MARKER),
        ("ev_0070, ev_0071", CALLS_NOT_MADE_MARKER),
        ("ev_0068, ev_0070", FAILED_OR_NOT_MADE_MARKER),
    ],
)
def test_the_note_says_whether_the_cited_calls_failed_or_were_not_made(
    ref: str, marker: str
) -> None:
    from malspark.extractors.capability_matrix import build_capability_matrix

    isr = _isr(_claim("Reads the exports", ref, "T1106"))
    # Flagged alike: neither kind of entry holds anything the sample showed.
    assert mark_claims_citing_only_failed_calls({"reverser": isr}, MIXED_LEDGER) == [
        "reverser claim 1"
    ]
    assert isr.claims[0].cites_only_failed_calls is True
    stored = AgentISR.model_validate_json(isr.model_dump_json())
    assert f"| Evidence: {ref} ({marker}) |" in claim_summary_line(1, stored.claims[0])
    cells, _published = build_capability_matrix(stix_output=None, isr_reports={"reverser": stored})
    note = next(c.note for c in cells if c.technique_id == "T1106")
    assert [m for m in MARKERS if m in note.split("; ")] == [marker]


def test_a_call_not_made_beside_an_answered_one_is_not_flagged() -> None:
    isr = _isr(_claim("One not made, one answered", "ev_0070 ev_0067"))
    assert mark_claims_citing_only_failed_calls({"reverser": isr}, MIXED_LEDGER) == []
    assert isr.claims[0].cites_only_failed_calls is False


def test_the_attack_table_names_both_kinds_where_the_claims_differ() -> None:
    from malspark.extractors.capability_matrix import build_capability_matrix

    isr = _isr(
        _claim("Reads the exports", "ev_0068", "T1106"),
        _claim("Reads the exports again", "ev_0070", "T1106"),
    )
    mark_claims_citing_only_failed_calls({"reverser": isr}, MIXED_LEDGER)
    cells, _published = build_capability_matrix(stix_output=None, isr_reports={"reverser": isr})
    note = next(c.note for c in cells if c.technique_id == "T1106")
    assert FAILED_OR_NOT_MADE_MARKER in note


def test_the_upstream_block_says_which_kind_too() -> None:
    from malspark.pipeline.nodes import upstream_findings

    isr = _isr(_claim("Asks for its record", "ev_0070"))
    mark_claims_citing_only_failed_calls({"reverser": isr}, MIXED_LEDGER)
    stage = SimpleNamespace(key="later", depends_on=["first"], inject_upstream="findings")
    first = SimpleNamespace(key="first", agents=["reverser"])
    container = SimpleNamespace(
        active_profile=lambda: SimpleNamespace(stages=[first, stage]),
        config=SimpleNamespace(reporting=SimpleNamespace(upstream_findings_max_chars=100_000)),
    )
    block = upstream_findings(stage, {"isr_reports": {"reverser": isr}}, container)
    assert f"ev_0070, {CALLS_NOT_MADE_MARKER}]" in block


def test_a_claim_stored_without_the_kind_reads_as_before() -> None:
    claim = ClaimEvidence.model_validate(
        {
            "claim": "Reads the exports",
            "evidence_ref": "ev_0070",
            "confidence": 0.6,
            "cites_only_failed_calls": True,
        }
    )
    assert f"({FAILED_CALLS_MARKER})" in claim_summary_line(1, claim)
    assert "cited_calls_not_made" not in json.loads(claim.model_dump_json())


@pytest.mark.parametrize("not_made", ["", "some", "all"])
def test_a_summary_read_back_leaves_the_note_out_of_the_evidence(not_made: str) -> None:
    from scripts.replay import remerge_revisions

    claim = _claim("Reads the exports", "ev_0068, ev_0070").model_copy(
        update={"cites_only_failed_calls": True, "cited_calls_not_made": not_made}
    )
    read, _carried = remerge_revisions._claims_of(f"  {claim_summary_line(1, claim)}\n")
    assert [c.evidence_ref for c in read] == ["ev_0068, ev_0070"]


def test_marking_stays_linear() -> None:
    def marking(size: int) -> Callable[[], list[str]]:
        ledger = [_entry(f"ev_{n:05d}", n % 2 == 0) for n in range(size)]
        isr = _isr(*(_claim("c", f"ev_{n:05d}") for n in range(size)))
        return lambda: mark_claims_citing_only_failed_calls({"a": isr}, ledger)

    assert_ratio(marking(3_000), marking(30_000), 30, what="30,000 claims")
