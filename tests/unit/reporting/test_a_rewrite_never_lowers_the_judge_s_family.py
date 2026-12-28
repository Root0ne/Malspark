"""A sentence giving the judge's family is not turned into a denial of it on a debate round.

The judge decided after the debate, so an earlier round states nothing otherwise. Refused
twice, the sentence stands as written, in a closing section as in the body; a keep of it is
the end the refusal names, and needs no quote. Every name, value and id here is made up.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.reporting.section_agreement import (
    DEBATE,
    DROPPED_CODE,
    FACT,
    JUDGE,
    REWRITE_DENIES_JUDGE_CODE,
    REWRITTEN_CODE,
    Passage,
    Refuted,
    agreement_violations,
    apply_rows,
)
from tests.unit.reporting.test_a_rewrite_that_changes_a_denial_is_shown_the_cited_rows import (
    _entries,
    _passage,
    _row,
)

IDS = ["ev_0001", "ev_0002"]


def _refused(rows: list[dict[str, Any]], passages: list[Passage]) -> list[Any]:
    found = agreement_violations({"sentences": rows}, passages, IDS, None, _entries())
    return [v for v in found if v.code == REWRITE_DENIES_JUDGE_CODE]


FAMILY = "We assess the family label Greywren at moderate confidence [ev_0001]."
FAMILY_LOWERED = "The Greywren family label is not established [ev_0001] [ev_0002]."


def _judged(family: str = "Greywren") -> Passage:
    return _passage("judge.family", family or "no family named", JUDGE, family=family)


def test_the_judge_s_family_is_not_lowered_on_a_debate_round() -> None:
    debate = _passage("debate.2", "The label rests on one rule [ev_0002].", DEBATE)
    ending = _passage("conclusion", FAMILY, closing=True)
    row = _row("conclusion", FAMILY, FAMILY_LOWERED, "debate.2")
    (found,) = _refused([row], [_judged(), debate, ending])
    assert found.code == REWRITE_DENIES_JUDGE_CODE
    assert "Greywren" in found.message and "debate.2 is an earlier step" in found.message
    # No family decided, a fact beside the round, or a sentence denying it already: not read.
    assert not _refused([row], [_judged(""), debate, ending])
    fact = _passage("ledger.1", "one rule names it", FACT, cites=frozenset({"ev_0002"}))
    beside = {**row, "sources": ["debate.2", "ledger.1"]}
    assert not _refused([beside], [_judged(), debate, fact, ending])
    denied = _passage("conclusion", FAMILY_LOWERED, closing=True)
    again = _row("conclusion", FAMILY_LOWERED, "No family is established [ev_0002].", "debate.2")
    assert not _refused([again], [_judged(), debate, denied])


@pytest.mark.parametrize("closing", [False, True])
@pytest.mark.parametrize("whole", ["", "a table cell, every sentence of which is answered"])
def test_a_sentence_so_refused_stands_as_written_in_every_passage(
    closing: bool, whole: str
) -> None:
    debate = _passage("debate.2", "The label rests on one rule [ev_0002].", DEBATE)
    place = _passage("conclusion", FAMILY, closing=closing, whole=whole)
    shown, record = [_judged(), debate, place], Refuted.of(_entries())
    row = _row("conclusion", FAMILY, FAMILY_LOWERED, "debate.2")
    keep = {**_row("conclusion", FAMILY, ""), "decision": "keep"}
    for answer, refused in ((row, 1), (keep, 0)):
        counts, records = apply_rows(
            {"sentences": [answer]}, shown, citable=IDS, entries=_entries(), refuted=record
        )
        assert (counts["not_applied"], counts["dropped"], counts["rewritten"]) == (refused, 0, 0)
        assert place.__dict__["written"] in ([], [FAMILY])
        assert not {DROPPED_CODE, REWRITTEN_CODE} & {r.code for r in records}
