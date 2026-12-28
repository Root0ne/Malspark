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


def _said_otherwise(sentence: str, rewrite: str, family: str = "Greywren") -> list[Any]:
    debate = _passage("debate.2", "The label rests on one rule [ev_0002].", DEBATE)
    place = _passage("capability_summary.2", sentence)
    row = _row("capability_summary.2", sentence, rewrite, "debate.2")
    return _refused([row], [_judged(family), debate, place])


@pytest.mark.parametrize(
    "rewrite",
    [
        "The sample is not confirmed as Greywren [ev_0001].",
        "There is no attribution to Greywren in the run [ev_0001].",
        "The sample is not Greywren [ev_0001].",
        "Whether the sample is Greywren was not established [ev_0001].",
        "Greywren's label is not settled [ev_0001].",
        "No family was named [ev_0001].",
    ],
)
@pytest.mark.parametrize("family", ["Greywren", "The Greywren"])
def test_a_denial_of_the_family_is_refused_in_each_form(rewrite: str, family: str) -> None:
    (found,) = _said_otherwise("The sample is a build of Greywren [ev_0001].", rewrite, family)
    assert found.code == REWRITE_DENIES_JUDGE_CODE


@pytest.mark.parametrize(
    ("sentence", "rewrite"),
    [
        # The family is affirmed; what is denied is a rule that carries its name.
        (
            "The sample is attributed to the Greywren family on two rules [ev_0001].",
            "The sample is attributed to the Greywren family on one rule [ev_0001]; the rule "
            "family_greywren_win is not among the matches read [ev_0002].",
        ),
        # What the family does or holds is no attribution.
        (
            "Greywren writes its note to every folder [ev_0001].",
            "Greywren was not seen to write its note in the run [ev_0002].",
        ),
        (
            "The shadow copies are deleted by Greywren [ev_0001].",
            "No deletion of the shadow copies by Greywren was recorded [ev_0002].",
        ),
        (
            "Greywren enters over an open port [ev_0001].",
            "How Greywren enters was not established [ev_0002].",
        ),
        (
            "Greywren's key is built from the time [ev_0001].",
            "Greywren's key was not identified in the code read [ev_0002].",
        ),
    ],
)
def test_a_denial_of_something_else_is_no_denial_of_the_family(sentence: str, rewrite: str) -> None:
    assert not _said_otherwise(sentence, rewrite)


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
