"""A claim written before a further detonation carries that mark wherever its words stand.

The list of claims marked it, and the ATT&CK table printed the same words as a technique's
procedure without the mark. Every value is made up.
"""

from __future__ import annotations

import pytest

from malspark.reporting.models import (
    CapabilityCell,
    ClaimInForceRow,
    FileHashes,
    MalwareReport,
    SampleIdentity,
)
from malspark.reporting.renderers.analyst import printed_procedures
from malspark.reporting.renderers.layout import ANALYST
from malspark.reporting.renderers.markdown import BEFORE_RULE, MarkdownRenderer

CLAIM = "The sandbox ran the sample with no arguments."
MARK = "(written before detonation 2)"


def _claim(*before: str, number: int = 1, text: str = CLAIM) -> ClaimInForceRow:
    return ClaimInForceRow(
        agent="static", claim_number=number, claim=text, written_before=list(before)
    )


def _report(*claims: ClaimInForceRow, tid: str = "T1486") -> MalwareReport:
    cell = CapabilityCell(
        technique_id=tid,
        technique_name="A technique",
        tactic="TA0040",
        tactic_name="Impact",
        evidence=[CLAIM],
        contributing_layers=["static"],
    )
    return MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64)),
        verdict="Malware",
        capability_matrix=[cell],
        claims_in_force=list(claims),
    )


def _row(md: str, tid: str = "T1486") -> str:
    (line,) = [x for x in md.splitlines() if tid in x and CLAIM in x]
    return line


@pytest.mark.parametrize("layout", [None, ANALYST])
def test_the_table_marks_it(layout: str | None) -> None:
    renderer = MarkdownRenderer(layout=layout) if layout else MarkdownRenderer()

    assert f"{CLAIM} {MARK}" in _row(renderer.render(_report(_claim("d2"))))


@pytest.mark.parametrize("layout", [None, ANALYST])
def test_the_section_says_once_what_the_mark_means(layout: str | None) -> None:
    renderer = MarkdownRenderer(layout=layout) if layout else MarkdownRenderer()

    def section(*claims: ClaimInForceRow) -> str:
        md = renderer.render(_report(*claims))
        return next(part for part in md.split("\n## ") if "MITRE ATT&CK mapping" in part[:40])

    assert section(_claim("d2")).count(BEFORE_RULE) == 1
    assert BEFORE_RULE not in section(_claim())


def test_a_behaviour_listed_under_the_table_is_marked() -> None:
    md = MarkdownRenderer().render(_report(_claim("d2"), tid="B0001"))

    assert f"{CLAIM} {MARK} (claimed by static" in _row(md, "B0001")


@pytest.mark.parametrize(
    "claims",
    [
        (),
        (_claim(),),
        (_claim("d2", text="Another claim."),),
        # The same words were written again after it reported.
        (_claim("d2"), _claim(number=2)),
        (_claim(), _claim("d2", number=2)),
    ],
    ids=["none stored", "written after", "another's", "said again", "said again first"],
)
def test_and_no_other_text(claims: tuple[ClaimInForceRow, ...]) -> None:
    for renderer in (MarkdownRenderer(), MarkdownRenderer(layout=ANALYST)):
        assert "written before" not in _row(renderer.render(_report(*claims)))


def test_it_names_every_such_detonation() -> None:
    row = _row(MarkdownRenderer().render(_report(_claim("d2", "d3"))))

    assert f"{CLAIM} (written before detonations 2 and 3)" in row


def test_the_description_handed_out_of_a_technique_carries_it() -> None:
    assert printed_procedures(_report(_claim("d2"))) == {"T1486": f"{CLAIM} {MARK}"}
    assert printed_procedures(_report(_claim())) == {"T1486": CLAIM}
