"""The report has a section for lateral movement and one for impact, printed where they have a text.

Nobody writes them yet: a report without them reads, dumps and prints as it did, and a made-up
one prints both in every form. Every name, address and id is made up.
"""

from __future__ import annotations

import json
import re
from typing import Any

import pytest

from malspark.reporting.claim_coverage import body_text
from malspark.reporting.composer import (
    _PROSE_SECTIONS,
    COMPOSED_SECTIONS,
    OWNED_SECTIONS,
    REPORT_SECTIONS,
)
from malspark.reporting.evidence_bundles import (
    _CODE_SECTIONS,
    _SECTION_KINDS,
    SECTIONS,
    reads_code,
)
from malspark.reporting.models import (
    MalwareReport,
    SubjectSection,
    TechnicalAnalysis,
    TechnicalSubsection,
)
from malspark.reporting.renderers import bundle
from malspark.reporting.renderers.bundle import SUBJECTS_OPEN_TITLE, render_products
from malspark.reporting.renderers.layout import ANALYST, BUNDLE, FULL
from malspark.reporting.renderers.markdown import MarkdownRenderer
from malspark.reporting.section_agreement import SECTION_5, passages_of
from malspark.reporting.statements import statements_of
from tests.unit.reporting._report_shapes import rich_report, stored_old_shape

SPREADS = "It copies itself to each host it lists [ev_0004]."
HARMS = "It stops the backup service [ev_0005]."
OPEN = "Which account the copy runs under."


def _sub(title: str, body: str) -> dict[str, Any]:
    return {"title": title, "body": body, "evidence_refs": re.findall(r"ev_\d+", body)}


def _with(
    report: MalwareReport, *, lateral: str = SPREADS, impact: str = HARMS, left: str = OPEN
) -> MalwareReport:
    held = report.model_dump(mode="json")
    held["technical_analysis"] = {
        **(held.get("technical_analysis") or {}),
        "lateral_movement": _sub("Lateral Movement", lateral),
        "impact": _sub("Impact", impact),
    }
    held["subject_sections"] = [
        {
            "section": "lateral_movement",
            "steps": [{"text": lateral, "where": "another machine", "seen": "code"}],
            "open": [left],
            "shown": ["0x401000", "ev_0004"],
            "left_out": ["0x402000"],
            "not_offered": 3,
        },
        {"section": "impact"},
    ]
    return MalwareReport.model_validate(held)


def _headings(text: str) -> list[str]:
    return [line for line in text.splitlines() if line.startswith("#")]


def test_a_report_without_them_dumps_no_word_of_them() -> None:
    for report in (rich_report(), MalwareReport.model_validate(stored_old_shape())):
        # A section whose text is gone is left out as one never written is.
        ta = report.technical_analysis or TechnicalAnalysis()
        blank = ta.model_copy(update={"impact": TechnicalSubsection(title="Impact", body=" ")})
        for technical in (ta, blank):
            held = json.loads(
                report.model_copy(update={"technical_analysis": technical}).model_dump_json()
            )
            assert "subject_sections" not in held
            assert not {"lateral_movement", "impact"} & set(held["technical_analysis"])


def test_what_is_written_is_stored_and_read_back() -> None:
    report = _with(rich_report())
    again = MalwareReport.model_validate_json(report.model_dump_json())
    assert again == report
    assert again.subject_sections[0].not_offered == 3
    assert again.subject_sections[1] == SubjectSection(section="impact")


@pytest.mark.parametrize("layout", [FULL, BUNDLE])
def test_the_full_report_prints_them_after_the_numbers_of_today(layout: str) -> None:
    report = rich_report()
    before = MarkdownRenderer(layout=layout).render(report)
    after = MarkdownRenderer(layout=layout).render(_with(report, left=" "))
    added = [line for line in _headings(after) if line not in _headings(before)]
    own = ["### 5.10 Lateral movement", "### 5.11 Impact"]
    assert [line.split(" · ")[0] for line in added] == own
    assert [line for line in _headings(after) if line not in added] == _headings(before)
    assert after.index("### 5.9 ") < after.index(own[0]) < after.index("\n## 6. ")


def test_the_analyst_report_prints_each_beside_its_neighbour_and_numbers_by_itself() -> None:
    report = _with(rich_report())
    assert report.technical_analysis is not None
    for name in ("discovery", "payloads"):
        setattr(report.technical_analysis, name, TechnicalSubsection(title=name, body="It reads."))
    text = MarkdownRenderer(layout=ANALYST).render(report)
    part = text.split("\n## 5. ", 1)[1].split("\n## 6. ", 1)[0]
    found = re.findall(r"^### 5\.(\d+) (.+)$", part, re.MULTILINE)
    assert [int(number) for number, _title in found] == list(range(1, len(found) + 1))
    titles = [title for _number, title in found]
    assert titles.index("Lateral movement") == titles.index("Discovery") + 1
    assert titles.index("Impact") == titles.index("Payloads and dropped files") + 1


def test_one_of_them_alone_gives_one_heading() -> None:
    for layout in (ANALYST, BUNDLE, FULL):
        text = MarkdownRenderer(layout=layout).render(_with(rich_report(), lateral="  "))
        titles = " ".join(_headings(text))
        assert "Impact" in titles
        assert "Lateral movement" not in titles


def test_every_product_holds_both_and_the_bundle_alone_what_is_open() -> None:
    products = render_products(_with(rich_report()))
    for text in (products.report_html, products.bundle_html, products.bundle_json):
        assert "It copies itself to each host it lists" in text
        assert "It stops the backup service" in text
    assert 'id="sec-lateral-movement"' in products.bundle_html
    for text in (products.report_markdown, products.report_html):
        assert OPEN not in text
    assert OPEN in products.bundle_html
    _, _, listed = products.bundle_markdown.partition(f"{SUBJECTS_OPEN_TITLE} · ")
    assert f"**Lateral movement:**\n\n- {OPEN}" in listed
    # A section that left nothing open has no list.
    assert "**Impact:**" not in listed


@pytest.mark.parametrize("unnamed", [False, True])
def test_the_open_list_moves_no_other_appendix(unnamed: bool) -> None:
    report = _with(rich_report())
    if unnamed:
        held = report.model_dump(mode="json")
        held["statements_without_entry"] = [
            {"where": "5. Discovery", "statement": "It lists files.", "nature": "finding"}
        ]
        report = MalwareReport.model_validate(held)
    without = report.model_copy(update={"subject_sections": []})
    after, before = (
        _headings(MarkdownRenderer(layout=BUNDLE).render(one)) for one in (report, without)
    )
    assert after[:-1] == before
    letters = [found[1] for line in after if (found := re.match(r"## Appendix (\w)\.", line))]
    assert letters == sorted(set(letters))
    assert SUBJECTS_OPEN_TITLE in after[-1]


def test_every_list_of_the_bundle_has_a_letter_of_its_own(monkeypatch: pytest.MonkeyPatch) -> None:
    held = _with(rich_report()).model_dump(mode="json")
    row = {"where": "5. Discovery", "statement": "It lists files.", "nature": "finding"}
    held["statements_without_entry"] = [row]
    held["open_points"] = [{"where": "5. Discovery", "text": "The rule was not read."}]
    looks = {"asked_at_most": 1, "questions": [], "dropped_not_asked": 1}
    held["run_summary"] = {
        "budget": {"malware": {"open_looks": looks}},
        "verdict_grounds": {"why": "the round was not run"},
    }
    monkeypatch.setattr(
        bundle,
        "moved_section",
        lambda _left, _out, letter, _restore: f"## Appendix {letter}. Moved",
    )
    text = MarkdownRenderer(layout=BUNDLE).render(MalwareReport.model_validate(held))
    assert "".join(re.findall(r"^## Appendix (\w)\.", text, re.MULTILINE)) == "ABCDEFGHIJK"
    assert SUBJECTS_OPEN_TITLE in _headings(text)[-1]


def test_the_composer_s_lists_stay_and_the_report_s_list_holds_both() -> None:
    assert tuple(OWNED_SECTIONS) == ("lateral_movement", "impact")
    assert not set(OWNED_SECTIONS) & {*COMPOSED_SECTIONS, *_PROSE_SECTIONS}
    assert REPORT_SECTIONS == (*COMPOSED_SECTIONS, *OWNED_SECTIONS)
    # Read from the code, and no section a tool's output or a function's code is routed to.
    assert all(map(reads_code, OWNED_SECTIONS))
    assert not set(OWNED_SECTIONS) & {*SECTIONS, *_CODE_SECTIONS, *_SECTION_KINDS}


def test_the_agreement_round_reads_them_as_section_5() -> None:
    report = rich_report()
    before = passages_of(report)
    after = {passage.id: passage for passage in passages_of(_with(report))}
    assert [one.id for one in before] == [name for name in after if name not in OWNED_SECTIONS]
    for name, said in (("lateral_movement", SPREADS), ("impact", HARMS)):
        assert after[name].kind == SECTION_5
        assert after[name].text == said
        assert after[name].write is not None


@pytest.mark.parametrize("section", OWNED_SECTIONS)
def test_a_sentence_left_out_of_one_is_counted_in_section_5(section: str) -> None:
    row = {"code": "agreement.dropped", "message": "left out", "subject": section}
    report = _with(rich_report())
    report.run_summary = {"validation": {"unresolved": [row]}}
    text = MarkdownRenderer(layout=ANALYST).render(report)
    part = text.split("\n## 5. ", 1)[1].split("\n## 6. ", 1)[0]
    assert "_1 sentence of this section was left out; the bundle prints each" in part


def test_their_statements_are_numbered_and_what_is_open_is_none() -> None:
    places = {one.place: one.text for one in statements_of(_with(rich_report()))}
    assert places["lateral_movement"] == SPREADS
    assert places["impact"] == HARMS
    assert OPEN not in places.values()


def test_a_claim_is_discussed_by_their_text_and_not_by_what_is_open() -> None:
    told = body_text(_with(rich_report()))
    assert SPREADS in told
    assert HARMS in told
    assert OPEN not in told
