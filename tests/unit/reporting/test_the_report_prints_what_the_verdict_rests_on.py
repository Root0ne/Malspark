"""Where the grounds of a verdict are printed, and that a report without them reads as before."""

from __future__ import annotations

import json
import re
from typing import Any

import pytest

from malspark.reporting.models import (
    HARM,
    HARMLESS,
    FileHashes,
    MalwareReport,
    SampleIdentity,
    VerdictGround,
    VerdictGrounds,
)
from malspark.reporting.renderers import MarkdownRenderer
from malspark.reporting.renderers.bundle import render_products
from malspark.reporting.verdict_grounds import LISTED_TITLE, MEANING, NOT_YET, TITLE

HARMS = VerdictGround(
    sentence='It drops "vault_note.txt".',
    evidence_ids=["ev_0001"],
    points_to=HARM,
    shows='"dropped": "vault_note.txt"',
)
SIGNED = VerdictGround(
    sentence='Its signer is "Example Tools Ltd".', evidence_ids=["ev_0002"], points_to=HARMLESS
)
LACKS = VerdictGround(
    sentence='It imports no "OpenThing" and is not signed.',
    evidence_ids=["ev_0003"],
    points_to=HARMLESS,
    absent=["OpenThing"],
)
LEFT = VerdictGround(
    sentence='It drops "other_note.txt".',
    evidence_ids=["ev_0001"],
    points_to=HARM,
    reason='ev_0001 does not show "other_note.txt"',
)

LEFT_HARMLESS = LEFT.model_copy(update={"points_to": HARMLESS})


def _report(verdict: str = "Malware", summary: Any = None, **grounds: Any) -> MalwareReport:
    held = VerdictGrounds(verdict=verdict, **grounds) if grounds else None
    return MalwareReport(
        verdict=verdict,  # type: ignore[arg-type]
        identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64)),
        verdict_grounds=held,
        run_summary={"verdict_grounds": summary} if summary else {},
    )


def _section_1(text: str) -> str:
    return text.split("## 1.")[1].split("\n## 2.")[0]


class TestTheAnalystReport:
    @pytest.mark.parametrize("verdict", ["Malware", "Benign"])
    def test_section_1_prints_each_with_its_word_and_note(self, verdict: str) -> None:
        report = _report(verdict, standing=[HARMS, SIGNED], left_out=[LEFT], borne_out=True)
        section = _section_1(render_products(report).report_markdown)
        assert section.count(f"### {TITLE}") == 1
        lines = [line for line in section.splitlines() if "vault_note" in line or "Tools" in line]
        assert lines[0].startswith("- **Points to harm:** It drops")
        assert lines[1].startswith("- **Points to a harmless program:** Its signer")
        assert all("#cite-" in line for line in lines)
        # The words of the entry on the line of the sentence and its note, a denial's none.
        assert "The entry reads: `" in lines[0] and "dropped" in lines[0]
        assert "The entry reads" not in lines[1]
        assert section.count(MEANING) == 1
        assert "in it:" not in section
        # What does not hold is in the bundle alone, with no mark here.
        assert "other_note" not in section

    @pytest.mark.parametrize(
        ("grounds", "said"),
        [
            (
                {"standing": [HARMS]},
                "The judge named no finding that points to a harmless program.",
            ),
            (
                {"standing": [HARMS], "left_out": [LEFT_HARMLESS]},
                "No finding the judge named as pointing to a harmless program passed the "
                "platform's check; the evidence bundle lists them with the reasons.",
            ),
            (
                {"standing": [HARMS], "not_read": 4},
                "None of the judge's findings that were read points to a harmless program. Not "
                "read: 4 more.",
            ),
        ],
        ids=["none named", "one named and left out", "some not read"],
    )
    def test_the_sentence_where_none_bears_it_out_is_true(
        self, grounds: dict[str, Any], said: str
    ) -> None:
        report = _report("Benign", borne_out=False, **grounds)
        products = render_products(report)
        for text in (
            _section_1(products.report_markdown),
            products.bundle_markdown.rsplit(LISTED_TITLE, 1)[1],
            MarkdownRenderer().render(report),
        ):
            assert text.count(said) == 1
            assert text.count("The judge named no finding") == said.count(
                "The judge named no finding"
            )

    def test_one_against_the_verdict_that_failed_is_said_beside_one_that_holds(self) -> None:
        report = _report("Benign", standing=[SIGNED], left_out=[LEFT], borne_out=True)
        said = "One finding the judge named against the verdict did not pass"
        for text in (
            _section_1(render_products(report).report_markdown),
            MarkdownRenderer().render(report),
        ):
            assert text.count(said) == 1 and "other_note" not in text
        # Both sentences where none bears it out either.
        section = _section_1(
            render_products(
                _report("Benign", left_out=[LEFT, LEFT.model_copy(update={"sentence": "It is."})])
            ).report_markdown
        )
        assert "points to a harmless program. 2 findings the judge named against" in section

    def test_without_a_ground_nothing_is_said_of_their_meaning(self) -> None:
        report = _report(left_out=[LEFT], borne_out=False)
        section = _section_1(render_products(report).report_markdown)
        assert TITLE in section and MEANING not in section

    def test_the_rest_are_counted_with_a_way_to_them(self) -> None:
        many = [HARMS.model_copy(update={"sentence": f'It reads "f{n}.txt".'}) for n in range(9)]
        section = _section_1(
            render_products(_report(standing=many, borne_out=True)).report_markdown
        )
        assert "_3 more in the evidence bundle (" in section


class TestTheBundleAndTheSingleFile:
    def test_every_page_prints_the_name_that_is_absent(self) -> None:
        both = LACKS.model_copy(update={"shows": '"signed": false'})
        products = render_products(_report("Benign", standing=[LACKS, both], borne_out=True))
        listed = products.bundle_markdown.rsplit(LISTED_TITLE, 1)[1]
        single = MarkdownRenderer().render(
            _report("Benign", standing=[LACKS, both], borne_out=True)
        )
        for text in (_section_1(products.report_markdown), listed, single):
            assert text.count(" Not in it: `") == 1
            assert text.count("; not in it: `") == 1 and text.count(MEANING) == 1

    def test_words_of_the_summary_are_said_to_be(self) -> None:
        summed = HARMS.model_copy(update={"shows": "0 hits of 35 rules", "from_summary": True})
        both = summed.model_copy(update={"absent": ["OpenThing"]})
        report = _report(standing=[HARMS, summed, both], borne_out=True)
        products = render_products(report)
        listed = products.bundle_markdown.rsplit(LISTED_TITLE, 1)[1]
        single = MarkdownRenderer().render(report)
        for text in (_section_1(products.report_markdown), listed, single):
            assert text.count(" The platform's summary of the entry reads: `\"0 hits") == 2
            assert text.count(" The entry reads: `") == 1
            # A summary proves no absence, so the name is said of the entry.
            assert text.count('; not in the entry: `"OpenThing') == 1

    def test_texts_that_stand_apart_are_not_printed_as_one_quotation(self) -> None:
        apart = HARMS.model_copy(update={"shows": '"keep.txt", "deleted"', "shows_each": True})
        summed = apart.model_copy(update={"from_summary": True})
        report = _report(standing=[HARMS, apart, summed], borne_out=True)
        products = render_products(report)
        listed = products.bundle_markdown.rsplit(LISTED_TITLE, 1)[1]
        single = MarkdownRenderer().render(report)
        for text in (_section_1(products.report_markdown), listed, single):
            assert text.count(" The entry holds, each by itself: `") == 1
            assert text.count(" The platform's summary of the entry holds, each by itself: `") == 1
            assert text.count('`"keep.txt"`, `"deleted"`') == 2
            assert text.count(" The entry reads: `") == 1
        assert report.model_dump(mode="json")["verdict_grounds"]["standing"][1]["shows_each"]

    def test_the_bundle_holds_the_whole_list(self) -> None:
        report = _report(standing=[HARMS, SIGNED], left_out=[LEFT], borne_out=True, not_read=2)
        products = render_products(report)
        assert products.bundle_markdown.count(LISTED_TITLE) >= 1
        part = products.bundle_markdown.rsplit(LISTED_TITLE, 1)[1]
        assert "vault_note" in part and "Left out: ev_0001 does not show" in part
        assert "2 more the judge listed were not read." in part
        assert json.loads(products.bundle_json)

    def test_the_words_of_one_left_out_are_not_told_as_the_entry_s(self) -> None:
        words = {"shows": '"dropped": "Other_Note.txt"', "absent": ["OpenThing"]}
        text = render_products(_report(left_out=[LEFT.model_copy(update=words)])).bundle_markdown
        listed = text.rsplit(LISTED_TITLE, 1)[1]
        assert " The judge gave as shown: `" in listed and "Other_Note.txt" in listed
        assert "; the judge gave as absent: `" in listed
        assert "The entry reads" not in listed and "ot in it: `" not in listed

    @pytest.mark.parametrize("why", ["the question timed out", NOT_YET])
    def test_the_bundle_says_why_there_are_none(self, why: str) -> None:
        text = render_products(_report(summary={"answered": False, "why": why}))
        said = "asked what its verdict rests on, and no grounds are listed: "
        assert f"{said}{why}." in text.bundle_markdown
        assert TITLE not in text.report_markdown

    def test_the_single_file_prints_those_that_hold(self) -> None:
        report = _report(standing=[HARMS], left_out=[LEFT], borne_out=True)
        text = MarkdownRenderer().render(report)
        assert f"**{TITLE}:**" in text and "Points to harm: It drops" in text
        assert "[ev_0001]" in text and text.count(MEANING) == 1
        assert "The entry reads: `" in text


def test_a_report_without_them_dumps_and_reads_as_before() -> None:
    report = _report()
    assert "verdict_grounds" not in report.model_dump(mode="json")
    products = render_products(report)
    for text in (products.report_markdown, products.bundle_markdown, products.report_html):
        assert TITLE not in text and LISTED_TITLE not in text
    held = _report(standing=[HARMS], borne_out=True)
    assert MalwareReport.model_validate_json(held.model_dump_json()) == held


def test_a_hostile_sentence_is_text_on_every_page() -> None:
    hostile = 'It holds "<script>x()</script> | **b** [a](http://h.example)".'
    ground = HARMS.model_copy(
        update={"sentence": hostile, "shows": f"`{hostile}` ` # x", "absent": [hostile]}
    )
    products = render_products(
        _report(standing=[ground], left_out=[LEFT.model_copy(update={"sentence": hostile})])
    )
    for page in (products.report_html, products.bundle_html):
        assert "<script>x()" not in page and 'href="http://h.example' not in page


def test_no_writer_of_the_report_and_no_export_reads_them() -> None:
    from malspark.reporting.composer_pro import held_text
    from malspark.reporting.misp import build_misp_event
    from malspark.reporting.statements import statements_of

    without = _report()
    held = without.model_copy(
        update={
            "verdict_grounds": VerdictGrounds(verdict="Malware", standing=[HARMS]),
            "run_summary": {"verdict_grounds": {"answered": True, "standing": 1}},
        }
    )
    assert held_text(held) == held_text(without)
    assert statements_of(held) == statements_of(without)

    def event(report: MalwareReport) -> str:
        return re.sub(r"[0-9a-f-]{36}", "", json.dumps(build_misp_event(report, [], owner="o")))

    assert event(held) == event(without)
