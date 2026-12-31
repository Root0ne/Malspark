"""With the statement check off, code lists the statements of the finished report without an entry.

The owner of a report reads what names no evidence as proved unless something says so. The list
stood only where a model was asked, which is off as shipped. Read here off the finished report:
which statements name no entry, neither themselves nor by their record, what each is, findings
first. No sentence changes. Every text and id is made up.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.pipeline.validation import EntryTexts
from malspark.reporting.models import (
    CapabilityCell,
    ConfigItem,
    DefensiveRecommendation,
    MalwareReport,
    RansomNote,
    TechnicalAnalysis,
)
from malspark.reporting.renderers.layout import ANALYST, BUNDLE
from malspark.reporting.renderers.markdown import MarkdownRenderer
from malspark.reporting.unnamed_statements import (
    LISTED_TITLE,
    findings_unnamed_sentence,
    record_unnamed,
    unnamed_statements,
)
from tests.linear_cost import calls
from tests.unit.reporting.test_a_statement_rests_on_what_it_cites_and_is_told_where_to_look_first import (  # noqa: E501
    CALLS,
    _entry,
    _report,
)

FOUND = "It writes a run key."
CITED = "It opens the store [ev_0001]."
ADVISED = "Affected hosts should be isolated."
OF_ITSELF = "The analysis combined static and dynamic work."


def _entries() -> EntryTexts:
    return EntryTexts.from_ledger([_entry(1, CALLS), _entry(2, {"names": ["CloseThing"]})], None)


def _mixed(**fields: Any) -> MalwareReport:
    return _report(f"{OF_ITSELF} {ADVISED} {CITED} {FOUND}", **fields)


def _kept(report: MalwareReport) -> MalwareReport:
    record_unnamed(report, _entries(), narrative_written=True)
    return report


def test_each_statement_without_an_entry_is_listed_with_what_it_is() -> None:
    rows = unnamed_statements(_mixed(), _entries())
    assert [(row.statement, row.nature) for row in rows] == [
        (OF_ITSELF, "report"),
        (ADVISED, "advice"),
        (FOUND, "finding"),
    ]
    assert {tuple(row.paragraph_cites) for row in rows} == {("ev_0001",)}


def test_a_cell_rests_on_its_row_and_an_unknown_id_names_nothing() -> None:
    rows = [
        ConfigItem(key="port", value="4443", evidence_refs=["ev_0002"]),
        ConfigItem(key="host", value="relay.example", evidence_refs=["ev_0999"]),
        ConfigItem(key="mode", value="host"),
    ]
    listed = unnamed_statements(_report(CITED, configuration=rows), _entries())
    assert [(row.subject, row.statement) for row in listed] == [
        ("host", "relay.example"),
        ("mode", "host"),
    ]


def test_a_citation_behind_the_sentence_is_the_sentence_s() -> None:
    assert not unnamed_statements(_report("It writes a run key. [ev_0001]"), _entries())


def test_why_something_is_advised_is_a_finding() -> None:
    report = _report(CITED)
    report.defensive_recommendations = [
        DefensiveRecommendation(
            category="edr_hunting",
            action="Watch the run keys.",
            rationale="The sample writes one at every start.",
            priority="P1",
        )
    ]
    assert [row.nature for row in unnamed_statements(report, _entries())] == ["advice", "finding"]
    # Without the narrative round the recommendations are the platform's.
    assert not unnamed_statements(report, _entries(), narrative_written=False)


def test_the_bundle_lists_them_findings_first_and_section_11_counts_them() -> None:
    analyst, bundle = _printed(_kept(_mixed()))
    _, _, listed = bundle.partition(LISTED_TITLE + " · ")
    places = [listed.index(said) for said in (FOUND, ADVISED, OF_ITSELF)]
    assert places == sorted(places)
    assert "**Findings (1, of them 1 in a paragraph that cites entries):**" in listed
    assert "(its paragraph cites " in listed
    assert "1 finding of this report and its evidence bundle names no evidence entry" in analyst
    assert analyst.count(FOUND) == 1


def _printed(report: MalwareReport) -> tuple[str, str]:
    analyst, bundle = (MarkdownRenderer(layout=one).render(report) for one in (ANALYST, BUNDLE))
    return analyst, bundle


@pytest.mark.parametrize(
    ("body", "said"),
    [
        (
            f"{CITED} {FOUND} It lists drives.\n\nIt stops a service.",
            "3 findings of this report and its evidence bundle name no evidence entry "
            "themselves, 2 of them in a paragraph that cites entries; the bundle lists them",
        ),
        (
            f"{FOUND} It lists drives.",
            "2 findings of this report and its evidence bundle name no evidence entry "
            "themselves; the bundle lists them",
        ),
        (
            f"{CITED} {FOUND}",
            "1 finding of this report and its evidence bundle names no evidence entry itself, "
            "in a paragraph that cites entries; the bundle lists it",
        ),
    ],
)
@pytest.mark.parametrize("verdict", ["Malware", "Benign"])
def test_the_line_says_what_its_numbers_cover(body: str, said: str, verdict: str) -> None:
    report = _kept(_report(body))
    report.verdict = verdict
    analyst, bundle = _printed(report)
    assert f'{said} under "{LISTED_TITLE}".' in " ".join(analyst.split())
    assert "It lists drives." in bundle or "drives" not in body


@pytest.mark.parametrize("entries", [["ev_0001"], []])
def test_a_text_of_an_attack_row_stands_beside_the_row_s_entries(entries: list[str]) -> None:
    report = _report(CITED)
    report.capability_matrix = [
        CapabilityCell(
            tactic="TA0003",
            tactic_name="Persistence",
            technique_id="T1547.001",
            technique_name="Run Keys",
            evidence=["The sample writes a run key."],
            evidence_ids=entries,
        )
    ]
    report.verdict = "Malware"
    listed = [row.where for row in unnamed_statements(report, _entries())]
    assert bool(listed) is not bool(entries)
    assert all("T1547.001" in where for where in listed)


@pytest.mark.parametrize("text", ["Pay us. All files are locked.", None])
def test_the_parts_of_a_note_are_listed_only_where_they_are_printed(text: str | None) -> None:
    report = _report(CITED)
    note = RansomNote(verbatim_content=text, sections=["It asks for money."])
    report.technical_analysis = TechnicalAnalysis(ransom_note=note)
    listed = [row.statement for row in unnamed_statements(report, _entries())]
    assert ("It asks for money." in listed) is (text is None)
    assert ("It asks for money." in MarkdownRenderer(layout=BUNDLE).render(report)) is (
        text is None
    )


def test_none_brings_no_line_and_no_section() -> None:
    report = _kept(_report(CITED))
    assert "statements_without_entry" not in report.model_dump(mode="json")
    assert findings_unnamed_sentence(report) == ""
    analyst, bundle = _printed(report)
    assert "no evidence entry" not in analyst and LISTED_TITLE not in bundle


def test_advice_alone_brings_the_list_and_no_line() -> None:
    report = _kept(_report(f"{ADVISED} {CITED}"))
    analyst, bundle = _printed(report)
    assert "no evidence entry" not in analyst and LISTED_TITLE in bundle


def test_where_the_statement_check_ran_its_own_list_stands_alone() -> None:
    report = _mixed()
    report.run_summary = {"statement_check": {"mode": "question"}}
    assert _kept(report).statements_without_entry == []


def test_no_sentence_of_the_report_changes() -> None:
    report = _mixed()
    before = report.model_dump(mode="json")
    after = _kept(report).model_dump(mode="json")
    assert after.pop("statements_without_entry")
    assert after == before


@pytest.mark.parametrize("sentence", [FOUND, f"{FOUND[:-1]} [ev_0001]."])
def test_the_reading_stays_linear(sentence: str) -> None:
    def _made(times: int) -> int:
        report, entries = _report(" ".join([sentence] * times)), _entries()
        return calls(lambda: unnamed_statements(report, entries))

    assert _made(400) < 2.6 * _made(200)
