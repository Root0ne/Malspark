"""What the analysis left open leaves the sections and is listed in the evidence bundle.

"The callers were not read" says how far the analysis went and is no finding on the file. Code
takes it out of the finished prose, a whole sentence or the clause at its end, and keeps it for
the bundle. What the file lacks, what a run did not show and whose a thing is stay. Every text
and id is made up.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.reporting.absence_answers import leaves_unsettled
from malspark.reporting.models import (
    CommandRow,
    ConfigItem,
    DefensiveRecommendation,
    FlaggedStatement,
    FlowStep,
    KeyFinding,
    MalwareReport,
    QuestionAnswer,
    TechnicalSubsection,
    TechniqueProcedure,
)
from malspark.reporting.open_points import LISTED_TITLE, move_open_points
from malspark.reporting.renderers.layout import ANALYST, BUNDLE
from malspark.reporting.renderers.markdown import MarkdownRenderer
from tests.linear_cost import assert_scales_grown
from tests.unit.reporting.test_a_statement_rests_on_what_it_cites_and_is_told_where_to_look_first import (  # noqa: E501
    _report,
)

FOUND = "It opens the store [ev_0001]."


def _moved(body: str, **fields: Any) -> MalwareReport:
    report = _report(body, **fields)
    move_open_points(report)
    return report


def _body(report: MalwareReport) -> str:
    assert report.technical_analysis is not None
    return report.technical_analysis.discovery.body


@pytest.mark.parametrize(
    "said",
    [
        "The dropped bytes were not read.",
        "The purpose of the routine is not established.",
        "Whether the copy was deleted remains open.",
        "FUN_00401000 and FUN_00402000 were not decompiled.",
        "The signature was not verified, so its validity is not established.",
        "The record does not state how the file was obtained.",
        "The targets are not named in the listings.",
        "The callers were not read, so no deletion is shown.",
        "How the file came and where it was first seen is not recorded in the evidence.",
        "Whether the key is used is unknown, because the routine was not read [ev_0002].",
    ],
)
def test_a_sentence_on_what_the_analysis_left_open_goes_whole(said: str) -> None:
    report = _moved(f"{FOUND} {said} The store holds two keys.")
    assert _body(report) == f"{FOUND} The store holds two keys."
    (row,) = report.open_points
    assert row.text == said
    assert "Discovery" in row.where


@pytest.mark.parametrize(
    ("said", "left", "gone"),
    [
        (
            "It writes the file, but the callers were not read.",
            "It writes the file.",
            "but the callers were not read",
        ),
        (
            "It writes the file; the key source is not confirmed.",
            "It writes the file.",
            "the key source is not confirmed",
        ),
        (
            "The routine makes table rows and was not read in full.",
            "The routine makes table rows.",
            "and was not read in full",
        ),
        (
            "The rows are fragments and were not read in full.",
            "The rows are fragments.",
            "and were not read in full",
        ),
        (
            "It calls the helper, whose body was not read, so its role is not established.",
            "It calls the helper.",
            "whose body was not read, so its role is not established",
        ),
        (
            "It writes `a; b is not known` and its name is not established",
            "It writes `a; b is not known`",
            "and its name is not established",
        ),
    ],
)
def test_only_the_clause_at_the_end_goes(said: str, left: str, gone: str) -> None:
    report = _moved(f"{FOUND} {said}")
    assert _body(report) == f"{FOUND} {left}"
    assert [row.text for row in report.open_points] == [gone]


def test_the_finding_keeps_the_citation_at_the_end_unless_it_has_its_own() -> None:
    report = _moved("It writes the file, but the callers were not read [ev_0002].")
    assert _body(report) == "It writes the file [ev_0002]."
    assert report.open_points[0].cites == ["ev_0002"]
    report = _moved("It writes the file [ev_0001], but the callers were not read [ev_0002].")
    assert _body(report) == "It writes the file [ev_0001]."
    assert report.open_points[0].text == "but the callers were not read [ev_0002]."
    assert report.open_points[0].cites == ["ev_0001"]


@pytest.mark.parametrize(
    "said",
    [
        # The file.
        "The file imports no network function.",
        "The routine does not check the result.",
        "The return value is not read.",
        "The server certificate is not verified.",
        "No encoded text was recovered.",
        "No packer is established.",
        # What a run did or did not show.
        "No flow of the sample was seen in either run.",
        "The sandbox recorded no file write.",
        "Encryption was not observed.",
        "The act is not confirmed in the sandbox.",
        "No session was established with the host.",
        # Whose a thing is.
        "They were made by processes outside its tree, so they are not attributed to the sample.",
        "The record does not say which process made the traffic.",
        # What a value is not.
        "The name is only a label and does not establish who wrote it.",
        "The bytes were not read, so this absence does not show that there are none.",
        # A quoted text, and a finding behind the open point.
        'The note says "the key was not verified".',
        "The callers were not read, but the routine writes the file.",
        "It ends in a jump that was not resolved.",
        "If the host is not confirmed, the rule is skipped.",
    ],
)
def test_a_statement_on_the_file_a_run_or_an_owner_stays(said: str) -> None:
    report = _moved(f"{FOUND} {said}")
    assert _body(report) == f"{FOUND} {said}"
    assert not report.open_points


def test_a_reading_is_told_from_a_doing() -> None:
    assert leaves_unsettled("the bytes were not read")
    assert not leaves_unsettled("the bytes are not read")
    assert not leaves_unsettled("the value was not read from the registry")


@pytest.mark.parametrize("after", ["Therefore it is a lead.", "These are leads.", "It is a lead."])
def test_a_sentence_the_next_one_points_back_to_stays(after: str) -> None:
    body = f"{FOUND} The callers were not read. {after}"
    assert _body(_moved(body)) == body


def test_a_text_with_nothing_else_to_say_stays() -> None:
    step = FlowStep(order=1, action="The bytes were not read.", voice="assessed")
    row = TechniqueProcedure(technique_id="T1005", procedure="The callers were not read.")
    report = _moved(
        "The set is not established.", execution_flow=[step], technique_procedures=[row]
    )
    assert _body(report) == "The set is not established."
    assert not report.open_points


def test_a_topic_and_a_list_keep_what_stands_under_them() -> None:
    body = (
        "**Tasks.** The callers were not read.\n\n"
        "Two were seen:\n- The first was not read.\n- The second was not read.\n\n"
        f"{FOUND}"
    )
    assert _body(_moved(body)) == body


def test_a_line_left_empty_goes_with_its_break() -> None:
    body = (
        f"{FOUND}\n\nThe callers were not read.\n\n- It stops.\n- The key was not read.\n- It ends."
    )
    assert _body(_moved(body)) == f"{FOUND}\n\n- It stops.\n- It ends."


def test_what_is_read_and_what_is_not() -> None:
    """Prose of the report model is read; the limitations, advice, an answer, a cell are not."""
    said = f"{FOUND} The callers were not read."
    report = _report(
        said,
        execution_flow=[FlowStep(order=1, action=said, voice="assessed")],
        technique_procedures=[TechniqueProcedure(technique_id="T1005", procedure=said)],
        analyst_conclusion=TechnicalSubsection(title="Conclusion", body=said),
        analyst_limitations=TechnicalSubsection(title="Limitations", body=said),
        configuration=[ConfigItem(key="port", value=said)],
        commands=[CommandRow(id="1", name="run", description=said)],
    )
    report.executive_summary = report.intro_background = said
    report.key_findings = [KeyFinding(text=said)]
    report.question_answers = [QuestionAnswer(question="Who?", outcome="partial", answer=said)]
    report.defensive_recommendations = [
        DefensiveRecommendation(
            category="edr_hunting", action="Watch it.", rationale=said, priority="P1"
        )
    ]
    move_open_points(report)
    ta = report.technical_analysis
    assert ta is not None and ta.analyst_conclusion is not None
    assert ta.analyst_limitations is not None
    for read in (
        report.executive_summary,
        report.intro_background,
        report.key_findings[0].text,
        ta.discovery.body,
        ta.execution_flow[0].action,
        ta.technique_procedures[0].procedure,
        ta.analyst_conclusion.body,
    ):
        assert read == FOUND
    for kept in (
        ta.analyst_limitations.body,
        ta.configuration[0].value,
        ta.commands[0].description,
        report.question_answers[0].answer,
        report.defensive_recommendations[0].rationale,
    ):
        assert kept == said
    assert len(report.open_points) == 7


def test_the_platform_s_fallback_summary_is_not_read() -> None:
    report = _report(FOUND)
    report.executive_summary = f"{FOUND} The callers were not read."
    move_open_points(report, narrative_written=False)
    assert not report.open_points


def test_the_platform_s_fact_keeps_its_sentence() -> None:
    body = f"{FOUND} The callers were not read. The record says: FUN_1 is listed in ev_0002."
    assert _body(_moved(body)) == body


def test_a_mark_follows_what_stays_of_its_sentence() -> None:
    clause = "It writes the file, but the callers were not read."
    whole = "The bytes were not read."
    report = _report(f"{FOUND} {clause} {whole}")
    report.flagged_statements = [
        FlaggedStatement(sentence=clause, code="a.code"),
        FlaggedStatement(sentence=whole, code="a.code"),
        FlaggedStatement(sentence=FOUND, code="a.code"),
    ]
    move_open_points(report)
    assert [row.sentence for row in report.flagged_statements] == ["It writes the file.", FOUND]


def test_the_bundle_lists_each_once_and_the_report_says_nothing_of_it() -> None:
    gone = "The callers were not read [ev_0002]."
    report = _moved(f"{FOUND} {gone} The store holds two keys. {gone}")
    analyst, bundle = (MarkdownRenderer(layout=one).render(report) for one in (ANALYST, BUNDLE))
    assert "The callers were not read" not in analyst
    assert LISTED_TITLE not in analyst
    _, _, listed = bundle.partition(LISTED_TITLE + " · ")
    assert listed.count("The callers were not read") == 1
    assert "Discovery" in listed
    # Read again, and stored before: nothing changes and no field is there.
    before = report.model_dump(mode="json")
    move_open_points(report)
    assert report.model_dump(mode="json") == before
    assert "open_points" not in _report(FOUND).model_dump(mode="json")


@pytest.mark.parametrize(
    "piece",
    [
        "The callers were not read. It stops. ",
        "the routine and ",
        "whether it runs, ",
        "[ev_0001] ",
        "no name ",
        "a, whose ",
        "a\n\n- b was not read.\n",
        "   ",
        "(",
    ],
)
def test_the_pass_stays_linear(piece: str) -> None:
    def _text(size: int) -> str:
        return f"{piece * size}was not read."

    assert_scales_grown(_text, 50, lambda text: move_open_points(_report(text)))
