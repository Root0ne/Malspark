"""The entries of an execution-flow step of several sentences read as those the step cites.

A step's record holds the entries its writer listed for it, and printed after its last
sentence they read as that sentence's alone. Its mark names them once as the ones the step
cites, in the report as a note and in the bundle by id. Nothing looked up whether they show
every act of the step, so the mark does not say that they cover it.
"""

from __future__ import annotations

import pytest

from malspark.reporting.models import (
    FileHashes,
    FlaggedStatement,
    FlowStep,
    MalwareReport,
    SampleIdentity,
    TechnicalAnalysis,
)
from malspark.reporting.renderers.layout import ANALYST
from malspark.reporting.renderers.markdown import MarkdownRenderer, entries_of_the_step

OPENING = "Opens the archive."


def _report(action: str, *refs: str, voice: str = "assessed") -> MalwareReport:
    step = FlowStep.model_validate(
        {"order": 1, "action": action, "voice": voice, "evidence_refs": list(refs)}
    )
    return MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64)),
        verdict="Malware",
        technical_analysis=TechnicalAnalysis(execution_flow=[step]),
    )


def _bundle(report: MalwareReport) -> str:
    (line,) = [x for x in MarkdownRenderer().render(report).splitlines() if x.startswith("1. O")]
    return line


def _analyst(report: MalwareReport) -> str:
    md = MarkdownRenderer(layout=ANALYST).render(report)
    (line,) = [x for x in md.splitlines() if x.startswith("1. O")]
    return line


def test_the_mark_names_the_entries_of_a_step_whose_sentences_cite_nothing() -> None:
    report = _report(f"{OPENING} Reads its index.", "ev_0001", "ev_0002")

    assert _bundle(report) == (
        f"1. {OPENING} Reads its index. (assessed; the step cites: [ev_0001, ev_0002])"
    )
    line = _analyst(report)
    assert line.startswith(f"1. {OPENING} Reads its index. _(assessed; the step cites:")
    assert line.endswith(")_")
    assert line.count("#cite-") == 1
    assert "whole step" not in line + _bundle(report)


def test_a_sentence_that_cites_an_entry_keeps_it() -> None:
    report = _report(f"{OPENING} Reads its index [ev_0002].", "ev_0001", "ev_0002")

    assert _bundle(report).startswith(f"1. {OPENING} Reads its index [ev_0002]. (assessed; ")
    line = _analyst(report)
    assert line.count("#cite-") == 2
    assert line.index("Reads its index[[") < line.index("the step cites")


@pytest.mark.parametrize(
    ("action", "refs"),
    [
        ("Opens the archive.", ["ev_0001"]),
        ("Opens the archive [ev_0001]. Reads its index [ev_0002].", ["ev_0001", "ev_0002"]),
        ("Opens the archive. [ev_0001] Reads its index. [ev_0002]", ["ev_0001", "ev_0002"]),
        ("Opens the archive. Reads its index.", []),
        ("Opens the archive. Reads its index.", [" "]),
    ],
)
def test_a_step_its_words_already_place_gets_no_word(action: str, refs: list[str]) -> None:
    assert entries_of_the_step(action, refs) == []
    assert "the step cites" not in _bundle(_report(action, *refs))
    assert "the step cites" not in _analyst(_report(action, *refs))


def test_an_entry_no_sentence_cites_is_the_step_s() -> None:
    action = "Opens the archive [ev_0001]. Reads its index [ev_0002]."

    assert entries_of_the_step(action, ["ev_0001", "ev_0002", "ev_0003"]) == [
        "ev_0001",
        "ev_0002",
        "ev_0003",
    ]


def test_a_step_with_no_sentence_left_names_no_entries() -> None:
    report = _report(f"{OPENING} Reads its index.", "ev_0001")
    report.flagged_statements = [
        FlaggedStatement(sentence=s, code="report.citation_wrong_entry", label="x")
        for s in (OPENING, "Reads its index.")
    ]

    md = MarkdownRenderer(layout=ANALYST).render(report)

    assert "1. - _(assessed)_" in md
    assert "the step cites" not in md
