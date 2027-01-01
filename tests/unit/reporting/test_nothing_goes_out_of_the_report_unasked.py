"""What the report model wrote leaves the report only where it was asked and had its turn.

A closing sentence went out where a keep of it was refused for its quote and no turn was left,
though no source said otherwise of it. A refusal nobody could answer is recorded and changes
nothing. A sentence citing an entry that does not hold a value of it stands too: with the one
entry that does, or the remark that its own do not. Each text a model wrote that names no entry
is on the bundle's list, the judge's reason for the severity and a line that opens a list citing
nothing among them. Every text and id is made up.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.pipeline.validation import CITATION_WRONG_ENTRY_CODE
from malspark.reporting.evidence_bundles import PRINTED_UNDER_FACT, _payload_facts, is_empty
from malspark.reporting.models import (
    FileHashes,
    FlaggedStatement,
    KeyFinding,
    MalwareReport,
    SampleIdentity,
    SeverityAssessment,
)
from malspark.reporting.renderers.layout import ANALYST
from malspark.reporting.renderers.markdown import MarkdownRenderer
from malspark.reporting.section_agreement import (
    DROPPED_CODE,
    HELD_KEPT_CODE,
    _refusal,
    agreement_violations,
    apply_rows,
    passages_of,
    rewrites_violations,
)
from malspark.reporting.statement_nature import only_names_its_topic
from malspark.reporting.statements import statements_of
from malspark.reporting.unnamed_statements import unnamed_statements
from tests.linear_cost import calls
from tests.unit.reporting.test_a_kept_closing_sentence_whose_quote_stands_in_the_body_is_not_lost import (  # noqa: E501
    GATED,
    _keep,
    _limitations,
    _report,
)
from tests.unit.reporting.test_the_bundle_lists_the_statements_that_name_no_entry import _entries

ELSEWHERE = "The sample reads its command line at start [ev_0003]."


def _rewrite(rewrite: str) -> dict[str, Any]:
    return {
        "passage": "limitations",
        "sentence": GATED,
        "decision": "rewrite",
        "sources": ["command_and_control"],
        "rewrite": rewrite,
    }


def _applied(row: dict[str, Any], *, had_a_turn: bool) -> tuple[str, list[str]]:
    report = _report()
    found = [
        *agreement_violations({"sentences": [row]}, passages_of(report)),
        *rewrites_violations({"sentences": [row]}, (), None, None, passages_of(report)),
    ]
    assert found
    unasked = frozenset() if had_a_turn else frozenset(map(_refusal, found))
    _counts, records = apply_rows({"sentences": [row]}, passages_of(report), unasked=unasked)
    return _limitations(report), [record.code for record in records]


@pytest.mark.parametrize("had_a_turn", [False, True])
def test_a_keep_refused_for_its_quote_leaves_the_sentence_and_is_recorded(had_a_turn: bool) -> None:
    row = _keep("limitations", GATED, "command_and_control", "a quote that stands nowhere at all")
    body, codes = _applied(row, had_a_turn=had_a_turn)
    assert GATED in body
    assert HELD_KEPT_CODE in codes and DROPPED_CODE not in codes


def test_a_rewrite_first_refused_with_no_turn_left_leaves_the_sentence() -> None:
    row = _rewrite("The sandbox run reached the gated branch and wrote 77 notes [ev_0999].")
    body, codes = _applied(row, had_a_turn=False)
    assert GATED in body and DROPPED_CODE not in codes


def test_a_rewrite_refused_again_on_the_source_it_names_leaves_the_sentence_out() -> None:
    row = _rewrite("The sandbox run reached the gated branch and wrote 77 notes [ev_0999].")
    body, codes = _applied(row, had_a_turn=True)
    assert GATED not in body and DROPPED_CODE in codes


def test_an_agreement_question_that_was_not_answered_changes_nothing() -> None:
    report = _report()
    before = _limitations(report)
    _counts, records = apply_rows({"sentences": []}, passages_of(report), asked=False)
    assert _limitations(report) == before
    assert DROPPED_CODE not in [record.code for record in records]


def _bare(**fields: Any) -> MalwareReport:
    return MalwareReport(identity=SampleIdentity(hashes=FileHashes(sha256="e" * 64)), **fields)


def _listed(report: MalwareReport) -> list[str]:
    return [row.statement for row in unnamed_statements(report, _entries())]


def test_the_judge_s_reason_for_the_severity_is_on_the_list() -> None:
    reason = "The program opens a session and waits for a caller."
    report = _bare(severity=SeverityAssessment(business_impact=f"{reason} [ev_0001]"))
    assert _listed(report) == []
    report = _bare(severity=SeverityAssessment(business_impact=reason))
    assert _listed(report) == [reason]


@pytest.mark.parametrize(
    ("items", "listed"),
    [
        ("- `0x401000` walks the shares [ev_0001].\n- `0x402000` walks the drives.", False),
        ("- It walks the shares.\n- It walks the drives.", True),
    ],
)
def test_a_line_that_opens_a_list_is_shown_by_the_list_that_cites(items: str, listed: bool) -> None:
    opens = "Two walkers exist in the program's own code:"
    report = _bare(key_findings=[KeyFinding(text=f"{opens}\n\n{items}")])
    stated = [s.text for s in statements_of(report) if s.states]
    assert (opens in stated) is listed


def test_a_bare_heading_states_nothing_and_a_command_cut_short_is_one_sentence() -> None:
    for heading in ("Items not in the list.", "Embedded payloads in the file."):
        assert only_names_its_topic(heading)
    assert not only_names_its_topic("The items are not in the list.")
    assert not only_names_its_topic("It drops payloads in the file.")
    command = "It runs the command sc create ... binPath= with its own path."
    report = _bare(key_findings=[KeyFinding(text=f"{command} It waits... Then it stops.")])
    assert [s.text for s in statements_of(report)] == [command, "It waits...", "Then it stops."]


def test_a_long_list_is_read_in_linear_time() -> None:
    def cost(n: int) -> int:
        report = _bare(key_findings=[KeyFinding(text="Walkers:\n\n" + "- It is.\n" * n)])
        return calls(lambda: statements_of(report))

    assert cost(800) < 2.5 * cost(400)


WRONG = "The worker opens the store under `HostGate` [ev_0101]."


def _flagged(**fields: Any) -> str:
    report = _report(f"{ELSEWHERE} {WRONG}")
    report.flagged_statements = [
        FlaggedStatement(sentence=WRONG, code=CITATION_WRONG_ENTRY_CODE, label="a label", **fields)
    ]
    return MarkdownRenderer(layout=ANALYST).render(report)


def test_a_sentence_citing_the_wrong_entry_stands_with_the_right_one_or_a_remark() -> None:
    analyst = _flagged(right_entry="ev_0003")
    assert "The worker opens the store under `HostGate`" in analyst
    assert "was not found to hold" not in analyst and "left out" not in analyst
    # A sentence that names the right entry itself stands as it is.
    analyst = _flagged(right_entry="ev_0101")
    assert "`HostGate`" in analyst and "was not found to hold" not in analyst
    analyst = _flagged()
    assert "(an entry it cites was not found to hold a value it names)" in analyst
    assert "left out" not in analyst


def test_the_writer_is_told_that_the_files_are_printed_under_its_text() -> None:
    written = {"operation": "write", "path": "C:\\Temp\\one.txt"}
    facts = _payload_facts(_bare(dynamic={"file_operations": [written]}))
    assert "does not list or name the files" in facts[PRINTED_UNDER_FACT]
    nothing = _payload_facts(_bare())
    assert PRINTED_UNDER_FACT not in nothing and is_empty(nothing)
