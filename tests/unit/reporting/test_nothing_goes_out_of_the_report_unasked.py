"""What the report model wrote leaves the report only where it was asked and had its turn.

A closing sentence went out where a keep of it was refused for its quote and no turn was left,
though no source said otherwise of it. A refused answer is recorded and changes nothing: the
sentence stands, and its section says once how many do so. One the ledger itself says otherwise
of never stands, whatever the answer. A sentence citing an entry that does not hold a value of
it stands too: with the one entry that does, or the remark that its own do not. Each text a model
wrote that names no entry is on the bundle's list, the judge's reason for the severity and a line
that opens a list citing nothing among them. Every text and id is made up.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.pipeline.validation import (
    CITATION_WRONG_ENTRY_CODE,
    EntryTexts,
    ValidationTally,
    wrong_entry_citations,
)
from malspark.reporting.evidence_bundles import PRINTED_UNDER_FACT, _payload_facts, is_empty
from malspark.reporting.models import (
    FileHashes,
    FlaggedStatement,
    KeyFinding,
    MalwareReport,
    SampleIdentity,
    SeverityAssessment,
)
from malspark.reporting.renderers.layout import ANALYST, BUNDLE
from malspark.reporting.renderers.markdown import MarkdownRenderer
from malspark.reporting.section_agreement import (
    DROPPED_CODE,
    HELD_KEPT_CODE,
    QUALIFIED_CODE,
    REWRITTEN_CODE,
    _ledger_denies,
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
from tests.unit.reporting import test_every_refusal_offers_only_the_ends_that_pass as ends
from tests.unit.reporting.test_a_citation_names_the_entry_that_holds_it import _entry
from tests.unit.reporting.test_a_kept_closing_sentence_whose_quote_stands_in_the_body_is_not_lost import (  # noqa: E501
    GATED,
    UNEXAMINED,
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


@pytest.mark.parametrize("had_a_turn", [False, True])
def test_a_refused_rewrite_leaves_the_sentence_and_is_recorded(had_a_turn: bool) -> None:
    row = _rewrite("The sandbox run reached the gated branch and wrote 77 notes [ev_0999].")
    body, codes = _applied(row, had_a_turn=had_a_turn)
    assert GATED in body
    assert HELD_KEPT_CODE in codes and DROPPED_CODE not in codes


_STANDS_SO = "stands as it was written, though a check did not accept what the report model"


def _rendered(*rows: dict[str, Any], flagged: str = "") -> tuple[str, str]:
    """The analyst report and the bundle of a report the round answered with ``rows``."""
    report = _report()
    _counts, records = apply_rows({"sentences": list(rows)}, passages_of(report))
    tally = ValidationTally()
    tally.record_unresolved("agreement", records)
    report.run_summary = {"validation": {"unresolved": tally.unresolved}}
    if flagged:
        report.flagged_statements = [
            FlaggedStatement(sentence=flagged, code="report.other", label="a label")
        ]
    return (
        MarkdownRenderer(layout=ANALYST).render(report),
        MarkdownRenderer(layout=BUNDLE).render(report),
    )


def test_a_section_says_once_how_many_of_its_sentences_stand_on_a_refused_answer() -> None:
    nowhere = "a quote that stands nowhere at all"
    kept = _keep("limitations", GATED, "command_and_control", nowhere)
    analyst, bundle = _rendered(kept)
    assert analyst.count(_STANDS_SO) == 1 and "_1 sentence of this section stands" in analyst
    # The bundle prints the sentence whole, with the check that refused the answer.
    (line,) = [row for row in bundle.splitlines() if "on command" in row and nowhere in row]
    assert GATED.partition(" [")[0] in line and "agreement.keep" in line.replace("\\", "")
    again = _keep("limitations", UNEXAMINED, "command_and_control", nowhere)
    analyst, _bundle = _rendered(kept, again)
    assert "_2 sentences of this section stand as they were written" in analyst
    assert _STANDS_SO not in analyst
    # A sentence another rule leaves out of the section does not stand in it.
    analyst, _bundle = _rendered(kept, again, flagged=GATED)
    assert "_1 sentence of this section stands as it was written" in analyst


def test_an_answer_that_passes_leaves_no_line() -> None:
    analyst, _bundle = _rendered(
        {"passage": "limitations", "sentence": GATED, "decision": "drop", "reason": "Not needed."}
    )
    assert "though a check did not accept" not in analyst


@pytest.mark.parametrize("had_a_turn", [False, True])
@pytest.mark.parametrize("name", list(ends.SUBJECTS))
def test_only_a_drop_or_the_ledger_takes_a_sentence_out(name: str, had_a_turn: bool) -> None:
    subject = ends.SUBJECTS[name]
    for answer_name, given in ends._ANSWERS.items():
        answer = given(subject)
        report, passages, payload, citable, entries = ends._asked(subject, answer)
        found = [
            *agreement_violations(payload, passages, citable, None, entries),
            *rewrites_violations(payload, citable, None, entries, passages),
        ]
        (passage,) = [p for p in passages if p.id == subject.pid]
        denied = _ledger_denies(passage, subject.sentence)
        _counts, records = apply_rows(
            payload,
            passages,
            citable=citable,
            entries=entries,
            unasked=frozenset() if had_a_turn else frozenset(map(_refusal, found)),
        )
        after = passages_of(report, entries=ends._ledger())
        stands = any(p.id == subject.pid and subject.sentence in p.text for p in after)
        ended = {r.code for r in records if r.code in (QUALIFIED_CODE, REWRITTEN_CODE)}
        marked = [r for r in records if r.code == HELD_KEPT_CODE and r.stood == subject.sentence]
        if denied:
            assert not stands or ended, answer_name
        elif not stands and not ended:
            # The model's own drop, or a keep resting on a failed call that was redone.
            assert "drop" in answer_name or answer_name == "keep, on the failed call's fact"
        assert not marked or stands, answer_name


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


@pytest.mark.parametrize(
    ("value", "right"),
    [
        # Each stands whole in one other entry alone; a common word by chance.
        ("done", ""),
        ("PUT", ""),
        ("Open", ""),
        ("door", ""),
        ("QueryHostModeEx", "ev_0102"),
        ("update.example.org", "ev_0102"),
    ],
)
def test_a_right_entry_is_named_only_for_a_value_of_a_shape_of_its_own(
    value: str, right: str
) -> None:
    holds = {
        "state": "done",
        "method": "PUT",
        "text": "Open the door",
        "api": "QueryHostModeEx",
        "host": "update.example.org",
    }
    entries = EntryTexts.from_ledger(
        [
            _entry("ev_0101", "decompile_function", "void f(void){ g(); return; }"),
            _entry("ev_0102", "sandbox_report", json.dumps(holds)),
        ]
    )
    said = {"b": f"The worker writes `{value}` to its pipe [ev_0101]."}
    found = wrong_entry_citations(said, entries, prose=("b",))
    assert [v.right_entry for v in found if v.code == CITATION_WRONG_ENTRY_CODE] == [right]
