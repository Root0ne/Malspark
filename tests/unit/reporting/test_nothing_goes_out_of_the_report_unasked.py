"""What the report model wrote leaves the report only where it was asked and had its turn.

A closing sentence went out where a keep of it was refused for its quote and no turn was left,
though no source said otherwise of it. A refused answer is recorded and changes nothing: the
sentence stands, and where a source was shown as speaking against it its section counts it once,
with the others of its kind. One the ledger itself says otherwise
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
    CLAIM_LED,
    DROPPED_CODE,
    FACT,
    HELD_KEPT_CODE,
    QUALIFIED_CODE,
    REWRITTEN_CODE,
    Passage,
    _ledger_denies,
    _refusal,
    _spoken_against,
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


_STANDS_SO = (
    "1 sentence of this section stands as written although a check found something in the record "
    "or the report that may speak against it"
)
# Each calls open what section 5 states: the text between its quotes stands there.
_OPEN = 'What the "46 functions" are for is not established [ev_0004].'
_OPEN_TOO = 'Who reads the "settings record of 512 bytes" is not established [ev_0011].'


def _rendered(*rows: dict[str, Any], flagged: str = "") -> tuple[str, str]:
    """The analyst report and the bundle of a report the round answered with ``rows``."""
    report = _report(f"{GATED} {_OPEN} {_OPEN_TOO}")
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


_NOWHERE = "a quote that stands nowhere at all"


@pytest.mark.parametrize("decision", ["keep", "rewrite"])
def test_a_section_counts_once_the_sentences_a_source_was_shown_against(decision: str) -> None:
    def refused(sentence: str) -> dict[str, Any]:
        if decision == "keep":
            return _keep("limitations", sentence, "command_and_control", _NOWHERE)
        return {**_rewrite("It wrote 77 notes [ev_0999]."), "sentence": sentence}

    analyst, bundle = _rendered(refused(_OPEN))
    assert analyst.count(_STANDS_SO) == 1
    # The bundle prints the sentence whole, with the check that refused the answer and what was
    # shown against the sentence.
    (line,) = [row for row in bundle.splitlines() if "shown against it: what section 5" in row]
    assert "functions" in line and "is not established" in line
    assert "agreement." in line.replace("\\", "")
    analyst, _bundle = _rendered(refused(_OPEN), refused(_OPEN_TOO))
    assert "_2 sentences of this section stand as written although a check found" in analyst
    assert _STANDS_SO not in analyst
    # A sentence another rule leaves out of the section does not stand in it.
    analyst, _bundle = _rendered(refused(_OPEN), refused(_OPEN_TOO), flagged=_OPEN)
    assert analyst.count(_STANDS_SO) == 1


def test_a_refused_answer_for_a_sentence_nothing_speaks_against_is_in_the_bundle_alone() -> None:
    analyst, bundle = _rendered(_keep("limitations", GATED, "command_and_control", _NOWHERE))
    assert "although a check found" not in analyst
    (line,) = [row for row in bundle.splitlines() if _NOWHERE in row]
    assert GATED.partition(" [")[0] in line and "shown against it" not in line


@pytest.mark.parametrize(
    ("name", "shown"),
    [
        ("cell", ""),
        ("bullet", ""),
        ("conclusion", ""),
        ("section 5 absence", ""),
        ("conclusion count", "the ledger's count of failed calls"),
        ("conclusion unread", "listed.1"),
        ("held cell", "ledger.1"),
        ("held body", "ledger.1, entry.1"),
    ],
)
def test_what_was_shown_against_a_sentence_is_named(name: str, shown: str) -> None:
    subject = ends.SUBJECTS[name]
    passages = ends._asked(subject, [])[1]
    (passage,) = [p for p in passages if p.id == subject.pid]
    assert dict(passage.against).get(subject.sentence, "") == shown


def test_a_fact_that_lists_no_call_speaks_against_no_sentence_denying_one() -> None:
    sentence = "No call to `CloseHostMode` is shown [ev_0109]."
    passage = Passage("introduction", "", sentence, CLAIM_LED, write=lambda _text: None)
    passage.held, passage.ledger_named = (sentence,), ((sentence, ("ledger.1",)),)
    fact = Passage("ledger.1", "", "the function index lists no call to it", FACT)
    for shows_none, shown in ((True, ()), (False, ((sentence, "ledger.1"),))):
        fact.shows_none = shows_none
        assert _spoken_against(passage, (), {"ledger.1": fact}, [fact]) == shown


def test_an_answer_that_passes_leaves_no_line() -> None:
    analyst, _bundle = _rendered(
        {"passage": "limitations", "sentence": _OPEN, "decision": "drop", "reason": "Not needed."}
    )
    assert "although a check found" not in analyst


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
            assert "drop" in answer_name, answer_name
        assert not marked or stands, answer_name


@pytest.mark.parametrize("pid", ["conclusion", "limitations"])
@pytest.mark.parametrize(
    ("before", "sentence", "denied"),
    [
        ("", "The helper at 0x5a10 has no listed caller [ev_0107].", False),
        ("", "The routines that call 0x5a10 were not read [ev_0107].", False),
        ("", "The caller of 0x5a10 was not read [ev_0107].", False),
        ("", "The strings that 0x5a10 reads were not read [ev_0107].", False),
        (
            "",
            "The role of 0x5a10 is not established, since its listed code does not show who "
            "calls it [ev_0107].",
            False,
        ),
        (
            "The routine at 0x5a10 opens the pipe [ev_0107].",
            "The routines that call it were not read.",
            False,
        ),
        ("The routine at 0x5a10 opens the pipe [ev_0107].", "Its caller was not read.", False),
        ("", "The routine at 0x5a10 that calls 0x9999 was not read [ev_0107].", True),
        ("", "The routine at 0x5a10 and its caller were not read [ev_0107].", True),
        ("", "The routine at 0x5a10 has no listed code [ev_0107].", True),
        ("The routine at 0x5a10 opens the pipe [ev_0107].", "Its code was not read.", True),
        ("", "Who calls 0x5a10 is not listed [ev_0107].", False),
        # Of the code, beside who calls it.
        ("", "No caller is listed for 0x5a10 and its code was not read [ev_0107].", True),
        ("", "Who calls the gate is open because 0x5a10 was not decompiled [ev_0107].", True),
        (
            "",
            "The routine at 0x5a10 was read only in part and who calls it is not shown [ev_0107].",
            True,
        ),
    ],
)
def test_a_listing_denies_only_a_sentence_about_the_routine_s_own_code(
    pid: str, before: str, sentence: str, denied: bool
) -> None:
    kind = ends.CONCLUSION if pid == "conclusion" else ends.LIMITATIONS
    subject = ends._Subject(kind, pid, sentence, ((pid, f"{before} {sentence}".strip()),))
    for answer_name, given in ends._ANSWERS.items():
        if "drop" in answer_name:
            continue
        report, passages, payload, citable, entries = ends._asked(subject, given(subject))
        (passage,) = [p for p in passages if p.id == pid]
        assert _ledger_denies(passage, sentence) is denied
        # Nor is the listing shown against one about another thing.
        assert ("listed.1" in dict(passage.against).get(sentence, "")) is denied
        _counts, records = apply_rows(payload, passages, citable=citable, entries=entries)
        after = [p.text for p in passages_of(report, entries=ends._ledger()) if p.id == pid]
        answered = {r.code for r in records} & {QUALIFIED_CODE, REWRITTEN_CODE}
        assert answered or (sentence in "".join(after)) is not denied, answer_name


@pytest.mark.parametrize(
    "sentence", ["The reputation lookup failed.", "The sample failed to reach its server."]
)
def test_a_keep_on_a_redone_call_s_fact_takes_no_other_failure_out(sentence: str) -> None:
    subject = ends._Subject(
        ends.LIMITATIONS, "limitations", sentence, (("limitations", f"{ends._FAILED} {sentence}"),)
    )
    answer = ends._ANSWERS["keep, on the failed call's fact"](subject)
    report, passages, payload, citable, entries = ends._asked(subject, answer)
    _counts, records = apply_rows(payload, passages, citable=citable, entries=entries)
    after = next(p for p in passages_of(report, entries=ends._ledger()) if p.id == "limitations")
    assert sentence in after.text
    assert [r for r in records if r.code == HELD_KEPT_CODE and r.stood == sentence]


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
