"""A sentence kept as written on its quote is said to be one where its section ends.

Reports stored by earlier versions record under a code of their own
(``LEGACY_KEPT_ON_ITS_QUOTE_CODE``) a closing keep the agreement round's check refused only on
the words of what the sentence denies, its quote standing whole in one sentence of a source
(T-736). A mark behind each
such sentence reads as if it were disputed, so the analyst report prints none: the section ends
in one line saying how many of its sentences stand so, beside the line on those left out. A
value cell of the single-file report the bundle prints, of the console and of the run comparison
carries one short mark (``KEPT_ON_ITS_QUOTE_MARK``). Both are drawn from the round's own record
when the report is rendered: the report document gains nothing, a stored report prints them too,
a record whose sentence the text no longer holds is not counted, and no other end of the round
and nothing a model reads changes (T-881). Every sentence, quote and id is made up.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from malspark.pipeline.events import safe_finding_value
from malspark.pipeline.validation import ValidationTally, Violation
from malspark.reporting import section_agreement
from malspark.reporting.models import (
    C2Channel,
    CapabilityBullet,
    FileHashes,
    MalwareReport,
    SampleIdentity,
    TechnicalAnalysis,
    TechnicalSubsection,
)
from malspark.reporting.renderers.analyst import _stands_as_written
from malspark.reporting.renderers.html import HtmlRenderer
from malspark.reporting.renderers.layout import ANALYST, BUNDLE, FULL
from malspark.reporting.renderers.markdown import MarkdownRenderer
from malspark.reporting.section_agreement import (
    AGREEMENT_PRODUCER,
    DROPPED_CODE,
    KEPT_ON_ITS_QUOTE_MARK,
    LEGACY_KEPT_ON_ITS_QUOTE_CODE,
    agreement_violations,
    apply_rows,
    passages_of,
    prompt_text,
)

MARK = f"**[{KEPT_ON_ITS_QUOTE_MARK}]**"
ONE = _stands_as_written(1)
RELAY = (
    "The sample opens a listener on its own host [ev_0031]. The relay branch that forwards "
    "traffic to a second host was never reached in the sandbox [ev_0032]. It logs each request "
    "to a local file [ev_0033]."
)
QUOTE = "was never reached in the sandbox"
KEPT = (
    "The forwarding of captured traffic to a remote collector was not seen during the "
    "detonation [ev_0032]."
)
LONG = (
    "The forwarding of captured traffic to a remote collector, the second listener the relay "
    "branch would open, the rotation of its session key and the upload of the request log were "
    "not seen during the detonation, which ran the file once without its options [ev_0032]."
)
LEFT = "The listener port is chosen at random on every start of the file [ev_0031]."
BULLET = "Forwarding to a remote collector was not observed while the file ran [ev_0032]."
CELL = "The cipher of the forwarding link was not identified while the file ran"


def _report(limitations: str = LONG) -> MalwareReport:
    return MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="f" * 64), file_type="PE32 executable"),
        verdict="Malware",
        generated_at=datetime(2026, 1, 1, tzinfo=UTC),
        technical_analysis=TechnicalAnalysis(
            command_and_control=TechnicalSubsection(
                title="C2", body=RELAY, evidence_refs=["ev_0031"]
            ),
            capability_summary=[CapabilityBullet(text=BULLET)],
            analyst_conclusion=TechnicalSubsection(title="Conclusion", body=f"{LEFT} {KEPT}"),
            analyst_limitations=TechnicalSubsection(title="Limitations", body=limitations),
        ),
        c2_channels=[C2Channel(name="relay", encryption=CELL)],
    )


def _keep(passage: str, sentence: str) -> dict[str, Any]:
    return {
        "passage": passage,
        "sentence": sentence,
        "decision": "keep",
        "sources": ["command_and_control"],
        "quote": QUOTE,
    }


def stored_message(label: str, source: str, quote: str, sentence: str) -> str:
    """The record an earlier version wrote of a sentence kept on its quote."""
    return (
        f"The agreement question keeps a sentence of {safe_finding_value(label)} as written "
        f"on {safe_finding_value(source)}, quoting {safe_finding_value(quote)!r}, which stands "
        "whole in one sentence there, though the keep was refused only on the words of what the "
        "sentence denies something of (agreement.keep_unquoted): "
        f"{safe_finding_value(sentence)!r} stands as written."
    )


def stored_rows(report: MalwareReport, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The round applied to ``report`` as an earlier version did and stored it: each keep under
    the code of its own it then had, which a stored report still holds."""
    labels = {passage.id: passage.label for passage in passages_of(report)}
    kept = [row for row in rows if row["decision"] == "keep"]
    _counts, found = apply_rows(
        {"sentences": [row for row in rows if row not in kept]}, passages_of(report)
    )
    found += [
        Violation(
            code=LEGACY_KEPT_ON_ITS_QUOTE_CODE,
            message=stored_message(
                labels[row["passage"]], row["sources"][0], row["quote"], row["sentence"]
            ),
            path="sentences.0",
            answered=True,
        )
        for row in kept
    ]
    tally = ValidationTally()
    tally.record_unresolved(AGREEMENT_PRODUCER, found)
    report.run_summary = {"validation": tally.to_dict()}
    return tally.unresolved


def _rounded(report: MalwareReport) -> list[dict[str, Any]]:
    """The round applied to ``report``, its records stored as the run summary keeps them."""
    rows = [
        _keep("conclusion", KEPT),
        _keep("limitations", LONG),
        _keep("capability_summary.1", BULLET),
        _keep("communications.1.encryption", CELL),
        {"passage": "conclusion", "sentence": LEFT, "decision": "drop", "reason": "unsure"},
    ]
    return stored_rows(report, rows)


def _surfaces(report: MalwareReport) -> dict[str, str]:
    return {
        "analyst": MarkdownRenderer(layout=ANALYST).render(report),
        "analyst.html": HtmlRenderer(layout=ANALYST).render(report, embed_figures=False),
        "full": MarkdownRenderer(layout=FULL).render(report),
        "bundle": MarkdownRenderer(layout=BUNDLE).render(report),
    }


def test_a_section_says_once_at_its_end_how_many_kept_sentences_it_prints() -> None:
    report = _report()
    rows = _rounded(report)
    assert [row["code"] for row in rows].count(LEGACY_KEPT_ON_ITS_QUOTE_CODE) == 4
    assert len(LONG) > 200 and LONG not in str(rows)
    shown = _surfaces(report)
    analyst = shown["analyst"]
    # No sentence and no cell of the analyst report carries a mark: each of the four sections
    # printing one ends in one line, a long sentence whose record holds it cut among them.
    assert MARK not in analyst and f"[{KEPT_ON_ITS_QUOTE_MARK}]" not in shown["analyst.html"]
    assert analyst.count(ONE) == 4
    assert ONE == (
        "_1 sentence of this section that denies something stands as the report model wrote it: "
        "the quote given for it names too little of what it denies; the bundle lists it with its "
        "quote._"
    )
    for said in ("was not seen during the detonation", "without its options", CELL):
        section = next(part for part in analyst.split("\n## ") if said in part)
        assert section.count(ONE) == 1 and section.index(said) < section.index(ONE)
    assert (
        shown["analyst.html"].count("<em>1 sentence of this section that denies something stands")
        == 4
    )
    # The single-file report, which the bundle prints, marks the value cell itself.
    for name in ("full", "bundle"):
        assert shown[name].count(MARK) == 1 and f"{CELL} {MARK}" in shown[name]


def test_two_kept_sentences_of_a_section_are_one_line_after_those_left_out() -> None:
    second = "The upload of the request log was not seen during the detonation [ev_0032]."
    report = _report(f"{LONG} {second}")
    rows = [
        _keep("limitations", LONG),
        _keep("limitations", second),
        {"passage": "conclusion", "sentence": LEFT, "decision": "drop", "reason": "unsure"},
        _keep("conclusion", KEPT),
    ]
    stored_rows(report, rows)
    analyst = MarkdownRenderer(layout=ANALYST).render(report)
    assert analyst.count(_stands_as_written(2)) == 1
    assert _stands_as_written(2) == (
        "_2 sentences of this section that deny something stand as the report model wrote them: "
        "the quote given for each names too little of what it denies; the bundle lists each with "
        "its quote._"
    )
    left = "_1 sentence of this section was left out; the bundle prints each with the reason._"
    assert f"{left} {ONE}" in analyst


def test_no_other_end_prints_the_mark() -> None:
    report = _report()
    rows = _rounded(report)
    assert DROPPED_CODE in [row["code"] for row in rows]
    shown = _surfaces(report)
    # The sentence left out is not printed in the analyst report, and nothing marks its place.
    assert LEFT[:40] not in shown["analyst"]
    assert shown["analyst"].count(ONE) == 4
    unmarked = _report()
    unmarked.run_summary = {
        "validation": {
            "unresolved": [r for r in rows if r["code"] != LEGACY_KEPT_ON_ITS_QUOTE_CODE]
        }
    }
    for text in _surfaces(unmarked).values():
        assert KEPT_ON_ITS_QUOTE_MARK not in text and "as the report model wrote" not in text


def test_a_record_naming_a_sentence_the_text_no_longer_holds_prints_nothing() -> None:
    report = _report()
    _rounded(report)
    ta = report.technical_analysis
    assert ta is not None and ta.analyst_conclusion is not None
    ta.analyst_conclusion.body = KEPT.replace("remote collector", "remote host")
    ta.capability_summary[0].text = "Forwarding was not observed [ev_0032]."
    report.c2_channels[0].encryption = "Not identified"
    shown = _surfaces(report)
    assert shown["analyst"].count(ONE) == 1
    assert "without its options" in shown["analyst"]
    assert all(KEPT_ON_ITS_QUOTE_MARK not in shown[name] for name in ("full", "bundle"))
    # A record another writer wrote, or one naming a passage the report does not hold, names none.
    report.run_summary = {
        "validation": {
            "unresolved": [
                {
                    "agent": "agreement",
                    "code": LEGACY_KEPT_ON_ITS_QUOTE_CODE,
                    "message": f"{KEPT} kept.",
                },
                {
                    "agent": "agreement",
                    "code": LEGACY_KEPT_ON_ITS_QUOTE_CODE,
                    "message": (
                        "The agreement question keeps a sentence of 7. Conclusion, line 9 as "
                        "written on command_and_control, quoting 'x', which stands whole in one "
                        "sentence there, though the keep was refused only on the words of what "
                        "the sentence denies something of (agreement.keep_unquoted): "
                        f"{LONG!r} stands as written."
                    ),
                },
            ]
        }
    }
    assert section_agreement.kept_on_its_quote(report) == {}
    for text in _surfaces(report).values():
        assert KEPT_ON_ITS_QUOTE_MARK not in text and "as the report model wrote" not in text


def test_the_report_document_gains_nothing_and_a_stored_report_prints_the_mark() -> None:
    report = _report()
    _rounded(report)
    stored = report.model_dump(mode="json")
    _surfaces(report)
    assert report.model_dump(mode="json") == stored
    assert KEPT_ON_ITS_QUOTE_MARK not in str(stored)
    again = MalwareReport.model_validate(stored)
    assert MarkdownRenderer(layout=ANALYST).render(again).count(ONE) == 4


def test_nothing_a_model_reads_carries_the_mark() -> None:
    report = _report()
    passages = passages_of(report)
    asked = prompt_text(passages)
    told = agreement_violations({"sentences": [_keep("conclusion", KEPT)]}, passages)
    assert KEPT_ON_ITS_QUOTE_MARK not in asked
    assert all(KEPT_ON_ITS_QUOTE_MARK not in v.message for v in told)


def test_the_module_says_what_it_does() -> None:
    said = " ".join(str(section_agreement.__doc__).split())
    assert "one line at the end of the section that prints them" in said
    assert "``KEPT_ON_ITS_QUOTE_MARK``" in said


def test_a_kept_sentence_with_an_escaped_command_is_counted_and_printed_as_recorded() -> None:
    from malspark.reporting.models import DynamicBehavior, ProcessNode

    command = 'cmd.exe /c copy "C:\\Lab\\a.txt" C:\\Lab\\b.txt'
    escaped = command.replace("\\", "\\\\").replace('"', '\\"')
    said = f"The collector named by `{escaped}` was not seen during the detonation [ev_0032]."
    report = _report(said)
    report.dynamic = DynamicBehavior(
        process_tree=[ProcessNode(pid=1, ppid=0, name="cmd.exe", command_line=command)]
    )
    rows = [_keep("limitations", said)]
    stored_rows(report, rows)

    analyst = _surfaces(report)["analyst"]
    section = next(part for part in analyst.split("\n## ") if "The collector named by" in part)
    assert f"`{command}`" in section and escaped not in section
    assert ONE in section


def test_the_line_is_true_of_a_quote_that_names_nothing_the_sentence_denies() -> None:
    """The record says only that the quote named too little of it, never that it says the same."""
    for words in (_stands_as_written(1), _stands_as_written(2), KEPT_ON_ITS_QUOTE_MARK):
        assert "names too little of what" in words
        assert "source" not in words and "section 5" not in words and "not shown" not in words
