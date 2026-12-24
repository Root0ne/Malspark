"""A true sentence stays in the report, and one its analyst took back keeps saying so.

The ledger decides a closing sentence only where the sentence says that a
routine's code was not read. A sentence that says a technique was confirmed
doubts nothing, whatever was weighed before. A statement that says REFUTED or
REJECTED of a claim keeps every sentence and every label. A count of some failed
calls is not held to the count of all of them, and packets no tool read are not
called uncaptured. Every address, name and value here is made up for the test.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.reporting.absence_answers import FailureCounts, count_disagrees, failure_counts
from malspark.reporting.composer_pro import sentences
from malspark.reporting.limitation_inventory import build_inventory, inventory_rows
from malspark.reporting.models import (
    CapabilityCell,
    FileHashes,
    KeyFinding,
    MalwareReport,
    SampleIdentity,
    StaticAnalysis,
    TTPMapping,
)
from malspark.reporting.prose_decisions import statements_against_publication
from malspark.reporting.renderers.layout import ANALYST
from malspark.reporting.renderers.markdown import MarkdownRenderer
from malspark.reporting.section_agreement import (
    DROPPED_CODE,
    UNREAD_STANDING_CODE,
    _unread_addresses,
)
from malspark.schemas.evidence import LedgerEntry
from tests.linear_cost import assert_scales, assert_under
from tests.unit.reporting import (
    test_every_closing_sentence_is_answered_and_no_rewrite_keeps_its_absence as closing,
)

# -- a closing sentence about a routine ---------------------------------------------

BODY = "Its export table lists other names, and what 0x2800 opens is described by its code."
TRUE_CLOSINGS = (
    "The routine at 0x2800 is not listed in the export table.",
    "The routine at 0x2800 was not examined in the sandbox.",
    "The routine at 0x2800 does not close the file it opened.",
    "The routine at 0x2800 was not read in full.",
)
DENIED_READING = (
    "The routine at 0x2800 was not read.",
    "The routine at 0x2800 was not decompiled in this run.",
    # Who did not read it is no place: the ledger lists its code.
    "The routine at 0x2800 was not decompiled by Ghidra.",
    "The routine at 0x2800 was not read by static_r2.",
    "The routine at 0x2800 was not read in any of the listings.",
)


def _kept(sentence: str) -> tuple[MalwareReport, Any]:
    """The report after the model keeps ``sentence`` on its own words, twice."""
    report = closing._report(limitations=f"{sentence} {closing.SCOPE}")
    ta = report.technical_analysis
    assert ta is not None and ta.persistence_detail is not None
    ta.persistence_detail.body += f" {sentence}"
    keep = closing._row(
        "limitations", sentence, "keep", ["persistence_detail"], quote=sentence.rstrip(".")
    )
    scope = closing._row("limitations", closing.SCOPE, "keep", [], reason="no source speaks of it")
    answer = {"sentences": closing._settled(report, [keep, scope])}
    done, _reporter = closing._ask(report, answer, answer)
    return report, done


@pytest.mark.parametrize("sentence", TRUE_CLOSINGS)
def test_a_true_closing_sentence_about_a_routine_is_kept(sentence: str) -> None:
    report, done = _kept(sentence)
    assert sentence in closing._limitations(report)
    codes = [r["code"] for r in done.tally.unresolved]
    assert DROPPED_CODE not in codes


@pytest.mark.parametrize("sentence", DENIED_READING)
def test_one_that_says_a_listed_routine_was_not_read_is_the_ledger_s(sentence: str) -> None:
    report, done = _kept(sentence)
    assert sentence not in closing._limitations(report)
    assert any(UNREAD_STANDING_CODE in str(r) for r in done.tally.unresolved)


@pytest.mark.parametrize(
    "place",
    [
        "in the export table",
        "in the import table",
        "in its delay-import table",
        "in the section headers",
        "in any string list",
        "in the sandbox",
        "in the sandbox run",
        "in the dynamic analysis",
        "during runtime",
        "at runtime",
        "in the capture",
        "under a debugger",
        "in memory",
        "in full",
        "fully",
    ],
)
def test_another_place_or_a_measure_is_no_listing(place: str) -> None:
    assert _unread_addresses(f"The routine at 0x2800 was not read {place}.", "")[0] == set()


# -- a doubt beside a confirmation ------------------------------------------------------


def _marked(sentence: str) -> list[str]:
    report = MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64)),
        verdict="Malware",
        key_findings=[KeyFinding(text=sentence, evidence_ids=["ev_0001"])],
        ttp_mappings=[TTPMapping(technique_id="T1055", technique_name="n", is_corroborated=True)],
    )
    return [row.sentence for row in statements_against_publication(report)]


@pytest.mark.parametrize(
    "sentence",
    [
        "T1055 was only a candidate in triage, but the sandbox confirmed it.",
        "T1055 was a candidate at first, then corroborated by the sandbox trace.",
        "T1055 was a candidate until the sandbox confirmed it.",
        "T1055 was a candidate, and it was later confirmed by the sandbox.",
        "T1055 was a candidate after static analysis, and the sandbox confirmed it at runtime.",
        "T1055 was unconfirmed in triage, and the sandbox confirmed T1055.",
        "T1055 was unconfirmed at first, then confirmed by the sandbox.",
        "T1055 was a candidate in triage, then confirmed in round 2.",
        "T1055 was a candidate, then verified by a memory dump [ev_0002].",
    ],
)
def test_a_confirmation_in_the_sentence_clears_the_doubt(sentence: str) -> None:
    assert _marked(sentence) == []


@pytest.mark.parametrize(
    "sentence",
    [
        "T1055 remains unconfirmed at runtime.",
        "T1055 is a candidate and could not be confirmed.",
        "T1055 is a candidate, and nothing in the run confirms it.",
        "T1055 is a candidate, to be confirmed.",
        "T1055 is a candidate that the sandbox didn’t confirm.",
        "T1055 is unconfirmed, while T1071 was confirmed by the PCAP.",
        "T1055 is a candidate; a sandbox run would confirm it.",
        "T1055 is a candidate that would be confirmed by a memory dump.",
        "T1055 is a candidate; confirming it needs a sandbox run.",
        "T1055 is a candidate, and the sandbox confirmed it absent.",
        "T1055 is a candidate, confirmed only in a test.",
        "T1055 is a candidate, and the sandbox confirmed that the import exists.",
        "T1055 is a candidate, once a second run has confirmed it settled.",
        "T1055 was a candidate, and the sandbox confirmed it absent.",
        "T1055 was a candidate, confirmed only in a test.",
        "T1055 was a candidate, and a sandbox run would have confirmed it.",
        "T1055 was a candidate, and the sandbox confirmed that the import exists.",
        "T1055 was a candidate, while T1071 was confirmed by the PCAP.",
        "T1055 was a candidate, verified by pefile.",
        "T1055 was a candidate, and the log confirmed this.",
    ],
)
def test_a_confirmation_that_did_not_come_clears_nothing(sentence: str) -> None:
    assert _marked(sentence) == [sentence]


def test_the_confirmation_is_read_in_linear_time() -> None:
    units = (
        *("T1055 is a candidate not a b ", "confirmed ", "not to be confirmed ", "no a b "),
        *("T1055 was a candidate in a b ", "T1055 was a candidate, then a, verified "),
    )
    assert_scales(
        lambda n: [unit * (n // len(unit)) for unit in units],
        8000,
        lambda texts: [_marked(text) for text in texts],
    )


# -- a statement its analyst took back ------------------------------------------------------


def _appendix(*statements: str) -> str:
    report = MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="ab" * 32), file_name="sample.dll"),
        verdict="Malware",
        static=StaticAnalysis(
            api_technique_hits=[
                {
                    "technique_id": "T1057",
                    "matched_apis": ["Process32FirstW"],
                    "resolved_apis": ["Process32FirstW"],
                }
            ]
        ),
        capability_matrix=[
            CapabilityCell(
                tactic="TA0007",
                tactic_name="Discovery",
                technique_id="T1057",
                technique_name="Process Discovery",
                statements=list(statements),
            )
        ],
        run_summary={"profile": {"analysts": ["static", "static_r2"]}},
    )
    markdown = MarkdownRenderer(layout=ANALYST).render(report)
    head = "### Analyst statements that add detail"
    return markdown.split(head, 1)[1].split("\n### ", 1)[0] if head in markdown else ""


def _plain(text: str) -> str:
    """``text`` without the marks a renderer adds to a value or takes from a line."""
    return "".join(c for c in text if c.isalnum() or c in ":,.—")


@pytest.mark.parametrize(
    "statement",
    [
        "Verdict: REFUTED. The routine 0x7b98 sends the list to HOST_X.",
        "Verdict: refuted: the routine 0x7b98 sends the list to HOST_X.",
        "REJECTED, 0x9a10 writes the Run key HOST_X.",
        "[Upload — REFUTED] 0x9a10 sends HOST_X. It retries HOST_X at 0x9b00.",
        "**Verdict: REFUTED.** The routine 0x7b98 sends HOST_X.",
        "0x7b98 sends HOST_X. Verdict: REFUTED. 0x3cf4 reads NAME_X.",
        "0x3cf4 reads NAME_X. Verdict: CONFIRMED. 0x7b98 sends HOST_X. Verdict: REFUTED.",
        "Verdict: REFUTED. 0x7b98 sends HOST_X. Verdict: CONFIRMED. 0x3cf4 reads NAME_X.",
        "0x7b98 sends HOST_X. Verdict: REFUTED, the capture shows no such traffic. 0x3cf4 "
        "reads NAME_X.",
        "0x7b98 sends HOST_X. Verdict: REFUTED: the capture holds no such host.",
        "0x7b98 sends HOST_X. Verdict: REFUTED by the trace. 0x3cf4 reads NAME_X.",
        "0x7b98 sends HOST_X. REJECTED, no such call is listed. 0x3cf4 reads NAME_X.",
        "0x7b98 sends HOST_X. REFUTED: the capture holds no such host.",
        "0x7b98 sends HOST_X. REFUTED by the trace. 0x3cf4 reads NAME_X.",
        "0x7b98 sends HOST_X. REJECTED, 0x9a10 writes KEY_X.",
        "0x7b98 sends HOST_X. [REFUTED]. 0x3cf4 reads NAME_X.",
        "0x7b98 sends HOST_X\nto port 443. Verdict: REFUTED. 0x3cf4 reads NAME_X.",
        "0x7b98 sends HOST_X.\nVerdict: REFUTED\n0x3cf4 reads NAME_X.",
        "- 0x3cf4 reads NAME_X\n- 0x7b98 sends HOST_X. Verdict: REFUTED.",
    ],
)
def test_a_statement_that_takes_a_claim_back_is_printed_as_written(statement: str) -> None:
    printed = " ".join(_appendix(f"static: {statement}").split())
    for sentence in sentences(" ".join(statement.split())):
        assert _plain(sentence) in _plain(printed), sentence
    assert "left out" not in printed


@pytest.mark.parametrize(
    "statement",
    [
        "0x7b98 sends HOST_X. REFUTED by static_r2. 0x3cf4 reads NAME_X.",
        "0x7b98 sends HOST_X. REJECTED, CLAIM 43 reads the same table. 0x3cf4 reads NAME_X.",
        "Verdict: REFUTED. The host of 0x7b98 is in CLAIM 43. 0x3cf4 reads NAME_X.",
    ],
)
def test_one_that_needs_a_claim_number_or_a_name_is_left_out_whole(statement: str) -> None:
    printed = _appendix("static_r2: 0x3cf4 selects HANDLER_X.", f"static_r2: {statement}")
    assert "HANDLER_X" in printed
    for gone in ("HOST_X", "NAME_X", "REFUTED", "REJECTED", "CLAIM 43", "static_r2"):
        assert gone not in printed
    assert "3 sentences of them were left out" in printed


def test_a_number_and_a_name_in_brackets_leave_it() -> None:
    printed = _appendix("static_r2: 0x7b98 sends HOST_X (CLAIM 43). Verdict: REFUTED (static_r2).")
    assert "0x7b98 sends HOST_X. Verdict: REFUTED." in printed
    assert "left out" not in printed


@pytest.mark.parametrize("label", ["Verdict: CONFIRMED.", "REFINED,", "Verdict: refined."])
def test_a_label_that_keeps_its_claim_goes(label: str) -> None:
    printed = _appendix(f"static: {label} 0x7b98 sends HOST_X.")
    assert "0x7b98 sends HOST_X." in printed
    assert "REFINED" not in printed.upper() and "CONFIRMED" not in printed.upper()


@pytest.mark.parametrize(
    "outcome",
    [
        "This claim is REFUTED.",
        "The verdict is REFUTED.",
        "(REFUTED)",
        "REFUTED because the trace holds no such host.",
        "Outcome: REJECTED.",
    ],
)
def test_an_outcome_said_of_the_claim_is_a_label(outcome: str) -> None:
    printed = _appendix(
        f"static: 0x7b98 sends HOST_X. {outcome}", "static_r2: 0x7b98 sends HOST_X."
    )
    assert _plain(f"0x7b98 sends HOST_X. {outcome}") in _plain(printed)
    # The claim that stands is printed beside the one taken back.
    assert printed.count("HOST_X") == 2


def test_a_run_of_marks_after_a_verdict_is_read_once() -> None:
    from malspark.reporting.renderers.analyst import _TAKEN_BACK

    for mark in ("*", "_", " ", "verdict:", "verdict: "):
        text = "Verdict:" + mark * 20_000
        assert_under(lambda text=text: _TAKEN_BACK.search(text), 0.5)


def test_a_word_of_the_sample_is_no_label() -> None:
    printed = _appendix(
        'static: CONFIRMED, 0x3cf4 logs "[REJECTED] REPLY_X" for each peer it turned away.',
        "static: CONFIRMED, 0x3cf4 returns STATUS_REJECTED at 0x3d00 to PEER_X.",
    )
    assert "REPLY_X" in printed
    assert "STATUS_REJECTED" in printed
    assert "CONFIRMED" not in printed


# -- the count of failed calls ------------------------------------------------------------------

COUNTS = FailureCounts(failed=1234, redone=1, by_name={"decompil": (4, 0)})


@pytest.mark.parametrize(
    ("sentence", "counts"),
    [
        ("Two decompile calls for 0x3728 failed.", []),
        ("Two lookup calls for CreateMutexW failed.", []),
        ("Two calls for 0x3728 failed; 6 tool calls failed in all.", [6]),
        ("Two calls at 0x4010 failed and 9 calls failed in total.", [9]),
        ("9 calls failed in total and two calls at 0x4010 failed.", [9]),
        ("Two decompile calls failed at 0x3728.", []),
        ("1,234 tool calls failed.", [1234]),
        ("4 of 158 tool calls failed.", [4]),
        ("12 VirusTotal calls failed.", [12]),
    ],
)
def test_a_count_narrowed_to_one_place_is_no_total(sentence: str, counts: list[int]) -> None:
    assert failure_counts(sentence) == counts


def test_a_true_count_agrees_and_a_false_total_does_not() -> None:
    for sentence in ("Two decompile calls for 0x3728 failed.", "1,234 tool calls failed."):
        assert not count_disagrees(sentence, COUNTS)
    assert count_disagrees("Two decompile calls failed.", COUNTS)


# -- packets that were captured and not read ------------------------------------------------------


def _pcap(entry_id: str, read: int) -> LedgerEntry:
    facts = {"v": 1, "kind": "pcap"}
    held = {"duration_s": 12.4, "packets_in_capture": 90000, "packets_read": read}
    return LedgerEntry(id=entry_id, tool="flows", facts=facts, structured=held)


def _window(*entries: LedgerEntry) -> str:
    report = MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="c" * 64)), verdict="Malware"
    )
    rows = inventory_rows(build_inventory(report, list(entries)))
    return " ".join(row.text for row in rows if "packet capture" in row.text.lower())


def test_packets_not_read_are_not_called_uncaptured() -> None:
    said = _window(_pcap("ev_0001", 1000))
    assert "90,000 packets, 1,000 read" in said
    assert "captured and not read" in said
    assert "was not captured" not in said


def test_a_capture_read_whole_is_the_one_stated() -> None:
    said = _window(_pcap("ev_0001", 1000), _pcap("ev_0002", 90000))
    assert "ev_0002" in said
    assert "traffic outside that window was not captured" in said
