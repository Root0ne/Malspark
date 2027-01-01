"""A sentence that denies only what the analysis did is not asked about, and stands.

A table of the report printed no cipher although its writer had named it with its entries: the
sentence ended on "not confirmed by emulation", the agreement round asked which source states
that absence, none does, and the true cell was left out. The round now asks about a denial of
the file, which another passage may contradict, and not about a remark on how a finding was
checked. A row that finds a source against such a sentence is read as before. Every name, entry
and address here is made up.
"""

from __future__ import annotations

import time
from typing import Any

import pytest

from malspark.pipeline.validation import EntryTexts
from malspark.reporting.models import ClaimInForceRow, EncryptionScheme, MalwareReport
from malspark.reporting.renderers.layout import BUNDLE
from malspark.reporting.renderers.markdown import MarkdownRenderer, _finding_text
from malspark.reporting.section_agreement import (
    DROPPED_CODE,
    agreement_violations,
    apply_rows,
    passages_of,
    prompt_text,
)
from malspark.reporting.statement_nature import of_the_report, only_hedges
from tests.unit.reporting.test_a_denial_of_a_name_the_run_holds_is_read_against_the_ledger import (
    _ask,
    _keep,
    _ledger,
    _report,
    _Reporter,
)

LIMIT = "The gate reads a host mode [ev_0107]."
CELL = (
    "Quill20 by its strings and its callee; confidence moderate, not confirmed by emulation "
    "[ev_0107]"
)
QUOTE = "Routine 0x5a10 reads a host mode through a slot"
PLACE = "encryption_scheme.cipher"


TOLD = "Its strings and its callee are those of Quill20."


def _with_cell(cell: str = CELL, limitations: str = LIMIT, told: str = TOLD) -> MalwareReport:
    report = _report(limitations)
    assert report.technical_analysis is not None
    assert report.technical_analysis.string_resolution is not None
    report.technical_analysis.string_resolution.body += f" {told}"
    report.technical_analysis.encryption_scheme = EncryptionScheme(cipher=cell)
    return report


def _cell(report: MalwareReport) -> str:
    assert report.technical_analysis is not None
    assert report.technical_analysis.encryption_scheme is not None
    return str(report.technical_analysis.encryption_scheme.cipher or "")


def _held(report: MalwareReport) -> tuple[str, ...]:
    """The sentences of the cell the round asks about."""
    return next(p for p in passages_of(report, entries=_ledger()) if p.id == PLACE).held


def _applied(report: MalwareReport, *rows: dict[str, Any]) -> list[str]:
    ledger = _ledger()
    beside = _keep("limitations", LIMIT, [], "no source speaks of it")
    _counts, records = apply_rows(
        {"sentences": [beside, *rows]},
        passages_of(report, entries=ledger),
        citable=[str(e.id) for e in ledger],
        entries=EntryTexts.from_ledger(ledger),
    )
    return [v.code for v in records if v.subject == PLACE]


@pytest.mark.parametrize(
    "sentence",
    [
        CELL,
        "Quill20 keystream; inferred from the call shape, not emulated, so moderate confidence",
        "Quill20 from the callee names, not verified",
        "No reputation lookup was made [ev_0018].",
        "The family label rests on the sandbox, and no reputation source was consulted.",
        "No reputation lookup was made, so no third-party verdict exists.",
        "The signatures name the family; no independent reputation lookup confirmed it.",
    ],
)
def test_a_denial_of_a_check_alone_is_a_hedge(sentence: str) -> None:
    assert only_hedges(sentence)


@pytest.mark.parametrize(
    "sentence",
    [
        # Of the file, or left open of it.
        "Quill20, not confirmed by emulation; no key is stored in the file",
        "Quill20, not confirmed by emulation; the key is missing",
        "Quill20 alone, not confirmed by emulation",
        "Not established; no crypto library is imported",
        "The cipher is not established.",
        "Which switch selects which share was not settled.",
        "The signature was not verified.",
        "The label is not confirmed.",
        "A write was not observed.",
        "It is not established that the sample opens a socket.",
        "No reputation lookup was made, so whether the file is a release build is unverified.",
        "The writer named is a launcher, not the sample.",
        # What an entry may show all the same.
        "The code was not read.",
        "No detonation was made.",
        "The sample was not run.",
        "Quill20, not confirmed by the sandbox",
        # Nothing it is said of, and no denial.
        "Not verified.",
        "Quill20 with moderate confidence",
        "",
    ],
)
def test_any_other_denial_is_asked_about(sentence: str) -> None:
    assert not only_hedges(sentence)


def test_that_no_lookup_was_made_is_asked_about_where_one_answered() -> None:
    said = "The label rests on the sandbox, and no reputation lookup was made."
    assert only_hedges(said) and not only_hedges(said, looked_up=True)
    assert only_hedges(CELL, looked_up=True)


def test_that_a_finding_was_confirmed_is_no_statement_of_the_report() -> None:
    assert not of_the_report("The classification was confirmed by emulation.")
    assert of_the_report("The classification was not confirmed by emulation.")
    assert not of_the_report("The file was not confirmed.")


def test_the_question_asks_no_row_for_it_and_no_answer_is_no_fault() -> None:
    passages = passages_of(_with_cell(), entries=_ledger())
    cell = next(p for p in passages if p.id == PLACE)
    assert cell.hedges == (CELL,) and CELL not in cell.held
    text = prompt_text(passages)
    assert f"[{PLACE}] each of these denies only a check the analysis did not make" in text
    assert "answer EVERY sentence of [limitations], one row each" in text
    beside = {"sentences": [_keep("limitations", LIMIT, [], "no source speaks of it")]}
    found = agreement_violations(beside, passages, ["ev_0107"])
    assert not [v for v in found if PLACE in v.message]


@pytest.mark.parametrize(
    "rows",
    [
        [],
        [{**_keep(PLACE, CELL, ["string_resolution"]), "quote": QUOTE}],
        [_keep(PLACE, CELL, [])],
    ],
    ids=["no row", "a quote that states no absence", "no source and no reason"],
)
def test_the_cell_stands_whatever_a_keep_of_it_quotes(rows: list[dict[str, Any]]) -> None:
    report = _with_cell()
    assert _applied(report, *rows) == []
    assert _cell(report) == CELL


def test_a_cell_that_denies_something_of_the_file_is_asked_as_before() -> None:
    cell = "Quill20, not confirmed by emulation; no key is stored in the file [ev_0107]"
    report = _with_cell(cell)
    assert cell in _held(report)
    row = {**_keep(PLACE, cell, ["string_resolution"]), "quote": QUOTE}
    assert DROPPED_CODE not in _applied(report, row)
    assert _cell(report) == cell


@pytest.mark.parametrize(
    ("told", "claim"),
    [
        ("Each file's cipher is Reed7.", ""),
        ("The routine is not Quill20.", ""),
        ("The Quill20 routine was emulated on a known buffer.", ""),
        ("", "The Quill20 routine was emulated on a known buffer."),
        ("The sandbox run confirmed that the Quill20 routine encrypts files.", ""),
        ("The Quill20 routine was verified on a known buffer.", ""),
        ("The Quill20 keystream was checked against a test vector.", ""),
        ("Two sources corroborate Quill20.", ""),
        ("Emulating the Quill20 routine gave the expected keystream.", ""),
        ("The cipher routine was emulated.", ""),
    ],
)
def test_a_cell_the_report_says_otherwise_of_is_asked_as_before(told: str, claim: str) -> None:
    report = _with_cell(told=told)
    report.claims_in_force = [ClaimInForceRow(agent="reverser", claim_number=1, claim=claim)]
    assert CELL in _held(report)
    assert _applied(report, {**_keep(PLACE, CELL, [], "said above"), "decision": "drop"}) == [
        DROPPED_CODE
    ]
    assert _cell(report) == ""


@pytest.mark.parametrize(
    "told",
    [
        "The Quill20 routine checks the length of the key first.",
        "The Quill20 routine verifies a tag behind each block.",
        "A check of the mode stands before the Quill20 routine.",
        "The Quill20 state is written to a checkpoint.",
    ],
)
def test_what_the_program_itself_checks_brings_no_question(told: str) -> None:
    report = _with_cell(told=told)
    assert _applied(report) == []
    assert _cell(report) == CELL


@pytest.mark.parametrize(
    "claim",
    ["The configuration's cipher is Reed7.", "No emulation of the Quill20 routine was run."],
)
def test_a_claim_of_another_thing_brings_no_question(claim: str) -> None:
    report = _with_cell(told="")
    report.claims_in_force = [ClaimInForceRow(agent="reverser", claim_number=1, claim=claim)]
    assert _applied(report) == []
    assert _cell(report) == CELL


@pytest.mark.parametrize(
    ("limit", "told", "stands"),
    [
        ("The mutex name is built at run time, not verified.", "The mutex name was verified.", 0),
        ("The classification was not verified.", "The classification was verified.", 0),
        (
            "The routine at 0x5a10 decrypts strings, not emulated.",
            "The routine at 0x5a10 was emulated and returns the strings.",
            0,
        ),
        ("The classification was not verified.", "The classification was not verified.", 1),
        ("The mutex name is built at run time, not verified.", "The checksum was verified.", 1),
    ],
)
def test_a_closing_sentence_is_compared_with_section_5_too(
    limit: str, told: str, stands: int
) -> None:
    passages = passages_of(_with_cell(limitations=limit, told=told), entries=_ledger())
    (closing,) = [p for p in passages if p.id == "limitations"]
    assert len(closing.hedges) == stands


def test_the_question_asks_for_a_row_where_a_source_shows_the_check() -> None:
    text = prompt_text(passages_of(_with_cell(), entries=_ledger()))
    assert "unless a source says otherwise of any part of it, the check included" in text


def test_a_text_without_an_end_is_cut_with_a_mark() -> None:
    long = "Quill20 by its strings " + "and its callee " * 400
    row = {"message": f"left out: {long[:80] + '…'!r}.", "stood": long}
    printed = _finding_text(row)
    assert "(cut at 4,000 characters)" in printed and len(printed) < 4_200


def test_a_source_found_against_it_still_leaves_it_out() -> None:
    report = _with_cell()
    row = {
        **_keep(PLACE, CELL, ["string_resolution"], "the routine shows another cipher"),
        "decision": "drop",
    }
    assert _applied(report, row) == [DROPPED_CODE]
    assert _cell(report) == ""


def test_the_round_keeps_the_cell_in_one_turn() -> None:
    report = _with_cell()
    reporter = _Reporter({"sentences": [_keep("limitations", LIMIT, [], "no source speaks")]})
    _ask(report, reporter)
    assert _cell(report) == CELL


def test_a_sentence_left_out_is_printed_whole_in_the_bundle() -> None:
    long = "No key is stored in the file, " + "and the routine at 0x5a10 reads a host mode, " * 8
    long = long.rstrip(", ") + ', as the writer\'s own listing "shows" to its last word.'
    report = _with_cell(long)
    ledger = _ledger()
    _counts, records = apply_rows(
        {
            "sentences": [
                _keep("limitations", LIMIT, [], "no source speaks of it"),
                {**_keep(PLACE, long, [], "said above"), "decision": "drop"},
            ]
        },
        passages_of(report, entries=ledger),
        entries=EntryTexts.from_ledger(ledger),
    )
    (row,) = [v for v in records if v.subject == PLACE]
    assert "…" in row.message and row.stood.endswith("to its last word.")
    report.run_summary = {
        "validation": {
            "unresolved": [
                {
                    "agent": "agreement",
                    "code": row.code,
                    "message": row.message,
                    "subject": row.subject,
                    "stood": row.stood,
                }
            ]
        }
    }
    bundle = MarkdownRenderer(layout=BUNDLE).render(report)
    (line,) = [one for one in bundle.splitlines() if "leaves a sentence of" in one]
    assert "to its last word." in line and "…" not in line
    assert line.count("No key is stored") == 1


def test_a_long_sentence_stays_linear() -> None:
    def took(times: int) -> float:
        said = "Quill20, " + "not confirmed by emulation, " * times
        begun = time.perf_counter()
        only_hedges(said)
        return time.perf_counter() - begun

    took(100)
    small, large = min(took(500) for _ in range(5)), min(took(4000) for _ in range(5))
    assert large < small * 8 * 4 + 0.02
