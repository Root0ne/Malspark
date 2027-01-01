"""A sentence on what a detonation recorded is held to one count of it.

A report said that the sandbox recorded no file writes, where its report has no list of
file operations but lists the files the run left, and gave one command of a program the
number of all the program's runs. The counts are read once from the entries; the pack
says them, and the agreement round and the ATT&CK procedures are held to them. Every
name and number here is invented.
"""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import pytest
from langchain_core.messages import AIMessage, BaseMessage

from malspark.analysis.detonation_record import not_listed_words, recorded_runs
from malspark.core.declared_reading import facts_record
from malspark.pipeline.triage_pack import PIPELINE, pack_block, pack_entries
from malspark.pipeline.validation import EntryTexts
from malspark.reporting.models import (
    FileHashes,
    KeyFinding,
    MalwareReport,
    SampleIdentity,
    TechnicalAnalysis,
    TechniqueProcedure,
)
from malspark.reporting.recorded_kinds import RecordReader
from malspark.reporting.section_agreement import ask_section_agreement, passages_of, prompt_text
from malspark.schemas.evidence import LedgerEntry
from tests.linear_cost import assert_ratio
from tests.unit.reporting import test_every_refusal_offers_only_the_ends_that_pass as ends

TOOL = "C:\\Windows\\tool.exe"
LATER = {"detonation": "d2", "launched_with": "-x"}
NO_FILES = "no: the report lists `files` as unavailable from its sandbox"


def _entry(seq: int, tool: str, data: dict[str, Any]) -> LedgerEntry:
    return LedgerEntry(
        id=f"ev_{seq:04d}",
        seq=seq,
        tool=tool,
        structured=data,
        facts=facts_record("pack", tool),
        agent=PIPELINE,
        source="pack",
        output="x",
    )


def _run(
    first: int, lines: list[str], dropped: int, later: bool = False, in_tree: bool = True
) -> list[LedgerEntry]:
    """One detonation's reads: processes, dropped files, network, signatures, sections."""
    more: dict[str, Any] = LATER if later else {}
    rows = [
        {"pid": at, "name": TOOL, "command_line": line, "sample_process_tree": in_tree}
        for at, line in enumerate(lines)
    ]
    files = [{"path": f"C:\\out\\{at}.dat", "operation": "dropped"} for at in range(dropped)]
    key = {"event": "Set value (str)", "description": "Set value (str) registry key \\x"}
    sections = {"files": {"no": NO_FILES}, "dropped": {"items": dropped}}
    return [
        _entry(first, "sandbox_processes", {**more, "processes": rows, "total": len(rows)}),
        _entry(
            first + 1,
            "sandbox_dropped_files",
            {**more, "dropped": files, "total": dropped, "memory_regions": 0},
        ),
        _entry(first + 2, "sandbox_network", {**more, "dns": [], "tcp": [], "udp": []}),
        _entry(
            first + 3,
            "sandbox_signatures",
            {**more, "signatures": [{"name": "s"}], "total": 1, "indicators": [key]},
        ),
        _entry(first + 4, "sandbox_sections", {**more, "sections": sections}),
    ]


STOPS = [f"tool stop s{at}" for at in range(10)] * 4
SHARES = ["tool  share /all"] * 4
OWN = _run(1, ["tool look"], 0)
LEDGER = [*OWN, *_run(11, [*STOPS, *SHARES], 5, later=True)]


def _said(sentence: str, ledger: list[LedgerEntry] = LEDGER) -> list[str]:
    return [one.fact for one in RecordReader(recorded_runs(ledger)).against(sentence)]


class TestTheCounts:
    def test_each_kind_is_counted_once_with_its_entry(self) -> None:
        own, later = recorded_runs(LEDGER)
        assert (own.name, later.name) == ("d1", "d2")
        assert later.said() == (
            "recorded: 44 processes [ev_0011], 5 dropped files and 0 memory regions [ev_0012], "
            "0 DNS queries and 0 network flows [ev_0013], 1 signature [ev_0014], "
            "1 registry write in the signatures' listed rows [ev_0014]"
        )

    def test_a_kind_no_entry_holds_whole_is_said_not_counted(self) -> None:
        paged = [e.model_copy(deep=True) for e in LEDGER if e.tool != "sandbox_network"]
        paged[-3].structured["total"] = 9
        (_own, later) = recorded_runs(paged)
        assert "dropped" not in later.said().partition("no entry holds")[0]
        assert later.said().endswith(
            "no entry holds the whole list of dropped files or memory regions or DNS queries "
            "or network flows, so not counted"
        )

    def test_a_list_that_is_not_there_is_not_known(self) -> None:
        assert not_listed_words({"files": NO_FILES}) == (
            'no list, so not known, which is not "did not happen": `files` (the report lists '
            "each as unavailable from its sandbox)"
        )
        assert not_listed_words({}) == ""

    def test_a_command_is_counted_apart_from_its_program(self) -> None:
        later = recorded_runs(LEDGER)[1]
        assert later.programs == {"tool": 44}
        assert later.ran(("tool", "stop")) == (40, 10)
        assert later.ran(("tool", "share")) == (4, 1)
        assert later.ran(("tool", "start")) == (0, 0)

    @pytest.mark.parametrize(
        ("at", "answer", "kinds"),
        [
            (1, {"absent": ["dropped_files"], "statement": "x"}, {"files", "regions"}),
            (
                1,
                {"dropped": [], "total": 0, "read_in_part": ["dropped_files"]},
                {"files", "regions"},
            ),
            (1, {"error": "timeout"}, {"files", "regions"}),
            (0, {"absent": ["processes"]}, {"processes"}),
            (0, {"processes": [], "total": 0, "read_in_part": ["processes"]}, {"processes"}),
            (3, {"error": "timeout"}, {"signatures", "registry"}),
            (3, {"indicators": [], "matched": 0}, {"signatures", "registry"}),
            (
                3,
                {"signatures": [], "total": 0, "read_in_part": ["signatures"]},
                {"signatures", "registry"},
            ),
            (3, {"signatures": [], "total": 9, "next_offset": 5}, {"signatures", "registry"}),
            (3, {"signatures": [], "total": 0}, {"registry"}),
            (2, {"absent": ["network"]}, {"dns", "flows"}),
            (2, {"tcp": [{}], "udp": [], "absent": ["network.dns"]}, {"dns"}),
            (2, {"dns": [], "tcp": [{}], "absent": ["network.udp"]}, {"flows"}),
            (2, {"dns": [], "tcp": [], "udp": [], "read_in_part": ["network.tcp"]}, {"flows"}),
            (2, {"dns": [], "tcp": [{}], "udp": [], "tcp_total": 9}, {"flows"}),
        ],
    )
    def test_what_is_not_there_or_not_wholly_read_is_no_number(
        self, at: int, answer: dict[str, Any], kinds: set[str]
    ) -> None:
        whole = _run(1, ["tool look"], 0)
        (before,) = recorded_runs(whole)
        whole[at] = whole[at].model_copy(update={"structured": answer})
        (after,) = recorded_runs(whole)
        assert set(before.kinds) - set(after.kinds) == kinds

    def test_a_filtered_answer_before_the_whole_list_takes_no_place(self) -> None:
        filtered = _entry(1, "sandbox_signatures", {"signatures": [], "matched": 0})
        (run,) = recorded_runs([filtered, *_run(2, ["tool look"], 0)])
        assert run.kinds["signatures"].entry == "ev_0005"


class TestThePack:
    def _line(self, entry: str) -> str:
        lines = pack_block(pack_entries([e.model_dump(mode="json") for e in LEDGER]), 0)
        return next(line for line in lines.splitlines() if line.startswith(f"[{entry}]"))

    def test_the_sections_line_says_what_was_recorded_beside_what_has_no_list(self) -> None:
        line = self._line("ev_0015")
        assert "recorded: 44 processes [ev_0011], 5 dropped files" in line
        assert line.index("recorded:") < line.index('no list, so not known, which is not "did')
        assert "`files` no:" not in line

    def test_the_processes_line_gives_each_command_its_own_count(self) -> None:
        line = self._line("ev_0011")
        assert "tool.exe ×44 in all, by command: ×40 " in line
        assert "×4 " in line and "11 distinct command lines" not in line


FILES = "the platform counted 2 dropped files in detonation 1 and 5 dropped files in detonation 2"
# Two runs that both left files, and two of which only the second did.
BOTH = [*_run(1, ["tool look"], 2), *_run(11, [*STOPS, *SHARES], 5, later=True)]


@pytest.mark.parametrize(
    "sentence",
    [
        "The sandbox recorded no file writes, so the routine is a lead.",
        "The outcome is unknown because file telemetry was unavailable.",
        "The sandbox sections carry no file records.",
        "No file operations were recorded in either run.",
        "The sandbox did not record any file activity.",
        "In the keyless run the sandbox recorded no file writes.",
    ],
)
def test_a_denial_of_a_kind_every_run_holds_is_read(sentence: str) -> None:
    assert _said(sentence, BOTH) == [FILES]
    # The run that left no file may be the one spoken of.
    assert _said(sentence) == []


@pytest.mark.parametrize(
    "sentence",
    [
        "Detonation 2 recorded no file writes.",
        "No file changes were recorded in d2.",
        "The second run recorded no dropped files.",
    ],
)
def test_a_denial_of_a_named_run_is_held_to_that_run(sentence: str) -> None:
    assert _said(sentence) == ["the platform counted 5 dropped files in detonation 2"]


def test_file_and_registry_records_denied_in_one_sentence_are_two_facts() -> None:
    said = _said("File and registry telemetry was unavailable in the sandbox.", BOTH)
    assert said[0] == FILES and len(said) == 2 and "1 registry write in the" in said[1]


@pytest.mark.parametrize(
    "sentence",
    [
        # Of something narrower than the kind, or of more than it.
        "The sandbox recorded no file writes under C:\\other.",
        "C2 network traffic was not observed in the sandbox.",
        "Exfiltration network activity was not observed in the detonation.",
        "Remote-execution network activity is not observed.",
        "C2 file telemetry was unavailable.",
        "In the sandbox, encrypted-file activity and ransom-note file writes were not observed.",
        "No file writes were recorded after the shadow copies were deleted.",
        "No file activity was recorded before the process ended.",
        "No dropped files were observed in the archive.",
        "The sandbox recorded no process activity of the sample.",
        "No file writes or registry changes were recorded for the sample in detonation 2.",
        # Of the code, of the file's own certificate, or of another record than the sandbox's.
        "The import table names no registry-write API.",
        "The routine makes no file changes.",
        "The binary carries no signature, and the sandbox ran it all the same.",
        "The report names no signature, and the sandbox flagged it all the same.",
        "The emulation recorded no file writes.",
        "The emulator captured no registry activity.",
        "The harness recorded no file writes of the decryptor.",
        "No file writes were recorded in the emulation run.",
        "The sandbox was run with no network connection.",
        "The sandbox gave no list of file operations.",
        "The sandbox recorded no process creation.",
        # The files are said beside it.
        "The first run recorded no file writes and the second run dropped 5 files.",
        "The sandbox recorded no file operations, but it lists 2 and 5 dropped files.",
        "The sandbox recorded no file writes. The record says: the platform counted 5 files.",
    ],
)
def test_a_denial_of_something_else_is_left_unread(sentence: str) -> None:
    assert _said(sentence, BOTH) == []


@pytest.mark.parametrize(
    "sentence",
    [
        "In the bare-command-line detonation the sandbox recorded no signatures and no "
        "dropped files.",
        "In the run without the key the sandbox recorded no file writes.",
        "In the no-argument run the sandbox recorded no file writes.",
        "In the keyless detonation no file writes were recorded.",
        "In that run, unlike detonation 2, the sandbox recorded no file writes.",
        "Detonation 1 recorded no file writes.",
        "In detonation 1 no file writes were recorded, in detonation 2 files were dropped.",
        "The sandbox recorded no network traffic, since the run had no network access.",
        "The sandbox recorded no file writes.",
    ],
)
def test_a_denial_that_may_be_of_the_run_without_the_kind_is_left_unread(sentence: str) -> None:
    assert _said(sentence) == []


FACT = (
    "the platform counted 44 runs of tool in detonation 2, 40 of them of `tool stop` with 10 "
    "different command lines"
)


@pytest.mark.parametrize(
    "sentence",
    [
        "It made 44 runs of `tool stop` over 11 service names.",
        "`tool stop <name>` (44 launches) came first.",
        "It ran tool.exe stop 44 times.",
        "`tool stop` ran 44 times in detonation 2.",
        "The record gives tool stop <name> and other go 44 and 3 times respectively.",
    ],
)
def test_a_program_s_number_given_to_one_command_is_read(sentence: str) -> None:
    ledger = [*OWN, *_run(11, [*STOPS, *SHARES, *["other go"] * 3], 5, later=True)]
    (said,) = RecordReader(recorded_runs(ledger)).against(sentence)
    assert (said.fact, said.cites) == (FACT, ("ev_0011",))


@pytest.mark.parametrize(
    "sentence",
    [
        "It made 40 runs of `tool stop` over 10 service names.",
        "It ran tool.exe 44 times.",
        "44 runs of `tool stop` and `tool share` were recorded.",
        "It made 44 runs of `tool stop` or `tool share`.",
        "44 runs of `tool stop` plus `tool share` were recorded in detonation 2.",
        "The sandbox shows 44 runs of `tool stop` (40) and `tool share` (4).",
        "44 runs of `tool stop` and of its shares were recorded.",
        "Besides `tool stop`, the program ran 44 times.",
        "Including `tool stop`, tool ran 44 times.",
        "`tool stop` ran 40 times, and with `tool share` 44 times.",
        "Between 40 to 44 runs of `tool stop` were recorded.",
        "It made 40–44 runs of `tool stop`.",
        "It made ~44 runs of `tool stop`.",
        "It made 1,044 runs of `tool stop`.",
        "Of 44 tool.exe runs, 40 were `tool stop`.",
        "The 44 `tool stop`/`tool share` runs came first.",
        # Of each name, of the code, of a rule.
        "Each `tool stop` line ran 4 times.",
        "It runs `tool stop` 4 times for each service.",
        "It repeats `tool stop` 3 times with a delay in the code at 0x401000.",
        'The "Launches tool.exe" signature fired 44 times.',
        "It made 55 runs of `tool stop`.",
        "It made 44 runs of `other stop`.",
    ],
)
def test_any_other_number_is_left_unread(sentence: str) -> None:
    assert _said(sentence) == []


@pytest.mark.parametrize("count", [30, 300, 30_000])
@pytest.mark.parametrize("joint", [",", ", ", " and ", ",000 "])
def test_a_list_of_numbers_is_read_to_its_end(count: int, joint: str) -> None:
    numbers = joint.join(["44"] * count)
    reader = RecordReader(recorded_runs(LEDGER))
    start = time.process_time()
    for end in ("", " times respectively", " times"):
        reader.against(f"In detonation 2 `tool stop` writes {numbers}{end}.")
    assert time.process_time() - start < 5


DENIED = "The outcome is unknown because file telemetry was unavailable [ev_0015]."
COUNTED = "The second run shows 44 runs of `tool stop` over 11 service names [ev_0011]."
OTHER = "It is a console program [ev_0001]."


def _report(*findings: str) -> MalwareReport:
    return MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="c" * 64), file_type="PE32"),
        verdict="Malware",
        generated_at=datetime(2026, 1, 1, tzinfo=UTC),
        key_findings=[KeyFinding(text=text, evidence_ids=["ev_0001"]) for text in findings],
    )


class _Reporter:
    def __init__(self, *answers: str) -> None:
        self.answers = list(answers)
        self.asked: list[list[BaseMessage]] = []
        self.degradations: list[str] = []

    async def ask(self, turns: list[BaseMessage], *, call: str, what: str) -> AIMessage:
        self.asked.append(list(turns))
        return AIMessage(content=self.answers.pop(0) if self.answers else '{"sentences": []}')


def _ask(report: MalwareReport, *rows: dict[str, Any], answers: bool = True) -> MalwareReport:
    reporter = _Reporter(*[json.dumps({"sentences": list(rows)}) if answers else "no"] * 4)
    asyncio.run(
        ask_section_agreement(
            reporter,
            report,
            citable_ids=[e.id for e in BOTH],
            evidence_texts=EntryTexts.from_ledger(BOTH),
        )
    )
    return report


def _answer(sentence: str, decision: str, **more: Any) -> dict[str, Any]:
    return {
        "passage": "key_findings.1",
        "sentence": sentence,
        "decision": decision,
        **{"sources": ["record.1"], **more},
    }


def _first(*rows: dict[str, Any], sentence: str = DENIED) -> str:
    return _ask(_report(sentence), *rows).key_findings[0].text


class TestTheAgreementQuestion:
    def test_the_sentence_is_asked_with_the_fact_it_is_about(self) -> None:
        passages = passages_of(_report(DENIED, COUNTED, OTHER), entries=BOTH)
        facts = {p.id: p.text for p in passages if p.id.startswith("record.")}
        assert facts == {"record.1": FILES, "record.2": FACT}
        prompt = prompt_text(passages)
        assert "the detonations were counted for what each of these speaks of" in prompt
        assert "(record.1)" in prompt and "(record.2)" in prompt

    def test_an_attack_procedure_is_asked_there(self) -> None:
        denied = "It holds the marker, but the sandbox recorded no file writes, so it is a lead."
        counted = (
            "Its name table drives tool stop <name> over 10 names (for example s1, s2), and in "
            "detonation 2 the sample's process tree ran this command 44 times."
        )
        in_turn = (
            "Its tables drive other go <name> and tool stop <name>, and in detonation 2 the "
            "sample's process tree ran these commands 3 and 44 times respectively."
        )
        ledger = [
            *_run(1, ["tool look"], 2),
            *_run(11, [*STOPS, *SHARES, *["other go a"] * 3], 5, later=True),
        ]
        report = _report()
        report.technical_analysis = TechnicalAnalysis(
            technique_procedures=[
                TechniqueProcedure(technique_id=f"T100{at}", procedure=text)
                for at, text in enumerate((denied, in_turn, counted))
            ]
        )
        asked = {
            p.id: p.recorded
            for p in passages_of(report, entries=ledger)
            if p.id.startswith("procedures.")
        }
        assert asked["procedures.1"] == ((denied, ("record.1",)),)
        assert asked["procedures.2"] == ((in_turn, ("record.2",)),)
        # Its number stands apart from the command: left unread.
        assert asked["procedures.3"] == ()

    def test_the_fact_follows_what_no_answer_passed_for_and_no_number_is_changed(self) -> None:
        for answers in (True, False):
            report = _ask(_report(DENIED, COUNTED, OTHER), answers=answers)
            denied, counted, other = (finding.text for finding in report.key_findings)
            assert denied == f"{DENIED} The record says: {FILES} [ev_0002][ev_0012]."
            assert counted == f"{COUNTED} The record says: {FACT} [ev_0011]."
            assert "The record says" not in other

    def test_a_kept_denial_stands_and_the_fact_follows_a_kept_number(self) -> None:
        for sources in ([], ["record.1"]):
            kept = _answer(DENIED, "keep", sources=sources)
            assert _first(kept) == DENIED
            kept = _answer(COUNTED, "keep", sources=sources)
            assert _first(kept, sentence=COUNTED) == f"{COUNTED} The record says: {FACT} [ev_0011]."

    def test_a_run_of_digits_too_long_for_a_number_ends_no_round(self) -> None:
        long = f"The modulus is {'7' * 5_000} in the file [ev_0001]."
        report = _ask(_report(long, COUNTED))
        assert report.key_findings[1].text.startswith(f"{COUNTED} The record says: {FACT}")

    def test_the_fact_follows_a_sentence_whose_rewrite_was_refused(self) -> None:
        cites_less = "The sandbox recorded 5 dropped files in detonation 2."
        text = _first(_answer(DENIED, "rewrite", rewrite=cites_less))
        assert text.startswith(DENIED) and f"The record says: {FILES}" in text

    def test_a_rewrite_on_the_fact_is_put_in(self) -> None:
        right = "The sandbox recorded 5 dropped files in detonation 2 [ev_0012][ev_0015]."
        assert _first(_answer(DENIED, "rewrite", rewrite=right)) == right


BOTH_WRONG = (
    "The second run shows 44 runs of `tool stop` [ev_0031], and the routine at 0x5a10 was not "
    "read [ev_0107]."
)
LISTED = "lists the code of the routine at offset 0x5a10"


@pytest.mark.parametrize("answers", ["keep", "drop without a reason", "none", "no call"])
@pytest.mark.parametrize("place", ["introduction", "evasion_antiforensics", "conclusion"])
def test_a_wrong_number_beside_code_called_not_read_is_never_bare(place: str, answers: str) -> None:
    """One sentence the listing and the count both speak against: both facts stand behind it in
    one sentence, or it is left out; where no call was answered the count alone does."""
    held = [*ends._ledger(), *_run(21, ["tool look"], 2), *_run(31, [*STOPS, *SHARES], 5, True)]
    subject = ends._Subject(
        "", place, BOTH_WRONG, ((place, f"It opens a pipe [ev_0107]. {BOTH_WRONG}"),)
    )
    report = ends._report_of(subject)
    row = {"passage": place, "sentence": BOTH_WRONG, "decision": "keep", "reason": "It is right."}
    rows = {"keep": [row], "drop without a reason": [{**row, "decision": "drop", "reason": ""}]}

    class _Down(_Reporter):
        async def ask(self, turns: list[BaseMessage], *, call: str, what: str) -> AIMessage:
            raise RuntimeError("no answer")

    said = json.dumps({"sentences": rows.get(answers, [])})
    reporter = (_Down if answers == "no call" else _Reporter)(*[said] * 4)
    asyncio.run(
        ask_section_agreement(
            reporter,
            report,
            citable_ids=[e.id for e in held],
            evidence_texts=EntryTexts.from_ledger(held),
        )
    )
    (text,) = [p.text for p in passages_of(report, entries=held) if p.id == place]
    if BOTH_WRONG not in text:
        assert (place, answers) == ("conclusion", "keep")
        return
    assert text.count("The record says: ") == 1 and FACT in text
    assert (LISTED in text) is (answers != "no call")


def test_reading_a_long_sentence_stays_linear() -> None:
    def reading(size: int) -> Callable[[], None]:
        text = "It ran tool stop a, no file " * size + "44 times."

        def read() -> None:
            RecordReader(recorded_runs(LEDGER)).against(text)

        return read

    assert_ratio(reading(200), reading(2_000), 40, what="a tenfold sentence")
