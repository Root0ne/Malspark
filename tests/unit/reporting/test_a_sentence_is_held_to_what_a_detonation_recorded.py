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
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import pytest
from langchain_core.messages import AIMessage, BaseMessage

from malspark.analysis.detonation_record import not_listed_words, recorded_runs
from malspark.core.declared_reading import facts_record
from malspark.pipeline.triage_pack import PIPELINE, pack_block, pack_entries
from malspark.pipeline.validation import EntryTexts
from malspark.reporting.models import FileHashes, KeyFinding, MalwareReport, SampleIdentity
from malspark.reporting.recorded_kinds import RECORD_OTHERWISE_CODE, RecordReader
from malspark.reporting.section_agreement import ask_section_agreement, passages_of, prompt_text
from malspark.schemas.evidence import LedgerEntry
from tests.linear_cost import assert_ratio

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
        stop, share, every = (
            later.ran(c) for c in (("tool", "stop"), ("tool", "share"), ("tool",))
        )
        assert stop and share and every
        assert (stop.runs, stop.lines) == (40, 10)
        assert (share.runs, share.lines) == (4, 1)
        assert every.runs == 44
        assert later.ran(("tool", "start")) is None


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


@pytest.mark.parametrize(
    "sentence",
    [
        "The sandbox recorded no file writes, so the routine is a lead.",
        "The outcome is unknown because file telemetry was unavailable.",
        "File and network telemetry was unavailable in the sandbox.",
        "No file operations were recorded in detonation 2.",
        "The sandbox did not record any file activity.",
    ],
)
def test_a_denial_of_a_whole_kind_the_record_holds_is_read(sentence: str) -> None:
    assert _said(sentence) == [
        "the sandbox recorded 5 dropped files in detonation 2, though its report has no list of "
        "file operations"
    ]


@pytest.mark.parametrize(
    "sentence",
    [
        # Of something narrower than the kind.
        "The sandbox recorded no file writes under C:\\other.",
        "The import table names no registry-write API.",
        "No network flow to the host was recorded.",
        # Of the run that recorded none, and of a kind no run recorded.
        "Detonation 1 recorded no file writes.",
        "No network traffic was recorded in either run.",
        # Of the code, not of a record.
        "The routine makes no file changes.",
        # Already said beside it.
        "The sandbox recorded no file writes. The record says: it recorded 5 dropped files.",
    ],
)
def test_a_denial_that_is_true_or_of_something_else_is_left_alone(sentence: str) -> None:
    assert _said(sentence) == []


def test_a_denial_of_the_sample_s_own_rows_is_held_to_those_alone() -> None:
    outside = _run(1, ["tool look"], 0, in_tree=False)
    assert _said("The sandbox recorded no process activity of the sample.", outside) == []
    assert _said("The sandbox recorded no process activity.", outside) == [
        "the sandbox recorded 1 process in detonation 1"
    ]


FACT = (
    "in detonation 2 `tool stop` ran 40 times with 10 different command lines, and the other 4 "
    "runs of tool were of other commands"
)


@pytest.mark.parametrize(
    ("sentence", "fixed"),
    [
        (
            "It made 44 runs of `tool stop` over 11 service names.",
            "It made 40 runs of `tool stop` over 10 service names.",
        ),
        (
            "`tool stop <name>` (44 launches) came first.",
            "`tool stop <name>` (40 launches) came first.",
        ),
        ("It ran tool.exe stop 44 times.", "It ran tool.exe stop 40 times."),
        (
            "It ran tool stop <name> and tool share 44 and 4 times respectively.",
            "It ran tool stop <name> and tool share 40 and 4 times respectively.",
        ),
        # A number that is no sum of the record is not set by the platform.
        ("It made 55 runs of `tool stop`.", ""),
    ],
)
def test_a_command_s_number_of_runs_is_held_to_its_own_lines(sentence: str, fixed: str) -> None:
    (said,) = RecordReader(recorded_runs(LEDGER)).against(sentence)
    assert said.fact == FACT and said.cites == ("ev_0011",)
    assert said.fixed == fixed


@pytest.mark.parametrize(
    "sentence",
    [
        "It made 40 runs of `tool stop` over 10 service names.",
        "It ran tool.exe 44 times.",
        "It made about 42 runs of `tool stop`.",
        "It made 44 runs of `other stop`.",
        "`tool stop` and `tool share` ran 44 times.",
        "It holds 44 names for `tool stop`.",
    ],
)
def test_a_number_the_record_bears_out_or_no_number_of_runs_is_left_alone(sentence: str) -> None:
    assert _said(sentence) == []


def test_an_attack_procedure_is_held_to_the_record() -> None:
    reader = RecordReader(recorded_runs(LEDGER))
    rows = [
        {"procedure": "It reads 0x401000."},
        {"procedure": "The sandbox recorded no file writes."},
    ]
    (found,) = reader.procedure_violations({"procedures": rows})
    assert (found.code, found.path) == (RECORD_OTHERWISE_CODE, "procedures[1].procedure")
    assert "5 dropped files in detonation 2" in found.message and "ev_0012" in found.message
    assert reader.procedure_violations({"procedures": None}) == []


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


def _ask(report: MalwareReport, *rows: dict[str, Any]) -> list[str]:
    reporter = _Reporter(*[json.dumps({"sentences": list(rows)})] * 4)
    asyncio.run(
        ask_section_agreement(
            reporter,
            report,
            citable_ids=[e.id for e in LEDGER],
            evidence_texts=EntryTexts.from_ledger(LEDGER),
        )
    )
    return [finding.text for finding in report.key_findings]


def _answer(sentence: str, decision: str, **more: Any) -> dict[str, Any]:
    at = (DENIED, COUNTED, OTHER).index(sentence) + 1
    return {
        "passage": f"key_findings.{at}",
        "sentence": sentence,
        "sources": ["record.1"],
        "decision": decision,
        **more,
    }


class TestTheAgreementQuestion:
    def test_the_sentence_is_asked_with_the_fact_it_is_about(self) -> None:
        passages = passages_of(_report(DENIED, COUNTED, OTHER), entries=LEDGER)
        facts = {p.id: p.text for p in passages if p.id.startswith("record.")}
        assert list(facts) == ["record.1", "record.2"] and facts["record.2"] == FACT
        prompt = prompt_text(passages)
        assert "each of these says otherwise than what the detonations recorded" in prompt
        assert "(record.1)" in prompt and "(record.2)" in prompt

    def test_what_no_answer_changed_is_set_to_the_record(self) -> None:
        denied, counted, other = _ask(_report(DENIED, COUNTED, OTHER))
        assert denied.startswith("The outcome is unknown because file telemetry was unavailable")
        assert "The record says: the sandbox recorded 5 dropped files in detonation 2" in denied
        assert counted.startswith(
            "The second run shows 40 runs of `tool stop` over 10 service names"
        )
        assert "The record says" not in counted
        assert other.startswith("It is a console program")

    def test_a_keep_does_not_leave_it_standing(self) -> None:
        kept = _answer(DENIED, "keep", reason="x")
        assert "The record says: the sandbox recorded 5" in _ask(_report(DENIED), kept)[0]

    def test_a_rewrite_that_says_it_again_is_not_taken(self) -> None:
        again = "The sandbox recorded no file writes [ev_0012]."
        (text,) = _ask(_report(DENIED), _answer(DENIED, "rewrite", rewrite=again))
        assert again not in text and "The record says: the sandbox recorded 5" in text

    def test_a_rewrite_on_the_fact_is_put_in(self) -> None:
        right = "The sandbox recorded 5 dropped files in detonation 2 [ev_0012][ev_0015]."
        (text,) = _ask(_report(DENIED), _answer(DENIED, "rewrite", rewrite=right))
        assert text.startswith("The sandbox recorded 5 dropped files in detonation 2")
        assert "telemetry" not in text and "The record says" not in text


def test_reading_a_long_sentence_stays_linear() -> None:
    def reading(size: int) -> Callable[[], None]:
        text = "It ran tool stop a, no file " * size + "44 times."

        def read() -> None:
            RecordReader(recorded_runs(LEDGER)).against(text)

        return read

    assert_ratio(reading(200), reading(2_000), 40, what="a tenfold sentence")
