"""An entry holding a value settles a denial about it only where a row shows the act denied.

A rewrite is refused for denying what the entry its sentence cites shows. The value standing
in the entry is not enough: it may be one of a list of stored strings, the echo of the call
that searched for it, a row of another process, or a row saying that the act failed. Nor is
what a rewrite affirms beside its denial denied, nor an address it only leaves out. Each case
is a whole round of the agreement question. Every name, value and id here is made up.
"""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime
from typing import Any

import pytest

from malspark.pipeline.validation import EntryTexts
from malspark.reporting.models import (
    FileHashes,
    FlowStep,
    MalwareReport,
    SampleIdentity,
    TechnicalAnalysis,
    TechnicalSubsection,
)
from malspark.reporting.section_agreement import ask_section_agreement
from malspark.schemas.evidence import LedgerEntry
from tests.linear_cost import assert_scales_grown
from tests.unit.reporting.test_a_rewrite_never_denies_what_the_cited_entry_holds import (
    ON,
    _Reporter,
    _row,
)

DROPPED = r"C:\ProgramData\qlt\relay.bin"


def _entry(number: int, answer: Any, args: dict[str, Any] | None = None) -> LedgerEntry:
    text = answer if isinstance(answer, str) else json.dumps(answer)
    return LedgerEntry(id=f"ev_{number:04d}", tool="some_list", args=args or {}, output=text)


def _items(in_tree: bool = True, **fields: Any) -> dict[str, Any]:
    return {"items": [{"pid": 4711, **fields, "sample_process_tree": in_tree}]}


def _printed(
    said: str,
    rewrite: str,
    first: Any,
    *,
    args: dict[str, Any] | None = None,
    section: str = "No such act was recorded in the run [ev_0002].",
    sources: tuple[str, ...] = (ON,),
) -> str:
    """What a round prints of ``said``, a step citing the entry ``first``, where both answers
    give ``rewrite`` for it."""
    entries = EntryTexts.from_ledger(
        [
            _entry(1, first, args),
            _entry(2, {"files": [], "matched": 0}),
            _entry(3, "a plain listing\nof two lines"),
            _entry(4, {"packets": 12}),
            _entry(5, {"rows": ["one", "two"]}),
            _entry(6, {"sections": 5}),
        ]
    )
    report = MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="c" * 64), file_name="sample.exe"),
        verdict="Malware",
        generated_at=datetime(2026, 1, 1, tzinfo=UTC),
        technical_analysis=TechnicalAnalysis(
            execution_flow=[FlowStep(order=1, action=said, evidence_refs=["ev_0001"])],
            evasion_antiforensics=TechnicalSubsection(
                title="Evasion", body=section, evidence_refs=["ev_0001", "ev_0002"]
            ),
        ),
    )
    answer = {"sentences": [_row("execution_flow.1", said, rewrite, *sources)]}
    asyncio.run(
        ask_section_agreement(
            _Reporter(answer, answer),
            report,
            citable_ids=list(entries.texts),
            evidence_texts=entries,
        )
    )
    assert report.technical_analysis is not None
    return report.technical_analysis.execution_flow[0].action


@pytest.mark.parametrize(
    ("said", "rewrite", "first", "args"),
    [
        pytest.param(
            "The sample writes relaydrv.sys to disk and loads it as a driver [ev_0001].",
            "relaydrv.sys is a string of the file [ev_0001]; no write or load of relaydrv.sys "
            "was recorded in the run [ev_0002].",
            {"strings": ["relaydrv.sys", "WriteRelay"]},
            None,
            id="a stored string",
        ),
        pytest.param(
            "The sample adds entries with Add-IndexSkip [ev_0001].",
            "Add-IndexSkip is stored text; the search found no process that ran Add-IndexSkip "
            "[ev_0001].",
            {"contains": "Add-IndexSkip", "matched": 0, "items": []},
            {"contains": "Add-IndexSkip"},
            id="the echo of the search",
        ),
        pytest.param(
            "The sample sets RelayHostStart to 4 in the registry [ev_0001].",
            "The sample did not set RelayHostStart; relayhost.exe, outside its tree, did "
            "[ev_0001].",
            _items(False, image="relayhost.exe", operation="set", value="RelayHostStart"),
            None,
            id="a row of another process",
        ),
        pytest.param(
            "The sample starts the service RelayHostSvc [ev_0001].",
            "The sample asks for RelayHostSvc, but RelayHostSvc was not started: the call "
            "returned error 1058 [ev_0001].",
            _items(command_line="StartService RelayHostSvc", result="FAILED 1058"),
            None,
            id="a row saying it failed",
        ),
        pytest.param(
            f"The sample reads its settings from {DROPPED} [ev_0001].",
            f"The sample asks for {DROPPED}, but {DROPPED} was not read [ev_0001].",
            _items(operation="read", path=DROPPED, status="STATUS_OBJECT_NAME_NOT_FOUND"),
            None,
            id="a status saying it was not found",
        ),
        pytest.param(
            r"The sample changes HKLM\Software\Relay\Host [ev_0001].",
            r"The sample reads the key; no change of HKLM\Software\Relay\Host was recorded "
            "[ev_0001].",
            _items(operation="RegQueryValue", path=r"HKLM\Software\Relay\Host"),
            None,
            id="another act on the value",
        ),
        pytest.param(
            "The sample belongs to the GreyWren family [ev_0001].",
            "One label names GreyWren [ev_0001]; the GreyWren family is not established.",
            _items(name="Family: GreyWren"),
            None,
            id="a family's name, which is the judge's",
        ),
        pytest.param(
            "It checks for analysis environments by reading GetRelayTick for timing [ev_0001].",
            "No product name is cited and the routine that reads GetRelayTick uses it as an "
            "entropy input [ev_0001] [ev_0002].",
            {"rules": [{"rule": "check time by GetRelayTick"}]},
            None,
            id="what the rewrite affirms beside its denial",
        ),
        pytest.param(
            "The sample resolves a function at run time, by parsing exports at 0x5e5a0 [ev_0001].",
            "The sample resolves a function at run time; of 24,677 candidates none named a "
            "library function [ev_0001] [ev_0002].",
            {"rules": [{"rule": "parse exports", "at": "0x5e5a0"}]},
            None,
            id="an address left out",
        ),
    ],
)
def test_a_rewrite_the_entry_does_not_speak_against_stands(
    said: str, rewrite: str, first: Any, args: dict[str, Any] | None
) -> None:
    assert _printed(said, rewrite, first, args=args) == rewrite


@pytest.mark.parametrize(
    ("said", "rewrite", "first"),
    [
        # A drive's colon ends no clause: the denial names the path.
        (
            f"The sample adds an exclusion for {DROPPED} [ev_0001].",
            f"The text is stored [ev_0001], but no exclusion for {DROPPED} was executed [ev_0002].",
            _items(command_line=f"shell add-exclusion {DROPPED}"),
        ),
        # A path the answer writes with its backslashes doubled is the one the row holds.
        (
            f"The sample adds an exclusion for {DROPPED} [ev_0001].".replace("\\", "\\\\"),
            f"No exclusion for {DROPPED} was executed [ev_0001] [ev_0002].".replace("\\", "\\\\"),
            _items(command_line=f"shell add-exclusion {DROPPED}"),
        ),
        (
            "The host list shows the write into its child (4711 to 4880) [ev_0001].",
            "The host list shows a write, not one into its child (4711 to 4880) [ev_0001].",
            _items(target=4880, operation="WriteRelayMemory"),
        ),
    ],
)
def test_a_rewrite_denying_what_a_row_records_is_refused(
    said: str, rewrite: str, first: Any
) -> None:
    assert _printed(said, rewrite, first) == said


def test_a_sibling_is_refused_for_the_refuted_denial_alone() -> None:
    from tests.unit.reporting.test_a_rewrite_never_denies_what_the_cited_entry_holds import (
        CLOSING,
        CLOSING_DENYING,
        KEY,
        SAID,
        _round,
        _texts,
    )

    quiet = "It was not seen to send a packet to any host"
    said = {"sentences": [
        _row("conclusion", CLOSING, CLOSING_DENYING, ON),
        _row("execution_flow.1", SAID, f"{SAID[:-11]}; {quiet} [ev_0001] [ev_0002].", ON),
        _row("key_findings.1", KEY, f"{KEY[:-11]}; {quiet} [ev_0001] [ev_0002].", ON),
    ]}  # fmt: skip
    said["sentences"][0]["rewrite"] = f"{CLOSING_DENYING[:-1]}; {quiet} [ev_0001] [ev_0002]."
    report, _reporter, _done = _round(said, said)
    key, step, closing = _texts(report)
    assert closing == CLOSING and quiet in key and quiet in step


def test_the_readers_of_an_act_cost_what_their_text_is_long() -> None:
    from malspark.reporting.shown_acts import acts_of, says_it_failed, shows_acts

    assert_scales_grown(lambda n: "was not seen to run or write the relay " * n, 100, acts_of)
    fields = [("command_line", "shell not a relay write ")]
    assert_scales_grown(
        lambda n: [(k, v * n) for k, v in fields],
        100,
        lambda row: (shows_acts(row, "relay", {"write"}), says_it_failed(row, "relay")),
    )
