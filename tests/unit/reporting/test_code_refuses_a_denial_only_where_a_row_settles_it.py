"""Code refuses a denial only where a row of the cited entry settles it.

Two forms of a denied clause can be settled so: that a value is shown in what was read, by a row
holding it, and that something was run, by a process of the sample's tree whose command is of
it. Every other denial of an act, and one narrowed to a run, a time or a place, is printed as
the model wrote it, whatever word of the act or value a row holds. Each case is a whole round of
the agreement question. Every name, value and id here is made up.
"""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime
from typing import Any

import pytest

from malspark.pipeline.validation import EntryTexts
from malspark.reporting.entry_denials import certain_denials, rows_against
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

FOLDER = r"C:\ProgramData\qlt"
DROPPED = rf"{FOLDER}\relay.bin"
PROGRAM = rf"{FOLDER}\relay.exe"
SKIPS = "The sample adds {} exclusions with Add-IndexSkip -SkipFolder [ev_0001]."


def _entry(number: int, answer: Any, args: dict[str, Any] | None = None) -> LedgerEntry:
    text = answer if isinstance(answer, str) else json.dumps(answer)
    return LedgerEntry(id=f"ev_{number:04d}", tool="some_list", args=args or {}, output=text)


def _items(in_tree: bool = True, **fields: Any) -> dict[str, Any]:
    return {"items": [{"pid": 4711, **fields, "sample_process_tree": in_tree}]}


def _ran(command: str, **more: Any) -> dict[str, Any]:
    return _items(command_line=command, **more)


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


# Per case: what the sentence says, the rewrite, a true denial, and the entry's answer.
TRUE_DENIALS = {
    "a stored string": (
        "The sample writes relaydrv.sys to disk and loads it as a driver [ev_0001].",
        "relaydrv.sys is a string of the file [ev_0001]; no write or load of relaydrv.sys was "
        "recorded in the run [ev_0002].",
        {"strings": ["relaydrv.sys", "WriteRelay"]},
    ),
    "a stored path": (
        f"The sample writes its payload to {DROPPED} and starts it [ev_0001].",
        f"The path {DROPPED} is a string of the file [ev_0001]; no write to {DROPPED} was "
        "recorded in the run [ev_0002].",
        {"strings": [DROPPED, "quiet"]},
    ),
    "the echo of the search": (
        "The sample adds entries with Add-IndexSkip [ev_0001].",
        "Add-IndexSkip is stored text; the search found no process that ran Add-IndexSkip "
        "[ev_0001].",
        {"contains": "Add-IndexSkip", "matched": 0, "items": []},
    ),
    "a row of another process": (
        "The sample sets RelayHostStart to 4 in the registry [ev_0001].",
        "The sample did not set RelayHostStart; relayhost.exe, outside its tree, did [ev_0001].",
        _items(False, image="relayhost.exe", operation="set", value="RelayHostStart"),
    ),
    "a run of another process": (
        "The sample starts relay.exe [ev_0001].",
        "The updater starts its copy, and relay.exe was never executed in the run [ev_0001].",
        _items(False, command_line=PROGRAM),
    ),
    "a write by another process": (
        "The sample writes relay.bin to disk [ev_0001].",
        "The sample did not write relay.bin; svchost.exe outside its tree wrote it [ev_0001].",
        _items(False, image="svchost.exe", operation="write", path=DROPPED),
    ),
    "an open by another process": (
        f"The sample opens {DROPPED} from its own process (pid 4711) [ev_0001].",
        "A system process outside the sample's tree opened the file; the sample was not seen to "
        "open it [ev_0001].",
        _items(False, image="relayhost.exe", path=DROPPED),
    ),
    "a row saying it failed": (
        "The sample starts the service RelayHostSvc [ev_0001].",
        "The sample asks for RelayHostSvc, but RelayHostSvc was not started: the call returned "
        "error 1058 [ev_0001].",
        _ran("StartService RelayHostSvc", result="FAILED 1058"),
    ),
    "a start that was refused": (
        "The sample starts relay.exe [ev_0001].",
        "The start was refused, and relay.exe was never executed in the run [ev_0001].",
        _ran(PROGRAM, status="STATUS_ACCESS_DENIED"),
    ),
    "a program that did not load": (
        "The sample starts relay.exe [ev_0001].",
        "The loader gave up, and relay.exe was never executed in the run [ev_0001].",
        _ran(PROGRAM, exit_code="0xC0000135"),
    ),
    "a status saying it was not found": (
        f"The sample reads its settings from {DROPPED} [ev_0001].",
        f"The sample asks for {DROPPED}, but {DROPPED} was not read [ev_0001].",
        _items(operation="read", path=DROPPED, status="STATUS_OBJECT_NAME_NOT_FOUND"),
    ),
    "a connection refused": (
        "The sample connects to relayhost.example [ev_0001].",
        "The sample asks for relayhost.example, but no connection to relayhost.example was "
        "established [ev_0001].",
        _items(host="relayhost.example", operation="connect", result="CONNECTION_REFUSED"),
    ),
    "a connection timed out": (
        "The sample connects to relayhost.example on port 48213 [ev_0001].",
        "No connection to port 48213 was completed [ev_0001] [ev_0002].",
        _items(operation="connect", port=48213, status="SYN sent, timed out"),
    ),
    "no further connection": (
        "The sample connects to port 48213 again and again [ev_0001].",
        "The sample connects once; no further connection to port 48213 was recorded [ev_0001].",
        _items(operation="connect", port=48213),
    ),
    "a value read and not changed": (
        r"The sample changes HKLM\Software\Relay\Host [ev_0001].",
        r"The sample reads the key; no change of HKLM\Software\Relay\Host was recorded [ev_0001].",
        _items(operation="RegQueryValue", path=r"HKLM\Software\Relay\Host"),
    ),
    "a path holding the word of an act": (
        r"The sample changes HKCU\Software\Internet Settings\ProxyRelay [ev_0001].",
        "The sample only reads the value; no change of ProxyRelay was recorded [ev_0001].",
        _items(operation="RegQueryValue", path=r"HKCU\Software\Internet Settings\ProxyRelay"),
    ),
    "a key holding the word of an act": (
        "The sample sets ProxyRelayEnable in the registry [ev_0001].",
        "The sample queries it, and ProxyRelayEnable was not set in the run [ev_0001] [ev_0002].",
        _items(operation="RegQueryValue", path=r"HKCU\Internet Settings", value="ProxyRelayEnable"),
    ),
    "a folder of downloads": (
        "The sample downloads relaypkg.zip [ev_0001].",
        "No download of relaypkg.zip was recorded; the sample opens it from disk [ev_0001].",
        _items(operation="CreateFile", path=r"C:\Users\Admin\Downloads\relaypkg.zip"),
    ),
    "a folder of installers": (
        "The sample installs relaydrv.sys as a driver [ev_0001].",
        "The sample reads relaydrv.sys; no installation of relaydrv.sys was recorded [ev_0001].",
        _items(operation="ReadFile", path=r"C:\Windows\Installer\relaydrv.sys"),
    ),
    "a file opened, not encrypted": (
        "The sample encrypts relaydata.docx [ev_0001].",
        "relaydata.docx was opened but not encrypted [ev_0001] [ev_0002].",
        _items(operation="CreateFile", path=r"C:\Users\Admin\relaydata.docx"),
    ),
    "a service created, not started": (
        "The sample installs and starts the service RelayHostSvc [ev_0001].",
        "The sample creates the service, but RelayHostSvc was not started in the run [ev_0001].",
        _ran(rf"sc create RelayHostSvc binPath= {PROGRAM}"),
    ),
    "a task registered, its program not run": (
        "The sample runs relay.exe from a scheduled task [ev_0001].",
        "The sample registers a task, while relay.exe was never executed in the run [ev_0001].",
        _ran(f"schtasks /create /tn Relay /tr {PROGRAM} /sc onstart"),
    ),
    "a file deleted, not run": (
        "The sample starts relay.exe [ev_0001].",
        "The sample deletes the file; no execution of relay.exe was recorded [ev_0001].",
        _ran(f"cmd /c del {PROGRAM}"),
    ),
    "a command stored to run later": (
        "The sample starts relay.exe [ev_0001].",
        "The entry is stored, but relay.exe was never executed in the run [ev_0001].",
        {"items": [{"task": "Relay", "command_line": PROGRAM, "sample_process_tree": True}]},
    ),
    "a program named, not seen as a process": (
        "The sample drops relay.exe and runs it [ev_0001].",
        "The task names the program, but relay.exe was not seen in the records read [ev_0001].",
        _ran(f"schtasks /create /tn Relay /tr {PROGRAM}"),
    ),
    "one of two runs, a sighting": (
        "The sample writes relay.bin in both detonations [ev_0001].",
        "The sample writes the file in the first detonation; relay.bin was not observed in the "
        "second run [ev_0001] [ev_0002].",
        _items(operation="write", path=DROPPED, task="behavioral1"),
    ),
    "one of two runs, a write": (
        "The sample writes relay.bin in both detonations [ev_0001].",
        "The sample writes the file in the first detonation; relay.bin was not written in the "
        "second run [ev_0001] [ev_0002].",
        _items(operation="write", path=DROPPED, task="behavioral1"),
    ),
    "one of two runs, told before": (
        "The sample starts relay.exe in both detonations [ev_0001].",
        "The second detonation ends early, and relay.exe was never executed in the run [ev_0001].",
        _ran(PROGRAM, task="behavioral1"),
    ),
    "one of two systems": (
        "The sample starts relay.exe on both systems [ev_0001].",
        "On Windows 7 the loader stops, and relay.exe was never executed in the run [ev_0001].",
        _ran(PROGRAM),
    ),
    "an account": (
        "The sample starts relay.exe as SYSTEM [ev_0001].",
        "It starts as the user, and relay.exe was never executed as SYSTEM [ev_0001].",
        _ran(PROGRAM),
    ),
    "an exception": (
        "The sample starts relay.exe [ev_0001].",
        "relay.exe was never executed in the run, except as a copy of the launcher [ev_0001].",
        _ran(PROGRAM),
    ),
    "who started it": (
        "The sample starts relay.exe itself [ev_0001].",
        "relay.exe was not started by the sample but by its child [ev_0001].",
        _ran(PROGRAM),
    ),
    "code read, not a run": (
        "The sample starts relay.exe [ev_0001].",
        "The routine builds the path, and relay.exe is not started in the listings read [ev_0001].",
        _ran(PROGRAM),
    ),
    "an option not given": (
        "The sample starts relay.exe with --purge [ev_0001].",
        "It starts without it; relay.exe with --purge was never executed in the run [ev_0001].",
        _ran(f"{PROGRAM} --keep"),
    ),
    "an option of another program": (
        "The sample runs relay.exe with --purge [ev_0001].",
        "Another program takes it, and --purge was never executed in the run [ev_0001].",
        _ran("other.exe --purge"),
    ),
    "a cmdlet printed": (
        "The sample runs Add-IndexSkip [ev_0001].",
        "The shell prints the text, and Add-IndexSkip was never executed in the run [ev_0001].",
        _ran('shell -Command "echo Add-IndexSkip"'),
    ),
    "a cmdlet in a branch": (
        "The sample runs Add-IndexSkip [ev_0001].",
        "The branch was not taken, and no execution of Add-IndexSkip was recorded [ev_0001].",
        _ran('shell -Command "if (Test-Path q) { Add-IndexSkip }"'),
    ),
    "a cmdlet that reads": (
        "The sample changes the skip list with Get-IndexSkip [ev_0001].",
        "It reads the skip list, but no execution of a skip change was recorded [ev_0001].",
        _ran('shell -Command "Get-IndexSkip"'),
    ),
    "an option's word that is no change": (
        "The sample changes the execution policy with -ExecutionPolicy Bypass [ev_0001].",
        "It holds for one process, and no execution of a policy change was recorded [ev_0001].",
        _ran("shell -ExecutionPolicy Bypass -File q.ps1"),
    ),
    "a change of another kind": (
        "The sample adds a folder exclusion with Add-IndexSkip -SkipFolder and a process "
        "exclusion with -SkipProcess [ev_0001].",
        "It adds one entry, but no execution of a process exclusion change was recorded [ev_0001].",
        _ran('shell -Command "Add-IndexSkip -SkipFolder q"'),
    ),
    "a change of one of two products": (
        SKIPS.format("Scanner and Firewall skip"),
        "It adds one entry, but no execution of a firewall skip change was recorded [ev_0001].",
        _ran('shell -Command "Add-IndexSkip -SkipFolder q"'),
    ),
    "a task deleted again": (
        "The sample keeps the task RelayUpdTask on the host for persistence [ev_0001].",
        "The sample deletes it again, so RelayUpdTask was not left on the host [ev_0001].",
        _ran("schtasks /create /tn RelayUpdTask"),
    ),
    "a word no act is known by": (
        "The sample writes relay.bin and hides it [ev_0001].",
        "The sample writes a file; relay.bin was not hidden [ev_0001] [ev_0002].",
        _items(operation="WriteFile", path=DROPPED),
    ),
    "a property": (
        "The sample drops relaydrv.sys, a signed driver [ev_0001].",
        "The sample leaves a driver file; relaydrv.sys is not signed [ev_0001] [ev_0002].",
        _items(operation="CreateFile", path=rf"{FOLDER}\relaydrv.sys"),
    ),
    "not shown to do something": (
        "The sample sets RelayHostStart so that it survives a restart [ev_0001].",
        "The sample writes a value; RelayHostStart was not shown to survive a restart [ev_0001].",
        _items(operation="RegSetValue", value="RelayHostStart"),
    ),
    "not named beside another": (
        "The sample reads RelayMachineGuid to detect a virtual machine [ev_0001].",
        "It reads the value, but RelayMachineGuid is not compared with any machine name [ev_0001].",
        _items(operation="RegQueryValue", value="RelayMachineGuid"),
    ),
    "not decoded": (
        "The sample decodes the name RelayHostSvc at run time [ev_0001].",
        "RelayHostSvc is not decoded at run time; it stands in the file as plain text [ev_0001].",
        "RelayHostSvc: not decoded, plain text at 0x4010a0",
    ),
    "a longer name": (
        "The sample writes relay.bin [ev_0001].",
        "A longer name is listed, and relay.bin is not shown in the records read [ev_0001].",
        _items(path=f"{DROPPED}.tmp"),
    ),
    "a folder of listed files": (
        f"The sample writes to {FOLDER} [ev_0001].",
        f"Files under it are listed, and {FOLDER} is not shown in the listings read [ev_0001].",
        _items(path=PROGRAM),
    ),
    "the data of a value": (
        "The sample sets RelayHostStart to 4 [ev_0001].",
        "It is set, but the data of RelayHostStart is not shown in the records read [ev_0001].",
        _items(operation="RegSetValue", value="RelayHostStart"),
    ),
    "names of another kind": (
        "The sample writes values RelayA1x and RelayB1x under its key [ev_0001].",
        "It writes two values, but the key names are not shown in the records read [ev_0001].",
        {"items": [{"value": "RelayA1x"}, {"value": "RelayB1x"}]},
    ),
    "a family's name, which is the judge's": (
        "The sample belongs to the GreyWren family [ev_0001].",
        "One label names GreyWren [ev_0001]; the GreyWren family is not established.",
        _items(name="Family: GreyWren"),
    ),
    "what the rewrite affirms beside its denial": (
        "It checks for analysis environments by reading GetRelayTick for timing [ev_0001].",
        "No product name is cited and the routine that reads GetRelayTick uses it as an entropy "
        "input [ev_0001] [ev_0002].",
        {"rules": [{"rule": "check time by GetRelayTick"}]},
    ),
    "an address left out": (
        "The sample resolves a function at run time, by parsing exports at 0x5e5a0 [ev_0001].",
        "The sample resolves a function at run time; of 24,677 candidates none named a library "
        "function [ev_0001] [ev_0002].",
        {"rules": [{"rule": "parse exports", "at": "0x5e5a0"}]},
    ),
}


@pytest.mark.parametrize("case", TRUE_DENIALS)
def test_a_denial_no_row_settles_is_printed_as_written(case: str) -> None:
    said, rewrite, first = TRUE_DENIALS[case]
    args = {"contains": first["contains"]} if "contains" in first else None
    assert _printed(said, rewrite, first, args=args) == rewrite


# Denials of an act no row can settle by its form alone: false, and left to the question that
# shows the model the rows.
@pytest.mark.parametrize(
    ("said", "rewrite", "first"),
    [
        (
            "The sample writes relay.bin to disk [ev_0001].",
            "No write of relay.bin was recorded in the run [ev_0001] [ev_0002].",
            _items(operation="WriteFile", path=DROPPED),
        ),
        (
            f"The sample adds an exclusion for {DROPPED} [ev_0001].",
            f"The text is stored [ev_0001], but no exclusion for {DROPPED} was executed [ev_0002].",
            _ran(f"shell add-exclusion {DROPPED}"),
        ),
        (
            "The host list shows the write into its child (4711 to 4880) [ev_0001].",
            "The host list shows a write, not one into its child (4711 to 4880) [ev_0001].",
            _items(target=4880, operation="WriteRelayMemory"),
        ),
        (
            "The sample stops RelayHostSvc [ev_0001].",
            "No stop of RelayHostSvc was recorded [ev_0001] [ev_0002].",
            _ran("net stop RelayHostSvc"),
        ),
    ],
)
def test_a_denial_of_another_act_is_not_decided_by_code(
    said: str, rewrite: str, first: Any
) -> None:
    assert _printed(said, rewrite, first) == rewrite


NOT_RUN = "The name is stored [ev_0001], {} [ev_0002]."


@pytest.mark.parametrize(
    ("said", "rewrite", "first"),
    [
        (
            "The sample starts relay.exe [ev_0001].",
            NOT_RUN.format("and relay.exe was never executed in the run"),
            _ran(f"{PROGRAM} -q"),
        ),
        (
            f'The sample runs "{PROGRAM}" [ev_0001].',
            NOT_RUN.format(f'while "{PROGRAM}" was never executed'),
            _ran(f'"{PROGRAM}" -q'),
        ),
        # A path the answer writes with its backslashes doubled is the one the row holds.
        (
            f"The sample runs {PROGRAM} [ev_0001].".replace("\\", "\\\\"),
            f"No execution of {PROGRAM} was recorded [ev_0001].".replace("\\", "\\\\"),
            _ran(PROGRAM),
        ),
        (
            "The sample runs relay.exe with --purge [ev_0001].",
            NOT_RUN.format("but no run of relay.exe with --purge was recorded in the run"),
            _ran(f"{PROGRAM} --purge"),
        ),
        (
            "The sample runs Add-IndexSkip -SkipFolder [ev_0001].",
            NOT_RUN.format("but Add-IndexSkip -SkipFolder was not seen to run"),
            _ran('shell -Command "Add-IndexSkip -SkipFolder" q'),
        ),
        (
            SKIPS.format("scanner skip"),
            NOT_RUN.format("but no execution of a scanner skip change appears in the records read"),
            _ran('shell -Command "Add-IndexSkip -SkipFolder q"'),
        ),
        (
            "The sample writes RelayHostStart [ev_0001].",
            "It writes a value; RelayHostStart is not named in the listings read [ev_0001].",
            _items(operation="RegSetValue", value="RelayHostStart"),
        ),
        (
            "The sample writes start values GreenKeyA and BlueKeyB [ev_0001].",
            "It writes values, but the start value names are not shown in the records read "
            "[ev_0001].",
            {"items": [{"value": "GreenKeyA"}, {"value": "BlueKeyB"}]},
        ),
    ],
)
def test_a_denied_run_or_sighting_a_row_shows_is_refused(
    said: str, rewrite: str, first: Any
) -> None:
    assert _printed(said, rewrite, first) == said


def test_a_sighting_is_settled_only_by_an_entry_its_denial_speaks_of() -> None:
    (denial,) = certain_denials("RelayHostStart is not named in the listings read [ev_0002].")
    held, affirmed = _entry(1, _items(value="RelayHostStart")), {"RelayHostStart": "it"}
    assert not rows_against(denial, "ev_0001", held, affirmed)[1]
    assert rows_against(denial, "ev_0002", held, affirmed)[1]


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


def test_the_readers_of_a_denial_cost_what_their_text_is_long() -> None:
    for text in (
        "no execution of a relay skip change ",
        "the a b c names are not shown ",
        "relay.exe and tool.exe was never run in the run and ",
        "<1> and -q with ",
    ):
        assert_scales_grown(lambda n, text=text: text * n, 100, certain_denials)
    denial = certain_denials("relay.exe with --purge was never executed.")[0]
    for command in ("relay.exe --purge ", "shell -c Add-A; Add-B -q | ", "blocked "):
        assert_scales_grown(
            lambda n, command=command: _entry(1, _ran("relay.exe " + command * n)),
            50,
            lambda entry: rows_against(denial, "ev_0001", entry, {"relay.exe": "it"}),
        )
