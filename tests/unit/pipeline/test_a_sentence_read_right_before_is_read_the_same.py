"""Sentences whose reading stands whatever forms the readers learn: each with its answer.

A reader that learns a new form of denial, confirmation or place must answer
these as it does now. The tables call only the readers' own entry points, and
hold no sentence whose reading a new form is meant to change. Every address,
name and value is made up for the test.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.pipeline.validation import (
    CapabilityGrounding,
    EntryTexts,
    drop_ungrounded_indicators,
    ledger_absence_contradictions,
    misstated_entry_contents,
    network_values_in,
    technique_sources,
    ungrounded_capabilities,
    validate_verdict_bundle,
)
from malspark.reporting.absence_answers import failure_counts
from malspark.reporting.models import (
    CapabilityCell,
    FileHashes,
    MalwareReport,
    SampleIdentity,
    StaticAnalysis,
)
from malspark.reporting.prose_decisions import _doubted
from malspark.reporting.renderers.layout import ANALYST
from malspark.reporting.renderers.markdown import MarkdownRenderer
from malspark.reporting.section_agreement import _unread_addresses
from malspark.schemas.evidence import LedgerEntry, build_entry
from malspark.schemas.isr_models import AgentISR, ClaimEvidence
from malspark.schemas.stix_models import Bundle, Indicator

# A run that was read and establishes no capability.
NOTHING = CapabilityGrounding(evidence_text="the file has four sections.")
DIGEST = "0123456789abcdef" * 4


@pytest.mark.parametrize(
    "sentence",
    [
        "T1055 is unconfirmed, while T1071 was confirmed by the PCAP.",
        "T1055 is a candidate; a sandbox run would confirm it.",
        "T1055 is a candidate that would be confirmed by a memory dump.",
        "T1055 is a candidate; confirming it needs a sandbox run.",
        "T1055 is a candidate, and the sandbox confirmed it absent.",
        "T1055 is a candidate, confirmed only in a test.",
        "T1055 is unconfirmed; the sandbox log confirms this.",
        "T1055 was unconfirmed; the sandbox log confirms this.",
        "T1055 was unconfirmed, and the sandbox log confirms it.",
        "T1055 is a candidate, based on the import table, verified by pefile.",
        "T1055 was a candidate, based on the import table and verified by pefile.",
        "T1055 was a candidate, based on the import table; pefile confirmed it.",
        "T1055 was a candidate on the import table, and verified by pefile.",
        "T1055 was a candidate in the import table, and verified by pefile.",
        "T1055 was a candidate in the import table, and pefile confirmed it.",
        "T1055 was a candidate in the string list, then verified by the parser.",
        "T1055 was a candidate for its import CreateRemoteThread, and verified by pefile.",
        "T1055 was a candidate, based on the import table; the sandbox confirmed T1055.",
        "T1055 was a candidate, and the sandbox confirmed it, which was wrong.",
        "T1055 was a candidate, and the sandbox confirmed it for another sample.",
        "T1055 was a candidate, and the sandbox partly confirmed it.",
        "T1055 was a candidate, then confirmed by the sandbox to be a false positive.",
        "T1055 was a candidate. The sandbox confirmed it.",
        # The confirmation is weak, comes from elsewhere, or is taken back.
        "T1055 was a candidate, but the sandbox confirmed it with low confidence.",
        "T1055 was a candidate, and the peer confirmed it on imports alone.",
        "T1055 was a candidate, then confirmed by one analyst alone.",
        "T1055 was a candidate, then confirmed by the vendor report alone.",
        "T1055 was a candidate, then confirmed by an unverified rule.",
        "T1055 was a candidate, then confirmed by mistake.",
        "T1055 was a candidate, then confirmed by a failed run.",
        "T1055 was a candidate, but no sandbox confirmed it.",
        "T1055 was a candidate, then confirmed. The judge rejected it.",
        "The peer claims T1055 was a candidate, then confirmed by the sandbox.",
        # So is one a quoted word qualifies.
        'T1055 was a candidate, then confirmed "by mistake".',
        'T1055 was a candidate, but the sandbox "almost" confirmed it.',
        'T1055 was a candidate, then "wrongly" confirmed by the judge.',
        "T1055 was a candidate, then confirmed by the sandbox `for another sample`.",
        'T1055 was a candidate, then confirmed by the sandbox "with low confidence".',
        'T1055 was a candidate, then confirmed by the "vendor" analyst.',
    ],
)
def test_a_doubt_no_confirmation_answers_is_marked(sentence: str) -> None:
    assert _doubted(sentence, {"T1055", "T1071"}) == ["T1055"]


@pytest.mark.parametrize(
    "sentence",
    [
        "T1055 was a candidate until the sandbox confirmed it.",
        "T1055 was confirmed by the sandbox.",
    ],
)
def test_a_technique_called_confirmed_is_not(sentence: str) -> None:
    assert _doubted(sentence, {"T1055", "T1071"}) == []


@pytest.mark.parametrize(
    "sentence",
    [
        # The denial is of something else beside the capability.
        "Victims cannot detect the data exfiltration.",
        "Defenders cannot block its command and control.",
        "Neither the firewall nor the AV stopped the data exfiltration.",
        "It needs no loader, nor does it need a network for data exfiltration.",
        "Persistence cannot be removed without admin rights.",
        "Data exfiltration cannot be observed by the user.",
        "Data exfiltration: not detected by antivirus.",
        "Victims cannot find the keylogger.",
        "The user cannot observe the data exfiltration.",
        "The victims, unable to find the keylogger, reinstall.",
        "Unable to find the keylogger, victims reinstall.",
        "The victims have neither antivirus nor encryption.",
        "The victim cannot perform backups after encryption.",
        "Persistence cannot be shown.",
        "Persistence cannot be established without admin rights.",
        # The denial is of the file it names, not of what the sample then does.
        "The sample does not import ws2_32.dll and exfiltrates data through WinHTTP.",
        "It does not touch cmd.exe and injects code into explorer.exe.",
        "It does not touch cmd.exe, it injects code into explorer.exe.",
        "The sample does not import ws2_32.dll because it exfiltrates data through WinHTTP.",
        "It lacks ws2_32.dll although it exfiltrates data.",
        "It does not import ws2_32.dll (it exfiltrates data through WinHTTP).",
        "It does not touch cmd.exe because it uses WMI for persistence.",
        "It does not load a.dll or exfiltrate data.",
        # The denial says when the sample does it.
        "The sample cannot persist without admin rights.",
        "It cannot exfiltrate data until the key exchange completes.",
        "It is unable to establish persistence if the user has no admin rights.",
        "It opens a window, nor does it persist unless it runs as admin.",
        "Persistence cannot be confirmed in calc.exe before a second run.",
        # The value of the label goes on to claim it.
        "Exfiltration: not observed until the second hour, then seen every minute.",
        "Exfiltration: not present in the first stage, performed by the second.",
        "Persistence: not present in the loader; the service sets it.",
        "Persistence: not observed; the service sets it.",
        "Persistence: none, except for a service.",
        # So does the sentence of any other denial.
        "The sample cannot exfiltrate data over HTTP, so it uses DNS.",
        "The binary cannot establish persistence on its own, its installer does.",
        "Neither persistence nor exfiltration was observed before the reboot.",
        "Persistence was ruled out in the first pass and then seen in the second.",
        "Persistence could not be confirmed, only inferred.",
        "It does not start cmd.exe which exfiltrates data.",
        "It does not use reg.exe for persistence, it uses WMI.",
        "The victim cannot confirm the exfiltration.",
        # It is of something the behaviour is only named beside.
        "The host used for exfiltration could not be established.",
        "The key used for encryption could not be found.",
        "The mechanism of persistence could not be confirmed.",
        "The destination of the exfiltration could not be confirmed.",
        "A benign explanation of the injection is ruled out.",
        "AV detection of the keylogger: none.",
        "VirusTotal detections for the loader: none.",
        "Protection against ransomware: none",
        "Anti-ransomware: none",
        "Port of the C2: not observed.",
        "The injection method could not be established.",
        "The keylogger could not be found.",
        # It is of one kind of the behaviour.
        "User-driven encryption is ruled out.",
        "Accidental exfiltration was ruled out.",
        "Legitimate persistence is ruled out.",
        "The sample cannot establish additional persistence.",
        "The sample performs neither local nor remote injection.",
        # A later cell of the row asserts it, or an earlier one says what is denied.
        "| Process injection | not detected | detected (pid 84) |",
        "| Keylogging | not found | SetWindowsHookEx observed |",
        "| C2 | none | beacon every 60 s |",
        "| Persistence | not observed | Run key written, pid 84 |",
        "| Persistence | none. | Run key written |",
        "| Detected by AV | keylogger | none |",
        # A cell answers its column's title, whatever that is.
        "| Technique | Blocked by EDR |\n|---|---|\n| Persistence | no |",
        "| Technique | Needs admin rights |\n|---|---|\n| Persistence | no |",
        "| Behaviour | Mitigation |\n|---|---|\n| Persistence | none |",
        "| Behaviour | Open questions |\n|---|---|\n| Persistence | none |",
        "| Behaviour | Detected by AV |\n|---|---|\n| Keylogger | not detected |",
        "| Behaviour | Prior reports |\n|---|---|\n| Persistence | none found |",
        "| Capability | Seen by the vendor |\n|---|---|\n| Data exfiltration | not observed |",
        "| Persistence | not observed |\n| | Run key written, pid 84 |",
        "| Data exfiltration | Not observed |",
        "| Persistence | None observed | [ev_0002] |",
        # The denial ended with its sentence.
        "No packer was found. It performs data exfiltration.",
        "No packer was found.It performs data exfiltration.",
        "No packer found.[ev_0002] It performs data exfiltration.",
        "No packer was found.HTTP data exfiltration follows.",
        "No packer was found.Command-and-control runs over HTTP.",
    ],
)
def test_a_capability_beside_a_denial_is_claimed(sentence: str) -> None:
    assert ungrounded_capabilities(sentence, NOTHING) != []


@pytest.mark.parametrize(
    "sentence",
    [
        "No data exfiltration was observed.",
        "The sample does not exfiltrate data.",
        "Data exfiltration was not observed.",
        "On host 10.0.0.5 exfiltration was not observed.",
        "There is no evidence of data exfiltration, e.g. an upload.",
    ],
)
def test_a_capability_denied_is_not(sentence: str) -> None:
    assert ungrounded_capabilities(sentence, NOTHING) == []


@pytest.mark.parametrize(
    "sentence",
    [
        "The routine at 0x2800 was not decompiled by Ghidra.",
        "The routine at 0x2800 was not read by static_r2.",
        "The routine at 0x2800 was not read in this run.",
        "The routine at 0x2800 was not read in the current run.",
        "The routine at 0x2800 was not read in the available listings.",
        "The routine at 0x2800 was not read in the recorded output.",
        "The routine at 0x2800 was not read in the full decompilation.",
        "The routine at 0x2800 was not read in the import listing.",
        "The routine at 0x2800 was not read in the memory listing.",
        "The routine at 0x2800 was not read in Ghidra by hand.",
        "The routine at 0x2800 was not read in  this run.",
        "The routine at 0x2800 was not read in\nthis run.",
        "The routine at 0x2800 was not read.",
        "The routine at 0x2800 was not read in the sandbox or in the listings.",
        "The routine at 0x2800 was not read in the sandbox, nor in Ghidra.",
        "The routine at 0x2800 was not read in the export table or in any listing.",
        "The routine at 0x2800 was not read in the sandbox and not decompiled.",
        "The routine at 0x2800 was not read in the sandbox; its code was not listed.",
        "The routine at 0x2800 was not read in full or listed.",
    ],
)
def test_a_routine_called_unread_is_the_ledger_s_to_answer(sentence: str) -> None:
    assert _unread_addresses(sentence, "")[0] == {0x2800}


@pytest.mark.parametrize(
    ("sentence", "counts"),
    [
        ("12 VirusTotal calls failed.", [12]),
        ("Two decompile calls failed.", [2]),
        ("4 of 158 tool calls failed.", [4]),
        ("Five decompile calls in GhidraServer failed.", [5]),
        ("9 calls failed and three of the calls at 0x4010 failed.", [9]),
    ],
)
def test_a_total_of_failed_calls_is_counted(sentence: str, counts: list[int]) -> None:
    assert failure_counts(sentence) == counts


TID = "T1055"
PROCESSES = {"processes": [{"pid": 84, "name": "a.exe"}]}
LEDGER = [
    LedgerEntry(
        id="ev_0002",
        tool="imports",
        args={},
        output=json.dumps({"imports": ["WriteProcessMemory"]}),
        structured={"imports": ["WriteProcessMemory"]},
    ),
    LedgerEntry(
        id="ev_0003",
        tool="sandbox_processes",
        args={},
        output=json.dumps(PROCESSES),
        structured=PROCESSES,
    ),
]


@pytest.mark.parametrize(
    ("claim", "reading"),
    [
        (
            "The sample imports WriteProcessMemory. No injection was observed in the sandbox.",
            "unplaced",
        ),
        ("No injection was observed in the sandbox.", "unplaced"),
        ("The sample ran as pid 84. No injection was observed in the sandbox.", "unplaced"),
        ("The sample ran as pid 84. The sandbox recorded no such behaviour.", "unplaced"),
        ("The sample ran as pid 84. T1055 was not observed in the sandbox.", "unplaced"),
        ("The sample ran as pid 84. No remote write was observed by it.", "unplaced"),
        ("The sample injects as pid 84. No connection to it was observed.", "unplaced"),
        ("The sample injects as pid 84. No traffic or file was observed.", "unplaced"),
        ("The sample ran as pid 84. It injects code. No network traffic was observed.", "unplaced"),
        ("The sample injects as pid 84. Nothing was observed in the sandbox.", "unplaced"),
        ("The sample injects as pid 84. No activity was observed in the capture.", "unplaced"),
        *(
            (f"{said} No network traffic was observed.", "unplaced")
            for said in (
                "Process injection was ruled out for pid 84.",
                "Injection by pid 84 is absent from the trace.",
                "Injection by pid 84 is missing from the trace.",
                "Injection by pid 84 was excluded.",
                "Injection by pid 84 is unproven.",
                "Injection by pid 84 is unconfirmed.",
                "Injection by pid 84 was blocked.",
                "The sample may inject code as pid 84.",
                "Injection by pid 84 is unsupported.",
                "Injection by pid 84 is disputed.",
                "Injection by pid 84 is an open question.",
                "The injection claim for pid 84 is false.",
                "The claim of injection for pid 84 is withdrawn.",
                "Pid 84 is free of injection.",
                "Pid 84 avoids injection.",
                "Pid 84 shows zero injection.",
                "Pid 84 exited early, before injection.",
                "The imports point to injection by pid 84.",
                "Injection by pid 84 rests on the imports.",
                "The peer claims injection by pid 84.",
                "Pid 84 injected code?",
                "Pid 84 was injected by the sandbox agent.",
                "Pid 84 injected code, as reported by the vendor.",
                "Pid 84 injected code in theory.",
                "Pid 84 injected code. That reading was withdrawn.",
                # A quoted word is a file only where it reads as one.
                'The sample "never" injected code as pid 84.',
                'The sample "allegedly" injected code as pid 84.',
                'The sample "supposedly" injected code as pid 84.',
                'The sample "almost" injected code as pid 84.',
                'The sample "nearly" injected code as pid 84.',
                "The sample “hardly” injected code as pid 84.",
                '"Nothing" injected code into pid 84.',
            )
        ),
        ("Process 84 wrote code into another process.", "run"),
    ],
)
def test_a_run_observation_supports_what_the_claim_says_of_it(claim: str, reading: str) -> None:
    row = ClaimEvidence(
        claim=claim,
        evidence_ref="[ev_0002], [ev_0003] pid 84",
        confidence=0.6,
        technique_id=TID,
    )
    isrs = {"dynamic": AgentISR(agent_id="dynamic", domain="dynamic", claims=[row])}
    assert technique_sources(isrs, LEDGER)[TID]["ev_0003"][0] == reading


@pytest.mark.parametrize(
    ("technique", "claim"),
    [
        ("T1071", "The C2 client ran as pid 84. No network traffic was observed in the sandbox."),
        ("T1041", "It exfiltrates data as pid 84. No network traffic was observed."),
        ("T1105", "The loader ran as pid 84. No download was observed."),
        ("T1105", "The loader ran as pid 84. No connection was observed."),
        ("T1021", "Lateral movement ran as pid 84. No network traffic was observed."),
        ("T1219", "The backdoor ran as pid 84. No network traffic was observed."),
        ("T1547", "The backdoor ran as pid 84. No network traffic was observed."),
        # An id the catalogue does not know.
        ("T9999", "The backdoor ran as pid 84. No network traffic was observed."),
    ],
)
def test_a_technique_a_network_carries_is_denied_by_the_silent_network(
    technique: str, claim: str
) -> None:
    row = ClaimEvidence(
        claim=claim, evidence_ref="[ev_0003] pid 84", confidence=0.6, technique_id=technique
    )
    isrs = {"dynamic": AgentISR(agent_id="dynamic", domain="dynamic", claims=[row])}
    assert technique_sources(isrs, LEDGER)[technique]["ev_0003"][0] == "unplaced"


@pytest.mark.parametrize(
    "pattern",
    [
        "[domain-name:value = 'real.example-c2.net' OR file:name = 'invented.exe']",
        "[file:name = 'invented.exe' OR domain-name:value = 'real.example-c2.net']",
        f"[file:name = 'update.exe' AND file:hashes.'SHA-256' = '{DIGEST}']",
        "[file:name IN ('stage.exe', 'invented.exe')]",
    ],
)
def test_an_indicator_the_run_saw_a_value_of_stays(pattern: str) -> None:
    seen = [f"resolved real.example-c2.net; wrote stage.exe with sha256 {DIGEST}"]
    bundle = Bundle(objects=[Indicator(pattern=pattern)])  # type: ignore[list-item]
    drop_ungrounded_indicators(bundle, validate_verdict_bundle(bundle, set(), searched=seen))
    assert len(bundle.objects) == 1


@pytest.mark.parametrize(
    "unseen",
    [
        f"file:hashes.MD5 = '{'fedcba9876543210' * 2}'",
        "url:value = 'http://invented-host.top/a'",
        "directory:path = 'C:\\\\Invented\\\\Place'",
    ],
)
def test_an_invented_value_a_pattern_requires_drops_it(unseen: str) -> None:
    seen = ["resolved real.example-c2.net; wrote stage.exe"]
    for pattern in (
        f"[domain-name:value = 'real.example-c2.net' AND {unseen}]",
        f"[{unseen} AND file:name = 'stage.exe']",
    ):
        bundle = Bundle(objects=[Indicator(pattern=pattern)])  # type: ignore[list-item]
        drop_ungrounded_indicators(bundle, validate_verdict_bundle(bundle, set(), searched=seen))
        assert not bundle.objects


def test_a_lookup_that_answered_about_its_argument_holds_it() -> None:
    answer: dict[str, Any] = {"name": "evil.example.com", "answers": ["198.51.100.7"]}
    entry = build_entry(
        entry_id="ev_0001",
        seq=1,
        agent="reader",
        tool="dns_lookup",
        args={"name": "evil.example.com"},
        server="tools",
        output=json.dumps(answer),
        ok=True,
        error=None,
    )
    said = {"body": "`evil.example.com` is not in the ledger."}
    assert ledger_absence_contradictions(said, EntryTexts.from_ledger([entry]))


@pytest.mark.parametrize(
    "said",
    [
        "is not confirmed by the parser output [ev_0004].",
        "is not listed in the output of pe_info [ev_0004].",
        "is not shown in the result of the import parser [ev_0004].",
        "is not confirmed by the entry for the imports [ev_0004].",
        "is not confirmed by pe_info [ev_0004].",
        "is not listed in [ev_0003] or [ev_0004].",
        "is not shown in it [ev_0004].",
        "is not confirmed by the parser [ev_0004].",
        "is not confirmed by the PE parser [ev_0004].",
        "is not confirmed by the data [ev_0004].",
        "is not confirmed by the record [ev_0004].",
        "is not confirmed by static analysis [ev_0004].",
        "is not shown in the PE header dump [ev_0004].",
        "is not confirmed by the scan [ev_0004].",
        # The entry's own imports hold it.
        "is not listed in the import table [ev_0004].",
        "is not shown in the imports of [ev_0004].",
    ],
)
def test_a_value_an_entry_holds_is_not_missing_from_it(said: str) -> None:
    entry = build_entry(
        entry_id="ev_0004",
        seq=4,
        agent="reader",
        tool="pe_info",
        args={},
        server="tools",
        output=json.dumps({"imports": {"LIBA.dll": ["ReadThingW"]}}),
        ok=True,
        error=None,
    )
    assert ledger_absence_contradictions(
        {"body": f"`ReadThingW` {said}"}, EntryTexts.from_ledger([entry])
    )


@pytest.mark.parametrize(
    "said",
    [
        "is not confirmed by a DNS answer [ev_0005].",
        "is not shown in a DNS response [ev_0005].",
        "is not confirmed by an HTTP response [ev_0005].",
    ],
)
def test_an_answer_of_a_protocol_is_looked_for_in_the_cited_entry(said: str) -> None:
    name = "evil.example.com"
    entry = build_entry(
        entry_id="ev_0005",
        seq=5,
        agent="reader",
        tool="capture_summary",
        args={},
        server="tools",
        output=json.dumps({"dns": [{"name": name, "answer": "198.51.100.7"}]}),
        ok=True,
        error=None,
    )
    assert ledger_absence_contradictions(
        {"body": f"`{name}` {said}"}, EntryTexts.from_ledger([entry])
    )


def test_a_word_of_another_cited_entry_does_not_name_it_alone() -> None:
    entries = [
        build_entry(
            entry_id=entry_id,
            seq=seq,
            agent="reader",
            tool=tool,
            args={},
            server="tools",
            output=json.dumps(answer),
            ok=True,
            error=None,
        )
        for entry_id, seq, tool, answer in (
            ("ev_0004", 4, "pe_info", {"imports": ["ReadThingW"]}),
            ("ev_0005", 5, "static_notes", {"notes": ["one", "two"]}),
        )
    ]
    said = "`ReadThingW` is not confirmed by static analysis [ev_0004] [ev_0005]."
    assert ledger_absence_contradictions({"body": said}, EntryTexts.from_ledger(entries))


@pytest.mark.parametrize(
    "said",
    [
        "The capture summary returned no rows to the analyst [ev_0005].",
        "The capture summary returned no rows when asked [ev_0005].",
        "The capture summary holds no rows in it [ev_0005].",
        "The capture file is empty [ev_0005].",
        "The summary of the capture is empty [ev_0005].",
        "The result of the capture tool holds nothing [ev_0005].",
        "The capture tool returned nothing [ev_0005].",
        "The capture tool returned no output [ev_0005].",
        "The capture data is empty [ev_0005].",
        "The capture record is empty [ev_0005].",
        "The capture report is empty [ev_0005].",
        "The capture response is empty [ev_0005].",
        "The capture results returned no rows [ev_0005].",
        "The capture output holds nothing beyond a header [ev_0005].",
        "The capture output contains no rows other than the header [ev_0005].",
        "The capture tool returned nothing for the run [ev_0005].",
        "The capture summary holds nothing during the run [ev_0005].",
        # One thing or one part is said to be missing, and it is there.
        "The capture output lists no entries for port 80 [ev_0005].",
        "The capture output shows no entries for port 53 [ev_0005].",
        "The capture output contains no records of DNS traffic [ev_0005].",
        "The capture output shows no data for DNS [ev_0005].",
        "The capture output holds nothing on DNS queries [ev_0005].",
        "The capture output shows no records for HTTP [ev_0005].",
        "The flow list of the capture output is empty [ev_0005].",
        "In ev_0005 the HTTP list is empty [ev_0005].",
    ],
)
def test_an_entry_that_holds_rows_is_not_empty(said: str) -> None:
    flows = {"flows": [{"peer": "198.51.100.7", "port": 80}, {"peer": "198.51.100.8", "port": 53}]}
    entry = build_entry(
        entry_id="ev_0005",
        seq=5,
        agent="reader",
        tool="capture_summary",
        args={},
        server="tools",
        output=json.dumps(flows),
        ok=True,
        error=None,
    )
    assert misstated_entry_contents({"body": said}, EntryTexts.from_ledger([entry]))


def _appendix(*statements: str) -> str:
    """What the analyst report prints of these statements on one technique."""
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
    return MarkdownRenderer(layout=ANALYST).render(report).replace("`", "").replace("\\", "")


@pytest.mark.parametrize(
    ("statements", "fact"),
    [
        (
            ["static: REFUTED, 0x5a10 opens PIPE_A.", "static_r2: 0x5a10 opens PIPE_A."],
            "Discovery: 0x5a10 opens PIPE_A.",
        ),
        (
            [
                "static: 0x5a10 answers REJECTED on PIPE_A to unknown peers. The routine is in "
                "CLAIM 9."
            ],
            "0x5a10 answers REJECTED on PIPE_A to unknown peers.",
        ),
        (
            ["static: 0x5a10 writes HTTP REJECTED to PIPE_A. As static_r2 found, it loops."],
            "0x5a10 writes HTTP REJECTED to PIPE_A.",
        ),
        (
            ["static: REJECTED peers get PIPE_A at 0x5a10. The routine is in CLAIM 9."],
            "REJECTED peers get PIPE_A at 0x5a10.",
        ),
    ],
)
def test_a_claim_that_stands_is_printed(statements: list[str], fact: str) -> None:
    assert fact in _appendix(*statements)


@pytest.mark.parametrize(
    "text",
    [
        "198.51.100.7",
        "198.51.100.7:443",
        "TCP 198.51.100.7:443",
        "198.51.100.7:80 and 198.51.100.7:443",
        "It connects to 198.51.100.7:443.",
    ],
)
def test_an_address_is_read_with_its_port_or_without(text: str) -> None:
    assert network_values_in(text) == [("ip", "198.51.100.7")]
