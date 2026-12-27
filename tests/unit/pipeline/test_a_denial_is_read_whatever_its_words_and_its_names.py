"""A denial of a capability is read as one: in its forms, its labels and beside a file's name.

An apostrophe of either kind denies as "no" does. "Neither", "nor", "cannot" and
"unable to" deny the capability only where they stand over it, never where they
deny what something else does to it. A denial of the use of a file or a host reaches
past the stop in its name, and a label whose value says "not observed" says so of its
label. Each of these forms ends with its sentence, or after one phrase of place in the
run. A claim that cites a source only on its evidence line cites it for an absence
where one of its sentences denies, unless all that is denied is network activity, no
network carries the technique, and every other sentence states a behaviour of the
sample as an observed act, one of them naming a row of that source.
"""

from __future__ import annotations

import json

import pytest

from malspark.pipeline.validation import (
    CapabilityGrounding,
    _is_negated,
    corroboration,
    technique_sources,
    ungrounded_capabilities,
)
from malspark.schemas.evidence import LedgerEntry
from malspark.schemas.isr_models import AgentISR, ClaimEvidence
from tests.linear_cost import assert_scales

# A run that was read and establishes none of the capabilities below.
NOTHING = CapabilityGrounding(evidence_text="the file has four sections.")

DENIALS = (
    "The sample doesn’t exfiltrate data.",
    "The sample doesn't exfiltrate data.",
    "The sample cannot exfiltrate data.",
    "The sample is unable to exfiltrate data.",
    "Neither keylogging nor data exfiltration was observed.",
    "Neither data exfiltration nor keylogging was observed.",
    "The sample performs neither keylogging nor data exfiltration.",
    "The sandbox run was unable to establish persistence.",
    "Unable to observe data exfiltration in this run.",
    "Persistence cannot be confirmed from static evidence.",
    "Data exfiltration cannot be established.",
    "The sandbox run cannot confirm data exfiltration.",
    "It opens a window, nor does it persist.",
    "No evidence that calc.exe is used for injection.",
    "No evidence that `calc.exe` is used for injection.",
    'There is no evidence that "C:\\Program Files\\a b\\calc.exe" is used for persistence.',
    "No evidence that the file 'calc.exe' was used for data exfiltration.",
    "It does not load `advapi32.dll` for data exfiltration.",
    "It does not call advapi32.dll for data exfiltration.",
    "It does not contact 10.0.0.1:8443 for data exfiltration.",
    "Data exfiltration: not observed.",
    "Data exfiltration: none.",
    "Data exfiltration: none\nThe file has four sections.",
    "Data exfiltration: not observed in the sandbox run.",
    "Data exfiltration: not observed [ev_0003].",
    "Data exfiltration could not be confirmed.",
    "Data exfiltration couldn’t be observed.",
    "Process injection is ruled out.",
    "Evidence of persistence could not be found.",
    "- Persistence: none",
)
CLAIMS = (
    "The sample exfiltrates data.",
    "No packer was found. The sample performs data exfiltration.",
    "No packer was found! It performs data exfiltration.",
    "Data exfiltration: observed over HTTP.",
    "Data exfiltration: no proxy is needed.",
    "The analysis cannot rule out data exfiltration.",
    "Data exfiltration cannot be excluded.",
    "No evidence that `calc.exe` is benign; it is used for persistence.",
    "No evidence that `calc.exe` is signed and `b.exe` is used for persistence.",
)


@pytest.mark.parametrize("sentence", DENIALS)
def test_a_denial_claims_nothing(sentence: str) -> None:
    assert ungrounded_capabilities(sentence, NOTHING) == []


@pytest.mark.parametrize("sentence", CLAIMS)
def test_a_claim_is_still_asked_about(sentence: str) -> None:
    assert ungrounded_capabilities(sentence, NOTHING) != []


def test_a_denial_grounds_no_claim_of_the_same_behaviour() -> None:
    held = CapabilityGrounding(
        evidence_text="neither keylogging nor data exfiltration was observed.\n"
        "the sample can’t log keystrokes."
    )
    said = "The sample exfiltrates data and logs keystrokes with a keylogger."
    assert len(ungrounded_capabilities(said, held)) == 2


def test_a_stop_before_white_space_still_ends_the_clause() -> None:
    text = "No file a.exe was dropped. Persistence follows."
    at = text.index("Persistence")
    assert not _is_negated(text, at, at + len("Persistence"))


def test_the_denial_forms_cost_linear_time() -> None:
    units = (
        *("data exfiltration : ", "persistence | ", "persistence:\t\t", "a.b:c!d?"),
        *("neither a nor persistence ", "neither persistence nor a b ", "cannot establish a "),
        *("found.It persists ", "a.A1b2c3 ", "nor does the \t", "\n| persistence | none | "),
        *("no evidence that `a.b` ", 'no evidence that "a persistence ', "no sign that the 'a "),
        *("no evidence that      ", "does not call the file      "),
    )
    assert_scales(
        lambda n: [unit * (n // len(unit)) for unit in units],
        3000,
        lambda texts: [ungrounded_capabilities(text, NOTHING) for text in texts],
    )


TID = "T1055"
LEDGER = [
    LedgerEntry(
        id="ev_0003",
        tool="sandbox_processes",
        args={},
        output=json.dumps({"processes": [{"pid": 84}, {"pid": 90}]}),
        structured={"processes": [{"pid": 84}, {"pid": 90}]},
    )
]
WROTE = 'Process 84 ran "a.exe x.dll,#1" and injected code into "b.exe -k group" (pid 90).'


def _isrs(claim: str, technique: str = TID) -> dict[str, AgentISR]:
    row = ClaimEvidence(
        claim=claim,
        evidence_ref="[ev_0003] pid 84, pid 90",
        confidence=0.7,
        technique_id=technique,
    )
    return {"dynamic": AgentISR(agent_id="dynamic", domain="dynamic", claims=[row])}


def test_a_closing_denial_of_something_else_leaves_the_observation_its_reading() -> None:
    plain = technique_sources(_isrs(WROTE), LEDGER)[TID]
    closed = technique_sources(_isrs(f"{WROTE} No network traffic was observed."), LEDGER)[TID]
    assert closed == plain
    assert closed["ev_0003"][0] == "run"
    row = corroboration(_isrs(f"{WROTE} No network traffic was observed."), LEDGER)[TID]
    assert row.get("support", "") != "unobserved"


@pytest.mark.parametrize(
    "silent",
    [
        "No network traffic was observed.",
        "No outbound connections were recorded during the run.",
        "Network traffic was not observed.",
        "The sandbox recorded no DNS requests.",
    ],
)
def test_one_sentence_states_the_behaviour_and_names_the_row(silent: str) -> None:
    run_key = "T1547.001"
    said = "The process with pid 84 creates the Run key for persistence."
    closed = _isrs(f"{said} {silent}", run_key)
    plain = technique_sources(_isrs(said, run_key), LEDGER)[run_key]
    assert plain["ev_0003"][0] == "run"
    assert technique_sources(closed, LEDGER)[run_key] == plain


@pytest.mark.parametrize(
    "said",
    [
        "The sample injects code as pid 84.",
        "Pid 84 performed injection.",
        "Pid 84 injected code into b.exe.",
        "The process with pid 84 injected code into b.exe.",
        "The program with pid 84 injected shellcode into explorer.exe.",
        "Pid 84 injected code into pid 90. The sample injected a DLL in the sandbox.",
    ],
)
def test_an_act_the_sample_did_is_an_observation(said: str) -> None:
    closed = _isrs(f"{said} No network traffic was observed.")
    assert technique_sources(closed, LEDGER)[TID]["ev_0003"][0] == "run"


def test_a_claim_whose_every_sentence_denies_cites_for_the_absence() -> None:
    said = "The sandbox recorded no write by process 84. No thread was observed in process 90."
    assert technique_sources(_isrs(said), LEDGER)[TID]["ev_0003"][0] == "unplaced"


def test_a_denial_is_kept_beside_a_sentence_that_names_nothing_of_the_source() -> None:
    said = "The sample imports WriteProcessMemory. No injection was observed in the sandbox."
    assert technique_sources(_isrs(said), LEDGER)[TID]["ev_0003"][0] == "unplaced"


def test_the_sentence_of_an_act_is_read_in_linear_time() -> None:
    units = (
        *(
            "Pid 84 ran a.exe and ",
            "a-",
            '"" ',
            "sample injected code into ",
            "process 84 (pid 84) ",
        ),
        *("No network ", "x.exe.", "pid 84 injected code \t"),
    )
    assert_scales(
        lambda n: ["Pid 84 " + unit * (n // len(unit)) for unit in units],
        3000,
        lambda texts: [
            technique_sources(_isrs(f"{text}. No network traffic was observed."), LEDGER)
            for text in texts
        ],
    )
