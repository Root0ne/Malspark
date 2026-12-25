"""A signature a further detonation's launch arguments asked for asserts no technique.

An agent orders a further detonation with launch arguments. A signature every
named process of which those arguments supply describes the order, not the
sample. The row stays and says so. One process the launch text does not supply,
an indicator the answer leaves out, or a detonation without a launch text, and
the signature asserts as its tool declares.

Every value is synthetic.
"""

from __future__ import annotations

from typing import Any

import pytest
from tests.linear_cost import assert_scales_grown

from malspark.analysis.evidence_roots import run_roots
from malspark.analysis.launch_ordered import launch_ordered
from malspark.core.declared_reading import facts_record
from malspark.pipeline.evidence_summary import asserted_techniques, collect
from malspark.pipeline.validation import corroboration, technique_roots, technique_sources
from malspark.reporting.ledger_report import build_sections
from malspark.schemas.evidence import LedgerEntry

TID = "T1059.003"
OWN = "T1082"
SHELL = "Runs a shell line"
READS = "Reads the version"
LAUNCH = '-quiet -run "cmd.exe /c echo probe" host.invalid'
SAMPLE = r'"C:\work\a1b2c3.exe"'
WORDS = "asked for by the launch arguments"


def _entry(eid: str, tool: str, structured: dict[str, Any], launch: str | None) -> LedgerEntry:
    stated = {} if launch is None else {"detonation": "d2", "launched_with": launch}
    return LedgerEntry(
        id=eid,
        tool=tool,
        structured={**structured, **stated},
        agent="pipeline",
        source="pack",
        facts=facts_record("sandbox", tool),
    )


def _row(signature: str, pid: str, **more: Any) -> dict[str, Any]:
    return {"signature": signature, "task": "t1", "process": {"id": pid}, **more}


def _ledger(
    launch: str | None = LAUNCH,
    *more: dict[str, Any],
    command: str = "cmd.exe /c echo probe",
    image: str = "cmd.exe",
    stated: int | None = None,
    started_with: str | None = None,
) -> list[LedgerEntry]:
    shell = [_row(SHELL, "87"), *more]
    given = launch if started_with is None else started_with
    return [
        _entry(
            "ev_0001",
            "sandbox_processes",
            {
                "processes": [
                    {"pid": 86, "task": "t1", "command_line": f"{SAMPLE} {given or ''}"},
                    {"pid": 87, "task": "t1", "ppid": 86, "name": image, "command_line": command},
                    {"pid": 88, "task": "t1", "ppid": 86, "command_line": "cmd.exe /c whoami"},
                ]
            },
            launch,
        ),
        _entry(
            "ev_0002",
            "sandbox_signatures",
            {
                "signatures": [
                    {"name": SHELL, "technique_ids": [TID]},
                    {"name": READS, "technique_ids": [OWN]},
                ],
                "indicators_stated": {SHELL: stated or len(shell), READS: 1},
                "indicators": [*shell, _row(READS, "86")],
            },
            launch,
        ),
    ]


def _asserted(ledger: list[LedgerEntry]) -> set[str]:
    return asserted_techniques(ledger[1], launch_ordered(ledger))


@pytest.mark.parametrize(
    "launch", [LAUNCH, "-quiet -run cmd.exe /c echo probe", "-run:'cmd.exe /c echo probe' x"]
)
def test_a_signature_the_launch_ordered_whole_is_no_source(launch: str) -> None:
    ledger = _ledger(launch)

    assert _asserted(ledger) == {OWN}
    assert set(collect({}, ledger)) == {OWN}
    assert set(technique_sources({}, ledger)) == {OWN}
    assert set(technique_roots({}, ledger)) == {OWN}
    assert TID not in corroboration({}, ledger)
    assert TID not in run_roots(ledger).of_entry("ev_0002").by_technique


def test_the_row_stays_and_says_who_asked_for_it() -> None:
    text = str(build_sections(_ledger()))

    assert f"{TID} ({WORDS})" in text
    assert f"{OWN} (" not in text


@pytest.mark.parametrize(
    "more",
    [
        _row(SHELL, "88"),
        _row(SHELL, "99"),
        _row(SHELL, "87", target={"id": "86"}),
        {"signature": SHELL, "task": "t1", "description": "names no process"},
    ],
    ids=["another command", "a process not listed", "acts on another", "no process"],
)
def test_one_indicator_the_launch_does_not_supply_keeps_the_signature(more: Any) -> None:
    ledger = _ledger(LAUNCH, more)

    assert _asserted(ledger) == {TID, OWN}
    assert WORDS not in str(build_sections(ledger))


def test_an_indicator_the_answer_leaves_out_keeps_the_signature() -> None:
    assert _asserted(_ledger(stated=2)) == {TID, OWN}


def test_the_job_s_own_detonation_is_never_touched() -> None:
    ledger = _ledger(None, started_with=LAUNCH)

    assert launch_ordered(ledger) == {}
    assert _asserted(ledger) == {TID, OWN}
    assert WORDS not in str(build_sections(ledger))


@pytest.mark.parametrize("launch", [r"--password x1 --path C:\work", "-quiet"])
def test_a_launch_text_without_a_command_supplies_none(launch: str) -> None:
    assert _asserted(_ledger(launch)) == {TID, OWN}


@pytest.mark.parametrize(
    ("launch", "command", "image"),
    [
        (LAUNCH, "cmd.exe", r"C:\Windows\cmd.exe"),
        (r"--path C:\work\doc.exe", r"C:\work\doc.exe", r"C:\work\doc.exe"),
        (r'--path "C:\my work\doc.exe"', r'"C:\my work\doc.exe"', r"C:\my work\doc.exe"),
        (r'--path "C:\my work\doc.exe"', r"C:\my work\doc.exe", r"C:\my work\doc.exe"),
        (r"--path C:\my work\doc.exe", r"C:\my work\doc.exe", "doc.exe"),
    ],
)
def test_a_program_named_alone_is_no_ordered_command(launch: str, command: str, image: str) -> None:
    # The launch text names the program as a part or a value; it orders no command of it.
    assert _asserted(_ledger(launch, command=command, image=image)) == {TID, OWN}


@pytest.mark.parametrize("times", ["two", 1.5, True, 0, None])
def test_a_count_that_is_no_number_keeps_the_signature(times: Any) -> None:
    assert _asserted(_ledger(LAUNCH, _row(SHELL, "87", times=times))) == {TID, OWN}


def test_a_longer_command_than_the_launch_wrote_is_the_sample_s() -> None:
    assert _asserted(_ledger(command="cmd.exe /c echo probe & whoami")) == {TID, OWN}


def test_a_launch_the_listing_does_not_show_reached_the_sample_supplies_none() -> None:
    assert _asserted(_ledger(started_with="")) == {TID, OWN}


def test_reading_the_order_scales_with_the_indicators() -> None:
    def build(size: int) -> list[LedgerEntry]:
        return _ledger(LAUNCH, *[_row(SHELL, "87") for _ in range(size)])

    assert_scales_grown(build, 200, launch_ordered)
