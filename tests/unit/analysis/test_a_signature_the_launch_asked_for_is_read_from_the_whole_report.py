"""A signature the launch arguments asked for is recognised however many indicators an answer lists.

The answer's room ends the list, and a signature with one indicator past it was
read as the sample's own. The whole report is read for it, where the view is
made, and the signature's row says so. Every value is synthetic.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest
from tests.large_detonation import CAPE, OWN, SHELL, document, filler, further, mark

from malspark.agents.evidence_recorder import result_text
from malspark.analysis.launch_ordered import ASKED_BY_THE_LAUNCH, launch_ordered
from malspark.core.declared_reading import facts_record
from malspark.pipeline.detonations import platform_reads
from malspark.pipeline.evidence_summary import asserted_techniques
from malspark.providers.detonation import DetonationRecord
from malspark.providers.sandbox_tools import sandbox_signatures, sandbox_tools
from malspark.reporting.ledger_report import build_sections
from malspark.schemas.evidence import LedgerEntry
from malspark.schemas.sandbox_report import WHOSE_ACT_KEY
from malspark.schemas.signature_indicators import SIGNATURE_ANSWER_CHARS

SHELL_RUN, OTHER = "runs_a_shell", "reads_the_version"
TAGS = {SHELL_RUN: ["T1059.003"], OTHER: ["T1082"]}
LAUNCH = '-run "cmd.exe /c echo probe"'


def _detonation(
    marks: list[Any] | None = None, *, child: str = "cmd.exe /c echo probe", launch: str = LAUNCH
) -> DetonationRecord:
    """A later detonation whose child the launch text orders, with more marks than a page holds."""
    report = document(
        {SHELL_RUN: marks or filler(), OTHER: [mark(10, "HKLM\\Version")]},
        TAGS,
        {10: f'"C:\\x\\sample.exe" {LAUNCH}', OWN: child},
    )
    return further(report, CAPE, launch)


def _reads(record: DetonationRecord) -> list[LedgerEntry]:
    rows = platform_reads(SimpleNamespace(), record, "debate")
    held = [LedgerEntry.model_validate(row) for row in rows]
    # What a run's own registry records of the tool, which this container has none of.
    return [one.model_copy(update={"facts": facts_record("sandbox", one.tool)}) for one in held]


def _signatures(ledger: list[LedgerEntry]) -> LedgerEntry:
    (held,) = [entry for entry in ledger if entry.tool == "sandbox_signatures"]
    return held


def _said(answer: dict[str, Any]) -> dict[str, Any]:
    return {row["name"]: row.get(WHOSE_ACT_KEY) for row in answer["signatures"]}


def test_a_signature_with_more_indicators_than_the_room_is_still_the_launch_s() -> None:
    ledger = _reads(_detonation())
    held = _signatures(ledger)

    assert held.structured["indicators_left_out"]
    assert _said(held.structured) == {SHELL_RUN: ASKED_BY_THE_LAUNCH, OTHER: None}
    assert asserted_techniques(held, launch_ordered(ledger)) == {"T1082"}
    assert f"T1059.003 ({ASKED_BY_THE_LAUNCH})" in str(build_sections(ledger))


@pytest.mark.parametrize(
    "last",
    [mark(SHELL, "HKLM\\Late"), mark(None, "HKLM\\Late"), mark(99, "HKLM\\Late")],
    ids=["another process", "no process", "a process not listed"],
)
def test_one_indicator_past_the_room_the_launch_does_not_supply_keeps_it(last: Any) -> None:
    ledger = _reads(_detonation([*filler(), last]))
    held = _signatures(ledger)

    assert _said(held.structured)[SHELL_RUN] is None
    assert asserted_techniques(held, launch_ordered(ledger)) == {"T1059.003", "T1082"}


def test_a_child_the_launch_does_not_name_is_the_sample_s() -> None:
    held = _signatures(_reads(_detonation(child="cmd.exe /c whoami")))
    assert set(_said(held.structured).values()) == {None}


def test_the_row_s_words_are_counted_inside_the_answer_s_room() -> None:
    record = _detonation()
    answer = sandbox_signatures(record.report, normalised_by=CAPE, launched=record.stated())
    plain = sandbox_signatures(record.report, normalised_by=CAPE)

    assert _said(answer)[SHELL_RUN] == ASKED_BY_THE_LAUNCH and set(_said(plain).values()) == {None}
    assert len(json.dumps(answer)) <= SIGNATURE_ANSWER_CHARS
    assert 0 <= len(plain["indicators"]) - len(answer["indicators"]) <= 1


def test_an_agent_s_read_of_the_detonation_says_it_and_one_of_the_job_s_own_does_not() -> None:
    record = _detonation()
    container = SimpleNamespace(
        sandbox_report=record.report,
        normalised_by=CAPE,
        detonations=[record],
        config=None,
    )
    container.get_sandbox_report = lambda: record.report
    (tool,) = [t for t in sandbox_tools(container) if t.name == "sandbox_signatures"]
    later = json.loads(result_text(tool.func(detonation="d2")))
    own = json.loads(result_text(tool.func()))

    assert _said(later)[SHELL_RUN] == ASKED_BY_THE_LAUNCH
    assert SHELL_RUN not in {name for name, said in _said(own).items() if said}
