"""Whether a technique is another process's is read alike with every row listed and with a part.

A signature's own row says whether a process of the sample's tree acted in its
indicators or was only acted on, so the question about a technique is the one
the whole list gives. Nothing is read of a process the report does not settle,
of a page of the signatures nobody asked for, or of a process the signature
does not name. Every value is synthetic.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.analysis.evidence_roots import run_roots
from malspark.extractors.foreign_techniques import (
    PERHAPS_ONE,
    SampleProcesses,
    foreign_techniques,
)
from malspark.providers.sandbox_tools import read_view, sandbox_signatures
from malspark.schemas.evidence import LedgerEntry
from tests.large_detonation import (
    CAPE,
    OWN,
    OWN_IN_TASK,
    SAMPLE,
    SHA256,
    SHELL,
    TRIAGE,
    document,
    entry,
    mark,
    per_task,
)

TID = "T1112"
NAME = "Changes a setting"
ON_THE_TREE = mark(SHELL, "HKLM\\A", procid_target=OWN_IN_TASK)


def _row(answer: dict[str, Any], name: str = NAME) -> dict[str, Any]:
    (row,) = [one for one in answer["signatures"] if one["name"] == name]
    return row


@pytest.mark.parametrize(
    ("marks", "side", "said"),
    [
        ([ON_THE_TREE], True, "acted on"),
        ([ON_THE_TREE, mark(OWN, "HKLM\\B")], True, "acting"),
        ([ON_THE_TREE, mark(99, "HKLM\\B")], True, None),
        ([mark(None, "HKLM\\A", procid_target=OWN_IN_TASK)], True, None),
        ([mark(SHELL, "HKLM\\A")], False, None),
        ([mark(None, "HKLM\\A")], None, None),
    ],
    ids=["acted on", "both", "one not settled", "no actor named", "outside", "none named"],
)
def test_a_row_says_whether_the_one_of_the_tree_acted(
    marks: list[Any], side: bool | None, said: str | None
) -> None:
    view = sandbox_signatures(per_task({NAME: marks}), normalised_by=TRIAGE)

    assert _row(view).get("sample_process_tree") is side
    assert _row(view).get("in_tree_as") == said


def _asked(report: Any, reader: Any, *answers: dict[str, Any]) -> str:
    """The fact the technique is asked with where every signature is tagged with it, or ``""``."""
    for answer in answers:
        for row in answer.get("signatures", []):
            row["technique_ids"] = [TID]
    ledger = [
        entry(1, "sandbox_processes", read_view("sandbox_processes", report, reader)),
        *(entry(n, "sandbox_signatures", held) for n, held in enumerate(answers, 2)),
    ]
    name = SAMPLE if reader == CAPE else "powershell.exe"
    processes = SampleProcesses(ledger, name, SHA256)
    return foreign_techniques([TID], {}, ledger, processes, run_roots(ledger)).get(TID, "")


def _cut(report: Any, reader: Any, listed: int) -> dict[str, Any]:
    """The answer with room for ``listed`` indicators alone."""
    whole = sandbox_signatures(report, normalised_by=reader)
    for room in range(len(json.dumps(sandbox_signatures(report))), 24_000, 20):
        answer = sandbox_signatures(report, normalised_by=reader, room=room)
        if "indicators_stated" in answer and len(answer.get("indicators", [])) == listed:
            assert len(whole["indicators"]) > listed
            return answer
    raise AssertionError("no room lists that many")


@pytest.mark.parametrize("listed", [0, 1])
@pytest.mark.parametrize(
    ("marks", "asked"),
    [
        ([ON_THE_TREE, mark(SHELL, "HKLM\\B")], True),
        ([mark(SHELL, "HKLM\\A"), mark(SHELL, "HKLM\\B")], True),
        ([mark(SHELL, "HKLM\\A"), mark(OWN, "HKLM\\B")], False),
        ([mark(SHELL, "HKLM\\A"), mark(99, "HKLM\\B")], False),
    ],
    ids=["acted on", "outside alone", "one of the tree acts", "one not settled"],
)
def test_the_question_is_the_one_the_whole_list_gives(
    marks: list[Any], asked: bool, listed: int
) -> None:
    report = per_task({NAME: marks})
    whole = _asked(report, TRIAGE, sandbox_signatures(report, normalised_by=TRIAGE))
    part = _asked(report, TRIAGE, _cut(report, TRIAGE, listed))

    assert (bool(whole), bool(part)) == (asked, asked)


def test_a_signature_whose_one_of_the_tree_was_acted_on_is_named_by_those_that_acted() -> None:
    report = per_task({NAME: [ON_THE_TREE, mark(SHELL, "HKLM\\B")]})

    fact = _asked(report, TRIAGE, _cut(report, TRIAGE, 0))

    assert (
        f'(every acting process of the signature "{NAME}", one of which acted on a process in '
        "the sample's process tree; "
    ) in fact
    assert "but a row" not in fact


PAGED = document({NAME: [mark(SHELL, "HKLM\\A")], "second": [mark(SHELL, "HKLM\\B")]})


def _page(offset: int, limit: int) -> dict[str, Any]:
    answer = sandbox_signatures(PAGED, offset, limit, normalised_by=CAPE)
    for key in ("indicators", "indicators_left_out"):
        answer.pop(key, None)
    return answer


def test_a_page_nobody_read_on_from_places_no_technique() -> None:
    first, rest = _page(0, 1), _page(1, 0)
    assert "next_offset" in first and "next_offset" not in rest

    assert _asked(PAGED, CAPE, first) == ""
    assert _asked(PAGED, CAPE, _page(0, 0)) != ""
    # A page read from where the first stopped ends the rows.
    ledger = [
        entry(1, "sandbox_processes", read_view("sandbox_processes", PAGED, CAPE)),
        entry(2, "sandbox_signatures", first),
        entry(3, "sandbox_signatures", rest),
    ]
    ledger[2] = LedgerEntry(**{**ledger[2].model_dump(), "args": {"offset": 1}})
    for held in ledger[1:]:
        for row in held.structured["signatures"]:
            row["technique_ids"] = [TID]
    processes = SampleProcesses(ledger, SAMPLE, SHA256)
    assert foreign_techniques([TID], {}, ledger, processes, run_roots(ledger))


@pytest.mark.parametrize(
    ("pids", "total", "said"),
    [([str(SHELL)], None, True), (["77"], None, False), (["77"], 12, True), ([], None, True)],
    ids=["named", "not named", "a cut list", "none listed"],
)
def test_an_act_on_a_process_the_row_does_not_name_is_not_said_of_it(
    pids: list[str], total: int | None, said: bool
) -> None:
    report = document({NAME: [mark(SHELL, "HKLM\\A")]})
    answer = _page(0, 0)
    answer["signatures"] = [{"name": NAME, "sample_process_tree": False}]
    answer["indicators_stated"] = {NAME: 9, "writes": 1}
    if pids:
        answer["signatures"][0]["pids"] = pids
    if total:
        answer["signatures"][0]["pids_total"] = total
    answer["indicators"] = [
        {"signature": "writes", "process": {"id": str(OWN)}, "target": {"id": str(SHELL)}}
    ]
    answer["indicators_left_out"] = [{"signature": NAME, "left_out": 9, "offset": 0}]

    fact = _asked(report, CAPE, answer)

    assert fact and (PERHAPS_ONE in fact) is said
