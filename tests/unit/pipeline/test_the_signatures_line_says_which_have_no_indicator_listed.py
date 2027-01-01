"""The pack's signatures line counts the signatures its entry lists no indicator of.

The entry's room may hold none of a signature's indicators. The line says how
many signatures that is and which call lists them, and says it before it shows
any indicator. Every value is synthetic.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from malspark.pipeline.detonations import platform_reads
from malspark.pipeline.triage_pack import SERVICE_S_NAMES, _render_entries
from malspark.providers.sandbox_tools import sandbox_signatures
from malspark.schemas.evidence import LedgerEntry
from tests.large_detonation import CAPE, OWN, document, entry, further, mark
from tests.linear_cost import assert_scales

CALL = "sandbox_signatures(signature=<name>) lists them"


def _wide(number: int) -> dict[str, Any]:
    """One indicator no small room holds."""
    return mark(OWN, f"HKLM\\{number}\\" + "w" * 200, **{f"k{n}": "v" * 200 for n in range(5)})


REPORT = document({"small": [mark(OWN, "HKLM\\S")], "wide": [_wide(1)], "wider": [_wide(2)]})


def _room(more: int) -> int:
    return len(json.dumps(sandbox_signatures(REPORT))) + more


def _line(answer: dict[str, Any], bound: int = 0) -> str:
    return _render_entries([entry(3, "sandbox_signatures", answer)], bound)


def test_a_signature_with_no_indicator_listed_is_counted_with_the_call() -> None:
    answer = sandbox_signatures(REPORT, normalised_by=CAPE, room=_room(1100))
    assert {one["signature"] for one in answer["indicators"]} == {"small"}

    line = _line(answer)
    assert "small (1 of 1 listed): " in line
    assert line.endswith(f"; 2 signatures have indicators this entry lists none of: {CALL}")


@pytest.mark.parametrize("more", [500, 0], ids=["the counts alone", "not even the counts"])
def test_so_it_is_where_the_entry_lists_no_indicator_at_all(more: int) -> None:
    answer = sandbox_signatures(REPORT, normalised_by=CAPE, room=_room(more))
    assert "indicators" not in answer and ("indicators_stated" in answer) == bool(more)
    assert f"; 3 signatures have indicators this entry lists none of: {CALL}" in _line(answer)


def test_one_is_said_as_one() -> None:
    answer = sandbox_signatures(REPORT, normalised_by=CAPE, room=_room(1100))
    del answer["indicators_stated"]["wide"]
    assert "; 1 signature has indicators this entry lists none of: " in _line(answer)


def test_where_every_signature_has_one_listed_nothing_is_said() -> None:
    answer = sandbox_signatures(REPORT, normalised_by=CAPE)
    assert "lists none of" not in _line(answer)
    assert "lists none of" not in _line(sandbox_signatures(REPORT))


def test_it_has_its_room_before_the_indicators() -> None:
    answer = sandbox_signatures(REPORT, normalised_by=CAPE, room=_room(1100))
    whole = _line(answer)
    least = whole.index("; indicators of ")
    said = f"; 2 signatures have indicators this entry lists none of: {CALL}"
    assert _line(answer, least + len(said)) == whole[:least] + said
    assert _line(answer, least + len(said) - 1).count("lists none of") == 0


def test_a_line_of_a_later_detonation_names_it_in_the_call() -> None:
    record = further(REPORT, CAPE)
    rows = [
        LedgerEntry.model_validate(row)
        for row in platform_reads(SimpleNamespace(), record, "debate")
    ]
    (held,) = [row for row in rows if row.tool == "sandbox_signatures"]
    del held.structured["indicators"]
    assert "sandbox_signatures(signature=<name>, detonation=d2) lists them" in _render_entries(
        [held], 0
    )


def test_a_signature_the_launch_arguments_asked_for_says_so_beside_its_name() -> None:
    report = document(
        {"runs": [mark(OWN, "HKLM\\S")]},
        lines={10: "sample.exe -run cmd.exe /c echo x", OWN: "cmd.exe /c echo x"},
    )
    answer = sandbox_signatures(
        report, normalised_by=CAPE, launched={"launched_with": "-run cmd.exe /c echo x"}
    )
    assert f"1 signatures{SERVICE_S_NAMES} (runs (asked for by the launch arguments))" in _line(
        answer
    )


def test_counting_them_scales_with_the_signatures() -> None:
    def build(size: int) -> dict[str, Any]:
        return {
            "signatures": [{"name": f"s{n}"} for n in range(size)],
            "indicators_stated": {f"s{n}": 2 for n in range(size)},
            "indicators": [],
        }

    assert_scales(build, 400, _line)
