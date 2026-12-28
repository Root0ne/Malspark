"""``.bestpractices.json`` gives the OpenSSF badge form what the answers page says.

``docs/bestpractices-answers.md`` is the text people read; the file is written from it
by ``scripts/bestpractices/run.py``, in the field names the badge's site reads.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from scripts.bestpractices import run

ROOT = Path(__file__).resolve().parents[2]
PAGE = (ROOT / run.PAGE).read_text(encoding="utf-8")


def test_the_file_is_what_the_page_gives() -> None:
    assert (ROOT / run.FILE).read_text(encoding="utf-8") == run.render(PAGE), (
        "run: uv run python scripts/bestpractices/run.py"
    )


def test_every_answer_has_a_status_the_site_reads_and_a_reason_with_its_evidence() -> None:
    fields = json.loads((ROOT / run.FILE).read_text(encoding="utf-8"))
    ids = re.findall(r"(?m)^### `(\w+)`", PAGE)
    assert sorted(fields) == sorted(
        f"{i}_{part}" for i in ids for part in ("justification", "status")
    )
    assert {fields[f"{i}_status"] for i in ids} <= {"Met", "Unmet", "N/A", "?"}
    assert [i for i in ids if "Evidence: https://" not in fields[f"{i}_justification"]] == []


def test_what_only_the_owner_can_say_is_left_open() -> None:
    fields = run.answers("### `know_secure_design` — Owner's answer\nAsk.\nEvidence: https://x\n")
    assert fields["know_secure_design_status"] == "?"


@pytest.mark.parametrize("heading", ["### `test` — Probably", "### test — Met"])
def test_a_heading_that_is_no_answer_is_refused(heading: str) -> None:
    with pytest.raises(ValueError, match="not an answer's heading"):
        run.answers(f"{heading}\nText.\n")


def test_every_file_the_evidence_names_is_in_the_tree() -> None:
    named = re.findall(r"Root0ne/Malspark/(?:blob|tree)/main/([^\s#)]+)", PAGE)
    assert named
    assert [path for path in named if not (ROOT / path).exists()] == []
