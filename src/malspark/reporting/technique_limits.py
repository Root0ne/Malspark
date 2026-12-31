"""What limits a published technique, in the few words its row keeps.

A row's note (``CapabilityCell.note``) joins two kinds of statement: how the run came to
publish the technique, and what the technique lacks. A report that leaves the first to the
evidence bundle still says the second beside the row. Read from the platform's own fixed
words; what is not one of the statements of the first kind is kept as it is written.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from malspark.reporting.judge_reasons import judge_reason_spans
from malspark.schemas.isr_models import (
    CAPABILITY_NOTE_JOINER,
    JUDGE_ROW_NOTE,
    ROW_GIVEN_AS,
    ROW_KIND_UNREAD,
    ROW_NOT_FOUND,
    ROW_OF_THE_FILE,
    ROW_SHORTENED,
    judge_kept_note,
)

ONLY_OUTSIDE = "tagged only by sandbox signatures raised outside the sample's process tree"

# How a technique was decided: that a revision carried its claim forward, and that the judge
# kept it. An objection the first names stands behind it, and is kept.
_CARRIED = re.compile(
    r"carried forward: the (?:round-\d+ revision|further turn) neither wrote it again nor "
    r"withdrew it"
)
_KEPT = judge_kept_note("")
_ROW = re.compile(re.escape(JUDGE_ROW_NOTE) + r"(?P<entry>[^\s,;]+)(?:, (?P<finding>.*))?")
_SHORT = {
    ROW_NOT_FOUND: "the judge's quote was not found in {entry}",
    ROW_SHORTENED: "the judge's quote was not found in {entry}, which is stored shortened",
    ROW_KIND_UNREAD: "what the row the judge quotes of {entry} records could not be settled",
    ROW_OF_THE_FILE: "the row the judge quotes of {entry} shows neither code nor an act",
}


def _without_reasons(note: str) -> str:
    """``note`` without the judge's reasons, whose words are no statement of the platform."""
    out: list[str] = []
    at = 0
    for start, _end, close in judge_reason_spans(note):
        out.append(note[at:start].rstrip().removesuffix("("))
        at = close
    return "".join([*out, note[at:]])


def limits_of(note: str, mapping: Any = None) -> list[str]:
    """What of ``note`` limits the technique, and whether only signatures raised outside the
    sample's process tree tag it (``mapping``: its published row, with its detonations)."""
    said: list[str] = []
    for part in _without_reasons(note).split(CAPABILITY_NOTE_JOINER):
        part = part.strip()
        if not part or part == _KEPT or _CARRIED.fullmatch(part):
            continue
        row = _ROW.fullmatch(part)
        if row is None:
            said.append(part)
        elif (finding := row.group("finding")) and not finding.startswith(ROW_GIVEN_AS):
            short = _SHORT.get(finding)
            said.append(short.format(entry=row.group("entry")) if short else part)
    sides = [
        signature.get("sample_process_tree")
        if isinstance(signature, Mapping)
        else getattr(signature, "sample_process_tree", None)
        for mark in getattr(mapping, "observed_in", None) or ()
        for signature in getattr(mark, "signatures", None) or ()
    ]
    if sides and all(side is False for side in sides):
        said.append(ONLY_OUTSIDE)
    return list(dict.fromkeys(said))
