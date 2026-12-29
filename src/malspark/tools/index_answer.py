"""The function index's answer as the ledger keeps it: said once, and held to a room of its own.

:func:`compacted` leaves out of each row what a reader reads as absent = empty:
an empty list, an ``indirect`` of zeros, and the ``sources`` of a cell the
answer itself states (``artefact_index.SELF``). No fact goes with them.

:func:`kept_within` holds an answer larger than its room to it. What is kept,
in this order while the room lasts: the head (every count and sentence), the
program's own functions (``own_functions``, then their rows), the other rows in
rank order, and what the answer states by address beside the rows. What did not
fit is counted by its field under :data:`LEFT_OUT`, with where it is; ``total``
stays the number of rows the index has. Both are linear in the answer.
"""

from __future__ import annotations

import json
from collections.abc import Iterator, Mapping
from typing import Any

from malspark.tools.artefact_index import RULES_FIELD_NEUTRAL, SELF, SERVED_BY

__all__ = [
    "LEFT_OUT",
    "LEFT_OUT_NOTE",
    "by_address",
    "compacted",
    "kept_within",
    "left_out_of",
]

# The field counting what the room left out of an answer, by the field it was in, and
# the sentence saying why and where it is.
LEFT_OUT = "left_out"
LEFT_OUT_NOTE = "left_out_note"
_NOTE = "not kept in this entry (evidence byte budget: {room} bytes); " + SERVED_BY

_ROWS = "rows"
_OWN = "own_functions"
_TABLE = "table"


def _compact_cell(cell: Any) -> Any:
    if isinstance(cell, dict) and cell.get("sources") == [SELF]:
        return {key: value for key, value in cell.items() if key != "sources"}
    return cell


def _compact_row(row: Any) -> Any:
    if not isinstance(row, dict):
        return row
    out: dict[str, Any] = {}
    for key, value in row.items():
        if key == "indirect" and isinstance(value, dict) and not any(value.values()):
            continue
        if isinstance(value, list):
            # An empty list of rules under the neutral name says that no shipped
            # matcher ran (``artefact_index.rules_field``), so it stays.
            if not value and key != RULES_FIELD_NEUTRAL:
                continue
            value = [_compact_cell(cell) for cell in value]
        out[key] = value
    return out


def compacted(answer: Any) -> Any:
    """``answer`` with each row's empty parts left out; any other answer as it is."""
    if not isinstance(answer, dict) or not isinstance(answer.get(_ROWS), list):
        return answer
    return {**answer, _ROWS: [_compact_row(row) for row in answer[_ROWS]]}


def _size(value: Any) -> int:
    """The bytes of ``value`` as the ledger's text writes it (ASCII, so never fewer as UTF-8)."""
    return len(json.dumps(value))


def left_out_of(answer: Any) -> dict[str, int]:
    """How many of each field's items the room left out of ``answer``, by field."""
    held = answer.get(LEFT_OUT) if isinstance(answer, Mapping) else None
    return {
        str(key): count
        for key, count in (held.items() if isinstance(held, Mapping) else ())
        if isinstance(count, int) and not isinstance(count, bool) and count > 0
    }


def _items(value: Any) -> Iterator[tuple[Any, int]]:
    """Each item of a list or an object, with the bytes it takes beside its separators."""
    if isinstance(value, dict):
        yield from ((key, _size(str(key)) + _size(held) + 4) for key, held in value.items())
    else:
        yield from ((at, _size(held) + 2) for at, held in enumerate(value))


def kept_within(answer: Mapping[str, Any], room: int) -> dict[str, Any] | None:
    """``answer`` in at most ``room`` bytes, or ``None`` where not even its head fits.

    An answer that fits comes back as it is. A table of text lines keeps its
    first lines, the head's among them; an answer in neither form is not cut,
    and the caller keeps or drops it whole.
    """
    if _size(answer) <= room:
        return dict(answer)
    if not isinstance(answer.get(_ROWS), list):
        return _table_within(answer, room) if isinstance(answer.get(_TABLE), str) else None
    parts = [key for key, value in answer.items() if key == _ROWS or by_address(key, value)]
    counts = {key: len(answer[key]) for key in parts}
    before = left_out_of(answer)
    head = {key: ([] if key == _ROWS else {} if key in counts else v) for key, v in answer.items()}
    # Room is kept for the counts at their longest.
    head[LEFT_OUT] = {key: counts[key] + before.get(key, 0) for key in counts} | {
        key: count for key, count in before.items() if key not in counts
    }
    head[LEFT_OUT_NOTE] = _NOTE.format(room=room)
    left = room - _size(head)
    if left < 0:
        return None
    own = answer.get(_OWN)
    own = own if isinstance(own, dict) else {}
    kept: dict[str, set[Any]] = {key: set() for key in parts}

    def take(key: str, wanted: Any = None) -> None:
        nonlocal left
        for item, size in _items(answer[key]):
            if item in kept[key] or (wanted is not None and not wanted(answer[key][item])):
                continue
            if size > left:
                # Counted as left out; a shorter one after it may still have room.
                continue
            kept[key].add(item)
            left -= size

    if _OWN in counts:
        take(_OWN)
    if own:
        take(_ROWS, lambda row: isinstance(row, dict) and str(row.get("function")) in own)
    take(_ROWS)
    for key in parts:
        if key not in (_ROWS, _OWN):
            take(key)
    out: dict[str, Any] = {}
    for key, value in answer.items():
        if key not in counts:
            out[key] = value
        elif isinstance(value, dict):
            out[key] = {name: held for name, held in value.items() if name in kept[key]}
        else:
            out[key] = [held for at, held in enumerate(value) if at in kept[key]]
    missing = dict(before)
    for key in parts:
        if gone := counts[key] - len(kept[key]):
            missing[key] = missing.get(key, 0) + gone
    out[LEFT_OUT] = missing
    out[LEFT_OUT_NOTE] = head[LEFT_OUT_NOTE]
    return out


def _table_within(answer: Mapping[str, Any], room: int) -> dict[str, Any] | None:
    """A table answer with the lines that fit ``room``, from the first one on."""
    lines = answer[_TABLE].split("\n")
    before = left_out_of(answer)
    out = {
        **answer,
        _TABLE: "",
        LEFT_OUT: {**before, _TABLE: len(lines) + before.get(_TABLE, 0)},
        LEFT_OUT_NOTE: _NOTE.format(room=room),
    }
    left = room - _size(out)
    kept: list[str] = []
    for line in lines:
        left -= _size(line)
        if left < 0:
            break
        kept.append(line)
    if not kept:
        return None
    out[_TABLE] = "\n".join(kept)
    out[LEFT_OUT] = {**before, _TABLE: len(lines) - len(kept) + before.get(_TABLE, 0)}
    return out


def by_address(key: str, value: Any) -> bool:
    """Whether a field of the answer lists the program's functions or places one by one.

    Every other field is a count, a sentence or a few words of the head; the
    sources not joined are the head's too, however many they are.
    """
    if key in ("absent", "function_sources", "unplaced", "rule_sources", LEFT_OUT):
        return False
    return isinstance(value, dict | list)
