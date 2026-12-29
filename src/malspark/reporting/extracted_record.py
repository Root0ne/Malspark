"""What a sandbox extracted by itself, as the report reads it from its record.

The pack records it (kind ``sandbox_extracted``, ``analysis.extracted_items``)
for the job's detonation and for each further one. :func:`extracted_from_ledger`
puts it on the report once, an item several detonations gave as one item, and
every surface reads that record:

* the table "What the sandbox extracted" beside the configuration,
* the text of a note, printed from the record and not from a writer's copy
  (:func:`read_note`),
* the indicator rows of source ``extracted`` (:func:`extracted_addresses`),
  asked the one publish rule with who states them (:func:`extraction_kwargs`).

An address a sandbox extracted stands in the sample or in a file it wrote. It is
no contact the sandbox recorded, and no word here says it is.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from typing import Any

from malspark.analysis.extracted_items import (
    KIND,
    SHORT_CHARS,
    content_key,
    found_at,
    ids_said,
    merge_into,
    names_a_note,
)
from malspark.reporting import tool_kinds
from malspark.reporting.models import ExtractedAddress, ExtractedItem, ExtractedValue

# The source an IOC row of an extracted address is recorded under.
EXTRACTED_SOURCE = "extracted"
# Why an address that only stands inside an extracted text publishes nothing.
ONLY_IN_A_TEXT = (
    "it stands only inside a text the sandbox extracted, which may name anybody's address"
)
NOT_A_CONTACT = "an extracted value, not a recorded contact"

# A copy of fewer words than this is no note's text: a pointer or a placeholder.
_FEWEST_WORDS = 5
# How much of a writer's copy a recorded text must hold to be the text it copied.
_SAME_TEXT = 0.8
_SHINGLE = 12
_SPACE = re.compile(r"\s+")


def _item_of(row: dict[str, Any], entry_id: str) -> ExtractedItem:
    return ExtractedItem(
        ids=[str(one) for one in row.get("ids") or []],
        more_ids=int(row.get("more_ids") or 0),
        entries=[entry_id] if entry_id else [],
        listed=str(row.get("list") or ""),
        found=[ExtractedValue(**one) for one in row.get("found") or []],
        more_places=int(row.get("more_places") or 0),
        family=[str(one) for one in row.get("family") or []],
        addresses=[ExtractedAddress(**one) for one in row.get("addresses") or []],
        values=[ExtractedValue(**one) for one in row.get("values") or []],
        texts=[
            ExtractedValue(field=one["field"], value=one["text"], characters=one["characters"])
            for one in row.get("texts") or []
        ],
        left_out=dict(row.get("left_out") or {}),
    )


def extracted_from_ledger(ledger: Iterable[Any]) -> tuple[list[ExtractedItem], int]:
    """Every item the run's entries record, each once, and how many were not recorded.

    An item two detonations gave has the ids and the entries of both. A row
    that cannot be read is counted among those not recorded.
    """
    rows: list[tuple[dict[str, Any], list[str]]] = []
    known: dict[str, int] = {}
    left = 0
    for entry in ledger or ():
        if getattr(entry, "ok", True) is False or not tool_kinds.is_kind(entry, KIND):
            continue
        data = getattr(entry, "structured", None)
        if not isinstance(data, dict):
            continue
        entry_id = str(getattr(entry, "id", "") or "")
        left += int(data.get("items_left_out") or 0)
        for row in data.get("items") or []:
            try:
                key = content_key(row)
            except (AttributeError, KeyError, TypeError):
                left += 1
                continue
            at = known.get(key) if key else None
            if at is None:
                if key:
                    known[key] = len(rows)
                held = {**row, "ids": list(row.get("ids") or [])}
                held["found"] = list(row.get("found") or [])
                rows.append((held, [entry_id]))
                continue
            merge_into(rows[at][0], row)
            if entry_id not in rows[at][1]:
                rows[at][1].append(entry_id)
    items: list[ExtractedItem] = []
    for row, entries in rows:
        try:
            item = _item_of(row, "")
        except (KeyError, TypeError, ValueError):
            left += 1
            continue
        item.entries = [one for one in entries if one]
        items.append(item)
    return items, left


def _record(report: Any) -> list[ExtractedItem]:
    stored = getattr(report, "extracted", None)
    if stored is None and isinstance(report, dict):
        stored = report.get("extracted")
    return [
        item if isinstance(item, ExtractedItem) else ExtractedItem.model_validate(item)
        for item in stored or []
    ]


def item_place(item: ExtractedItem) -> tuple[str, int]:
    """Where an item was found, and in how many further places of the same kind."""
    place, more = found_at([{"field": one.field, "value": one.value} for one in item.found])
    return place, more + item.more_places


def item_name(item: ExtractedItem) -> str:
    """An item's ids as a table or a sentence names it."""
    return ids_said(item.ids, item.more_ids) or "an item without an id"


@dataclass
class ExtractedOccurrence:
    """One address of the extraction with everything the record says of it."""

    kind: str
    value: str
    alone: bool = False
    ports: list[int] = dataclass_field(default_factory=list)
    items: list[ExtractedItem] = dataclass_field(default_factory=list)

    @property
    def entries(self) -> list[str]:
        return list(dict.fromkeys(one for item in self.items for one in item.entries))

    def said(self) -> str:
        """Who states it, as the publish rule's reason says it: ids and entries, no sample text."""
        ids = list(dict.fromkeys(one for item in self.items for one in item.ids))
        more = sum(item.more_ids for item in self.items)
        named = ids_said(ids, more)
        return ", ".join(
            [f"the sandbox extracted it{f' ({named})' if named else ''}", *self.entries]
        )

    def context(self, word: Callable[[str], str] = str) -> str:
        """The row's context: where it was extracted from, and what that does not say."""
        place = next((at for item in self.items for at in [item_place(item)[0]] if at), "")
        said = "extracted by the sandbox" + (f" from {word(place)}" if place else "")
        ports = f"port {', '.join(str(port) for port in self.ports)}" if self.ports else ""
        return "; ".join(part for part in (said, ports, NOT_A_CONTACT) if part)


def extracted_addresses(report: Any) -> list[ExtractedOccurrence]:
    """The addresses of the extraction that are a row of the indicator table, each once.

    Every one a field states alone, and one that only stands inside a text
    where that text is a note; the addresses of any other text (the strings
    of a payload) are in the item's own table.
    """
    from malspark.reporting.ledger_projection import value_key

    out: dict[tuple[str, Any], ExtractedOccurrence] = {}
    for item in _record(report):
        for row in item.addresses:
            if not row.alone and not any(names_a_note(name) for name in row.fields):
                continue
            key = (row.kind, value_key(row.kind, row.value))
            held = out.setdefault(key, ExtractedOccurrence(row.kind, row.value))
            held.alone = held.alone or row.alone
            if row.port and row.port not in held.ports:
                held.ports.append(row.port)
            if not held.items or held.items[-1] is not item:
                held.items.append(item)
    return list(out.values())


def extraction_kwargs(occurrence: ExtractedOccurrence) -> dict[str, Any]:
    """The publish rule's arguments for an extracted address."""
    return {"extracted": occurrence.said(), "extracted_alone": occurrence.alone}


# ---------------------------------------------------------------------------
# The note
# ---------------------------------------------------------------------------


@dataclass
class NoteRead:
    """What the report prints of a note: its text and whose it is.

    ``item`` is the extracted item the text is printed from. With no item the
    text is the writer's own.
    ``candidates`` are the items that each hold a note where the record does
    not say which one is meant: they are named and none is printed.
    """

    text: str = ""
    item: ExtractedItem | None = None
    field: str = ""
    characters: int = 0
    candidates: list[ExtractedItem] = dataclass_field(default_factory=list)


def _bare(text: str) -> str:
    return _SPACE.sub("", text).lower()


def _shared(copy: str, text: str) -> float:
    """How much of ``copy`` stands in ``text``, both without white space, by short runs of it."""
    if copy in text:
        return 1.0
    # A text much shorter than the copy is not the one copied, and is not read against it.
    if len(copy) < _SHINGLE * 2 or len(text) * 2 < len(copy):
        return 0.0
    held = {text[at : at + _SHINGLE] for at in range(len(text) - _SHINGLE + 1)}
    runs = range(len(copy) - _SHINGLE + 1)
    return sum(1 for at in runs if copy[at : at + _SHINGLE] in held) / len(runs)


def _texts(report: Any) -> Iterator[tuple[ExtractedItem, ExtractedValue]]:
    for item in _record(report):
        for text in item.texts:
            yield item, text


def note_candidates(report: Any) -> list[tuple[ExtractedItem, ExtractedValue]]:
    """Each extracted item with its longest text under a field that says it is a note."""
    out: list[tuple[ExtractedItem, ExtractedValue]] = []
    for item in _record(report):
        notes = [text for text in item.texts if names_a_note(text.field)]
        if notes:
            out.append((item, max(notes, key=lambda one: one.characters or len(one.value))))
    return out


def _named(candidates: list[Any], reference: str | None) -> list[Any]:
    """The candidates a writer's reference names: by item id first, else by entry."""
    said = {
        one.lower() for one in re.findall(r"(?:d\d+/)?ext:\d+|ev_\d+", str(reference or ""), re.I)
    }
    if not said:
        return candidates
    by_id = [one for one in candidates if said & {i.lower() for i in one[0].ids}]
    return by_id or [one for one in candidates if said & {i.lower() for i in one[0].entries}]


def read_note(report: Any, note: Any) -> NoteRead:
    """The text the report prints for the note the writer described (``None``: it wrote none)."""
    copy = str(getattr(note, "verbatim_content", None) or "").strip()
    reference = getattr(note, "evidence_ref", None)
    bare = _bare(copy)
    if len(copy.split()) >= _FEWEST_WORDS:
        best: tuple[float, ExtractedItem, ExtractedValue] | None = None
        for item, text in _texts(report):
            shared = _shared(bare, _bare(text.value))
            if shared >= _SAME_TEXT and (best is None or shared > best[0]):
                best = (shared, item, text)
        if best is not None:
            text = best[2]
            return NoteRead(
                text=text.value.strip(),
                item=best[1],
                field=text.field,
                characters=text.characters or len(text.value),
            )
        if "\n" in copy or len(copy) > SHORT_CHARS:
            return NoteRead(text=copy, characters=len(copy))
        # One short line no record holds is a remark on the note, not its text.
    candidates = _named(note_candidates(report), reference) or note_candidates(report)
    if len(candidates) == 1:
        item, text = candidates[0]
        return NoteRead(
            text=text.value.strip(),
            item=item,
            field=text.field,
            characters=text.characters or len(text.value),
        )
    if candidates:
        return NoteRead(candidates=[one for one, _ in candidates])
    return NoteRead(text=copy, characters=len(copy))


def addresses_past(text: str, limit: int) -> list[tuple[str, str]]:
    """Each address of ``text``, by kind and value, its first ``limit`` characters do not hold."""
    from malspark.analysis.extracted_items import _addresses

    shown = {(row["kind"], row["value"]) for row in _addresses(text[:limit])}
    # One the cut runs through is read out of the shown part as a shorter value.
    return [
        (row["kind"], row["value"])
        for row in _addresses(text)
        if (row["kind"], row["value"]) not in shown
    ]


# ---------------------------------------------------------------------------
# The table
# ---------------------------------------------------------------------------


@dataclass
class ExtractedRow:
    """One row of the table: the item, where it was found, the field, the value, its entries."""

    item: ExtractedItem
    field: str
    value: str
    kind: str = ""
    port: int | None = None
    # An address only a text of the item holds.
    in_text: bool = False
    # A long text's whole length: the row names the text, which is printed apart.
    characters: int = 0


def table_rows(report: Any) -> list[ExtractedRow]:
    """The rows of "What the sandbox extracted", what the sandbox states as an address first.

    Then the family labels, the short values, the long texts by their length,
    and the addresses only a text holds.
    """
    ranked: tuple[list[ExtractedRow], ...] = ([], [], [], [], [])
    for item in _record(report):
        for row in item.addresses:
            named = ", ".join(row.fields[:3])
            at = ExtractedRow(item, named, row.value, row.kind, row.port, not row.alone)
            ranked[0 if row.alone else 4].append(at)
        ranked[1].extend(ExtractedRow(item, "family", one) for one in item.family)
        ranked[2].extend(ExtractedRow(item, one.field, one.value) for one in item.values)
        ranked[3].extend(
            ExtractedRow(item, one.field, one.value, characters=one.characters or len(one.value))
            for one in item.texts
        )
        if not (item.addresses or item.family or item.values or item.texts) and item.found:
            ranked[2].append(ExtractedRow(item, item.found[0].field, item.found[0].value))
    return [row for rows in ranked for row in rows]


__all__ = [
    "EXTRACTED_SOURCE",
    "SHORT_CHARS",
    "ExtractedOccurrence",
    "ExtractedRow",
    "NoteRead",
    "addresses_past",
    "extracted_addresses",
    "extracted_from_ledger",
    "extraction_kwargs",
    "item_name",
    "item_place",
    "note_candidates",
    "read_note",
    "table_rows",
]
