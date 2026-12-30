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
    LINK,
    MAX_LISTED,
    NOTE,
    SHORT_CHARS,
    THING,
    UNNAMED,
    VICTIM,
    content_key,
    found_at,
    holds_the_note,
    ids_said,
    is_the_note,
    merge_into,
    merged_role,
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
# Why one a field says is something else publishes nothing, by what it says.
ROLE_REASONS = {
    THING: "the field that holds it names a file, a key, a user or another thing, not an address",
    VICTIM: "a name it stands under says it is somebody else's: a victim's or a target's, a "
    "decoy, an allowed, excluded or tested site",
    LINK: "the field that holds it names the sandbox's or a rule's own link",
    NOTE: "it stands under a note, which may name anybody's address: only a hidden service or a "
    "mailbox is published from there",
    UNNAMED: "no field that holds it says it is the sample's own address",
}
NOT_A_CONTACT = "an extracted value, not a recorded contact"

# A copy of fewer characters than this, white space apart, is a placeholder and
# is compared with no text.
_FEWEST_COMPARED = 24
# How much of a writer's copy a recorded text must hold to be the text it copied.
_SAME_TEXT = 0.8
_SHINGLE = 12
_ENTRY_ID = r"(?:(?:d\d+/)?\bext:\d+|\bev_\d+)"
_ENTRY_NAMED = re.compile(_ENTRY_ID, re.IGNORECASE)
# A citation: ids alone in brackets, or behind a text's last line or sentence.
_CITED = re.compile(rf"[\[(]{_ENTRY_ID}(?:[ ,;]{{1,3}}{_ENTRY_ID}){{0,50}}[\])]", re.IGNORECASE)
_CITED_LAST = re.compile(rf"(?:^|[\n.!?])(\s{{0,9}}{_ENTRY_ID})\Z", re.IGNORECASE)
_CITED_LAST_CHARS = 60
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
        ransom=bool(row.get("ransom")),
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
    place, more = found_at([one.model_dump() for one in item.found])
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
    # What the names it stands under say it is, where none says it is the sample's own.
    role: str = ""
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
    from malspark.extractors.network_extractor import tor_hidden_service, url_host
    from malspark.reporting.ledger_projection import value_key

    out: dict[tuple[str, Any], ExtractedOccurrence] = {}
    for item in _record(report):
        for row in item.addresses:
            if not row.alone and not any(names_a_note(name) for name in row.fields):
                continue
            key = (row.kind, value_key(row.kind, row.value))
            hidden = tor_hidden_service(url_host(row.value) if row.kind == "url" else row.value)
            held = out.get(key)
            if held is None:
                held = out[key] = ExtractedOccurrence(row.kind, row.value, role=row.role)
            elif held.alone == row.alone or hidden:
                held.role = merged_role(held.role, row.role, hidden_service=hidden)
            elif row.alone:
                # What a field states weighs over what another text mentions.
                held.role = row.role
            held.alone = held.alone or row.alone
            if row.port and row.port not in held.ports:
                held.ports.append(row.port)
            if not held.items or held.items[-1] is not item:
                held.items.append(item)
    return list(out.values())


def extraction_kwargs(occurrence: ExtractedOccurrence) -> dict[str, Any]:
    """The publish rule's arguments for an extracted address."""
    return {
        "extracted": occurrence.said(),
        "extracted_alone": occurrence.alone,
        "extracted_role": occurrence.role,
    }


# ---------------------------------------------------------------------------
# The note
# ---------------------------------------------------------------------------


@dataclass
class NoteRead:
    """What the report prints of a note: its text and whose it is.

    ``item`` is the extracted item the text is printed from, ``source`` the value
    of it that holds the text. With no item the text is the writer's own.
    ``characters`` is the note's whole length and ``recorded`` how much of it the
    record holds, both counted as the text is printed.
    ``candidates`` are the items that each hold a note where the record does
    not say which one is meant: they are named and none is printed; with
    ``at_least`` there may be more. ``unrecorded`` is the one item that holds
    the note where the record has no room for its text. ``beside`` is what the
    record holds beside a text of the writer's own that is another.
    """

    text: str = ""
    item: ExtractedItem | None = None
    source: ExtractedValue | None = None
    characters: int = 0
    recorded: int = 0
    candidates: list[ExtractedItem] = dataclass_field(default_factory=list)
    at_least: bool = False
    unrecorded: ExtractedItem | None = None
    beside: NoteRead | None = None


def _uncited(text: str) -> str:
    """A writer's text without the citations it carries."""
    text = _CITED.sub("", text).rstrip()
    for _ in range(MAX_LISTED):
        found = _CITED_LAST.search(text[-_CITED_LAST_CHARS:])
        if found is None:
            break
        text = text[: len(text) - len(found.group(1))].rstrip()
    return text


def _bare(text: str) -> str:
    return _SPACE.sub("", text).lower()


def entries_of_the_text(text: Any, entries: Any) -> list[str]:
    """The entries whose answer holds every line of a text the writer copied, in ledger order.

    The writer is not asked where its copy is from, so the run's answers are read for it:
    a line stands in one however its white space and its escapes are written, and an entry
    whose own call was given the text, a failed one, a repeat and a reference are none.
    ``[]`` for a text too short to be told by its words and where no one entry holds it whole.
    """
    from malspark.analysis.evidence_roots import reading_branch
    from malspark.pipeline.validation import _string_leaves
    from malspark.utils.written_forms import written_forms

    copy = _uncited(str(text or "").strip())
    if entries is None or len(_bare(copy)) < _FEWEST_COMPARED:
        return []
    lines = [
        tuple(dict.fromkeys(_bare(form) for form in written_forms(line.strip().lower())))
        for line in dict.fromkeys(copy.splitlines())
        if _bare(line)
    ]

    def _held(where: str) -> bool:
        bare = _bare(where)
        return all(any(form in bare for form in forms) for forms in lines)

    return [
        str(entry.id)
        for entry_id, entry in entries.entries.items()
        if entry_id not in entries.failed
        and entry_id not in entries.holder_of
        and reading_branch(entry) != "reference"
        and _held(entries.answer_of(entry_id))
        and not _held("\n".join(_string_leaves(getattr(entry, "args", None))))
    ]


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


def _states_ransomware(report: Any) -> bool:
    from malspark.reporting.renderers.markdown import _states_ransomware as stated

    return stated(report)


def note_candidates(report: Any) -> list[tuple[ExtractedItem, ExtractedValue]]:
    """Each extracted item with its longest text under a field that is the note itself.

    Only where the item or the run states ransomware: any program's file may
    have a field of that name.
    """
    out: list[tuple[ExtractedItem, ExtractedValue]] = []
    for item in _record(report):
        notes = [text for text in item.texts if is_the_note(text.field)]
        if notes and (item.ransom or _states_ransomware(report)):
            out.append((item, max(notes, key=lambda one: one.characters or len(one.value))))
    return out


def _unrecorded_notes(report: Any) -> list[ExtractedItem]:
    """The items whose note the record had no room for."""
    return [
        item
        for item in _record(report)
        if item.left_out.get("notes")
        and not any(is_the_note(text.field) for text in item.texts)
        and (item.ransom or _states_ransomware(report))
    ]


def _named(items: list[ExtractedItem], reference: str) -> ExtractedItem | None:
    """The one item a reference names: by item id first, else by entry."""
    said = {one.lower() for one in _ENTRY_NAMED.findall(reference)}
    by_id = [one for one in items if said & {i.lower() for i in one.ids}]
    named = by_id or [one for one in items if said & {i.lower() for i in one.entries}]
    return named[0] if len(named) == 1 else None


def _names_one(items: list[ExtractedItem], text: str) -> bool:
    """Whether a text names one of the items by its id or its entry."""
    said = {one.lower() for one in _ENTRY_NAMED.findall(text)}
    return any(said & {one.lower() for one in [*item.ids, *item.entries]} for item in items)


def _held_text(copy: str, report: Any) -> tuple[ExtractedItem, ExtractedValue] | None:
    """The recorded text a writer's copy (``_bare``) is of, or ``None``.

    A note's text holds the copy, which may be cut. Any other text is the one
    copied only where the copy is most of it too: a payload's strings hold every
    line of the note it carries. Of several the one the copy covers most.
    """
    notes: list[tuple[float, float, ExtractedItem, ExtractedValue]] = []
    others: list[tuple[float, float, ExtractedItem, ExtractedValue]] = []
    for item, text in _texts(report):
        bare = _bare(text.value)
        shared = _shared(copy, bare)
        if shared < _SAME_TEXT:
            continue
        covered = _shared(bare, copy)
        if holds_the_note(text.field):
            notes.append((shared, covered, item, text))
        elif covered >= _SAME_TEXT:
            others.append((shared, covered, item, text))
    for found in (notes, others):
        if found:
            best = max(found, key=lambda one: one[:2])
            return best[2], best[3]
    return None


def _from_the_record(item: ExtractedItem, text: ExtractedValue) -> NoteRead:
    whole = text.characters or len(text.value)
    if whole > len(text.value):
        # Its end is not recorded: what is held is printed as it is and counted so.
        return NoteRead(text.value, item, text, whole, len(text.value))
    printed = text.value.strip()
    return NoteRead(printed, item, text, len(printed), len(printed))


def read_note(report: Any, note: Any) -> NoteRead:
    """The text the report prints for the note the writer described (``None``: it wrote none).

    The record's text stands for the writer's where that is a copy of it, names
    the item that holds it, or is too short to be a note. Any other text of the
    writer's is printed as written, with what the record holds ``beside`` it.
    """
    copy = str(getattr(note, "verbatim_content", None) or "").strip()
    uncited = _uncited(copy)
    bare = _bare(uncited)
    if len(bare) >= _FEWEST_COMPARED:
        found = _held_text(bare, report)
        if found is not None:
            return _from_the_record(*found)
    texts = {id(item): (item, text) for item, text in note_candidates(report)}
    unrecorded = _unrecorded_notes(report)
    items = [*(item for item, _ in texts.values()), *unrecorded]
    # Items the reading did not record may hold a note too.
    more = bool(getattr(report, "extracted_left_out", 0))
    reference = f"{getattr(note, 'evidence_ref', None) or ''} {copy}"
    meant = _named(items, reference) or (items[0] if len(items) == 1 and not more else None)
    own = NoteRead(text=copy, characters=len(copy), recorded=len(copy))
    if not items:
        return own
    if meant is None:
        held = NoteRead(candidates=items, at_least=more)
    elif id(meant) in texts:
        held = _from_the_record(*texts[id(meant)])
    else:
        held = NoteRead(unrecorded=meant)
    if len(bare) < _FEWEST_COMPARED or _names_one(items, uncited):
        return held
    own.beside = held
    return own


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


def addresses_lacking(note: NoteRead, limit: int) -> list[tuple[str, str]]:
    """Each address of a note's item, by kind and value, its first ``limit`` characters lack.

    For a note whose end is not recorded: the item was read whole, so its record
    holds addresses no printed part does.
    """
    from malspark.analysis.extracted_items import _addresses

    shown = {(row["kind"], row["value"]) for row in _addresses(note.text[:limit])}
    held = [(row.kind, row.value) for row in note.item.addresses] if note.item else []
    return [one for one in held if one not in shown]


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
        unplaced = [one for one in item.found if one.unplaced]
        ranked[2].extend(ExtractedRow(item, one.field, one.value) for one in unplaced)
        held = item.addresses or item.family or item.values or item.texts or unplaced
        if not held and item.found:
            ranked[2].append(ExtractedRow(item, item.found[0].field, item.found[0].value))
    return [row for rows in ranked for row in rows]


__all__ = [
    "EXTRACTED_SOURCE",
    "SHORT_CHARS",
    "ExtractedOccurrence",
    "ExtractedRow",
    "NoteRead",
    "addresses_lacking",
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
