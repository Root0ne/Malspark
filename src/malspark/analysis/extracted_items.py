"""What a sandbox extracted by itself, read once for every reader.

A sandbox takes configurations, contact and server addresses, credentials and
the text of a note out of a sample or of a file it wrote. The normalised report
holds them at one place (``extracted``) in the shape each sandbox gives them: a
list of items, a block of named lists, configurations nested to any depth. No
sandbox's name and no vendor's key is a rule here; a field is named by the path
of keys the sandbox wrote.

:func:`read_extracted` gives, per item: its ids as ``sandbox_items`` serves it
(``ext:1``, ``d2/ext:1``), where it was found (``found``), the family label as
the sandbox's own word (``family``), and its values by field: the addresses the
platform's own extractor reads (``addresses``), the short values (``values``)
and the long texts with their length (``texts``). Items that hold the same
values are one item with every id and every place.

An address is ``alone`` where a field holds it and nothing else (a port, a
path or its peers of a list beside it apart): the sandbox states it as an
address. One that only stands inside a text, or in a list that is mostly no
addresses (the strings of a payload), is ``alone: false``. A field that names a
document (a rule's reference, an author's page) gives no address.

Linear in the report and bounded: what is not recorded is counted, by item
(``left_out``) and by the items not recorded at all (``items_left_out``).
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterator, Mapping, Sequence
from typing import Any

from malspark.analysis.sandbox_sections import ITEMS_TOOL, Sections, qualified
from malspark.schemas.sandbox_document import place_path
from malspark.schemas.sandbox_report import stored_place

TOOL = "sandbox_extracted"
KIND = "sandbox_extracted"
RENDERER = "sandbox_extracted"

# A text is long where it has a line break or more characters than this.
SHORT_CHARS = 300
# What one answer records at most; the rest is counted.
MAX_ITEMS = 1_000
MAX_LEAVES = 50_000
MAX_DEPTH = 64
MAX_ADDRESSES = 500
MAX_TEXT_CHARS = 65_536
MAX_RECORDED_CHARS = 131_072
# How much text the extractor reads for addresses in all.
MAX_READ_CHARS = 4_000_000
# How many ids and places of one item are listed; the rest are counted.
MAX_LISTED = 50
_KEY_CHARS = 64

# The kinds of the platform's extractor that are an address somebody is reached at.
ADDRESS_KINDS = frozenset({"url", "domain", "ip", "email", "crypto_wallet"})
# The fields of an item itself that say where it was found, the most telling first.
_PLACE_FIELDS = (
    "path",
    "file_path",
    "filepath",
    "file",
    "filename",
    "file_name",
    "guest_path",
    "guest_paths",
    "resource",
    "task",
    "tasks",
)
_FAMILY_WORDS = frozenset({"family", "families"})
# The words of a field that names a document about the item, no address of it.
_DOCUMENT_WORDS = frozenset(
    {"reference", "references", "author", "description", "license", "meta", "metadata"}
)
# The words of a field that holds a note to a reader.
_NOTE_WORDS = frozenset({"note", "notes", "ransomnote"})
_WORD = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])")
# A list of more members than this, fewer than half of them addresses, is read as one text.
_LIST_IS_A_TEXT = 16
_JUDGED_MEMBERS = 64
_BETWEEN_ADDRESSES = re.compile(r"[\s,;|]+")
_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]{0,31}://")
_AFTER_A_HOST = re.compile(r"(?::(\d{1,5}))?(?:/\S*)?")
# The shortest text the extractor finds a wallet in; anything else needs a dot.
_WALLET_CHARS = 26


def words_of(field: str) -> set[str]:
    """The words of a field's path, lower case (``ransom_note.urls``, ``ransomNote``)."""
    return {word.lower() for word in _WORD.findall(field)}


def names_a_note(field: str) -> bool:
    """Whether a field's own names say it holds a note."""
    return bool(words_of(field) & _NOTE_WORDS)


def _said(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    try:
        return str(value)
    except ValueError:  # an integer of more digits than Python writes
        return "a number too long to write"


def _leaves(fields: Mapping[str, Any], left_out: dict[str, int]) -> Iterator[tuple[str, Any]]:
    """Each value of an item with the path of keys it stands under, in the item's order."""
    stack: list[tuple[str, Any, int]] = [
        (str(key)[:_KEY_CHARS], value, 1) for key, value in reversed(list(fields.items()))
    ]
    while stack:
        field, value, depth = stack.pop()
        if value is None or value in ("", [], {}):
            continue
        if not isinstance(value, Mapping | list | tuple):
            yield field, value
        elif depth >= MAX_DEPTH:
            left_out["nested"] = left_out.get("nested", 0) + 1
        elif isinstance(value, Mapping):
            stack.extend(
                (f"{field}.{str(key)[:_KEY_CHARS]}", held, depth + 1)
                for key, held in reversed(list(value.items()))
            )
        elif _reads_as_a_text(value):
            yield field, "\n".join(value)
        else:
            stack.extend((field, held, depth + 1) for held in reversed(value))


def _reads_as_a_text(members: Sequence[Any]) -> bool:
    """Whether a list is one text in lines (a payload's strings) rather than values."""
    if len(members) <= _LIST_IS_A_TEXT or not all(isinstance(one, str) for one in members):
        return False
    judged = members[:_JUDGED_MEMBERS]
    held = sum(1 for one in judged if any(row["alone"] for row in _addresses(one)))
    return held * 2 < len(judged)


def _addresses(text: str) -> list[dict[str, Any]]:
    """The addresses the platform's extractor reads in ``text``, each once, in its order."""
    if len(text) < 4 or ("." not in text and len(text) < _WALLET_CHARS):
        return []
    from malspark.extractors.network_extractor import url_host
    from malspark.tools.strings import iter_string_iocs

    file_names: dict[str, str] = {}
    rows = [
        row
        for row in iter_string_iocs(text.encode("utf-8", "replace"), file_names=file_names)
        if row["kind"] in ADDRESS_KINDS
    ]
    # The host of a URL and of a mailbox is said by it; a file's name is none.
    said = {url_host(row["value"]).lower() for row in rows if row["kind"] == "url"}
    said |= {row["value"].rpartition("@")[2].lower() for row in rows if row["kind"] == "email"}
    said |= {name.lower() for name in file_names}
    rows = [
        row
        for row in rows
        if row["kind"] != "domain" or row["value"].lower().rstrip(".") not in said
    ]
    stated = {} if len(text) > MAX_LISTED * SHORT_CHARS else _stated(text, rows)
    return [
        {
            "kind": row["kind"],
            "value": row["value"],
            "alone": row["value"] in stated,
            **({"port": stated[row["value"]]} if stated.get(row["value"]) else {}),
        }
        for row in rows
    ]


def _stated(text: str, rows: Sequence[Mapping[str, Any]]) -> dict[str, int]:
    """The addresses ``text`` consists of, each with its port (0: none), or ``{}``.

    A text that holds a word that is no address states none: it is prose.
    """
    held = {str(row["value"]).lower(): str(row["value"]) for row in rows}
    out: dict[str, int] = {}
    for token in _BETWEEN_ADDRESSES.split(text.strip()):
        if not token:
            continue
        lowered = token.lower()
        if lowered in held:
            out.setdefault(held[lowered], 0)
            continue
        scheme = _SCHEME.match(lowered)
        bare = lowered[scheme.end() :] if scheme else lowered
        host = re.split(r"[:/]", bare, maxsplit=1)[0]
        rest = _AFTER_A_HOST.fullmatch(bare, len(host))
        if host not in held or rest is None:
            return {}
        port = int(rest.group(1) or 0)
        out[held[host]] = port if 0 < port < 65536 else 0
    return out


class _Room:
    """What an answer may still record, over all its items."""

    def __init__(self) -> None:
        self.chars = MAX_RECORDED_CHARS
        self.leaves = MAX_LEAVES
        self.addresses = MAX_ADDRESSES
        self.read = MAX_READ_CHARS

    def takes(self, *texts: str) -> bool:
        size = sum(len(text) for text in texts)
        if size > self.chars:
            return False
        self.chars -= size
        return True


def _count(left_out: dict[str, int], what: str) -> None:
    left_out[what] = left_out.get(what, 0) + 1


def _read_item(fields: Mapping[str, Any], room: _Room) -> dict[str, Any]:
    """One item's place, family label and values, by field."""
    left_out: dict[str, int] = {}
    found: list[dict[str, str]] = []
    family: list[str] = []
    addresses: dict[tuple[str, str], dict[str, Any]] = {}
    values: dict[tuple[str, str], None] = {}
    texts: dict[tuple[str, str], int] = {}
    held = {str(key).lower(): key for key in fields}
    places = [held[name] for name in _PLACE_FIELDS if name in held]
    for key in places:
        stated = fields[key] if isinstance(fields[key], list | tuple) else [fields[key]]
        said = [one for one in stated if isinstance(one, str | int) and one != ""]
        for one in said[:MAX_LISTED]:
            text = _said(one)[: SHORT_CHARS * 4]
            if room.takes(text):
                found.append({"field": str(key)[:_KEY_CHARS], "value": text})
    rest = {key: value for key, value in fields.items() if key not in places}
    # A place that is a structure of its own is read as any other field.
    rest.update({key: fields[key] for key in places if isinstance(fields[key], Mapping)})
    for field, value in _leaves(rest, left_out):
        if room.leaves <= 0:
            _count(left_out, "values")
            continue
        room.leaves -= 1
        text = _said(value)
        if not text.strip():
            continue
        words = words_of(field)
        if words_of(field.rpartition(".")[2]) & _FAMILY_WORDS and len(text) <= SHORT_CHARS:
            if text not in family and room.takes(text):
                family.append(text)
            continue
        read: list[dict[str, Any]] = []
        if not words & _DOCUMENT_WORDS:
            if len(text) <= room.read:
                room.read -= len(text)
                read = _addresses(text)
            else:
                _count(left_out, "unsearched")
        for row in read:
            key_of = (row["kind"], row["value"])
            known = addresses.get(key_of)
            if known is None:
                if room.addresses <= 0 or not room.takes(row["value"], field):
                    _count(left_out, "addresses")
                    continue
                room.addresses -= 1
                known = addresses[key_of] = {**row, "fields": []}
            known["alone"] = known["alone"] or row["alone"]
            if row.get("port"):
                known.setdefault("port", row["port"])
            if field not in known["fields"] and len(known["fields"]) < MAX_LISTED:
                known["fields"].append(field)
        if read and all(row["alone"] for row in read):
            # The field is these addresses and nothing else.
            continue
        if len(text) > SHORT_CHARS or "\n" in text or "\r" in text:
            kept = text[:MAX_TEXT_CHARS]
            if (field, kept) not in texts:
                if room.takes(kept, field):
                    texts[(field, kept)] = len(text)
                else:
                    _count(left_out, "texts")
        elif (field, text) not in values:
            if room.takes(text, field):
                values[(field, text)] = None
            else:
                _count(left_out, "values")
    return {
        "found": found,
        "family": family,
        "addresses": list(addresses.values()),
        "values": [{"field": field, "value": value} for field, value in values],
        "texts": [
            {"field": field, "text": text, "characters": length}
            for (field, text), length in texts.items()
        ],
        **({"left_out": left_out} if left_out else {}),
    }


def _items(
    report: Mapping[str, Any], normalised_by: Sequence[str] | None, detonation: str
) -> Iterator[tuple[str, str, Mapping[str, Any]]]:
    """Each item: its id, the list it stands in where that has a name, and its fields.

    A block's member that is no list has no id: ``sandbox_items`` serves lists.
    """
    sections = Sections(report, normalised_by, detonation)
    path = place_path("extracted")
    for item in sections.items("extracted"):
        kind = str(item.get("kind") or "")
        yield str(item["id"]), "" if kind == path else kind, item["fields"]
    block = stored_place(report, "extracted")
    if isinstance(block, Mapping):
        for key in sorted(block, key=str):
            value = block[key]
            if value in (None, "", [], {}) or isinstance(value, list):
                continue
            yield "", str(key), value if isinstance(value, Mapping) else {"value": value}


def content_key(item: Mapping[str, Any]) -> str:
    """What an item holds, as one digest, or ``""`` where it holds nothing or part of it is
    left out: items of one key are the same item, wherever each was found."""
    if item.get("left_out"):
        return ""
    held = [
        sorted((row["kind"], row["value"], row.get("port") or 0) for row in item["addresses"]),
        sorted((row["field"], row["value"]) for row in item["values"]),
        sorted((row["field"], row["characters"], row["text"]) for row in item["texts"]),
    ]
    if not any(held):
        return ""
    written = json.dumps([item.get("list") or "", sorted(item["family"]), held])
    return hashlib.sha256(written.encode("utf-8", "replace")).hexdigest()


def merge_into(held: dict[str, Any], other: Mapping[str, Any]) -> None:
    """Give ``held`` the ids and the places of ``other``, an item that holds the same values."""
    for one in other.get("ids") or []:
        if one in held["ids"]:
            continue
        if len(held["ids"]) < MAX_LISTED:
            held["ids"].append(one)
        else:
            held["more_ids"] = held.get("more_ids", 0) + 1
    if other.get("more_ids"):
        held["more_ids"] = held.get("more_ids", 0) + other["more_ids"]
    for place in other.get("found") or []:
        if place not in held["found"]:
            if len(held["found"]) < MAX_LISTED:
                held["found"].append(place)
            else:
                held["more_places"] = held.get("more_places", 0) + 1


def read_extracted(
    report: Mapping[str, Any] | None,
    normalised_by: Sequence[str] | None = None,
    detonation: str = "",
) -> dict[str, Any] | None:
    """What the sandbox extracted, or ``None`` where the report holds no item."""
    if not isinstance(report, Mapping) or not stored_place(report, "extracted"):
        return None
    room = _Room()
    items: list[dict[str, Any]] = []
    known: dict[str, dict[str, Any]] = {}
    stated = left = 0
    for item_id, listed, fields in _items(report, normalised_by, detonation):
        stated += 1
        if len(items) >= MAX_ITEMS or room.leaves <= 0:
            left += 1
            continue
        read = {
            "ids": [item_id] if item_id else [],
            **({"list": listed[:_KEY_CHARS]} if listed else {}),
            **_read_item(fields, room),
        }
        key = content_key(read)
        if key and key in known:
            merge_into(known[key], read)
            continue
        items.append(read)
        if key:
            known[key] = read
    if not stated:
        return None
    return {
        "items": items,
        "items_stated": stated,
        **({"items_left_out": left} if left else {}),
        "tool": ITEMS_TOOL,
        **({"detonation": detonation} if detonation else {}),
    }


# What each count of an item's ``left_out`` says.
_LEFT_OUT_WORDS = {
    "addresses": "addresses not recorded",
    "values": "values not recorded",
    "texts": "long texts not recorded",
    "nested": "values nested too deep to read",
    "unsearched": "texts not searched for addresses",
}


def left_out_said(left_out: Any) -> list[str]:
    """What an item's reading left out, as every surface counts it (``12 values not recorded``)."""
    if not isinstance(left_out, Mapping):
        return []
    return [
        f"{count:,} {_LEFT_OUT_WORDS[what]}"
        for what, count in left_out.items()
        if what in _LEFT_OUT_WORDS
    ]


def ids_said(ids: Sequence[str], more: int = 0, detonation: str = "") -> str:
    """An item's ids as every surface lists them; ``""`` where the sandbox's block gives none."""
    listed = [qualified(detonation, one) if "/" not in one else one for one in ids]
    if len(listed) > 3:
        more += len(listed) - 3
        listed = listed[:3]
    return ", ".join(listed) + (f" and {more:,} more" if more else "")


def found_at(places: Sequence[Mapping[str, Any]]) -> tuple[str, int]:
    """The most telling place an item was found at, and how many further places of that field."""
    if not places:
        return "", 0
    first = places[0]
    same = [one for one in places if one["field"] == first["field"]]
    return str(first["value"]), len(same) - 1
