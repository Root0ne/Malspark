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
document (a rule's author, a description) gives no address.

A field says what its value is, and so does each block above it: ``role`` is
what the fields that hold an address say it is where that is no address of the
sample's (:data:`OTHER_ROLES`), by the general words of field names alone. It
is absent where a field states no other role.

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
from malspark.schemas.sandbox_report import reading_of_run, stored_place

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
# The fields of an item itself that say where it was found, the most telling
# first: the guest's place, then what may be one, then the sandbox's own name for it.
_GUEST_FIELDS = ("guest_path", "guest_paths", "filepath")
_PATH_FIELDS = ("path", "file_path", "file", "filename", "file_name")
_SOURCE_FIELDS = ("resource", "task", "tasks")
_FAMILY_WORDS = frozenset({"family", "families"})
# The words of a field that names a document about the item, no address of it.
_DOCUMENT_WORDS = frozenset({"author", "description", "license", "meta", "metadata"})
# The words of a field that holds a note to a reader.
_NOTE_WORDS = frozenset({"note", "notes", "ransomnote"})
# The last word of a field that is the note itself.
_NOTE_ITSELF = frozenset({"note", "ransomnote"})
# A short value that is the sandbox's word for what the item is of.
_RANSOM_VALUES = frozenset({"ransom", "ransomware"})
# A word of a field's name: a run of one case with the digits after it, a plural
# of capitals (``URLs``) as one word.
_WORD = re.compile(r"(?:[A-Z]{2,}s(?![a-z])|[A-Z]+(?![a-z])|[A-Z]?[a-z]+)\d*")

# What a field's words say its value is where that is no address of the sample's.
THING, VICTIM, LINK, UNNAMED = "thing", "victim", "link", "unnamed"
OTHER_ROLES: dict[str, frozenset[str]] = {
    VICTIM: frozenset(
        {"victim", "company", "organisation", "organization"}
        | {"target", "targeted", "inject", "injected", "injection", "webinject"}
        | {"allow", "allowed", "allowlist", "whitelist", "whitelisted"}
        | {"exclude", "excluded", "exclusion", "ignore", "ignored", "skip", "skipped"}
        | {"blacklist", "blacklisted", "blocklist", "denylist"}
    ),
    LINK: frozenset(
        {"report", "permalink", "source", "signature", "reference", "analysis", "analyses"}
        | {"sandbox", "rule"}
    ),
    THING: frozenset(
        {"file", "filename", "filepath", "path", "folder", "directory"}
        | {"library", "dll", "log", "logfile", "mutex", "mutant", "key"}
        | {"user", "username", "name", "campaign", "label"}
    ),
}
# An item's own field of this one name links the item, not the sample.
_ITEM_LINK = "link"
# The words of a field that says its value is a host.
_HOST_WORDS = frozenset(
    {"host", "hostname", "server", "c2", "cnc", "domain", "url", "uri", "address", "addr"}
    | {"gate", "gateway", "relay", "contact", "endpoint", "website"}
)
# The keys of a block that says beside a value what the value is
# (``{"type": "mutex", "value": ...}``), and those the value stands under.
_SAYING_KEYS = frozenset({"type", "kind", "key", "name", "field", "label", "category"})
_SAID_KEYS = frozenset({"value", "values", "data", "content"})
_A_LABEL = re.compile(r"[\w &\-]+")
# A list of more members than this, fewer than half of them addresses, is read as one text.
_LIST_IS_A_TEXT = 16
_JUDGED_MEMBERS = 64
_BETWEEN_ADDRESSES = re.compile(r"[\s,;|]+")
_DRIVE = re.compile(r"[\"']?(?:[A-Za-z]:[\\/]|[%\\])")
_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]{0,31}://")
_AFTER_A_HOST = re.compile(r"(?::(\d{1,5}))?(?:/\S*)?")
# The shortest text the extractor finds a wallet in; anything else needs a dot.
_WALLET_CHARS = 26


def _name_words(field: str) -> list[str]:
    return [word.lower() for word in _WORD.findall(field)]


def words_of(field: str) -> set[str]:
    """The words of a field's path, lower case (``ransom_note.urls``, ``ransomNote``)."""
    return set(_name_words(field))


def names_a_note(field: str) -> bool:
    """Whether a field's own names say it holds a note."""
    return bool(words_of(field) & _NOTE_WORDS)


def is_the_note(field: str) -> bool:
    """Whether a field's name ends in the note itself (``ransom_note``, not ``note_script``)."""
    words = _name_words(field.rpartition(".")[2])
    return bool(words) and words[-1] in _NOTE_ITSELF


def holds_the_note(field: str) -> bool:
    """Whether a field or a block above it is a note itself (``ransom_note.text``)."""
    return any(
        is_the_note(part) or (names_ransom(part) and part.lower().endswith("notes"))
        for part in field.split(".")
    )


def names_ransom(field: str) -> bool:
    """Whether a field's own names speak of a ransom (``ransom_note``, ``ransomware``)."""
    return any(word.startswith("ransom") for word in _name_words(field))


def _singulars(field: str) -> set[str]:
    """The words of a field's path, each beside its singular and without a number after it."""
    out: set[str] = set()
    for word in _name_words(field):
        for one in (word, word.rstrip("0123456789")):
            out.add(one)
            if one.endswith("ies"):
                out.add(f"{one[:-3]}y")
            elif one.endswith("s"):
                out |= {one[:-1], one[:-2] if one.endswith("es") else one[:-1]}
    return out


def role_of(said: str, bare: bool = False) -> str:
    """What the names a value stands under say it is, where that is no address of the sample's.

    ``said`` is the field's path with every block above it. ``bare`` is a name
    of two labels with no scheme, port or path: a file's or a mutex's name has
    that form too, so it is a host only where the field names one.
    """
    parts = [_singulars(part) for part in said.split(".")]
    words: set[str] = set().union(*parts)
    for role in (VICTIM, LINK):
        if words & OTHER_ROLES[role]:
            return role
    # The name of a host (``domain_name``) is the host.
    named = {"name"} if any("name" in part and part & _HOST_WORDS for part in parts) else set()
    if (words - named) & OTHER_ROLES[THING]:
        return THING
    if said.lower() == _ITEM_LINK:
        return LINK
    return UNNAMED if bare and not words & _HOST_WORDS else ""


def merged_role(one: str, other: str, *, hidden_service: bool = False) -> str:
    """What two fields that hold one address say it is together.

    A victim's stays a victim's whatever else names it, a hidden service apart,
    which is no victim's site; else a field that states no other role decides.
    """
    if VICTIM in (one, other) and not hidden_service:
        return VICTIM
    return one if one and other else ""


def _said(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    try:
        return str(value)
    except ValueError:  # an integer of more digits than Python writes
        return "a number too long to write"


def _said_beside(block: Mapping[Any, Any], key: Any) -> str:
    """What a block says beside its value that the value is, as one more block above it.

    Only of a value or a list of them: the name beside a block is the block's own.
    """
    held = block[key] if isinstance(block[key], list | tuple) else [block[key]]
    if str(key).lower() not in _SAID_KEYS or any(
        isinstance(one, Mapping | list | tuple) for one in held
    ):
        return ""
    said = [
        value[:_KEY_CHARS]
        for name, value in block.items()
        if str(name).lower() in _SAYING_KEYS
        and isinstance(value, str)
        and _A_LABEL.fullmatch(value[:_KEY_CHARS])
    ]
    return ".".join(said)


def _leaves(fields: Mapping[str, Any], left_out: dict[str, int]) -> Iterator[tuple[str, str, Any]]:
    """Each value of an item with the path of keys it stands under, in the item's order.

    The second text is what the blocks it stands in say beside it of what it is.
    """
    stack: list[tuple[str, str, Any, int]] = [
        (str(key)[:_KEY_CHARS], _said_beside(fields, key), value, 1)
        for key, value in reversed(list(fields.items()))
    ]
    while stack:
        field, beside, value, depth = stack.pop()
        if value is None or value in ("", [], {}):
            continue
        if not isinstance(value, Mapping | list | tuple):
            yield field, beside, value
        elif depth >= MAX_DEPTH:
            left_out["nested"] = left_out.get("nested", 0) + 1
        elif isinstance(value, Mapping):
            stack.extend(
                (
                    f"{field}.{str(key)[:_KEY_CHARS]}",
                    _said_beside(value, key),
                    held,
                    depth + 1,
                )
                for key, held in reversed(list(value.items()))
            )
        elif _reads_as_a_text(value):
            yield field, beside, "\n".join(value)
        else:
            stack.extend((field, beside, held, depth + 1) for held in reversed(value))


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
            **({"port": stated[row["value"]][0]} if stated.get(row["value"], (0,))[0] else {}),
            **(
                {"bare": True} if row["kind"] == "domain" and _is_bare(row["value"], stated) else {}
            ),
        }
        for row in rows
    ]


def _is_bare(name: str, stated: Mapping[str, tuple[int, bool]]) -> bool:
    """Whether a field states ``name`` as two labels with nothing before or after them."""
    return name in stated and stated[name][1] and name.strip(".").count(".") == 1


def _stated(text: str, rows: Sequence[Mapping[str, Any]]) -> dict[str, tuple[int, bool]]:
    """The addresses ``text`` consists of, or ``{}``: each with its port (0: none) and whether
    it stands there with no scheme, port or path.

    A text that holds a word that is no address states none: it is prose.
    """
    held = {str(row["value"]).lower(): str(row["value"]) for row in rows}
    out: dict[str, tuple[int, bool]] = {}
    for token in _BETWEEN_ADDRESSES.split(text.strip()):
        if not token:
            continue
        lowered = token.lower()
        if lowered in held:
            out.setdefault(held[lowered], (0, True))
            continue
        scheme = _SCHEME.match(lowered)
        bare = lowered[scheme.end() :] if scheme else lowered
        host = re.split(r"[:/]", bare, maxsplit=1)[0]
        rest = _AFTER_A_HOST.fullmatch(bare, len(host))
        if host not in held or rest is None:
            return {}
        port = int(rest.group(1) or 0)
        out[held[host]] = (port if 0 < port < 65536 else 0, False)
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


def _may_be_storage(field: str, path: str) -> bool:
    """Whether a path nobody declares the guest's may be one of the sandbox's own server.

    A path with a root or a folder and no drive has that form; the sandbox's
    name for a resource may hold a slash, and is a path only from the root.
    """
    if field in _SOURCE_FIELDS:
        return path.startswith("/")
    return "/" in path and not _DRIVE.match(path)


def _read_item(
    fields: Mapping[str, Any], room: _Room, listed: str = "", guest: Sequence[str] = ()
) -> dict[str, Any]:
    """One item's place, family label and values, by field.

    ``listed`` is the list it stands in, ``guest`` the fields its reader declares
    hold the guest's path.
    """
    from malspark.extractors.network_extractor import tor_hidden_service, url_host

    left_out: dict[str, int] = {}
    found: list[dict[str, Any]] = []
    family: list[str] = []
    addresses: dict[tuple[str, str], dict[str, Any]] = {}
    values: dict[tuple[str, str], None] = {}
    texts: dict[tuple[str, str], int] = {}
    ransom = False
    held = {str(key).lower(): key for key in fields}
    guests = dict.fromkeys([*_GUEST_FIELDS, *(name.lower() for name in guest)])
    named = dict.fromkeys([*guests, *_PATH_FIELDS, *_SOURCE_FIELDS])
    places = [held[name] for name in named if name in held]
    for key in places:
        stated = fields[key] if isinstance(fields[key], list | tuple) else [fields[key]]
        said = [one for one in stated if isinstance(one, str | int) and one != ""]
        for one in said[:MAX_LISTED]:
            text = _said(one)[: SHORT_CHARS * 4]
            if room.takes(text):
                # Such a path is told under its field and never as the place.
                name = str(key).lower()
                unsaid = name not in guests and _may_be_storage(name, text)
                row = {"field": str(key)[:_KEY_CHARS], "value": text}
                found.append({**row, "unplaced": True} if unsaid else row)
    rest = {key: value for key, value in fields.items() if key not in places}
    # A place that is a structure of its own is read as any other field.
    rest.update({key: fields[key] for key in places if isinstance(fields[key], Mapping)})
    for field, beside, value in _leaves(rest, left_out):
        if room.leaves <= 0:
            _count(left_out, "values")
            continue
        room.leaves -= 1
        text = _said(value)
        if not text.strip():
            continue
        words = words_of(field)
        named_by = ".".join(part for part in (listed, field, beside) if part)
        ransom = ransom or names_ransom(named_by) or text.strip().lower() in _RANSOM_VALUES
        if words_of(field.rpartition(".")[2]) & _FAMILY_WORDS and len(text) <= SHORT_CHARS:
            ransom = ransom or names_ransom(text)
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
        a_note = names_a_note(field)
        roles: dict[bool, str] = {}
        for row in read:
            key_of = (row["kind"], row["value"])
            named_bare = row.pop("bare", False)
            # A hidden service is an address by itself, in a note's text as in a field.
            hidden = tor_hidden_service(
                url_host(row["value"]) if row["kind"] == "url" else row["value"]
            )
            bare = bool(named_bare) and not hidden
            states = row["alone"] or (hidden and a_note)
            if states and bare not in roles:
                roles[bare] = role_of(named_by, bare)
            known = addresses.get(key_of)
            if known is None:
                if room.addresses <= 0 or not room.takes(row["value"], field):
                    _count(left_out, "addresses")
                    continue
                room.addresses -= 1
                known = addresses[key_of] = {**row, "fields": []}
            if states:
                role = roles[bare]
                if "role" in known:
                    role = merged_role(known["role"], role, hidden_service=hidden)
                known["role"] = role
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
                    _count(left_out, "notes" if is_the_note(field) else "texts")
        elif (field, text) not in values:
            if room.takes(text, field):
                values[(field, text)] = None
            else:
                _count(left_out, "values")
    return {
        "found": found,
        "family": family,
        **({"ransom": True} if ransom else {}),
        "addresses": [
            {name: value for name, value in row.items() if name != "role" or value}
            for row in addresses.values()
        ],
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
        sorted(
            # What the fields say an address is belongs to it: a victim's site is
            # not the same row as a server.
            (row["kind"], row["value"], row.get("port") or 0, row.get("role") or "")
            for row in item["addresses"]
        ),
        sorted((row["field"], row["value"]) for row in item["values"]),
        sorted((row["field"], row["characters"], row["text"]) for row in item["texts"]),
    ]
    if not any(held):
        return ""
    written = json.dumps([item.get("list") or "", sorted(item["family"]), held])
    return hashlib.sha256(written.encode("utf-8", "replace")).hexdigest()


def merge_into(held: dict[str, Any], other: Mapping[str, Any]) -> None:
    """Give ``held`` the ids and the places of ``other``, an item that holds the same values."""
    if other.get("ransom"):
        held["ransom"] = True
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
    reading = reading_of_run(normalised_by)
    guest = reading.guest_path_fields if reading is not None else ()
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
            **_read_item(fields, room, listed, guest),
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


# What each count of an item's ``left_out`` says, of one and of several.
_LEFT_OUT_WORDS = {
    "addresses": ("address not recorded", "addresses not recorded"),
    "values": ("value not recorded", "values not recorded"),
    "texts": ("long text not recorded", "long texts not recorded"),
    "notes": ("note's text not recorded", "notes' texts not recorded"),
    "nested": ("value nested too deep to read", "values nested too deep to read"),
    "unsearched": ("text not searched for addresses", "texts not searched for addresses"),
}


def left_out_said(left_out: Any) -> list[str]:
    """What an item's reading left out, as every surface counts it (``12 values not recorded``)."""
    if not isinstance(left_out, Mapping):
        return []
    return [
        f"{count:,} {_LEFT_OUT_WORDS[what][count != 1]}"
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
    """The most telling place an item was found at, and how many further places of that field.

    A path nothing says is the guest's (``unplaced``) is none.
    """
    places = [one for one in places if not one.get("unplaced")]
    if not places:
        return "", 0
    first = places[0]
    same = [one for one in places if one["field"] == first["field"]]
    return str(first["value"]), len(same) - 1
