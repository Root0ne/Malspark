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

An address is the sample's own contact only where a name says so: ``role`` is
what the names an address stands under say it is instead (:func:`role_of`), by
the general words of field names alone, and is absent where a field says that it
is the sample's.

Linear in the report and bounded: what is not recorded is counted, by item
(``left_out``) and by the items not recorded at all (``items_left_out``).
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterator, Mapping, Sequence
from typing import Any, NamedTuple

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

# What the names above a value say it is where they do not say it is an address of
# the sample's: a thing with an address's form, somebody else's site, a link of the
# sandbox or a rule, an address a note may name, or nothing at all.
THING, VICTIM, LINK, NOTE, UNNAMED = "thing", "victim", "link", "note", "unnamed"
OTHER_ROLES: dict[str, frozenset[str]] = {
    VICTIM: frozenset(
        {"victim", "company", "organisation", "organization", "customer", "client", "bank"}
        | {"target", "targeted", "inject", "injected", "injection", "webinject"}
        | {"allow", "allowed", "allowlist", "whitelist", "whitelisted"}
        | {"exclude", "excluded", "exclusion", "ignore", "ignored", "skip", "skipped"}
        | {"block", "blocked", "blacklist", "blacklisted", "blocklist", "denylist"}
        | {"decoy", "fake", "cover", "spoof", "spoofed", "phished", "brand"}
        | {"legit", "legitimate", "benign", "trusted", "safe", "safelist", "not", "non"}
        | {"check", "test", "header", "referer", "referrer", "sinkhole", "sinkholed"}
        | {"signer", "certificate", "issuer"}
    ),
    LINK: frozenset(
        {"report", "permalink", "source", "signature", "reference", "analysis", "analyses"}
        | {"sandbox", "rule", "href", "screenshot", "task", "submission", "wiki", "vendor"}
    ),
    THING: frozenset(
        {"file", "filename", "filepath", "path", "folder", "directory"}
        | {"library", "dll", "log", "logfile", "mutex", "mutant", "key"}
        | {"user", "username", "name", "campaign", "label"}
    ),
}
# An item's own field of this one name links the item, not the sample.
_ITEM_LINK = "link"
# The words that can only mean the sample's own contact; one more of a field, which as a
# block's word is as well the name of a tool.
_C2_WORDS = frozenset({"c2", "cnc", "gate", "panel", "callback", "exfil", "exfiltration"})
_C2_FIELD = _C2_WORDS | {"beacon"}
# The words of a field for a host a sample reaches others through or asks whether to go on:
# they do not say whose it is, beside a word for its contact either.
_BETWEEN = frozenset({"proxy", "front", "fronted", "fronting", "killswitch"})
_C2_SPELLED = re.compile(
    r"(?<![A-Za-z])(?:CnC|[Cc] ?& ?[Cc]|[Cc]ommand[ _-]?(?:[Aa]nd|&)[ _-]?[Cc]ontrol)s?(?![a-z])"
)
# The words of a field that says its value is a host or an address, whoever's it is.
_HOST_WORDS = frozenset(
    {"host", "hostname", "server", "ip", "domain", "url", "uri", "address", "addr"}
    | {"gateway", "relay", "contact", "endpoint", "website", "webhook"}
)
# Names that only carry a value: the name above one says what the value is.
_CARRIERS = frozenset({"value", "data", "content", "item", "list", "entry"})
_CONFIGURATION = frozenset({"config", "configuration"})
# The words that say nothing of whose address it is: of a block, and of a field that
# has a host word beside them (what a sample fetches or sends among them).
_NEUTRAL_BLOCK = (
    _HOST_WORDS
    | _CARRIERS
    | _CONFIGURATION
    | {"malware", "extracted", "attribute", "attr", "network", "communication", "connection"}
    | {"credential", "account", "dropper", "downloader", "loader"}
    | {"primary", "secondary", "main", "backup", "fallback", "default", "remote", "port"}
    | {"http", "https", "tcp", "udp", "ftp", "ftps", "sftp", "smtp", "smtps", "imap", "pop3"}
    | {"ssh", "irc", "mqtt", "ws", "wss", "websocket", "socket", "ssl", "tls", "tor"}
    | {"email", "mail", "protocol"}
)
_NEUTRAL_NAME = _NEUTRAL_BLOCK | {
    *("payload", "download", "upload", "stage", "stager", "update", "file", "dll", "module"),
    *("plugin", "key", "log", "password", "tunnel", "ransom"),
}
# The words of a field that holds a mailbox by whose account it is.
_ACCOUNT_WORDS = frozenset(
    {"user", "username", "login", "account", "sender", "from", "to", "recipient", "receiver"}
    | {"email", "mail", "mailbox"}
)
# The words of a field for whoever logs on, and those that say how a host is reached.
_USER_WORDS = frozenset({"user", "username", "login", "account"})
_REACHED_WORDS = frozenset({"protocol", "port", "scheme", "smtp", "imap", "pop3", "ftp", "sftp"})
# The keys of a block that says beside a value what the value is
# (``{"type": "mutex", "value": ...}``), and those the value stands under.
_SAYING_KEYS = frozenset({"type", "kind", "key", "name", "field", "label", "category"})
_SAID_KEYS = frozenset({"value", "values", "data", "content"})
# The keys that say what every value of the block they stand in is for, and those
# that do only where they say it is somebody else's.
_USE_KEYS = frozenset({"usage", "purpose", "role"})
_CLASS_KEYS = frozenset({"type", "kind", "category"})
_SAID_CHARS = 200
# A list of more members than this, fewer than half of them addresses, is read as one text.
_LIST_IS_A_TEXT = 16
_JUDGED_MEMBERS = 64
_BETWEEN_ADDRESSES = re.compile(r"[\s,;|]+")
_DRIVE = re.compile(r"[\"']?(?:[A-Za-z]:[\\/]|[%\\])")
_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]{0,31}://")
# What may follow a host: a port, with a password behind it, and a path.
_AFTER_A_HOST = re.compile(r"(?::(\d{1,5})(?::(\S*)|(/\S*))?|(/\S*))?")
_A_PORT = re.compile(r"[0-9]{1,5}")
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


def _forms(word: str) -> set[str]:
    """A word beside its singular and without a number after it."""
    out: set[str] = set()
    for one in (word, word.rstrip("0123456789")):
        out.add(one)
        if one.endswith("ies"):
            out.add(f"{one[:-3]}y")
        elif one.endswith("s"):
            out |= {one[:-1], one[:-2] if one.endswith("es") else one[:-1]}
    return out


def _words(name: str) -> list[set[str]]:
    """The words of one name in order, each as :func:`_forms` gives it.

    A letter no word is read from leaves a word nobody knows, never nothing. ``domain_name``
    and ``host_name`` say no more than their first word.
    """
    words = [_forms(word) for word in _name_words(_C2_SPELLED.sub(" cnc ", name))]
    words = [
        word
        for before, word in zip([set(), *words], words, strict=False)
        if "name" not in word or before.isdisjoint({"domain", "host"})
    ]
    if any(one.isalpha() and not one.isascii() for one in name):
        words.append({"?"})
    return words


def _any(words: Sequence[set[str]], known: frozenset[str]) -> bool:
    return any(not one.isdisjoint(known) for one in words)


def _all(words: Sequence[set[str]], known: frozenset[str]) -> bool:
    return all(not one.isdisjoint(known) for one in words)


def _names_a_thing(name: str) -> bool:
    """Whether a name ends in a word for a thing (``log_file``, ``c2_key``); a name that a word
    stands before (``domain_name``) is that word's. Names said beside a value count each."""
    for part in name.split("|"):
        words = _words(part)
        if len(words) > 1 and "name" in words[-1]:
            words = words[:-1]
        if words and _any(words[-1:], OTHER_ROLES[THING]):
            return True
    return False


def role_of(
    said: str, *, mailbox: bool = False, beside_a_host: bool = False, hidden_service: bool = False
) -> str:
    """What the names a value stands under say it is, or ``""`` for an address of the sample's.

    ``said`` is the field's path with every block above it, read from the value
    upwards. A name that only carries is passed over. A word of another role
    refuses at whatever height it is reached. A word that can only mean the
    sample's contact (c2, gate) accepts at once, and nothing above is asked. A
    general word for a host accepts where every other word of the name and every
    block above are known to say nothing against it, or right under a block for
    the sample's contact. Any other name leaves the address unnamed, so that a
    word nobody listed costs a published row and never gives a false one.

    A ``mailbox`` under a name for a user, a sender or a recipient is the
    sample's account where the same block holds a host (``beside_a_host``).
    Under a note only a hidden service and a mailbox are an address to publish.
    """
    names = [name for name in reversed(said.split(".")) if not _all(_words(name), _CARRIERS)]
    if names_a_note(said):
        if hidden_service:
            return ""
        if any(_any(_words(name), OTHER_ROLES[VICTIM]) for name in names):
            return VICTIM
        return "" if mailbox else NOTE
    if not names:
        return UNNAMED
    if len(names) == 1 and names[0].lower() == _ITEM_LINK:
        return LINK
    own = _words(names[0])
    under_c2 = len(names) > 1 and _any(_words(names[1]), _C2_WORDS)
    # Where a sample reports to is its own; a link to a report about it is not.
    other = _other_role([one for one in own if not (under_c2 and "report" in one)])
    if other:
        return other
    account = mailbox and _any(own, _ACCOUNT_WORDS) and not _any(own, frozenset({"contact"}))
    if not account and _names_a_thing(names[0]):
        unsaid = THING
    elif _any(own, _BETWEEN):
        unsaid = UNNAMED
    elif _any(own, _C2_FIELD):
        return ""
    elif under_c2:
        unsaid = "" if account or _any(own, _HOST_WORDS) or _all(own, _NEUTRAL_NAME) else UNNAMED
    else:
        known = _NEUTRAL_NAME | _ACCOUNT_WORDS if mailbox else _NEUTRAL_NAME
        states = beside_a_host if account else _any(own, _HOST_WORDS)
        unsaid = "" if states and _all(own, known) else UNNAMED
    for name in names[1:]:
        words = _words(name)
        other = _other_role(words)
        if other:
            return other
        if _any(words, _C2_WORDS):
            return unsaid
        if not _all(words, _NEUTRAL_NAME if "|" in name else _NEUTRAL_BLOCK):
            unsaid = unsaid or UNNAMED
    return unsaid


def _other_role(words: Sequence[set[str]]) -> str:
    return next((role for role in (VICTIM, LINK) if _any(words, OTHER_ROLES[role])), "")


def merged_role(one: str, other: str, *, hidden_service: bool = False) -> str:
    """What two fields that hold one address say it is together.

    A victim's or another's stays one whatever else names it, a hidden service
    apart, which is no victim's site; else a field that says it is the sample's decides.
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


def _one_name(key: Any) -> str:
    """A key as one name of a path, whatever dots it holds."""
    return re.sub(r"[.|]", " ", str(key)[:_KEY_CHARS])


def _said_by(block: Mapping[Any, Any], keys: frozenset[str]) -> list[str]:
    """What the fields of ``block`` called one of ``keys`` say, each as one name."""
    out: list[str] = []
    for name, value in block.items():
        if str(name).lower() not in keys or value in (None, "", [], {}):
            continue
        held = value if isinstance(value, list | tuple) else [value]
        # What is no text says something nobody reads here.
        said = " ".join(one if isinstance(one, str) else "unread" for one in held[:MAX_LISTED])
        out.append(re.sub(r"[.|]", " ", said[:_SAID_CHARS]))
    return out


def _said_beside(block: Mapping[Any, Any], key: Any) -> str:
    """What a block says beside its value that the value is, as one more name above it.

    Only of a value or a list of them: the name beside a block is the block's own.
    """
    held = block[key] if isinstance(block[key], list | tuple) else [block[key]]
    if str(key).lower() not in _SAID_KEYS or any(
        isinstance(one, Mapping | list | tuple) for one in held
    ):
        return ""
    return "|".join(_said_by(block, _SAYING_KEYS))


def _said_of_all(block: Mapping[Any, Any]) -> str:
    """What a block says every value in it is for (``usage``), as one more name of the block."""
    classed = [
        one for one in _said_by(block, _CLASS_KEYS) if _any(_words(one), OTHER_ROLES[VICTIM])
    ]
    # The bar marks a use: it says what a sample fetches or sends as a field does.
    return "".join(f"{one}|" for one in [*_said_by(block, _USE_KEYS), *classed])


def _plain(name: Any) -> str:
    return "".join(one for one in str(name)[:SHORT_CHARS].lower() if one.isalnum())


def _family_of(block: Mapping[Any, Any], under: str) -> Any:
    """The key of ``block`` that is the malware's own name, or ``None``.

    A configuration that holds one block and nothing else but the item's place
    and label has it under the family's name, where the name is none that says
    what the block holds.
    """
    if not _any(_words(under), _CONFIGURATION):
        return None
    beside = {*_GUEST_FIELDS, *_PATH_FIELDS, *_SOURCE_FIELDS}
    keys = [
        key
        for key in block
        if not str(key).startswith("_")
        and str(key).lower() not in beside
        and not words_of(str(key)) & _FAMILY_WORDS
    ]
    if len(keys) != 1 or not isinstance(block[keys[0]], Mapping | list | tuple):
        return None
    words = _words(_one_name(keys[0]))
    said = _all(words, _NEUTRAL_BLOCK | _C2_WORDS) or _names_a_thing(_one_name(keys[0]))
    return None if said or _other_role(words) else keys[0]


def _logon_domain(block: Mapping[Any, Any]) -> Any:
    """The key ``domain`` of a block that is what its user logs on to, or ``None``: beside a
    user and no field that names a host or says how one is reached (a stolen account)."""
    named = {key: _words(_one_name(key)) for key in block}
    domains = [key for key, words in named.items() if len(words) == 1 and "domain" in words[0]]
    others = [words for key, words in named.items() if key not in domains]
    # ``user_agent`` names nobody who logs on.
    user = any(_any(words, _USER_WORDS) and _all(words, _USER_WORDS | {"name"}) for words in others)
    if len(domains) != 1 or not user:
        return None
    reached = any(_any(words, _HOST_WORDS | _C2_FIELD | _REACHED_WORDS) for words in others)
    return None if reached else domains[0]


def _holds_a_host(block: Mapping[Any, Any], logon: Any) -> bool:
    """Whether a block with a mailbox's account names a host beside it."""
    named = [(_words(_one_name(key)), key) for key in block]
    if not any(_any(words, _ACCOUNT_WORDS) for words, _key in named):
        return False
    hosts = [
        key
        for words, key in named
        if key is not logon and _any(words, _HOST_WORDS | _C2_FIELD) and not _other_role(words)
    ]
    for key in hosts[:MAX_LISTED]:
        held = block[key] if isinstance(block[key], list | tuple) else [block[key]]
        for one in held[:MAX_LISTED]:
            if isinstance(one, str) and any(
                row["alone"] and row["kind"] in ("url", "domain", "ip")
                for row in _addresses(one[:SHORT_CHARS])
            ):
                return True
    return False


class _Block(NamedTuple):
    """What the values of one block share."""

    # The names above them, the blocks' own words of their use among them.
    said: str
    # The name the block stands under.
    under: str
    # The families stated beside or above them.
    families: frozenset[str]
    host: bool = False


def _members(
    block: Mapping[Any, Any], above: _Block, *, of_an_item: bool = False
) -> Iterator[tuple[Any, Any, _Block]]:
    """Each key and value of a block with what is said of the value, its own name last.

    Only an item of a configuration list may stand under the malware's name unsaid.
    """
    labels = [
        one
        for key, value in block.items()
        if words_of(str(key)) & _FAMILY_WORDS
        for one in (value if isinstance(value, list | tuple) else [value])[:MAX_LISTED]
        if isinstance(one, str)
    ]
    families = above.families
    if len(families) < MAX_LISTED:
        families |= {_plain(one) for one in labels[:MAX_LISTED]} - {""}
    family = _family_of(block, above.under) if of_an_item and not families else None
    logon = _logon_domain(block)
    use, host = _said_of_all(block), _holds_a_host(block, logon)
    for key, value in block.items():
        own = _one_name(key) if logon is None or key is not logon else "logon domain"
        name = "" if key is family or _plain(key) in families else own
        said = ".".join([above.said, use, name, _said_beside(block, key)])
        yield key, value, _Block(said, own, families, host)


def _leaves(
    fields: Mapping[str, Any], listed: str, left_out: dict[str, int]
) -> Iterator[tuple[str, _Block, Any]]:
    """Each value of an item with the path of keys it stands under, in the item's order.

    The second is what the names above it say, ``listed`` (the item's list) first.
    """
    top = _Block(listed, listed.rpartition(".")[2], frozenset())
    stack: list[tuple[str, _Block, Any, int]] = [
        (str(key)[:_KEY_CHARS], said, value, 1)
        for key, value, said in reversed(list(_members(fields, top, of_an_item=True)))
    ]
    while stack:
        field, said, value, depth = stack.pop()
        if value is None or value in ("", [], {}):
            continue
        if not isinstance(value, Mapping | list | tuple):
            yield field, said, value
        elif depth >= MAX_DEPTH:
            left_out["nested"] = left_out.get("nested", 0) + 1
        elif isinstance(value, Mapping):
            stack.extend(
                (f"{field}.{str(key)[:_KEY_CHARS]}", inner, held, depth + 1)
                for key, held, inner in reversed(list(_members(value, said)))
            )
        elif _reads_as_a_text(value):
            yield field, said, "\n".join(value)
        else:
            stack.extend((field, said, held, depth + 1) for held in reversed(value))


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
            **({"more": True} if stated.get(row["value"], (0, False))[1] else {}),
        }
        for row in rows
    ]


def _stated(text: str, rows: Sequence[Mapping[str, Any]]) -> dict[str, tuple[int, bool]]:
    """The addresses ``text`` consists of, or ``{}``: each with its port (0: none) and whether
    more than the port stands with it (a path, a password).

    A path or a port that stands alone belongs to the address before it. A text
    that holds a word that is no address states none: it is prose.
    """
    held = {str(row["value"]).lower(): str(row["value"]) for row in rows}
    out: dict[str, tuple[int, bool]] = {}
    before = ""
    for token in _BETWEEN_ADDRESSES.split(text.strip()):
        if not token:
            continue
        lowered = token.lower()
        if lowered in held:
            before = held[lowered]
            out.setdefault(before, (0, False))
            continue
        if before and token.startswith("/") and not token.startswith("//"):
            out[before] = (out[before][0], True)
            continue
        if before and _A_PORT.fullmatch(token) and 0 < int(token) < 65536:
            port, more = out[before]
            out[before] = (port or int(token), more or bool(port))
            continue
        scheme = _SCHEME.match(lowered)
        bare = lowered[scheme.end() :] if scheme else lowered
        host = re.split(r"[:/]", bare, maxsplit=1)[0]
        rest = _AFTER_A_HOST.fullmatch(bare, len(host))
        if host not in held or rest is None:
            return {}
        port = int(rest.group(1) or 0)
        before = held[host]
        more = any((rest.group(at) or "").strip("/") for at in (2, 3, 4))
        out[before] = (port if 0 < port < 65536 else 0, more)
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
    for field, above, value in _leaves(rest, listed, left_out):
        if room.leaves <= 0:
            _count(left_out, "values")
            continue
        room.leaves -= 1
        text = _said(value)
        if not text.strip():
            continue
        words = words_of(field)
        named_by = ".".join(part for part in (listed, field, above.said) if part)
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
        roles: dict[tuple[bool, bool], str] = {}
        more = any([row.pop("more", False) for row in read])
        for row in read:
            key_of = (row["kind"], row["value"])
            # A hidden service is an address by itself, in a note's text as in a field.
            hidden = tor_hidden_service(
                url_host(row["value"]) if row["kind"] == "url" else row["value"]
            )
            states = row["alone"] or (hidden and a_note)
            asked = (row["kind"] == "email", hidden)
            if states and asked not in roles:
                roles[asked] = role_of(
                    above.said,
                    mailbox=asked[0],
                    beside_a_host=above.host,
                    hidden_service=hidden,
                )
            known = addresses.get(key_of)
            if known is None:
                if room.addresses <= 0 or not room.takes(row["value"], field):
                    _count(left_out, "addresses")
                    continue
                room.addresses -= 1
                known = addresses[key_of] = {**row, "fields": []}
            if states:
                role = roles[asked]
                if "role" in known:
                    role = merged_role(known["role"], role, hidden_service=hidden)
                known["role"] = role
            known["alone"] = known["alone"] or row["alone"]
            if row.get("port"):
                known.setdefault("port", row["port"])
            if field not in known["fields"] and len(known["fields"]) < MAX_LISTED:
                known["fields"].append(field)
        if read and not more and all(row["alone"] for row in read):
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
