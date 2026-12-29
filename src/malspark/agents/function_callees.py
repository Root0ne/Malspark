"""The routines a read routine calls whose code no entry lists.

The function map's not-visited line ranks the functions by the artefacts they
reach; a routine a read routine calls and nobody listed reaches none of its
own and is never on it. Yet a sentence that calls a behaviour absent rests on
the code read, and a routine behind a read gate whose code nobody listed is
part of what was not read: the report says "no anti-debugging is established"
beside a gate whose callee nobody opened (T-404). This module states that fact
from the evidence alone:

* **Read routines** are the map's visited functions (``function_map.
  build_function_map``), and every function a code listing of any kind
  (decompiled, disassembled, a byte range disassembled) lists: the function its
  signature names, the address a batch keys it under, the address it was
  asked for. An entry that was cut and kept no text of a function's listing
  does not list it, and one that kept some lists it in part
  (:func:`listed_in_part`), read by the entry reading (``schemas.
  entry_reading``).
* **Calls** are read from two places. A decompiled listing of a read routine
  calls a function by the decompiler's own name for it (``FUN_…``, ``fcn.…``,
  every prefix a server declares) followed by a call's parenthesis, its
  comments and its own signature aside; the listing's caller is the function
  its signature names, else the address it is keyed or asked under; a batch
  answer is one listing per address key, and a listing that is error text is
  none. A function index answer (kind ``function_index``) about the sample
  itself states each row's callees and callers and the callees of the
  functions it holds no row for (``other_callees``); an answer for one address
  states that function's callees.
* **Unread** is a callee no read routine is, by the map's own rule (equal, or
  an offset and its virtual address apart by an image base the run read).

Nothing here reads a tool's name: the listing kinds and the index kind are the
tools' declared kinds. Linear in the ledger: each entry and each listing is
read once, and every lookup is a dict or a set.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from malspark.agents.function_map import (
    _INDEX_KIND,
    FunctionMap,
    _hex,
    _listed_at,
    _map_kind,
    _parsed,
    address_spellings,
    build_function_map,
    one_spelling,
    same_function,
)
from malspark.analysis.program_map import program_map, stated_calls
from malspark.core.declared_reading import kind_free_facts
from malspark.core.undeclared_tools import (
    entry_address_arguments,
    entry_decompiles,
    entry_lists_any_code,
    function_address,
)
from malspark.pipeline.validation import (
    _address_value,
    _addresses_written,
    _batch_listings,
    _entry_functions,
    _listing_text,
    _one_function,
    generic_function_name,
)
from malspark.schemas import entry_reading as reading
from malspark.schemas.evidence import answer_not_shown

__all__ = [
    "CallEdges",
    "NamedUnread",
    "UnreadCallee",
    "call_edges",
    "kept_listing",
    "listed_in_part",
    "listing_is_error",
    "named_unread",
    "read_routines",
    "unread_callees",
]

# The argument a tool reads a produced file under when it declares none
# (``reporting.call_bindings``): an answer about another file holds that
# file's addresses, not the sample's.
_CARVED_ROLE = "carved"
_CARVED_ARGUMENT = "carved_path"


def _without_comments(text: str) -> str:
    """A listing with its comments, which may name a function without calling it, left out.

    One pass: a ``/*`` comment ends at the first ``*/`` after it, found once,
    and one never closed runs to the end; a ``//`` comment runs to the end of
    its line; a ``"`` string, escapes read, is kept whole, so a ``//`` inside
    one cuts nothing, and so is a ``'`` character literal, which closes within
    two characters (four after a backslash); a lone ``'`` opens nothing. A listing carries the
    sample's own strings, so no step reads the text twice.
    """
    kept: list[str] = []
    length = len(text)
    start = at = 0
    while at < length:
        char = text[at]
        if char == '"':
            at += 1
            while at < length and text[at] != char and text[at] != "\n":
                at += 2 if text[at] == "\\" else 1
            at += 1
            continue
        if char == "'":
            # A character literal closes within two characters, or four after
            # an escape; any other quote is prose (``It's``) and opens nothing.
            reach = 4 if text[at + 1 : at + 2] == "\\" else 2
            close = text.find("'", at + 2, at + 2 + reach)
            at = close + 1 if close > at + 1 else at + 1
            continue
        if char == "/" and at + 1 < length and text[at + 1] in "*/":
            kept.append(text[start:at])
            if text[at + 1] == "*":
                close = text.find("*/", at + 2)
                if close < 0:
                    return "".join(kept)
                kept.append(" ")
                at = close + 2
            else:
                close = text.find("\n", at + 2)
                if close < 0:
                    return "".join(kept)
                at = close
            start = at
            continue
        at += 1
    kept.append(text[start:])
    return "".join(kept)


@dataclass
class CallEdges:
    """``caller → callee → the entries that state the call``, in the order first stated,
    and ``listed``: each function a code listing lists, with the entries that list it."""

    calls: dict[int, dict[int, list[str]]] = field(default_factory=dict)
    listed: dict[int, list[str]] = field(default_factory=dict)

    def add(self, caller: int, callee: int, entry: str) -> None:
        held = self.calls.setdefault(caller, {}).setdefault(callee, [])
        if entry and entry not in held:
            held.append(entry)

    def lists(self, address: int, entry: str) -> None:
        held = self.listed.setdefault(address, [])
        if entry and entry not in held:
            held.append(entry)


@dataclass(frozen=True)
class UnreadCallee:
    """One routine read routines call whose code no entry lists.

    ``callers`` are the read routines that call it; ``read_in`` the entries
    that read them; ``stated_in`` the entries that state the calls.
    """

    address: int
    callers: tuple[int, ...]
    read_in: tuple[str, ...]
    stated_in: tuple[str, ...]


def _about_the_sample(entry: Any) -> bool:
    """Whether an entry's call read the sample itself, not a file the run produced."""
    arguments = getattr(kind_free_facts(entry), "arguments", None) or {}
    name = str(arguments.get(_CARVED_ROLE) or _CARVED_ARGUMENT)
    args = getattr(entry, "args", None)
    return not (isinstance(args, Mapping) and str(args.get(name) or "").strip())


def _call_pattern() -> re.Pattern[str]:
    """A decompiler's own name for a function, with a call's parenthesis after it."""
    named = generic_function_name()
    return re.compile(named.pattern + r"\s*\(", named.flags)


def _shown(entry: Any) -> bool:
    return (
        bool(getattr(entry, "ok", True))
        and not answer_not_shown(entry)
        and not getattr(entry, "repeated_of", None)
    )


def listing_is_error(entry: Any) -> bool:
    """Whether a code listing's one answer is error text, as a batch's ``Error`` key is."""
    output = str(getattr(entry, "output", "") or "")
    shown, _listings = _batch_listings(output)
    return not shown and _listing_text(output).lstrip().lower().startswith("error")


# How a function's signature starts, on a line of its own: type words, qualifiers and a calling
# convention, then the name; no assignment, no statement and no address before it.
_SIGNATURE = re.compile(
    r"^[ \t]*+(?:(?!(?:return|else|case|goto|throw|new|delete|await|and|or|not|in)\b)"
    r"[A-Za-z_][\w:]*+(?:<[^<>;(){}=\n]{0,200}>)?[\s*&]++){1,16}(?P<name>[\w.$?@:~]++)[ \t]*+\(",
    re.MULTILINE,
)


def printed_signature(head: str) -> re.Match[str] | None:
    """The signature that ends ``head``, a listing's text up to its first body, without its
    comments; ``None`` where a statement or an assignment stands before the body."""
    if ";" in head or "=" in head or ")" not in head:
        return None
    return max(_SIGNATURE.finditer(head), key=re.Match.start, default=None)


def _signature_start(text: str) -> int | None:
    """The function a listing's signature names by the decompiler's own name, or ``None``."""
    head, opened, _body = text.partition("{")
    signature = printed_signature(head) if opened else None
    named = generic_function_name().fullmatch(signature["name"]) if signature is not None else None
    return int(named.group(1), 16) if named is not None else None


def _listing_calls(entry: Any, edges: CallEdges, called: re.Pattern[str]) -> None:
    """The functions a decompile entry lists, and the calls each listing makes."""
    entry_id = str(getattr(entry, "id", "") or "")
    output = str(getattr(entry, "output", "") or "")
    shown, listings = _batch_listings(output)
    if shown:
        pairs: Iterable[tuple[int | None, str]] = listings.items()
    else:
        if listing_is_error(entry):
            return
        functions = _entry_functions(entry)
        if len(functions) != 1:
            return
        pairs = [(functions[0][0], _listing_text(output))]
    for asked, listing in pairs:
        text = _without_comments(listing)
        start = _signature_start(text)
        # The function the signature names is the caller: the address asked
        # may stand inside it, or be its offset.
        caller = start if start is not None else asked
        if caller is None:
            continue
        own = {caller, *([asked] if asked is not None else [])}
        for address in own:
            edges.lists(address, entry_id)
        for match in called.finditer(text):
            callee = int(match.group(1), 16)
            if callee not in own:
                edges.add(caller, callee, entry_id)


def _addresses(values: Any) -> list[int]:
    found = [_hex(value) for value in values] if isinstance(values, list) else []
    return [address for address in found if address is not None]


def _index_calls(entry: Any, data: Mapping[str, Any], edges: CallEdges) -> None:
    """The calls a function index answer states: per row, the rest, and an address's own."""
    entry_id = str(getattr(entry, "id", "") or "")
    for caller, callee in stated_calls(data):
        edges.add(caller, callee, entry_id)
    if isinstance(data.get("rows"), list):
        return
    # An answer for one address: the callees of the function it was asked
    # for. Its callers are not read: the address asked may stand inside the
    # function, and the function it starts is then not that address.
    args = getattr(entry, "args", None) or {}
    asked = next(
        (
            _address_value(args[name])
            for name in entry_address_arguments(entry)
            if name in args and _address_value(args[name]) is not None
        ),
        None,
    )
    if asked is not None:
        for callee in _addresses(data.get("callees")):
            edges.add(asked, callee, entry_id)


def call_edges(entries: Iterable[Any]) -> CallEdges:
    """Every call the run's decompiled listings and function index answers state, and
    every function a code listing lists."""
    edges = CallEdges()
    called = _call_pattern()
    for entry in entries:
        if not _shown(entry):
            continue
        if entry_decompiles(entry):
            _listing_calls(entry, edges, called)
        elif entry_lists_any_code(entry):
            if listing_is_error(entry):
                continue
            address, _names = _listed_at(entry)
            if address is not None:
                edges.lists(address, str(getattr(entry, "id", "") or ""))
        elif _map_kind(entry) == _INDEX_KIND and _about_the_sample(entry):
            data = _parsed(entry)
            if isinstance(data, Mapping):
                _index_calls(entry, data, edges)
    return edges


def kept_listing(
    read: reading.EntryReading,
    address: int | None,
    names: Iterable[str],
    bases: Sequence[int],
    *,
    alone: bool = False,
) -> reading.MemberReading:
    """What an entry that keeps text keeps of one function's listing, as a member's state.

    The function is the member whose key writes its address or one of its
    names. In a cut entry whose members are each keyed by an address, a
    function no member can be is not in it (with no image base read, a member
    the platform's one-function test joins to it may be it: its extent is not
    recorded); an entry with no such container keeps the listing as it keeps
    its text, in part by the entry's own count where the listing is ``alone``
    in it (the only function the entry lists).
    """
    names = tuple(names)
    for held in read.members:
        if held.key in names or same_function(function_address(held.key), address, bases):
            return held
    if not _CUT & set(read.states):
        return reading.MemberReading("", "", reading.MEMBER_WHOLE)
    keyed = [function_address(held.key) for held in read.members]
    known = [key for key in keyed if key is not None]
    if keyed and len(known) == len(keyed):
        if address is not None and not bases and any(_one_function(k, address) for k in known):
            # With no image base read, a member may be this function by its other address.
            return reading.MemberReading("", "", reading.MEMBER_UNMEASURED)
        # The answer's members are its functions, and this one is none of them.
        return reading.MemberReading("", "", reading.MEMBER_NOT_KEPT)
    if alone and reading.CUT_AS_TEXT in read.states and read.text_extent is not None:
        return reading.MemberReading(
            "", "", reading.MEMBER_IN_PART, *read.text_extent, reading.CHARACTERS
        )
    return reading.MemberReading("", "", reading.MEMBER_UNMEASURED)


# The entry states a listing may be cut in, and the states of a listing a cut left nothing of.
_CUT = frozenset({reading.SHORTENED, reading.CUT_AS_TEXT})
_NOTHING_KEPT = frozenset({reading.MEMBER_EMPTY, reading.MEMBER_NOT_KEPT})


def _cut_listings(
    entries: Iterable[Any],
    listed: Mapping[int, Sequence[str]],
    found: FunctionMap,
    bases: Sequence[int],
) -> dict[tuple[int, str], reading.MemberReading]:
    """What each entry that was cut keeps of each routine it lists, by the address and the entry."""
    count: dict[str, int] = {}
    for ids in listed.values():
        for entry_id in ids:
            count[entry_id] = count.get(entry_id, 0) + 1
    cut: dict[str, reading.EntryReading] = {}
    for entry in entries:
        entry_id = str(getattr(entry, "id", "") or "")
        # A cut entry says so on itself; no other is read.
        if entry_id in count and (
            getattr(entry, "truncated", False) or getattr(entry, "chars_dropped", 0)
        ):
            read = reading.entry_reading(entry)
            if _CUT & set(read.states):
                cut[entry_id] = read
    if not cut:
        return {}
    names: dict[int, list[str]] = {}
    for visit in found.visited:
        if visit.address is not None:
            names.setdefault(one_spelling(visit.address, bases), []).extend(visit.names)
    return {
        (address, entry_id): kept_listing(
            cut[entry_id],
            address,
            names.get(one_spelling(address, bases), ()),
            bases,
            alone=count[entry_id] == 1,
        )
        for address, ids in listed.items()
        for entry_id in ids
        if entry_id in cut
    }


def listed_in_part(
    entries: Iterable[Any], listed: Mapping[int, Sequence[str]], found: FunctionMap
) -> dict[int, str]:
    """The routines of ``listed`` (:func:`read_routines`) no entry keeps the whole listing of.

    Each with how much of it is kept, in words: the counts of the entry that
    keeps the most, or that they are not recorded.
    """
    kept = _cut_listings(entries, listed, found, tuple(found.image_bases))
    out: dict[int, str] = {}
    for address, ids in listed.items():
        parts = [kept.get((address, entry_id)) for entry_id in ids]
        if not parts or any(p is None or p.state == reading.MEMBER_WHOLE for p in parts):
            continue
        counted = [
            (p.kept, p.total, p.unit)
            for p in parts
            if p is not None and p.kept is not None and p.total is not None
        ]
        if counted:
            most, total, unit = max(counted)
            out[address] = f"{most:,} of {total:,} {unit}"
        else:
            out[address] = "how much of it is not recorded"
    return out


def _read_routines(
    entries: Iterable[Any], found: FunctionMap, edges: CallEdges
) -> dict[int, list[str]]:
    """Each read routine, by the address it was read under, with the entries that list it.

    An entry whose cut left nothing of a routine's listing does not list it.
    """
    read: dict[int, list[str]] = {}
    for visit in found.visited:
        if visit.address is None:
            continue
        held = read.setdefault(visit.address, [])
        held.extend(e for e in (*visit.decompiled, *visit.listed) if e not in held)
    for address, listed in edges.listed.items():
        held = read.setdefault(address, [])
        held.extend(e for e in listed if e not in held)
    gone = {
        key
        for key, kept in _cut_listings(entries, read, found, tuple(found.image_bases)).items()
        if kept.state in _NOTHING_KEPT
    }
    if not gone:
        return read
    left = {a: [e for e in ids if (a, e) not in gone] for a, ids in read.items()}
    return {address: ids for address, ids in left.items() if ids}


def read_routines(
    entries: Iterable[Any], found: FunctionMap | None = None, edges: CallEdges | None = None
) -> dict[int, list[str]]:
    """Each read routine with the entries whose listing holds its code, in ledger order.

    The read routines :func:`unread_callees` reads a callee against, spelled
    by the virtual address where exactly one image base was read; an entry
    listed under both spellings is listed once. ``found`` and ``edges`` are
    the map and the calls of ``entries`` when the caller read them already.
    """
    entries = list(entries)
    if found is None:
        found = build_function_map(entries, None, ())
    bases = tuple(found.image_bases)
    out: dict[int, list[str]] = {}
    for address, listed in _read_routines(entries, found, edges or call_edges(entries)).items():
        held = out.setdefault(one_spelling(address, bases), [])
        held.extend(e for e in listed if e and e not in held)
    return {address: listed for address, listed in out.items() if listed}


def unread_callees(
    entries: Iterable[Any], found: FunctionMap | None = None, edges: CallEdges | None = None
) -> list[UnreadCallee]:
    """The routines read routines call whose code no entry lists, by address.

    ``found`` is the map of ``entries`` when the caller built it already;
    otherwise it is built here with no pack artefacts and no claims, which a
    read routine does not depend on. An offset and its virtual address are one
    routine when exactly one image base was read, and are spelled by the
    virtual address. Where the pack's index states the program's own functions,
    a routine its table names as another's (the runtime's, a library's) is not
    one of them (``own_code.library_functions``).
    """
    from malspark.agents.own_code import library_functions
    from malspark.pipeline.triage_pack import PIPELINE

    entries = list(entries)
    library = library_functions(
        program_map(e for e in entries if getattr(e, "agent", "") == PIPELINE)
    )
    if found is None:
        found = build_function_map(entries, None, ())
    bases = tuple(found.image_bases)
    edges = edges or call_edges(entries)
    read = _read_routines(entries, found, edges)

    def _read_as(address: int) -> int | None:
        for key in address_spellings(address, bases):
            if key in read and same_function(key, address, bases):
                return key
        return None

    out: dict[int, tuple[list[int], list[str], list[str]]] = {}
    for caller, callees in edges.calls.items():
        caller_read = _read_as(caller)
        if caller_read is None:
            continue
        for callee, stated in callees.items():
            if _read_as(callee) is not None or same_function(caller, callee, bases):
                continue
            key = one_spelling(callee, bases)
            if key in library:
                continue
            callers, read_in, stated_in = out.setdefault(key, ([], [], []))
            shown = one_spelling(caller_read, bases)
            if shown not in callers:
                callers.append(shown)
            read_in.extend(e for e in read[caller_read] if e not in read_in)
            stated_in.extend(e for e in stated if e not in stated_in)
    return [
        UnreadCallee(
            address=address,
            callers=tuple(sorted(callers)),
            read_in=tuple(read_in),
            stated_in=tuple(stated_in),
        )
        for address, (callers, read_in, stated_in) in sorted(out.items())
    ]


@dataclass(frozen=True)
class NamedUnread:
    """One function the loop names and no entry reads (T-403).

    ``callers`` are the read routines that call it, none when only a claim
    names it; ``named`` is whether one of the analyst's claims names it.
    """

    address: int
    callers: tuple[int, ...] = ()
    named: bool = False


def named_unread(
    entries: Iterable[Any], found: FunctionMap, said: Iterable[str]
) -> list[NamedUnread]:
    """The functions named and never read: called by a read routine, or named by a claim.

    A read routine's callee no entry lists is :func:`unread_callees`. A claim
    names a function by an address it writes (``_addresses_written``, as the
    map reads a claim) that the run's own facts know as a function: a caller
    or a callee a call fact states, a row of the function index, a function
    an artefact is tied to. An address no fact knows as a function (a string's,
    a call site's) is none, and a read routine is never unread. ``found`` is
    the map of ``entries``; ``said`` the claims' texts.

    Ordered by what the map does not already say: first the ones no other
    line of the map carries (a row of the function index, or a function
    reaching artefacts, is on the not-visited line), then the ones more of
    what was read points at (each read routine that calls it, and a claim
    naming it, counts one), then by address. A claim counts no more than a
    caller: during the loop its claims are not parsed yet. Linear: each entry
    and each claim is read once, and each lookup reads an address's
    spellings in a set.
    """
    entries = list(entries)
    bases = tuple(found.image_bases)
    edges = call_edges(entries)
    unread = {u.address: u for u in unread_callees(entries, found, edges)}
    read = read_routines(entries, found, edges)
    known: set[int] = set()
    for caller, callees in edges.calls.items():
        known.add(one_spelling(caller, bases))
        known.update(one_spelling(callee, bases) for callee in callees)
    known.update(one_spelling(address, bases) for address, _artefacts in found.index_unvisited)
    known.update(one_spelling(address, bases) for address, _artefacts in found.unvisited)

    def _held(address: int, keys: Mapping[int, Any] | set[int]) -> int | None:
        for key in address_spellings(address, bases):
            if key in keys and same_function(key, address, bases):
                return key
        return None

    named: dict[int, None] = {}
    for text in said:
        for address in _addresses_written(text):
            key = _held(address, unread)
            if key is None and _held(address, read) is None:
                key = _held(address, known)
            if key is not None:
                named[key] = None
    out = [NamedUnread(a, u.callers, a in named) for a, u in unread.items()]
    out.extend(NamedUnread(a, (), True) for a in named if a not in unread)
    on_map = {one_spelling(a, bases) for a, _rest in found.index_unvisited} | {
        one_spelling(a, bases) for a, _rest in found.unvisited
    }
    out.sort(key=lambda n: (n.address in on_map, -(len(n.callers) + n.named), n.address))
    return out
