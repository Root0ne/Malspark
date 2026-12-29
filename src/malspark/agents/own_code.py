"""How much of the program's own code the run's listings hold: one reading for every reader.

The function index states which functions the file's own function table places
in the program's own code (``analysis.program_map.ProgramMap.own``). This
module says of each what the run's code listings hold of it, and in which
entries, for the question about code nobody read (``agents.callees_question``),
the run-state block, the report's limitations and the bundle. Every sentence
on it reads one of three states here:

* **Listed**: a listing whose call reads whole functions holds it: a
  decompiled listing or a function's disassembly, by the tool's declared kind
  or, for a tool that declares nothing, by what its name says. The function is
  the one the listing's signature starts, else the one the address asked for
  starts or stands in, else the one asked for by the name the table gives it.
  Or the instructions the range listings show run, together, from its start
  over every byte the index states for it.
* **Listed in part**: a listing of a number of instructions or bytes from an
  address starts at it, stands inside it or shows an instruction of it, and
  the bytes shown do not cover it, or the index states no size to compare. An
  instruction is known by the address its line is led by; the last one shown
  covers its first byte, since no line says where it ends.
* **Not listed**: neither. A listing of a function that calls it, an error, an
  answer no model was shown, a listing of a file the run produced, and a
  member of a batch the cut left nothing of say nothing of it. An answer the
  evidence budget blanked was read before it was blanked, and counts.
* **An address stands in a function** when it is within the bytes the index
  states for it; or, where the table names every function, when that function
  is the last one to start before it.

The ones not listed, and the ones listed in part, are each ordered by the
artefacts the index states for them by power of two, then the larger, then the
lower address. Linear in the entries and the index; each address is one dict
lookup or one bisection.
"""

from __future__ import annotations

from bisect import bisect_right
from collections.abc import Iterable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, field
from typing import Any

from pydantic import ValidationError

from malspark.agents.function_callees import (
    _NOTHING_KEPT,
    _about_the_sample,
    _shown,
    kept_listing,
    listing_is_error,
)
from malspark.agents.function_map import _listed_at
from malspark.analysis.program_map import ProgramFunction, ProgramMap, program_map
from malspark.core.undeclared_tools import (
    CODE_LISTING_KINDS,
    DECOMPILE_KINDS,
    FUNCTION_LISTING_KINDS,
    code_text,
    entry_address_arguments,
    entry_code_kind,
    instruction_addresses,
)
from malspark.pipeline.validation import (
    _SUFFIXED_ADDRESS,
    _entry_functions,
    _generic_address,
    generic_function_name,
)
from malspark.schemas import entry_reading as reading
from malspark.schemas.evidence import LedgerEntry

__all__ = [
    "Listed",
    "OwnCode",
    "OwnFunction",
    "cited",
    "functions_listed",
    "library_functions",
    "own_code",
    "own_code_line",
    "own_code_of_ledger",
    "weight",
]

# The most artefacts one function is counted for: a count the sample's code
# inflates past it ranks no higher.
_COUNT_BOUND = 1 << 20

# The most characters the run-state line takes; the addresses that do not fit
# are counted.
LINE_CHARS = 320
# How many of the functions listed in part that line names at most.
_PARTS_NAMED = 3

# The most bytes one instruction takes: two addresses shown further apart than
# this have code between them that is not shown.
_INSTRUCTION_BYTES = 15


def weight(function: ProgramFunction) -> int:
    """The artefacts the index states for a function, bounded.

    Its count holds the texts of the tables the function refers to already, so
    a table adds nothing to it here.
    """
    return min(function.artefacts, _COUNT_BOUND)


def library_functions(index: ProgramMap) -> frozenset[int]:
    """The functions the file's own table names and does not place in the program's own code.

    None where the index states no function as the program's own: a name alone
    says nothing of whose code it is.
    """
    own = index.own()
    return frozenset(index.names).difference(own) if own else frozenset()


def _order(function: ProgramFunction) -> tuple[int, int, int]:
    return (-weight(function).bit_length(), -function.size, function.address)


def cited(entries: Sequence[str]) -> str:
    """The entries that list a function, the first by its id and the others counted."""
    more = len(entries) - 1
    return f"[{entries[0]}]" + (f" and {more} more" if more > 0 else "")


@dataclass(frozen=True)
class Listed:
    """What the listings of some entries hold, by function start, with the entries.

    ``whole`` is the functions listed, ``in_part`` the ones listed in part; no
    function is in both. A function in neither is not listed.
    """

    whole: Mapping[int, tuple[str, ...]] = field(default_factory=dict)
    in_part: Mapping[int, tuple[str, ...]] = field(default_factory=dict)


@dataclass(frozen=True)
class OwnFunction:
    """One function of the program's own code, with the entries whose listing holds it.

    ``in_part`` where they hold a part of it only.
    """

    function: ProgramFunction
    listed_in: tuple[str, ...] = ()
    in_part: bool = False


@dataclass(frozen=True)
class OwnCode:
    """The program's own functions, by address, and what the run's listings hold of them.

    ``index`` is the map they were read from. Empty where no index states any.
    """

    index: ProgramMap
    functions: tuple[OwnFunction, ...] = ()
    # What the listings hold of every function, the program's own or not.
    listed: Listed = field(default_factory=Listed)

    def __bool__(self) -> bool:
        return bool(self.functions)

    def read(self) -> tuple[OwnFunction, ...]:
        """The ones listed, by address."""
        return tuple(f for f in self.functions if f.listed_in and not f.in_part)

    def read_in_part(self) -> tuple[ProgramFunction, ...]:
        """The ones listed in part, the ones the index ties most to first."""
        return tuple(sorted((f.function for f in self.functions if f.in_part), key=_order))

    def unread(self) -> tuple[ProgramFunction, ...]:
        """The ones not listed, the ones the index ties most to first."""
        left = [f.function for f in self.functions if not f.listed_in]
        return tuple(sorted(left, key=_order))


class _Places:
    """The function of the index an address is of."""

    def __init__(self, index: ProgramMap) -> None:
        self.index = index
        self.starts = sorted({*index.functions, *index.names})
        self.known = set(self.starts)
        # Only a table that names the other functions too bounds one by the next.
        self.whole_table = bool(library_functions(index))
        self.named: dict[str, int | None] = {}
        for address, name in index.names.items():
            # A name two functions carry names neither.
            self.named[name] = None if name in self.named else address

    def virtual(self, address: int) -> int:
        """The virtual address of an address or an offset from the image base."""
        if address not in self.known and 0 <= address < self.index.image_base:
            return address + self.index.image_base
        return address

    def of(self, address: int) -> int:
        """The start of the function ``address`` is of, or its virtual address where none is."""
        at = self.virtual(address)
        if at in self.known:
            return at
        after = bisect_right(self.starts, at)
        if not after:
            return at
        start = self.starts[after - 1]
        held = self.index.functions.get(start)
        inside = held is not None and at < start + held.size
        return start if inside or (self.whole_table and after < len(self.starts)) else at


def _generic_start(names: Sequence[str]) -> int | None:
    """The start a decompiler's own name for a function carries, the signature's name first."""
    for name in reversed(names):
        match = generic_function_name().fullmatch(name)
        if match is not None:
            return int(match.group(1), 16)
    return None


def _address_given(entry: Any) -> int | None:
    """The address a call gave as a decompiler's name for a function or in an assembler's
    spelling (``402000h``), which a plain reading of the argument takes for no address."""
    args = getattr(entry, "args", None) or {}
    for argument in entry_address_arguments(entry):
        value = str(args.get(argument) or "").strip()
        suffixed = _SUFFIXED_ADDRESS.fullmatch(value)
        address = int(suffixed.group(1), 16) if suffixed else _generic_address(value)
        if address is not None:
            return address
    return None


def _asked_for(entry: Any) -> list[tuple[int | None, list[str]]]:
    """The ``(address, names)`` of each function an entry's listing is of."""
    kind = entry_code_kind(entry)
    if not kind or not _shown(entry) or not _about_the_sample(entry):
        return []
    blanked = not getattr(entry, "output", "") and bool(getattr(entry, "truncated", False))
    if not blanked and listing_is_error(entry):
        return []
    found = _entry_functions(entry) if kind in DECOMPILE_KINDS else [_listed_at(entry)]
    if len(found) == 1 and found[0][0] is None:
        return [(_address_given(entry), found[0][1])]
    return found


class _Ranges:
    """The instructions the range listings show, and the functions they are of."""

    def __init__(self, places: _Places) -> None:
        self.places = places
        self.shown: set[int] = set()
        self.of: dict[int, dict[str, None]] = {}

    def add(self, entry: Any, asked: int | None) -> None:
        entry_id = str(getattr(entry, "id", "") or "")
        output = str(getattr(entry, "output", "") or "")
        shown = {self.places.virtual(a) for a in instruction_addresses(code_text(output))}
        self.shown |= shown
        starts = {self.places.of(a) for a in shown} & self.places.known
        if asked is not None:
            starts.add(self.places.of(asked))
        for start in sorted(starts):
            self.of.setdefault(start, {})[entry_id] = None

    def covered(self) -> set[int]:
        """The functions whose every byte lies between instructions shown without a gap."""
        ends: dict[int, int] = {}
        last: int | None = None
        for address in sorted(self.shown, reverse=True):
            joined = last is not None and last - address <= _INSTRUCTION_BYTES
            ends[address] = ends[last] if joined and last is not None else address
            last = address
        functions = self.places.index.functions
        return {
            start
            for start in self.of
            if start in ends
            and start in functions
            and 0 < functions[start].size <= ends[start] + 1 - start
        }


def functions_listed(index: ProgramMap, entries: Iterable[Any]) -> Listed:
    """What the listings of ``entries`` hold of each function, by its start.

    A function the index does not know is held at the address asked for.
    """
    places = _Places(index)
    bases = (index.image_base,) if index.image_base else ()
    whole: dict[int, dict[str, None]] = {}
    ranges = _Ranges(places)
    seen: set[str] = set()
    for entry in entries:
        entry_id = str(getattr(entry, "id", "") or "")
        if entry_id in seen:
            continue
        functions = _asked_for(entry)
        if not functions:
            continue
        seen.add(entry_id)
        in_range = entry_code_kind(entry) in CODE_LISTING_KINDS - FUNCTION_LISTING_KINDS
        cut = None
        shortened = getattr(entry, "truncated", False) or getattr(entry, "chars_dropped", 0)
        if not in_range and shortened and getattr(entry, "output", ""):
            cut = reading.entry_reading(entry)
        for asked, names in functions:
            if cut is not None:
                kept = kept_listing(cut, asked, names, bases, alone=len(functions) == 1)
                if kept.state in _NOTHING_KEPT:
                    continue
            start = _generic_start(names)
            address = asked if start is None else start
            if address is None:
                address = next((at for n in names if (at := places.named.get(n))), None)
            if in_range:
                ranges.add(entry, address)
            elif address is not None:
                whole.setdefault(places.of(address), {})[entry_id] = None
    for start in ranges.covered():
        whole.setdefault(start, {})
    return Listed(
        {at: tuple({**ids, **ranges.of.get(at, {})}) for at, ids in whole.items()},
        {at: tuple(ids) for at, ids in ranges.of.items() if at not in whole},
    )


def own_code(index: ProgramMap, entries: Iterable[Any]) -> OwnCode:
    """The program's own functions ``index`` states and what ``entries`` list of them."""
    own = index.own()
    if not own:
        return OwnCode(index)
    listed = functions_listed(index, entries)
    return OwnCode(
        index,
        tuple(
            OwnFunction(
                index.functions[at],
                listed.whole.get(at) or listed.in_part.get(at, ()),
                at in listed.in_part,
            )
            for at in own
        ),
        listed,
    )


def own_code_of_ledger(rows: Iterable[Any], pack: Sequence[Any] | None = None) -> OwnCode:
    """:func:`own_code` of a run's ledger rows: the pack's index, every agent's listings.

    ``pack`` is the pack's entries when the caller read them out of ``rows`` already.
    """
    from malspark.pipeline.triage_pack import pack_entries

    rows = list(rows)
    index = program_map(pack_entries(rows) if pack is None else pack)
    if not index.own():
        return OwnCode(index)
    listings: list[LedgerEntry] = []
    for row in rows:
        if not entry_code_kind(row):
            continue
        # A row that is no ledger entry is logged and left out by ``pack_entries``.
        with suppress(ValidationError):
            listings.append(
                row if isinstance(row, LedgerEntry) else LedgerEntry.model_validate(row)
            )
    return own_code(index, listings)


def _named(functions: Sequence[ProgramFunction], room: int) -> str:
    """The addresses of ``functions`` that fit ``room`` characters, one at least; the rest counted."""
    said: list[str] = []
    for at, function in enumerate(functions):
        cell = hex(function.address)
        left = len(functions) - at - 1
        closing = len(f" and {left} more") if left else 0
        if said and len(", ".join([*said, cell])) + closing > room:
            return f"{', '.join(said)} and {left + 1} more"
        said.append(cell)
    return ", ".join(said)


def own_code_line(code: OwnCode) -> str:
    """The run-state line: how many own functions are stated and listed, and the first that
    are listed in part and not at all.

    ``""`` where none is stated and where every one is listed. At most
    :data:`LINE_CHARS` characters; the addresses that do not fit are counted.
    """
    unread, in_part = code.unread(), code.read_in_part()
    if not unread and not in_part:
        return ""
    line = (
        f"program's own functions: {len(code.functions)} stated by [{code.index.entry}], "
        f"{len(code.read())} listed by an agent"
    )
    if in_part:
        named = ", ".join(hex(function.address) for function in in_part[:_PARTS_NAMED])
        more = len(in_part) - _PARTS_NAMED
        line += f"; listed in part: {named}" + (f" and {more} more" if more > 0 else "")
    if unread:
        line += "; not listed: "
        line += _named(unread, LINE_CHARS - len(line))
    return line
