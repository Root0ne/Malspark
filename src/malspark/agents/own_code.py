"""How much of the program's own code the run's listings hold: one reading for every reader.

The function index states which functions the file's own function table places
in the program's own code (``analysis.program_map.ProgramMap.own``). This
module says of each whether a code listing of the run holds it, and in which
entries, for the question about code nobody read (``agents.callees_question``),
the run-state block, the report's limitations and the bundle:

* **A listing holds a function** when its call reads whole functions: a
  decompiled listing or a function's disassembly, by the tool's declared kind
  or, for a tool that declares nothing, by what its name says. The function is
  the one the listing's signature starts, else the one the address asked for
  starts or stands in, else the one asked for by the name the table gives it.
* **What does not count**: a listing of a number of instructions or bytes from
  an address (it says nothing of the rest of the function; one of a tool that
  declares nothing counts for the function it starts at, since nothing says
  how much it lists), a listing of a function that calls it, an error, an
  answer no model was shown, a listing of a file the run produced, and a
  member of a batch the cut left nothing of. An answer the evidence budget
  blanked was read before it was blanked, and counts.
* **An address stands in a function** when it is within the bytes the index
  states for it; or, where the table names every function, when that function
  is the last one to start before it.

The unread ones are ordered by what the index ties to them (artefacts, and
the texts of the tables they refer to) by power of two, then the larger, then
the lower address. Linear in the entries and the index; each address is one
dict lookup or one bisection.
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
    DECOMPILE_KINDS,
    FUNCTION_LISTING_KINDS,
    declares_a_kind,
    entry_code_kind,
    entry_facts,
)
from malspark.pipeline.validation import _entry_functions, generic_function_name
from malspark.schemas import entry_reading as reading
from malspark.schemas.evidence import LedgerEntry

__all__ = [
    "OwnCode",
    "OwnFunction",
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
LINE_CHARS = 400


def weight(function: ProgramFunction) -> int:
    """What the index ties to a function: its artefacts and the texts of its tables, bounded."""
    texts = sum(table.entries for table in function.tables)
    return min(function.artefacts + texts, _COUNT_BOUND)


def library_functions(index: ProgramMap) -> frozenset[int]:
    """The functions the file's own table names and does not place in the program's own code.

    None where the index states no function as the program's own: a name alone
    says nothing of whose code it is.
    """
    own = index.own()
    return frozenset(index.names).difference(own) if own else frozenset()


def _order(function: ProgramFunction) -> tuple[int, int, int]:
    return (-weight(function).bit_length(), -function.size, function.address)


@dataclass(frozen=True)
class OwnFunction:
    """One function of the program's own code, with the entries whose listing holds it."""

    function: ProgramFunction
    listed_in: tuple[str, ...] = ()


@dataclass(frozen=True)
class OwnCode:
    """The program's own functions, by address, and what the run's listings hold of them.

    ``index`` is the map they were read from. Empty where no index states any.
    """

    index: ProgramMap
    functions: tuple[OwnFunction, ...] = ()
    # Every function a listing holds, the program's own or not, with the entries.
    listed: Mapping[int, tuple[str, ...]] = field(default_factory=dict)

    def __bool__(self) -> bool:
        return bool(self.functions)

    def read(self) -> tuple[OwnFunction, ...]:
        """The ones a listing holds, by address."""
        return tuple(f for f in self.functions if f.listed_in)

    def unread(self) -> tuple[ProgramFunction, ...]:
        """The ones no listing holds, the ones the index ties most to first."""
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


def _asked_for(entry: Any) -> list[tuple[int | None, list[str]]]:
    """The ``(address, names)`` of each whole function an entry lists."""
    kind = entry_code_kind(entry)
    if not kind or not _shown(entry) or not _about_the_sample(entry):
        return []
    blanked = not getattr(entry, "output", "") and bool(getattr(entry, "truncated", False))
    if not blanked and listing_is_error(entry):
        return []
    if kind in DECOMPILE_KINDS:
        return _entry_functions(entry)
    if kind in FUNCTION_LISTING_KINDS or not declares_a_kind(entry_facts(entry)):
        return [_listed_at(entry)]
    return []


def functions_listed(index: ProgramMap, entries: Iterable[Any]) -> dict[int, tuple[str, ...]]:
    """Each function a listing of ``entries`` holds, by its start, with the entries that list it.

    A function the index does not know is held at the address asked for.
    """
    places = _Places(index)
    bases = (index.image_base,) if index.image_base else ()
    out: dict[int, dict[str, None]] = {}
    seen: set[str] = set()
    for entry in entries:
        entry_id = str(getattr(entry, "id", "") or "")
        if entry_id in seen:
            continue
        functions = _asked_for(entry)
        if not functions:
            continue
        seen.add(entry_id)
        cut = None
        if getattr(entry, "output", "") and (
            getattr(entry, "truncated", False) or getattr(entry, "chars_dropped", 0)
        ):
            cut = reading.entry_reading(entry)
        # A listing nothing says the extent of counts for the function it starts at alone.
        exact = entry_code_kind(entry) not in DECOMPILE_KINDS | FUNCTION_LISTING_KINDS
        for asked, names in functions:
            if cut is not None:
                kept = kept_listing(cut, asked, names, bases, alone=len(functions) == 1)
                if kept.state in _NOTHING_KEPT:
                    continue
            start = _generic_start(names)
            address = asked if start is None else start
            if address is None:
                address = next((at for n in names if (at := places.named.get(n))), None)
            if address is None or (exact and places.virtual(address) not in places.known):
                continue
            out.setdefault(places.of(address), {})[entry_id] = None
    return {address: tuple(ids) for address, ids in out.items()}


def own_code(index: ProgramMap, entries: Iterable[Any]) -> OwnCode:
    """The program's own functions ``index`` states and which of them ``entries`` list."""
    own = index.own()
    if not own:
        return OwnCode(index)
    listed = functions_listed(index, entries)
    return OwnCode(
        index,
        tuple(OwnFunction(index.functions[at], listed.get(at, ())) for at in own),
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


def own_code_line(code: OwnCode) -> str:
    """The run-state line: how many own functions are stated and listed, and the first unread.

    ``""`` where none is stated and where every one is listed. At most
    :data:`LINE_CHARS` characters; the addresses that do not fit are counted.
    """
    unread = code.unread()
    if not unread:
        return ""
    line = (
        f"program's own functions: {len(code.functions)} stated by [{code.index.entry}], "
        f"{len(code.read())} listed by an agent; not listed: "
    )
    said: list[str] = []
    room = LINE_CHARS - len(line)
    for at, function in enumerate(unread):
        cell = hex(function.address)
        left = len(unread) - at - 1
        closing = len(f" and {left} more") if left else 0
        if said and len(", ".join([*said, cell])) + closing > room:
            return f"{line}{', '.join(said)} and {left + 1} more"
        said.append(cell)
    return line + ", ".join(said)
