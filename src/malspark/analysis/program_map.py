"""What the run's function index states of the program's code, read once for every reader.

The pack's function index (``tools.artefact_index``) is one ledger entry of
the kind ``function_index``. Several readers want the same few facts of it:
the question about code nobody read, the note beside a code listing, the
bundle's table of the program's functions and the run's statement of what was
read. This module is the one place that knows how the answer writes them, so
a reader asks for a function, a text or a name by its address and never for a
key of the answer.

What a whole index answer may state, each part absent where the file does not
give it:

* ``rows`` — the functions holding artefacts, as before. A row may also have
  ``name`` (the function's name in the file's own function table) and
  ``size`` (how many bytes of its code were decoded); a text of its
  ``plain_strings`` may have ``at`` (the virtual address it starts at) and
  ``length`` (its bytes, where the code or a header counts them and no
  terminator ends the text); and ``text_tables`` lists the tables of texts the
  function refers to, each with ``at``, ``entries`` and ``texts``, and with
  ``entries_read`` where nothing in the file states the number: ``entries`` is
  then how many hold up.
  A row's ``callees`` and ``takes_address_of`` are the functions it calls and
  those whose address it takes.
* ``own_functions`` — ``{address: size}`` of every function the file's own
  function table places in the program's own code, whether or not it is a row.
* ``function_names`` — ``{address: name}`` of the functions that table names
  and no row lists; ``named_by`` says what named them.

Addresses are virtual addresses; a lookup also takes an offset from the image
base. An answer that lists no rows (an answer for one address, a table of
text lines, one the evidence budget dropped) is no map, and ``absent`` says
why there is none. Nothing here is guessed: what the answer does not state is
not there. Linear in the answer, its texts sorted once; a lookup is a dict, or a
bisection for the text an address lies in. A search for a text
(:meth:`ProgramMap.holding`) reads every text and name once.
"""

from __future__ import annotations

import json
import re
from bisect import bisect_right
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from functools import cached_property
from typing import Any

from malspark.core.declared_reading import kind_of

__all__ = [
    "INDEX_KIND",
    "NO_INDEX",
    "ProgramFunction",
    "ProgramMap",
    "ProgramText",
    "Sighting",
    "TextTable",
    "name_family",
    "program_map",
]

INDEX_KIND = "function_index"

# Why there is no map.
NO_INDEX = "the run holds no function index of the file"
INDEX_FAILED = "[{entry}] the function index failed"
INDEX_NOT_KEPT = "[{entry}] the function index's answer is not kept"

_ADDRESS = re.compile(r"\s*0x([0-9a-fA-F]{1,16})\s*")


@dataclass(frozen=True)
class ProgramText:
    """One text the code refers to.

    ``length`` is its size in bytes where the code or a header counts it, and
    ``None`` where a terminator ends it.
    """

    address: int
    text: str
    length: int | None = None

    @property
    def size(self) -> int:
        """Its bytes: as counted, or as the text itself takes in UTF-8."""
        return self.length or len(self.text.encode("utf-8", "surrogatepass"))


@dataclass(frozen=True)
class TextTable:
    """A table of texts the code refers to: where it is, how many it holds, the ones read.

    ``stated`` is false where the file does not state how many it holds: the
    entries were then read as far as they hold up.
    """

    address: int
    texts: tuple[str, ...]
    entries: int
    stated: bool = True


@dataclass(frozen=True)
class ProgramFunction:
    """One function the index states: a row, or a function of the program's own code."""

    address: int
    name: str = ""
    own: bool = False
    size: int = 0
    artefacts: int = 0
    texts: tuple[ProgramText, ...] = ()
    tables: tuple[TextTable, ...] = ()
    # Each place its row states it calls, takes the address of, or reads a text or a table
    # at, by the addresses code may name it by: a text's own and its header's.
    leads_to: frozenset[frozenset[int]] = frozenset()


@dataclass(frozen=True)
class Sighting:
    """One name or text of the index that holds a text searched for.

    ``part`` is ``import``, ``function``, ``text`` or ``table``; ``address`` is
    where the function, the text or the table of it starts, ``None`` for an
    import; ``at`` is where in ``value`` the text searched for begins.
    """

    part: str
    value: str
    address: int | None
    at: int


class _Searched:
    """Names and texts joined into one, so one text is found in all of them in one pass."""

    def __init__(self, held: list[tuple[str, str, int | None]], any_case: bool) -> None:
        self._held = held
        self._any_case = any_case
        values = [value.lower() if any_case else value for _part, value, _address in held]
        self._joined = "\0".join(values)
        self._starts: list[int] = []
        start = 0
        for value in values:
            self._starts.append(start)
            start += len(value) + 1

    def holding(self, term: str) -> list[Sighting]:
        term = term.lower() if self._any_case else term
        found: list[Sighting] = []
        place = self._joined.find(term) if term and "\0" not in term else -1
        while place >= 0:
            index = bisect_right(self._starts, place) - 1
            part, value, address = self._held[index]
            found.append(Sighting(part, value, address, place - self._starts[index]))
            if index + 1 == len(self._starts):
                break
            place = self._joined.find(term, self._starts[index + 1])
        return found


@dataclass(frozen=True)
class ProgramMap:
    """The functions, names and texts of one index answer, by virtual address.

    ``entry`` is the ledger entry to cite for all of it. An empty map has
    ``absent``, the reason in words, and nothing else.
    """

    entry: str = ""
    image_base: int = 0
    named_by: str = ""
    functions: Mapping[int, ProgramFunction] = field(default_factory=dict)
    names: Mapping[int, str] = field(default_factory=dict)
    texts: Mapping[int, ProgramText] = field(default_factory=dict)
    tables: Mapping[int, TextTable] = field(default_factory=dict)
    # Each import a row lists, with the functions that call it.
    imports: Mapping[str, tuple[int, ...]] = field(default_factory=dict)
    absent: str = ""

    def __bool__(self) -> bool:
        return not self.absent

    def own(self) -> tuple[int, ...]:
        """The functions of the program's own code, by address; none where nothing states them."""
        return tuple(sorted(a for a, function in self.functions.items() if function.own))

    def _spelled[T](self, held: Mapping[int, T], address: int) -> T | None:
        """What ``held`` has at a virtual address, or at an offset from the image base."""
        found = held.get(address)
        if found is None and 0 <= address < self.image_base:
            found = held.get(address + self.image_base)
        return found

    def function_at(self, address: int) -> ProgramFunction | None:
        """The function that starts at ``address``, where the index states one."""
        return self._spelled(self.functions, address)

    def name_at(self, address: int) -> str:
        """The name the file's own function table gives the function at ``address``, or ``""``."""
        return self._spelled(self.names, address) or ""

    def text_at(self, address: int) -> ProgramText | None:
        """The text the code refers to that starts at ``address``, or whose header does."""
        return self._spelled(self.texts, address)

    def table_at(self, address: int) -> TextTable | None:
        """The table of texts the code refers to at ``address``."""
        return self._spelled(self.tables, address)

    @cached_property
    def families(self) -> dict[str, int]:
        """How many names each first part of a name has (:func:`name_family`)."""
        return dict(Counter(map(name_family, self.names.values())))

    @cached_property
    def _by_start(self) -> dict[int, ProgramText]:
        """Each text once, under the address it starts at.

        ``texts`` may also hold a text under the address of its header, the
        pointer and length the code refers to, where no byte of the text stands.
        """
        found = {at: text for at, text in self.texts.items() if text.address == at}
        for text in self.texts.values():
            found.setdefault(text.address, text)
        return found

    @cached_property
    def _spans(self) -> tuple[list[int], list[int | None]]:
        """Where the text an address lies in changes, and the start of that text from there on.

        Texts may overlap: of those over an address the one that starts last
        counts. One that ends no later than a text starting after it is never
        that one again, so the open ones end in the reverse of their order.
        """
        places: list[int] = []
        starts: list[int | None] = []
        opened: list[tuple[int, int]] = []

        def close(until: int | None) -> None:
            while opened and (until is None or opened[-1][1] <= until):
                places.append(opened.pop()[1])
                starts.append(opened[-1][0] if opened else None)

        for start in sorted(self._by_start):
            end = start + self._by_start[start].size
            close(start)
            while opened and opened[-1][1] <= end:
                opened.pop()
            opened.append((start, end))
            places.append(start)
            starts.append(start)
        close(None)
        return places, starts

    def text_over(self, address: int) -> ProgramText | None:
        """The text whose bytes hold ``address``, its first or a later one."""
        places, starts = self._spans
        for spelled in (address, address + self.image_base):
            at = bisect_right(places, spelled) - 1
            start = starts[at] if at >= 0 else None
            if start is not None:
                return self._by_start[start]
            if not 0 <= address < self.image_base:
                break
        return None

    @cached_property
    def _referring(self) -> dict[int, list[int]]:
        found: dict[int, dict[int, None]] = {}
        for function in self.functions.values():
            starts = [text.address for text in function.texts]
            starts += [table.address for table in function.tables]
            for start in starts:
                found.setdefault(start, {})[function.address] = None
        return {address: list(functions) for address, functions in found.items()}

    def referring_to(self, address: int) -> tuple[int, ...]:
        """The functions that refer to the text or the table that starts at ``address``."""
        return tuple(self._spelled(self._referring, address) or ())

    @cached_property
    def _values(self) -> list[tuple[str, str, int | None]]:
        held: list[tuple[str, str, int | None]] = [("import", n, None) for n in self.imports]
        held += [("function", name, address) for address, name in self.names.items()]
        held += [("text", text.text, address) for address, text in self._by_start.items()]
        known = {text.text for text in self._by_start.values()}
        for address, table in self.tables.items():
            # Tables may overlap: a text is said once, of the first that lists it.
            fresh = [text for text in dict.fromkeys(table.texts) if text not in known]
            known.update(fresh)
            held += [("table", text, address) for text in fresh]
        return held

    @cached_property
    def _as_written(self) -> _Searched:
        return _Searched(self._values, any_case=False)

    @cached_property
    def _in_any_case(self) -> _Searched:
        return _Searched(self._values, any_case=True)

    def holding(self, term: str, *, any_case: bool = False) -> list[Sighting]:
        """Every import, function name and text that holds ``term``, each once.

        What is not found is not absent from the file: the index holds what
        its functions refer to.
        """
        return (self._in_any_case if any_case else self._as_written).holding(term)


def name_family(name: str) -> str:
    """The first part of a function's name: its package, its namespace or its class."""
    return re.split(r"[^0-9A-Za-z_]", name, maxsplit=1)[0]


def _hex(value: Any) -> int | None:
    match = _ADDRESS.fullmatch(value) if isinstance(value, str) else None
    return int(match.group(1), 16) if match else None


def _count(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def _answer(entry: Any) -> Any:
    structured = getattr(entry, "structured", None)
    if isinstance(structured, Mapping):
        return structured
    try:
        return json.loads(str(getattr(entry, "output", "") or ""))
    except (ValueError, TypeError, RecursionError):
        return None


def _texts(row: Mapping[str, Any]) -> tuple[ProgramText, ...]:
    """The texts of a row that say where they start, in the row's order."""
    found = []
    for cell in row.get("plain_strings") or []:
        at = _hex(cell.get("at")) if isinstance(cell, Mapping) else None
        if at is not None and isinstance(cell.get("text"), str):
            found.append(ProgramText(at, cell["text"], _count(cell.get("length")) or None))
    return tuple(found)


def _tables(row: Mapping[str, Any]) -> tuple[TextTable, ...]:
    found = []
    for cell in row.get("text_tables") or []:
        at = _hex(cell.get("at")) if isinstance(cell, Mapping) else None
        if at is None:
            continue
        texts = tuple(text for text in cell.get("texts") or [] if isinstance(text, str))
        entries = max(_count(cell.get("entries")), len(texts))
        found.append(TextTable(at, texts, entries, not cell.get("entries_read")))
    return tuple(found)


def _leads_to(row: Mapping[str, Any]) -> frozenset[frozenset[int]]:
    """The places a row states its function leads to (:attr:`ProgramFunction.leads_to`)."""
    called = (*(row.get("callees") or ()), *(row.get("takes_address_of") or ()))
    stated: list[tuple[Any, ...]] = [(value,) for value in called]
    for cell in (*(row.get("plain_strings") or ()), *(row.get("text_tables") or ())):
        if isinstance(cell, Mapping):
            others = cell.get("also_at")
            for place in (cell, *(others if isinstance(others, list) else ())):
                if isinstance(place, Mapping):
                    stated.append((place.get("at"), place.get("header")))
    places = (frozenset(at for v in named if (at := _hex(v)) is not None) for named in stated)
    return frozenset(place for place in places if place)


def _read(entry_id: str, data: Mapping[str, Any]) -> ProgramMap:
    own: dict[int, int] = {}
    stated = data.get("own_functions")
    for key, size in stated.items() if isinstance(stated, Mapping) else ():
        address = _hex(key)
        if address is not None:
            own[address] = _count(size)
    names: dict[int, str] = {}
    stated = data.get("function_names")
    for key, name in stated.items() if isinstance(stated, Mapping) else ():
        address = _hex(key)
        if address is not None and isinstance(name, str) and name:
            names[address] = name
    functions: dict[int, ProgramFunction] = {}
    texts: dict[int, ProgramText] = {}
    tables: dict[int, TextTable] = {}
    imports: dict[str, dict[int, None]] = {}
    for row in data["rows"]:
        address = _hex(row.get("function")) if isinstance(row, Mapping) else None
        if address is None:
            continue
        name = row.get("name")
        if isinstance(name, str) and name:
            names[address] = name
        held, listed = _texts(row), _tables(row)
        functions[address] = ProgramFunction(
            address,
            names.get(address, ""),
            address in own,
            _count(row.get("size")) or own.get(address, 0),
            _count(row.get("direct")),
            held,
            listed,
            _leads_to(row),
        )
        for cell in row.get("imports") or []:
            called = cell.get("name") if isinstance(cell, Mapping) else None
            if isinstance(called, str) and called:
                imports.setdefault(called, {})[address] = None
        for text in held:
            texts.setdefault(text.address, text)
        for table in listed:
            tables.setdefault(table.address, table)
    for address, size in own.items():
        if address not in functions:
            functions[address] = ProgramFunction(address, names.get(address, ""), True, size)
    return ProgramMap(
        entry=entry_id,
        image_base=_hex(data.get("image_base")) or 0,
        named_by=str(data.get("named_by") or ""),
        functions=functions,
        names=names,
        texts=texts,
        tables=tables,
        imports={name: tuple(functions) for name, functions in imports.items()},
    )


def program_map(entries: Iterable[Any]) -> ProgramMap:
    """The map of the last whole function index among ``entries``, or an empty one with why.

    ``entries`` are the pack's: an index an agent asked for by an address is
    an answer about one function and no map.
    """
    absent = NO_INDEX
    found: ProgramMap | None = None
    for entry in entries:
        if kind_of(entry) != INDEX_KIND:
            continue
        entry_id = str(getattr(entry, "id", "") or "")
        if getattr(entry, "ok", True) is False:
            absent = INDEX_FAILED.format(entry=entry_id)
            continue
        data = _answer(entry)
        if isinstance(data, Mapping) and isinstance(data.get("rows"), list):
            found = _read(entry_id, data)
        elif getattr(entry, "truncated", False) or data is None:
            absent = INDEX_NOT_KEPT.format(entry=entry_id)
    return found if found is not None else ProgramMap(absent=absent)
