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
  function refers to, each with ``at``, ``entries`` and ``texts``.
* ``own_functions`` — ``{address: size}`` of every function the file's own
  function table places in the program's own code, whether or not it is a row.
* ``function_names`` — ``{address: name}`` of the functions that table names
  and no row lists; ``named_by`` says what named them.

Addresses are virtual addresses; a lookup also takes an offset from the image
base. An answer that lists no rows (an answer for one address, a table of
text lines, one the evidence budget dropped) is no map, and ``absent`` says
why there is none. Nothing here is guessed: what the answer does not state is
not there. Linear in the answer, its texts sorted once; a lookup is a dict, or a
bisection for the text an address lies in.
"""

from __future__ import annotations

import json
import re
from bisect import bisect_right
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
    "TextTable",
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
    """A table of texts the code refers to: where it is, how many it holds, the ones read."""

    address: int
    texts: tuple[str, ...]
    entries: int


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
        """The text that starts at ``address``, where the code refers to one there."""
        return self._spelled(self.texts, address)

    def table_at(self, address: int) -> TextTable | None:
        """The table of texts the code refers to at ``address``."""
        return self._spelled(self.tables, address)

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

        for start in sorted(self.texts):
            end = start + self.texts[start].size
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
                return self.texts[start]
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
        found.append(TextTable(at, texts, max(_count(cell.get("entries")), len(texts))))
    return tuple(found)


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
        )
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
