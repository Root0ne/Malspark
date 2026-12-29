"""The function table a program carries of itself, read by its structure.

A Go program holds a complete table of its functions: where each starts, where
the last one ends, and every name. The runtime reads it, so it is there when
the symbol table was stripped, and an altered magic number does not stop the
program from using it. It is found here by what it must be, never by its magic:

* **The header.** Four bytes of any value, two zero bytes, the instruction
  quantum (1 on x86) and the pointer size, which must be the image's. Then,
  by layout: a count and pointer pairs (Go 1.2 to 1.15); two counts, five
  offsets and pointer pairs (1.16 and 1.17); two counts, a text start, five
  offsets and 32-bit pairs measured from the text start (1.18 and later).
* **The table as a whole.** Counts and offsets inside the file and in order,
  entries strictly ascending inside one executable section, and records in
  order. In the pointer layouts each record repeats its function's address, and
  must agree. One entry that does not hold up, and it is no table.
* **That it is this program's.** A file may carry another program's table
  among its data, and two programs of one toolchain share the starts of the
  runtime. The table the program itself uses is the one the runtime's record of
  the module points at, with its function list; every place is looked at for it
  first, and such a table wins over every other. Only where no record points at
  one, and every place was looked at, is a table taken because it agrees
  with the code: every range of the exception directory in its span lies inside
  one of its functions, and at least half of the ranges' starts are entries (or
  half of the entries are such starts); or, where no such range is stated, the
  program's entry point is an entry and nearly every entry follows padding or
  the end of a path. Two tables that differ and hold up equally are none, and
  ``table_of`` says so; so it does when reading what a header states failed.
* **Its names.** The program runs without them, so a name that lies outside the
  names' part, inside another name, does not end or is not printable costs that
  name only: the function stays, without a name, and is counted
  (``FunctionTable.unread``). A table a record points at is kept whatever its
  names are; one taken by agreement alone is none, and said to be, when more
  than half of its names cannot be read.

From 1.26 on the header's text start is zero, and an obfuscator may write
anything there. The text start is taken from the module's record, else from
the header, else from the start of an executable section, and the last two
count only with the proof above.

The scan reads the file once. Checking a place that looks like a header costs
its entries and its names, and all of them together cost no more than a few
readings of the file; ``table_of`` says so when that left places unread. A
name is read once per place, and a place inside a name already read is not read
again.

Which functions are **the program's own** is read from the names and from the
file's build information: package ``main``, and the packages of the module the
build information names as the main one. The build information is read where the
go command reads it, in the first writable data section at an aligned address,
and never from among the program's own variables, where another program's may
lie. With no build information only ``main`` is known, and a function of any
other package is counted as not placed.
"""

from __future__ import annotations

import logging
import re
import struct
from collections.abc import Iterator
from dataclasses import dataclass
from itertools import islice
from urllib.parse import unquote

import numpy as np

from malspark.tools.padded_starts import path_ends
from malspark.tools.pe_image import Image, Section

__all__ = [
    "NAMED_BY",
    "NAMED_BY_WITH_BUILD",
    "NOT_STATED",
    "OTHER",
    "OWN",
    "TABLES_DISAGREE",
    "TABLE_NOT_READ",
    "TABLE_NOT_SETTLED",
    "TABLE_WITHOUT_NAMES",
    "FunctionTable",
    "Modules",
    "build_modules",
    "owner_of",
    "package_of",
    "table_of",
]

# What named the functions, as a reader sees it.
NAMED_BY = "the file's own function table"
NAMED_BY_WITH_BUILD = "the file's own function table and its build information"

# Said when the file holds more places that look like a table than are read.
TABLE_NOT_SETTLED = (
    "no: more places in the file look like a function table than are read, and none of those "
    "read is shown to be this program's"
)
# Said when the reader itself failed on what the file states.
TABLE_NOT_READ = (
    "no: a place in the file looks like a function table and could not be read, so no function "
    "is named"
)
# Said when several tables could be the program's.
TABLES_DISAGREE = (
    "no: the file holds more than one function table that could be this program's, and nothing "
    "in it settles which, so no function is named"
)
# Said when a table agrees with the code and most of its names are none.
TABLE_WITHOUT_NAMES = (
    "no: a function table that agrees with the code has more than half of its names unreadable, "
    "and no record of the program points at it"
)

logger = logging.getLogger(__name__)

# The fewest functions a table may have: one entry has no order to hold up.
_FEWEST = 2
# How many 32-bit words one step of the scan covers.
_WINDOW = 1 << 16
# What a place costs of the scan's allowance beside its entries.
_PLACE_COST = 256
# How many whole tables no record points at are compared with the program before the scan ends.
_WHOLE_TABLES = 8
# How many executable sections are tried as the place the entries are measured from.
_TEXT_SECTIONS = 4
# The 32-bit words of the longest header, at the larger pointer size.
_HEADER_WORDS = 17
# The fewest bytes of one function's record.
_RECORD = 32

_PADDING = 0xCC
# One entry of so many may follow neither padding nor the end of a path.
_ASTRAY = 50
# The key the image's memory holds the answer under.
_REMEMBERED = "function table"


@dataclass(frozen=True)
class FunctionTable:
    """The table's functions, by address: offsets from the image base, ends exclusive."""

    offset: int
    starts: tuple[int, ...]
    ends: tuple[int, ...]
    names: tuple[str, ...]
    # How many of the names could not be read; each is ``""``.
    unread: int = 0
    # Where the program's own variables lie, as the module's record states it.
    variables: tuple[int, int] = (0, 0)


@dataclass(frozen=True)
class _Module:
    """What the runtime's record of the module states: its text start and its variables."""

    text: int | None  # ``None`` where entries are addresses
    variables: tuple[int, int]


@dataclass(frozen=True)
class _Layout:
    """One place that looks like a header: where its parts are, as file offsets."""

    header: int
    count: int
    pairs: int
    width: int  # the bytes of one number of a pair
    records: int  # what a record's offset is measured from
    names: int
    names_end: int
    text: int | None  # the header's text start; ``None`` where entries are addresses


def table_of(image: Image) -> tuple[FunctionTable | None, str]:
    """The function table of ``image``, or ``None``; and what was left unread, or ``""``.

    The one place that says whether a file has such a table, and where
    (``FunctionTable.offset``). Remembered for the image's bytes, so every
    reader may ask.
    """
    held = image.walks()
    if _REMEMBERED not in held:
        try:
            held[_REMEMBERED] = _find(image)
        except Exception as exc:  # noqa: BLE001 - said in the answer; the index stands without it
            # Never the message: it may quote the file.
            logger.warning("the function table could not be read: %s", type(exc).__name__)
            held[_REMEMBERED] = None, TABLE_NOT_READ
    found: tuple[FunctionTable | None, str] = held[_REMEMBERED]
    return found


def _find(image: Image) -> tuple[FunctionTable | None, str]:
    if not image.decodes:
        return None, ""
    allowance = len(image.data) // 8 + 16 * _PLACE_COST
    room = 2 * len(image.data)
    most = allowance // _PLACE_COST
    places = list(islice(_places(image, most), most + 1))
    held = _pointers(image, places)
    # Those whose address the file holds come first: only they can be the one it uses.
    places.sort(key=lambda layout: _address(image, layout) not in held)
    whole = 0
    stated: list[FunctionTable] = []
    agreeing: list[FunctionTable] = []
    nameless = uncompared = False
    cut = len(places) > most
    for layout in places:
        pointers = held.get(_address(image, layout), [])
        if stated and not pointers:
            break
        allowance -= _PLACE_COST + len(pointers)
        fits = _ends_fit(image, layout)
        if fits:
            allowance -= layout.count
        if allowance < 0:
            cut = True
            break
        read = _pairs(image, layout) if fits else None
        if read is None:
            continue
        entries, name_places = read
        module = _module(image, layout, entries, pointers)
        if module is None:
            if whole == _WHOLE_TABLES:
                uncompared = True
                continue
            whole += 1
        named = _names(image, layout, name_places, room)
        if named is None:
            cut = True
            break
        names, unread, spent = named
        room -= spent
        placed = _placed(image, layout, entries, module)
        if placed is None:
            continue
        starts = placed.tolist()
        table = FunctionTable(
            layout.header,
            tuple(starts[:-1]),
            tuple(starts[1:]),
            tuple(names),
            unread,
            module.variables if module is not None else (0, 0),
        )
        if module is not None:
            stated.append(table)
        elif 2 * unread > len(names):
            nameless = True
        else:
            agreeing.append(table)
    # A place that was not read may hold the one the program uses.
    if cut:
        return None, TABLE_NOT_SETTLED
    if stated:
        return _the_one(image, stated)
    if uncompared:
        return None, TABLE_NOT_SETTLED
    if agreeing:
        return _the_one(image, agreeing)
    return None, TABLE_WITHOUT_NAMES if nameless else ""


def _the_one(image: Image, tables: list[FunctionTable]) -> tuple[FunctionTable | None, str]:
    """The table of ``tables`` that is the program's: all say the same, or only one holds
    the function the program starts at."""
    for some in (tables, [t for t in tables if _entry_point(image.data) in t.starts]):
        if some and all((t.starts, t.names) == (some[0].starts, some[0].names) for t in some):
            return some[0], ""
    return None, TABLES_DISAGREE


# -- finding it ---------------------------------------------------------------


def _places(image: Image, most: int) -> Iterator[_Layout]:
    """The places whose header fits a layout: those in data sections first, then the rest.

    No more than one past ``most`` of the rest are kept: it is as many as can
    be read, and the one past them shows that there were more.
    """
    later: list[_Layout] = []
    for layout in _headers(image):
        section = image.section_at_offset(layout.header)
        if section is None:
            continue
        if section.executable:
            if len(later) <= most:
                later.append(layout)
        else:
            yield layout
    yield from later


def _headers(image: Image) -> Iterator[_Layout]:
    data = image.data
    pointer = 8 if image.is64 else 4
    size = len(data)
    words = np.frombuffer(data, "<u4", count=size // 4)
    mark = 0x00010000 | pointer << 24
    last = len(words) - _HEADER_WORDS
    for begin in range(0, max(last, 0), _WINDOW):
        found = np.flatnonzero(words[begin : min(begin + _WINDOW, last)] == mark) + begin
        found = found[found > 0]
        if not len(found):
            continue
        step = pointer // 4
        held = [words[found + 1 + k * step].astype(np.uint64) for k in range(8)]
        if step == 2:
            held = [
                low | words[found + 2 + k * 2].astype(np.uint64) << np.uint64(32)
                for k, low in enumerate(held)
            ]
        heads = (found.astype(np.uint64) - np.uint64(1)) * np.uint64(4)
        room = np.uint64(size) - heads
        counted = (held[0] >= _FEWEST) & (held[0] < size)
        relative = counted & _ordered(held[3:8], 8 + 8 * pointer, room)
        absolute = counted & _ordered(held[2:7], 8 + 7 * pointer, room)
        pairs = np.uint64(8 + pointer)
        after = pairs + (np.uint64(2) * held[0] + np.uint64(1)) * np.uint64(pointer)
        first = counted & (held[2] >= after) & (held[2] < room)
        for at in np.flatnonzero(relative | absolute | first).tolist():
            head = int(heads[at])
            row = [int(column[at]) for column in held]
            if relative[at]:
                table = head + row[7]
                yield _Layout(head, row[0], table, 4, table, head + row[3], head + row[4], row[2])
            if absolute[at]:
                table = head + row[6]
                yield _Layout(
                    head, row[0], table, pointer, table, head + row[2], head + row[3], None
                )
            if first[at]:
                yield _Layout(head, row[0], head + 8 + pointer, pointer, head, head, size, None)


def _address(image: Image, layout: _Layout) -> int:
    """The header's address in the running program, or -1 where it has none."""
    rva = image.rva_of_offset(layout.header)
    return -1 if rva is None else image.image_base + rva


def _pointers(image: Image, places: list[_Layout]) -> dict[int, list[int]]:
    """Where the file holds each header's address, in order, in one reading of the file."""
    pointer = 8 if image.is64 else 4
    addresses = {_address(image, layout) for layout in places}
    wanted = np.array(sorted(a for a in addresses if 0 <= a < 1 << (8 * pointer)), dtype=np.uint64)
    found: dict[int, list[int]] = {}
    if not len(wanted):
        return found
    for skip in range(0, pointer, 4):
        count = max(len(image.data) - skip, 0) // pointer
        words = np.frombuffer(image.data, f"<u{pointer}", count=count, offset=skip)
        for begin in range(0, count, _WINDOW):
            part = words[begin : begin + _WINDOW]
            near = np.flatnonzero((part >= wanted[0]) & (part <= wanted[-1]))
            near = near[wanted[np.searchsorted(wanted, part[near])] == part[near]]
            for at in near.tolist():
                found.setdefault(int(part[at]), []).append(skip + (begin + at) * pointer)
    for held in found.values():
        held.sort()
    return found


def _ordered(offsets: list[np.ndarray], header: int, room: np.ndarray) -> np.ndarray:
    """Whether the five offsets of a header follow it, in order and inside the file."""
    names, units, files, lines, table = offsets
    ordered = (names >= header) & (names < units) & (units <= files) & (files <= lines)
    return ordered & (lines <= table) & (table < room)


# -- holding it up --------------------------------------------------------------


def _ends_fit(image: Image, layout: _Layout) -> bool:
    """Whether the first and the last pair can be a table's, before the rest is read."""
    data = image.data
    width, count = layout.width, layout.count
    end = layout.pairs + (2 * count + 1) * width
    if end + count * _RECORD > len(data):
        return False
    form = "Q" if width == 8 else "I"
    first, record, second = struct.unpack_from(f"<3{form}", data, layout.pairs)
    furthest, last = struct.unpack_from(f"<2{form}", data, end - 2 * width)
    return bool(
        first < second <= last < 1 << 62
        and end <= layout.records + record
        and layout.records + furthest + width + 4 <= len(data)
    )


def _pairs(image: Image, layout: _Layout) -> tuple[np.ndarray, np.ndarray] | None:
    """The entries (the last one's end after them) and where each name lies, or ``None``.

    Its ends are known to fit (:func:`_ends_fit`), and what is in order lies between them.
    """
    data = image.data
    width, count = layout.width, layout.count
    numbers = np.frombuffer(data, f"<u{width}", count=2 * count + 1, offset=layout.pairs)
    entries, offsets = numbers[0::2], numbers[1::2]
    if not (entries[1:] > entries[:-1]).all() or not (offsets[1:] > offsets[:-1]).all():
        return None
    if int((offsets[1:] - offsets[:-1]).min()) < _RECORD:
        return None
    # A record starts with its function's address (or its offset), then the name's place.
    at = offsets.astype(np.int64) + layout.records
    held = np.frombuffer(data, np.uint8)
    if layout.text is None and not (_gather(held, at, width) == entries[:-1]).all():
        return None
    names = _gather(held, at + width, 4).astype(np.int64) + layout.names
    return entries.astype(np.int64), names


def _gather(held: np.ndarray, at: np.ndarray, width: int) -> np.ndarray:
    """The little-endian numbers of ``width`` bytes at each place of ``at``."""
    taken = held[at[:, None] + np.arange(width)]
    return np.ascontiguousarray(taken).view(f"<u{width}")[:, 0]


def _names(
    image: Image, layout: _Layout, places: np.ndarray, room: int
) -> tuple[list[str], int, int] | None:
    """Each function's name, ``""`` where it cannot be read; how many cannot, and how many
    bytes were read for them all. ``None`` where that would be more than ``room``."""
    data = image.data
    stop = min(layout.names_end, len(data))
    left = room
    read: dict[int, str | None] = {}
    ended = -1  # where the last name read ends
    for place in np.unique(places).tolist():
        read[place] = None
        if place >= stop or place < ended:
            continue
        if place == ended:
            read[place] = ""
            continue
        end = data.find(b"\0", place, min(stop, place + left + 1))
        ended = end if end >= 0 else min(stop, place + left + 1)
        left -= ended - place
        if left < 0:
            return None
        if end >= 0:
            read[place] = _text(data[place:end])
    names = [read[place] for place in places.tolist()]
    return [name or "" for name in names], names.count(None), room - left


def _text(held: bytes) -> str | None:
    """``held`` as a name, or ``None`` where it is no printable text."""
    try:
        name = held.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return name if name.isprintable() else None


# -- that it is this program's ----------------------------------------------------


def _placed(
    image: Image, layout: _Layout, entries: np.ndarray, module: _Module | None
) -> np.ndarray | None:
    """The entries as offsets from the image base, where they are shown to be this program's."""
    base, size = image.image_base, image.size_of_image
    if layout.text is None:
        if not base <= int(entries[0]) <= int(entries[-1]) <= base + size:
            return None
        placed = entries - base
        inside = _code_section(image, placed) is not None
        return placed if inside and (module is not None or _proved(image, placed)) else None
    if module is not None and module.text is not None:
        if not 0 <= module.text - base < size:
            return None
        placed = entries + (module.text - base)
        return placed if _code_section(image, placed) is not None else None
    sections = image.code_sections()[:_TEXT_SECTIONS]
    for begin in dict.fromkeys([layout.text - base, *(s.rva for s in sections)]):
        if not 0 <= begin < size:
            continue
        placed = entries + begin
        if _code_section(image, placed) is not None and _proved(image, placed):
            return placed
    return None


def _code_section(image: Image, placed: np.ndarray) -> Section | None:
    """The executable section that holds every entry, or ``None``."""
    first, end = int(placed[0]), int(placed[-1])
    if first < 0:
        return None
    section = image.section_at_rva(first)
    if section is None or not section.executable:
        return None
    return section if end <= section.rva + max(section.virtual_size, section.raw_size) else None


def _module(
    image: Image, layout: _Layout, entries: np.ndarray, places: list[int]
) -> _Module | None:
    """What the runtime's record of the module that points at this table states, or ``None``.

    The record opens with the header's address, which the file holds at each of
    ``places``. Then, as address, length and capacity each: the table itself and
    the function list (up to 1.15), or its five parts and the function list, one
    address, the lowest and the highest code address and the text start. The
    text's end follows it, then where the variables without pointers and those
    with them start and end.
    """
    data = image.data
    pairs = image.rva_of_offset(layout.pairs)
    pointer = 8 if image.is64 else 4
    if pairs is None:
        return None
    form = "Q" if image.is64 else "I"
    old = layout.names == layout.header
    listed = 3 if old else 16
    needed = 5 if old else 23
    for at in places:
        if at + needed * pointer > len(data):
            break
        words = struct.unpack_from(f"<{needed}{form}", data, at)
        if words[listed] == image.image_base + pairs and words[listed + 1] in (
            layout.count,
            layout.count + 1,
        ):
            if old:
                return _Module(None, _variables(image, at + 14 * pointer))
            lowest, text = words[20], words[22]
            first = int(entries[0]) + (0 if layout.text is None else text)
            if lowest == first:
                return _Module(text, _variables(image, at + 24 * pointer))
    return None


def _variables(image: Image, at: int) -> tuple[int, int]:
    """Where the program's variables start and end, from the four addresses at ``at``."""
    pointer = 8 if image.is64 else 4
    held = image.data[at : at + 4 * pointer]
    if len(held) < 4 * pointer:
        return 0, 0
    ends = struct.unpack("<4Q" if image.is64 else "<4I", held)
    first, last = ends[0] - image.image_base, ends[3] - image.image_base
    return (first, last) if list(ends) == sorted(ends) and first > 0 else (0, 0)


def _proved(image: Image, placed: np.ndarray) -> bool:
    """Whether what the image states of its code agrees with the entries."""
    first, end = int(placed[0]), int(placed[-1])
    begins, ends, own = (
        np.array(held, dtype=np.int64)
        for held in (
            image.function_starts,
            image.function_ends,
            [
                begin == owner
                for begin, owner in zip(image.function_starts, image.function_owners, strict=False)
            ],
        )
    )
    entries = placed[:-1]
    spanned = (begins >= first) & (begins < end)
    if spanned.any():
        # A linker may state several ranges of one function, or leave functions out,
        # but no range runs from one function into the next.
        held = np.searchsorted(placed, begins[spanned], side="right")
        if (ends[spanned] > placed[held]).any():
            return False
        stated = begins[spanned & (own == 1)]
        shared = int(np.isin(stated, entries).sum())
        return 2 * shared >= min(len(stated), len(entries)) and shared > 0
    entry = _entry_point(image.data)
    if entry is None or not (entries == entry).any():
        return False
    section = _code_section(image, placed)
    if section is None or end > section.rva + section.mapped_size:
        return False
    code = image.section_view(section)
    before = np.frombuffer(code, np.uint8)[entries[1:] - section.rva - 1]
    others = (entries[1:] - section.rva)[before != _PADDING].tolist()
    # Nearly every one: a few end in a call that does not come back, or in data.
    astray = sum(1 for at in others if not path_ends(code, at, calls=True))
    return _ASTRAY * astray <= len(before)


def _entry_point(data: bytes) -> int | None:
    """The entry point the file's header names, or ``None``."""
    try:
        (header,) = struct.unpack_from("<I", data, 0x3C)
        (entry,) = struct.unpack_from("<I", data, header + 40)
    except struct.error:
        return None
    return int(entry) or None


# -- whose functions they are -------------------------------------------------------

_BUILD_MARK = b"\xff Go buildinf:"
_BUILD_HEADER = 32
_BUILD_ALIGNMENT = 16
# The section the go command looks in: initialised data, read and written, and nothing else.
_BUILD_SECTION = 0xC0000040
_SECTION_ALIGNMENT = 0x00600000
# How long the module text may be.
_BUILD_TEXT = 1 << 20
# The sixteen bytes the go command writes on each side of the module text.
_FRAME = 16

# What the go command writes for the version of a module it built from the source at hand.
_NO_VERSION = "(devel)"

# Where a name stops being a package path: a receiver, type arguments or a type written out.
_PATH_END = re.compile(r"[(\[{\" ]")
# What the compiler generates for a type (``type:.eq.T``, ``type..hash.T``): no package's own.
_GENERATED = re.compile(r"(?:go|type):|type\.\.")


@dataclass(frozen=True)
class Modules:
    """What the file's build information says of its modules: the main one, the others,
    and those of which it does not say which is the main one."""

    main: str
    others: frozenset[str] = frozenset()
    unsettled: frozenset[str] = frozenset()

    def owner(self, package: str) -> str:
        """Whose ``package`` is, as far as the build information says.

        A package belongs to the module with the longest path above it. The go
        command lists every module a program is built from, and a path whose
        first part has no dot is the standard library's unless a module has it;
        where no main module is known, it may be that one's too.
        """
        path = package
        while path:
            if path == self.main:
                return OWN
            if path in self.others:
                return OTHER
            if path in self.unsettled:
                return NOT_STATED
            path = path.rpartition("/")[0]
        return NOT_STATED if not self.main or "." in package.partition("/")[0] else OTHER


def package_of(name: str) -> str:
    """The package a function's name states, or ``""`` where it states none."""
    if _GENERATED.match(name):
        return ""
    cut = _PATH_END.search(name)
    path = name[: cut.start()] if cut else name
    slash = path.rfind("/") + 1
    dot = path.find(".", slash)
    package = unquote(path[:dot], errors="replace") if dot > 0 else ""
    # The methods of a type without a name stand under ``go``, which no package is called.
    return "" if package == "go" else package


# Whose a function is, by its package.
OWN = "own"
OTHER = "other"
NOT_STATED = "not stated"


def owner_of(name: str, modules: Modules | None) -> str:
    """Whose the function called ``name`` is: ``OWN``, ``OTHER`` or ``NOT_STATED``.

    The runtime belongs to every Go program, and what names no package is the
    toolchain's: an assembly routine, a type's generated method.
    """
    if not name:
        return NOT_STATED
    package = package_of(name)
    if package == "main":
        return OWN
    if not package or package == "runtime" or package.startswith("runtime/"):
        return OTHER
    return NOT_STATED if modules is None else modules.owner(package)


def build_modules(image: Image) -> Modules | None:
    """The modules the file's build information states, or ``None`` where it states none.

    The record the go command reads: the first at an aligned address of the
    first writable section of initialised data. One that lies among the
    program's variables is part of a value the program holds, and passed over.
    """
    data = image.data
    section = next(
        (
            s
            for s in image.sections
            if s.rva
            and s.raw_size
            and s.characteristics & ~_SECTION_ALIGNMENT & 0xFFFFFFFF == _BUILD_SECTION
        ),
        None,
    )
    if section is None:
        return None
    table = table_of(image)[0]
    first, last = table.variables if table is not None else (0, 0)
    end = section.raw_offset + section.mapped_size
    at = data.find(_BUILD_MARK, section.raw_offset, end)
    while at >= 0:
        rva = section.rva + at - section.raw_offset
        if first <= rva < last:
            at = data.find(_BUILD_MARK, section.raw_offset + max(last - section.rva, 0), end)
            first = last
            continue
        if rva % _BUILD_ALIGNMENT == 0:
            text = _module_text(image, at) if at + _BUILD_HEADER <= end else None
            return None if text is None else _modules(text)
        at = data.find(_BUILD_MARK, at + 1, end)
    return None


def _module_text(image: Image, at: int) -> bytes | None:
    """The module text of the record at ``at``, inside its frame, or ``None``."""
    data = image.data
    pointer, flags = data[at + 14], data[at + 15]
    if flags & 2:
        version = _counted(data, at + _BUILD_HEADER)
        framed = None if version is None else _counted(data, version[1])
        text = None if framed is None else framed[0]
    elif pointer == (8 if image.is64 else 4) and not flags & 1:
        text = _pointed(
            image, int.from_bytes(data[at + 16 + pointer : at + 16 + 2 * pointer], "little")
        )
    else:
        return None
    if text is None or len(text) < 2 * _FRAME + 1 or text[-_FRAME - 1] != 0x0A:
        return None
    return text[_FRAME:-_FRAME]


def _counted(data: bytes, at: int) -> tuple[bytes, int] | None:
    """The bytes at ``at`` whose length a varint before them states, and where they end."""
    length = 0
    for shift in range(0, 28, 7):
        if at >= len(data):
            return None
        byte = data[at]
        at += 1
        length |= (byte & 0x7F) << shift
        if byte < 0x80:
            break
    else:
        return None
    if length > _BUILD_TEXT or at + length > len(data):
        return None
    return data[at : at + length], at + length


def _pointed(image: Image, address: int) -> bytes | None:
    """The bytes of the text whose address and length lie at ``address``."""
    pointer = 8 if image.is64 else 4
    at = image.offset_of_rva(address - image.image_base) if address >= image.image_base else None
    if at is None or at + 2 * pointer > len(image.data):
        return None
    start, length = struct.unpack_from("<QQ" if image.is64 else "<II", image.data, at)
    held = image.offset_of_rva(start - image.image_base) if start >= image.image_base else None
    if held is None or length > _BUILD_TEXT or held + length > len(image.data):
        return None
    return image.data[held : held + length]


def _modules(text: bytes) -> Modules | None:
    """The modules of a module text. A program built from files, not from a package, has no
    ``mod`` line: its main module is a ``dep`` at no version, and not replaced by another."""
    main = ""
    others: set[str] = set()
    here: list[str] = []  # the modules at no version
    last = ""  # the module of the line before, which a ``=>`` line replaces
    for line in text.decode("utf-8", "replace").splitlines():
        kind, _, rest = line.partition("\t")
        path, _, rest = rest.partition("\t")
        if kind == "=>" and here and here[-1] == last:
            here.pop()
        if not path:
            continue
        if kind == "mod" and not main:
            main = path
        elif kind == "dep":
            others.add(path)
            if rest.partition("\t")[0] == _NO_VERSION:
                here.append(path)
        last = path if kind == "dep" else ""
    if not main and len(here) == 1:
        main = here[0]
    unsettled = frozenset() if main else frozenset(here)
    others -= {main, *unsettled}
    return Modules(main, frozenset(others), unsettled) if main or others or unsettled else None
