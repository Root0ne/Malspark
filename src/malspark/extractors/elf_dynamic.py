"""An ELF's dynamic table read as the loader reads it: through the program headers.

Section headers are for linkers and debuggers. The loader never looks at them,
so a file whose section headers were removed or broken runs as before, and a
reader that finds the needed libraries and the imported symbols only through
sections answers that such a file imports nothing. This one starts at
``PT_DYNAMIC`` and maps every address the table states through ``PT_LOAD``.

What is not read is said, never answered as an empty list: ``unread`` holds the
reason the symbols are missing, or are not all there.

Every walk is bounded by the file: the program headers, the tags, the hash
chains and the symbols are each at most what the file's bytes hold, and the
names given are together no longer than the file, each counted every time it is
used (a table can point any number of symbols at one long name, or into one
long run of bytes). The interpreter's path is given to the length the system
takes one.
"""

from __future__ import annotations

from dataclasses import dataclass, field

_PT_LOAD = 1
_PT_DYNAMIC = 2
_PT_INTERP = 3
_SEGMENT_TYPES = {
    0: "PT_NULL",
    _PT_LOAD: "PT_LOAD",
    _PT_DYNAMIC: "PT_DYNAMIC",
    _PT_INTERP: "PT_INTERP",
    4: "PT_NOTE",
    5: "PT_SHLIB",
    6: "PT_PHDR",
    7: "PT_TLS",
    0x6474E550: "PT_GNU_EH_FRAME",
    0x6474E551: "PT_GNU_STACK",
    0x6474E552: "PT_GNU_RELRO",
    0x6474E553: "PT_GNU_PROPERTY",
}

_DT_NEEDED = 1
_DT_HASH = 4
_DT_STRTAB = 5
_DT_SYMTAB = 6
_DT_STRSZ = 10
_DT_SONAME = 14
_DT_GNU_HASH = 0x6FFFFEF5
_TAG_NAMES = {
    _DT_NEEDED: "DT_NEEDED",
    2: "DT_PLTRELSZ",
    3: "DT_PLTGOT",
    _DT_HASH: "DT_HASH",
    _DT_STRTAB: "DT_STRTAB",
    _DT_SYMTAB: "DT_SYMTAB",
    7: "DT_RELA",
    8: "DT_RELASZ",
    9: "DT_RELAENT",
    _DT_STRSZ: "DT_STRSZ",
    11: "DT_SYMENT",
    12: "DT_INIT",
    13: "DT_FINI",
    _DT_SONAME: "DT_SONAME",
    15: "DT_RPATH",
    16: "DT_SYMBOLIC",
    17: "DT_REL",
    18: "DT_RELSZ",
    19: "DT_RELENT",
    20: "DT_PLTREL",
    21: "DT_DEBUG",
    22: "DT_TEXTREL",
    23: "DT_JMPREL",
    24: "DT_BIND_NOW",
    25: "DT_INIT_ARRAY",
    26: "DT_FINI_ARRAY",
    27: "DT_INIT_ARRAYSZ",
    28: "DT_FINI_ARRAYSZ",
    29: "DT_RUNPATH",
    30: "DT_FLAGS",
    _DT_GNU_HASH: "DT_GNU_HASH",
    0x6FFFFFF0: "DT_VERSYM",
    0x6FFFFFFB: "DT_FLAGS_1",
    0x6FFFFFFE: "DT_VERNEED",
    0x6FFFFFFF: "DT_VERNEEDNUM",
}

# The longest path the system takes, its closing NUL included: a program whose
# interpreter is named by a longer one is not started.
INTERP_MAX = 4096
INTERP_CUT = "the first {kept} of {total} characters"

_STT_NOTYPE = 0
_STT_FUNC = 2

# Why the dynamic symbols, or some of them, are not in the answer.
NOT_AN_ELF_HEADER = "the ELF header or its program headers do not read"
TABLE_OUTSIDE_FILE = "the dynamic segment lies outside the file"
NO_STRING_TABLE = "the dynamic table names no string table inside the file"
NO_SYMBOL_TABLE = "the dynamic table names no symbol table inside the file"
NO_SYMBOL_COUNT = "the dynamic table has no hash table to count its symbols by"
SYMBOLS_PAST_FILE = "the symbol table states {stated} entries and the file holds {held} of them"
NAMES_PAST_FILE = "the names the table points at are together longer than the file"


@dataclass
class DynamicTable:
    """What the program headers and the dynamic table they point at state."""

    # Whether the file has a dynamic segment at all: one without is static.
    present: bool = False
    segments: list[dict[str, object]] = field(default_factory=list)
    interp: str | None = None
    # What of the interpreter's path ``interp`` holds, where it is not all of it.
    interp_cut: str = ""
    # Each tag's name and, where it names a string, that string.
    tags: list[tuple[str, str | None]] = field(default_factory=list)
    needed: list[str] = field(default_factory=list)
    imports: list[str] = field(default_factory=list)
    exports: list[str] = field(default_factory=list)
    unread: str = ""


def interp_kept(path: str) -> tuple[str, str]:
    """An interpreter's path to ``INTERP_MAX``, and what is said of a longer one, or ``""``."""
    if len(path) <= INTERP_MAX:
        return path, ""
    return path[:INTERP_MAX], INTERP_CUT.format(kept=INTERP_MAX, total=len(path))


class _NamesPastFile(Exception):
    """The names used are together longer than the file."""


class _Image:
    """The file's bytes with its word size, byte order and loaded ranges."""

    def __init__(self, blob: bytes) -> None:
        self.blob = blob
        self.wide = blob[4:5] == b"\x02"
        self.big = blob[5:6] == b"\x02"
        self.word = 8 if self.wide else 4
        # (type, flags, offset, address, bytes in the file, bytes in memory)
        self.headers: list[tuple[int, int, int, int, int, int]] = []
        self.loaded: list[tuple[int, int, int]] = []

    def number(self, at: int, width: int) -> int:
        """The unsigned number at ``at``; ``EOFError`` where the file does not hold it whole."""
        if at < 0 or at + width > len(self.blob):
            raise EOFError
        return int.from_bytes(self.blob[at : at + width], "big" if self.big else "little")

    def read_headers(self) -> None:
        at = self.number(0x20, 8) if self.wide else self.number(0x1C, 4)
        size = self.number(0x36 if self.wide else 0x2A, 2)
        count = self.number(0x38 if self.wide else 0x2C, 2)
        if count and size < (56 if self.wide else 32):
            raise EOFError
        for index in range(count):
            row = at + index * size
            kind = self.number(row, 4)
            if self.wide:
                flags = self.number(row + 4, 4)
                offset, address, _, held, wanted = (
                    self.number(row + 8 + 8 * i, 8) for i in range(5)
                )
            else:
                offset, address, _, held, wanted, flags = (
                    self.number(row + 4 + 4 * i, 4) for i in range(6)
                )
            self.headers.append((kind, flags, offset, address, held, wanted))
            if kind == _PT_LOAD:
                self.loaded.append((address, held, offset))

    def offset_of(self, address: int) -> int | None:
        """Where the file holds the byte loaded at ``address``, or ``None``."""
        for start, held, offset in self.loaded:
            if start <= address < start + held and offset + address - start < len(self.blob):
                return offset + address - start
        return None


class _Names:
    """The dynamic string table's names, each read once and counted every time it is used.

    What the uses hold together is no longer than the file, as in a table that
    names each of its symbols once; a few names shared by several stay under it.
    """

    def __init__(self, blob: bytes, start: int, size: int) -> None:
        self.blob = blob
        self.start = start
        self.end = min(len(blob), start + size)
        self.left = len(blob)
        self.read: dict[int, tuple[str, int]] = {}

    def at(self, offset: int) -> str:
        held = self.read.get(offset)
        if held is not None:
            name, length = held
            self._use(length)
            return name
        start = self.start + offset
        if start >= self.end:
            return ""
        # Never looked at past what is left of the room, so a run of bytes
        # with no NUL is not walked once for every symbol that points into it.
        limit = min(self.end, start + self.left + 1)
        stop = self.blob.find(b"\0", start, limit)
        if stop < 0:
            if limit < self.end:
                raise _NamesPastFile
            stop = limit
        self._use(stop - start)
        name = self.blob[start:stop].decode("utf-8", "replace")
        self.read[offset] = (name, stop - start)
        return name

    def _use(self, length: int) -> None:
        self.left -= length
        if self.left < 0:
            raise _NamesPastFile


def read_dynamic_table(blob: bytes) -> DynamicTable:
    """The dynamic table of ``blob`` as its program headers place it.

    Never raises on a malformed file: what was read before the break is kept
    and ``unread`` says why the rest is not there. A file with no dynamic
    segment answers ``present`` false and nothing unread: a static program has
    no dynamic imports.
    """
    table = DynamicTable()
    image = _Image(blob)
    try:
        image.read_headers()
    except EOFError:
        table.unread = NOT_AN_ELF_HEADER
    dynamic: tuple[int, int] | None = None
    for kind, flags, offset, address, held, wanted in image.headers:
        table.segments.append(
            {
                "type": _SEGMENT_TYPES.get(kind, f"0x{kind:x}"),
                "vaddr": address,
                "filesz": held,
                "memsz": wanted,
                "flags": flags,
            }
        )
        if kind == _PT_INTERP and table.interp is None:
            path = blob[offset : offset + held].split(b"\0", 1)[0]
            table.interp, table.interp_cut = interp_kept(path.decode("utf-8", "replace"))
        if kind == _PT_DYNAMIC and dynamic is None:
            dynamic = (offset, held)
    if dynamic is None:
        return table
    table.present = True
    if not dynamic[1] or dynamic[0] >= len(blob):
        table.unread = TABLE_OUTSIDE_FILE
        return table
    entries = _entries(image, *dynamic)
    # A tag stated twice is read as the loader reads it: the last one holds.
    stated = dict(entries)
    strings = image.offset_of(stated[_DT_STRTAB]) if _DT_STRTAB in stated else None
    names = _Names(blob, strings, stated.get(_DT_STRSZ, len(blob))) if strings is not None else None
    try:
        for tag, value in entries:
            named = names.at(value) if names and tag in (_DT_NEEDED, _DT_SONAME) else None
            table.tags.append((_TAG_NAMES.get(tag, f"0x{tag:x}"), named or None))
            if tag == _DT_NEEDED and named:
                table.needed.append(named)
        if names is None:
            table.unread = NO_STRING_TABLE
        else:
            table.unread = _read_symbols(image, stated, names, table) or table.unread
    except _NamesPastFile:
        table.unread = NAMES_PAST_FILE
    return table


def _entries(image: _Image, offset: int, size: int) -> list[tuple[int, int]]:
    """The table's ``(tag, value)`` pairs up to its terminator, or to the end of its bytes."""
    found: list[tuple[int, int]] = []
    end = min(len(image.blob), offset + size)
    for at in range(offset, end - 2 * image.word + 1, 2 * image.word):
        tag = image.number(at, image.word)
        if tag == 0:
            break
        found.append((tag, image.number(at + image.word, image.word)))
    return found


def _read_symbols(image: _Image, stated: dict[int, int], names: _Names, table: DynamicTable) -> str:
    """Fill the table's imports and exports; why not all of them were read, or ``""``."""
    start = image.offset_of(stated[_DT_SYMTAB]) if _DT_SYMTAB in stated else None
    if start is None:
        return NO_SYMBOL_TABLE
    try:
        count = _symbol_count(image, stated)
    except EOFError:
        count = None
    if count is None:
        return NO_SYMBOL_COUNT
    size = 24 if image.wide else 16
    held = min(count, (len(image.blob) - start) // size)
    for index in range(held):
        at = start + index * size
        kind = image.blob[at + (4 if image.wide else 12)] & 0xF
        if kind not in (_STT_NOTYPE, _STT_FUNC):
            continue
        undefined = image.number(at + (6 if image.wide else 14), 2) == 0
        if not undefined and kind != _STT_FUNC:
            continue
        name = names.at(image.number(at, 4))
        if name:
            (table.imports if undefined else table.exports).append(name)
    return SYMBOLS_PAST_FILE.format(stated=count, held=held) if held < count else ""


def _symbol_count(image: _Image, stated: dict[int, int]) -> int | None:
    """How many symbols the table holds, by either of its hash tables; ``None`` with neither.

    The older table states the number. The newer one covers only the symbols
    from ``first`` on, the ones before it being the undefined ones, and the
    last symbol ends the chain of the highest bucket.
    """
    at = image.offset_of(stated[_DT_HASH]) if _DT_HASH in stated else None
    if at is not None:
        return image.number(at + 4, 4)
    at = image.offset_of(stated[_DT_GNU_HASH]) if _DT_GNU_HASH in stated else None
    if at is None:
        return None
    buckets, first, filters = (image.number(at + 4 * i, 4) for i in range(3))
    bucket_at = at + 16 + filters * image.word
    if bucket_at + 4 * buckets > len(image.blob):
        raise EOFError
    last = max((image.number(bucket_at + 4 * i, 4) for i in range(buckets)), default=0)
    if last < first:
        return first
    chain_at = bucket_at + 4 * buckets
    while not image.number(chain_at + 4 * (last - first), 4) & 1:
        last += 1
    return last + 1
