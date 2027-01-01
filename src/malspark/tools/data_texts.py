"""The texts and tables of texts a function's data references lead to.

A program states where a text ends in one of two ways. A C program writes a
terminator after it. A program that counts its texts (Go, Rust, a C++ string
view) writes them glued to one another and keeps each one's length beside its
address: in the code, or in a header of the two in the data. This module reads
both, for ``tools.artefact_index``.

* **By terminator** (:meth:`DataTexts.terminated`). Printable ASCII or
  UTF-16LE of at least :data:`TEXT_MIN_CHARS` characters up to a terminator,
  from the place that text starts at.
* **By the count in the code** (:class:`CountReader`). The constant in the
  register after the address's register, in the argument order in force (Go's
  internal order in code that counts its texts, else the platform's), or in the
  slot one pointer above the slot the address is stored to. The two are read in
  either order within one straight-line run, which a conditional branch not
  taken does not end, and along a branch or a jump taken: where a call or the end of
  a run stands in the code it skips, its target begins with what stood at it. They are at most
  :data:`COUNT_REACH` instructions apart; a register or slot overwritten before the
  next call or branch states no count. Where several constants could be the count,
  the one whose cut is text decides; of several such, the nearest, and at equal
  distance the slot's. A reference with no count of its own takes the one other
  references to the same address agree on.
* **By a header** in a data section: a pointer and a length beside it.
* **A table of texts**: an array of such headers, or of pointers to terminated
  texts, reached through a slice header (pointer, length, capacity) or by its
  own address. Its length is stated where the slice header or the code states
  it; an empty entry among those is an empty text. Else it is a reading
  (:attr:`TextArray.stated`): up to the first entry that is no text, or up to
  the next address the code refers to, and with no blank text at the end. A
  table is data the file ships, also where it is writable: what the program
  makes of it while it runs is not read.

A counted text is every byte of the count, inside one data section, printable
UTF-8 (tab, CR and LF allowed). The reading by terminator stands wherever it
gives a text. Which code counts its texts is decided for each function: those
of the table a Go program carries of its own functions
(``tools.function_table``). Only there does the count come first, and there a
run up to a terminator with a counted text starting inside it is several texts
and is not read as one. In any other code a number beside an address, or beside a
pointer in the data, is as often a flag, a size or an identifier: whatever
states it, it counts a text that ends where the bytes up to the next zero end,
or that lies in a run where some counted text ends exactly where the next text
the file names starts, and no such text starts inside it. Two numbers of an
array that read as letters (``PK``) or as one character of another script, with
their size beside the address, look like a text of that length, and nothing in
the file tells the two apart.

Everything read by a count shares one budget of :data:`READ_BUDGET` times the
file's size, so overlapping counts and tables cost no more than that; how many
readings it stopped is counted (:attr:`DataTexts.unread`).
"""

from __future__ import annotations

import itertools
import re
from bisect import bisect_left, bisect_right
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace

from malspark.tools.call_sites import _LEGACY_PREFIXES, Instruction
from malspark.tools.pe_image import Code, Image, Section

__all__ = [
    "COUNT_REACH",
    "TABLE_TEXTS_KEPT",
    "TABLE_TEXT_CHARS",
    "TEXT_MIN_CHARS",
    "CountReader",
    "DataText",
    "DataTexts",
    "TextArray",
]

# The shortest run of characters taken as a plain string, as the pack's strings head reads one.
TEXT_MIN_CHARS = 6
# The shortest text a count is taken to state, and the shortest a table's pointer leads to.
COUNTED_MIN_CHARS = 2
# How many instructions apart an address and its count may be.
COUNT_REACH = 32
# How many texts of one table are kept, and how much of each.
TABLE_TEXTS_KEPT = 512
TABLE_TEXT_CHARS = 4096
# The bytes read by counts, as a multiple of the file's size.
READ_BUDGET = 4

# -- the counts the code states ---------------------------------------------------

# The registers arguments travel in, in order, by register number: Go's
# internal order (AX, BX, CX, DI, SI, R8 to R11), Windows x64 and x86 fastcall.
_GO_ORDER = (0, 3, 1, 7, 6, 8, 9, 10, 11)
_X64_ORDER = (1, 2, 8, 9)
_X86_ORDER = (1, 2)

_STACK, _FRAME = 4, 5
# The "base register" of a slot at an address the instruction states.
_ABSOLUTE = -1

# For each data address the code takes: each instruction that takes it, with
# the constants beside it that could be its count and how near each is.
# The nearest comes first; of two equally near, the one in a slot.
Near = tuple[int, bool]
Counts = dict[int, dict[int, dict[int, Near]]]

# A base register, its epoch and version, the index register with its scale and version
# (``None`` without one), and the displacement.
_Slot = tuple[int, int, int, tuple[int, int, int] | None, int]
# How many of the slots last written are kept for the target of a branch.
_SLOTS_KEPT = 32


@dataclass(frozen=True, slots=True)
class _Value:
    """What a register or a slot holds: a data address or a constant, and since when."""

    value: int
    # The instruction that took the address; ``None`` for a constant.
    taken_at: int | None
    since: int


@dataclass(frozen=True, slots=True)
class _Branched:
    """What stood in the registers and the last slots at a branch, for the code at its target."""

    epoch: int
    runs: int
    versions: tuple[int, ...]
    registers: dict[int, _Value]
    slots: tuple[tuple[_Slot, _Value], ...]
    pushed: int


class CountReader:
    """Reads, instruction after instruction, which constants stand beside each address taken.

    A constant counts for an address once a call, a branch or the end of the
    run finds it in place (:meth:`settle`): one whose register or slot was
    overwritten before with something else is no count.
    """

    def __init__(self, image: Image) -> None:
        self.image = image
        self.is64 = image.is64
        self.word = 8 if image.is64 else 4
        self.order: tuple[int, ...] = ()
        self.position: dict[int, int] = {}
        self.step = 0
        # An epoch and a version is never given twice, since a branch's target goes back to
        # those at the branch.
        self.given = 0
        self.epoch = 0
        self.versions = [0] * 16
        # How many straight-line runs have ended, and what stood at each branch by its target.
        self.runs = 0
        self.branched: dict[int, _Branched] = {}
        self.registers: dict[int, _Value] = {}
        self.slots: dict[_Slot, _Value] = {}
        self.pushed = 0
        # By the register or slot that holds the constant: the addresses it
        # was found beside, each with where that is noted once it stands.
        self.paired: dict[int | _Slot, list[tuple[dict[int, Near], int, Near]]] = {}
        self.begin(False)

    def begin(self, counted: bool) -> None:
        """Begin a function; ``counted``: it counts its texts, in Go's argument order."""
        self.end()
        self.branched.clear()
        go = counted and self.is64
        self.order = _GO_ORDER if go else _X64_ORDER if self.is64 else _X86_ORDER
        self.position = {register: n for n, register in enumerate(self.order)}

    def settle(self) -> None:
        """Note the constants that are still in place."""
        for pairs in self.paired.values():
            for near, count, how in pairs:
                near[count] = min(how, near.get(count, how))
        self.paired.clear()

    def end(self) -> None:
        """End the straight-line run: nothing a register or a slot held is known any more."""
        self.settle()
        self.registers.clear()
        self.slots.clear()
        self.pushed = 0
        self.runs += 1

    def _next(self) -> int:
        self.given += 1
        return self.given

    def branch(self, target: int) -> None:
        """Keep what stands at a branch or a jump for the code at its target."""
        recent = itertools.islice(reversed(self.slots.items()), _SLOTS_KEPT)
        self.branched[target] = _Branched(
            self.epoch,
            self.runs,
            tuple(self.versions),
            dict(self.registers),
            tuple(recent),
            self.pushed,
        )

    def reach(self, rva: int) -> None:
        """Go on at a branch's target with what stood at the branch, where the code between
        made a call or ended the run. What stood there is the branch's only where that code
        set no register since: one of each would be an address and a count of two paths."""
        held = self.branched.pop(rva, None)
        if held is None or (held.epoch, held.runs) == (self.epoch, self.runs):
            return
        self.settle()
        self.epoch, self.versions, self.pushed = held.epoch, list(held.versions), held.pushed
        if self.registers:
            return
        self.registers.update(held.registers)
        for slot, value in reversed(held.slots):
            self.slots.setdefault(slot, value)

    def read(self, code: Code, at: int, rva: int, ins: Instruction, found: Counts) -> None:
        """What one instruction places, into ``found`` where an address and a count meet."""
        self.step += 1
        if ins.kind == "call":
            self.settle()
            self.registers.clear()
            # A callee may write every volatile register and, on x86, pop its arguments.
            self.epoch = self._next()
            if not self.is64:
                self.versions[_STACK] = self._next()
            return
        i = at
        while code[i] in _LEGACY_PREFIXES:
            if code[i] in (0x66, 0x67):
                return self._written(ins)
            i += 1
        rex = 0
        if self.is64 and 0x40 <= code[i] <= 0x4F:
            rex = code[i]
            i += 1
        op = code[i]
        end = at + ins.length
        if 0x50 <= op <= 0x57 or op in (0x68, 0x6A):
            self._push(code, i, op, rex, end, rva, found)
        elif 0x58 <= op <= 0x5F:
            self.pushed -= self.word
            self._forget((op & 7) | ((rex & 1) << 3))
        elif 0xB8 <= op <= 0xBF:
            value = self._immediate(code, i + 1, end, rva)
            register = (op & 7) | ((rex & 1) << 3)
            self._written(ins, register if self._counts(value) else None)
            self._to_register(register, value, found)
        elif op in (0x89, 0x8B, 0x8D, 0xC7):
            self._move(code, i, op, rex, end, rva, ins, found)
        else:
            self._written(ins)

    def _written(self, ins: Instruction, count: int | None = None) -> None:
        """Forget what the registers written held; ``count`` is one that gets another constant."""
        for register in ins.writes:
            self._forget(register, register == count)

    def _forget(self, register: int, count: bool = False) -> None:
        self.registers.pop(register, None)
        self.versions[register] = self._next()
        if not count:
            self.paired.pop(register, None)

    def _counts(self, value: _Value | None) -> bool:
        """Whether a value is a constant that could count a text of this file."""
        if value is None or value.taken_at is not None:
            return False
        return 1 <= value.value <= len(self.image.data)

    def _immediate(self, code: Code, at: int, end: int, rva: int) -> _Value:
        value = int.from_bytes(code[at:end], "little")
        if end - at == self.word:
            offset = value - self.image.image_base
            if 0 < offset < self.image.size_of_image:
                return _Value(offset, rva, self.step)
        return _Value(value, None, self.step)

    def _push(
        self, code: Code, i: int, op: int, rex: int, end: int, rva: int, found: Counts
    ) -> None:
        if op in (0x68, 0x6A):
            value: _Value | None = self._immediate(code, i + 1, end, rva)
        else:
            value = self.registers.get((op & 7) | ((rex & 1) << 3))
        self.pushed += self.word
        self._to_slot((_STACK, 0, self.versions[_STACK], None, -self.pushed), value, found)

    def _move(
        self,
        code: Code,
        i: int,
        op: int,
        rex: int,
        end: int,
        rva: int,
        ins: Instruction,
        found: Counts,
    ) -> None:
        """A move between registers, a store to a slot, or an address taken."""
        modrm = code[i + 1]
        register = ((modrm >> 3) & 7) | (((rex >> 2) & 1) << 3)
        direct = modrm >> 6 == 3
        rm = (modrm & 7) | ((rex & 1) << 3)
        # Whether the operand is a pointer wide: an address or a slot of one is.
        whole = not self.is64 or bool(rex & 8)
        after = rva + ins.length
        if op == 0x8D:
            slot = self._slot(code, i + 1, rex, after)
            self._written(ins)
            if slot is not None and slot[0] == _ABSOLUTE and whole:
                self._to_register(register, _Value(slot[4], rva, self.step), found)
            return
        if op == 0xC7:
            value: _Value | None = self._immediate(code, end - 4, end, rva)
            target = rm
        else:
            source, target = (register, rm) if op == 0x89 else (rm, register)
            # A load from memory gives a value the code does not state.
            value = self.registers.get(source) if direct or op == 0x89 else None
            if value is not None and value.taken_at is not None and not whole:
                value = None
        if direct or op == 0x8B:
            self._written(ins, target if self._counts(value) else None)
            self._to_register(target, value, found)
        else:
            slot = self._slot(code, i + 1, rex, after)
            if slot is not None:
                self._to_slot(slot, value if whole else None, found)

    def _slot(self, code: Code, i: int, rex: int, after: int) -> _Slot | None:
        """The place a memory operand names, comparable within the run."""
        modrm = code[i]
        mod, rm = modrm >> 6, modrm & 7
        i += 1
        if mod == 3:
            return None
        if mod == 0 and rm == 5:
            displacement = int.from_bytes(code[i : i + 4], "little", signed=self.is64)
            place = after + displacement if self.is64 else displacement - self.image.image_base
            return _ABSOLUTE, 0, 0, None, place
        base = rm | ((rex & 1) << 3)
        index = None
        if rm == 4:
            sib = code[i]
            i += 1
            scaled = ((sib >> 3) & 7) | ((rex & 2) << 2)
            if scaled != 4:
                index = scaled, sib >> 6, self.versions[scaled]
            if mod == 0 and sib & 7 == 5:
                return None
            base = (sib & 7) | ((rex & 1) << 3)
        width = (0, 1, 4)[mod]
        displacement = int.from_bytes(code[i : i + width], "little", signed=True)
        if base == _STACK:
            displacement -= self.pushed
        epoch = 0 if base in (_STACK, _FRAME) else self.epoch
        return base, epoch, self.versions[base], index, displacement

    def _to_register(self, register: int, value: _Value | None, found: Counts) -> None:
        if value is None:
            return
        value = self.registers[register] = _Value(value.value, value.taken_at, self.step)
        self._taken(value, found)
        place = self.position.get(register)
        if place is None:
            return
        beside = place + (1 if value.taken_at is not None else -1)
        if 0 <= beside < len(self.order):
            other = self.order[beside]
            count = register if value.taken_at is None else other
            self._meet(value, self.registers.get(other), count, found)

    def _to_slot(self, slot: _Slot, value: _Value | None, found: Counts) -> None:
        if not self._counts(value):
            self.paired.pop(slot, None)
        if value is None:
            self.slots.pop(slot, None)
            return
        value = self.slots[slot] = _Value(value.value, value.taken_at, self.step)
        self._taken(value, found)
        step = self.word if value.taken_at is not None else -self.word
        other = (*slot[:4], slot[4] + step)
        self._meet(value, self.slots.get(other), slot if value.taken_at is None else other, found)

    def _taken(self, value: _Value, found: Counts) -> None:
        if value.taken_at is not None:
            found.setdefault(value.value, {}).setdefault(value.taken_at, {})

    def _meet(self, one: _Value, other: _Value | None, place: int | _Slot, found: Counts) -> None:
        """An address and the constant beside it, in either order; ``place`` holds the constant."""
        if other is None or (one.taken_at is None) == (other.taken_at is None):
            return
        apart = one.since - other.since
        address, count = (other, one) if one.taken_at is None else (one, other)
        if address.taken_at is not None and apart <= COUNT_REACH and self._counts(count):
            near = found[address.value][address.taken_at]
            how = apart, isinstance(place, int)
            self.paired.setdefault(place, []).append((near, count.value, how))


# -- the texts in the data ----------------------------------------------------------


# A printable run up to its terminator, ASCII and UTF-16LE: read only as far as
# the text goes, so a reference into bytes that are not text costs nothing more.
_ASCII_TEXT = re.compile(rb"[\x20-\x7e\t\r\n]*\x00")
_WIDE_TEXT = re.compile(rb"(?:[\x20-\x7e\t\r\n]\x00)*\x00\x00")
# As much of a counted text as could be one: UTF-8 is held to its rules after.
_COUNTED_TEXT = re.compile(rb"[\x20-\x7e\t\r\n\x80-\xff]*")


@dataclass(frozen=True, slots=True)
class DataText:
    """One text: where it starts, its bytes where a count ends it, the header that leads to it."""

    at: int
    text: str
    length: int | None = None
    header: int | None = None


@dataclass(frozen=True, slots=True)
class TextArray:
    """One table of texts, ``at`` the address the code names; ``cut`` of ``texts`` are shortened."""

    at: int
    entries: int
    texts: tuple[str, ...]
    cut: int = 0
    # Whether the file states the number; else ``entries`` is how many were read.
    stated: bool = True
    # Whether the next address the code refers to ended such a reading, and not
    # an entry that is no text.
    to_place: bool = False
    # Another number the code has beside the address of such a reading: it may
    # be the table's own or a flag.
    beside: int | None = None


class DataTexts:
    """Reads the texts and tables of an image's data sections; every reading is made once.

    ``references`` are the counts of every function (:class:`CountReader`),
    each with whether that function counts its texts, and ``places`` every
    data address the code refers to, both of the whole image: what one
    reference says of an address holds for the others. ``indexed`` are places
    an operand with an index names: a table's reading of two entries or more
    ends there too.
    """

    def __init__(
        self,
        image: Image,
        references: Iterable[tuple[Counts, bool]],
        places: Iterable[int],
        indexed: Iterable[int] = (),
    ) -> None:
        self.image = image
        self.word = 8 if image.is64 else 4
        self.left = READ_BUDGET * len(image.data)
        self._stopped: set[tuple[int, int]] = set()
        self._ended: dict[int, str | None] = {}
        self._cuts: dict[tuple[int, int], str | None] = {}
        self._runs: dict[tuple[bool, bool, int], int] = {}
        self._solid: dict[tuple[bool, bool, int], int] = {}
        self._tables: dict[tuple[int, bool], TextArray | None] = {}
        self._arrays: dict[tuple[int, int, bool, bool], TextArray] = {}
        self._counted_tables: dict[tuple[int, int, bool], TextArray | None] = {}
        self.places = sorted(set(places))
        self._indexed = sorted(set(indexed))
        held = []
        uncounted = False
        for counts, counted in references:
            uncounted = uncounted or not counted
            held += [
                (at, taken, counted)
                for at, taken in counts.items()
                if any(taken.values()) and (counted or self.terminated(at) is None)
            ]
        # For the functions that do not count their texts: where the texts the
        # file names start, the end of the run of bytes each is in, and the ends
        # of the runs that hold texts glued to one another.
        self._known_starts: list[int] = []
        self._run_of: dict[int, int] = {}
        self._glued_runs: set[int] = set()
        if uncounted:
            self._find_glued((at, taken) for at, taken, counted in held if not counted)
        # The lengths each address's own references give it, and where the
        # texts start whose length code that counts its texts states.
        self._lengths: dict[int, set[int]] = {}
        starts = set()
        for at, taken, counted in held:
            lengths = self._stated(at, taken, counted)
            if lengths:
                self._lengths.setdefault(at, set()).update(lengths)
                if counted:
                    starts.add(at)
        self._starts = sorted(starts)

    @property
    def unread(self) -> int:
        """How many counted texts and tables the budget left unread or read in part."""
        return len(self._stopped)

    def texts(self, at: int, counts: Counts, counted: bool) -> list[DataText]:
        """The texts a function's reference to ``at`` leads to: usually one, or none.

        ``counted`` says whether that function counts its texts.
        """
        if not counted:
            text = self.terminated(at)
            if text is not None:
                return [DataText(at, text)]
        lengths = self._stated(at, counts.get(at, {}), counted)
        if not lengths and len(self._lengths.get(at, ())) == 1:
            lengths = set(self._lengths[at])
        if lengths:
            read = [(n, self._cut(at, n)) for n in sorted(lengths)]
            return [
                DataText(at, text, n)
                for n, text in read
                if text is not None and len(text) >= COUNTED_MIN_CHARS
            ]
        if counted:
            text = self.terminated(at)
            if text is not None and not self._glued(at, text):
                return [DataText(at, text)]
        if self.table(at, counts, counted) is not None:
            return []
        held = self._header(at)
        if held is None or (counted and self._counts_numbers(at, *held)):
            return []
        text = self._held(*held, counted)
        if text is None or len(text) < COUNTED_MIN_CHARS:
            return []
        return [DataText(held[0], text, held[1], at)]

    def terminated(self, at: int) -> str | None:
        """The text at ``at`` in a data section, printable ASCII or UTF-16LE to its terminator."""
        text = self._to_terminator(at)
        return text if text is not None and len(text) >= TEXT_MIN_CHARS else None

    def cut(self, at: int, length: int, counted: bool) -> str | None:
        """The text the count ``length`` cuts at ``at``, by the rules of a reference's count."""
        return self._held(at, length, counted)

    def ended(self, at: int, width: int | None = None) -> str | None:
        """The text at ``at`` to its terminator, of any length but none.

        One character and a zero may be a text or the first character of one in
        UTF-16LE. ``width``, how many bytes a character of the texts beside it
        takes, decides; without one, only what :meth:`width` tells is read.
        """
        text = self._to_terminator(at)
        if text is None or not self._may_be_wide(at):
            return text
        width = width or self.width(at)
        return self._ended_wide(at) if width == 2 else text[:1] if width == 1 else None

    def starts(self, at: int) -> bool:
        """Whether a text of any length but none starts at ``at``, also where it is not certain."""
        return self._to_terminator(at) is not None

    def width(self, at: int) -> int | None:
        """How many bytes a character of the terminated text at ``at`` takes, where it shows.

        Three characters in UTF-16LE or more do, where the code refers to none
        behind the first: else they are as well texts of one letter in a row.
        """
        text = self._to_terminator(at)
        if text is None:
            return None
        if not self._may_be_wide(at):
            data, offset = self.image.data, self.image.offset_of_rva(at)
            # One character and its zeros read the same both ways.
            return None if len(text) < 2 or offset is None else 2 if not data[offset + 1] else 1
        wide = self._ended_wide(at)
        if wide is None or len(wide) < 3:
            return None
        later = bisect_right(self.places, at)
        inside = later < len(self.places) and self.places[later] < at + 2 * len(wide)
        return None if inside else 2

    def _may_be_wide(self, at: int) -> bool:
        """Whether one character and a zero stand at ``at``, and no zero character behind them."""
        text = self._to_terminator(at)
        if text is None or len(text) >= TEXT_MIN_CHARS:
            return False
        held = self._data(at, 4)
        if held is None:
            return False
        first = self.image.data[held[1] : held[1] + 4]
        return first[1] == 0 and first[2:] != b"\0\0"

    def _ended_wide(self, at: int) -> str | None:
        """The text in UTF-16LE at ``at``, where it does not begin inside another one."""
        held = self._data(at)
        if held is None:
            return None
        section, offset = held
        data = self.image.data
        first = section.raw_offset
        if offset - 2 >= first and _printable(data[offset - 2]) and data[offset - 1] == 0:
            return None
        # A longer one is read as wide already (:meth:`_read_to_terminator`).
        limit = min(section.raw_offset + section.mapped_size, offset + 2 * TEXT_MIN_CHARS + 2)
        found = _WIDE_TEXT.match(data, offset, limit)
        return data[offset : found.end() - 2].decode("utf-16-le") if found is not None else None

    def table(self, at: int, counts: Counts, counted: bool) -> TextArray | None:
        """The table of texts at ``at``: behind a slice header there, or the array itself.

        The array itself only where the code takes its address: an instruction
        that loads from it reads one entry.
        """
        key = at, counted
        if key not in self._tables:
            self._tables[key] = self._behind_slice(at, counted)
        found = self._tables[key]
        if found is not None or at not in counts or at % self.word:
            return found
        near = sorted((how, n) for taken in counts[at].values() for n, how in taken.items())
        for pairs in (True, False):
            stride = self._stride(pairs)
            holds = (self._run_end(pairs, at, counted) - at) // stride
            if counted:
                # Code that counts its texts states the number where that many
                # entries have the shape of one.
                for _how, n in near:
                    if n == 1 and holds > 1:
                        return None
                    found = self._counted_table(at, n, holds, pairs) if n > 1 else None
                    if found is not None:
                        return found
            if holds < 2:
                continue
            # Up to the next place the code refers to, and no blank text at the end.
            # An indexed operand right behind the start names the first entries themselves
            # (``names[i + 1]``, or an entry's length): only one past them ends a reading.
            end = holds
            for places, behind in ((self.places, at + 1), (self._indexed, at + 2 * stride)):
                later = bisect_left(places, behind)
                if later < len(places):
                    end = min(end, (places[later] - at) // stride)
            read = self._read_up_to(pairs, at, end, counted)
            # In other code a number is the table's only where it is what holds up.
            fits = [] if counted else [n for _how, n in near if n in (holds, end, read)]
            if fits:
                return self._array(at, at, fits[0], pairs, counted) if fits[0] > 1 else None
            if read > 1:
                beside = next((n for _how, n in near if n > 1), None)
                found = self._array(at, at, read, pairs, counted)
                return replace(found, stated=False, to_place=read == end < holds, beside=beside)
        return None

    # The readings themselves.

    def _data(self, at: int, size: int = 1) -> tuple[Section, int] | None:
        """The data section whose file bytes hold ``size`` bytes at ``at``, and their offset."""
        section = self.image.section_at_rva(at)
        if section is None or section.executable:
            return None
        offset = self.image.offset_of_rva(at)
        if offset is None or offset + size > section.raw_offset + section.mapped_size:
            return None
        return section, offset

    def _to_terminator(self, at: int) -> str | None:
        """The run of text from ``at`` to its terminator, of any length but none."""
        if at not in self._ended:
            self._ended[at] = self._read_to_terminator(at)
        return self._ended[at]

    def _read_to_terminator(self, at: int) -> str | None:
        held = self._data(at)
        if held is None:
            return None
        section, offset = held
        limit = section.raw_offset + section.mapped_size
        data = self.image.data
        first = section.raw_offset
        # Only a reference to where a text starts reads it: the byte (or, for
        # UTF-16LE, the character) before is not part of the same text. Texts
        # are then disjoint runs, so all of them together are read in one pass of
        # the section, however many references point into one long run.
        short = None
        if offset == first or not _printable(data[offset - 1]):
            found = _ASCII_TEXT.match(data, offset, limit)
            if found is not None and found.end() - 1 > offset:
                short = data[offset : found.end() - 1].decode("ascii")
                if len(short) >= TEXT_MIN_CHARS:
                    return short
        if offset - 2 < first or not (_printable(data[offset - 2]) and data[offset - 1] == 0):
            found = _WIDE_TEXT.match(data, offset, limit)
            if found is not None and found.end() - 2 > offset:
                wide = data[offset : found.end() - 2].decode("utf-16-le")
                if short is None or len(wide) >= TEXT_MIN_CHARS:
                    return wide
        return short

    def _stated(self, at: int, taken: Mapping[int, Mapping[int, Near]], counted: bool) -> set[int]:
        """The length each reference to ``at`` states: its nearest constant that cuts a text.

        A count of one ends the choice: a constant further away is not taken for it.
        """
        lengths = set()
        for near in taken.values():
            for _how, n in sorted((how, n) for n, how in near.items()):
                if self._held(at, n, counted) is not None:
                    lengths.add(n)
                    break
                if n == 1:
                    break
        return lengths

    def _held(self, at: int, length: int, counted: bool) -> str | None:
        """The text a count cuts at ``at``, whatever states the count: the code or a header.

        For code that does not count its texts the cut must end where the bytes
        up to the next zero end, or lie among texts glued to one another. There
        a cut that another text starts inside of is no one text.
        """
        if not counted:
            run, end = self._run_of.get(at), at + length
            if run not in self._glued_runs:
                if end != run:
                    return None
            else:
                later = bisect_right(self._known_starts, at)
                if later < len(self._known_starts) and self._known_starts[later] < end:
                    return None
            # A text that a terminator ends has its own length.
            ended = self._to_terminator(at)
            if ended is not None and len(ended) != length:
                return None
        return self._cut(at, length)

    def _runs_of(self, places: Iterable[int]) -> dict[int, int]:
        """Where the bytes from each place up to a zero end, every byte of them read once."""
        ends: dict[int, int] = {}
        later, known = 0, None
        for at in sorted(set(places), reverse=True):
            held = self._data(at)
            if held is None:
                continue
            section, offset = held
            limit = section.raw_offset + section.mapped_size
            stop = min(offset + later - at, limit) if known is not None else limit
            zero = self.image.data.find(b"\0", offset, stop)
            end = at + (zero if zero >= 0 else stop) - offset
            ends[at] = known if known is not None and end == later else end
            later, known = at, ends[at]
        return ends

    def _find_glued(self, held: Iterable[tuple[int, Mapping[int, Mapping[int, Near]]]]) -> None:
        """Find the runs in which a counted text ends where another text the file names starts."""
        cuts = {(at, n) for at, taken in held for near in taken.values() for n in near}
        headers = self._headers()
        starts = {*self.places, *(at for at, _length in headers)}
        self._known_starts = sorted(starts)
        self._run_of = self._runs_of(starts)
        for at, length in sorted(cuts | headers):
            run, end = self._run_of.get(at, 0), at + length
            if end < run and end in starts and run not in self._glued_runs:
                # From the start of a run to a text inside it is as often a
                # terminated text and the end of it that another one shares.
                if not self._begins_run(at) and self._cut(at, length) is not None:
                    self._glued_runs.add(run)

    def _begins_run(self, at: int) -> bool:
        """Whether no byte but a zero stands right before ``at`` in its section."""
        before = self._data(at - 1)
        return before is None or self.image.data[before[1]] == 0

    def _headers(self) -> set[tuple[int, int]]:
        """The place and length of each header the code refers to, and of those in a row after it.

        Behind a slice header, those of its array. Every place is looked at once.
        """
        found: set[tuple[int, int]] = set()
        looked: set[int] = set()
        for at in self.places:
            for start in (at, self._pointer(at)):
                place = start
                while place is not None and place not in looked:
                    looked.add(place)
                    header = self._header(place)
                    if header is None:
                        break
                    found.add(header)
                    place += 2 * self.word
        return found

    def _cut(self, at: int, length: int) -> str | None:
        """The ``length`` bytes at ``at`` as a text, when every one of them is part of it."""
        key = (at, length)
        if key not in self._cuts:
            self._cuts[key] = self._read_cut(at, length)
        return self._cuts[key]

    def _read_cut(self, at: int, length: int) -> str | None:
        held = self._data(at, length)
        if held is None or length < 1:
            return None
        _section, offset = held
        data = self.image.data
        found = _COUNTED_TEXT.match(data, offset, offset + min(length, self.left))
        read = found.end() - offset if found is not None else 0
        if read < length:
            if read == self.left:
                self._stopped.add((at, length))
            self.left -= min(read + 1, self.left)
            return None
        self.left -= read
        # A pointer's low bytes can read as letters, wherever in the image it leads.
        if length < self.word:
            place = self._word_leads_to(at)
            if place is not None and self.image.section_at_rva(place) is not None:
                return None
        try:
            text = data[offset : offset + length].decode("utf-8")
        except UnicodeDecodeError:
            return None
        return text if all(c.isprintable() or c in "\t\r\n" for c in text) else None

    def _glued(self, at: int, text: str) -> bool:
        """Whether a counted text starts inside the run that ``text`` reads."""
        held = self._data(at)
        if held is None:
            return False
        wide = self.image.data[held[1] + 1 : held[1] + 2] == b"\0"
        end = at + len(text) * (2 if wide else 1)
        later = bisect_right(self._starts, at)
        return later < len(self._starts) and self._starts[later] < end

    def _pointer(self, at: int) -> int | None:
        """The place in a data section that the pointer at ``at`` leads to."""
        place = self._word_leads_to(at)
        return place if place is not None and self._data(place) is not None else None

    def _word_leads_to(self, at: int) -> int | None:
        """The aligned word at ``at`` as an offset past the image base, in a section or not."""
        held = self._data(at, self.word) if at % self.word == 0 else None
        if held is None:
            return None
        value = int.from_bytes(self.image.data[held[1] : held[1] + self.word], "little")
        place = value - self.image.image_base
        return place if place > 0 else None

    def _number(self, at: int) -> int:
        held = self._data(at, self.word)
        if held is None:
            return 0
        return int.from_bytes(self.image.data[held[1] : held[1] + self.word], "little")

    def _header(self, at: int) -> tuple[int, int] | None:
        """The place and the length a header at ``at`` states, when the file holds that much."""
        place = self._pointer(at)
        length = self._number(at + self.word) if place is not None else 0
        if place is None or length < 1 or self._data(place, length) is None:
            return None
        return place, length

    def _counts_numbers(self, at: int, place: int, length: int) -> bool:
        """Whether a header is a slice's (a capacity follows) of bytes not glued into a run."""
        if not length <= self._number(at + 2 * self.word) <= len(self.image.data):
            return False
        beside = (self._data(place - 1), self._data(place + length))
        return not all(held and _printable(self.image.data[held[1]]) for held in beside)

    def _stride(self, pairs: bool) -> int:
        return 2 * self.word if pairs else self.word

    def _entry(self, pairs: bool, at: int, counted: bool) -> str | None:
        """The text one entry of an array leads to: a header's, or a pointer's terminated one."""
        if pairs:
            held = self._header(at)
            return self._held(*held, counted) if held is not None else None
        place = self._pointer(at)
        text = self._to_terminator(place) if place is not None else None
        return text if text is not None and len(text) >= COUNTED_MIN_CHARS else None

    def _read_up_to(self, pairs: bool, at: int, end: int, counted: bool) -> int:
        """How many of the ``end`` entries at ``at`` stand up to the last that is not white space.

        Looked for once for each array: up to the next place the code refers
        to, no two arrays share an entry.
        """
        key = pairs, counted, at
        if key not in self._solid:
            stride = self._stride(pairs)
            while end and not (self._entry(pairs, at + (end - 1) * stride, counted) or "").strip():
                end -= 1
            self._solid[key] = end
        return self._solid[key]

    def _run_end(self, pairs: bool, at: int, counted: bool) -> int:
        """Where the entries that hold up from ``at`` on end; each entry is read once."""
        stride = self._stride(pairs)
        passed = []
        place = at
        while (end := self._runs.get((pairs, counted, place))) is None:
            short = self.left < stride
            if short:
                self._stopped.add((at, 0))
            else:
                self.left -= stride
            if short or self._entry(pairs, place, counted) is None:
                end = place
                break
            passed.append(place)
            place += stride
        for place in passed:
            self._runs[(pairs, counted, place)] = end
        return end

    def _behind_slice(self, at: int, counted: bool) -> TextArray | None:
        """The table a slice header at ``at`` leads to: pointer, length, capacity."""
        place = self._pointer(at)
        if place is None or place % self.word:
            return None
        entries, room = self._number(at + self.word), self._number(at + 2 * self.word)
        if not 1 <= entries <= room:
            return None
        for pairs in (True, False):
            stride = self._stride(pairs)
            if self._data(place, room * stride) is None:
                continue
            looked = min(entries, TABLE_TEXTS_KEPT)
            if self.left < looked * stride:
                self._stopped.add((at, entries))
                return None
            self.left -= looked * stride
            # An entry may be empty or no text, never anything but a header or a
            # pointer: records of another shape are no table of texts.
            if not all(self._shaped(pairs, place + n * stride) for n in range(looked)):
                continue
            found = self._array(at, place, entries, pairs, counted)
            if 2 * len(found.texts) >= looked:
                return found
        return None

    def _counted_table(self, at: int, entries: int, holds: int, pairs: bool) -> TextArray | None:
        """The table of the ``entries`` that code counting its texts states for the array at ``at``.

        The first ``holds`` are known to be texts; each other one has the shape
        of an entry, and half of those kept are texts, as behind a slice header.
        """
        if entries <= holds:
            return self._array(at, at, entries, pairs, True)
        key = at, entries, pairs
        if key not in self._counted_tables:
            self._counted_tables[key] = None
            kept = min(entries, TABLE_TEXTS_KEPT)
            if self._data(at, entries * self._stride(pairs)) is not None:
                if self._all_shaped(pairs, at, range(holds, kept), entries):
                    found = self._array(at, at, entries, pairs, True)
                    if 2 * len(found.texts) >= kept and self._all_shaped(
                        pairs, at, range(max(holds, kept), entries), entries
                    ):
                        self._counted_tables[key] = found
        return self._counted_tables[key]

    def _all_shaped(self, pairs: bool, at: int, indexes: range, entries: int) -> bool:
        """Whether each of these of the ``entries`` of the array at ``at`` has the shape of one."""
        stride = self._stride(pairs)
        for index in indexes:
            if self.left < stride:
                self._stopped.add((at, entries))
                return False
            self.left -= stride
            if not self._shaped(pairs, at + index * stride):
                return False
        return True

    def _shaped(self, pairs: bool, at: int) -> bool:
        """Whether an array's entry has the shape of one: a header or a pointer, or empty."""
        if not pairs:
            return self._pointer(at) is not None or self._number(at) == 0
        return self._header(at) is not None or self._number(at + self.word) == 0

    def _array(self, at: int, place: int, entries: int, pairs: bool, counted: bool) -> TextArray:
        """The array of ``entries`` at ``place``, its first texts read, named as ``at``."""
        key = (at, entries, pairs, counted)
        if key in self._arrays:
            return self._arrays[key]
        stride = self._stride(pairs)
        texts, cut = [], 0
        for index in range(min(entries, TABLE_TEXTS_KEPT)):
            if self.left < stride:
                self._stopped.add((at, entries))
                break
            self.left -= stride
            text = self._entry(pairs, place + index * stride, counted)
            if text:
                texts.append(text[:TABLE_TEXT_CHARS])
                cut += len(text) > TABLE_TEXT_CHARS
        self._arrays[key] = TextArray(at, entries, tuple(texts), cut)
        return self._arrays[key]


def _printable(byte: int) -> bool:
    return 0x20 <= byte < 0x7F or byte in (9, 10, 13)
