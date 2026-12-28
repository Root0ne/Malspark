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
  internal order in a program with a Go function table, else the platform's),
  or in the slot one pointer above the slot the address is stored to. The two
  are read in either order within one straight-line run, which a conditional
  branch not taken does not end, at most :data:`COUNT_REACH` instructions apart.
  Where several constants could be the count, the one whose cut is text
  decides; of several such, the nearest. A reference with no count of its own
  takes the one other references to the same address agree on.
* **By a header** in a data section: a pointer and a length beside it.
* **A table of texts**: an array of such headers, or of pointers to terminated
  texts, reached through a slice header (pointer, length, capacity) or by its
  own address. Its length is what the slice header or the code states, else as
  many entries as hold up, up to the next place the code refers to. A table is
  data the file ships, also where it is writable: what the program makes of it
  while it runs is not read.

A counted text is every byte of the count, inside one data section, printable
UTF-8 (tab, CR and LF allowed). The reading by terminator stands wherever it
gives a text. Only in a file whose own function table shows that it counts its
texts does the count come first, and there a run up to a terminator with a
counted text starting inside it is several texts and is not read as one. In
any other file a constant beside an address is as often a flag or a size: it
counts a text there that ends where the run of text around it ends, or that
lies in a run where some counted text ends exactly where the next text the
file refers to starts, and no such text starts inside it. A header's length
must agree with the terminator of a text that has one.

Everything read by a count shares one budget of :data:`READ_BUDGET` times the
file's size, so overlapping counts and tables cost no more than that; how many
readings it stopped is counted (:attr:`DataTexts.unread`).
"""

from __future__ import annotations

import re
import struct
from bisect import bisect_right
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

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
    "counts_its_texts",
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
Counts = dict[int, dict[int, dict[int, int]]]

_Slot = tuple[int, int, int, int]


@dataclass(frozen=True, slots=True)
class _Value:
    """What a register or a slot holds: a data address or a constant, and since when."""

    value: int
    # The instruction that took the address; ``None`` for a constant.
    taken_at: int | None
    since: int


class CountReader:
    """Reads, instruction after instruction, which constants stand beside each address taken."""

    def __init__(self, image: Image, go: bool) -> None:
        self.image = image
        self.is64 = image.is64
        self.word = 8 if image.is64 else 4
        self.order = _GO_ORDER if go and image.is64 else _X64_ORDER if image.is64 else _X86_ORDER
        self.position = {register: n for n, register in enumerate(self.order)}
        self.step = 0
        self.epoch = 0
        self.versions = [0] * 16
        self.registers: dict[int, _Value] = {}
        self.slots: dict[_Slot, _Value] = {}
        self.pushed = 0

    def end(self) -> None:
        """End the straight-line run: nothing a register or a slot held is known any more."""
        self.registers.clear()
        self.slots.clear()
        self.pushed = 0

    def read(self, code: Code, at: int, rva: int, ins: Instruction, found: Counts) -> None:
        """What one instruction places, into ``found`` where an address and a count meet."""
        self.step += 1
        if ins.kind == "call":
            self.registers.clear()
            # A callee may write every volatile register and, on x86, pop its arguments.
            self.epoch += 1
            if not self.is64:
                self.versions[_STACK] += 1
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
            self._written(ins)
            self._to_register((op & 7) | ((rex & 1) << 3), value, found)
        elif op in (0x89, 0x8B, 0x8D, 0xC7):
            self._move(code, i, op, rex, end, rva, ins, found)
        else:
            self._written(ins)

    def _written(self, ins: Instruction) -> None:
        for register in ins.writes:
            self._forget(register)

    def _forget(self, register: int) -> None:
        self.registers.pop(register, None)
        self.versions[register] += 1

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
        self._to_slot((_STACK, 0, self.versions[_STACK], -self.pushed), value, found)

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
                self._to_register(register, _Value(slot[3], rva, self.step), found)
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
            self._written(ins)
            self._to_register(target, value, found)
        else:
            slot = self._slot(code, i + 1, rex, after)
            if slot is not None:
                self._to_slot(slot, value if whole else None, found)

    def _slot(self, code: Code, i: int, rex: int, after: int) -> _Slot | None:
        """The place a memory operand names, comparable within the run; ``None`` with an index."""
        modrm = code[i]
        mod, rm = modrm >> 6, modrm & 7
        i += 1
        if mod == 3:
            return None
        if mod == 0 and rm == 5:
            displacement = int.from_bytes(code[i : i + 4], "little", signed=self.is64)
            place = after + displacement if self.is64 else displacement - self.image.image_base
            return _ABSOLUTE, 0, 0, place
        base = rm | ((rex & 1) << 3)
        if rm == 4:
            sib = code[i]
            i += 1
            if (sib >> 3) & 7 != 4 or rex & 2:
                return None
            if mod == 0 and sib & 7 == 5:
                return None
            base = (sib & 7) | ((rex & 1) << 3)
        width = (0, 1, 4)[mod]
        displacement = int.from_bytes(code[i : i + width], "little", signed=True)
        if base == _STACK:
            displacement -= self.pushed
        epoch = 0 if base in (_STACK, _FRAME) else self.epoch
        return base, epoch, self.versions[base], displacement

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
            self._meet(value, self.registers.get(self.order[beside]), found)

    def _to_slot(self, slot: _Slot, value: _Value | None, found: Counts) -> None:
        if value is None:
            self.slots.pop(slot, None)
            return
        value = self.slots[slot] = _Value(value.value, value.taken_at, self.step)
        self._taken(value, found)
        beside = slot[3] + (self.word if value.taken_at is not None else -self.word)
        self._meet(value, self.slots.get((*slot[:3], beside)), found)

    def _taken(self, value: _Value, found: Counts) -> None:
        if value.taken_at is not None:
            found.setdefault(value.value, {}).setdefault(value.taken_at, {})

    def _meet(self, one: _Value, other: _Value | None, found: Counts) -> None:
        """An address and the constant beside it, in either order."""
        if other is None or (one.taken_at is None) == (other.taken_at is None):
            return
        apart = one.since - other.since
        address, count = (other, one) if one.taken_at is None else (one, other)
        if (
            address.taken_at is not None
            and apart <= COUNT_REACH
            and COUNTED_MIN_CHARS <= count.value <= len(self.image.data)
        ):
            near = found[address.value][address.taken_at]
            near[count.value] = min(apart, near.get(count.value, apart))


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


class DataTexts:
    """Reads the texts and tables of an image's data sections; every reading is made once.

    ``references`` are the counts of every function (:class:`CountReader`) and
    ``places`` every data address the code refers to, both of the whole image:
    what one reference says of an address holds for the others.
    """

    def __init__(
        self, image: Image, counted: bool, references: Iterable[Counts], places: Iterable[int]
    ) -> None:
        self.image = image
        self.word = 8 if image.is64 else 4
        # Whether the file itself shows that it counts its texts.
        self.counted = counted
        self.left = READ_BUDGET * len(image.data)
        self._stopped: set[tuple[int, int]] = set()
        self._ended: dict[int, str | None] = {}
        self._cuts: dict[tuple[int, int], str | None] = {}
        self._runs: dict[tuple[bool, int], int] = {}
        self._tables: dict[int, TextArray | None] = {}
        self._arrays: dict[tuple[int, int, bool], TextArray] = {}
        self.places = sorted(set(places))
        held = [
            (at, taken)
            for counts in references
            for at, taken in counts.items()
            if any(taken.values()) and (counted or self.terminated(at) is None)
        ]
        # In a file that does not show that it counts its texts: the end of the
        # run of text each of these addresses is in, and the ends of the runs
        # that hold counted texts glued to one another.
        self._run_of: dict[int, int] = {} if counted else self._runs_of(at for at, _ in held)
        self._known_starts: list[int] = []
        self._glued_runs: set[int] = set() if counted else self._find_glued(held)
        # The lengths each address's own references give it, and in a file that
        # counts its texts where those texts start.
        self._lengths: dict[int, set[int]] = {}
        for at, taken in held:
            lengths = self._stated(at, taken)
            if lengths:
                self._lengths.setdefault(at, set()).update(lengths)
        self._starts = sorted(self._lengths) if counted else []

    @property
    def unread(self) -> int:
        """How many counted texts and tables the budget left unread or read in part."""
        return len(self._stopped)

    def texts(self, at: int, counts: Counts) -> list[DataText]:
        """The texts a function's reference to ``at`` leads to: usually one, or none."""
        if not self.counted:
            text = self.terminated(at)
            if text is not None:
                return [DataText(at, text)]
        lengths = self._stated(at, counts.get(at, {}))
        if not lengths and len(self._lengths.get(at, ())) == 1:
            lengths = set(self._lengths[at])
        if lengths:
            read = [(n, self._cut(at, n)) for n in sorted(lengths)]
            return [DataText(at, text, n) for n, text in read if text is not None]
        if self.counted:
            text = self.terminated(at)
            if text is not None and not self._glued(at, text):
                return [DataText(at, text)]
        if self.table(at, counts) is not None:
            return []
        held = self._header(at)
        if held is None:
            return []
        text = self._cut(*held)
        if text is None or len(text) < COUNTED_MIN_CHARS:
            return []
        return [DataText(held[0], text, held[1], at)]

    def terminated(self, at: int) -> str | None:
        """The text at ``at`` in a data section, printable ASCII or UTF-16LE to its terminator."""
        text = self._to_terminator(at)
        return text if text is not None and len(text) >= TEXT_MIN_CHARS else None

    def table(self, at: int, counts: Counts) -> TextArray | None:
        """The table of texts at ``at``: behind a slice header there, or the array itself.

        The array itself only where the code takes its address: an instruction
        that loads from it reads one entry.
        """
        if at not in self._tables:
            self._tables[at] = self._behind_slice(at)
        found = self._tables[at]
        if found is not None or at not in counts or at % self.word:
            return found
        stated = {n: near for taken in counts[at].values() for n, near in taken.items()}
        for pairs in (True, False):
            stride = self._stride(pairs)
            holds = (self._run_end(pairs, at) - at) // stride
            if holds < 2:
                continue
            # The nearest count that holds up; else up to the next place the code refers to.
            fits = sorted((near, n) for n, near in stated.items() if n <= holds)
            if fits:
                return self._array(at, at, fits[0][1], pairs)
            later = bisect_right(self.places, at)
            if later < len(self.places):
                holds = min(holds, (self.places[later] - at) // stride)
            if holds >= 2:
                return self._array(at, at, holds, pairs)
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

    def _stated(self, at: int, taken: Mapping[int, Mapping[int, int]]) -> set[int]:
        """The length each reference to ``at`` states: its nearest constant that cuts a text."""
        lengths = set()
        for near in taken.values():
            for _apart, n in sorted((apart, n) for n, apart in near.items()):
                text = self._cut(at, n)
                if text is not None and len(text) >= COUNTED_MIN_CHARS and self._ends(at, n):
                    lengths.add(n)
                    break
        return lengths

    def _ends(self, at: int, length: int) -> bool:
        """Whether a count the code states ends a text: where its run ends, or among glued texts.

        Among glued texts a cut that another text starts inside of is no one text.
        """
        if self.counted:
            return True
        run, end = self._run_of.get(at), at + length
        if run not in self._glued_runs:
            return end == run
        later = bisect_right(self._known_starts, at)
        return later == len(self._known_starts) or self._known_starts[later] >= end

    def _runs_of(self, places: Iterable[int]) -> dict[int, int]:
        """The end of the run of text each place is in, every byte of the runs read once."""
        ends: dict[int, int] = {}
        later, known = 0, None
        for at in sorted(set(places), reverse=True):
            held = self._data(at)
            if held is None:
                continue
            section, offset = held
            limit = section.raw_offset + section.mapped_size
            stop = offset + later - at if known is not None else limit
            found = _COUNTED_TEXT.match(self.image.data, offset, min(stop, limit))
            end = at + (found.end() - offset if found is not None else 0)
            ends[at] = known if known is not None and end == later else end
            later, known = at, ends[at]
        return ends

    def _find_glued(self, held: Iterable[tuple[int, Mapping[int, Mapping[int, int]]]]) -> set[int]:
        """The runs in which a counted text ends where another text the file refers to starts."""
        starts = set(self.places)
        for at in self.places:
            header = self._header(at)
            if header is not None:
                starts.add(header[0])
        self._known_starts = sorted(starts)
        glued = set()
        for at, taken in held:
            for near in taken.values():
                for n in near:
                    end = at + n
                    if end in starts and end < self._run_of.get(at, 0) and self._cut(at, n):
                        glued.add(self._run_of[at])
        return glued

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
        # A pointer's low bytes can read as letters.
        if length < self.word and self._pointer(at) is not None:
            return None
        if not self.counted:
            # A text that a terminator ends has its own length, whatever number is beside it.
            ended = self._to_terminator(at)
            if ended is not None and len(ended) != length:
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
        held = self._data(at, self.word) if at % self.word == 0 else None
        if held is None:
            return None
        value = int.from_bytes(self.image.data[held[1] : held[1] + self.word], "little")
        place = value - self.image.image_base
        return place if 0 < place and self._data(place) is not None else None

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

    def _stride(self, pairs: bool) -> int:
        return 2 * self.word if pairs else self.word

    def _entry(self, pairs: bool, at: int) -> str | None:
        """The text one entry of an array leads to: a header's, or a pointer's terminated one."""
        if pairs:
            held = self._header(at)
            return self._cut(*held) if held is not None else None
        place = self._pointer(at)
        text = self._to_terminator(place) if place is not None else None
        return text if text is not None and len(text) >= COUNTED_MIN_CHARS else None

    def _run_end(self, pairs: bool, at: int) -> int:
        """Where the entries that hold up from ``at`` on end; each entry is read once."""
        stride = self._stride(pairs)
        passed = []
        place = at
        while (end := self._runs.get((pairs, place))) is None:
            if self._entry(pairs, place) is None:
                end = place
                break
            passed.append(place)
            place += stride
        for place in passed:
            self._runs[(pairs, place)] = end
        return end

    def _behind_slice(self, at: int) -> TextArray | None:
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
            found = self._array(at, place, entries, pairs)
            if 2 * len(found.texts) >= looked:
                return found
        return None

    def _shaped(self, pairs: bool, at: int) -> bool:
        """Whether an array's entry has the shape of one: a header or a pointer, or empty."""
        if not pairs:
            return self._pointer(at) is not None or self._number(at) == 0
        return self._header(at) is not None or self._number(at + self.word) == 0

    def _array(self, at: int, place: int, entries: int, pairs: bool) -> TextArray:
        """The array of ``entries`` at ``place``, its first texts read, named as ``at``."""
        key = (at, entries, pairs)
        if key in self._arrays:
            return self._arrays[key]
        stride = self._stride(pairs)
        texts, cut = [], 0
        for index in range(min(entries, TABLE_TEXTS_KEPT)):
            if self.left < stride:
                self._stopped.add((at, entries))
                break
            self.left -= stride
            text = self._entry(pairs, place + index * stride)
            if text:
                texts.append(text[:TABLE_TEXT_CHARS])
                cut += len(text) > TABLE_TEXT_CHARS
        self._arrays[key] = TextArray(at, entries, tuple(texts), cut)
        return self._arrays[key]


def _printable(byte: int) -> bool:
    return 0x20 <= byte < 0x7F or byte in (9, 10, 13)


# -- whether the file counts its texts ------------------------------------------------

# A Go function table's header after its magic number: two zero bytes, the
# instruction quantum of x86 and the pointer size.
_GO_HEADER = {4: re.compile(rb"\x00\x00\x01\x04"), 8: re.compile(rb"\x00\x00\x01\x08")}
# The magic of the layout whose header holds no offsets to check.
_GO_MAGIC_FIRST = b"\xfb\xff\xff\xff"
# How many entries of a candidate table are looked at.
_GO_ENTRIES_CHECKED = 16


def counts_its_texts(image: Image) -> bool:
    """Whether the file holds a Go function table: a Go program counts every text.

    Known by its shape, whatever its magic number: counts and offsets that fit
    the file and stand in order, and first entries that ascend. Linear in the
    file; each candidate costs a fixed number of reads.
    """
    data = image.data
    word = 8 if image.is64 else 4
    for match in _GO_HEADER[word].finditer(data):
        at = match.start() - 4
        if at >= 0 and at % 8 == 0 and _go_table(data, at, word, image):
            return True
    return False


def _go_table(data: bytes, at: int, word: int, image: Image) -> bool:
    numbers = 8 * word
    if at + 8 + numbers > len(data):
        return False
    held = struct.unpack_from("<8Q" if word == 8 else "<8I", data, at + 8)
    functions, room = held[0], len(data) - at
    if not 0 < functions <= room // 8:
        return False
    # With a text start before the offsets, then without one; both end in the table's own.
    for offsets, stride in ((held[3:8], 8), (held[2:7], 2 * word)):
        if offsets[0] >= 8 + 7 * word and all(
            a < b for a, b in zip(offsets, offsets[1:], strict=False)
        ):
            if offsets[-1] + functions * stride <= room:
                return _ascending(data, at + offsets[-1], functions, stride) is not None
    if data[at : at + 4] != _GO_MAGIC_FIRST or functions * 2 * word > room - 8 - word:
        return False
    first = _ascending(data, at + 8 + word, functions, 2 * word)
    section = image.section_at_rva(first - image.image_base) if first is not None else None
    return section is not None and section.executable


def _ascending(data: bytes, at: int, functions: int, stride: int) -> int | None:
    """The first entry of a table of ``functions``, where the first ones ascend."""
    half = stride // 2
    looked = range(at, at + min(functions, _GO_ENTRIES_CHECKED) * stride, stride)
    entries = [int.from_bytes(data[place : place + half], "little") for place in looked]
    ascend = all(a < b for a, b in zip(entries, entries[1:], strict=False))
    return entries[0] if ascend else None
