"""A program with a function table of its own, built in memory for the tests that read one.

No real program is used: the bodies are bytes the test writes, sixteen or more
apart with interrupts between them, and the table is laid out after the three
layouts the Go toolchain has written (``OLD``: 1.2 to 1.15, ``MIDDLE``: 1.16
and 1.17, ``NEW``: 1.18 and later), with the runtime's record of the module in
the data section.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from .synthetic_pe import DATA_RVA, RDATA_RVA, TEXT_RVA, SyntheticPE

OLD, MIDDLE, NEW = "old", "middle", "new"
LAYOUTS = (OLD, MIDDLE, NEW)
MAGIC = {OLD: 0xFFFFFFFB, MIDDLE: 0xFFFFFFFA, NEW: 0xFFFFFFF1}
STRIDE = 0x20
TABLE_AT = 0x40  # the header's place in ``.rdata``
MODULE_AT = 0x200  # the module record's place in ``.data``
BUILD_AT = 0x100  # the build information's place in ``.data``
RECORD = 44

RETURN = b"\x31\xc0\xc3"  # xor eax, eax; ret


def table_bytes(
    layout: str,
    pointer: int,
    entries: list[int],
    names: list[bytes],
    *,
    text: int = 0,
    magic: int | None = None,
) -> tuple[bytes, int]:
    """The table of ``entries`` (the last one the end) and where its pairs start in it.

    ``entries`` are addresses in the pointer layouts, and distances from the
    text start in the new one; ``text`` is what the new header says of it.
    """
    count = len(names)
    form = {4: "<I", 8: "<Q"}[pointer]
    width = 4 if layout == NEW else pointer

    def word(value: int, size: int = pointer) -> bytes:
        return struct.pack("<I" if size == 4 else "<Q", value)

    head = struct.pack("<I", MAGIC[layout] if magic is None else magic) + bytes([0, 0, 1, pointer])
    places, pool = [], bytearray()
    for name in names:
        places.append(len(pool))
        pool += name + b"\0"
    pool += b"\0" * (-len(pool) % 16)
    pairs_size = (2 * count + 1) * width + 4
    pairs_size += -pairs_size % 8
    header_size = 8 + pointer * {OLD: 1, MIDDLE: 7, NEW: 8}[layout]
    if layout == OLD:
        # Everything is measured from the header: pairs, records, then names.
        records_at = header_size + pairs_size
        names_at = records_at + RECORD * count
        name_base, record_base = names_at, records_at
    else:
        name_base, record_base = 0, pairs_size
    pairs, records = bytearray(), bytearray()
    for index in range(count):
        pairs += word(entries[index], width) + word(record_base + RECORD * index, width)
        record = word(entries[index], width) + struct.pack("<i", name_base + places[index])
        records += record + b"\0" * (RECORD - len(record))
    pairs += word(entries[count], width)
    pairs += b"\0" * (pairs_size - len(pairs))
    if layout == OLD:
        return bytes(head + struct.pack(form, count) + pairs + records + pool), header_size
    names_offset = header_size
    after = names_offset + len(pool)
    offsets = [names_offset, after, after + 8, after + 16, after + 24]
    middle = [text] if layout == NEW else []
    header = head + b"".join(word(v) for v in [count, 1, *middle, *offsets])
    return bytes(header + pool + b"\0" * 24 + pairs + records), offsets[-1]


@dataclass
class Program:
    """Functions by name, laid out from ``.text``'s start, with the table that names them."""

    functions: list[tuple[str, bytes]]
    layout: str = NEW
    is64: bool = True
    header_text: int | None = None  # what the new header says; ``None``: the true text start
    module: bool = True  # whether the runtime's record of the module is there
    magic: int | None = None
    build: str = ""  # the module text of the build information
    stride: int = STRIDE
    image: SyntheticPE = field(init=False)

    def __post_init__(self) -> None:
        base = 0x140000000 if self.is64 else 0x400000
        self.image = SyntheticPE(is64=self.is64, image_base=base, text=bytearray())
        pointer = 8 if self.is64 else 4
        for index, (_name, body) in enumerate(self.functions):
            assert len(body) <= self.stride
            self.image.text += body.ljust(self.stride, b"\xcc")
            assert len(self.image.text) == self.stride * (index + 1)
        begin = 0 if self.layout == NEW else base + TEXT_RVA
        self.entries = [begin + self.stride * i for i in range(len(self.functions) + 1)]
        text = base + TEXT_RVA
        self.table, pairs = table_bytes(
            self.layout,
            pointer,
            self.entries,
            [name.encode() for name, _ in self.functions],
            text=text if self.header_text is None else self.header_text,
            magic=self.magic,
        )
        self.image.put("rdata", TABLE_AT, self.table)
        header = base + RDATA_RVA + TABLE_AT
        if self.module:
            words = [0] * 23
            words[0] = header
            listed = 3 if self.layout == OLD else 16
            words[listed] = header + pairs
            words[listed + 1] = words[listed + 2] = len(self.functions) + 1
            if self.layout != OLD:
                words[20], words[21] = text, text + self.stride * len(self.functions)
                words[22] = text
            self.image.put("data", MODULE_AT, struct.pack("<23Q" if self.is64 else "<23I", *words))
        if self.build:
            self.image.put("data", BUILD_AT, build_information(self.build))

    def start(self, name: str) -> int:
        """The offset of the function called ``name`` from the image base."""
        return TEXT_RVA + self.stride * [n for n, _ in self.functions].index(name)

    def bytes(self) -> bytes:
        return self.image.build()


def build_information(modules: str) -> bytes:
    """The record the go command writes, its texts inline."""

    def counted(text: bytes) -> bytes:
        length, out = len(text), bytearray()
        while length >= 0x80:
            out.append(length & 0x7F | 0x80)
            length >>= 7
        return bytes([*out, length]) + text

    frame = b"\x01" * 16
    header = b"\xff Go buildinf:" + bytes([8, 2]) + bytes(16)
    return header + counted(b"go1.99") + counted(frame + modules.encode() + frame)


__all__ = [
    "BUILD_AT",
    "DATA_RVA",
    "LAYOUTS",
    "MIDDLE",
    "MODULE_AT",
    "NEW",
    "OLD",
    "RETURN",
    "STRIDE",
    "TABLE_AT",
    "Program",
    "build_information",
    "table_bytes",
]
