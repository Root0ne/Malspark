"""An ELF's dynamic table is read through its program headers where no section header leads to it.

The loader reads the program headers alone, so a file with its section headers
removed runs as before, and its interpreter, libraries and imports are still
stated in it. What cannot be read there is said, never answered as none.
"""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from malspark.extractors import elf_dynamic
from malspark.extractors.elf_dynamic import read_dynamic_table
from malspark.tools import binary
from tests.linear_cost import assert_under
from tests.unit._elf_image import IMPORTS, INTERP, LIBRARY, dynamic_elf

FUNCTIONS = sorted(name for names in IMPORTS.values() for name in names)
_DT_HASH, _DT_SYMTAB, _DT_VERSYM = 4, 6, 0x6FFFFFF0


def _dynamic_entries(blob: bytes) -> dict[int, int]:
    """Where each tag of the image's dynamic table stands."""
    (at,) = struct.unpack_from("<Q", blob, 64 + 2 * 56 + 8)
    found: dict[int, int] = {}
    while (tag := struct.unpack_from("<Q", blob, at)[0]) != 0:
        found[tag] = at
        at += 16
    return found


def _stripped(*, hashed: bool = True, symbols: int = len(FUNCTIONS) + 1) -> bytes:
    """The image without its section headers; ``hashed``: a hash table states ``symbols``.

    The hash table takes the place of the version table, which nothing leads
    to once the sections are gone.
    """
    blob = bytearray(dynamic_elf())
    struct.pack_into("<Q", blob, 0x28, 0)
    struct.pack_into("<HHH", blob, 0x3A, 0, 0, 0)
    if hashed:
        entry = _dynamic_entries(blob)[_DT_VERSYM]
        (address,) = struct.unpack_from("<Q", blob, entry + 8)
        struct.pack_into("<Q", blob, entry, _DT_HASH)
        struct.pack_into("<II", blob, address, 1, symbols)
    return bytes(blob)


def _info(tmp_path: Path, blob: bytes) -> dict[str, object]:
    target = tmp_path / "a.so"
    target.write_bytes(blob)
    return binary.elf_info(str(target))


def test_the_imports_are_read_without_a_section_header(tmp_path: Path) -> None:
    answer = _info(tmp_path, _stripped())
    assert answer["interp"] == INTERP
    assert answer["needed"] == [LIBRARY]
    assert answer["dynamic_read_from"] == binary.ELF_READ_FROM_SEGMENT
    assert "imports_unread" not in answer
    rows = answer["imports"]
    assert isinstance(rows, list)
    assert sorted(r["function"] for r in rows if r["function"]) == FUNCTIONS
    assert [r["dll"] for r in rows if not r["function"]] == [LIBRARY]


def test_symbols_that_cannot_be_counted_are_said(tmp_path: Path) -> None:
    answer = _info(tmp_path, _stripped(hashed=False))
    assert answer["needed"] == [LIBRARY]
    assert answer["imports_unread"] == elf_dynamic.NO_SYMBOL_COUNT


def test_a_table_stated_past_the_file_says_how_much_of_it_was_read() -> None:
    table = read_dynamic_table(_stripped(symbols=1_000_000))
    assert set(FUNCTIONS) <= set(table.imports)
    assert table.unread.startswith("the symbol table states 1000000 entries")


def test_a_symbol_table_outside_the_file_is_said() -> None:
    blob = bytearray(_stripped())
    struct.pack_into("<Q", blob, _dynamic_entries(blob)[_DT_SYMTAB] + 8, 0x7FFFFFFF)
    table = read_dynamic_table(bytes(blob))
    assert table.needed == [LIBRARY] and table.imports == []
    assert table.unread == elf_dynamic.NO_SYMBOL_TABLE


def test_a_static_program_has_nothing_unread(tmp_path: Path) -> None:
    """The program header of the dynamic table marked as none."""
    blob = bytearray(_stripped())
    struct.pack_into("<I", blob, 64 + 2 * 56, 0)
    answer = _info(tmp_path, bytes(blob))
    assert answer["imports"] == [] and answer["needed"] == []
    assert "imports_unread" not in answer and "dynamic_read_from" not in answer


def test_a_file_with_its_section_headers_answers_as_before(tmp_path: Path) -> None:
    pytest.importorskip("elftools")
    answer = _info(tmp_path, dynamic_elf())
    assert "dynamic_read_from" not in answer and "imports_unread" not in answer
    rows = answer["imports"]
    assert isinstance(rows, list)
    assert {(r["dll"], r["function"]) for r in rows} == {(LIBRARY, f) for f in FUNCTIONS}


@pytest.mark.parametrize("cut", range(0, 600, 7))
def test_a_file_cut_anywhere_never_raises(cut: int) -> None:
    read_dynamic_table(_stripped()[:cut])


def test_a_few_symbols_that_share_a_name_are_all_read() -> None:
    blob = bytearray(_stripped())
    (symbols,) = struct.unpack_from("<Q", blob, _dynamic_entries(blob)[_DT_SYMTAB] + 8)
    (shared,) = struct.unpack_from("<I", blob, symbols + 24)
    for index in range(1, len(FUNCTIONS) + 1):
        struct.pack_into("<I", blob, symbols + 24 * index, shared)
    table = read_dynamic_table(bytes(blob))
    assert table.unread == "" and len(table.imports) == len(FUNCTIONS)
    assert len(set(table.imports)) == 1


@pytest.mark.parametrize(("length", "whole"), [(4_096, True), (4_097, False), (500_000, False)])
def test_the_interpreter_is_given_to_the_length_the_system_takes(length: int, whole: bool) -> None:
    header = b"\x7fELF\x02\x01\x01" + bytes(9)
    header += struct.pack("<HHIQQQIHHHHHH", 3, 0x3E, 1, 0, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    segment = struct.pack("<IIQQQQQQ", 3, 4, 120, 120, 120, length, length, 1)
    table = read_dynamic_table(header + segment + b"/" + b"a" * (length - 1))
    assert table.interp is not None and len(table.interp) == min(length, 4_096)
    assert table.interp_cut == ("" if whole else f"the first 4096 of {length} characters")


@pytest.mark.parametrize("shared", [False, True])
def test_names_that_overlap_cost_no_more_than_the_file(shared: bool) -> None:
    """Each symbol's name begins one byte into the one before it, or all are one long name."""

    def hostile(size: int) -> bytes:
        count = size // 25
        names = count + 1
        head = 64 + 2 * 56 + 6 * 16
        hash_at, names_at = head, head + 8
        symbols_at = names_at + names
        total = symbols_at + 24 * count
        table = struct.pack(
            "<QQQQQQQQQQQQ",
            *(5, names_at, 6, symbols_at, 10, names, 4, hash_at, 11, 24, 0, 0),
        )
        header = b"\x7fELF\x02\x01\x01" + bytes(9)
        header += struct.pack("<HHIQQQIHHHHHH", 3, 0x3E, 1, 0, 64, 0, 0, 64, 56, 2, 0, 0, 0)
        load = struct.pack("<IIQQQQQQ", 1, 4, 0, 0, 0, total, total, 1)
        dynamic = struct.pack("<IIQQQQQQ", 2, 4, 176, 176, 176, len(table), len(table), 8)
        body = b"".join(
            struct.pack("<IBBHQQ", 0 if shared else index, 0x12, 0, 0, 0, 0)
            for index in range(count)
        )
        return header + load + dynamic + table + struct.pack("<II", 1, count) + b"A" * names + body

    table = read_dynamic_table(hostile(4_000))
    assert table.unread == elf_dynamic.NAMES_PAST_FILE
    assert sum(map(len, table.exports)) <= len(hostile(4_000))
    large = hostile(400_000)
    assert_under(lambda: read_dynamic_table(large), 0.2)
