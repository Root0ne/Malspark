"""An OLE2 header cannot make the document reader ask for, or read, more than the file accounts for.

A compound file's header states its sector size as a power of two and how long
its allocation table is, and the reader asks for whole sectors. A header of a
few bytes can state a sector of 4 GiB, or a table whose sectors are all the
same one. ``document_info`` never asks for more than the file still holds and
stops a table the file cannot need. Every file here is written by the test.
"""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Any

import pytest

from malspark.tools import binary
from tests.linear_cost import peak_bytes

pytest.importorskip("olefile")

FREE, END = 0xFFFFFFFF, 0xFFFFFFFE


def _header(
    shift: int, *, tables: int = 1, chained: int = 0, first_chained: int = END, named: int = 1
) -> bytes:
    """A compound file header: the sector size's exponent and the allocation table's length.

    ``named`` of the header's own 109 places name sector 0, the rest none.
    """
    head = bytearray(512)
    head[:8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    struct.pack_into("<HHHHH", head, 24, 0x3E, 3, 0xFFFE, shift, 6)
    struct.pack_into("<IIIIIIII", head, 44, tables, 1, 0, 0x1000, END, 0, first_chained, chained)
    struct.pack_into("<109I", head, 76, *[0] * named, *[FREE] * (109 - named))
    return bytes(head)


def _entry(name: str, kind: int, child: int = FREE) -> bytes:
    raw = name.encode("utf-16-le")
    size = len(raw) + 2 if raw else 0
    links = struct.pack("<III", FREE, FREE, child)
    return (
        raw.ljust(64, b"\0")
        + struct.pack("<HBB", size, kind, 1)
        + links
        + bytes(40)
        + (struct.pack("<III", END, 0, 0))
    )


def _document(name: str = "Macros") -> bytes:
    """A whole compound file holding one storage, ``name``."""
    table = struct.pack("<128I", 0xFFFFFFFD, END, *[FREE] * 126)
    directory = _entry("Root Entry", 5, 1) + _entry(name, 1) + bytes(256)
    return _header(9) + table + directory


def _info(tmp_path: Path, blob: bytes) -> dict[str, Any]:
    sample = tmp_path / "sample.bin"
    sample.write_bytes(blob)
    return binary.document_info(str(sample))


def test_a_whole_document_reads(tmp_path: Path) -> None:
    assert _info(tmp_path, _document())["format"] == "ole2"


@pytest.mark.parametrize("shift", [24, 32])
def test_a_sector_larger_than_the_file_takes_what_the_file_holds(
    tmp_path: Path, shift: int
) -> None:
    blob = _header(shift) + bytes(1500)
    # The first call loads the library, which the measure is not of.
    answer = _info(tmp_path, blob)
    assert answer["error"] == "OLE2 read failed: OleFileError: incomplete OLE sector"
    sample = str(tmp_path / "sample.bin")
    assert peak_bytes(lambda: binary.document_info(sample)) < 1 << 20


def test_a_sector_smaller_than_the_header_is_refused(tmp_path: Path) -> None:
    answer = _info(tmp_path, _header(3) + bytes(1500))
    said = binary.OLE_SECTOR_SIZE.format(size=8, header=512)
    assert answer == {"error": f"OLE2 read refused: {said}", "tool": "document_info"}


def test_a_table_longer_than_the_file_needs_is_refused(tmp_path: Path) -> None:
    stated = 109 + 127 * 1000
    blob = _header(9, tables=stated, chained=1000, first_chained=0) + bytes(2048)
    answer = _info(tmp_path, blob)
    said = binary.OLE_TABLE_OVER_FILE.format(stated=stated, needed=1)
    assert answer == {"error": f"OLE2 read refused: {said}", "tool": "document_info"}


def test_a_table_that_names_one_sector_over_and_over_is_stopped(tmp_path: Path) -> None:
    # The header names one sector of 64 KiB 109 times as the table.
    size = 1 << 16
    blob = _header(16, tables=109, named=109).ljust(2 * size, b"\0")
    answer = _info(tmp_path, blob)
    bound = 2 * len(blob) + 1024 * 1024
    said = binary.OLE_READ_OVER_FILE.format(bound=bound, size=len(blob))
    assert answer == {"error": f"OLE2 read refused: {said}", "tool": "document_info"}
