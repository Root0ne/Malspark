"""An OLE2 header cannot make the document reader ask for, or read, more than the file accounts for.

A compound file's header states its sector size as a power of two and how long
its allocation table is, and the reader asks for whole sectors. A header of a
few bytes can state a sector of 4 GiB, or a table whose sectors are all the
same one. ``document_info`` never asks for more than the file still holds and
stops a table the file cannot need. The directory names the streams in a tree of
the file's own making: it is walked without recursion, and the paths listed are
bounded, as each repeats the storages above it. Every file here is written by
the test.
"""

from __future__ import annotations

import random
import struct
from pathlib import Path
from typing import Any

import pytest

from malspark.tools import binary
from tests.linear_cost import assert_scales, peak_bytes

olefile = pytest.importorskip("olefile")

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


def _entry(
    name: str,
    kind: int,
    child: int = FREE,
    *,
    left: int = FREE,
    right: int = FREE,
    first: int = END,
    size: int = 0,
) -> bytes:
    """A directory entry: its links to other entries, its first sector and its size."""
    raw = name.encode("utf-16-le")
    held = len(raw) + 2 if raw else 0
    links = struct.pack("<III", left, right, child)
    return (
        raw.ljust(64, b"\0")
        + struct.pack("<HBB", held, kind, 1)
        + links
        + bytes(36)
        + struct.pack("<III", first, size, 0)
    )


def _document(name: str = "Macros") -> bytes:
    """A whole compound file holding one storage, ``name``."""
    table = struct.pack("<128I", 0xFFFFFFFD, END, *[FREE] * 126)
    directory = _entry("Root Entry", 5, 1) + _entry(name, 1) + bytes(256)
    return _header(9) + table + directory


def _compound(entries: list[bytes]) -> bytes:
    """A whole compound file of 512-byte sectors holding ``entries`` as its directory."""
    directory = b"".join(entries)
    directory += bytes(-len(directory) % 512)
    held = len(directory) // 512
    tables = 1
    while tables * 128 < tables + held:
        tables += 1
    assert tables <= 109
    table = [0xFFFFFFFD] * tables + [*range(tables + 1, tables + held), END]
    table += [FREE] * (tables * 128 - len(table))
    head = bytearray(_header(9, tables=tables))
    struct.pack_into("<I", head, 48, tables)
    struct.pack_into("<109I", head, 76, *range(tables), *[FREE] * (109 - tables))
    return bytes(head) + struct.pack(f"<{len(table)}I", *table) + directory


def _balanced(first: int, count: int) -> dict[int, tuple[int, int]]:
    """The left and right of ``count`` entries from ``first`` on, as a balanced tree by number."""
    links: dict[int, tuple[int, int]] = {}
    spans = [(first, first + count)]
    while spans:
        low, high = spans.pop()
        middle = (low + high) // 2
        links[middle] = (
            (low + middle) // 2 if low < middle else FREE,
            (middle + 1 + high) // 2 if middle + 1 < high else FREE,
        )
        spans += [(a, b) for a, b in ((low, middle), (middle + 1, high)) if a < b]
    return links


def _nested(depth: int, streams: int, name: str, last: str = "last") -> bytes:
    """``depth`` storages, each in the one before, and ``streams`` streams in the innermost."""
    entries = [_entry("Root Entry", 5, 1)]
    entries += [_entry(name, 1, index + 1) for index in range(1, depth)]
    first = depth + 1
    entries.append(_entry(name, 1, first + streams // 2))
    links = _balanced(first, streams)
    for sid in range(first, first + streams):
        left, right = links[sid]
        own = last if sid == first + streams - 1 else f"s{sid}"
        entries.append(_entry(own, 2, left=left, right=right))
    return _compound(entries)


def _info(tmp_path: Path, blob: bytes) -> dict[str, Any]:
    sample = tmp_path / "sample.bin"
    sample.write_bytes(blob)
    return binary.document_info(str(sample))


def test_a_whole_document_reads(tmp_path: Path) -> None:
    assert _info(tmp_path, _document())["format"] == "ole2"


@pytest.mark.parametrize("seed", range(30))
def test_the_streams_are_those_the_library_lists(tmp_path: Path, seed: int) -> None:
    rng = random.Random(seed)
    count = rng.randrange(1, 40)
    # Links anywhere: entries met twice, under a stream, past the end or not
    # at all, and kinds of entry that are neither storage nor stream.
    link = [FREE] * 3 + [*range(count + 2)]
    entries = [_entry("Root Entry", 5, rng.randrange(count + 1))]
    for index in range(count):
        name = rng.choice(["Data", "VBA", "a/b", "", f"n{index}", "Macros", "\u0416"])
        kind = rng.choice([1, 1, 1, 2, 2, 0, 5])
        child, left, right = (rng.choice(link) for _ in range(3))
        first, size = rng.randrange(4), rng.choice([0, 0, 100, 5000])
        entries.append(_entry(name, kind, child, left=left, right=right, first=first, size=size))
    answer = _info(tmp_path, _compound(entries))
    with olefile.OleFileIO(str(tmp_path / "sample.bin")) as ole:
        listed = ["/".join(parts) for parts in ole.listdir()]
    assert answer["streams"] == sorted(listed)
    named = any(m in path.lower() for path in listed for m in binary._OLE_MACRO_STREAMS)
    assert answer["macros_present"] is named
    assert "streams_not_listed" not in answer


def test_paths_that_repeat_long_storages_are_listed_up_to_a_total(tmp_path: Path) -> None:
    depth, streams = 200, 8_000
    blob = _nested(depth, streams, "\u0416" * 31, last="Macros")
    answer = _info(tmp_path, blob)
    listed = len(answer["streams"])
    assert 0 < listed < streams
    assert sum(map(len, answer["streams"])) <= binary.OLE_PATH_CHARACTERS
    assert answer["streams_not_listed"] == binary.OLE_STREAMS_NOT_LISTED.format(
        left=streams - listed, total=streams, cap=binary.OLE_PATH_CHARACTERS
    )
    assert not any(path.endswith("/Macros") for path in answer["streams"])
    assert answer["macros_present"] is True
    # All the paths together are over 100 MB.
    sample = str(tmp_path / "sample.bin")
    assert peak_bytes(lambda: binary.document_info(sample)) < 40 << 20


def test_storages_nested_past_the_recursion_limit_are_walked(tmp_path: Path) -> None:
    depth = 5_000
    answer = _info(tmp_path, _nested(depth, 1, "s"))
    assert answer == {
        "format": "ole2",
        "streams": ["/".join(["s"] * depth + ["last"])],
        "macros_present": False,
    }


def test_streams_with_sectors_of_their_own_cost_their_number(tmp_path: Path) -> None:
    def written(count: int) -> str:
        links = _balanced(1, count)
        entries = [_entry("Root Entry", 5, (1 + count + 1) // 2)]
        for sid in range(1, count + 1):
            left, right = links[sid]
            entries.append(_entry(f"s{sid}", 2, left=left, right=right, first=sid, size=5000))
        sample = tmp_path / f"{count}.bin"
        sample.write_bytes(_compound(entries))
        return str(sample)

    assert len(binary.document_info(written(4_000))["streams"]) == 4_000

    def read(path: str) -> None:
        # One reading of the smaller file is too quick to time on a fast machine.
        for _ in range(4):
            binary.document_info(path)

    assert_scales(written, 4_000, read)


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
