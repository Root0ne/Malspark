"""UPX's import records are read from the unpacked data as it was before anything is written.

The import table is written into the same bytes the records lie in, at places
the file names, so a record's own name can be written over the records after
it. The second walk reads the records the first walk counted, whatever the
file has them written over, and refuses names that cannot fit the image. The
data here is laid out by the test; nothing is compressed and nothing is run.
"""

from __future__ import annotations

import struct
from types import SimpleNamespace
from typing import Any

import pytest

from malspark.tools import upx

# Where the first record's import slots lie, and the later records' own. The
# second address has no zero in its first byte: read as a record's tag, it
# takes the bytes after it.
_FIRST_SLOTS = 0x400
_LATER_SLOTS = 0x10002
# A library name's place in the packed file; its first byte is zero.
_LIBRARY = 0x100


def _image(later: int, name: int, *, library: bytes = b"a") -> Any:
    """One record whose import names are written over the ends of ``later`` short ones.

    The names go where the first record's slots say: one character over the
    zero that ends each later record, and ``name`` bytes of ``0xff``, each three
    an ordinal, over the last one's. Read after that, every later record runs on
    through the rest and then through the long name.
    """
    first = struct.pack("<II", _LIBRARY, _FIRST_SLOTS)
    first += b"\x01\x02\0" * (later - 1) + b"\x01" + b"\xff" * name + b"\0\0"
    # Two ordinals and the end; one byte further on, a tag that takes them both.
    short = struct.pack("<II", _LIBRARY, _LATER_SLOTS) + b"\xff\x02\0\xff\0\0" + b"\0"
    idata = _LATER_SLOTS + 4 * (name + 8 * later)
    buf = bytearray(idata) + first + short * later + bytes(name + 64)
    for index in range(later + 1):
        struct.pack_into("<I", buf, 0x20 + 20 * index + 12, 0x10)
    ends = idata + len(first) - 1
    for index in range(later):
        # A name is written two bytes past what its slot holds.
        struct.pack_into("<I", buf, _FIRST_SLOTS + 4 * index, ends + len(short) * (index + 1) - 2)
    data = bytes(_LIBRARY) + library + b"\0"
    packed = SimpleNamespace(
        data=data,
        directory=lambda _which: (1, 1),
        mapped=lambda _rva: (0, len(data)),
        read=lambda _rva, size, _what: bytes(size - 1) + b"\x80",
    )
    original = SimpleNamespace(directory=lambda _which: (0x20, 0x1000), is64=False)
    records = upx._Records(bytearray(struct.pack("<II", idata, 0)), 0)
    return upx._Image(buf=buf, original=original, rvamin=0, packed=packed, records=records)


@pytest.mark.parametrize("later", [5, 20])
def test_a_name_written_over_the_later_records_does_not_change_them(later: int) -> None:
    said = upx._rebuild_imports(_image(later, 9000))
    assert said == (f"from UPX's import records: {later + 1} libraries, {3 * later} functions")


def test_library_names_longer_than_the_image_are_refused() -> None:
    with pytest.raises(upx.Damaged, match="bytes of library names"):
        upx._rebuild_imports(_image(20, 9, library=b"a" * 4000))
