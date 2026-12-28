"""A compressed file is listed as one member, and a piece that only begins as an archive is said.

The first bytes of a format can stand anywhere in a program: a piece cut out
there begins as an archive and holds none. Every reader that takes a file by
those bytes answers so, with what to do about it, and never lists the piece
nor sends its reader back to the tool that read the same bytes.
"""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import zipfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from malspark.tools import binary
from malspark.tools.errors import BROKEN_FORMAT, REMEDIATIONS, normalise_error

# What follows the magic in a piece cut out of code: no format's structure.
CODE = bytes((n * 37 + 11) % 251 for n in range(4096))


def _file(tmp_path: Path, name: str, blob: bytes) -> str:
    target = tmp_path / name
    target.write_bytes(blob)
    return str(target)


@pytest.mark.parametrize(
    ("suffix", "compress", "said"),
    [("bz2", bz2.compress, "bzip2"), ("xz", lzma.compress, "xz"), ("gz", gzip.compress, "gzip")],
)
def test_a_plain_compressed_file_is_one_member(
    tmp_path: Path, suffix: str, compress: Callable[[bytes], bytes], said: str
) -> None:
    blob = compress(b"payload" * 100)

    answer = binary.archive_list(_file(tmp_path, f"notes.txt.{suffix}", blob))

    assert answer == {
        "format": said,
        "members": [{"name": "notes.txt", "compressed": len(blob)}],
        "total": 1,
        "truncated": False,
    }


@pytest.mark.parametrize("compress", [bz2.compress, lzma.compress, gzip.compress])
def test_a_stream_cut_short_is_still_one_member(
    tmp_path: Path, compress: Callable[[bytes], bytes]
) -> None:
    blob = compress(CODE * 8)

    answer = binary.archive_list(_file(tmp_path, "cut", blob[: len(blob) // 2]))

    assert answer["total"] == 1


@pytest.mark.parametrize(
    ("magic", "said"),
    [
        (b"PK\x03\x04", "zip"),
        (b"PK\x05\x06", "zip"),
        (b"\x1f\x8b", "gzip"),
        (b"\x1f\x8b\x08\x00", "gzip"),
        (b"BZh9", "bzip2"),
        (b"\xfd7zXZ\x00", "xz"),
        (b"7z\xbc\xaf\x27\x1c", "7z"),
    ],
)
def test_a_piece_with_an_archive_s_first_bytes_is_said_to_hold_none(
    tmp_path: Path, magic: bytes, said: str
) -> None:
    if said == "7z":
        pytest.importorskip("py7zr")

    answer = normalise_error(binary.archive_list(_file(tmp_path, "piece.bin", magic + CODE)))

    assert "members" not in answer
    assert answer["error"]["code"] == BROKEN_FORMAT
    assert answer["error"]["message"].startswith(f"{said} read failed: ")
    assert answer["error"]["remediation"] == REMEDIATIONS[BROKEN_FORMAT]
    assert "identify_file" not in answer["error"]["remediation"]


@pytest.mark.parametrize(
    ("reader", "blob"),
    [
        (binary.document_info, b"PK\x03\x04" + CODE),
        (binary.apk_info, b"PK\x03\x04" + CODE),
        (binary.pe_info, b"MZ" + CODE),
    ],
)
def test_every_reader_of_such_a_piece_says_the_same(
    tmp_path: Path, reader: Callable[[str], dict[str, Any]], blob: bytes
) -> None:
    if reader is binary.pe_info:
        pytest.importorskip("pefile")

    answer = normalise_error(reader(_file(tmp_path, "piece.bin", blob)))

    assert answer["error"]["code"] == BROKEN_FORMAT


@pytest.mark.parametrize(
    "said",
    [
        "7z read failed: PasswordRequired: Password is required for extracting given archive.",
        "zip read failed: OSError: [Errno 5] Input/output error",
        "zip read failed: PermissionError: [Errno 13] Permission denied",
        f"7z read failed: {binary.SEVENZIP_NO_ANSWER.format(ended=7)}",
        "log read failed: connection reset",
    ],
)
def test_a_failure_that_is_not_the_file_s_structure_is_not_called_broken(said: str) -> None:
    assert normalise_error({"error": said})["error"]["code"] != BROKEN_FORMAT


def _zip() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr("a.txt", "a")
    return out.getvalue()


def test_a_whole_zip_is_listed_as_before(tmp_path: Path) -> None:
    answer = binary.archive_list(_file(tmp_path, "a.zip", _zip()))

    assert (answer["format"], answer["total"]) == ("zip", 1)


@pytest.mark.parametrize(
    "blob",
    [
        _zip()[: _zip().index(b"PK\x01\x02")],
        _zip()[: _zip().index(b"PK\x05\x06")],
        _zip() + b"\x00" * 70_000,
        b"PK\x03\x04" + CODE,
    ],
    ids=["its members alone", "its end alone missing", "with other data behind it", "no zip"],
)
@pytest.mark.parametrize("reader", [binary.archive_list, binary.document_info, binary.apk_info])
def test_a_zip_that_does_not_end_with_its_directory_is_not_said_to_be_none(
    tmp_path: Path, reader: Callable[[str], dict[str, Any]], blob: bytes
) -> None:
    said = reader(_file(tmp_path, "piece.bin", blob))["error"]

    assert said == binary.NO_ZIP
    assert "no zip archive follows" not in said
    for what_it_may_be in ("cut short", "other data follows it", "there is none"):
        assert what_it_may_be in said
