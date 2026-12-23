"""The 7z child: one 7z archive's header read under a memory cap, its listing printed as JSON.

``binary.archive_list`` starts this file as a process of its own::

    python -I sevenzip_child.py <archive> <limit> <header bytes> <memory bytes> <seconds>

A 7z archive's member list is a header of its own at the end of the file, most
often compressed, and what it declares is the sample's to choose: how many bytes
it inflates to, how large a dictionary its decoder takes, how many members and
streams it lists. py7zr allocates what each of these says. So the size the
header declares is compared with ``<header bytes>`` before py7zr decodes it,
the number of members with the bytes that would have to name them, and
everything py7zr does runs in this process, whose address space and CPU time
are capped by itself before it opens the file.

Run by its path and importing nothing of ``malspark``, as ``capa_child`` is: only
the standard library and py7zr. The answer is one JSON object on standard output:
``members`` and ``total``; or ``error``, the reader's own words; or ``refused``,
why the archive was not read; or ``missing``, when py7zr is not installed. Each
says under ``capped`` whether the memory cap was set.
"""

from __future__ import annotations

import io
import json
import struct
import sys
from pathlib import Path
from typing import Any

# The signature header: magic (6), version (2), its CRC (4), then the next
# header's offset from here, its size and its CRC.
_SIGNATURE_HEADER = 32
# The property that opens a header stored compressed.
_ENCODED_HEADER = b"\x17"

HEADER_OVER_CAP = (
    "the archive's header says it inflates to {declared} bytes, over the {cap} bytes this reader "
    "decodes, so no member is listed"
)
MEMBERS_OVER_HEADER = (
    "the archive's header says it lists {declared} members and holds {held} bytes, too few to name "
    "them, so no member is listed"
)
MEMORY_OVER_CAP = (
    "reading the archive's header took more than the {cap} bytes of memory this reader is given, "
    "so no member is listed"
)


class HeaderRefused(Exception):
    """A header that declares more members than its own bytes can name."""


class HeldReader(io.BufferedReader):
    """A file read with no request larger than what the file still holds.

    A buffered read allocates the size it is asked for before it reads a byte,
    and a format reader asks for the size a header states. The bytes returned
    are the same.
    """

    def __init__(self, path: str | Path) -> None:
        super().__init__(io.FileIO(path, "rb"))
        self.size = self.seek(0, io.SEEK_END)
        self.seek(0)

    def read(self, size: int | None = -1, /) -> bytes:
        if size is not None and size >= 0:
            size = min(size, max(0, self.size - self.tell()))
        return super().read(size)


def declared_header_bytes(archive: HeldReader) -> int | None:
    """How many bytes a compressed header says it inflates to; ``None`` when it states none.

    Read with py7zr's own reader of that statement, so the size compared is the
    size py7zr would decode. A statement that does not read is ``None``: py7zr
    then meets the same bytes and says what is wrong with them.
    """
    from py7zr.archiveinfo import HeaderStreamsInfo

    try:
        archive.seek(_SIGNATURE_HEADER - 20)
        offset, size = struct.unpack("<QQ", archive.read(16))
        archive.seek(_SIGNATURE_HEADER + offset)
        header = io.BytesIO(archive.read(size))
        if header.read(1) != _ENCODED_HEADER:
            return None
        folders = HeaderStreamsInfo.retrieve(header).unpackinfo.folders
        return sum(int(folder.unpacksizes[-1]) for folder in folders)
    except MemoryError:
        raise
    except Exception:  # noqa: BLE001 - said by py7zr when it reads the same bytes
        return None


def bound_the_member_count() -> None:
    """Have py7zr's member table refuse a count over the bytes it is read from.

    The library allocates one entry per declared member before it reads the
    first name. A name takes two bytes at the least, so a table of no more
    members than bytes leaves every archive whose members have names as it was.
    """
    from py7zr.archiveinfo import FilesInfo, read_uint64

    retrieve = FilesInfo.retrieve

    def bounded(file: Any) -> Any:
        at = file.tell()
        declared = read_uint64(file)
        held = file.seek(0, io.SEEK_END)
        file.seek(at)
        if declared > held:
            raise HeaderRefused(MEMBERS_OVER_HEADER.format(declared=declared, held=held))
        return retrieve(file)

    FilesInfo.retrieve = staticmethod(bounded)


def listing(path: str, limit: int, header_cap: int) -> dict[str, Any]:
    """The archive's members, or why there are none to give."""
    try:
        import py7zr  # type: ignore[import-not-found]
    except ImportError:
        return {"missing": True}
    try:
        bound_the_member_count()
        with HeldReader(path) as archive:
            declared = declared_header_bytes(archive)
            if declared is not None and declared > header_cap:
                return {"refused": HEADER_OVER_CAP.format(declared=declared, cap=header_cap)}
            archive.seek(0)
            with py7zr.SevenZipFile(archive, mode="r") as opened:
                infos = opened.list()
    except MemoryError:
        raise
    except HeaderRefused as exc:
        return {"refused": str(exc)}
    except Exception as exc:  # noqa: BLE001 — an encrypted header is an answer
        return {"error": f"{type(exc).__name__}: {exc}"}
    return {
        "members": [
            {
                "name": info.filename,
                "size": int(info.uncompressed or 0),
                "compressed": int(info.compressed or 0),
                "crc": f"{info.crc32:08x}" if info.crc32 else "",
                "is_dir": bool(info.is_directory),
            }
            for info in infos[:limit]
        ],
        "total": len(infos),
    }


def cap_this_process(memory_bytes: int, seconds: int) -> bool:
    """Cap this process's address space and CPU time; whether the memory cap was set.

    The CPU cap is a second past the parent's own wait: it ends a child whose
    parent is no longer there to stop it.
    """
    try:
        import resource
    except ImportError:  # Windows
        return False
    try:
        resource.setrlimit(resource.RLIMIT_CPU, (seconds + 1, seconds + 2))
    except (OSError, ValueError):
        pass
    try:
        resource.setrlimit(resource.RLIMIT_AS, (memory_bytes, memory_bytes))
    except (OSError, ValueError):
        return False
    return True


def main(argv: list[str]) -> int:
    path, limit, header_cap, memory_bytes, seconds = argv[0], *map(int, argv[1:5])
    capped = cap_this_process(memory_bytes, seconds)
    try:
        answer = listing(path, limit, header_cap)
    except MemoryError:
        answer = {"refused": MEMORY_OVER_CAP.format(cap=memory_bytes)}
    json.dump({**answer, "capped": capped}, sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
