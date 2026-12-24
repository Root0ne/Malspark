"""The 7z child: one 7z archive's header read under a memory cap, its listing printed as JSON.

``binary.archive_list`` starts this file as a process of its own::

    python -I sevenzip_child.py <archive> <limit> <header bytes> <memory bytes> <seconds> \
        <parent pid>

A 7z archive's member list is a header of its own at the end of the file, most
often compressed, and what it declares is the sample's to choose: how many bytes
it inflates to, how large a dictionary its decoder takes, how many members and
streams it lists. py7zr allocates what each of these says. So the size the
header declares is compared with ``<header bytes>`` before py7zr decodes it,
the numbers of members and of packed streams with the bytes that would have to
describe them, and everything py7zr does runs in this process, whose address space and CPU time
are capped by itself before it opens the file.

Run by its path and importing no package of ``malspark``, as ``capa_child`` is:
only the standard library, py7zr and, by its path too, ``capa_child`` for the one
function that has a child end with its parent. The answer is one JSON object on standard output:
``members`` and ``total``; or ``error``, the reader's own words; or ``refused``,
why the archive was not read; or ``missing``, when py7zr is not installed. Each
says under ``capped`` whether the memory cap was set.
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
import struct
import sys
import threading
from pathlib import Path
from typing import Any

# The signature header: magic (6), version (2), its CRC (4), then the next
# header's offset from here, its size and its CRC.
_SIGNATURE_HEADER = 32
# The property that opens a header stored compressed.
_ENCODED_HEADER = b"\x17"
# The exit status of a child stopped by its own timer, where no CPU cap can be set.
TIME_OVER_EXIT = 4

HEADER_OVER_CAP = (
    "the archive's header says it inflates to {declared} bytes, over the {cap} bytes this reader "
    "decodes, so no member is listed"
)
MEMBERS_OVER_HEADER = (
    "the archive's header says it lists {declared} members and holds {held} bytes, too few to name "
    "them, so no member is listed"
)
STREAMS_OVER_HEADER = (
    "the archive's header says its folders hold {declared} streams and holds {held} bytes, too few "
    "to state their sizes, so no member is listed"
)
MEMORY_OVER_CAP = (
    "reading the archive's header took more than the {cap} bytes of memory this reader is given, "
    "so no member is listed"
)


class HeaderRefused(Exception):
    """A header that declares more members or streams than its own bytes can describe."""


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


def bound_the_declared_counts() -> None:
    """Have py7zr's tables refuse a count of members or streams over the bytes they are read from.

    The library allocates one entry per declared member before it reads the
    first name, and one per declared stream even where no size follows. A name
    takes two bytes at the least and a stream's size one, all but the last of
    each folder's, whose folder takes more: so a header of no more of either
    than bytes leaves every archive whose members have names as it was.
    """
    from py7zr.archiveinfo import FilesInfo, SubstreamsInfo, read_uint64
    from py7zr.properties import PROPERTY

    members = FilesInfo.retrieve
    streams = SubstreamsInfo.retrieve

    def held_after(file: Any, at: int) -> int:
        held = int(file.seek(0, io.SEEK_END))
        file.seek(at)
        return held

    def bounded_members(file: Any) -> Any:
        at = file.tell()
        declared = read_uint64(file)
        held = held_after(file, at)
        if declared > held:
            raise HeaderRefused(MEMBERS_OVER_HEADER.format(declared=declared, held=held))
        return members(file)

    def bounded_streams(file: Any, numfolders: int, folders: Any) -> Any:
        at = file.tell()
        declared = 0
        if file.read(1) == PROPERTY.NUM_UNPACK_STREAM:
            declared = sum(read_uint64(file) for _ in range(numfolders))
        held = held_after(file, at)
        if declared > held:
            raise HeaderRefused(STREAMS_OVER_HEADER.format(declared=declared, held=held))
        return streams(file, numfolders, folders)

    FilesInfo.retrieve = staticmethod(bounded_members)  # type: ignore[method-assign]
    SubstreamsInfo.retrieve = staticmethod(bounded_streams)  # type: ignore[method-assign]


def listing(path: str, limit: int, header_cap: int) -> dict[str, Any]:
    """The archive's members, or why there are none to give."""
    try:
        import py7zr  # type: ignore[import-not-found]
    except ImportError:
        return {"missing": True}
    try:
        bound_the_declared_counts()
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


def end_with_parent(parent_pid: int) -> None:
    """Have this process end when its parent does, as the capa child has itself end.

    Not on Windows, where a parent's end cannot be seen from here; the time
    limit ``cap_this_process`` sets ends the child there.
    """
    entry = Path(__file__).resolve().parents[1] / "providers" / "static" / "capa_child.py"
    spec = importlib.util.spec_from_file_location("capa_child", entry)
    if spec is None or spec.loader is None:
        raise ImportError(f"no module at {entry}")
    capa_child = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(capa_child)
    capa_child.die_with_parent(parent_pid)


def cap_this_process(memory_bytes: int, seconds: int) -> bool:
    """Cap this process's address space and CPU time; whether the memory cap was set.

    The CPU cap is a second past the parent's own wait: it ends a child whose
    parent is no longer there to stop it. macOS takes the memory cap and does
    not hold a process to it, so there it is not set and not said to be.
    Windows has neither cap; a timer ends the process after the same time.
    """
    try:
        import resource
    except ImportError:  # Windows
        timer = threading.Timer(seconds + 1, os._exit, (TIME_OVER_EXIT,))
        timer.daemon = True
        timer.start()
        return False
    try:
        resource.setrlimit(resource.RLIMIT_CPU, (seconds + 1, seconds + 2))
    except (OSError, ValueError):
        pass
    if sys.platform == "darwin":
        return False
    try:
        resource.setrlimit(resource.RLIMIT_AS, (memory_bytes, memory_bytes))
    except (OSError, ValueError):
        return False
    return True


def main(argv: list[str]) -> int:
    path, limit, header_cap, memory_bytes, seconds = argv[0], *map(int, argv[1:5])
    end_with_parent(int(argv[5]))
    capped = cap_this_process(memory_bytes, seconds)
    try:
        answer = listing(path, limit, header_cap)
    except MemoryError:
        answer = {"refused": MEMORY_OVER_CAP.format(cap=memory_bytes)}
    json.dump({**answer, "capped": capped}, sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
