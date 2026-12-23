"""A 7z archive's header cannot make the lister allocate what the archive does not hold.

The member list of a 7z file is a header at its end, usually compressed. How
many bytes it inflates to and how many members it lists are the sample's to
write, and a few bytes can say any number. ``archive_list`` compares the
declared size with a cap before the header is decoded, reads it in a child
whose memory and time are capped and which ends with its parent where the
system shows that it has gone, and says which
bound an archive met. Every
archive here is written by the test.
"""

from __future__ import annotations

import io
import json
import lzma
import os
import struct
import subprocess
import sys
import threading
import zlib
from pathlib import Path
from typing import Any

import pytest

from malspark.tools import binary, sevenzip_child

py7zr = pytest.importorskip("py7zr")


def _number(value: int) -> bytes:
    """A 7z number in its nine-byte form."""
    return b"\xff" + struct.pack("<Q", value)


def _archive(body: bytes, header: bytes) -> bytes:
    """A 7z file of ``body`` and the header after it, both checksums right."""
    start = struct.pack("<QQL", len(body), len(header), zlib.crc32(header))
    return (
        b"7z\xbc\xaf\x27\x1c\x00\x04" + struct.pack("<L", zlib.crc32(start)) + start + body + header
    )


def _compressed_header(
    header: bytes, declared: int | None = None, dictionary: int = 1 << 20
) -> bytes:
    """An archive whose header is ``header`` under LZMA, its size stated as ``declared``.

    ``dictionary`` is the size its decoder is told to take.
    """
    raw = lzma.compress(
        header,
        format=lzma.FORMAT_RAW,
        filters=[{"id": lzma.FILTER_LZMA1, "dict_size": 1 << 20, "lc": 3, "lp": 0, "pb": 2}],
    )
    pack = b"\x06" + _number(0) + _number(1) + b"\x09" + _number(len(raw)) + b"\x00"
    coder = b"\x01\x23\x03\x01\x01" + _number(5) + b"\x5d" + struct.pack("<L", dictionary)
    unpack = b"\x07\x0b" + _number(1) + b"\x00" + coder
    unpack += b"\x0c" + _number(len(header) if declared is None else declared) + b"\x00"
    return _archive(raw, b"\x17" + pack + unpack + b"\x00")


def _listed(tmp_path: Path, blob: bytes) -> dict[str, Any]:
    sample = tmp_path / "sample.bin"
    sample.write_bytes(blob)
    answer = binary.archive_list(str(sample))
    # Said on a host that holds no process to a memory cap, whatever the answer.
    assert answer.pop("memory_cap", binary.SEVENZIP_NO_MEMORY_CAP) == binary.SEVENZIP_NO_MEMORY_CAP
    return answer


def test_a_header_declared_over_the_cap_is_refused_before_it_is_decoded(tmp_path: Path) -> None:
    declared = binary.SEVENZIP_HEADER_CAP + 1
    answer = _listed(tmp_path, _compressed_header(bytes(1000), declared))
    said = sevenzip_child.HEADER_OVER_CAP.format(declared=declared, cap=binary.SEVENZIP_HEADER_CAP)
    assert answer == {"error": f"7z read refused: {said}", "tool": "archive_list"}


@pytest.mark.parametrize("compressed", [False, True])
def test_more_members_than_the_header_has_bytes_are_refused(
    tmp_path: Path, compressed: bool
) -> None:
    declared = 1 << 40
    header = b"\x01\x05" + _number(declared) + b"\x00\x00"
    answer = _listed(tmp_path, _compressed_header(header) if compressed else _archive(b"", header))
    said = sevenzip_child.MEMBERS_OVER_HEADER.format(declared=declared, held=len(header))
    assert answer == {"error": f"7z read refused: {said}", "tool": "archive_list"}


def _streams_header(streams: int) -> bytes:
    """A header of one stored folder that says it holds ``streams`` streams, and no size of any."""
    pack = b"\x06" + _number(0) + _number(1) + b"\x09" + _number(1) + b"\x00"
    unpack = b"\x07\x0b" + _number(1) + b"\x00\x01\x01\x00\x0c" + _number(1) + b"\x00"
    return b"\x01\x04" + pack + unpack + b"\x08\x0d" + _number(streams) + b"\x0a\x01\x00\x00\x00"


def test_more_streams_than_the_header_has_bytes_are_refused(tmp_path: Path) -> None:
    header = _streams_header(1 << 40)
    answer = _listed(tmp_path, _archive(b"x", header))
    said = sevenzip_child.STREAMS_OVER_HEADER.format(declared=1 << 40, held=len(header))
    assert answer == {"error": f"7z read refused: {said}", "tool": "archive_list"}


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the memory cap is Linux's")
def test_a_header_that_takes_more_memory_than_the_cap_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(binary, "SEVENZIP_MEMORY_BYTES", 512 * 1024 * 1024)
    # A decoder told to take a dictionary of 2 GiB.
    answer = _listed(tmp_path, _compressed_header(bytes(1000), dictionary=1 << 31))
    said = sevenzip_child.MEMORY_OVER_CAP.format(cap=512 * 1024 * 1024)
    assert answer == {"error": f"7z read refused: {said}", "tool": "archive_list"}


def test_a_header_that_never_reaches_its_declared_size_is_stopped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(binary, "SEVENZIP_SECONDS", 2)
    # Stored, not compressed: the reader waits for bytes that never come.
    pack = b"\x06" + _number(0) + _number(1) + b"\x09" + _number(1000) + b"\x00"
    unpack = b"\x07\x0b" + _number(1) + b"\x00\x01\x01\x00\x0c" + _number(2000) + b"\x00"
    answer = _listed(tmp_path, _archive(bytes(1000), b"\x17" + pack + unpack + b"\x00"))
    said = binary.SEVENZIP_OVER_TIME.format(seconds=2)
    assert answer == {"error": f"7z read refused: {said}", "tool": "archive_list"}


def test_a_child_that_dies_without_an_answer_is_said(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    broken = tmp_path / "broken.py"
    broken.write_text("raise SystemExit(7)\n", encoding="utf-8")
    monkeypatch.setattr(sevenzip_child, "__file__", str(broken))
    answer = _listed(tmp_path, _compressed_header(bytes(1000)))
    said = binary.SEVENZIP_NO_ANSWER.format(ended=7)
    assert answer == {"error": f"7z read failed: {said}", "tool": "archive_list"}


def test_a_child_that_cannot_be_started_is_said(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refused(*_args: Any, **_kwargs: Any) -> Any:
        raise BlockingIOError(11, "no process left")

    monkeypatch.setattr(binary.subprocess, "Popen", refused)
    answer = _listed(tmp_path, _compressed_header(bytes(1000)))
    said = binary.SEVENZIP_NOT_STARTED.format(error="BlockingIOError: [Errno 11] no process left")
    assert answer == {"error": f"7z read failed: {said}", "tool": "archive_list"}


@pytest.mark.parametrize("answered", [{"refused": "why"}, {"error": "why"}])
def test_an_answer_read_without_the_memory_cap_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, answered: dict[str, str]
) -> None:
    sample = tmp_path / "sample.bin"
    sample.write_bytes(_compressed_header(bytes(1000)))
    monkeypatch.setattr(binary, "_sevenzip_answer", lambda *_: {**answered, "capped": False})
    assert binary.archive_list(str(sample))["memory_cap"] == binary.SEVENZIP_NO_MEMORY_CAP
    monkeypatch.setattr(binary, "_sevenzip_answer", lambda *_: {**answered, "capped": True})
    assert "memory_cap" not in binary.archive_list(str(sample))


def test_macos_is_not_said_to_hold_the_memory_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    resource = pytest.importorskip("resource")
    asked: list[int] = []
    monkeypatch.setattr(resource, "setrlimit", lambda which, _limits: asked.append(which))
    monkeypatch.setattr(sys, "platform", "darwin")
    assert sevenzip_child.cap_this_process(1 << 30, 1) is False
    assert asked == [resource.RLIMIT_CPU]


def test_without_a_cpu_cap_a_timer_ends_the_child(monkeypatch: pytest.MonkeyPatch) -> None:
    timers: list[Any] = []

    class Recorded:
        def __init__(self, interval: float, function: Any, args: tuple[Any, ...]) -> None:
            self.asked = (interval, function, args)
            self.daemon = False
            self.started_as_daemon: bool | None = None
            timers.append(self)

        def start(self) -> None:
            self.started_as_daemon = self.daemon

    # What an import finds where the system has no such module.
    monkeypatch.setitem(sys.modules, "resource", None)
    monkeypatch.setattr(threading, "Timer", Recorded)
    assert sevenzip_child.cap_this_process(1 << 30, 7) is False
    assert [timer.asked for timer in timers] == [(8, os._exit, (sevenzip_child.TIME_OVER_EXIT,))]
    # A thread that is no daemon would hold a finished child until its time is over.
    assert timers[0].started_as_daemon is True


@pytest.mark.skipif(sys.platform == "win32", reason="Windows does not show that a parent has gone")
def test_a_child_whose_parent_has_gone_leaves_at_once(tmp_path: Path) -> None:
    from malspark.providers.static.capa_child import PARENT_GONE_EXIT

    sample = tmp_path / "sample.bin"
    sample.write_bytes(_written(**{"a.txt": b"one"}))
    entry = str(Path(sevenzip_child.__file__))
    # No process has the number 0, so none of that number started it.
    command = [sys.executable, "-I", entry, str(sample), "9", "9999", str(1 << 31), "30", "0"]
    done = subprocess.run(command, capture_output=True, timeout=60, check=False)
    assert (done.returncode, done.stdout) == (PARENT_GONE_EXIT, b"")


def test_a_header_reaching_past_the_file_reads_as_the_library_says(tmp_path: Path) -> None:
    whole = _archive(b"", b"\x01\x05" + _number(1) + b"\x00\x00")
    start = struct.pack("<QQL", 0, 1 << 33, 0)
    reaching = whole[:8] + struct.pack("<L", zlib.crc32(start)) + start + whole[32:]
    answer = _listed(tmp_path, reaching)
    assert answer["error"] == "7z read failed: Bad7zFile: invalid header data"


def _written(password: str | None = None, **members: bytes) -> bytes:
    out = io.BytesIO()
    with py7zr.SevenZipFile(
        out, "w", password=password, header_encryption=password is not None
    ) as archive:
        for name, body in members.items():
            archive.writestr(body, name)
    return out.getvalue()


def test_an_ordinary_archive_lists_as_the_library_reads_it(tmp_path: Path) -> None:
    blob = _written(**{"a.txt": b"one" * 100, "dir/b.bin": bytes(range(256)), "\u00fc.exe": b"MZ"})
    with py7zr.SevenZipFile(io.BytesIO(blob)) as archive:
        infos = archive.list()
    answer = _listed(tmp_path, blob)
    assert answer == {
        "format": "7z",
        "members": [
            {
                "name": info.filename,
                "size": info.uncompressed,
                "compressed": int(info.compressed or 0),
                "crc": f"{info.crc32:08x}",
                "is_dir": False,
            }
            for info in infos
        ],
        "total": 3,
        "truncated": False,
    }


def test_a_limit_cuts_the_listing_and_says_so(tmp_path: Path) -> None:
    sample = tmp_path / "sample.bin"
    sample.write_bytes(_written(**{f"{n}.txt": b"x" for n in range(5)}))
    answer = binary.archive_list(str(sample), limit=2)
    assert [m["name"] for m in answer["members"]] == ["0.txt", "1.txt"]
    assert (answer["total"], answer["truncated"]) == (5, True)


def test_an_encrypted_header_is_the_librarys_answer(tmp_path: Path) -> None:
    answer = _listed(tmp_path, _written(password="a" * 4, **{"a.txt": b"one"}))
    assert answer["error"].startswith("7z read failed: PasswordRequired: ")


def test_the_child_says_when_the_library_is_missing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setitem(sys.modules, "py7zr", None)
    monkeypatch.setattr(sevenzip_child, "end_with_parent", lambda _pid: None)
    monkeypatch.setattr(sevenzip_child, "cap_this_process", lambda *_: True)
    assert sevenzip_child.main(["absent", "1", "1", "1", "1", "1"]) == 0
    assert json.loads(capsys.readouterr().out) == {"missing": True, "capped": True}
