"""A keyed header's stated text is decoded as far as it can be one, and answers as a whole decode.

A stored key with a text length may stand at any offset, so a section can be
filled with headers that each state most of the section. The span is decoded a
piece at a time and left at the first byte no text could hold, and the bytes
all the headers of one range decode past their first piece are bounded; an
answer that met the bound says so. The whole decoding it replaces is inlined
below: the two must find the same texts. Work is counted in bytes decoded,
never timed.
"""

from __future__ import annotations

import random
import struct
from collections.abc import Iterator

import numpy as np
import pytest

from malspark.tools import string_blobs as sb
from malspark.tools.pe_image import Image, Section

KEY = b"\x81\x92\xa3\xb4"


def _old_to_nul(raw: bytes, start: int, key: bytes) -> int | None:
    chunk = 256 - 256 % len(key) or len(key)
    at = start
    while at < len(raw):
        piece = sb._repeat_xor(raw[at : at + chunk], key)
        nul = piece.find(b"\0")
        if nul >= 0:
            return at + nul
        if any(byte not in sb._PRINTABLE for byte in piece):
            return None
        at += chunk
    return None


def _old_keyed(raw: bytes, min_len: int) -> Iterator[tuple[int, int, str, bytes, str]]:
    """Every span decoded whole: ``(blob, text start, key, text, encoding)``."""
    array = np.frombuffer(raw, dtype=np.uint8)
    for key_length in range(1, sb.LONGEST_KEY + 1):
        for at in sb._printable_heads(array, key_length, 0).tolist():
            key_end = at + 1 + key_length
            key = raw[at + 1 : key_end]
            end = _old_to_nul(raw, key_end, key)
            if end is None or end - key_end < sb._HEADER_MIN_LENGTH:
                continue
            span = raw[key_end:end]
            read = sb._header_text(sb._repeat_xor(span, key), span, stated=False)
            if read is not None and read[1] == "ascii" and len(read[0]) >= min_len:
                yield at, key_end, key.hex(), read[0], "ascii"
        for width in (2, 4):
            for at in sb._printable_heads(array, key_length, width).tolist():
                key_end = at + 1 + key_length
                key = raw[at + 1 : key_end]
                start = key_end + width
                length = int.from_bytes(raw[key_end:start], "little")
                if not sb._HEADER_MIN_LENGTH <= length <= len(raw) - start:
                    continue
                span = raw[start : start + length]
                read = sb._header_text(sb._repeat_xor(span, key), span)
                if read and len(read[0]) >= sb._STATED_MIN_LENGTH["xor_keyed_header"]:
                    yield at, start, key.hex(), read[0], read[1]


def _new_keyed(raw: bytes, min_len: int) -> list[tuple[int, int, str, bytes, str]]:
    work = sb._KeyedWork(len(raw))
    found = [
        (f.blob_offset, f.text_offset, f.parameters["key"], f.text, f.encoding)
        for f in sb._keyed_headers(raw, 0, min_len, work)
    ]
    assert work.unread == 0
    return found


def _blob(text: bytes, key: bytes, width: int) -> bytes:
    stated = len(text).to_bytes(width, "little") if width else b""
    return bytes([len(key)]) + key + stated + sb._repeat_xor(text, key)


def _planted(seed: int) -> bytes:
    """Random filler of a few alphabets holding texts under every layout, whole and spoilt."""
    rng = random.Random(seed)
    words = b"GET /index.html HTTP/1.1 cmd.exe /c start Mozilla user agent %s:%d ".split()
    out = bytearray()
    for _ in range(60):
        alphabet = rng.choice([range(256), range(1, 40), (0,), (4, 0, 0x81)])
        out += bytes(rng.choice(alphabet) for _ in range(rng.randrange(40)))
        text = b" ".join(rng.choice(words) for _ in range(rng.choice([1, 3, 12, 90])))
        if rng.random() < 0.4:
            text = bytes(b for c in text for b in (c, 0))
        text += bytes(rng.choice([0, 1, 2, 3, 70]))
        if rng.random() < 0.3:
            spoilt = bytearray(text)
            spoilt[rng.randrange(len(text))] = rng.choice([0, 1, 0x80, 0x41])
            text = bytes(spoilt)
        key = rng.randbytes(rng.choice([1, 2, 3, 4, 7, 16, 32]))
        out += _blob(text, key, rng.choice([0, 2, 4]))
    return bytes(out)


@pytest.mark.parametrize("seed", range(12))
def test_the_texts_are_those_of_a_whole_decode(seed: int) -> None:
    raw = _planted(seed)
    old = list(_old_keyed(raw, 8))
    assert old
    assert _new_keyed(raw, 8) == old


def _overlapping(size: int) -> bytes:
    """A key, a four-byte length of three quarters of the section and a text, over and over."""
    stated = struct.pack("<I", size * 3 // 4 | 0x0101)
    unit = bytes([4]) + KEY + stated + sb._repeat_xor(b"this is some txt", KEY)
    return (unit * (size // len(unit) + 1))[:size]


def test_headers_that_state_most_of_the_section_decode_a_piece_each() -> None:
    size = 1 << 18
    sb.WORK.clear()
    list(sb._keyed_headers(_overlapping(size), 0, 8))
    assert 0 < sb.WORK["keyed"] <= sb._KEYED_WORK_TIMES * size


def _image(raw: bytes) -> Image:
    return Image(
        data=raw,
        image_base=0x400000,
        is64=False,
        size_of_image=0x1000 + len(raw),
        sections=[Section(".data", 0x1000, len(raw), 0, len(raw), 0xC0000040)],
    )


def test_a_range_that_meets_the_bound_says_so(monkeypatch: pytest.MonkeyPatch) -> None:
    # Each text is longer than the first piece, which is no part of the bound.
    first, second = (b" ".join([b"connect to the", which] * 4) for which in (b"first", b"other"))
    raw = _blob(first + b"\0", KEY, 2) + _blob(second + b"\0", KEY, 2)
    whole = sb.decode(_image(raw), schemes=("xor_keyed_header",))
    assert [item.text for item in whole.items] == [first, second]
    assert sb._keyed_unread_said(whole) == {}

    monkeypatch.setattr(sb, "_KEYED_WORK_FLOOR", len(first) + 1 - sb._FIRST_PIECE)
    monkeypatch.setattr(sb, "_KEYED_WORK_TIMES", 0)
    cut = sb.decode(_image(raw), schemes=("xor_keyed_header",))
    assert [item.text for item in cut.items] == [first]
    assert "1 places" in sb._keyed_unread_said(cut)[sb.KEYED_UNREAD]


def test_places_that_fail_in_their_first_piece_leave_the_bound_to_a_text() -> None:
    # A key of one byte and four printable characters, over and over: more
    # first pieces than the bound holds, and no text; then a real one.
    filler = (b"\x01\x81" + bytes(c ^ 0x81 for c in b"abcd")) * 20_000
    assert 20_000 * sb._FIRST_PIECE > sb._KEYED_WORK_FLOOR > sb._KEYED_WORK_TIMES * len(filler)
    raw = filler + _blob(b"connect to the first host\0", KEY, 2)
    sb.WORK.clear()
    decoded = sb.decode(_image(raw), schemes=("xor_keyed_header",))
    assert b"connect to the first host" in [item.text for item in decoded.items]
    assert sb._keyed_unread_said(decoded) == {}
    assert sb.WORK["keyed"] <= 3 * sb._FIRST_PIECE * len(raw)


def test_the_pack_line_says_what_was_left_unread() -> None:
    from malspark.pipeline.triage_pack import _decoded_blobs

    decoded = sb.Decoded(items=[], keyed_unread=3)
    said = sb._keyed_unread_said(decoded)
    assert said[sb.KEYED_UNREAD] in _decoded_blobs({"results": [], "total": 0, **said})
    assert "not decoded to their text's end" not in _decoded_blobs({"results": [], "total": 0})
