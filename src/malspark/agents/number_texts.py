"""The numbers of a code listing whose bytes are a text.

A compiler writes a short text as a number: it stores eight bytes at once, or compares
them, and a decompiler shows ``0x2d2d6e65706f2d2d`` where the program has ``--open--``. No data
of the file holds such a text, so no list of its strings has it.

Read is a number of eight bytes, all printable, with four different ones at least: fewer are
as often a mask or the factor of a division. Bytes that count up one by one are no text. One of four bytes reads as text by chance, so it
counts only where the next store goes on right behind it. What the stores behind a number add
is given with it, as far as the listing shows that they lie right behind. Linear in the
listing.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from itertools import pairwise

__all__ = ["NumberText", "number_texts"]

_DIFFERENT = 4
_EIGHT_BYTES = re.compile(r"(?<![\w.])0x([2-7][0-9a-f]{15})(?![0-9a-z_])", re.IGNORECASE)
_NUMBER = r"(0x[0-9a-f]{1,16}|\d{1,10})"
# A store of a number: what it is stored in, and the number.
_STORE = re.compile(
    rf"^[ \t]*([^=;\n]{{1,100}}?) = (?:\(\w{{1,20}}\))?{_NUMBER};", re.IGNORECASE | re.MULTILINE
)
# ``*(undefined4 *)((int)p + 8)``, ``*(undefined1 *)p``, ``*p``, ``p[1]`` and ``local_28``.
_THROUGH = re.compile(
    r"\*\((\w{1,20}) \*\)(?:\((\(\w{1,20}\))?(\w{1,60}) \+ (0x[0-9a-f]{1,4}|\d{1,4})\)|(\w{1,60}))"
)
_PLACE = re.compile(r"\*(\w{1,60})|(\w{1,60})\[(0x[0-9a-f]{1,4}|\d{1,4})\]")
_LOCAL = re.compile(r"(\w{0,20}[a-z]_)([0-9a-f]{1,8})", re.IGNORECASE)
_WIDTHS = {
    **dict.fromkeys(("undefined1", "char", "byte", "uchar", "undefined"), 1),
    **dict.fromkeys(("undefined2", "short", "ushort", "word"), 2),
    **dict.fromkeys(("undefined4", "uint", "dword"), 4),
    **dict.fromkeys(("undefined8", "long", "ulong", "longlong", "ulonglong", "qword"), 8),
}


@dataclass(frozen=True)
class NumberText:
    """A number, the numbers stored right behind it, and the text of them all."""

    number: int
    behind: tuple[int, ...]
    text: str


@dataclass(frozen=True)
class _Store:
    """A store of ``value`` in ``base``: ``off`` bytes behind it, or that many entries of it
    where ``entries``. ``width`` is 0 where the listing does not state it."""

    base: str
    off: int
    entries: bool
    width: int
    value: int


def _stores(listing: str) -> Iterator[_Store | None]:
    """Each store of a number, in order; ``None`` where its place is not read, and where
    anything else stands between two: an assignment, a call, another path."""
    end = 0
    for match in _STORE.finditer(listing):
        if listing[end : match.start()].strip():
            yield None
        end = match.end()
        place, value = match.group(1).strip(), int(match.group(2), 0)
        if m := _THROUGH.fullmatch(place):
            width = _WIDTHS.get(m.group(1).lower(), 0)
            base, off = (m.group(3), int(m.group(4), 0)) if m.group(3) else (m.group(5), 0)
            yield _Store(base, off, bool(off) and not m.group(2), width, value)
        elif m := _PLACE.fullmatch(place):
            base = m.group(1) or m.group(2)
            yield _Store(base, int(m.group(3) or "0", 0), True, 0, value)
        elif m := _LOCAL.fullmatch(place):
            yield _Store("", -int(m.group(2), 16), False, 0, value)
        else:
            yield None


def _text_of(value: int, width: int) -> str:
    """The characters of a number's bytes, the lowest first; nothing where one is no text."""
    if value >= 1 << (8 * width):
        return ""
    raw = value.to_bytes(width, "little")
    return raw.decode("ascii") if all(0x20 <= b < 0x7F or b in (9, 10, 13) for b in raw) else ""


def _says_something(text: str) -> bool:
    """Not a mask of a few different bytes, nor bytes that count up or down one by one, as the
    test data of a cipher does."""
    steps = {ord(b) - ord(a) for a, b in pairwise(text)}
    return len(set(text)) >= _DIFFERENT and steps not in ({1}, {-1})


def _goes_on(first: _Store, width: int, store: _Store, length: int) -> bool:
    """Whether ``store`` lies ``length`` bytes behind the place of ``first``."""
    if store.base != first.base:
        return False
    if store.entries:
        # An entry of ``*p`` is as wide as what was stored there; what is added to a number that
        # is used as an address (``*(undefined8 *)n``) counts bytes.
        bytes_counted = not first.entries and not store.base.startswith("p")
        return not first.off and store.off * (1 if bytes_counted else width) == length
    return store.off - first.off == length and (not first.entries or not first.off)


def number_texts(listing: str) -> list[NumberText]:
    """The numbers of ``listing`` that read as text, once each, in the order they stand."""
    found: dict[int, NumberText] = {}
    stores = list(_stores(listing))
    for at, first in enumerate(stores):
        if first is None:
            continue
        width = first.width or (8 if first.value >> 32 else 4)
        text = _text_of(first.value, width) if width >= 4 else ""
        if len(text) < width or not text.isprintable():
            continue
        behind: list[int] = []
        # Past sixteen stores a text is long enough to be told.
        for store in stores[at + 1 : at + 17]:
            if store is None or not _goes_on(first, width, store, len(text)):
                break
            size = store.width or (width if store.value >> (8 * (width - 1)) else 0)
            more = _text_of(store.value, size) if size else ""
            if not more:
                break
            behind.append(store.value)
            text += more
        if len(text) >= 8 and _says_something(text):
            known = found.get(first.value)
            if known is None or len(known.text) < len(text):
                found[first.value] = NumberText(first.value, tuple(behind), text)
    for match in _EIGHT_BYTES.finditer(listing):
        value = int(match.group(1), 16)
        text = _text_of(value, 8)
        if value not in found and text.isprintable() and _says_something(text):
            found[value] = NumberText(value, (), text)
    inside = {value for one in found.values() for value in one.behind} - {
        one.number for one in found.values() if one.behind
    }
    return [one for value, one in found.items() if value not in inside]
