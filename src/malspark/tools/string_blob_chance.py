"""How many texts chance alone gives the static decoder over one file.

Every scheme of ``malspark.tools.string_blobs`` is tried at many places, under
many keys and lengths, and random bytes pass its test of a text now and then:
a short text is what chance gives, a long one is not. This module counts what
was tried over the file's own sections and states, for a text of ``n``
characters, how many texts of that length or longer the scheme would read
there if the bytes were random:

* a sweep (``xor8``, ``xor8_rolling``): every run of non-zero bytes at every
  start and length, times the keys tried; an end that no zero byte marks needs
  a byte the key turns into a NUL, one key in 255;
* a header that states a length: the places whose stated length is that
  length, counted in the file, for each variant tried;
* a stored key that runs to a NUL: the places whose byte is a key length;
* ``base64``: the runs of its characters, by the length of what they hold.

Code refers to few of those places. Where it refers to a header, which states
where its text is, the number is of the readings at places code refers to: the
count times the share of the sections' offsets that code refers to
(``pe_image.Image.referred_share``), for each address the reading may be
referred to by. A sweep's text keeps the whole count: code refers to the tables
of near bytes that a sweep reads as letters more than to other places, and
random bytes do not tell how many there are.

Each is multiplied by the share of random bytes that read as text at that
length: 98 of 256 byte values are printable, and the test's demands on letters
and on changes of character class are counted exactly (:func:`text_share`).

Bytes that are no random bytes give more. A table of small numbers reads as
letters under one key in four, however long it is, so for a sweep's text whose
encoded bytes are all below :data:`SMALL_NUMBER`, and whose end no byte marks
under the key, the file's other runs of such bytes are added, under each of
those keys.

A key is evidence of its own. Where other texts stand under the same key, a
text is asked how many of its kind chance would give under that one key,
against how many texts the key holds, so two texts that are each too short may
be told from chance together. A seed or
a key the file stores counts wherever its texts stand; the one byte of a sweep
is shared too easily, and counts only among the texts that code refers to. A
text that begins or ends as another one does is no second text: a table repeats.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from functools import lru_cache
from typing import TYPE_CHECKING, Any

import numpy as np

if TYPE_CHECKING:
    from malspark.tools.string_blobs import Found

# A text is recovered where chance gives fewer than this many of its length.
CHANCE_BOUND = 0.01

# The printable characters by class: lower case, upper case, digit, white
# space, punctuation (``string_blobs._char_class``).
_CLASSES = (26, 26, 10, 4, 32)
_PRINTABLE = sum(_CLASSES)
# Bytes below this are taken as the numbers of a table (:meth:`Chance._sweep`).
SMALL_NUMBER = 0x40
# The characters from 0x40 to 0x7f by class: where one key in four moves them.
_LETTER_BLOCK = (26, 26, 0, 0, 11)
_LETTER_KEYS = 64
_KEYS = {"xor8": 255, "xor8_rolling": 256}
# How far past a length the longer texts are added up: each character more is
# under two fifths as likely, so the rest adds nothing that is stated.
_LONGER = 24
# Past this length the share of texts among printable runs is taken as this one's.
_LONGEST_COUNTED = 64
# Texts that share this many characters at either end are one text repeated.
_EDGE = 3
# The longest text length a header states that is counted by its own length.
_STATED = 1 << 16
# The places counted at a time, so the counting takes little memory beside the file.
_COUNTED_AT_ONCE = 1 << 18


@lru_cache(maxsize=512)
def text_share(length: int, classes: tuple[int, ...] = _CLASSES, words: bool = True) -> float:
    """The share of random printable runs of ``length`` that read as text.

    At least half letters or digits and, with ``words``, at most one change of
    character class per three characters, a capital before lower case not
    counting. The test's other demands only lower the share.
    """
    length = min(length, _LONGEST_COUNTED)
    allowed = length // 3 if words else 0
    # The share of the runs read so far, by last class, changes and letters.
    held = np.zeros((len(classes), allowed + 1, length + 1))
    for at, count in enumerate(classes):
        held[at, 0, int(at < 3)] = count
    for _ in range(length - 1):
        grown = np.zeros_like(held)
        for before, after in np.ndindex(len(classes), len(classes)):
            runs = held[before] * classes[after]
            if words and before != after and not (before == 1 and after == 0):
                runs = np.vstack([np.zeros((1, length + 1)), runs[:-1]])
            if after < 3:
                runs = np.hstack([np.zeros((allowed + 1, 1)), runs[:, :-1]])
            grown[after] += runs
        held = grown / sum(classes)
    return float(held[:, :, (length + 1) // 2 :].sum()) / sum(classes)


def _printable(length: int, of: int) -> float:
    return float((_PRINTABLE / of) ** length)


def _stated_share(length: int, wide: bool, shortest: int, to_nul: bool = False) -> float:
    """The share of random spans that hold a text of ``length`` as a header states one.

    With its own terminator (any wording), or, from four characters on, whole.
    """
    pairs = (1 / 256) ** length if wide else 1.0
    ended = (1 / 256) ** (2 if wide else 1) * _printable(length, 256) * pairs
    share = 0.0
    if length >= shortest and not to_nul:
        share += ended * text_share(length, words=False)
    return share + (ended if to_nul else 0.0) * text_share(length)


def _run_lengths(array: np.ndarray, below: int) -> Counter[int]:
    """How many maximal runs of non-zero bytes under ``below`` ``array`` holds, by their length."""
    found: Counter[int] = Counter()
    # The run that the places read so far end in.
    open_run = 0
    for begin in range(0, len(array), _COUNTED_AT_ONCE):
        piece = array[begin : begin + _COUNTED_AT_ONCE]
        ends = np.flatnonzero((piece == 0) | (piece >= below))
        if not len(ends):
            open_run += len(piece)
            continue
        runs = np.diff(ends) - 1
        lengths, counts = np.unique(runs[runs > 0], return_counts=True)
        found.update(dict(zip(lengths.tolist(), counts.tolist(), strict=True)))
        if open_run + int(ends[0]):
            found[open_run + int(ends[0])] += 1
        open_run = len(piece) - 1 - int(ends[-1])
    if open_run:
        found[open_run] += 1
    return found


class Chance:
    """What was tried over the data ranges of one file, and what chance gives of it."""

    def __init__(
        self,
        ranges: Sequence[bytes],
        *,
        base64_runs: re.Pattern[bytes],
        longest_key: int,
        shortest_stated: Mapping[str, int],
    ) -> None:
        """``ranges`` are the bytes the schemes read; the rest are the decoder's own limits."""
        self.ranges = list(ranges)
        self.shortest_stated = shortest_stated
        self.size = sum(len(raw) for raw in ranges)
        self._runs: Counter[int] = Counter()
        self._number_runs: Counter[int] = Counter()
        # The places a header states each length at, by scheme and layout.
        self._seeded = np.zeros(_STATED, dtype=np.int64)
        self._keyed = np.zeros(_STATED, dtype=np.int64)
        self._key_places = 0
        self._base64: Counter[int] = Counter()
        for raw in self.ranges:
            array = np.frombuffer(raw, dtype=np.uint8)
            self._runs.update(_run_lengths(array, 0x100))
            self._number_runs.update(_run_lengths(array, SMALL_NUMBER))
            self._count_seeded(array)
            self._count_keyed(array, longest_key)
            for match in base64_runs.finditer(raw):
                self._base64[(match.end() - match.start()) * 3 // 4] += 1

    def _count_seeded(self, array: np.ndarray) -> None:
        count = len(array) - 6
        for begin in range(0, count, _COUNTED_AT_ONCE):
            at = array[begin : min(count, begin + _COUNTED_AT_ONCE) + 6].astype(np.uint16)
            pairs = at[:-1] | (at[1:] << 8)
            seed, low = pairs[:-5], pairs[4:-1]
            # Each stored length is read plain and under the seed, with two first keys.
            self._seeded += 2 * np.bincount(low, minlength=_STATED)
            self._seeded += 2 * np.bincount(low ^ seed, minlength=_STATED)

    def _count_keyed(self, array: np.ndarray, longest_key: int) -> None:
        for begin in range(0, len(array), _COUNTED_AT_ONCE):
            piece = array[begin : begin + _COUNTED_AT_ONCE]
            # Every place that holds a key length, with that length.
            places = np.flatnonzero((piece > 0) & (piece <= longest_key))
            self._key_places += len(places)
            after = places + begin + 1 + piece[places]
            for width in (2, 4):
                at = after[after + width <= len(array)]
                stated = np.zeros(len(at), dtype=np.int64)
                for index in range(width):
                    stated |= array[at + index].astype(np.int64) << (8 * index)
                self._keyed += np.bincount(stated[stated < _STATED], minlength=_STATED)

    def _windows(self, length: int) -> float:
        """The runs of ``length`` non-zero bytes, each weighed by how its ends are bounded."""
        closed = 1 / 255
        return sum(
            count * (1.0 if run == length else 2 * closed + (run - length - 1) * closed * closed)
            for run, count in self._runs.items()
            if run >= length
        )

    def _sweep(self, item: Found) -> float:
        length, keys = len(item.text), _KEYS[item.scheme]
        expected = 0.0
        if item.small_numbers:
            # The runs that are long enough, without the one the text stands in.
            runs = sum(count for run, count in self._number_runs.items() if run >= length) - 1
            expected += _LETTER_KEYS * max(0, runs) * text_share(length, _LETTER_BLOCK)
        for size in range(length, length + _LONGER):
            if item.layers:
                # Text that is itself base64: its characters, and what they hold.
                inner = size * 3 // 4
                share = (65 / 255) ** size * _printable(inner, 256) * text_share(inner)
            else:
                share = _printable(size, 255) * text_share(size)
            expected += keys * self._windows(size) * share
        return expected

    def _stated(self, item: Found, counted: np.ndarray, shortest: int) -> float:
        wide = item.encoding == "utf-16le"
        width = 2 if wide else 1
        expected = 0.0
        for length in range(len(item.text), len(item.text) + _LONGER):
            whole = length * width
            if whole + width >= _STATED:
                break
            pairs = (1 / 256) ** length if wide else 1.0
            if length >= shortest:
                expected += float(counted[whole + width]) * _stated_share(length, wide, shortest)
            if length >= 4:
                expected += (
                    float(counted[whole]) * _printable(length, 256) * pairs * text_share(length)
                )
        return expected

    def expected(self, item: Found) -> float:
        """How many texts of ``item``'s length or longer chance gives under its scheme."""
        if item.scheme in _KEYS:
            return self._sweep(item)
        if item.scheme == "base64":
            return sum(
                count * _printable(held, 256) * text_share(held)
                for held, count in self._base64.items()
                if held >= len(item.text)
            )
        if item.scheme == "xor8_rolling_header":
            return self._stated(item, self._seeded, self.shortest_stated[item.scheme])
        if "to NUL" in str(item.parameters.get("layout")):
            return sum(
                self._key_places * _stated_share(size, False, size, to_nul=True)
                for size in range(len(item.text), len(item.text) + _LONGER)
            )
        return self._stated(item, self._keyed, self.shortest_stated[item.scheme])

    def key_share(self, item: Found) -> float:
        """The share of the scheme's readings that stand under ``item``'s own key.

        One key of those a sweep tries; for a stored key or seed, the share of
        the file's places that hold it, so a seed of zeros is no rare one.
        """
        if item.scheme in _KEYS:
            return 1 / _KEYS[item.scheme]
        if "seed" in item.parameters:
            stored = int(item.parameters["seed"], 16).to_bytes(4, "little")
        else:
            key = bytes.fromhex(str(item.parameters.get("key") or ""))
            stored = bytes([len(key) & 0xFF]) + key
        held = sum(raw.count(stored) for raw in self.ranges) * len(stored)
        return min(1.0, max(1, held) / max(1, self.size))


def _key_of(item: Found) -> tuple[str, Any] | None:
    parameters = item.parameters
    key = parameters.get("seed") or parameters.get("key") or parameters.get("first_key")
    return (item.scheme, key) if key else None


def past_chance(chance: Chance, items: Iterable[tuple[Found, float, bool]]) -> set[int]:
    """The ``id`` of every item its own length, or the key it shares, tells from chance.

    ``items`` are the decodings, each with its expected number and whether code
    refers to it. Under one key, the expected number of a group is the product
    of its members' numbers and, for each member after the first, the share of
    readings that stand under one given key; a group below the bound vouches
    for its key, and a member is then told where chance gives, under that key
    alone, fewer than :data:`CHANCE_BOUND` of the different texts it holds.
    """
    told: set[int] = set()
    groups: defaultdict[tuple[str, Any], list[tuple[float, Found]]] = defaultdict(list)
    for item, number, referred in items:
        if number < CHANCE_BOUND:
            told.add(id(item))
        key = _key_of(item)
        if key is not None and (referred or item.scheme not in _KEYS):
            groups[key].append((number, item))
    for members in groups.values():
        if len(members) < 2:
            continue
        members.sort(key=lambda member: member[0])
        share = chance.key_share(members[0][1])
        together, best, different = 1.0, float("inf"), 0
        edges: set[tuple[bool, bytes]] = set()
        for number, item in members:
            own = {(True, item.text[:_EDGE]), (False, item.text[-_EDGE:])}
            if own & edges:
                continue
            edges |= own
            together *= number * (share if different else 1.0)
            best = min(best, together)
            different += 1
        if different > 1 and best < CHANCE_BOUND:
            bound = CHANCE_BOUND * different
            told.update(id(item) for number, item in members if number * share < bound)
    return told
