"""All that is known of a statement, for a reader who judges it: what a caller asks of
``reporting.statements``, ``statement_entries`` and ``statement_rows`` together.

- :meth:`Reader.of_statement` gives a :class:`Reading`: the statement, what it rests on and
  where to look first, and its rows, with a text naming each part.
- :class:`Together` holds the pieces of the record several statements need, each once, and says
  how many characters one statement more would add.
- :func:`row_stands` says whether a row a reader copied stands in a text it was shown, and
  ``entry_of_row`` of both in which entry; :func:`platform_says`, and the method of both by that
  name, whether it is only the platform's own count or search of the entry and no row of it.

A place of the report is written once, from the statements as they were cut, and before the
agreement question (``statements``). Nothing here asks a model or changes a report.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from itertools import accumulate
from typing import TYPE_CHECKING, Literal

from malspark.agents.tool_fence import quoted_value
from malspark.pipeline.events import safe_finding_value
from malspark.reporting.statement_entries import Grounds, Rests
from malspark.reporting.statement_rows import (
    COUNTED_BY,
    SEARCHED_BY,
    NearClaim,
    RunRows,
    StatementRows,
)
from malspark.reporting.statements import RECORD, Statement
from malspark.schemas.evidence import ENTRY_ID_RE

if TYPE_CHECKING:
    from malspark.pipeline.validation import EntryTexts
    from malspark.reporting.models import ClaimInForceRow


@dataclass(frozen=True)
class Reading:
    """One statement with all that is known of it."""

    statement: Statement
    rests: Rests
    rows: StatementRows

    def asks(self) -> str:
        """The statement and what is said of it, each part named, without its rows."""
        one = self.statement
        said = [f"STATEMENT: {_line(one.asked)}"]
        if one.before:
            said.append(f"The sentence before it: {_line(one.before)}")
        said.append(f"Its section: {_line(one.label)}")
        said.append(f"It cites: {_ids(one.cites)}")
        if one.kind == RECORD:
            said.append(f"The record it stands in lists: {_ids(one.of_record)}")
        said.append(f"Its paragraph cites: {_ids(one.of_paragraph)}")
        if self.rests.look_first:
            said.append("Places to look first, none of them a proof of the statement:")
            said += [f"- {place.lines()}" for place in self.rests.look_first]
        if self.rests.unread:
            said.append(f"({self.rests.unread} more its paragraph cites were not looked through.)")
        return "\n".join(said)

    def text(self) -> str:
        """:meth:`asks`, then its rows and what is not shown of them."""
        return "\n".join(part for part in (self.asks(), self.rows.text()) if part)

    def entry_of_row(self, row: str, named: str = "") -> str:
        """The entry ``row`` stands in, of those shown with the statement: the one ``named``
        first, ``""`` for none. :meth:`platform_says` tells whether it is a row of it."""
        return _standing(row, named, self._texts())[0]

    def platform_says(self, row: str, named: str = "") -> bool:
        """Whether ``row`` stands only as what the platform counted or searched in an entry
        (:func:`platform_says`)."""
        return _standing(row, named, self._texts())[1]

    def _texts(self) -> dict[str, _Text]:
        shown: dict[str, list[str]] = {}
        for entry in self.rows.entries:
            shown.setdefault(entry.entry, []).append(entry.text)
        for found in self.rows.found:
            shown.setdefault(found.entry, []).append(found.text)
        return {key: _Text.of("\n".join(texts)) for key, texts in shown.items()}


@dataclass(frozen=True)
class Reader:
    """A run as its statements are asked of it, read once."""

    grounds: Grounds
    run: RunRows

    @classmethod
    def of(cls, entries: EntryTexts, claims: Iterable[ClaimInForceRow] = ()) -> Reader:
        return cls(Grounds.of(entries), RunRows.of(entries, claims))

    def of_statement(self, statement: Statement) -> Reading:
        return Reading(statement, self.grounds.rests_on(statement), self.run.beside(statement))


def _line(text: str) -> str:
    """A text of the report on one line, quoted; the ids it cites are the writer's and stay."""
    return quoted_value(safe_finding_value(text, whole=True))


def _ids(ids: tuple[str, ...]) -> str:
    return ", ".join(ids) or "nothing"


# ---------------------------------------------------------------------------
# Several statements together
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Piece:
    """One part of the record: an entry whole, the head of one, a line the platform says of the
    whole of one, a row of one, or a claim."""

    kind: Literal["entry", "head", "counted", "row", "claim"]
    # "" for a claim.
    entry: str
    text: str


@dataclass
class _Shown:
    """What is shown of one entry for all statements together."""

    entry: str
    order: int
    detonation: str
    in_all: int
    remark: str = ""
    # The entry whole, or a cited item's text: then no row is given beside it.
    whole: str | None = None
    head: str = ""
    # How many rows are shown, and their characters with a line break before each.
    count: int = 0
    chars: int = 0
    rows: dict[int, str] = field(default_factory=dict)
    # What the platform says of the whole entry, each line once.
    counted: dict[str, None] = field(default_factory=dict)

    def header(self) -> str:
        said = f"ENTRY {self.entry}"
        if self.detonation:
            said += f", read of {self.detonation}"
        if self.whole is None:
            said += f", {self.count} of its {self.in_all} rows, each after its place in the answer"
        elif not self.remark:
            said += ", whole"
        return said + (f" ({self.remark}):" if self.remark else ":")

    def size(self) -> int:
        """The characters of its lines, the break after the last included."""
        head = len(self.head) + 1 if self.head else 0
        head += sum(len(line) + 1 for line in self.counted)
        body = head + self.chars if self.whole is None else len(self.whole) + 1
        return len(self.header()) + 1 + body


# What a piece is found by: an entry's row by its number, a line said of it by itself.
type _Key = tuple[str, int | str] | NearClaim


@dataclass
class Together:
    """The pieces of the record the statements added need, each given once: a row two of them
    share, and one of an entry another is shown whole, too. Entries stand in the run's order,
    the rows of each in the answer's, and the claims after them."""

    readings: list[Reading] = field(default_factory=list)
    # The characters of :meth:`text`.
    size: int = 0
    _entries: dict[str, _Shown] = field(default_factory=dict, repr=False)
    _claims: dict[NearClaim, None] = field(default_factory=dict, repr=False)
    _texts: dict[str, _Text] | None = field(default=None, repr=False)

    def adds(self, reading: Reading) -> int:
        """How many characters more :meth:`text` has with ``reading`` added. The statement's own
        lines (:meth:`Reading.asks`, ``reading.rows.notes()``) are the caller's to count. Below
        zero where an entry given whole takes the place of its rows."""
        return self._take(reading, keep=False)

    def add(self, reading: Reading) -> None:
        self.size += self._take(reading, keep=True)
        self.readings.append(reading)
        self._texts = None

    def _take(self, reading: Reading, *, keep: bool) -> int:
        had: dict[str, int] = {}
        taken: dict[str, _Shown] = {}

        def _of(entry: str, order: int, detonation: str, in_all: int) -> _Shown:
            if entry not in taken:
                held = self._entries.get(entry)
                had[entry] = held.size() if held else 0
                # The rows are shared with what is held; the counts are this one's.
                taken[entry] = replace(held) if held else _Shown(entry, order, detonation, in_all)
            return taken[entry]

        fresh: dict[tuple[str, int], str] = {}

        def _row(shown: _Shown, number: int, text: str) -> None:
            if number not in shown.rows and (shown.entry, number) not in fresh:
                fresh[shown.entry, number] = text
                shown.count += 1
                shown.chars += len(text) + 1

        for one in reading.rows.entries:
            shown = _of(one.entry, one.order, one.detonation, one.rows_in_all)
            shown.remark = one.remark or shown.remark
            if one.rows_in_all:
                shown.head = one.head
                shown.counted = {**shown.counted, **dict.fromkeys(one.counted)}
                for number, text in one.rows:
                    _row(shown, number, text)
            else:
                shown.whole = one.text
        for found in reading.rows.found:
            shown = _of(found.entry, found.order, found.detonation, found.rows_in_all)
            if found.failed and not shown.remark:
                shown.remark = "its call failed"
            _row(shown, found.number, found.text)
        claims = [claim for claim in reading.rows.claims if claim not in self._claims]
        claims = list(dict.fromkeys(claims))
        grown = sum(one.size() - had[key] for key, one in taken.items())
        grown += sum(len(claim.lines()) + 1 for claim in claims)
        if keep:
            self._entries.update(taken)
            for (entry, number), text in fresh.items():
                taken[entry].rows[number] = text
            self._claims.update(dict.fromkeys(claims))
        # The last line has no break after it.
        return grown - (1 if not self.size and grown else 0)

    def _ordered(self) -> list[_Shown]:
        return sorted(self._entries.values(), key=lambda one: (one.order, one.entry))

    def _pieces(self) -> dict[_Key, Piece]:
        """The pieces in order, each under what a statement's own are found by."""
        out: dict[_Key, Piece] = {}
        for one in self._ordered():
            if one.whole is not None:
                out[one.entry, _WHOLE] = Piece("entry", one.entry, one.whole)
                continue
            if one.head:
                out[one.entry, _HEAD] = Piece("head", one.entry, one.head)
            for line in one.counted:
                out[one.entry, line] = Piece("counted", one.entry, line)
            for number in sorted(one.rows):
                out[one.entry, number] = Piece("row", one.entry, one.rows[number])
        for claim in self._claims:
            out[claim] = Piece("claim", "", claim.lines())
        return out

    def pieces(self) -> list[Piece]:
        """Every piece, once, in the order :meth:`text` gives them."""
        return list(self._pieces().values())

    def own(self) -> list[tuple[int, ...]]:
        """For each statement added, in order, which of :meth:`pieces` are its own (from 0)."""
        at = {key: number for number, key in enumerate(self._pieces())}
        out = []
        for reading in self.readings:
            keys: list[_Key] = list(reading.rows.claims)
            for one in reading.rows.entries:
                keys += [(one.entry, number) for number in (_WHOLE, _HEAD)]
                keys += [(one.entry, line) for line in one.counted]
                keys += [(one.entry, number) for number, _text in one.rows]
            for found in reading.rows.found:
                keys += [(found.entry, _WHOLE), (found.entry, found.number)]
            out.append(tuple(sorted({at[key] for key in keys if key in at})))
        return out

    def text(self) -> str:
        """The pieces as a reader sees them, each entry's under a line saying what is shown."""
        said: list[str] = []
        for one in self._ordered():
            said.append(one.header())
            if one.whole is not None:
                said.append(one.whole)
                continue
            said += [one.head] if one.head else []
            said += one.counted
            said += [one.rows[number] for number in sorted(one.rows)]
        return "\n".join([*said, *(claim.lines() for claim in self._claims)])

    def entry_of_row(self, row: str, named: str = "") -> str:
        """The entry ``row`` stands in, of those shown: the one ``named`` first, ``""`` for
        none. :meth:`platform_says` tells whether it is a row of it."""
        return _standing(row, named, self._read())[0]

    def platform_says(self, row: str, named: str = "") -> bool:
        """Whether ``row`` stands only as what the platform counted or searched in an entry
        (:func:`platform_says`)."""
        return _standing(row, named, self._read())[1]

    def _read(self) -> dict[str, _Text]:
        if self._texts is None:
            self._texts = {
                one.entry: _Text.of(
                    one.whole
                    if one.whole is not None
                    else "\n".join(
                        [one.head, *one.counted, *(one.rows[n] for n in sorted(one.rows))]
                    )
                )
                for one in self._ordered()
            }
        return self._texts


_WHOLE, _HEAD = -2, -1


# ---------------------------------------------------------------------------
# A row a reader copied
# ---------------------------------------------------------------------------

# A character written out as an escape, however often its backslash is doubled. A copy may
# change the case of a path, whose folder can open like one, so either case is read.
_ESCAPE = re.compile(
    r"\\+(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|U(000[0-9a-fA-F]{5}|0010[0-9a-fA-F]{4})|[nrtNRT])?"
)
# What a copy may change: every mark but the breaks between rows.
_NO_LETTER = re.compile(r"(?:[^\w\n]|_)+")
_WORD = re.compile(r"[^\W_]+|\n")
_LEFT_OUT = re.compile(r"\.\.\.+|…")
_BARE_NUMBER = re.compile(
    r"[\W_]*(?:0x[0-9a-f]+|\d+(?:[,_ ]\d{3})*(?:\.\d+)?)[\W_]*", re.IGNORECASE
)
# The marks a number is told by are kept, each as a letter no text here is written with: its
# point, its sign, and the end of one number before the next.
_POINT, _BREAK, _SIGNS = "ʘ", "ǁ", {"-": "ǀ", "+": "ǂ", "<": "ʗ", ">": "ʖ", "~": "ʞ"}
_MARKS = "".join((_POINT, _BREAK, *_SIGNS.values()))
_MARK = re.compile(f"[{_MARKS}]")
_NO_MARKS = dict.fromkeys(map(ord, _MARKS), " ")
_IN_POINT = re.compile(r"(?<=\d)(?:\.|\[\.\])(?=\d)")
_SIGN = re.compile(r"(?:(?<=[\s\"'`:=(\[{,])|^)[-+<>~](?=\d)")
_BETWEEN = re.compile(r"(?<=\d)(?:[^\w\n]|_)+(?=\d)")
# Thousands: groups of three with no further item of a list beside them.
_THOUSANDS = re.compile(r"(?<!\w)(?<!\w,)\d{1,3}(?:,\d{3})+(?!\w|,\w)")
# One number as marked, and a hexadecimal one, told by its "0x" or by its length and a digit.
_NUMBER = re.compile(rf"[{_MARKS}]?\d+(?:{_POINT}\d+)*")
_HEX_NUMBER = re.compile(r"(?<!\d)0x[0-9a-f]+|[0-9a-f]{6,}")
_DIGIT = re.compile(r"\d")
# A key in its quotes, and one a copy begins with.
_KEY = re.compile(r"\"([^\"\n]{1,320})\"\s*:")
_FIRST_KEY = re.compile(r"[^\w\"]*\"([^\"\n]{1,320})\"\s*:")
# What stands around a copy and is none of its text: the quotes and the spaces.
_AROUND = re.compile(r"[\s\"'`]+")
# How a row of an entry nothing names is introduced (``FoundRow.lines``).
_ROW_OF = re.compile(r"\s*ROW of [^:\"]{1,200}: ")
# The letters and digits a row has at least, and each part of one with something left out.
_ROW_LEAST = 5
_PART_LEAST = 4
_INNER, _BEGINS, _KEY_BEGINS = 0, 1, 2


def _read_out(text: str) -> str:
    """``text`` in lower case with its escapes read; no escape ends a row."""

    def _read(match: re.Match[str]) -> str:
        code = next((group for group in match.groups() if group), "")
        char = chr(int(code, 16)) if code else " "
        return " " if char.isspace() else char

    return _ESCAPE.sub(_read, text).lower().translate(_NO_MARKS)


def _bare(low: str) -> str:
    """A text without its quotes and spaces."""
    return _AROUND.sub("", low)


@dataclass
class _Plain:
    """The letters and digits of a text, in lower case, its escapes read, and of the marks only
    those its numbers are told by (:data:`_MARKS`): what a copy keeps whatever it does to the
    quotes, the spaces and the backslashes. A row is a line."""

    low: str
    marked: str
    said: str
    _goes_on: bytes | None = None
    _begins: bytes | None = None
    _key_ends: bytes = b""
    _whole: frozenset[str] | None = None
    _run_on: tuple[str, frozenset[int]] | None = None

    @classmethod
    def of(cls, text: str, *, thousands: bool = True) -> _Plain:
        return cls._read(_read_out(text), thousands)

    @classmethod
    def _read(cls, low: str, thousands: bool) -> _Plain:
        marked = low
        if thousands:
            marked = _THOUSANDS.sub(lambda match: match.group().replace(",", ""), marked)
        marked = _IN_POINT.sub(_POINT, marked)
        marked = _SIGN.sub(lambda match: _SIGNS[match.group()], marked)
        marked = _BETWEEN.sub(_BREAK, marked)
        return cls(low, marked, _NO_LETTER.sub("", marked))

    def _kept(self, marks: bytearray) -> bytes:
        """What ``marks`` says of ``marked``, for the letters of ``said``."""
        return b"".join(
            bytes(marks[word.start() : word.end()]) for word in _WORD.finditer(self.marked)
        )

    @property
    def goes_on(self) -> bytes:
        """For each letter of ``said`` 1 where the number before it goes on with it, else 0."""
        if self._goes_on is None:
            marks = bytearray(len(self.marked))
            for pattern in (_NUMBER, _HEX_NUMBER):
                for match in pattern.finditer(self.marked):
                    if _DIGIT.search(match.group()):
                        # The end of the number before is no part of this one.
                        begin = match.start() + (self.marked[match.start()] == _BREAK)
                        marks[begin + 1 : match.end()] = b"\1" * (match.end() - begin - 1)
            self._goes_on = self._kept(marks)
        return self._goes_on

    @property
    def begins(self) -> bytes:
        """For each letter of ``said`` whether a quoted key begins with it, or a word outside
        one. In the place of a row every key of the path begins one."""
        if self._begins is None:
            marks, ends = bytearray(len(self.marked)), bytearray(len(self.marked))
            for word in re.finditer(r"\w+", self.marked):
                marks[word.start()] = _BEGINS
            for key in _KEY.finditer(self.marked):
                begin, end = key.span(1)
                marks[begin:end] = bytes(end - begin)
                at = begin
                for part in key.group(1).split(" > "):
                    letters = [word.span() for word in _WORD.finditer(part)]
                    if letters:
                        marks[at + letters[0][0]] = _KEY_BEGINS
                        ends[at + letters[-1][1] - 1] = 1
                    at += len(part) + 3
            self._begins, self._key_ends = self._kept(marks), self._kept(ends)
        return self._begins

    @property
    def whole(self) -> frozenset[str]:
        """Its rows, each bare, with the place they stand at and without."""
        if self._whole is None:
            rows = self.low.split("\n")
            self._whole = frozenset(
                _bare(one) for row in rows for one in (row, row.partition('": ')[2]) if one
            )
        return self._whole

    def in_whole_rows(self, said: str) -> bool:
        """Whether ``said`` is two rows or more that follow each other, each of them whole, as
        an answer written over several lines is copied. A number ends with its row."""
        if self._run_on is None:
            run = self._read(self.low.replace("\n", " "), True).said
            letters = accumulate((char not in _MARKS for char in run), initial=0)
            ends = {0, *accumulate(len(_MARK.sub("", row)) for row in self.said.split("\n"))}
            self._run_on = run, frozenset(at for at, count in enumerate(letters) if count in ends)
        run, breaks = self._run_on
        begin = 0
        for at in sorted(at for at in breaks if at + len(said) in breaks):
            if at < begin:
                continue
            begin = run.find(said, at)
            if begin == at:
                return True
            if begin < 0:
                return False
        return False

    def parts_a_number(self, at: int) -> bool:
        """Whether a copy that begins or ends at ``at`` parts a number: "12" of "123", "0x40"
        of "0x4000", "12" of "12.5", "5" of "-5". Letters that run on into a digit are parted
        freely, as in a table of texts with nothing between them."""
        return 0 < at < len(self.said) and self.goes_on[at] == 1

    def next_key(self, key: str, at: int, end: int) -> int:
        """Where the quoted key ``key`` first stands from ``at`` on, -1 for nowhere."""
        begins = self.begins
        while (at := self.said.find(key, at, end)) >= 0:
            if begins[at] == _KEY_BEGINS and self._key_ends[at + len(key) - 1]:
                return at
            at += 1
        return -1

    def end_of(self, part: _Part, at: int, end: int, *, cut: tuple[bool, bool], next_: bool) -> int:
        """Where ``part`` ends between ``at`` and ``end``, -1 for nowhere. It parts no number at
        a side the copy does not say it ``cut``, and one that begins with a key begins at that
        key: with ``next_`` at the next one of its name, whose value it is after what was left
        out."""
        if next_ and part.key and (key := self.next_key(part.key, at, end)) >= 0:
            end = min(end, key + len(part.said))
            at = key
        while (at := self.said.find(part.said, at, end)) >= 0:
            stop = at + len(part.said)
            if not cut[0] and self.parts_a_number(at):
                # Nor does it begin anywhere else in the same number.
                at = self.goes_on.find(0, at + 1)
                if at < 0:
                    return -1
            elif (not cut[1] and self.parts_a_number(stop)) or (
                part.key and self.begins[at] == _INNER
            ):
                at += 1
            else:
                return stop
        return -1


@dataclass(frozen=True)
class _Part:
    """A part of a copy with nothing left out: its letters, and the key it begins with."""

    said: str
    key: str = ""

    @classmethod
    def of(cls, text: str, *, thousands: bool) -> _Part:
        text = text.replace("\n", " ").replace("\r", " ")
        plain = _Plain.of(text, thousands=thousands)
        key = _FIRST_KEY.match(plain.marked)
        return cls(plain.said, _NO_LETTER.sub("", key.group(1)) if key else "")

    @property
    def letters(self) -> int:
        return len(self.said) - sum(self.said.count(mark) for mark in _MARKS)


@dataclass(frozen=True)
class _Copy:
    """A row as a reader copied it: the ways it is looked for, as one, since a text may hold
    "..." itself, and in the parts left where the copy left something out; and whether it says
    that something stood before and after it. "10,200" is read as one number and as two. No way
    for a number alone. One too short to be a part of a row is ``short`` and held to a whole
    row, and one without a letter or digit ("[]") is ``bare`` and held to a whole answer."""

    ways: tuple[tuple[_Part, ...], ...] = ()
    bare: str = ""
    short: str = ""
    cut_before: bool = False
    cut_after: bool = False

    @classmethod
    def of(cls, row: str) -> _Copy:
        low = _read_out(row).replace("\n", " ").strip()
        if not _NO_LETTER.sub("", low):
            return cls(bare=_bare(low))
        if _BARE_NUMBER.fullmatch(row):
            return cls()
        pieces = _LEFT_OUT.split(row)
        ways: dict[tuple[_Part, ...], None] = {}
        for thousands in (True, False):
            whole = _Part.of(row, thousands=thousands)
            parts = [_Part.of(piece, thousands=thousands) for piece in pieces]
            kept = tuple(part for part in parts if part.said)
            if sum(part.letters for part in kept) < _ROW_LEAST:
                return cls(short=_bare(low).strip(",;"))
            ways[(whole,)] = None
            if len(kept) > 1 and min(part.letters for part in kept) >= _PART_LEAST:
                ways[kept] = None
        return cls(tuple(ways), cut_before=not parts[0].said, cut_after=not parts[-1].said)

    def stands_in(self, shown: _Plain) -> bool:
        if self.bare:
            return self.bare == _bare(shown.low)
        if self.short:
            return self.short in shown.whole
        return any(self._in_a_row(parts, shown) for parts in self.ways) or any(
            len(parts) == 1 and shown.in_whole_rows(parts[0].said) for parts in self.ways
        )

    def _in_a_row(self, parts: tuple[_Part, ...], shown: _Plain) -> bool:
        """Whether one row holds the parts, in order."""
        begin = 0
        while (first := shown.said.find(parts[0].said, begin)) >= 0:
            begin = shown.said.rfind("\n", begin, first) + 1 or begin
            end = shown.said.find("\n", first)
            end = len(shown.said) if end < 0 else end
            if self._in_order(parts, shown, begin, end):
                return True
            begin = end + 1
        return False

    def _in_order(self, parts: tuple[_Part, ...], shown: _Plain, at: int, end: int) -> bool:
        for number, part in enumerate(parts, 1):
            cut = (self.cut_before or number > 1, self.cut_after or number < len(parts))
            at = shown.end_of(part, at, end, cut=cut, next_=number > 1)
            if at < 0:
                return False
        return True


# ---------------------------------------------------------------------------
# A line of the platform's own
# ---------------------------------------------------------------------------

_QUOTED = r"\"(?:[^\"\\]|\\.)*\""
# The totals an entry's head says of its lists (``statement_rows._of_json``).
_HEAD_COUNT = re.compile(
    r"(?:(?<=; )|(?<=^head: \"))(?:[^;]{1,2000} holds \d+|a list of \d+)(?=; |\"$)"
)


# How a copy opens that takes a head from its first letter or from a key on.
_HEAD_OPENS = re.compile(r"\s*(?:head: |[{\[]|[\\\"]+[^\\\"\n]{1,320}[\\\"]+\s*:)")
# A clause that only says that there is more.
_FURTHER = re.compile(r"(?:and)?\d+further(?:fields?|names?notsearched)")


def _apart(text: str, mark: str) -> list[str]:
    """``text`` parted at every ``mark`` outside quotes."""
    out, begin = [], 0
    for match in re.finditer(rf"{_QUOTED}|({re.escape(mark)})", text):
        if match.group(1):
            out.append(text[begin : match.start()])
            begin = match.end()
    return [*out, text[begin:]]


def _same(text: str) -> str:
    return _bare(_read_out(text))


@dataclass(frozen=True)
class _Said:
    """A line the platform says of a whole entry, by its parts, each as :func:`_same`: how it
    opens, and each clause with its result, a field's with the count of each value."""

    opens: str
    clauses: tuple[tuple[str, tuple[str, ...]], ...]
    # Whether what it opens with is a result ("all 40 objects of ...").
    counts: bool = False
    # No copy is longer than the line.
    most: int = 10_000

    @classmethod
    def of(cls, line: str) -> _Said:
        opens, _, rest = line.partition(": ")
        if opens.count('"') % 2:
            # The place of a list may hold the mark.
            opens = _apart(line, ": ")[0]
            rest = line[len(opens) + 2 :]
        clauses = []
        for clause in _apart(rest, "; "):
            name, *values = _apart(clause, ": ")
            clauses.append((_same(name), tuple(map(_same, _apart(": ".join(values), ", ")))))
        return cls(_same(opens), tuple(clauses), line.startswith(COUNTED_BY), len(line))

    def holds(self, copy: str) -> bool:
        """Whether ``copy`` is the line, or whole clauses of it, each with its result: of a
        field with one or more of its counts."""
        left = _same(copy).strip(".…,;")
        if len(left) > self.most:
            return False
        if self.opens and left.startswith(self.opens):
            left = left[len(self.opens) :].lstrip(":")
            if not left:
                return self.counts
        given = False
        while left:
            for name, values in self.clauses:
                rest = self._after(left, name, values)
                if rest is not None:
                    break
            else:
                return False
            given = given or not _FURTHER.fullmatch(name)
            left = rest
        return given

    @staticmethod
    def _after(left: str, name: str, values: tuple[str, ...]) -> str | None:
        """What is left of a copy after one clause, ``None`` where it does not begin with it."""
        if not left.startswith(name):
            return None
        left = left[len(name) :]
        if values == ("",):
            return left.lstrip(";,") if left[:1] in ("", ";", ",") else None
        if not left.startswith(":"):
            return None
        left, taken = left[1:], False
        while True:
            for value in values:
                if left.startswith(value) and left[len(value) :][:1] in ("", ";", ","):
                    break
            else:
                return left if taken else None
            taken = True
            ended = left[len(value) :][:1] != ","
            left = left[len(value) :].lstrip(";,")
            if ended:
                return left


@dataclass
class _Text:
    """What is shown of an entry: its rows, and apart from them what the platform says of it."""

    rows: _Plain
    said: tuple[_Said, ...] = ()
    # The head with the platform's counts in it, for a copy that takes both.
    heads: tuple[_Plain, ...] = ()

    @classmethod
    def of(cls, text: str) -> _Text:
        rows: list[str] = []
        said: list[_Said] = []
        heads: list[_Plain] = []
        for line in text.split("\n"):
            if line.startswith((COUNTED_BY, SEARCHED_BY)):
                said.append(_Said.of(line))
                continue
            if line.startswith('head: "'):
                counts = tuple((_same(count), ("",)) for count in _HEAD_COUNT.findall(line))
                if counts:
                    said.append(_Said("", counts, most=len(line)))
                    heads.append(_Plain.of(line))
                    line = _HEAD_COUNT.sub("", line)
            rows.append(line)
        return cls(_Plain.of("\n".join(rows)), tuple(said), tuple(heads))

    def says(self, row: str) -> bool:
        if any(line.holds(row) for line in self.said):
            return True
        if not self.heads or not _HEAD_OPENS.match(row):
            return False
        copy = _Copy.of(row)
        return any(copy.stands_in(head) for head in self.heads)


def row_stands(row: str, shown: str) -> bool:
    """Whether ``row``, as a reader copied it, stands in the text of an entry it was ``shown``:
    in one row of it, quotes, spaces, escapes and letter case aside, and the parts of one with
    "..." in it in order. A copy may end inside a word; the numbers in it are those of the row,
    and one that ends inside a number states another number and stands only where it says with
    "..." that it was cut there. A copy of fewer than five letters and digits stands only as a
    whole row, and one without any ("[]") only as the whole of what was shown. Two rows or more
    copied as one stand where they follow each other and each is whole.

    A line the platform says of the entry stands too, whole or by whole clauses with their
    result: :func:`platform_says` tells it from a row."""
    text = _Text.of(shown)
    return _Copy.of(row).stands_in(text.rows) or text.says(row)


def platform_says(row: str, shown: str) -> bool:
    """Whether ``row`` stands in ``shown`` only as what the platform counted or searched in the
    entry: it says what the platform found of the entry, and is no row of it."""
    text = _Text.of(shown)
    return text.says(row) and not _Copy.of(row).stands_in(text.rows)


def _standing(row: str, named: str, texts: Mapping[str, _Text]) -> tuple[str, bool]:
    """The entry ``row`` stands in, the one ``named`` first, ``""`` for none, and whether only
    as what the platform says of it."""
    row = _ROW_OF.sub("", row, count=1) if _ROW_OF.match(row) else row
    copy = _Copy.of(row)
    found = ENTRY_ID_RE.search(named)
    first = found.group().lower() if found else named.strip().lower()
    order = [key for key in dict.fromkeys((first, *texts)) if key in texts]
    for key in order:
        if copy.stands_in(texts[key].rows):
            return key, False
    for key in order:
        if texts[key].says(row):
            return key, True
    return "", False
