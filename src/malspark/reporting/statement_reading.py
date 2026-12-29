"""All that is known of a statement, for a reader who judges it: what a caller asks of
``reporting.statements``, ``statement_entries`` and ``statement_rows`` together.

- :meth:`Reader.of_statement` gives a :class:`Reading`: the statement, what it rests on and
  where to look first, and its rows, with a text naming each part.
- :class:`Together` holds the pieces of the record several statements need, each once, and says
  how many characters one statement more would add.
- :func:`row_stands` says whether a row a reader copied stands in a text it was shown, and
  ``entry_of_row`` of both in which entry.

A place of the report is written once, from the statements as they were cut, and before the
agreement question (``statements``). Nothing here asks a model or changes a report.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Literal

from malspark.agents.tool_fence import quoted_value
from malspark.pipeline.events import safe_finding_value
from malspark.reporting.statement_entries import Grounds, Rests
from malspark.reporting.statement_rows import NearClaim, RunRows, StatementRows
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
        first, ``""`` for none."""
        shown: dict[str, list[str]] = {}
        for entry in self.rows.entries:
            shown.setdefault(entry.entry, []).append(entry.text)
        for found in self.rows.found:
            shown.setdefault(found.entry, []).append(found.text)
        plain = {key: _Plain.of("\n".join(texts)) for key, texts in shown.items()}
        return _entry_of_row(row, named, plain)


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
    _plain: dict[str, _Plain] | None = field(default=None, repr=False)

    def adds(self, reading: Reading) -> int:
        """How many characters more :meth:`text` has with ``reading`` added. The statement's own
        lines (:meth:`Reading.asks`, ``reading.rows.notes()``) are the caller's to count. Below
        zero where an entry given whole takes the place of its rows."""
        return self._take(reading, keep=False)

    def add(self, reading: Reading) -> None:
        self.size += self._take(reading, keep=True)
        self.readings.append(reading)
        self._plain = None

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
        none."""
        if self._plain is None:
            self._plain = {
                one.entry: _Plain.of(
                    one.whole
                    if one.whole is not None
                    else "\n".join(
                        [one.head, *one.counted, *(one.rows[n] for n in sorted(one.rows))]
                    )
                )
                for one in self._ordered()
            }
        return _entry_of_row(row, named, self._plain)


_WHOLE, _HEAD = -2, -1


# ---------------------------------------------------------------------------
# A row a reader copied
# ---------------------------------------------------------------------------

# A character written out as an escape, however often its backslash is doubled. A copy may
# change the case of a path, whose folder can open like one, so either case is read.
_ESCAPE = re.compile(
    r"\\+(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|U(000[0-9a-fA-F]{5}|0010[0-9a-fA-F]{4})|[nrtNRT])?"
)
_NO_LETTER = re.compile(r"[\W_]+")
_WORD = re.compile(r"[^\W_]+")
_LEFT_OUT = re.compile(r"\.\.\.+|…")
_BARE_NUMBER = re.compile(
    r"[\W_]*(?:0x[0-9a-f]+|\d+(?:[,_ ]\d{3})*(?:\.\d+)?)[\W_]*", re.IGNORECASE
)
# One number: the parts of a version or an address and the thousands of a figure are its own,
# and so is every letter of a hexadecimal one, told by its "0x" or by its length and a digit.
_NUMBER = re.compile(r"\d+(?:(?:\.|\[\.\])\d+|,\d{3}(?!\d))*")
_HEX_NUMBER = re.compile(r"(?<!\d)0x[0-9a-f]+|[0-9a-f]{8,}")
_DIGIT = re.compile(r"\d")
# What stands around a copy and is none of its text: the quotes and the spaces.
_AROUND = re.compile(r"[\s\"'`]+")
# How a row of an entry nothing names is introduced (``FoundRow.lines``).
_ROW_OF = re.compile(r"\s*ROW of [^:\"]{1,200}: ")
# The letters and digits a row has at least, and each part of one with something left out.
_ROW_LEAST = 5
_PART_LEAST = 4


@dataclass
class _Plain:
    """The letters and digits of a text alone, in lower case, its escapes read: what a copy
    keeps whatever it does to the quotes, the spaces and the backslashes."""

    low: str
    said: str
    _goes_on: bytes | None = None

    @classmethod
    def of(cls, text: str) -> _Plain:
        def _read(match: re.Match[str]) -> str:
            code = next((group for group in match.groups() if group), "")
            return chr(int(code, 16)) if code else " "

        low = _ESCAPE.sub(_read, text).lower()
        return cls(low, _NO_LETTER.sub("", low))

    @property
    def bare(self) -> str:
        """The text without quotes and spaces: what is left of an answer with no letter."""
        return _AROUND.sub("", self.low)

    @property
    def goes_on(self) -> bytes:
        """For each letter of ``said`` 1 where the number before it goes on with it, else 0."""
        if self._goes_on is None:
            marks = bytearray(len(self.low))
            for pattern in (_NUMBER, _HEX_NUMBER):
                for match in pattern.finditer(self.low):
                    if _DIGIT.search(match.group()):
                        begin, end = match.span()
                        marks[begin + 1 : end] = b"\1" * (end - begin - 1)
            self._goes_on = b"".join(
                bytes(marks[word.start() : word.end()]) for word in _WORD.finditer(self.low)
            )
        return self._goes_on

    def parts_a_number(self, at: int) -> bool:
        """Whether a copy that begins or ends at ``at`` parts a number: "12" of "123", "0x40"
        of "0x4000", "12" of "12.5". Letters that run on into a digit are parted freely, as in
        a table of texts with nothing between them."""
        return 0 < at < len(self.said) and self.goes_on[at] == 1

    def end_of(self, part: str, at: int, *, cut_before: bool, cut_after: bool) -> int:
        """Where ``part`` ends in it, looked for from ``at`` on, -1 for nowhere. It parts no
        number at a side the copy does not say it cut."""
        while (at := self.said.find(part, at)) >= 0:
            end = at + len(part)
            if not cut_before and self.parts_a_number(at):
                # Nor does it begin anywhere else in the same number.
                at = self.goes_on.find(0, at + 1)
                if at < 0:
                    return -1
            elif not cut_after and self.parts_a_number(end):
                at += 1
            else:
                return end
        return -1


@dataclass(frozen=True)
class _Copy:
    """A row as a reader copied it: the ways it is looked for, as one, since a text may hold
    "..." itself, and in the parts left where the copy left something out; and whether it says
    that something stood before and after it. No way for a text too short to be a row and for a
    number alone. One without a letter or digit ("[]") is ``bare``, and held to a whole answer."""

    ways: tuple[tuple[str, ...], ...] = ()
    bare: str = ""
    cut_before: bool = False
    cut_after: bool = False

    @classmethod
    def of(cls, row: str) -> _Copy:
        if not (plain := _Plain.of(row)).said:
            return cls(bare=plain.bare)
        all_parts = [_Plain.of(part).said for part in _LEFT_OUT.split(row)]
        parts = tuple(part for part in all_parts if part)
        if sum(map(len, parts)) < _ROW_LEAST or _BARE_NUMBER.fullmatch(row):
            return cls()
        ways: list[tuple[str, ...]] = [("".join(parts),)]
        if len(parts) > 1 and min(map(len, parts)) >= _PART_LEAST:
            ways.append(parts)
        return cls(tuple(ways), cut_before=not all_parts[0], cut_after=not all_parts[-1])

    def stands_in(self, shown: _Plain) -> bool:
        if self.bare:
            return self.bare == shown.bare
        return any(self._in_order(parts, shown) for parts in self.ways)

    def _in_order(self, parts: tuple[str, ...], shown: _Plain) -> bool:
        at = 0
        for number, part in enumerate(parts, 1):
            at = shown.end_of(
                part,
                at,
                cut_before=self.cut_before or number > 1,
                cut_after=self.cut_after or number < len(parts),
            )
            if at < 0:
                return False
        return True


def row_stands(row: str, shown: str) -> bool:
    """Whether ``row``, as a reader copied it, stands in the text it was ``shown``: quotes,
    spaces, escapes and letter case aside, and the parts of one with "..." in it in order. A copy
    may end inside a word; one that ends inside a number states another number and stands only
    where it says with "..." that it was cut there. One without a letter or digit ("[]") stands
    only as the whole of what was shown."""
    return _Copy.of(row).stands_in(_Plain.of(shown))


def _entry_of_row(row: str, named: str, plain: Mapping[str, _Plain]) -> str:
    copy = _Copy.of(_ROW_OF.sub("", row, count=1) if _ROW_OF.match(row) else row)
    found = ENTRY_ID_RE.search(named)
    first = found.group().lower() if found else named.strip().lower()
    for key in (first, *plain):
        if key in plain and copy.stands_in(plain[key]):
            return key
    return ""
