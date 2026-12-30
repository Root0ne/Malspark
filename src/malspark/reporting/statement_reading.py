"""All that is known of a statement, for a reader who judges it: what a caller asks of
``reporting.statements``, ``statement_entries`` and ``statement_rows`` together.

- :meth:`Reader.of_statement` gives a :class:`Reading`: the statement, what it rests on and
  where to look first, and its rows, with a text naming each part.
- :class:`Together` holds the pieces of the record several statements need, each once, and says
  how many characters one statement more would add.
- :func:`row_stands` says whether a row a reader copied stands in a text it was shown, and
  ``entry_of_row`` of both in which entry; :func:`platform_says`, and the method of both by that
  name, whether it is only the platform's own count or search of the entry and no row of it;
  :func:`whole_object` gives the object such a row was copied from.

A place of the report is written once, from the statements as they were cut, and before the
agreement question (``statements``). Nothing here asks a model or changes a report.
"""

from __future__ import annotations

import re
from bisect import bisect_left
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass, field, replace
from itertools import islice
from typing import TYPE_CHECKING, Any, Literal

from malspark.agents.tool_fence import quoted_value
from malspark.pipeline.events import safe_finding_value
from malspark.reporting.absence_answers import said_of
from malspark.reporting.statement_entries import Grounds, Rests
from malspark.reporting.statement_rows import (
    _DEEPEST,
    COUNTED_BY,
    SEARCHED_BY,
    NearClaim,
    RunRows,
    StatementRows,
    _dumped,
    _parsed,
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

# A copy is compared with every character of the row but for these differences, which cannot
# change what it says. Nothing else is left out of the comparison:
#
#  1. the kind of quotation mark, and whether a text stands in one. An empty text ("") is a
#     value and stays (:data:`_EMPTY`);
#  2. white space: how much, of which kind, a line break for a space, and any beside a mark, so
#     the spaces around a colon and a comma. A space between two words stays, and one before the
#     sign of a number (:data:`_GAP`);
#  3. an escape written or undone: ``\\x41``, ``\\u0041``, ``\\n``, a doubled backslash, one before
#     a quotation mark, a slash or a space. One backslash between two texts stays, and a break
#     written as a letter keeps the letter (:meth:`_Plain.breaks_as`);
#  4. letter case;
#  5. a full stop or a comma at the end of the copy;
#  6. what stands before a row: a bullet, a number, the label of its entry (:data:`_OPENS`);
#  7. a bracket at an end of the copy whose other half the copy does not hold, or holds at its
#     other end. An empty pair, and one that closes a list the copy opens, stay;
#  8. one sign in two spellings (:data:`_SPELLED`), a defanged address, the thousands of a number.
_QUOTES = "\"'`"
_SPELLED = str.maketrans(
    {
        **dict.fromkeys("\u201c\u201d\u201e\u00ab\u00bb", '"'),
        **dict.fromkeys("\u2018\u2019\u201a", "'"),
        "\u2212": "-",
        "\u2264": "<=",
        "\u2265": ">=",
        "\u2260": "!=",
        # What marks a text here is no character of it.
        "\ue000": "\ufffd",
        "\ue001": "\ufffd",
    }
)
# A character written out as an escape, however often its backslash is doubled.
_ESCAPE = re.compile(
    r"\\+(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|U(000[0-9a-fA-F]{5}|0010[0-9a-fA-F]{4})"
    rf"|([nrtNRT])|(?=([\s/{_QUOTES}]|$)))?"
)
# A backslash that is written out itself.
_BACKSLASH = re.compile(r"(?<!\\)\\++x5c", re.IGNORECASE)
_BACKSLASHES = re.compile(r"\\{2,}")
_DEFANGED = re.compile(r"[\[(](\.|:(?://)?|@)[\])]")
_CUT_POINT = re.compile(r"(?<=\w)[\[(]\.?$")
# An empty text where a value stands, and a space that parts two words.
_GAP, _EMPTY = "\ue000", "\ue001"
_EMPTY_TEXT = re.compile(
    rf"(?:(?<=[:=,(\[{{])|(?<=[:=,(\[{{] )|^)(?:\"\"|''|``)(?=[{_QUOTES}]*+(?:[\s,;:}}\])]|$))",
    re.MULTILINE,
)
_PARTS_WORDS = re.compile(rf"(?<=\w)[{_QUOTES}]*+ [ {_QUOTES}]*+(?=\w|[-+]\d)")
_LEFT_ASIDE = re.compile(rf"[ {_QUOTES}]+")
_KEPT = re.compile(rf"[^ {_QUOTES}]+")
_SPACES = re.compile(r"[^\S\n]+")
_LETTER = re.compile(r"[^\W_]")
_LEFT_OUT = re.compile(r"\.\.\.+|\u2026")
_BARE_NUMBER = re.compile(
    r"[\W_]*(?:0x[0-9a-f]+|\d+(?:[,_ ]\d{3})*(?:\.\d+)?)[\W_]*", re.IGNORECASE
)
# Thousands: groups of three with no further item of a list beside them.
_THOUSANDS = re.compile(r"(?<!\w)(?<!\w,)\d{1,3}(?:,\d{3})+(?!\w|,\w)")
# What a copy may not part: a number with its sign, its points and its "%", a hexadecimal one,
# told by its "0x" or by its length and a digit, a comparison, and a "!" or "~" and its word.
_WHOLES = (
    re.compile(
        r"(?:(?:(?<![<>!=])[<>!=]=++ ?|(?:(?<=[\s\ue000\"'`:=(\[{,])|^)(?:[-+~]|[<>] ?)))?"
        r"\d+(?:\.\d+)*(?: ?%)?",
        re.MULTILINE,
    ),
    re.compile(r"(?<!\d)0x[0-9a-f]+|[0-9a-f]{6,}"),
    re.compile(r"(?<![<>!=])[<>!=]=++|(?<![!~])[!~]++(?=[\w(])."),
)
_DIGIT = re.compile(r"\d")
# A key in its quotes, and one a part of a copy begins with.
_KEY = re.compile(r"\"([^\"\n]{1,320})\"\s*:")
_FIRST_KEY = re.compile(r"([^\w\"]*)\"([^\"\n]{1,320})\"\s*:")
# A copy that ends in the value of a key, a text to its closing quote.
_VALUE_ENDS = re.compile(r"\"\s*:\s*(?:null|true|false|-?\d+(?:\.\d+)?|\"[^\"]+\")$")
# A break written as its letter, with the word after it, and a word a break may stand before.
_WRITTEN_BREAK = re.compile(r"\\+([nrt]\w*)")
_AFTER_SPACE = re.compile(r"(?:(?<=\s)|^)\w+")
# What stands around a copy and is none of its text: the quotes and the spaces.
_AROUND = re.compile(r"[\s\"'`]+")
_OPENS = re.compile(
    r"\s*(?:[*\u2022]\s+|[-\u2013]\s+(?!\d))?(?:\(?\d{1,4}[.)]\s+)?"
    r"(?:ROW of [^:\"\n]{1,200}:\s|ENTRY\s+[^:\"\n]{1,200}:\s"
    rf"|\[(?:{ENTRY_ID_RE.pattern})\]:?|(?:{ENTRY_ID_RE.pattern})\s*:\s)?\s*",
    re.IGNORECASE,
)
# The end of a value of which a copy left something out.
_LEFT_BESIDE = re.compile(rf"\A(?:[{_QUOTES}]?[\s,;)\]}}]++)*+")
_BESIDE = "()[]{},;:"
_EMPTY_PAIR = re.compile(r"\(\)|\[\]|\{\}")
_BRACKETS = {")": "(", "]": "[", "}": "{"}
_BRACKET = re.compile(r"[()\[\]{}]")
# The letters and digits a row has at least, and each part of one with something left out.
_ROW_LEAST = 5
_PART_LEAST = 4
_INNER, _BEGINS, _KEY_BEGINS = 0, 1, 2
# How often the length of a row is looked through for one part of a copy, at most.
_TRIES = 64
# The words after a written break a copy may cut short: one at each of its cuts.
_CUT_WORDS = 8
# What follows the whole of a value.
_VALUE_STOPS = ("", "\n", ",", ";", ")", "]", "}")


def _read_out(text: str) -> str:
    """``text`` in lower case with its escapes read and its signs in one spelling; no escape
    ends a row."""

    def _read(match: re.Match[str]) -> str:
        code = match.group(1) or match.group(2) or match.group(3)
        if code:
            char = chr(int(code, 16))
            return " " if char.isspace() else char
        if match.group(4):
            return " "
        return "\\" if match.group(5) is None else ""

    low = _ESCAPE.sub(_read, _BACKSLASH.sub(r"\\", text)).translate(_SPELLED).lower()
    if "\\\\" in low:
        low = _BACKSLASHES.sub(r"\\", low)
    low = _DEFANGED.sub(r"\1", low)
    return _SPACES.sub(" ", low)


def _marked(low: str) -> str:
    """A text of :func:`_read_out` with a mark for each empty text and each space that counts."""
    if '""' in low or "''" in low or "``" in low:
        low = _EMPTY_TEXT.sub(_EMPTY, low)
    return _PARTS_WORDS.sub(_GAP, low)


def _kept(marked: str) -> str:
    """What is compared of a text of :func:`_marked`: all but the quotes and the other spaces."""
    return _LEFT_ASIDE.sub("", marked)


def _bare(low: str) -> str:
    """A text without its quotes and spaces."""
    return _AROUND.sub("", low)


def _letters(said: str) -> int:
    """How many letters and digits a text has, counted no further than a row has to have."""
    return sum(1 for _ in islice(_LETTER.finditer(said), _ROW_LEAST))


def _between(low: str) -> str:
    """The text of a copy without the brackets at its ends that open or close nothing between
    them: those it was put between, and those of the row it was cut out of."""
    found = [(match.start(), match.group()) for match in _BRACKET.finditer(low)]
    other: dict[int, int] = {}
    opened: list[tuple[int, str]] = []
    open_ = dict.fromkeys("([{", 0)
    for at, char in found:
        if char in open_:
            opened.append((at, char))
            open_[char] += 1
            continue
        while open_[_BRACKETS[char]]:
            begin, kind = opened.pop()
            open_[kind] -= 1
            if kind == _BRACKETS[char]:
                other[begin], other[at] = at, begin
                break
    first = len(low) - len(low.lstrip(" \"'`([{"))
    last = max(first, len(low.rstrip(" \"'`.,)]}")))
    # An empty pair is a value.
    holds = _LETTER.search(low, first, last) is not None
    out = list(low)
    for at, char in found:
        pair = other.get(at)
        if at < first and char in open_:
            away = pair is None or (holds and pair >= last)
        else:
            away = at >= last and char in _BRACKETS and (pair is None or (holds and pair < first))
        if away:
            out[at] = " "
    return "".join(out)


@dataclass
class _Plain:
    """A text as a copy is compared with it: every character of it but for the closed list of
    differences above. A row is a line."""

    raw: str
    low: str
    marked: str
    said: str
    _goes_on: bytes | None = None
    _begins: bytes | None = None
    _keys: dict[str, list[int]] | None = None
    _whole: frozenset[str] | None = None
    _run_on: tuple[str, tuple[int, ...], frozenset[int]] | None = None
    _breaks: tuple[frozenset[str], str] | None = None
    _closed: bytes | None = None

    @classmethod
    def of(cls, text: str, *, thousands: bool = True) -> _Plain:
        return cls._read(_read_out(text), thousands, text)

    @classmethod
    def _read(cls, low: str, thousands: bool, raw: str = "") -> _Plain:
        marked = low
        if thousands:
            marked = _THOUSANDS.sub(lambda match: match.group().replace(",", ""), marked)
        marked = _marked(marked)
        return cls(raw, low, marked, _kept(marked))

    def _of_said(self, marks: bytearray) -> bytes:
        """What ``marks`` says of ``marked``, for the characters of ``said``."""
        return b"".join(
            bytes(marks[kept.start() : kept.end()]) for kept in _KEPT.finditer(self.marked)
        )

    @property
    def goes_on(self) -> bytes:
        """For each character of ``said`` 1 where the number, or the sign, before it goes on
        with it, else 0."""
        if self._goes_on is None:
            marks = bytearray(len(self.marked))
            for pattern in _WHOLES:
                for match in pattern.finditer(self.marked):
                    begin, end = match.span()
                    if pattern is _WHOLES[1] and not _DIGIT.search(match.group()):
                        continue
                    marks[begin + 1 : end] = b"\1" * (end - begin - 1)
            self._goes_on = self._of_said(marks)
        return self._goes_on

    @property
    def begins(self) -> bytes:
        """For each character of ``said`` whether a quoted key begins with it, or a word outside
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
                    kept = [word.span() for word in _KEPT.finditer(part)]
                    if kept:
                        marks[at + kept[0][0]] = _KEY_BEGINS
                        ends[at + kept[-1][1] - 1] = 1
                    at += len(part) + 3
            self._begins, key_ends = self._of_said(marks), self._of_said(ends)
            self._keys, at = {}, -1
            while (at := self._begins.find(_KEY_BEGINS, at + 1)) >= 0:
                key_said = self.said[at : key_ends.find(1, at) + 1]
                self._keys.setdefault(key_said, []).append(at)
        return self._begins

    @property
    def whole(self) -> frozenset[str]:
        """Its rows, with the place they stand at and without."""
        if self._whole is None:
            rows = self.marked.split("\n")
            self._whole = frozenset(
                _kept(one) for row in rows for one in (row, row.partition('": ')[2]) if one
            )
        return self._whole

    def in_whole_rows(self, said: str) -> bool:
        """Whether ``said`` is two rows or more that follow each other, each of them whole, as
        an answer written over several lines is copied. A number ends with its row."""
        if self._run_on is None:
            run: list[str] = []
            at, begins, ends = 0, [], set()
            for row in filter(None, self.said.split("\n")):
                if run and re.match(r"\w|[-+]\d", row) and re.match(r"\w", run[-1][-1]):
                    run.append(_GAP)
                    at += 1
                begins.append(at)
                run.append(row)
                at += len(row)
                ends |= {at, at - (row[-1] in ".,")}
            self._run_on = "".join(run), tuple(begins), frozenset(ends)
        joined, starts, stops = self._run_on
        begin = 0
        for at in starts:
            if at < begin or at + len(said) not in stops:
                continue
            begin = joined.find(said, at)
            if begin == at:
                return True
            if begin < 0:
                return False
        return False

    def parts_a_number(self, at: int) -> bool:
        """Whether a copy that begins or ends at ``at`` parts a number or a sign: "12" of "123",
        "0x40" of "0x4000", "12" of "12.5", "5" of "-5", "= 0" of "!= 0". Letters that run on
        into a digit are parted freely, as in a table of texts with nothing between them."""
        return 0 < at < len(self.said) and self.goes_on[at] == 1

    def ends_value(self, at: int, *, closed: bool) -> bool:
        """Whether a value ends at ``at``, its full stop aside: one a copy ``closed`` with a
        quotation mark has one here too where the row goes on with a comma."""
        at += self.said[at : at + 1] == "."
        after = self.said[at : at + 1]
        if after not in _VALUE_STOPS or not closed or after not in (",", ";"):
            return after in _VALUE_STOPS
        if self._closed is None:
            marks = bytearray(len(self.marked))
            for aside in _LEFT_ASIDE.finditer(self.marked):
                if aside.start() and aside.group().strip():
                    marks[aside.start() - 1] = 1
            self._closed = self._of_said(marks)
        return self._closed[at - 1] == 1

    def next_key(self, part: _Part, at: int, end: int) -> int:
        """Where ``part`` would stand with the first quoted key of its name from ``at`` on, -1
        for nowhere."""
        places = (self._keys or {}).get(part.key, ()) if self.begins else ()
        number = bisect_left(places, at + part.lead)
        if number == len(places) or places[number] + len(part.key) > end:
            return -1
        return places[number] - part.lead

    def end_of(self, part: _Part, at: int, end: int, *, cut: tuple[bool, bool], next_: bool) -> int:
        """Where ``part`` ends between ``at`` and ``end``, -1 for nowhere. It parts no number at
        a side the copy does not say it ``cut``, one that begins with a key begins at that key:
        with ``next_`` at the next one of its name, whose value it is after what was left out.
        And one that ends in the value of a key holds the whole of the value."""
        if next_ and part.key and (key := self.next_key(part, at, end)) >= 0:
            end = min(end, key + len(part.said))
            at = key
        left = _TRIES * (end - at)
        while (at := self.said.find(part.said, at, end)) >= 0:
            stop = at + len(part.said)
            left -= len(part.said)
            if left < 0:
                return -1
            if not cut[0] and self.parts_a_number(at) and self.begins[at] != _KEY_BEGINS:
                # Nor does it begin anywhere else in the same number.
                at = self.goes_on.find(0, at + 1)
                if at < 0:
                    return -1
            elif (
                (not cut[1] and self.parts_a_number(stop))
                or (part.key and self.begins[at + part.lead] == _INNER)
                or (part.value and not cut[1] and not self.ends_value(stop, closed=part.closed))
            ):
                at += 1
            else:
                return stop
        return -1

    def breaks_as(self, copy: str) -> bool:
        """Whether each break ``copy`` writes as a letter is written so here too, or is one
        here: "\\\\temp" is read as a space and "emp", and is not "\\\\nemp"."""
        written = set(_WRITTEN_BREAK.findall(_BACKSLASH.sub(r"\\", copy).lower()))
        if not written:
            return True
        if self._breaks is None:
            raw = _BACKSLASH.sub(r"\\", self.raw).lower()
            here = {*_WRITTEN_BREAK.findall(raw), *(f" {one}" for one in _AFTER_SPACE.findall(raw))}
            self._breaks = frozenset(here), "\n".join(("", *here))
        known, text = self._breaks
        left = [one for one in written if one[1:] and not known & {one, f" {one[1:]}"}]
        # A copy may end inside a word.
        return len(left) <= _CUT_WORDS and all(
            f"\n{one}" in text or f"\n {one[1:]}" in text for one in left
        )


@dataclass(frozen=True)
class _Part:
    """A part of a copy with nothing left out: what is compared of it, the key it begins with
    and how many characters stand before that, and whether it ends in the value of a
    key and closes it with a quotation mark."""

    said: str
    key: str = ""
    lead: int = 0
    value: bool = False
    closed: bool = False

    @classmethod
    def of(cls, low: str, *, thousands: bool, first: bool = True) -> _Part:
        # Beside what was left out stand the marks of what is not copied.
        low = low if first else _LEFT_BESIDE.sub("", low)
        plain = _Plain._read(low, thousands)
        said = plain.said.rstrip(".,")
        key = _FIRST_KEY.match(plain.marked)
        ends_in = plain.marked.rstrip(" .,")
        opens = ends_in.rfind('"', 0, max(len(ends_in) - 1, 0))
        value = _VALUE_ENDS.search(ends_in, max(ends_in.rfind('"', 0, max(opens, 0)), 0))
        ends = value is not None, value is not None and value.group().endswith('"')
        if key is None:
            return cls(said, "", 0, *ends)
        return cls(said, _kept(key.group(2)), len(_kept(key.group(1))), *ends)


@dataclass(frozen=True)
class _Copy:
    """A row as a reader copied it: the ways it is looked for, as one, since a text may hold
    "..." itself, and in the parts left where the copy left something out; and whether it says
    that something stood before and after it. "10,200" is read as one number and as two. No way
    for a number alone. One too short to be a part of a row is ``short`` and held to a whole
    row, and one without a letter or digit ("[]") is ``bare`` and held to a whole answer."""

    ways: tuple[tuple[_Part, ...], ...] = ()
    row: str = ""
    bare: str = ""
    short: str = ""
    cut_before: bool = False
    cut_after: bool = False

    @classmethod
    def of(cls, row: str) -> _Copy:
        # A copy may end inside the brackets of a defanged point.
        low = _CUT_POINT.sub("", _read_out(row).replace("\n", " ").strip())
        if not _letters(low):
            return cls(bare=_bare(low))
        if _BARE_NUMBER.fullmatch(row):
            return cls()
        between = _between(low)
        pieces = _LEFT_OUT.split(between)
        ways: dict[tuple[_Part, ...], None] = {}
        for thousands in (True, False):
            parts = [
                _Part.of(piece, thousands=thousands, first=number == 0)
                for number, piece in enumerate(pieces)
            ]
            letters = [_letters(part.said) for part in parts]
            # Beside what was left out a bracket or a comma says nothing, any other mark does.
            says = [
                part.said.strip(_BESIDE) != "" or _EMPTY_PAIR.search(part.said) is not None
                for part in parts
            ]
            kept = tuple(part for part, said in zip(parts, says, strict=True) if said)
            if sum(letters) < _ROW_LEAST:
                return cls(short=_kept(_marked(low)).strip(",;"))
            ways[(_Part.of(between, thousands=thousands),)] = None
            # Whole rows may each stand in brackets of their own.
            ways[(_Part.of(low, thousands=thousands),)] = None
            if len(pieces) > 1 and (len(kept) == 1 or min(filter(None, letters)) >= _PART_LEAST):
                ways[kept] = None
        return cls(tuple(ways), row, cut_before=not says[0], cut_after=not says[-1])

    def stands_in(self, shown: _Plain) -> bool:
        if self.bare:
            return self.bare == _bare(shown.low)
        if self.short:
            return self.short in shown.whole
        return any(
            self._in_a_row(parts, shown) or (len(parts) == 1 and shown.in_whole_rows(parts[0].said))
            for parts in self.ways
        ) and shown.breaks_as(self.row)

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
_LEFT_BEFORE = re.compile(r"\A\s*(?:\.\.\.+|\u2026)[\s;,]*")
# A clause that only says that there is more.
_FURTHER = re.compile(
    rf"(?:and{_GAP})?\d+{_GAP}further{_GAP}(?:fields?|names?{_GAP}not{_GAP}searched)"
)


def _apart(text: str, mark: str) -> list[str]:
    """``text`` parted at every ``mark`` outside quotes."""
    out, begin = [], 0
    for match in re.finditer(rf"{_QUOTED}|({re.escape(mark)})", text):
        if match.group(1):
            out.append(text[begin : match.start()])
            begin = match.end()
    return [*out, text[begin:]]


def _same(text: str) -> str:
    return _kept(_marked(_read_out(text)))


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
        return cls(_same(opens), tuple(clauses), line.startswith(COUNTED_BY), 2 * len(line))

    def holds(self, copy: str) -> bool:
        """Whether ``copy`` is the line, or whole clauses of it, each with its result: of a
        field with one or more of its counts."""
        # Only the end is free of marks: a name may begin with a point or a comma.
        left = _same(copy).rstrip(".\u2026,;")
        if len(left) > self.most:
            return False
        if self.opens and left.startswith(self.opens):
            left = left[len(self.opens) :].removeprefix(":")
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
            return left[1:] if left[:1] in ("", ";", ",") else None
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
            left = left[len(value) + 1 :]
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
                    said.append(_Said("", counts, most=2 * len(line)))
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


def _opened(row: str) -> tuple[str, ...]:
    """A copy as it is, and without what was written before the row (:data:`_OPENS`)."""
    match = _OPENS.match(row)
    rest = row[match.end() :] if match else row
    return (row, rest) if match and match.group().strip() and rest else (row,)


def _platform_opened(row: str) -> tuple[str, ...]:
    """:func:`_opened`, and without the "..." a clause was copied after."""
    return tuple(
        dict.fromkeys(
            one for part in _opened(row) for one in (part, _LEFT_BEFORE.sub("", part, count=1))
        )
    )


def row_stands(row: str, shown: str) -> bool:
    """Whether ``row``, as a reader copied it, stands in the text of an entry it was ``shown``:
    in one row of it, and the parts of one with "..." in it in order.

    Every character of the row is compared but for what cannot change what it says: the kind of
    quotation mark; white space and line breaks, though not a space between two words; an escape
    written or undone; letter case; a full stop or a comma at the end; a bullet, a number or the
    label of the entry before it; a bracket at an end that the copy opens or closes alone, or
    was put in; one sign in two spellings, a defanged address, and the thousands of a number.
    Any other mark of the row, an empty value among them, stands in the copy or the copy does
    not stand.

    A copy may end inside a word, but not inside a number, a sign or the value of a key it closes,
    unless it says with "..." that it was cut there. One of fewer than five letters and digits
    stands only as a whole row, and one without any ("[]") only as the whole of what was shown.
    Two rows or more copied as one stand where they follow each other and each is whole.

    A line the platform says of the entry stands too, whole or by whole clauses with their
    result: :func:`platform_says` tells it from a row."""
    return bool(_standing(row, "", {"shown": _Text.of(shown)})[0])


# The characters of an object shown whole for a row of it, of one of its plain fields beside the
# row where the object is longer, and of an answer looked through for either.
_OBJECT_CHARS = 3_000
_PLAIN_CHARS = 300
_LOOKED_THROUGH = 1_000_000


def whole_object(row: str, answer: str) -> str:
    """The object of an ``answer`` that ``row`` was copied from, whole: the largest one of
    :data:`_OBJECT_CHARS` at most, so that a field which limits what the row says is read with
    it. Of a longer one its short fields and lists, with what each other field holds told beside
    its name, and "" where there is no object to give."""
    node = _parsed(answer) if len(answer) <= _LOOKED_THROUGH else None
    ways = [way for way in dict.fromkeys((row, row.partition('": ')[2])) if way.strip()]

    def _holds(text: str) -> bool:
        return any(row_stands(way, text) for way in ways)

    if node is None or not _holds(_dumped(node)):
        return ""
    last: dict[str, Any] = {}
    for _depth in range(_DEEPEST):
        if not isinstance(node, (dict, list)):
            break
        if isinstance(node, dict):
            if _short_of(said := _dumped(node)) and _holds(said):
                return said
            last = node
        inside = node.values() if isinstance(node, dict) else node
        held = (one for one in inside if isinstance(one, (dict, list)) and one)
        node = next((one for one in held if _holds(_dumped(one))), None)
    short = {
        key
        for key, value in last.items()
        if not isinstance(value, dict)
        and len(_dumped(value) if isinstance(value, list) else str(value)) <= _PLAIN_CHARS
    }
    plain = {key for key in short if not isinstance(last[key], list)}
    # Too many short lists give way to what is told of them.
    for kept in dict.fromkeys(map(frozenset, (short, plain))):
        said = _dumped({key: last[key] if key in kept else _told_of(last[key]) for key in last})
        if kept and _short_of(said):
            return said
    said = _dumped(
        {key: last[key] for key in last if key in plain}
        | {"left out here": f"{len(last) - len(plain)} fields"}
    )
    return said if plain and _short_of(said) else ""


def _told_of(value: Any) -> str:
    """What stands for a field that is too long to be shown: how much it holds. No word of it
    denies anything, as the row it stands in may be cited."""
    if isinstance(value, (dict, list)):
        return f"{len(value)} {'items' if isinstance(value, list) else 'fields'}, left out here"
    return f"{len(str(value))} characters, left out here"


def list_sizes(answer: str, rows: Collection[str], counted: Collection[str]) -> set[int]:
    """How many items the lists of an ``answer`` hold that may bear out a count: the innermost
    one each of ``rows`` was copied from, and each list or object whose key names one of the
    things ``counted``. The size of any other says nothing of what a sentence counts."""
    whole = _parsed(answer) if len(answer) <= _LOOKED_THROUGH else None
    out: set[int] = set()
    left: list[tuple[str, Any]] = [("", whole)]
    while left:
        key, node = left.pop()
        if isinstance(node, (dict, list)):
            if key and counted and said_of(_KEY_WORDS.sub(" ", key)).count(counted):
                out.add(len(node))
            left.extend(node.items() if isinstance(node, dict) else (("", one) for one in node))
    for row in rows:
        node, size = whole, 0
        for _depth in range(_DEEPEST):
            if isinstance(node, list):
                size = len(node)
            inside = node.values() if isinstance(node, dict) else node
            held = (one for one in inside or () if isinstance(one, (dict, list)) and one)
            node = next((one for one in held if row_stands(row, _dumped(one))), None)
            if node is None:
                break
        if size:
            out.add(size)
    return out


# What joins the words of a key: "processStarted", "process_started".
_KEY_WORDS = re.compile(r"[\W_]+|(?<=[a-z])(?=[A-Z])")


def _short_of(said: str) -> bool:
    return 0 < len(said) <= _OBJECT_CHARS


def platform_says(row: str, shown: str) -> bool:
    """Whether ``row`` stands in ``shown`` only as what the platform counted or searched in the
    entry: it says what the platform found of the entry, and is no row of it."""
    return _standing(row, "", {"shown": _Text.of(shown)})[1]


def _standing(row: str, named: str, texts: Mapping[str, _Text]) -> tuple[str, bool]:
    """The entry ``row`` stands in, the one ``named`` first, ``""`` for none, and whether only
    as what the platform says of it."""
    found = ENTRY_ID_RE.search(named)
    first = found.group().lower() if found else named.strip().lower()
    order = [key for key in dict.fromkeys((first, *texts)) if key in texts]
    for copy in map(_Copy.of, _opened(row)):
        for key in order:
            if copy.stands_in(texts[key].rows):
                return key, False
    for said in _platform_opened(row):
        for key in order:
            if texts[key].says(said):
                return key, True
    return "", False
