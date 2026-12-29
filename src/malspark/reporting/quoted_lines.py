"""The line a claim quotes beside an entry's id, compared with what the run holds of it.

An analyst quotes the line of an entry its claim rests on (``[ev_0002] "MaxRetries = 5"``).
Each such quotation is looked for in the entry it is written beside, as the entry's answer
and pages were handed to the analyst and as the ledger stores it, and else in the triage
pack the run's entries give, which is how an analyst is shown an entry the platform read.
The pack as one analyst's prompt held it is not kept: what is searched is the whole pack
of the same entries. The result is recorded beside the claim (``ClaimInForceRow
.quoted_lines``) and printed in the evidence bundle; it asks nothing and decides nothing.

Letters and digits decide, in either case: spacing, punctuation, escapes and defanging are
how a text is written down, and so are the grouping of a number, the space before its unit
and those between the bytes of a dump, where nothing else can be meant. A quotation is

* **found** where its letters and digits stand in one run in a text searched, each number
  of it as a whole one there: "= 5" is not in "= 50", nor "0x40" in "0x4000";
* **found shortened** where it leaves words out: the parts its own ellipses, semicolons,
  braces and line breaks cut it into stand in their order in one text, or its words do in one line;
* **not found** otherwise, which says of these texts alone that they do not hold it;
* **not compared** where the run holds no text for the entry, or not the whole of it and
  the rest does not hold the line, or where the quotation is too short to tell.

The entry is asked first. What it does not hold and the pack does is said to stand
**only in the triage pack**, whose line may be another entry's.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from malspark.analysis.evidence_quotes import quoted_of_entries
from malspark.analysis.stated_absence import stated_absences

if TYPE_CHECKING:
    from malspark.pipeline.validation import EntryTexts

FOUND = "found"
FOUND_SHORTENED = "found shortened"
# Behind either of the two, where the entry cited does not hold the line and the pack does.
ONLY_IN_THE_PACK = " only in the triage pack"
NOT_FOUND = "not found"
NOT_COMPARED = "not compared"

# The letters and digits a quotation, and a part of one, needs to be told from others.
_LINE_FLOOR = 6
_PART_FLOOR = 4
# What an analyst writes where it leaves words out, and where one statement or line of it
# ends: what stood between it and the next may be left out with no sign.
_LEFT_OUT_RE = re.compile(r"\.{3,}|…")
# An ellipsis also cuts the number a space or a bracket keeps from it ("a1b2c3d4 [...]"),
# where that is long enough to be a piece of one: "= 5 ..." quotes a 5.
_CUT_NUMBER_RE = re.compile(r"(?:0x)?[0-9a-f]{6,}", re.IGNORECASE)
_CUT_BEFORE_RE = re.compile(r"[\s\])>]+[0-9a-f]{6,}+(?![^\W_])", re.IGNORECASE)
_PARTS_RE = re.compile(rf"{_LEFT_OUT_RE.pattern}|[;{{}}\n]|(?<!\\)\\+n")
# An escape a JSON text writes: of characters by their numbers (two for one beyond the first
# 65,536), or of white space or a mark.
_NUMBERED_RE = re.compile(r"(?:(?<!\\)\\+u[0-9a-fA-F]{4})+")
_ESCAPED_RE = re.compile(r"(?<!\\)\\+[nrt]")
_WORD_RE = re.compile(r"[^\W_]+")
# A word of a line, a number with its points as one.
_WORD_OR_NUMBER_RE = re.compile(r"\d++(?:\.\d++)++|[^\W_]+")
# A number grouped by commas, underscores, spaces or points ("1,048,576"). One space or
# point is no grouping: it stands between two numbers, or in a fraction.
_GROUPED_RE = re.compile(
    r"(?<![\d.,])\d{1,3}(?:,\d{3})++(?![\d,])"
    r"|(?<![\w.,])\d{1,3}(?:_\d{3})++(?![\d_])"
    r"|(?<![\w.,])(?<!\d )\d{1,3}(?: \d{3}){2,}+(?! ?\d|[.,]\d)"
    r"|(?<![\w.,])\d{1,3}(?:\.\d{3}){2,}+(?!\.?\d)"
)
# What names a number with points as a version, right before it.
_VERSION_BEFORE_RE = re.compile(r"(?:\bv|ver|version)[\W_]{0,6}\Z", re.IGNORECASE)
# The space between a number and a unit that reads as a digit of a hexadecimal one ("512 B").
_UNIT_APART_RE = re.compile(r"(?<=\d) (?=[a-f]{1,2}(?![^\W_]))", re.IGNORECASE)
_MAY_BE_GROUPED_RE = re.compile(r"\d{4}|\d[,_ .]\d{3}")
_HAS_A_UNIT_RE = re.compile(r"\d ?[a-f]{1,2}(?![^\W_])", re.IGNORECASE)
# Three bytes or more in hexadecimal, apart and joined.
_BYTES_APART_RE = re.compile(
    r"(?<![^\W_])[0-9a-f]{2}(?: {1,2}[0-9a-f]{2}){2,}(?![^\W_])", re.IGNORECASE
)
_BYTES_JOINED_RE = re.compile(r"(?<![^\W_])(?:[0-9a-f]{2}){3,}+(?![^\W_])", re.IGNORECASE)
# A word that is a number in hexadecimal: written with its "0x", or of its digits, with a
# decimal one and a letter among them.
_HEX_RE = re.compile(r"0x[0-9a-f]+|(?=[a-f]*\d)(?=\d*[a-f])[0-9a-f]+")
# What marks the ends of numbers in a text read by its letters and digits: no letter or digit.
_OPEN, _CLOSE, _GAP, _POINT = "\x01", "\x02", "\x03", "\x04"
_MARKS = str.maketrans("", "", _OPEN + _CLOSE + _GAP + _POINT)
# What a place inside a number is followed by: the rest of the number's digits and points, or
# of a hexadecimal one up to its mark, which is read no further than the longest digest is
# written.
_DIGITS_RE = re.compile(rf"[\d{_POINT}]*+")
_REST_OF_HEX_RE = re.compile(rf"[0-9a-fx]*+{_CLOSE}")
_LONGEST_NUMBER = 130
# Where a line of an answer ends: a line break, or the end of a record.
_LINE_ENDS_RE = re.compile(r"\n|(?<!\\)\\+n|[}\]]")
# A line longer than this holds the words of any sentence somewhere.
_LONGEST_LINE = 2_000


def _by_its_number(match: re.Match[str]) -> str:
    units = re.split(r"\\+u", match[0])[1:]
    return bytes.fromhex("".join(units)).decode("utf-16-be", "replace")


def _plain(text: str) -> str:
    """``text`` in small letters, its escapes read."""
    return _ESCAPED_RE.sub(" ", _NUMBERED_RE.sub(_by_its_number, text).casefold())


def _words(text: str) -> list[str]:
    return _WORD_OR_NUMBER_RE.findall(_plain(text))


def _bare(text: str) -> str:
    """The letters and digits of ``text`` in one run, with a mark where the spacing or the
    punctuation left out kept a number from the next, and on both sides of a hexadecimal one."""
    out: list[str] = []
    plain, last, stop = _plain(text), "", 0
    for found in _WORD_RE.finditer(plain):
        word = found[0]
        if last.isdecimal() and word[0].isdecimal():
            out.append(_POINT if plain[stop : found.start()] == "." else _GAP)
        out.append(f"{_OPEN}{word}{_CLOSE}" if _HEX_RE.fullmatch(word) else word)
        last, stop = word[-1], found.end()
    return "".join(out)


def _without_its_groups(match: re.Match[str]) -> str:
    """A grouped number as one, but an address or a version as written."""
    said = match[0]
    if "." in said:
        address = said.count(".") == 3 and all(int(part) < 256 for part in said.split("."))
        before = match.string[max(match.start() - 16, 0) : match.start()]
        if address or _VERSION_BEFORE_RE.search(before):
            return said
    return re.sub(r"\D", "", said)


def _ungrouped(text: str) -> str:
    return _GROUPED_RE.sub(_without_its_groups, text)


def _with_its_units(text: str) -> str:
    """:func:`_ungrouped`, and each unit written beside its number."""
    return _UNIT_APART_RE.sub("", _ungrouped(text))


# How a quotation and the texts are both written before they are compared.
_Written = Callable[[str], str]


def _refanged(text: str) -> str:
    from malspark.pipeline.validation import _refanged as refanged

    return refanged(text)


def _length(bare: str) -> int:
    return len(bare.translate(_MARKS))


def _end_of(
    part: str, text: str, at: int = 0, *, cut_before: bool = False, cut: bool = False
) -> int:
    """Where ``part`` ends in ``text``, looked for from ``at``, both as :func:`_bare` writes
    them; ``-1`` where it does not stand there. No number of ``text`` may go on past an end of
    it ("1.2" in "1.23", in "1.2.3" or in "0x1.2"), but where the quotation shows that it is
    ``cut_before`` or ``cut`` there."""
    if cut_before:
        part = part.removeprefix(_OPEN)
    if cut:
        part = part.removesuffix(_CLOSE)
    first = not cut_before and part[:1].isdecimal()
    last = not cut and part[-1:].isdecimal()
    found = text.find(part, at)
    while found >= 0:
        end = found + len(part)
        # Inside a number no other place of it is one to look at: the search goes on behind it.
        if first and (past := _number_around(text, found)):
            found = text.find(part, past)
        elif last and (past := _rest_of_number(text, end)):
            found = text.find(part, max(found + 1, past - len(part)))
        else:
            return end
    return -1


def _number_around(text: str, at: int) -> int:
    """Where the next number may start, where ``at`` stands inside one of ``text``, else 0."""
    before = text[at - 1 : at]
    if before.isdecimal() or before == _POINT:
        return max(at + 1, _DIGITS_RE.match(text, at).end())  # type: ignore[union-attr]
    opened = text.rfind(_OPEN, max(at - _LONGEST_NUMBER, 0), at)
    # Between its marks a hexadecimal number holds nothing but its digits.
    if opened < 0 or text.find(_CLOSE, opened, at) >= 0:
        return 0
    close = text.find(_CLOSE, at, opened + _LONGEST_NUMBER)
    return close if close >= 0 else opened + _LONGEST_NUMBER + 1


def _rest_of_number(text: str, end: int) -> int:
    """The first place behind ``end`` no number of ``text`` goes on from, where one goes on
    from ``end``, else 0."""
    digits = _DIGITS_RE.match(text, end)
    if digits is not None and digits.end() > end:
        return digits.end()
    rest = _REST_OF_HEX_RE.match(text, end, end + _LONGEST_NUMBER)
    return rest.end() if rest else 0


@dataclass
class _Searched:
    """One text, read once: its letters and digits, and its lines' words when asked."""

    text: str
    _bare: dict[_Written, str] = field(default_factory=dict)
    _lines: list[list[str]] | None = None

    def bare(self, written: _Written = str) -> str:
        """The letters and digits of the text as ``written``, read once."""
        if written not in self._bare:
            text = written(self.text)
            same = written is not str and text == self.text
            self._bare[written] = self.bare() if same else _bare(text)
        return self._bare[written]

    def lines(self) -> list[list[str]]:
        if self._lines is None:
            self._lines = [
                words
                for line in _LINE_ENDS_RE.split(self.text)
                if len(line) <= _LONGEST_LINE and (words := _words(line))
            ]
        return self._lines


@dataclass(frozen=True)
class _Part:
    """One part of a quotation that leaves words out, and whether its ellipsis cuts a word there."""

    bare: str
    cut_before: bool
    cut: bool


def _parts_of(quoted: str) -> list[_Part]:
    parts: list[_Part] = []
    at, opened = 0, False
    for mark in (*_PARTS_RE.finditer(quoted), None):
        text = quoted[at : mark.start() if mark else len(quoted)]
        closes = mark is not None and _LEFT_OUT_RE.fullmatch(mark[0]) is not None
        if bare := _bare(text):
            cut_before = opened and (text[0].isalnum() or _CUT_BEFORE_RE.match(text) is not None)
            cut = closes and (text[-1].isalnum() or _cut_behind(text))
            parts.append(_Part(bare, cut_before, cut))
        if mark is not None:
            at, opened = mark.end(), closes
    return parts


def _cut_behind(text: str) -> bool:
    """Whether ``text`` ends in a number an ellipsis behind a space or a bracket cuts."""
    kept = text.rstrip(" \t\n\r[(<")
    number = len(kept)
    while number and kept[number - 1].isalnum():
        number -= 1
    return _CUT_NUMBER_RE.fullmatch(kept, number) is not None


def _in_order(parts: list[_Part], text: str) -> bool:
    at = 0
    for part in parts:
        at = _end_of(part.bare, text, at, cut_before=part.cut_before, cut=part.cut)
        if at < 0:
            return False
    return True


def _words_in_order(wanted: list[str], line: list[str]) -> bool:
    rest = iter(line)
    return all(word in rest for word in wanted)


def _ways_to_write(quoted: str) -> list[tuple[str, _Written]]:
    """``quoted``, and the other ways its numbers are written down, each with how the texts
    it is looked for in are written."""
    ways: list[tuple[str, _Written]] = [
        (quoted, str),
        (_BYTES_APART_RE.sub(lambda m: m[0].replace(" ", ""), quoted), str),
        (_BYTES_JOINED_RE.sub(lambda m: " ".join(re.findall("..", m[0])), quoted), str),
    ]
    if _MAY_BE_GROUPED_RE.search(quoted):
        ways.append((_ungrouped(quoted), _ungrouped))
    if _HAS_A_UNIT_RE.search(quoted):
        ways.append((_with_its_units(quoted), _with_its_units))
    return list(dict.fromkeys(ways))


def _found_in(searched: list[_Searched], quoted: str) -> str:
    """How the ``searched`` texts hold ``quoted``, or ``""``."""
    quoted = _refanged(quoted)
    ways = _ways_to_write(quoted)
    for way, written in ways:
        whole = _bare(way)
        if any(_end_of(whole, text.bare(written)) >= 0 for text in searched):
            return FOUND
    for way, written in ways:
        parts = _parts_of(way)
        if (
            any(_length(part.bare) >= _PART_FLOOR for part in parts)
            and (len(parts) > 1 or _LEFT_OUT_RE.search(way))
            and any(_in_order(parts, text.bare(written)) for text in searched)
        ):
            return FOUND_SHORTENED
    # Bytes written as one number are one word: a line that holds each of them somewhere
    # does not hold the number.
    words = _words(_LEFT_OUT_RE.sub(" ", quoted))
    if len(words) > 2 and any(
        _words_in_order(words, line) for text in searched for line in text.lines()
    ):
        return FOUND_SHORTENED
    return ""


@dataclass
class LinesRead:
    """The quoted lines of a report's claims, read against ``entries`` and the ``pack``."""

    entries: EntryTexts
    pack: str = ""
    _held: dict[str, list[_Searched]] = field(default_factory=dict, repr=False)
    _pack: list[_Searched] = field(default_factory=list, repr=False)

    def _of_the_entry(self, entry_id: str) -> list[_Searched]:
        """The texts of one entry, each read once for every claim."""
        if entry_id not in self._held:
            self._held[entry_id] = [
                _Searched(_refanged(part)) for part in self.entries.parts_of(entry_id)
            ]
        return self._held[entry_id]

    def _of_the_pack(self) -> list[_Searched]:
        if self.pack and not self._pack:
            self._pack.append(_Searched(_refanged(self.pack)))
        return self._pack

    def state_of(self, entry_id: str, quoted: str) -> str:
        """Whether the line quoted beside ``entry_id`` stands in the texts searched for it."""
        if _length(_bare(quoted)) < _LINE_FLOOR or not self.entries.has_text(entry_id):
            return NOT_COMPARED
        if state := _found_in(self._of_the_entry(entry_id), quoted):
            return state
        if state := _found_in(self._of_the_pack(), quoted):
            return state + ONLY_IN_THE_PACK
        return NOT_COMPARED if entry_id in self.entries.partial else NOT_FOUND

    def of(self, evidence_ref: str) -> list[tuple[str, str]]:
        """Each quoted line of one claim's evidence, as its entry's id and what was found.

        An entry cited for what is not in it (``NOT IN:``) quotes no deciding line.
        """
        absent = stated_absences(evidence_ref) or frozenset()
        return [
            (entry_id, self.state_of(entry_id, quoted))
            for entry_id, quoted in quoted_of_entries(evidence_ref)
            if entry_id not in absent
        ]
