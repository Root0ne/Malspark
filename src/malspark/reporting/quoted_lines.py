"""The line a claim quotes beside an entry's id, compared with what the run holds of it.

An analyst quotes the line of an entry its claim rests on (``[ev_0002] "MaxRetries = 5"``).
Each such quotation is looked for in the entry it is written beside, as the entry's answer
and pages were handed to the analyst and as the ledger stores it, and else in the triage
pack the run's entries give, which is how an analyst is shown an entry the platform read.
The pack as one analyst's prompt held it is not kept: what is searched is the whole pack
of the same entries. The result is recorded beside the claim (``ClaimInForceRow
.quoted_lines``) and printed in the evidence bundle; it asks nothing and decides nothing.

Letters and digits decide, in either case: spacing, punctuation and escapes are how a
text is written down. A quotation is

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
_PARTS_RE = re.compile(rf"{_LEFT_OUT_RE.pattern}|[;{{}}\n]|(?<!\\)\\+n")
# An escape a JSON text writes: of characters by their numbers (two for one beyond the first
# 65,536), or of white space or a mark.
_NUMBERED_RE = re.compile(r"(?:(?<!\\)\\+u[0-9a-fA-F]{4})+")
_ESCAPED_RE = re.compile(r"(?<!\\)\\+[nrt]")
_WORD_RE = re.compile(r"[^\W_]+")
# A word of a line, a number with its points as one.
_WORD_OR_NUMBER_RE = re.compile(r"\d++(?:\.\d++)++|[^\W_]+")
# The commas a number is grouped with ("1,048,576").
_GROUPED_RE = re.compile(r"(?<![\d.,])\d{1,3}(?:,\d{3})++(?![\d,])")
_MAY_BE_GROUPED_RE = re.compile(r"\d{4}|\d,\d{3}")
# A word that is a number in hexadecimal: written with its "0x", or of its digits, with a
# decimal one and a letter among them.
_HEX_RE = re.compile(r"0x[0-9a-f]+|(?=[a-f]*\d)(?=\d*[a-f])[0-9a-f]+")
# What marks the ends of numbers in a text read by its letters and digits: no letter or digit.
_OPEN, _CLOSE, _GAP, _POINT = "\x01", "\x02", "\x03", "\x04"
_MARKS = str.maketrans("", "", _OPEN + _CLOSE + _GAP + _POINT)
# What stands beside a place inside a number: a digit, its point, or the rest of a hexadecimal
# one up to its mark, which is read no further than the longest digest is written.
_GOES_BACK_RE = re.compile(rf"(?:[\d{_POINT}]|{_OPEN}[0-9a-fx]*)\Z")
_GOES_ON_RE = re.compile(rf"[\d{_POINT}]|[0-9a-fx]*{_CLOSE}")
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


def _ungrouped(text: str) -> str:
    return _GROUPED_RE.sub(lambda m: m[0].replace(",", ""), text)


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
        if not (first and _GOES_BACK_RE.search(text[max(found - _LONGEST_NUMBER, 0) : found])) and (
            not (last and _GOES_ON_RE.match(text, end, end + _LONGEST_NUMBER))
        ):
            return end
        found = text.find(part, found + 1)
    return -1


@dataclass
class _Searched:
    """One text, read once: its letters and digits, and its lines' words when asked."""

    text: str
    _bare: dict[bool, str] = field(default_factory=dict)
    _lines: list[list[str]] | None = None

    def bare(self, *, ungrouped: bool = False) -> str:
        if ungrouped not in self._bare:
            self._bare[ungrouped] = _bare(_ungrouped(self.text) if ungrouped else self.text)
        return self._bare[ungrouped]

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
            parts.append(_Part(bare, opened and text[0].isalnum(), closes and text[-1].isalnum()))
        if mark is not None:
            at, opened = mark.end(), closes
    return parts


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


def _found_in(searched: list[_Searched], quoted: str) -> str:
    """How the ``searched`` texts hold ``quoted``, or ``""``."""
    whole = _bare(quoted)
    if any(_end_of(whole, text.bare()) >= 0 for text in searched):
        return FOUND
    if _MAY_BE_GROUPED_RE.search(quoted):
        whole = _bare(_ungrouped(quoted))
        if any(_end_of(whole, text.bare(ungrouped=True)) >= 0 for text in searched):
            return FOUND
    parts = _parts_of(quoted)
    if any(_length(part.bare) >= _PART_FLOOR for part in parts) and (
        len(parts) > 1 or _LEFT_OUT_RE.search(quoted)
    ):
        if any(_in_order(parts, text.bare()) for text in searched):
            return FOUND_SHORTENED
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
            self._held[entry_id] = [_Searched(part) for part in self.entries.parts_of(entry_id)]
        return self._held[entry_id]

    def _of_the_pack(self) -> list[_Searched]:
        if self.pack and not self._pack:
            self._pack.append(_Searched(self.pack))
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
