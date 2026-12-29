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

* **found** where its letters and digits stand in one run in a text searched;
* **found shortened** where it leaves words out: the parts its own ellipses, semicolons,
  braces and line breaks cut it into stand in their order in one text, or its words do in one line;
* **not found** otherwise, which says of these texts alone that they do not hold it;
* **not compared** where the run holds no text for the entry, or not the whole of it and
  the rest does not hold the line, or where the quotation is too short to tell.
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
NOT_FOUND = "not found"
NOT_COMPARED = "not compared"

# The letters and digits a quotation, and a part of one, needs to be told from others.
_LINE_FLOOR = 6
_PART_FLOOR = 4
# What an analyst writes where it leaves words out, and where one statement or line of it
# ends: what stood between it and the next may be left out with no sign.
_LEFT_OUT_RE = re.compile(r"\.{3,}|…")
_PARTS_RE = re.compile(rf"{_LEFT_OUT_RE.pattern}|[;{{}}\n]|\\+n")
# An escape a JSON text writes: of a character by its number, or of white space or a mark.
_NUMBERED_RE = re.compile(r"\\+u00([0-9a-f]{2})")
_ESCAPED_RE = re.compile(r"\\+[nrt]")
_WORD_RE = re.compile(r"[^\W_]+")
# Where a line of an answer ends: a line break, or the end of a record.
_LINE_ENDS_RE = re.compile(r"\n|\\+n|[}\]]")
# A line longer than this holds the words of any sentence somewhere.
_LONGEST_LINE = 2_000


def _words(text: str) -> list[str]:
    lowered = _NUMBERED_RE.sub(lambda m: chr(int(m[1], 16)), text.casefold())
    return _WORD_RE.findall(_ESCAPED_RE.sub(" ", lowered))


def _bare(text: str) -> str:
    return "".join(_words(text))


@dataclass
class _Searched:
    """One text, read once: its letters and digits, and its lines' words when asked."""

    text: str
    _bare: str | None = None
    _lines: list[list[str]] | None = None

    def bare(self) -> str:
        if self._bare is None:
            self._bare = _bare(self.text)
        return self._bare

    def lines(self) -> list[list[str]]:
        if self._lines is None:
            self._lines = [
                words
                for line in _LINE_ENDS_RE.split(self.text)
                if len(line) <= _LONGEST_LINE and (words := _words(line))
            ]
        return self._lines


def _in_order(parts: list[str], text: str) -> bool:
    at = 0
    for part in parts:
        found = text.find(part, at)
        if found < 0:
            return False
        at = found + len(part)
    return True


def _words_in_order(wanted: list[str], line: list[str]) -> bool:
    rest = iter(line)
    return all(word in rest for word in wanted)


@dataclass
class LinesRead:
    """The quoted lines of a report's claims, read against ``entries`` and the ``pack``."""

    entries: EntryTexts
    pack: str = ""
    _held: dict[str, list[_Searched]] = field(default_factory=dict, repr=False)
    _pack: list[_Searched] = field(default_factory=list, repr=False)

    def _searched(self, entry_id: str) -> list[_Searched]:
        """The texts of one entry, then the pack, each read once for every claim."""
        if entry_id not in self._held:
            self._held[entry_id] = [_Searched(part) for part in self.entries.parts_of(entry_id)]
        if self.pack and not self._pack:
            self._pack.append(_Searched(self.pack))
        return [*self._held[entry_id], *self._pack]

    def state_of(self, entry_id: str, quoted: str) -> str:
        """Whether the line quoted beside ``entry_id`` stands in the texts searched for it."""
        whole = _bare(quoted)
        if len(whole) < _LINE_FLOOR or not self.entries.has_text(entry_id):
            return NOT_COMPARED
        searched = self._searched(entry_id)
        if any(whole in text.bare() for text in searched):
            return FOUND
        parts = [bare for part in _PARTS_RE.split(quoted) if (bare := _bare(part))]
        if any(len(part) >= _PART_FLOOR for part in parts) and len(parts) > 1:
            if any(_in_order(parts, text.bare()) for text in searched):
                return FOUND_SHORTENED
        words = _words(_LEFT_OUT_RE.sub(" ", quoted))
        if len(words) > 2 and any(
            _words_in_order(words, line) for text in searched for line in text.lines()
        ):
            return FOUND_SHORTENED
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
