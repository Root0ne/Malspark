"""Where an evidence line quotes an entry: text that is the entry's, not the analyst's.

A claim's evidence line names an entry and quotes the line of it the claim
rests on (``[ev_0002] "MaxRetries (REG_DWORD) = 5"``). What stands in the
quotation is what a tool or the sample wrote: "not found" in it denies nothing
the analyst claims. Every reader that asks what the analyst says reads the line
without its quotations.

A quotation may be of any length, go over a line break, hold quotation marks of
its own (a command line, a wide string of a decompiler) or lack its closing
mark. It never goes past a bracketed entry id, so no citation is read as quoted.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from malspark.schemas.evidence import ENTRY_ID_RE

# Where one entry's part of a line begins: a quotation ends before it.
_CITED_RE = re.compile(r"\[(?=\s{0,8}" + ENTRY_ID_RE.pattern + r")", ENTRY_ID_RE.flags)
# A mark, but none that is a character or a string literal of quoted code: '"', '\"', "\"".
_NO_CHARACTER = r"(?:(?<!')(?<!'\\)|(?!.'))(?:(?<!\"\\)|(?!.\"))"
_MARK_RE = re.compile(_NO_CHARACTER + r"[\"“”`]")
_STRAIGHT_RE = re.compile(_NO_CHARACTER + r'"')
_BACKTICK_RE = re.compile(_NO_CHARACTER + r"`")
# What stands before a mark that opens, beside white space and the text's start.
_BEFORE_AN_OPENING = frozenset("([{<=,;:|")
# What follows a mark that closes: its sentence's punctuation and then white
# space or the part's end, or a dash.
_ENDS_RE = re.compile(r"[.,;:!?)\]}>*…]*+(?:\s|\Z)|[—–]")
# The prefix of a string literal, a word of its own right before the mark: L"Load", f"{x}".
_LITERAL_RE = re.compile(r"(?<![^\W_])(?<![\"\\])(?:(?:u8|[LuU])?R?|(?i:f|b|r|fr|rf|br|rb))\Z")
# What stands after an argument, an element or a value of a line of code.
_AFTER_A_LITERAL = frozenset(",;)]}")


def _opens(text: str, at: int, begin: int, end: int, open_marks: list[int]) -> bool:
    """Whether the straight mark at ``at`` opens a quotation rather than closes one.

    A quoted line of code ends in any character, so what follows a mark is read
    before what precedes it: a mark that ends its sentence, or stands before
    white space, closes the one that is open. ``"f("; ")"`` holds a literal that
    begins so: the next mark closes it.
    """
    after = text[at + 1] if at + 1 < end else " "
    before = text[at - 1] if at > begin else " "
    leads = before.isspace() or before in _BEFORE_AN_OPENING
    if not open_marks:
        return leads or after.isalnum() or not (before.isalnum() or after.isspace())
    if len(open_marks) > 1 and after in _AFTER_A_LITERAL:
        return False
    # No literal begins inside another: in "a b"" the b is a word.
    prefixed = (
        len(open_marks) == 1
        and before.isalnum()
        and _LITERAL_RE.search(text[max(begin, at - 4) : at]) is not None
    )
    if _ENDS_RE.match(text, at + 1, end):
        closes = _STRAIGHT_RE.search(text, at + 1, end) if prefixed or before in "([{," else None
        at_end = closes.end() if closes is not None else end
        return at_end < end and text[at_end] in _AFTER_A_LITERAL
    if leads or prefixed or after.isalnum():
        return True
    # A quotation that begins with one of its own: ""%s" -k".
    return open_marks[-1] == at - 1 and after not in '".,;:!?)]}'


def _in_a_part(text: str, begin: int, end: int) -> list[tuple[int, int]]:
    """The outermost quotations of ``text[begin:end]``, in order; one pass over its marks."""
    straight: list[int] = []
    curly: list[int] = []
    pairs: list[tuple[int, int]] = []
    past = begin
    for found in _MARK_RE.finditer(text, begin, end):
        at, mark = found.start(), found.group()
        # A code span holds any mark, and a straight quotation any other one.
        if at < past or (straight and mark != '"'):
            continue
        if mark == "`":
            closes = _BACKTICK_RE.search(text, at + 1, end)
            if closes is None:
                # A lone backtick is no cut quotation, and none follows it.
                continue
            past = closes.end()
            pairs.append((at, past))
        elif mark == "“":
            curly.append(at)
        elif mark == "”":
            if curly:
                pairs.append((curly.pop(), at + 1))
        elif _opens(text, at, begin, end, straight):
            straight.append(at)
        elif straight:
            pairs.append((straight.pop(), at + 1))
    # A mark read as opening before punctuation, which none closes, closed the
    # one before it: "x =",not seen.
    cut: list[int] = []
    for at in straight:
        if cut and at + 1 < end and not text[at + 1].isalnum():
            pairs.append((cut.pop(), at + 1))
        else:
            cut.append(at)
    # One no mark closes is cut: what follows it on its line is the entry's.
    line_end = -1
    for at in sorted([*cut, *curly]):
        if line_end < at:
            line_end = text.find("\n", at, end)
            line_end = end if line_end < 0 else line_end
        pairs.append((at, line_end))
    out: list[tuple[int, int]] = []
    for start, stop in sorted(pairs):
        if out and start < out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], stop))
        else:
            out.append((start, stop))
    return out


def quotations(text: str) -> list[tuple[int, int]]:
    """Where each quotation of an evidence line begins and ends, marks included, in order."""
    cuts = [0, *(found.start() for found in _CITED_RE.finditer(text)), len(text)]
    return [
        span
        for begin, end in zip(cuts, cuts[1:], strict=False)
        for span in _in_a_part(text, begin, end)
    ]


_CLOSING_MARKS = frozenset('"`”')
# What joins an entry's id to its quotation, and one quotation of it to the next.
_ID_BEFORE_RE = re.compile(
    r"(?:" + ENTRY_ID_RE.pattern + r")\s{0,4}\]?[\s:=,–—-]{0,4}\Z", ENTRY_ID_RE.flags
)
_JOINS_RE = re.compile(r"[\s,;]{0,4}(?:and\s{1,4})?")


def _follows_an_id(text: str, start: int, last: int) -> bool:
    """Whether the quotation at ``start`` is of the entry whose id, or quotation, is before it."""
    if last >= 0 and _JOINS_RE.fullmatch(text, last, start):
        return True
    return _ID_BEFORE_RE.search(text[max(0, start - 60) : start]) is not None


def without_quotations(text: str, *, of_an_entry: bool = False) -> str:
    """``text`` with each quotation taken out, a space in its place.

    ``of_an_entry`` takes out only what is quoted right after an entry's id, or
    after such a quotation: elsewhere marks may stand around the analyst's words.
    """
    out: list[str] = []
    at = 0
    last = -1
    for start, stop in quotations(text):
        if of_an_entry and not _follows_an_id(text, start, last):
            continue
        last = stop
        # A quotation that holds an entry id alone is a mark around a citation.
        if ENTRY_ID_RE.fullmatch(text[start + 1 : stop - 1].strip()):
            continue
        out += (text[at:start], " ")
        at = stop
    out.append(text[at:])
    return "".join(out)


def quoted_of_entries(text: str) -> Iterator[tuple[str, str]]:
    """Each quotation written right after an entry's id, or after another one of that entry:
    the id in small letters, and the quoted text without its marks, in order."""
    entry_id, last, read = "", -1, 0
    for start, stop in quotations(text):
        # The last id before the quotation: the text between two is read once.
        for found in ENTRY_ID_RE.finditer(text, read, start):
            entry_id = found.group().lower()
        read = stop
        if not entry_id or not _follows_an_id(text, start, last):
            continue
        last = stop
        quoted = text[start + 1 : stop - (text[stop - 1] in _CLOSING_MARKS)]
        if not ENTRY_ID_RE.fullmatch(quoted.strip()):
            yield entry_id, quoted
