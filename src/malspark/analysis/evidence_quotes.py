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

from malspark.schemas.evidence import ENTRY_ID_RE

# Where one entry's part of a line begins: a quotation ends before it.
_CITED_RE = re.compile(r"\[(?=\s{0,8}" + ENTRY_ID_RE.pattern + r")", ENTRY_ID_RE.flags)
_MARK_RE = re.compile(r"[\"“”`]")
# What stands before a mark that opens, beside white space and the text's start.
_BEFORE_AN_OPENING = frozenset("([{<=,;:|")


def _opens(text: str, at: int, begin: int, end: int, open_marks: int) -> bool:
    """Whether the straight mark at ``at`` opens a quotation rather than closes one."""
    after = text[at + 1] if at + 1 < end else " "
    before = text[at - 1] if at > begin else " "
    if before.isspace() or before in _BEFORE_AN_OPENING:
        return not after.isspace() or not open_marks
    # Between two characters of a word: the mark of a literal with a prefix, L"Load".
    return after.isalnum()


def _in_a_part(text: str, begin: int, end: int) -> list[tuple[int, int]]:
    """The outermost quotations of ``text[begin:end]``, in order; one pass over its marks."""
    straight: list[int] = []
    curly: list[int] = []
    tick: int | None = None
    pairs: list[tuple[int, int]] = []
    for found in _MARK_RE.finditer(text, begin, end):
        at, mark = found.start(), found.group()
        if mark == "`":
            if tick is None:
                tick = at
            else:
                pairs.append((tick, at + 1))
                tick = None
        elif mark == "“":
            curly.append(at)
        elif mark == "”":
            if curly:
                pairs.append((curly.pop(), at + 1))
        elif _opens(text, at, begin, end, len(straight)):
            straight.append(at)
        elif straight:
            pairs.append((straight.pop(), at + 1))
    # One no mark closes is cut: what follows it on its line is the entry's. A
    # lone backtick is no cut quotation.
    line_end = -1
    for at in sorted([*straight, *curly]):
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


def without_quotations(text: str) -> str:
    """``text`` with each quotation taken out, a space in its place."""
    out: list[str] = []
    at = 0
    for start, stop in quotations(text):
        # A quotation that holds an entry id alone is a mark around a citation.
        if ENTRY_ID_RE.fullmatch(text[start + 1 : stop - 1].strip()):
            continue
        out += (text[at:start], " ")
        at = stop
    out.append(text[at:])
    return "".join(out)
