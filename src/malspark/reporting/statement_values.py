"""The values a sentence states, held whole: against an entry, and against the sentence it was.

Two answers of a writer are held to words by code (``reporting.statement_questions``):

- a sentence written anew states no value its entry does not hold (:func:`not_held`). A value is
  a number, in digits or as a word, a quoted text, a host, a path, a name (``checkable_values``).
  It is compared whole: "17" does not stand in ``[1, 7]``, nor "402" in ``0x4021``;
- a sentence with a part cut out says what is left of the first (:func:`cut_wrongly`). Words go
  whole, a number goes with its unit and with what bounds it ("at most 5", "3 of 5"), a denied
  clause goes whole or stays whole, and a word that doubts or bounds its clause ("possibly",
  "fails to", "only") goes with all of it.

Every reader is one pass over its text, but the few alignments of a cut.
"""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections.abc import Iterable
from decimal import Decimal, InvalidOperation
from itertools import accumulate

from malspark.reporting.absence_answers import _NUMBERS
from malspark.reporting.entry_denials import _HEDGE, checkable_values, denied_parts

# ---------------------------------------------------------------------------
# Numbers and names, whole
# ---------------------------------------------------------------------------

_UNIT = (
    r"(?:[kmgt]i?b|bytes?|bits?|%|percent|m?s|secs?|seconds?|minutes?|hours?|days?|weeks?|months?"
    r"|years?)"
)
_THOUSANDS = r"\d{1,3}(?:,\d{3})+"
_DIGITS = rf"(?:0x[0-9a-f]+|{_THOUSANDS}(?![\d,])(?:\.\d+)?|\d+(?:\.\d+)*)"
_WORDS = "|".join(sorted(_NUMBERS, key=len, reverse=True))
# A number by itself, its sign before it: no part of a name, an address or a version, but with a
# unit or a word joined to it ("10KB", "64-bit").
_NUMBER = re.compile(
    rf"(?<![\w.\\/])(?:(?<![\w)\]])-)?{_DIGITS}(?=(?:{_UNIT})?(?![\w\\/]|\.\w|:\d)|-[a-z]{{2,}})"
    rf"|(?<![\w-])(?:{_WORDS})(?![\w-])",
    re.IGNORECASE,
)
_DEFANGED = re.compile(r"[\[({](\.|:|://|@)[\])}]")
_SLASHES = re.compile(r"\\+")
# A line's break written out in an entry's text.
_BREAKS = re.compile(r"\\+[nrt]")
_SPACE = re.compile(r"\s+")


def _same(text: str) -> str:
    """``text`` as values are compared: lower case, one space, one backslash, no defanging."""
    text = _DEFANGED.sub(r"\1", text.lower().replace("’", "'")).replace("hxxp", "http")
    return _SPACE.sub(" ", _SLASHES.sub(r"\\", text))


def _value(number: str) -> Decimal | str:
    low = number.lower()
    if low in _NUMBERS:
        return Decimal(_NUMBERS[low])
    sign, digits = ("-", low[1:]) if low.startswith("-") else ("", low)
    if digits.startswith("0x"):
        return Decimal(int(f"{sign}{digits}", 16))
    try:
        return Decimal(sign + digits.replace(",", ""))
    except InvalidOperation:
        # A number of several parts: an address or a version, itself.
        return sign + digits


def numbers_in(text: str) -> set[Decimal | str]:
    """The numbers ``text`` states, by their value: "0x10", "16" and "sixteen" are one."""
    out: set[Decimal | str] = set()
    for match in _NUMBER.finditer(text):
        said = match.group()
        if "," in said and text[match.start() - 1 : match.start()] == "[":
            # The items of a list written with no space.
            out.update(map(_value, said.split(",")))
            continue
        out.add(_value(said))
    return out


def _stands_whole(value: str, text: str) -> bool:
    """Whether ``value`` stands in ``text`` (both as :func:`_same`), no part of a longer name."""
    dotted = "." in value
    at = text.find(value)
    while at >= 0:
        before, after = text[at - 1 : at], text[at + len(value) : at + len(value) + 2]
        begins = not (before.isalnum() or before == "_" or (dotted and before in (".", "-")))
        # A break written as an escape in an entry's text ends no name: "\\nOpenThing".
        begins = begins or (before in ("n", "r", "t") and text[at - 2 : at - 1] == "\\")
        ends = not (after[:1].isalnum() or after[:1] == "_") and not (
            dotted and after[:1] in (".", "-") and after[1:].isalnum()
        )
        if begins and ends:
            return True
        at = text.find(value, at + 1)
    return False


def _named(text: str) -> list[str]:
    """The values of ``text`` that are no number alone, each without the marks around it."""
    out = []
    for value in checkable_values(text):
        said = re.sub(r"(?:'s|\(\))$", "", value.strip("()*_`"))
        if said and not _NUMBER.fullmatch(
            re.sub(rf"(?<=\d){_UNIT}$|(?:-[a-z]+)+$", "", said.lower())
        ):
            out.append(said)
    return out


def not_held(new: str, old: str, texts: Iterable[str]) -> list[str]:
    """The values ``new`` states that neither ``old`` states nor one of an entry's ``texts``
    holds, in order."""
    held = "\n".join(texts)
    said, was = _same(held), _same(old)
    out = [
        name
        for name in _named(new)
        if not _stands_whole(_same(name), was) and not _stands_whole(_same(name), said)
    ]
    # "One" is an article as often as a number.
    known = {*numbers_in(old), *numbers_in(_BREAKS.sub(" ", held)), Decimal(1)}
    out += [m.group() for m in _NUMBER.finditer(new) if _value(m.group()) not in known]
    return list(dict.fromkeys(out))


# ---------------------------------------------------------------------------
# A part cut out
# ---------------------------------------------------------------------------

_NUMERAL = rf"(?:{_DIGITS}|\b(?:{_WORDS})\b)"
# A number with what bounds it before it, the whole it is a part of, and its unit after it.
_QUANTITY = re.compile(
    r"(?:\b(?:at\s+(?:least|most)|up\s+to|(?:more|less|fewer|greater|no\s+more)\s+than|over|under"
    r"|above|below|about|nearly|almost|around|approximately|roughly)\s+)?"
    rf"(?<![\w.]){_NUMERAL}(?:\s+(?:out\s+)?of\s+(?:the\s+|its\s+)?{_NUMERAL})?"
    rf"(?:\s*{_UNIT}(?!\w))?",
    re.IGNORECASE,
)
# What turns or bounds what its clause says, beside the words of doubt.
_TURNS = re.compile(
    r"\bfail(?:s|ed|ing)?\s+to\b|\b(?:unlikely|unable|hardly|barely|rarely|seldom|scarcely"
    r"|only|solely|merely|exclusively|except|unless|almost|nearly|partly|partially)\b"
    r"|\b(?:attempt(?:s|ed)?|tr(?:y|ies|ied)|refuse[sd]?|cease[sd]?|stop(?:s|ped)?)\s+(?:to\b|\w+ing\b)",
    re.IGNORECASE,
)
_PART_ENDS = re.compile(
    r"[;:()\[\]—–]|,(?!\d)|\s(?:and|or|but|while|whereas|although|though|so|because|since|which)\s",
    re.IGNORECASE,
)
_MARKS = " \t.,;:!?()[]{}<>\"'“”‘’*`—–"


def _tokens(text: str) -> list[tuple[str, int, int]]:
    """The words of ``text`` between its spaces, without the marks around them, and where each
    stands: a number, an address and a path are one word each."""
    out = []
    for match in re.finditer(r"\S+", text):
        said = match.group().strip(_MARKS)
        if said:
            at = match.start() + match.group().index(said)
            out.append((said.lower().replace("’", "'"), at, at + len(said)))
    return out


def _denied(text: str) -> list[tuple[int, int]]:
    """Where each clause of ``text`` stands that denies something."""
    out = []
    at = 0
    for part in denied_parts(text):
        # A bracket behind it is part of it, but for its mark.
        begin = text.find(part[:40], at)
        if begin >= 0:
            out.append((begin, begin + len(part)))
            at = begin + 1
    return out


def _turned(text: str) -> list[tuple[int, int, int, int]]:
    """Each word that doubts or bounds what is said, with the clause it does so for."""
    ends = [m.span() for m in _PART_ENDS.finditer(text)]
    begins = [0, *(end for _start, end in ends)]
    stops = [*(start for start, _end in ends), len(text)]
    found = [m.span() for pattern in (_HEDGE, _TURNS) for m in pattern.finditer(text)]
    clauses = [bisect_right(begins, start) - 1 for start, _end in found]
    return [(*span, begins[n], stops[n]) for span, n in zip(found, clauses, strict=True)]


def _stays(old: list[str], new: list[str]) -> list[list[bool]]:
    """Which words of ``old`` stay in ``new``, its words in order: found from the start, and from
    the end. None where a word of it is not among them."""
    out = []
    for turn in (1, -1):
        left = new[::turn]
        kept, at = [], 0
        for word in old[::turn]:
            stays = at < len(left) and left[at] == word
            kept.append(stays)
            at += stays
        if at == len(left):
            out.append(kept[::turn])
    return out


CUT_CHANGES = "a cut takes words out and changes none"
CUT_PARTS = "a cut takes a number, an address or a path out whole, with its unit and what bounds it"
CUT_TURNS = (
    "a cut may take out what is denied, doubted or bounded, never the word of it alone; a denied "
    "part goes whole or stays whole"
)


def cut_wrongly(old: str, new: str) -> str:
    """Why ``new`` is not ``old`` with a part cut out, "" where it is."""
    words = _tokens(old)
    now = [word for word, _at, _end in _tokens(new)]
    was = [word for word, _at, _end in words]
    ways = _stays(was, now)
    if not now or now == was or not ways:
        pieces = set(now) - set(was)
        if any(piece[:1].isdigit() and any(piece in word for word in was) for piece in pieces):
            return CUT_PARTS
        return CUT_CHANGES
    quantities = [m.span() for m in _QUANTITY.finditer(old)]
    denied, turned = _denied(old), _turned(old)
    starts, ends = [at for _word, at, _end in words], [end for _word, _at, end in words]

    why = ""
    for way in ways:
        # How many words stay before each.
        stay = [0, *accumulate(way)]

        def _kept(begin: int, end: int, stay: list[int] = stay) -> tuple[int, int]:
            """How many words between two places stay, and how many go."""
            first, last = bisect_right(ends, begin), bisect_left(starts, end)
            kept = stay[last] - stay[first] if last > first else 0
            return kept, max(last - first, 0) - kept

        if any(all(_kept(*span)) for span in quantities):
            why = why or CUT_PARTS
        elif any(all(_kept(*span)) for span in denied) or any(
            _kept(begin, end)[1] and _kept(clause, stop)[0] for begin, end, clause, stop in turned
        ):
            why = why or CUT_TURNS
        else:
            return ""
    return why
