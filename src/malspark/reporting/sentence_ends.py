"""Where a sentence ends: one rule for the agreement round's units and the analyst report.

The agreement round cuts each passage into the sentences a row answers
(``section_agreement._sentence_units``); the analyst report reads whether a flagged text
stands whole in its sentence (``renderers.analyst._stands_whole``). Both ask this module,
so a text the round answers as one sentence is one sentence where the report prints it
(T-719).

A sentence ends at a ``.``, ``!`` or ``?`` that white space or the end of the text
follows, any closing quote or bracket after it read past (:func:`close_end`), and a mark of
emphasis (``*``, ``_``) only where it closes emphasis opened earlier on the same line: a
wildcard's ``*.*`` closes nothing. A period ends no sentence when

* it closes a run of two or more single letters each followed by a period ("e.g.",
  "i.e.", "U.S."),
* it sits inside a number ("1.2": no white space follows it),
* it is the last of a "..." inside a code span or a quotation of its line ("the list
  'sha256 ... crc64' stands in it"),
* it is the last of a "..." that stands for words left out of a command: a name and its "="
  follow it ("it runs sc create ... start= auto"), or
* the platform's own fact on the sentence follows it (:data:`FACT_AFTER`): the two are one
  statement, and no reader keeps one of them without the other.

Nothing else joins. The rule names no abbreviation and reads no word after the period:
where it cannot tell ("approx. half", "Fig. 3", a sentence opening on a lower-case name),
the period ends the sentence, as the cut always read it. The end of the text, or a line
break, after the mark ends the sentence whatever the word before it.
"""

from __future__ import annotations

import re
from bisect import bisect_left
from functools import lru_cache

# What may close a sentence after its end mark: any closing quote, bracket or emphasis markup.
SENTENCE_CLOSE = "\"'\u2019\u201d)]*_"
# The marks of emphasis among them: each closes a sentence only where it closes emphasis.
_EMPHASIS = "*_"
# What a mark of emphasis never follows where it opens or closes emphasis: a wildcard, a
# path, or another mark of the same run.
_NO_EMPHASIS_AFTER = "*\\/"
# What may open a word before its letters: an opening quote, bracket, emphasis or code mark.
_WORD_OPEN = "\"'\u2018\u201c([*_`"
# A run of single letters each followed by a period ("e.g.", "U.S."): its last period ends
# no sentence.
_SINGLE_LETTERS = re.compile(r"(?:[^\W\d_]\.){2,}")
# What sets a text apart on one line, each opening mark with the one that closes it, how far
# from a "..." either is looked for, and what an opening one follows.
_SET_APART = (("`", "`"), ('"', '"'), ("\u201c", "\u201d"), ("'", "'"))
_APART_WITHIN = 400
_OPENS_AFTER = " \t\n([{=:,;/|"

# What opens the sentence in which the platform sets a fact of the run after one of the report
# (``section_agreement._qualified``): with its colon, words of the platform's alone.
FACT_AFTER = " The record says: "

# Where a mark of emphasis may open or close emphasis: the first of its run, following no
# character of ``_NO_EMPHASIS_AFTER``.
_EMPHASIS_AT = {
    mark: re.compile(rf"(?<![{re.escape(mark + _NO_EMPHASIS_AFTER)}]){re.escape(mark)}")
    for mark in _EMPHASIS
}
# A letter or a digit, as ``str.isalnum`` reads one.
_ALNUM = re.compile(r"[^\W_]")
# How many texts' marks are kept: a caller asks one text at each of its sentence ends in turn.
_TEXTS_KEPT = 8


@lru_cache(maxsize=_TEXTS_KEPT)
def _emphasis_of(text: str) -> tuple[list[int], dict[str, tuple[list[int], list[int]]]]:
    """Where ``text``'s lines break, and for each mark of emphasis where one may open or close
    emphasis (``_EMPHASIS_AT``) with the place of the first letter or digit after each.

    Read once per text, so a line of many sentences is not read again at each of them."""
    marks = {}
    for mark, pattern in _EMPHASIS_AT.items():
        places = [found.start() for found in pattern.finditer(text)]
        words: list[int] = []
        word = -1
        for place in places:
            if word < place:
                found = _ALNUM.search(text, place)
                word = found.start() if found is not None else len(text)
            words.append(word)
        marks[mark] = (places, words)
    return [found.start() for found in re.finditer("\n", text)], marks


def _marks(text: str, at: int, mark: str) -> range:
    """Which of ``text``'s places of ``mark`` (:func:`_emphasis_of`) stand on the line before
    ``text[at]``, by their index among them."""
    breaks, marks = _emphasis_of(text)
    before = bisect_left(breaks, at)
    line = breaks[before - 1] + 1 if before else 0
    places = marks[mark][0]
    return range(bisect_left(places, line), bisect_left(places, at))


def _opens_emphasis(text: str, at: int, mark: str) -> bool:
    """Whether emphasis by ``mark`` stands open over words on the line before ``text[at]``:
    an odd count of its marks there (:func:`_marks`), the last followed by a letter or a digit
    before ``at``."""
    opened = _marks(text, at, mark)
    return len(opened) % 2 == 1 and _emphasis_of(text)[1][mark][1][opened[-1]] < at


def close_end(text: str, at: int) -> int:
    """Where the closing marks after the end mark at ``text[at]`` end: each closing quote or
    bracket, and a run of a mark of emphasis where it closes emphasis opened earlier on the
    line and leaves no emphasis open after it (T-719); else right after the mark."""
    after = at + 1
    while after < len(text) and text[after] in SENTENCE_CLOSE:
        mark = text[after]
        if mark in _EMPHASIS:
            if not _opens_emphasis(text, at, mark):
                break
            end = after
            while end < len(text) and text[end] == mark:
                end += 1
            if any(len(_marks(text, end, other)) % 2 for other in _EMPHASIS):
                break
            after = end
            continue
        after += 1
    return after


def _set_apart(text: str, at: int, following: int) -> bool:
    """Whether the "..." that ``text[at]`` closes stands inside a code span or a quotation of its
    line, which goes on at ``following``: the last mark before it opens one, and the first after
    it closes one. A mark that can be read otherwise (an inch, an apostrophe) settles nothing."""
    if text[max(at - 2, 0) : at] != "..":
        return False
    begin = max(text.rfind("\n", 0, at) + 1, at - _APART_WITHIN)
    end = text.find("\n", at, at + _APART_WITHIN)
    end = end if end >= 0 else at + _APART_WITHIN
    for opens, closes in _SET_APART:
        first = max(text.rfind(mark, begin, at) for mark in (opens, closes))
        last = text.find(closes, following, end)
        if first < 0 or last < 0 or text[first] != opens:
            continue
        inside = text[first + 1]
        if (
            (not first or text[first - 1] in _OPENS_AFTER)
            and not inside.isspace()
            and not (opens == "'" and inside.isdigit())
            and not text[last - 1].isspace()
            and not text[last + 1 : last + 2].isalnum()
        ):
            return True
    return False


# A name that is given a value: what may open no sentence.
_SETS = re.compile(r"[A-Za-z][\w-]{0,40}=")


def ends_sentence(text: str, at: int) -> bool:
    """Whether the mark at ``text[at]`` ends a sentence, as the module's rule reads it."""
    if text[at : at + 1] not in (".", "!", "?"):
        return False
    after = close_end(text, at)
    if after < len(text) and not text[after].isspace() or text.startswith(FACT_AFTER, after):
        return False
    if text[at] != ".":
        return True
    begin = at
    while begin > 0 and not text[begin - 1].isspace():
        begin -= 1
    word = text[begin : at + 1].lstrip(_WORD_OPEN)
    following = after
    while following < len(text) and text[following].isspace():
        if text[following] in "\n\r":
            return True
        following += 1
    if following == len(text):
        return True
    left_out = text[max(at - 2, 0) : at] == ".." and _SETS.match(text, following)
    return not (left_out or _SINGLE_LETTERS.fullmatch(word) or _set_apart(text, at, following))


def pieces(sentence: str) -> list[str]:
    """``sentence`` cut at each mark of a sentence's end that the rule reads as none (a
    period white space follows, which :func:`ends_sentence` declines): the shorter
    sentences a reading may need where the rule joined them. ``[sentence]`` where it
    joined none. A reading that holds a sentence for what one of its parts says reads
    each piece, so no part escapes it by standing in a longer sentence (T-719)."""
    out: list[str] = []
    begin = 0
    for at, char in enumerate(sentence):
        if char not in ".!?" or ends_sentence(sentence, at):
            continue
        after = close_end(sentence, at)
        if after < len(sentence) and sentence[after].isspace():
            out.append(sentence[begin:after].strip())
            begin = after
    out.append(sentence[begin:].strip())
    return [piece for piece in out if piece] or [sentence]
