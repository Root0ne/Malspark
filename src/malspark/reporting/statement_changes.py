"""What a new text changes in a sentence of a report, part by part.

A new text is the old sentence with changes. :func:`changes` lays the two side by side word by word
and gives each change as a :class:`Part`: the words that go, and what comes in their place. Pure
wording is no change: an article, a joining word, an ending, the order of plain words, a denial told
at another place of the same thing. What each part needs before it may be written says
``statement_questions.Rules.settles``; here stands only what a part is:

- what goes *finds* something, or it denies, limits or hedges: by a word for it, as a condition, as
  an item of a denial that stays, or as a word taken out of the middle of a part ("hardly"), since
  no list knows every word that limits;
- what goes is a part of its *own* where it begins after a mark or with a word that opens a part, or
  ends with a mark or a word that joins two: the rest can stand without it, and it without the rest;
- what comes is *unshown* where neither the old sentence nor a copied row says it. A name or a
  number is held to its entry elsewhere (``statement_values.not_held``).

:func:`places_of` finds the words a reader objects to among those of the sentence. A text of more
than :data:`_COMPARED` changed words is one change. Every other reader is one pass over its text.
"""

from __future__ import annotations

import re
from bisect import bisect_left
from collections.abc import Callable, Collection, Iterable, Iterator, Sequence
from dataclasses import dataclass, replace
from difflib import SequenceMatcher

from malspark.reporting.absence_answers import (
    CLAUSE_SPLIT,
    PREPOSITIONS,
    carries_negation,
    content_words,
    said_of,
)
from malspark.reporting.entry_denials import checkable_values, new_hedge
from malspark.reporting.statement_nature import denies, limits, only_limits
from malspark.reporting.statement_values import not_held, numbers_in

# What stands around a word and is no part of it.
MARKS = ".,;:!?()[]{}<>\"'“”‘’*`—–"
# What only one thing is called, or a number: no word by itself, capital or not, and no short
# name in capitals alone ("API").
NAMES_A_THING = re.compile(r"^(?!(?:[A-Z]?[a-z]+|[A-Z]{2,4}s?)$)(?=.*[^\W_])", re.DOTALL)
# What joins two statements in one sentence.
JOINS_STATEMENTS = re.compile(
    rf"{CLAUSE_SPLIT.pattern}|\b(?:and|or|nor|neither|while|whereas)\b", re.IGNORECASE
)
# The changed words of a sentence that are laid beside those of the other.
_COMPARED = 300
# The words a run that is taken out may begin earlier.
_MOVED = 8
# A mark after which a new part of a sentence begins.
_PART_ENDS = tuple(",;:)(—–")
_JOINERS = frozenset("and or but nor".split())
_JOINTS = _JOINERS | frozenset("neither while whereas although though so because since".split())
# Words that say how far a statement reaches.
_HOW_MANY = frozenset("all most least some each every both either any few many".split())
# What a part of a sentence begins with that says under which condition the rest is true.
_CONDITIONS = frozenset(
    "if unless except excluding when until once after before instead rather than".split()
)
_OPENS_A_PART = (
    PREPOSITIONS | _JOINERS | frozenset("which that who because so while".split())
) - _CONDITIONS
_SAYS_HOW = PREPOSITIONS | _CONDITIONS | {"without"}
# What joins the words of a part and says nothing of its own.
_WORDING = frozenset("about among between into onto through via with within".split())
_JOINED = re.compile(r"(?<=\w)-(?=\w)")
# The share of a denied clause's words another clause holds that denies the same.
_SAME_DENIAL = 0.5


@dataclass(frozen=True)
class Part:
    """One change of a sentence: the words that go, and what comes in their place."""

    gone: str
    comes: str
    # The words of the old sentence it takes, and those of them that need a ground, by number.
    span: tuple[int, int]
    needs: frozenset[int]
    # The names and numbers among those, and whether a plain word is.
    values: tuple[str, ...]
    plain: bool
    # Whether what goes finds something, and whether it is a part of its own.
    finds: bool
    own: bool
    # The words that come which no copied row says, and whether one of them denies or limits.
    unshown: tuple[str, ...] = ()
    reaches: bool = False
    # The words of the old sentence in the clause it stands in, by number.
    clause: tuple[int, int] = (0, 0)
    # Whether words that only come stand in a clause that loses some.
    beside: bool = False

    @property
    def added(self) -> bool:
        return self.span[0] == self.span[1]

    @property
    def undone(self) -> bool:
        """Whether the sentence is whole again where this change alone is taken back."""
        return self.added or not self.comes


# A run of words that differs, by its bounds in the old sentence and in the new one.
type _Step = tuple[int, int, int, int]


def _bare(word: str) -> str:
    return word.strip(MARKS).lower()


def _is_value(word: str) -> bool:
    said = word.strip(MARKS)
    if said.lower() == "one":
        # An article as often as a number.
        return False
    return bool(numbers_in(said)) or bool(NAMES_A_THING.match(said) and checkable_values(said))


def _reaches(word: str) -> bool:
    """Whether a word says how far a statement goes: a denial, a limit or a number of all."""
    return bool(carries_negation(word) or limits(word) or _bare(word) in _HOW_MANY)


def _holds_back(word: str) -> bool:
    return _reaches(word) or _bare(word) in _CONDITIONS or new_hedge("", word)


def _weighs(word: str) -> bool:
    """Whether a word says something: no article, no joining word."""
    if _bare(word) in _WORDING:
        return False
    return bool(_is_value(word) or _holds_back(word) or content_words(_JOINED.sub(" ", word)))


def _clause_ends(words: Sequence[str]) -> list[int]:
    """Where the clauses of a sentence begin, and its end."""
    at = {0, len(words)}
    for n, word in enumerate(words):
        if _bare(word) in _JOINTS:
            at.add(n)
        if word[-1:] in _PART_ENDS:
            at.add(n + 1)
    return sorted(at)


def _clause_of(at: int, ends: Sequence[int]) -> tuple[int, int]:
    n = max(bisect_left(ends, at + 1), 1)
    return ends[n - 1], ends[min(n, len(ends) - 1)]


class _Denied:
    """What a sentence denies, clause by clause, in words that are not in the other one: a denial
    that stands in both is no other place of one that went."""

    def __init__(self, words: Sequence[str], changed: Iterable[tuple[int, int]]) -> None:
        self.words, self.ends = words, _clause_ends(words)
        denials = {
            _clause_of(at, self.ends)
            for begin, end in changed
            for at in range(begin, end)
            if carries_negation(words[at])
        }
        self.clauses = [said_of(" ".join(words[begin:end])) for begin, end in sorted(denials)]

    def clause(self, at: int) -> str:
        begin, end = _clause_of(at, self.ends)
        return " ".join(self.words[begin:end])

    def denies_too(self, clause: str) -> bool:
        """Whether it denies what ``clause`` does: every name of it, and half of its words."""
        about = content_words(clause)
        names = {word for word in about if not word.isalpha()}
        return any(
            held.count(names) == len(names) and held.count(about) >= _SAME_DENIAL * len(about)
            for held in self.clauses
        )


def _steps(old: Sequence[str], new: Sequence[str]) -> list[_Step]:
    """The runs of words that differ, each as its bounds in ``old`` and in ``new``. Two between
    which only wording stands are one, but for two that only take out."""
    was, now = [_bare(word) for word in old], [_bare(word) for word in new]
    head = 0
    while head < min(len(was), len(now)) and was[head] == now[head]:
        head += 1
    tail = 0
    while tail < min(len(was), len(now)) - head and was[-1 - tail] == now[-1 - tail]:
        tail += 1
    was, now = was[head : len(was) - tail], now[head : len(now) - tail]
    if max(len(was), len(now)) > _COMPARED:
        return [(head, head + len(was), head, head + len(now))]
    out: list[_Step] = []
    for tag, i1, i2, j1, j2 in SequenceMatcher(None, was, now, autojunk=False).get_opcodes():
        if tag == "equal":
            continue
        step = (head + i1, head + i2, head + j1, head + j2)
        if out:
            a1, a2, b1, b2 = out[-1]
            comes = b1 < b2 or j1 < j2
            if comes and not any(_weighs(word) for word in old[a2 : step[0]]):
                out[-1] = (a1, step[1], b1, step[3])
                continue
        out.append(step)
    return [
        _moved(old, ends, step)
        for ends, step in zip([0, *(one[1] for one in out)], out, strict=False)
    ]


def _moved(old: Sequence[str], after: int, step: _Step) -> _Step:
    """A run of words taken out, begun some words earlier where that leaves the same text and makes
    it a part of its own: of "30 % of it and 30 files" the text "30 files" lost "30 % of it and"."""
    i1, i2, j1, j2 = step
    if j1 < j2:
        return step
    for back in range(_MOVED):
        if _own_part(old, i1 - back, i2 - back):
            return i1 - back, i2 - back, j1 - back, j2 - back
        if i1 - back <= after or _bare(old[i1 - back - 1]) != _bare(old[i2 - back - 1]):
            break
    return step


def _apart(old: Sequence[str], new: Sequence[str], step: _Step) -> list[_Step]:
    """A run of words with others in its place, as the changes it holds: a part of its own that
    went and a limit that came, or a value that gave way to another beside parts that went."""
    i1, i2, j1, j2 = step
    if i1 == i2 or j1 == j2 or max(i2 - i1, j2 - j1) > _COMPARED:
        return [step]
    comes = [word for word in new[j1:j2] if _weighs(word)]
    if _own_part(old, i1, i2) and all(map(_reaches, comes)):
        return [(i1, i2, j1, j1), (i2, i2, j1, j2)]
    spans = list(_split(old, i1, i2))
    values = [n for n, (a, b) in enumerate(spans) if all(map(_is_value, filter(_weighs, old[a:b])))]
    if len(spans) == 1 or len(values) != 1 or not all(map(_is_value, comes)):
        return [step]
    a, b = spans[values[0]]
    apart = [(i1, a, j1, j1), (a, b, j1, j2), (b, i2, j2, j2)]
    return [one for one in apart if one[0] < one[1]]


def _own_part(words: Sequence[str], begin: int, end: int) -> bool:
    """Whether the words taken out are a part of their own, and no condition of the rest."""
    first, last = words[begin], words[end - 1]
    before = words[begin - 1] if begin else ""
    if _bare(first) in _CONDITIONS:
        return False
    return (
        before.endswith(_PART_ENDS)
        or first.startswith(_PART_ENDS)
        or _bare(first) in _OPENS_A_PART
        or last.endswith(_PART_ENDS)
        or _bare(last) in _JOINERS
    )


def _split(words: Sequence[str], begin: int, end: int) -> Iterator[tuple[int, int]]:
    """The parts of a run of words that is taken out: each ends with a mark or before a word that
    joins two. What says how, where or when ("with moderate confidence") goes with what it is
    said of, and the last part keeps the joining word it ends with."""
    at = begin
    for n in range(begin + 1, end):
        opens = _bare(words[n])
        if opens in _SAYS_HOW:
            continue
        if words[n - 1].endswith(_PART_ENDS) or (opens in _JOINERS and n < end - 1):
            yield at, n
            at = n
    if at < end:
        yield at, end


@dataclass(frozen=True)
class Changes:
    """Two texts side by side."""

    old: tuple[str, ...]
    new: tuple[str, ...]
    steps: tuple[_Step, ...]
    parts: tuple[Part, ...]

    def clauses(self) -> Iterator[tuple[int, int, str]]:
        """The clauses of the old sentence, each with its bounds."""
        ends = _clause_ends(self.old)
        for begin, end in zip(ends, ends[1:], strict=False):
            yield begin, end, " ".join(self.old[begin:end])

    def without(self, undone: Collection[Part]) -> str:
        """The new text with the changes ``undone`` taken back, each of which can be
        (:attr:`Part.undone`)."""
        kept = {n for part in undone for n in range(*part.span)}
        added = {part.span[0] for part in undone if part.added}
        out: list[str] = []
        at_old = at_new = 0
        again = False
        for i1, i2, j1, j2 in (*self.steps, (len(self.old), len(self.old), len(self.new), 0)):
            for old, new in zip(self.old[at_old:i1], self.new[at_new:j1], strict=True):
                # After a part put back stands the word as it stood there.
                out.append(old if again else new)
                again = False
            back = [n for n in range(i1, i2) if n in kept]
            if back and out:
                last, stood = out[-1], self.old[back[0] - 1]
                out[-1] = last.rstrip(MARKS) + stood[len(stood.rstrip(MARKS)) :]
            if back:
                out += [self.old[n] for n in back]
                again = True
            elif not (i1 == i2 and i1 in added):
                out += self.new[j1:j2]
            at_old, at_new = i2, j2
        said = " ".join(out).rstrip(",;: ")
        ends = self.old[-1][-1:] if self.old else ""
        return said if not ends or ends not in ".!?" or said.endswith(ends) else said + ends


def changes(
    before: str,
    after: str,
    rows: Iterable[str] = (),
    shows_none: Callable[[str], bool] = lambda clause: False,
) -> Changes:
    """What ``after`` changes in ``before``, where the copied ``rows`` may say what comes and
    ``shows_none`` says whether one shows what a clause denies."""
    old, new = before.split(), after.split()
    steps = [step for found in _steps(old, new) for step in _apart(old, new, found)]
    ends = _clause_ends(old)
    denied = _Denied(old, [(i1, i2) for i1, i2, _j1, _j2 in steps])
    denied_now = _Denied(new, [(j1, j2) for _i1, _i2, j1, j2 in steps])
    shown = " ".join(rows).replace("_", " ")
    known, limited = said_of(f"{_JOINED.sub(' ', before)} {shown}"), limits(shown)
    known_words = {*map(_bare, old), *re.findall(r"\w+", shown.lower())}
    all_come = " ".join(" ".join(new[j1:j2]) for _i1, _i2, j1, j2 in steps)
    come = said_of(_JOINED.sub(" ", all_come))
    come_words = {_bare(word) for word in all_come.split()}

    def _stays(at: int, here: str) -> bool:
        """Whether the new text says the word all the same."""
        word = old[at]
        if carries_negation(word):
            return denied_now.denies_too(denied.clause(at))
        if _is_value(word):
            return not not_held(word.strip(MARKS), here, (), forms=True)
        if limits(word):
            return limits(all_come)
        if new_hedge("", word):
            return new_hedge("", all_come)
        if _holds_back(word):
            return _bare(word) in come_words
        return all(come.holds(one) for one in content_words(_JOINED.sub(" ", word)))

    def _said(at: int) -> bool:
        """Whether the old sentence or a row says a word that comes."""
        word = new[at]
        if not _weighs(word):
            return True
        if carries_negation(word):
            here = denied_now.clause(at)
            return denied.denies_too(here) or shows_none(here)
        if limits(word):
            return limits(before) or limited
        if _bare(word) in _HOW_MANY:
            return _bare(word) in known_words
        # A value is held to its entry, and a doubt or a condition claims less.
        if _is_value(word) or new_hedge("", word) or _bare(word) in _CONDITIONS:
            return True
        return all(known.holds(one) for one in content_words(_JOINED.sub(" ", word)))

    parts: list[Part] = []
    for i1, i2, j1, j2 in steps:
        comes = " ".join(new[j1:j2])
        # What is too long to be laid side by side is a change in every word.
        whole = max(i2 - i1, j2 - j1) > _COMPARED
        unshown = [at for at in range(j1, j2) if (_weighs(new[at]) if whole else not _said(at))]
        spans = list(_split(old, i1, i2)) if j1 == j2 else [(i1, i2)]
        for begin, end in spans:
            needs = [
                at
                for at in range(begin, end)
                if _weighs(old[at]) and (whole or not _stays(at, comes))
            ]
            if not needs and not unshown:
                continue
            gone = " ".join(old[begin:end])
            own = j1 == j2 and _own_part(old, begin, end)
            values = tuple(old[at].strip(MARKS) for at in needs if _is_value(old[at]))
            # What only comes may belong to the words before it or to those after it.
            first = begin if needs else max(begin - 1, 0)
            clause = (_clause_of(first, ends)[0], _clause_of(min(begin, len(old) - 1), ends)[1])
            plain = len(values) < len(needs)
            parts.append(
                Part(
                    gone=gone,
                    comes=comes,
                    span=(begin, end),
                    needs=frozenset(needs),
                    values=values,
                    plain=plain,
                    finds=not _of_a_denial(old, begin)
                    and _finds(gone, [old[at] for at in needs], own, j1 == j2 and plain),
                    own=own,
                    unshown=tuple(new[at].strip(MARKS) for at in unshown),
                    reaches=bool(unshown)
                    and (
                        any(_reaches(new[at]) for at in unshown)
                        or (limits(comes) and not (limits(before) or limited))
                    ),
                    clause=clause,
                )
            )
    parts = [
        replace(part, beside=any(one.needs & set(range(*part.clause)) for one in parts))
        if part.added
        else part
        for part in parts
    ]
    return Changes(tuple(old), tuple(new), tuple(steps), tuple(parts))


def _of_a_denial(words: Sequence[str], begin: int) -> bool:
    """Whether what begins there is an item of a denial that opens before it ("no x or y")."""
    for word in reversed(words[:begin]):
        if word.endswith(_PART_ENDS) or _bare(word) in _JOINTS - {"or"}:
            return False
        if carries_negation(word):
            return True
    return False


def _finds(gone: str, needs: Sequence[str], own: bool, taken_out: bool) -> bool:
    """Whether what goes finds something, and does not deny, limit or hedge what stays."""
    if own:
        joined = _bare(gone.split()[0]) in _JOINERS
        return not only_limits(gone) and (joined or not new_hedge("", gone))
    return not taken_out and not denies(gone) and not any(_holds_back(word) for word in needs)


def _letters(word: str) -> str:
    return re.sub(r"[\W_]+", "", word.lower())


def places_of(copied: str, sentence: Sequence[str]) -> frozenset[int]:
    """The words of ``sentence`` that ``copied`` names, by number, in the parts "..." leaves. A
    part that stands there more than once names none, and one that begins inside a number or a
    name does not name that."""
    letters = [_letters(word) for word in sentence]
    begins, whole = [0], "".join(letters)
    for word in letters:
        begins.append(begins[-1] + len(word))
    starts = {at for n, at in enumerate(begins[:-1]) if letters[n]}
    stops = {begins[-1], *starts}
    out: set[int] = set()
    for part in re.split(r"\.\.\.|…", copied):
        said = _letters(part)
        found: list[int] = []
        at = whole.find(said) if said else -1
        while at >= 0 and len(found) < 2:
            if at in starts and at + len(said) in stops:
                found.append(at)
            at = whole.find(said, at + 1)
        if not found and said and whole.count(said) == 1:
            found = [whole.find(said)]
        if len(found) != 1:
            continue
        begin, end = found[0], found[0] + len(said)
        for n in range(bisect_left(begins, begin + 1) - 1, len(letters)):
            if begins[n] >= end:
                break
            if letters[n] and (
                (begin <= begins[n] and begins[n + 1] <= end) or not _is_value(sentence[n])
            ):
                out.add(n)
    return frozenset(out)
