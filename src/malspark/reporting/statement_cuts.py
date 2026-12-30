"""A sentence with a part cut out: which parts may go, so that what stays is still true.

A writer may answer that one part of a sentence is not carried (``statement_questions``). What it
gives back is the first sentence with a part gone, and code holds it to that (:func:`cut_wrongly`):

- words go whole, a number goes with its unit and with what bounds it ("at most 5", "3 of 5"), a
  denied clause goes whole or stays whole, and a word that doubts or bounds its clause
  ("possibly", "fails to", "only") goes with all of it;
- what goes is one of a closed list of pieces (:class:`_Pieces`), or several of them: an item of
  a list or a clause joined by "and", "as well as", ";" or the commas of such a list, a clause
  that only draws a consequence, one a colon opens, an apposition, a bracket with a value. None
  of them says when, where, for what or but for what the rest holds, and the rest keeps its
  subject and its verb. Any other part may bound what stays, so it does not go.

:func:`cuts_of` gives each sentence left by taking one such piece out. A sentence of more than
:data:`_LONGEST` characters is not cut.
"""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections.abc import Iterator
from dataclasses import dataclass
from functools import cached_property
from itertools import accumulate

from malspark.reporting.absence_answers import carries_negation
from malspark.reporting.entry_denials import _HEDGE, denied_parts
from malspark.reporting.statement_values import _UNIT, AMOUNT, numbers_in

# A number with what bounds it before it, the whole it is a part of, and its unit after it.
_QUANTITY = re.compile(
    r"(?:\b(?:at\s+(?:least|most)|up\s+to|(?:more|less|fewer|greater|no\s+more)\s+than|over|under"
    r"|above|below|about|nearly|almost|around|approximately|roughly)\s+)?"
    rf"(?<![\w.]){AMOUNT}(?:\s+(?:out\s+)?of\s+(?:the\s+|its\s+)?{AMOUNT})?"
    rf"(?:\s*{_UNIT}(?!\w))?",
    re.IGNORECASE,
)
# What turns or bounds what its clause says, beside the words of doubt.
_TURNS = re.compile(
    r"\bfail(?:s|ed|ing)?\s+to\b|\b(?:unlikely|unable|hardly|barely|rarely|seldom|scarcely"
    r"|only|solely|merely|exclusively|except|unless|almost|nearly|partly|partially"
    r"|(?:lack|prevent|exclude|ignore|omit|den(?:y|ie)|skip|avoid)(?:s|ed)?)\b"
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


# ---------------------------------------------------------------------------
# The pieces that may go
# ---------------------------------------------------------------------------


def _set(words: str) -> frozenset[str]:
    return frozenset(words.split())


# What a piece never holds: words that say under what condition, when, where, or but for what.
_BOUNDS = _set(
    "if unless when whenever where wherever while whilst until till once after before since "
    "because as although though even provided providing assuming supposing given lest whether "
    "except excepting excluding excludes excluded save besides but yet however nor or either "
    "neither than rather instead otherwise else other others only solely merely just exclusively "
    "alone without within during unlike despite beyond under over above below besides via per "
    "throughout needs need requires require depends depend relies rely more most less least later "
    "earlier partly partially almost nearly hardly barely rarely sometimes usually often always"
)
# "As" may name a role inside a clause of its own, and "rather than" what the clause sets aside.
_IN_A_CLAUSE = _set(
    "rather than as after before once more later over under above below via per within during"
)
_PREPOSITIONS = _set(
    "about across against along among around at behind beneath beside between by down for from in "
    "inside into like near of off on onto out outside past regarding through to toward towards "
    "underneath up upon with"
)
_BACK = _set(
    "it they he she this that these those such them its their his her which who whose whom"
)
_DETERMINERS = _set("a an the its their his her")
_DENYING = _set("no none nothing not never cannot")
_AUXILIARIES = _set(
    "is are was were be been has have had does do did can could may might must will would shall "
    "should cannot"
)
_VERB = re.compile(r"[a-z]+(?:[^sui'’]s|ed)")
_ENDS_AS_SAID = re.compile(r"[a-z]+(?:ed|ing|ly)")
# Said of the members of a list together, or of a list as the whole of a thing: a list with an
# item less says something else there.
_AS_A_WHOLE = _set(
    "between both together respectively combined jointly sum total difference product combination "
    "union xors xored either neither only solely exclusively merely just except excepting "
    "excluding besides other apart than limited restricted confined exactly precisely complete "
    "completely entire entirely whole consists consisting consist comprises comprise all every "
    "each any everything anything remaining rest"
)
_SHOWS = _set(
    "shows show means mean indicates indicate suggests suggest implies imply proves prove confirms "
    "confirm demonstrates demonstrate"
)
_CLAUSE_JOINS = _set("and but while whereas although though so because since rather")
_A_VALUE = re.compile(r".*(?:\d|[a-z][A-Z]|\w[._\\/:]\w|[A-Z]{2}).*")
# The pieces of one cut looked for in a run of words, and the sentences left that are tried.
_SPLITS = 24
_TRIED = 200
# The characters of the longest sentence a part is cut out of: longer ones are written anew.
_LONGEST = 2_000


@dataclass(frozen=True)
class _Pieces:
    """The words of a sentence, and which of them may go together."""

    text: str

    @cached_property
    def tokens(self) -> list[tuple[str, int, int]]:
        return _tokens(self.text)

    @cached_property
    def words(self) -> list[str]:
        return [word for word, _at, _end in self.tokens]

    @cached_property
    def raw(self) -> list[str]:
        return [self.text[at:end] for _word, at, end in self.tokens]

    @cached_property
    def gaps(self) -> list[str]:
        """What stands before each word, and after the last."""
        ends = [0, *(end for _word, _at, end in self.tokens)]
        starts = [*(at for _word, at, _end in self.tokens), len(self.text)]
        return [self.text[end:at] for end, at in zip(ends, starts, strict=True)]

    # -- what words are ----------------------------------------------------

    def _value(self, n: int) -> bool:
        """Whether a word is a value: a number, an address, a path, a name in code."""
        return _A_VALUE.fullmatch(self.raw[n]) is not None

    def _verb(self, n: int, end: int) -> bool:
        """Whether a word reads as a verb with something after it before ``end``."""
        word = self.raw[n]
        if word.lower() in _AUXILIARIES:
            return True
        follows = n + 1 < end and not self.gaps[n + 1].strip()
        return (
            follows
            and _VERB.fullmatch(word) is not None
            and self.words[n + 1] not in _PREPOSITIONS | {"and"}
        )

    def _clause(self, begin: int, end: int) -> bool:
        """Whether the words are a statement with a subject and a verb of its own."""
        first = self.words[begin]
        begins = (
            first in _DETERMINERS or first in _DENYING or first in _BACK or self._value(begin)
        ) or AMOUNT_WORD.fullmatch(first)
        return bool(begins) and any(self._verb(n, end) for n in range(begin + 1, end))

    def _has(self, begin: int, end: int, words: frozenset[str]) -> bool:
        return not words.isdisjoint(self.words[begin:end])

    def _part(self, at: int) -> tuple[int, int]:
        """The part of the sentence around a word, between its colons, its semicolons, its full
        stops and the clauses "but", "so" and their like begin after a comma."""
        begin, end = at, at
        while begin > 0 and not self._parts(begin):
            begin -= 1
        while end + 1 < len(self.words) and not self._parts(end + 1):
            end += 1
        return begin, end + 1

    def _parts(self, n: int) -> bool:
        gap = self.gaps[n]
        return bool(set(";:.!?") & set(gap)) or (
            "," in gap and self.words[n] in _CLAUSE_JOINS and self.words[n] != "and"
        )

    # -- what may go -------------------------------------------------------

    def _readings(self, begin: int, end: int) -> Iterator[tuple[int, int]]:
        """Where the words from ``begin`` to before ``end`` may stand: a word that stands before
        and after them may be read as either's."""
        for by in range(-_AROUND, _AROUND + 1):
            first, last = begin + by, end + by
            if first < 0 or last > len(self.words):
                continue
            moved = range(first, begin) if by < 0 else range(begin, first)
            other = range(last, end) if by < 0 else range(end, last)
            if all(self.words[a] == self.words[b] for a, b in zip(moved, other, strict=True)):
                yield first, last

    def go(self, begin: int, end: int) -> bool:
        """Whether the words are pieces that may go, one after the other."""
        return any(self._go(*span) for span in self._readings(begin, end))

    def denied_together(self, begin: int, end: int) -> bool:
        """Whether the words are one of the things a clause denies together, joined by "or"."""
        return any(
            "or" in (self.words[first], self.words[last - 1]) and self._go(first, last)
            for first, last in self._readings(begin, end)
        )

    def _go(self, begin: int, end: int) -> bool:
        if not 0 < end - begin < len(self.words) or not self._closed(begin, end):
            return False
        if self.piece(begin, end):
            return True
        splits = [n for n in range(begin + 1, end) if self._joins(n)][:_SPLITS]
        # Whether the words from a place on may go, read from the last place to the first.
        goes = {end}
        for n in reversed(splits):
            if any(self.piece(n, last, end) for last in sorted(goes)):
                goes.add(n)
        return any(self.piece(begin, last, end) for last in goes)

    def _joins(self, n: int) -> bool:
        return bool(set(",;:()") & set(self.gaps[n])) or self.words[n] in ("and", "so")

    def _closed(self, begin: int, end: int) -> bool:
        """Whether no quotation or bracket is opened and not closed by the words, nor around
        them (but the one bracket they fill)."""
        before = self.text[: self.tokens[begin][1]]
        inside = self.text[self.tokens[begin][1] : self._stops(begin, end)]
        for mark in ('"', "`"):
            if before.count(mark) % 2 or inside.count(mark) % 2:
                return False
        for opens, closes in ("()", "[]", "{}", "“”"):
            if inside.count(opens) != inside.count(closes):
                return False
        if before.count("“") > before.count("”"):
            return False
        quotes = len(re.findall(r"(?<!\w)['‘]\w", before)) - len(
            re.findall(r"\w['’](?!\w)", before)
        )
        return quotes <= 0 or "'" not in self.text[self.tokens[end - 1][2] :]

    def _stops(self, begin: int, end: int) -> int:
        """Where the words stop, with the bracket that closes one they opened."""
        last = self.tokens[end - 1][2]
        inside = self.text[self.tokens[begin][1] : last]
        opened = inside.count("(") > inside.count(")")
        return last + (opened and self.gaps[end].startswith(")"))

    def piece(self, begin: int, end: int, stays_from: int | None = None) -> bool:
        """Whether the words are one piece of the closed list. ``stays_from`` is the first word
        after them that stays, where a piece between is gone already."""
        after = end if stays_from is None else stays_from
        last = after >= len(self.words)
        left = self.gaps[begin] if begin else ""
        right = self.gaps[after]
        if after == end:
            right = right[self._stops(begin, end) - self.tokens[end - 1][2] :]
        follows = "" if last else self.words[after]
        if ":" in right or (follows in _BOUNDS and follows not in _CLAUSE_JOINS and not last):
            return False
        joined = self._joined(begin)
        body = begin + joined
        # "We say that A and that it B": the second "that" opens a clause with its own subject.
        body += bool(joined) and self.words[body : body + 1] == ["that"]
        head = 0 if joined else self._joined_after(begin, end)
        stop = end - head
        if body >= stop:
            return False
        if any(re.search(r"[.!?]\W*\s", self.gaps[n]) for n in range(begin + 1, end)):
            return False
        if "(" in left and ")" in right and not joined:
            return self._bracket(begin, end)
        if "(" in right or follows in ("which", "who", "whose", "whom", "that"):
            return False
        if not head and not last and "," in right and self._goes_on(after):
            return False
        ends = last or bool(set(",;)") & set(right)) or follows in _CLAUSE_JOINS
        if (
            self._consequence(begin, end, left)
            and ends
            and (last or follows in _CLAUSE_JOINS or ";" in right)
        ):
            return True
        if self._denied_beside(begin, end, after, ends):
            return True
        clause = self._clause(body, stop)
        bounds = _BOUNDS - _IN_A_CLAUSE if clause else _BOUNDS
        if self._has(body, stop, bounds) or self.words[body] in _PREPOSITIONS | _BOUNDS:
            return False
        if self.words[body] in _BACK and (not clause or self._speaks_of_the_rest(body, stop)):
            return False
        if ";" in left or (begin == 0 and ";" in right):
            whole = last or ";" in right
            return whole and clause and (last or not self._points_back(after))
        if ":" in left:
            return (last or ";" in right) and clause and not self._sums_up(begin)
        if joined:
            return self._joined_piece(begin, body, stop, after, ends, clause)
        if head:
            return self._head_piece(begin, stop, after, clause)
        if "," in left and "," in right and self._apposition(begin, end, follows):
            return True
        return (
            "," in left and ("," in right or follows == "and") and self._listed(begin, end, after)
        )

    def _joined(self, n: int) -> int:
        """How many words join what begins at ``n`` to what stands before it."""
        if self.words[n] == "and":
            return 1
        return 3 if self.words[n : n + 3] == ["as", "well", "as"] else 0

    def _joined_after(self, begin: int, end: int) -> int:
        if self.words[end - 1] == "and":
            return 1
        return 3 if self.words[max(end - 3, begin) : end] == ["as", "well", "as"] else 0

    def _bracket(self, begin: int, end: int) -> bool:
        """A bracket goes that only names a value of what stands before it."""
        said = self.text[self.tokens[begin][1] : self.tokens[end - 1][2]]
        first, stop = self._part(begin)
        return (
            any(self._value(n) for n in range(begin, end))
            and not self._has(begin, end, _BOUNDS | _DENYING)
            and self.words[begin] not in _PREPOSITIONS
            and not carries_negation(said)
            and _HEDGE.search(said) is None
            and not self._has(first, stop, _AS_A_WHOLE)
        )

    def _goes_on(self, n: int) -> bool:
        """Whether what stands after a comma says more of the word before it: ", including A"."""
        word = self.words[n]
        return (
            word in _PREPOSITIONS or word == "namely" or bool(_ENDS_AS_SAID.fullmatch(self.raw[n]))
        )

    def _consequence(self, begin: int, end: int, left: str) -> bool:
        """A clause that draws a conclusion from what stands: ", which shows that ...", ", so
        ...". What it is drawn from is said without it."""
        if "," not in left or end - begin < 3:
            return False
        words = self.words[begin : begin + 2]
        if words[0] == "which":
            return words[1] in _SHOWS and not self._has(begin + 1, end, _DENYING | _BOUNDS)
        return (
            words[0] == "so"
            and words[1] not in ("long", "far", "as", "if", "when", "only")
            and not self._has(begin + 1, end, _BOUNDS - _IN_A_CLAUSE)
        )

    def _denied_beside(self, begin: int, end: int, after: int, ends: bool) -> bool:
        """One of the things a clause denies together: "no A is in B or in C" denies each."""
        tail, head = self.words[begin] == "or", self.words[end - 1] == "or"
        if tail == head or end - begin < 2 or (tail and not ends) or after == end - 1:
            return False
        first, stop = self._part(begin)
        body = range(begin + tail, end - head)
        if _TURNS.search(self.text, self.tokens[first][1], self.tokens[stop - 1][2]):
            return False
        if (
            not self._has(first, begin, _DENYING)
            or self._has(first, stop, _BOUNDS - {"or", "than", "above", "below"})
            or self._has(first, stop, _AS_A_WHOLE)
            or self._has(body.start, body.stop, _DENYING | _BACK)
        ):
            return False
        opens = self.words[body.start]
        if opens not in _PREPOSITIONS and any(self._verb(n, body.stop) for n in body):
            return False
        if head:
            return after < len(self.words) and self.words[after] == opens
        return opens not in _PREPOSITIONS or opens in self.words[first:begin]

    def _speaks_of_the_rest(self, begin: int, end: int) -> bool:
        """Whether a clause that begins with "it" or "this" denies or doubts what it points to."""
        said = self.text[self.tokens[begin][1] : self.tokens[end - 1][2]]
        return self.words[begin] not in ("it", "they") or bool(
            carries_negation(said) or _HEDGE.search(said) or _TURNS.search(said)
        )

    def _points_back(self, at: int) -> bool:
        """Whether what stands after the piece points back to it: "and runs it"."""
        end = at + 1
        while end < len(self.words) and not self._joins(end):
            end += 1
        return self._has(at, end, _BACK - {"that", "which", "who", "whose", "whom"})

    def _sums_up(self, begin: int) -> bool:
        first = begin
        while first > 0 and not self._parts(first):
            first -= 1
        first = min(first, begin - 1)
        while first > 0 and not self._parts(first):
            first -= 1
        return self._has(first, begin, _AS_A_WHOLE | _set("following these this such"))

    def _counted(self, begin: int, end: int) -> bool:
        """Whether a number before the list says how many items it has ("two files, A and B")."""
        first, _stop = self._part(begin)
        joins = 0
        for n in range(end - 1, first - 1, -1):
            if self.words[n] == "and" or "," in self.gaps[n]:
                joins += 1 if self.words[n - 1] != "and" else 0
            numbers = numbers_in(self.words[n])
            if n < begin and numbers & {joins, joins + 1} and joins and numbers != {1}:
                return True
        return False

    def _in_a_list_of_its_own(self, begin: int, end: int) -> bool:
        """Whether an item may go from its list with the rest of it as true as before."""
        first, stop = self._part(begin)
        whole = any(
            self.words[n] in _AS_A_WHOLE and self.words[max(n - 1, 0)] != "rather"
            for n in range(first, stop)
        )
        return not whole and not self._counted(begin, end)

    def _joined_piece(
        self, begin: int, body: int, stop: int, after: int, ends: bool, clause: bool
    ) -> bool:
        """What "and" joins to the part before it, which stays."""
        if clause and ends:
            return begin > 0
        if begin == 0 or not self._in_a_list_of_its_own(begin, stop):
            return False
        last = after >= len(self.words)
        acts = self._verb(body, stop)
        more = not last and (self.words[after] == "and" or "," in self.gaps[after])
        if not ends:
            # A value goes from beside its like, whatever is said of both.
            return (
                stop - body == 1
                and self._value(body)
                and self._value(begin - 1)
                and self.words[after] in _PREPOSITIONS | _AUXILIARIES
            )
        if body + 1 < stop and _ENDS_AS_SAID.fullmatch(self.raw[body + 1]):
            return False
        if more:
            return not self._points_back(after)
        # Said last, where and for what may be said of all that is joined.
        if self.words[body] in ("a", "an"):
            allowed = _set("of at from to")
        elif acts:
            allowed = _set("of to into from")
        else:
            allowed = frozenset()
            if any(_ENDS_AS_SAID.fullmatch(word) for word in self.raw[body + 1 : stop]):
                return False
        return all(
            word not in _PREPOSITIONS
            or word in allowed
            or (word == "at" and acts and n + 1 < stop and self._value(n + 1))
            for n, word in enumerate(self.words[body:stop], body)
        )

    def _head_piece(self, begin: int, stop: int, after: int, clause: bool) -> bool:
        """What stands before an "and" whose second part stays, with the subject and the verb
        the first had where it has none of its own."""
        if after >= len(self.words) or self.gaps[after].strip() or self._points_back(after):
            return False
        until = after + 1
        while until < len(self.words) and not self._joins(until):
            until += 1
        if begin == 0 or ";" in self.gaps[begin]:
            if clause:
                return self._clause(after, until)
            return (
                stop - begin == 1
                and self._value(begin)
                and self._value(after)
                and self._in_a_list_of_its_own(begin, until)
            )
        if self.gaps[begin].strip(" \t,") or not self._in_a_list_of_its_own(begin, until):
            return False
        if self._verb(begin, stop):
            return self._verb(after, until) and "," not in self.gaps[begin]
        # Things after the verb that stays: each begins as a thing does, and none acts.
        opens = [begin, *(n for n in range(begin + 1, stop) if "," in self.gaps[n]), after]
        return (
            all(self._begins_a_thing(n) for n in opens)
            and not self._has(begin, stop, _PREPOSITIONS)
            and not any(self._verb(n, stop) for n in range(begin + 1, stop))
            and not any(self._verb(n, until) for n in range(after + 1, until))
        )

    def _begins_a_thing(self, n: int) -> bool:
        return (
            self.words[n] in _DETERMINERS
            or self._value(n)
            or AMOUNT_WORD.fullmatch(self.words[n]) is not None
        )

    def _apposition(self, begin: int, end: int, follows: str) -> bool:
        """A name beside the subject: "the file, a console program, is ..."."""
        said = self.text[self.tokens[begin][1] : self.tokens[end - 1][2]]
        return (
            self.words[begin] in ("a", "an")
            and follows in _AUXILIARIES
            and _HEDGE.search(said) is None
        )

    def _listed(self, begin: int, end: int, after: int) -> bool:
        """An item between the commas of a list that "and" closes, or of values in a bracket."""
        if not self._in_a_list_of_its_own(begin, after) or self._clause(begin, end):
            return False
        if _ENDS_AS_SAID.fullmatch(self.raw[begin]) and not self._verb(begin, end):
            return False
        if self.words[begin] in _BACK | _DENYING or self._points_back(after):
            return False
        # An item is what the next one is: a thing beside things, an act beside acts.
        follows = after + (self.words[after] == "and")
        if self._verb(follows, len(self.words)) and not self._verb(begin, end):
            return False
        n = after
        while n < len(self.words):
            if n > after and set(";:()") & set(self.gaps[n]):
                return ")" in self.gaps[n] and all(self._value(k) for k in range(begin, n))
            if self.words[n] == "or" or (
                "," in self.gaps[n] and self.words[n] in _BOUNDS | _PREPOSITIONS | _BACK
            ):
                return False
            if self.words[n] == "and":
                return True
            n += 1
        return ")" in self.gaps[n] and all(self._value(k) for k in range(begin, n))

    # -- what is left ------------------------------------------------------

    def without(self, begin: int, end: int) -> str:
        """The sentence without the words, with the marks that stood around them."""
        first, last = self.tokens[begin][1], self._stops(begin, end)
        if begin == 0 or (not self._joined(begin) and self._joined_after(begin, end)):
            rest = self.text[:first] + self.text[self.tokens[end][1] :]
            return rest[:1].upper() + rest[1:] if begin == 0 else rest
        if "(" in self.gaps[begin] and ")" in self.gaps[end]:
            left, right = self.text.rindex("(", 0, first), self.text.index(")", last) + 1
            return self.text[:left].rstrip() + self.text[right:]
        return self.text[: self.tokens[begin - 1][2]] + self.text[last:]


# How far a run of words may be read as beginning earlier or later, over the same words.
_AROUND = 3
AMOUNT_WORD = re.compile(AMOUNT, re.IGNORECASE)


def cuts_of(sentence: str) -> Iterator[tuple[int, int, str]]:
    """Each sentence left by taking one piece out of ``sentence``, the shortest piece first, with
    where the piece begins and ends in it. At most :data:`_TRIED` parts are looked at."""
    if len(sentence) > _LONGEST:
        return
    said = _Pieces(sentence)
    count = len(said.words)
    places = [0, *(n for n in range(1, count) if said._joins(n) or said._joins(n - 1)), count]
    places = list(dict.fromkeys(places))[: _SPLITS + 1]
    spans = sorted(
        ((a, b) for a in places for b in places if a < b and b - a < count),
        key=lambda span: (span[1] - span[0], span[0]),
    )
    for begin, end in spans[:_TRIED]:
        if not said._closed(begin, end) or not said.piece(begin, end):
            continue
        left = said.without(begin, end)
        if not cut_wrongly(sentence, left):
            yield said.tokens[begin][1], said.tokens[end - 1][2], left


CUT_CHANGES = "a cut takes words out and changes none"
CUT_PARTS = "a cut takes a number, an address or a path out whole, with its unit and what bounds it"
CUT_TURNS = (
    "a cut may take out what is denied, doubted or bounded, never the word of it alone; a denied "
    "part goes whole or stays whole"
)


CUT_PIECES = (
    'a cut takes out one whole item of a list or one whole clause, joined by "and", "as well as" '
    'or ";", and never a part that says when, where, under what condition or but for what the '
    "rest holds; the rest keeps its subject and its verb. Cut such an item or clause, or correct "
    "the sentence with a row"
)


def cut_wrongly(old: str, new: str) -> str:
    """Why ``new`` is not ``old`` with a part cut out, "" where it is."""
    if len(old) > _LONGEST:
        return CUT_PIECES
    words = _tokens(old)
    now = [word for word, _at, _end in _tokens(new)]
    was = [word for word, _at, _end in words]
    pieces = _Pieces(old)
    ways = _stays(was, now) or _joined_anew(pieces, now)
    if any(new.count(mark) > old.count(mark) for mark in '?!;:()"“”`'):
        return CUT_CHANGES
    if not now or now == was or not ways:
        parts = set(now) - set(was)
        if any(part[:1].isdigit() and any(part in word for word in was) for part in parts):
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
        elif any(
            all(_kept(*span)) and not _denies_the_rest(pieces, way, *span) for span in denied
        ) or any(
            _kept(begin, end)[1] and _kept(clause, stop)[0] for begin, end, clause, stop in turned
        ):
            why = why or CUT_TURNS
        elif not _only_pieces(pieces, way):
            why = why or CUT_PIECES
        else:
            return ""
    return why


def _runs(stays: list[bool]) -> Iterator[tuple[int, int]]:
    """Where each run of words that do not stay begins and ends."""
    at = 0
    while at < len(stays):
        end = at
        while end < len(stays) and not stays[end]:
            end += 1
        if end > at:
            yield at, end
        at = end + 1


def _only_pieces(said: _Pieces, stays: list[bool]) -> bool:
    """Whether each run of words that does not stay is made of pieces that may go."""
    return all(said.go(*run) for run in _runs(stays))


def _denies_the_rest(said: _Pieces, stays: list[bool], begin: int, end: int) -> bool:
    """Whether all that goes of a denied clause is one of the things it denies together."""
    return all(
        said.denied_together(first, last)
        for first, last in _runs(stays)
        if said.tokens[first][1] < end and begin < said.tokens[last - 1][2]
    )


def _joined_anew(old: _Pieces, now: list[str]) -> list[list[bool]]:
    """Which words of ``old`` stay where a list lost its last item and "and" stands where its
    comma stood: "A, B and C" as "A and B"."""
    for n in range(1, len(now) - 1):
        if now[n] != "and":
            continue
        ways = _stays(old.words, now[:n] + now[n + 1 :])
        for way in ways:
            last = [at for at, stays in enumerate(way) if stays][n]
            if "," in old.gaps[last]:
                return ways
    return []
