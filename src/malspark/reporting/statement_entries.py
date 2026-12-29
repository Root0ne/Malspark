"""What a statement of a report rests on, as far as code can say for certain.

A statement (``reporting.statements``) rests on the entries it cites itself, else on those of
the one record it stands in, else on an entry its paragraph cites that holds what it states.
:class:`Grounds` answers which, and nothing beyond: a statement none of the three settles is
``NOTHING_YET``, which says only that code names no entry for it.

The third way is taken only where one entry holds every value the statement writes, whole, and
two or more of them tell (:meth:`Grounds._tells`): a value standing in most entries, a name the
platform gave, what identifies the submitted file and a short number are held by an entry
whatever the statement says. A count is asked of no entry, and is named in the answer as not
asked. An entry never settles a statement by what its own call asked for, by an answer that
failed or found nothing, or by a row that says the value is not there; and a statement that
denies something, or says there is no other, is never settled by it.
"""

from __future__ import annotations

import json
import re
from collections.abc import Collection, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal

from malspark.agents.listing_notes import _found_nothing
from malspark.pipeline.validation import (
    _LISTED_PART_FLOOR,
    _prose_word,
    _stated_spellings,
    _text_holds,
    held_only_in_its_echo,
)
from malspark.reporting.absence_answers import carries_negation
from malspark.reporting.entry_denials import (
    HeldRow,
    HeldValues,
    _as_number,
    checkable_values,
    held_rows,
    says_what,
    stated_values,
    value_held,
)
from malspark.reporting.section_agreement import Refuted, _given_names
from malspark.reporting.statements import RECORD, Statement

if TYPE_CHECKING:
    from malspark.pipeline.validation import EntryTexts
    from malspark.reporting.models import MalwareReport

ITSELF: Literal["itself"] = "itself"
ITS_OBJECT: Literal["its object"] = "its object"
ITS_PARAGRAPH: Literal["its paragraph"] = "its paragraph"
NOTHING_YET: Literal["nothing yet"] = "nothing yet"

# How many values that tell an entry has to hold for a statement that does not cite it.
_VALUES_THAT_TELL = 2
# The most answers of the run two such values may stand in together.
_FEW_ENTRIES = 3
# The fewest digits of a number that tells: a shorter one counts things in any entry.
_TELLING_DIGITS = 4
# How many of a paragraph's entries are read for one statement; the ones left are counted.
_ENTRIES_READ = 40


@dataclass(frozen=True)
class Rests:
    """What a statement rests on: by which way, on which entries, and for an entry of its
    paragraph the values that pick it out and the counts it was not asked for (:func:`_counts`).
    ``unread`` counts the entries of the paragraph that were not read for it
    (:data:`_ENTRIES_READ`)."""

    by: Literal["itself", "its object", "its paragraph", "nothing yet"]
    entries: tuple[str, ...] = ()
    values: tuple[str, ...] = ()
    not_asked: tuple[str, ...] = ()
    unread: int = 0


@dataclass
class Grounds:
    """The run's entries as a statement is asked of them, each value read once per entry."""

    held: HeldValues
    # What the platform gave the sample, its launch arguments among it (``Refuted.gave``).
    given: Refuted = field(default_factory=Refuted)
    # What identifies the submitted file, lowered: its digests and its size, which an entry
    # holds because it names the file.
    file: frozenset[str] = frozenset()
    _holds: dict[tuple[str, str], bool] = field(default_factory=dict, repr=False)
    _answers: dict[str, bool] = field(default_factory=dict, repr=False)
    _calls: dict[str, str] = field(default_factory=dict, repr=False)
    _last: tuple[tuple[str, ...], list[str]] = field(default=((), []), repr=False)

    @classmethod
    def of(cls, entries: EntryTexts, report: MalwareReport) -> Grounds:
        identity = report.identity
        named = [
            *(value for value in identity.hashes.model_dump().values() if value),
            str(identity.file_size_bytes or ""),
        ]
        return cls(
            held=HeldValues(entries, _given_names(report)),
            given=Refuted.of(entries, report),
            file=frozenset(str(value).lower() for value in named if value),
        )

    # -- the ways ----------------------------------------------------------

    def rests_on(self, statement: Statement) -> Rests:
        """What ``statement`` rests on. An id the run never issued is no entry."""
        for by, ids in ((ITSELF, statement.cites), (ITS_OBJECT, self._of_the_record(statement))):
            issued = self.issued(ids)
            if issued:
                return Rests(by, issued)
        return self._of_the_paragraph(statement)

    @staticmethod
    def _of_the_record(statement: Statement) -> tuple[str, ...]:
        # A section's list is what the section rests on, never one sentence of it.
        return statement.of_record if statement.kind == RECORD else ()

    def _of_the_paragraph(self, statement: Statement) -> Rests:
        beside = self._beside(statement.of_paragraph)
        if not beside or not statement.states or _denies_others(statement.text):
            return Rests(NOTHING_YET)
        written = checkable_values(statement.text)
        counts = tuple(value for value in written if _counts(value))
        values = [value for value in written if value not in counts]
        telling = self._tells(statement.text, values)
        unread = max(len(beside) - _ENTRIES_READ, 0)
        if not _enough(telling) or self._widely_held(telling):
            return Rests(NOTHING_YET, unread=unread)
        # Those that tell first: they are the ones an entry most likely lacks.
        asked = sorted(values, key=lambda value: value not in telling)
        found = tuple(
            entry_id
            for entry_id in beside[:_ENTRIES_READ]
            if self.answers(entry_id)
            and _enough([value for value in telling if not self._asked_for(entry_id, value)])
            and self.holds(entry_id, asked)
        )
        if not found:
            return Rests(NOTHING_YET, unread=unread)
        return Rests(ITS_PARAGRAPH, found, tuple(telling), counts, unread)

    def _beside(self, ids: tuple[str, ...]) -> list[str]:
        """The entries of a paragraph, read once for the statements that share its tuple."""
        if ids is not self._last[0]:
            self._last = (ids, [i for i in self.issued(ids) if i in self.held.entries.texts])
        return self._last[1]

    # -- the entries -------------------------------------------------------

    def issued(self, ids: Collection[str]) -> tuple[str, ...]:
        """Those of ``ids`` this run issued: its entries, and the items its sandbox index
        states, whether or not an item's own text can be read here."""
        entries = self.held.entries
        index = getattr(entries.items, "index", None)
        return tuple(
            one
            for one in ids
            if entries.of_the_run(one) or (index is not None and bool(index.known(one)))
        )

    def answers(self, entry_id: str) -> bool:
        """Whether an entry answers something of its own: its call did not fail, found something
        and is no table the platform joined out of other entries, which are the ones to cite."""
        key = entry_id.lower()
        if key not in self._answers:
            entries = self.held.entries
            entry: Any = entries.entries.get(entries.holder_of.get(key) or key)
            self._answers[key] = (
                entry is not None
                and key not in entries.failed
                and not (getattr(entry, "args", None) or {}).get("joined")
                and not _found_nothing(entry, entries.answer_of(key))
            )
        return self._answers[key]

    def holds(self, entry_id: str, values: Sequence[str]) -> bool:
        """Whether an entry holds each of ``values`` whole as something it answers: beside
        what its own call asked for, and on a row that does not say the value is not there.
        The entry's rows are read once, and only where its text holds them all."""
        entry_id = entry_id.lower()
        if not all(self._stands_in(entry_id, value) for value in values):
            return False
        entries = self.held.entries
        entry = entries.entries.get(entries.holder_of.get(entry_id) or entry_id)
        forms = {value: _stated_spellings(value, numbers=True) for value in values}
        rows = held_rows(entry, [form for each in forms.values() for form in each]) if entry else []
        return not any(_denied(rows, each) for each in forms.values())

    def _stands_in(self, entry_id: str, value: str) -> bool:
        """Whether an entry's text holds ``value`` beside the echo of its own call."""
        key = (entry_id, value)
        if key not in self._holds:
            entries = self.held.entries
            forms = _stated_spellings(value, numbers=True)
            self._holds[key] = value_held(entries, entry_id, value) and not held_only_in_its_echo(
                entries,
                entry_id,
                lambda text: any(_text_holds(text, form, fields=True) for form in forms),
                forms,
            )
        return self._holds[key]

    def _asked_for(self, entry_id: str, value: str) -> bool:
        """Whether an entry's own call names ``value``: its answer speaks of it because it was
        asked to, whatever else is true of it."""
        entries = self.held.entries
        entry = entries.entries.get(entries.holder_of.get(entry_id.lower()) or entry_id.lower())
        key = entry_id.lower()
        if key not in self._calls:
            args = getattr(entry, "args", None) or {}
            self._calls[key] = json.dumps(args, ensure_ascii=False, default=str).lower()
        return value.lower() in self._calls[key]

    def _widely_held(self, telling: Sequence[str]) -> bool:
        """Whether two values alone stand together in more answers of the run than
        :data:`_FEW_ENTRIES`: which of them the statement was read in is then not said."""
        if len(telling) > _VALUES_THAT_TELL:
            return False
        low = [value.lower() for value in telling]
        entries = self.held.entries
        holding = {
            entries.holder_of.get(entry_id) or entry_id
            for entry_id, text in entries.texts.items()
            if all(value in text for value in low)
        }
        return len(holding) > _FEW_ENTRIES

    # -- the values --------------------------------------------------------

    def _tells(self, text: str, values: Sequence[str]) -> list[str]:
        """Those of ``values`` that tell one entry from another: quoted or written in a shape
        that names something, and neither given by the platform nor common in this run nor
        the submitted file's own."""
        named = set(stated_values(text))
        out: list[str] = []
        for value in values:
            number = _as_number(value)
            if number is not None:
                shaped = len(str(number)) >= _TELLING_DIGITS
            elif _FIGURE.fullmatch(value):
                shaped = sum(ch.isdigit() for ch in value) >= _TELLING_DIGITS
            else:
                shaped = value in named or " " in value or not _word(value)
            if shaped and not (
                self._names_the_file(value) or self.given.gave(value) or self.held.common(value)
            ):
                out.append(value)
        return out

    def _names_the_file(self, value: str) -> bool:
        low = value.lower()
        number = _as_number(value)
        return low in self.file or (number is not None and str(number) in self.file)


# A figure with a mark inside it: a version, a time, a share, an address of digits.
_FIGURE = re.compile(r"[\d.,:%/+-]+")
# A count joined to its unit ("a 10-byte name", "64-bit").
_COUNTED = re.compile(r"\d{1,4}-[A-Za-z]+")


def _counts(value: str) -> bool:
    """Whether ``value`` only counts: a number any text may hold by chance (``value_held``
    decides none of them), or one joined to its unit. No entry is chosen or refused by it."""
    number = _as_number(value)
    if number is not None:
        return len(str(number)) < _LISTED_PART_FLOOR
    return _COUNTED.fullmatch(value) is not None


# A word saying there is no other than what is named.
_NO_OTHER = re.compile(r"\b(?:only|sole|solely|exclusively)\b", re.IGNORECASE)


def _denies_others(text: str) -> bool:
    """Whether a sentence denies something, or says there is nothing beside what it names:
    an entry holding the named values shows neither."""
    return carries_negation(text) or _NO_OTHER.search(text) is not None


def _enough(telling: Sequence[str]) -> bool:
    """Whether ``telling`` picks an entry out: two values saying what a thing is, or one beside
    two addresses. An address alone says where in the file a thing stands, and entries of
    every kind write the same ones."""
    what = sum(1 for value in telling if says_what(value))
    return what >= _VALUES_THAT_TELL or (what > 0 and len(telling) > _VALUES_THAT_TELL)


def _word(value: str) -> bool:
    """Whether ``value`` is a word of the language or an abbreviation in capitals ("DNS"),
    which names a kind of thing and no one thing."""
    return _prose_word(value) or (value.isalpha() and value.rstrip("s").isupper())


# What a field of a row that says whether something is there is called.
_FOUND_KEY = re.compile(r"(?:^|_)(?:found|present|exists?|matched|match)$", re.IGNORECASE)
# A field longer than this is content, whose own words deny nothing of the row.
_SAID_CHARS = 160


def _denied(rows: Sequence[HeldRow], forms: Sequence[str]) -> bool:
    """Whether every row holding one of ``forms`` says it is not there."""
    low = [form.lower() for form in forms]
    of_it = [
        row
        for row in rows
        if any(form in said.lower() for _path, said in row.fields for form in low)
    ]
    return bool(of_it) and all(_denies(row.fields, low) for row in of_it)


def _denies(fields: Sequence[tuple[str, str]], low: Sequence[str]) -> bool:
    """Whether a row holding one of ``low`` says it is not there: a field that says whether
    something was found says no, or the short text writing the value denies it."""
    for path, said in fields:
        if _FOUND_KEY.search(path.rsplit(".", 1)[-1]) and said.strip().lower() in ("false", "0"):
            return True
        if len(said) <= _SAID_CHARS and any(form in said.lower() for form in low):
            outside = said.lower()
            for form in low:
                outside = outside.replace(form, " ")
            if carries_negation(outside):
                return True
    return False
