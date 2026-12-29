"""What a statement of a report names as its entry, and where a reader looks first if it names none.

A statement (``reporting.statements``) rests on the entries it cites itself, else on those of
the one record it stands in: :class:`Grounds` answers which. Every other statement is
``NOTHING_YET``, and no entry is ever attached to it here. For such a statement the answer names
places to look first (:class:`PlaceToLook`): the entries its paragraph cites that hold one or
more of its values.

A place to look proves nothing. That an entry holds a value says neither that the entry states
what the sentence says of it, nor that it does not state the opposite: a listing of what was
not found holds the same names. Only a reader of the entry can tell.
"""

from __future__ import annotations

import json
import re
from collections.abc import Collection
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal

from malspark.agents.listing_notes import _found_nothing
from malspark.analysis.detonation_reads import later_detonation_name
from malspark.pipeline.validation import _stated_spellings, _text_holds
from malspark.reporting.entry_denials import checkable_values, value_held
from malspark.reporting.statement_rows import detonation_read
from malspark.reporting.statements import RECORD, Statement

if TYPE_CHECKING:
    from malspark.pipeline.validation import EntryTexts

ITSELF: Literal["itself"] = "itself"
ITS_OBJECT: Literal["its object"] = "its object"
NOTHING_YET: Literal["nothing yet"] = "nothing yet"

# How many of a paragraph's entries are read for one statement; the ones left are counted.
_ENTRIES_READ = 40


@dataclass(frozen=True)
class PlaceToLook:
    """An entry a reader may open first, and why: the values of the statement it holds. It is
    no evidence for the statement."""

    entry: str
    holds: tuple[str, ...]
    # The detonation it was read of, in words, "" for an entry of none and in a run of one.
    detonation: str = ""


@dataclass(frozen=True)
class Rests:
    """What a statement names as its entries, and by which way. With ``NOTHING_YET``
    ``entries`` is empty, ``look_first`` holds the places to look, the most promising first,
    and ``unread`` counts the entries of the paragraph that were not read for them
    (:data:`_ENTRIES_READ`)."""

    by: Literal["itself", "its object", "nothing yet"]
    entries: tuple[str, ...] = ()
    look_first: tuple[PlaceToLook, ...] = ()
    unread: int = 0


@dataclass
class Grounds:
    """The run's entries as a statement is asked of them, each value read once per entry."""

    entries: EntryTexts
    # The further detonations the run read, by name.
    _later: frozenset[str] = field(default=frozenset(), repr=False)
    _holds: dict[tuple[str, str], bool] = field(default_factory=dict, repr=False)
    _answers: dict[str, bool] = field(default_factory=dict, repr=False)
    _calls: dict[str, str] = field(default_factory=dict, repr=False)
    _last: tuple[tuple[str, ...], list[str]] = field(default=((), []), repr=False)

    @classmethod
    def of(cls, entries: EntryTexts) -> Grounds:
        named = {later_detonation_name(entry) for entry in entries.entries.values()}
        return cls(entries, frozenset(named - {""}))

    def rests_on(self, statement: Statement) -> Rests:
        """What ``statement`` names. An id the run never issued is no entry."""
        # A section's list is what the section rests on, never one sentence of it.
        of_record = statement.of_record if statement.kind == RECORD else ()
        for by, ids in ((ITSELF, statement.cites), (ITS_OBJECT, of_record)):
            issued = self.issued(ids)
            if issued:
                return Rests(by, issued)
        return self._to_look(statement)

    def issued(self, ids: Collection[str]) -> tuple[str, ...]:
        """Those of ``ids`` this run issued: its entries, and the items its sandbox index
        states, whether or not an item's own text can be read here."""
        index = getattr(self.entries.items, "index", None)
        return tuple(
            one
            for one in ids
            if self.entries.of_the_run(one) or (index is not None and bool(index.known(one)))
        )

    # -- where to look -----------------------------------------------------

    def _to_look(self, statement: Statement) -> Rests:
        beside = self._beside(statement.of_paragraph)
        if not beside or not statement.states:
            return Rests(NOTHING_YET)
        values = checkable_values(statement.asked)
        spoken = self._detonations_named(statement.asked)
        found: list[tuple[bool, int, PlaceToLook]] = []
        for key in beside[:_ENTRIES_READ]:
            holds = tuple(value for value in values if self._answers_with(key, value))
            if not holds or not self._answered(key):
                continue
            entry = self._entry(key)
            read = detonation_read(entry, bool(self._later))
            another = bool(read and spoken and later_detonation_name(entry) not in spoken)
            found.append((another, -len(holds), PlaceToLook(key, holds, read)))
        found.sort(key=lambda one: one[:2])
        return Rests(
            NOTHING_YET,
            look_first=tuple(place for _another, _count, place in found),
            unread=max(len(beside) - _ENTRIES_READ, 0),
        )

    def _beside(self, ids: tuple[str, ...]) -> list[str]:
        """The entries of a paragraph, read once for the statements that share its tuple."""
        if ids is not self._last[0]:
            self._last = (ids, [i for i in self.issued(ids) if i in self.entries.texts])
        return self._last[1]

    def _entry(self, key: str) -> Any:
        return self.entries.entries.get(self.entries.holder_of.get(key) or key)

    def _answered(self, key: str) -> bool:
        """Whether an entry's call did not fail and found something."""
        if key not in self._answers:
            entry = self._entry(key)
            self._answers[key] = (
                entry is not None
                and key not in self.entries.failed
                and not _found_nothing(entry, self.entries.answer_of(key))
            )
        return self._answers[key]

    def _answers_with(self, key: str, value: str) -> bool:
        """Whether an entry holds ``value`` whole and its own call does not name it: an answer
        repeats what it was asked for, found or not."""
        if (key, value) not in self._holds:
            self._holds[key, value] = value_held(self.entries, key, value) and not self._asked_for(
                key, value
            )
        return self._holds[key, value]

    def _asked_for(self, key: str, value: str) -> bool:
        if key not in self._calls:
            args = getattr(self._entry(key), "args", None) or {}
            self._calls[key] = json.dumps(args, ensure_ascii=False, default=str).lower()
        # A path stands in the call's text with its backslashes doubled, which is one of the
        # spellings.
        return any(
            _text_holds(self._calls[key], form, fields=True)
            for form in _stated_spellings(value, numbers=True)
        )

    def _detonations_named(self, text: str) -> set[str]:
        """The detonations of the run ``text`` names, the job's own as ``""``."""
        low = text.lower()
        named = {word for word in re.findall(r"\bd\d{1,3}\b", low) if word in self._later}
        for match in _NTH_DETONATION.finditer(low):
            nth = _NTH.index(match.group(1)) + 1 if match.group(1) else 1
            named.add(f"d{nth}" if nth > 1 else "")
        return named


_NTH = ("first", "second", "third", "fourth", "fifth")
_NTH_DETONATION = re.compile(rf"\b(?:({'|'.join(_NTH)})|job's\s+own)\s+detonation\b")
