"""What a statement of a report names as its entry, and where a reader looks first if it names none.

A statement (``reporting.statements``) rests on the entries it cites itself, else on those of
the one record it stands in: :class:`Grounds` answers which. Every other statement is
``NOTHING_YET``, and no entry is ever attached to it here. For such a statement the answer names
places to look first (:class:`PlaceToLook`): the entries its paragraph cites that hold one or
more of its values, and after them, each with its reason, those that failed or found nothing and
those whose own call names a value. Those with none of this are counted.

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
from malspark.agents.tool_fence import quoted_value
from malspark.analysis.detonation_reads import later_detonation_name
from malspark.pipeline.validation import _stated_spellings, _text_holds
from malspark.reporting.entry_denials import checkable_values, value_held
from malspark.reporting.statement_rows import detonation_read
from malspark.reporting.statements import RECORD, Statement
from malspark.utils.written_forms import ids_written_out

if TYPE_CHECKING:
    from malspark.pipeline.validation import EntryTexts

ITSELF: Literal["itself"] = "itself"
ITS_OBJECT: Literal["its object"] = "its object"
NOTHING_YET: Literal["nothing yet"] = "nothing yet"

# How many of a paragraph's entries are read for one statement; the ones left are counted.
_ENTRIES_READ = 40


# Why an entry comes after the others.
ITS_CALL_FAILED: Literal["its call failed"] = "its call failed"
FOUND_NOTHING: Literal["it found nothing"] = "it found nothing"
ITS_OWN_CALL: Literal["its own call names them"] = "its own call names them"


@dataclass(frozen=True)
class PlaceToLook:
    """An entry a reader may open first, and why: the values of the statement it holds. It is
    no evidence for the statement."""

    entry: str
    # The values it holds and its own call does not name: an answer repeats what it was asked.
    holds: tuple[str, ...] = ()
    # The detonation it was read of, in words, "" for an entry of none and in a run of one.
    detonation: str = ""
    # Why it comes after the others, "" for one that does not: a call that failed or found
    # nothing holds no value for certain, but is where a reader sees that a thing was not found.
    after: Literal["", "its call failed", "it found nothing", "its own call names them"] = ""
    # The values its own call names, which its answer may only repeat.
    asked_for: tuple[str, ...] = ()

    def lines(self) -> str:
        """The place in words, the values quoted as a sample's text is."""
        said: list[str] = []
        if self.after in (ITS_CALL_FAILED, FOUND_NOTHING):
            said.append(self.after)
        if self.holds:
            said.append(f"holds {_named(self.holds)}")
        if self.asked_for:
            said.append(f"its own call names {_named(self.asked_for)}, so it may only repeat it")
        read = f", read of {self.detonation}" if self.detonation else ""
        return f"{self.entry}{read}: {'; '.join(said)}"


def _named(values: tuple[str, ...]) -> str:
    return ", ".join(ids_written_out(quoted_value(value)) for value in values)


@dataclass(frozen=True)
class Rests:
    """What a statement names as its entries, and by which way. With ``NOTHING_YET``
    ``entries`` is empty, ``look_first`` holds the places to look, the most promising first,
    ``unread`` counts the entries of the paragraph that were not read for them (past
    :data:`_ENTRIES_READ`, or an item with no text here), and ``hold_none`` those read that
    answered and hold no value of the statement."""

    by: Literal["itself", "its object", "nothing yet"]
    entries: tuple[str, ...] = ()
    look_first: tuple[PlaceToLook, ...] = ()
    unread: int = 0
    hold_none: int = 0


@dataclass
class Grounds:
    """The run's entries as a statement is asked of them, each value read once per entry."""

    entries: EntryTexts
    # The further detonations the run read, by name.
    _later: frozenset[str] = field(default=frozenset(), repr=False)
    _holds: dict[tuple[str, str], bool] = field(default_factory=dict, repr=False)
    _asked: dict[tuple[str, str], bool] = field(default_factory=dict, repr=False)
    _reasons: dict[str, Literal["", "its call failed", "it found nothing"]] = field(
        default_factory=dict, repr=False
    )
    _calls: dict[str, str] = field(default_factory=dict, repr=False)
    # The entries read for the paragraph asked of last, and how many items of it have no text here.
    _last: tuple[tuple[str, ...], list[str], int] = field(default=((), [], 0), repr=False)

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
        beside, textless = self._beside(statement.of_paragraph)
        if not statement.states:
            return Rests(NOTHING_YET)
        values = checkable_values(statement.asked) if beside else []
        spoken = self._detonations_named(statement.asked)
        found: list[tuple[tuple[bool, bool, int, int], PlaceToLook]] = []
        hold_none = 0
        for key in beside[:_ENTRIES_READ]:
            asked_for = tuple(value for value in values if self._asked_for(key, value))
            holds = tuple(v for v in values if v not in asked_for and self._held(key, v))
            after = self._gave_nothing(key) or ("" if holds or not asked_for else ITS_OWN_CALL)
            if not (holds or after):
                hold_none += 1
                continue
            entry = self._entry(key)
            read = detonation_read(entry, bool(self._later))
            another = bool(read and spoken and later_detonation_name(entry) not in spoken)
            order = (bool(after), another, -len(holds), -len(asked_for))
            found.append((order, PlaceToLook(key, holds, read, after, asked_for)))
        found.sort(key=lambda one: one[0])
        return Rests(
            NOTHING_YET,
            look_first=tuple(place for _order, place in found),
            unread=max(len(beside) - _ENTRIES_READ, 0) + textless,
            hold_none=hold_none,
        )

    def _beside(self, ids: tuple[str, ...]) -> tuple[list[str], int]:
        """The entries of a paragraph, and how many items it cites have no text here: read once
        for the statements that share its tuple."""
        if ids is not self._last[0]:
            issued = self.issued(ids)
            held = self.entries
            # An entry that answered with nothing has no text either, and is read as one.
            read = [one for one in issued if one in held.texts or one in held.entries]
            self._last = (ids, read, len(issued) - len(read))
        return self._last[1], self._last[2]

    def _entry(self, key: str) -> Any:
        return self.entries.entries.get(self.entries.holder_of.get(key) or key)

    def _gave_nothing(self, key: str) -> Literal["", "its call failed", "it found nothing"]:
        """Whether an entry's call failed or its answer holds nothing, in words."""
        if key not in self._reasons:
            entry = self._entry(key)
            if key in self.entries.failed or not getattr(entry, "ok", True):
                self._reasons[key] = ITS_CALL_FAILED
            elif _found_nothing(entry, self.entries.answer_of(key)):
                self._reasons[key] = FOUND_NOTHING
            else:
                self._reasons[key] = ""
        return self._reasons[key]

    def no_evidence(self, key: str, text: str) -> str:
        """Why an entry can show nothing of ``text``, "" where it may: its call failed, or it was
        read of another detonation than the one ``text`` names."""
        if self._gave_nothing(key) == ITS_CALL_FAILED:
            return f"the call of {key} failed, so it shows nothing"
        entry, spoken = self._entry(key), self._detonations_named(text)
        read = detonation_read(entry, True)
        if read and spoken and later_detonation_name(entry) not in spoken:
            return f"{key} was read of {read}, and the sentence names another"
        return ""

    def _held(self, key: str, value: str) -> bool:
        if (key, value) not in self._holds:
            self._holds[key, value] = value_held(self.entries, key, value, failed=True)
        return self._holds[key, value]

    def _asked_for(self, key: str, value: str) -> bool:
        """Whether an entry's own call names ``value``."""
        if (key, value) not in self._asked:
            if key not in self._calls:
                args = getattr(self._entry(key), "args", None) or {}
                self._calls[key] = json.dumps(args, ensure_ascii=False, default=str).lower()
            # A path stands in the call's text with its backslashes doubled, which is one of the
            # spellings.
            self._asked[key, value] = any(
                _text_holds(self._calls[key], form, fields=True)
                for form in _stated_spellings(value, numbers=True)
            )
        return self._asked[key, value]

    def _detonations_named(self, text: str) -> set[str]:
        """The detonations of the run ``text`` names, the job's own as ``""``."""
        low = text.lower()
        named = {word for word in re.findall(r"\bd\d{1,3}\b", low) if word in self._later}
        if _NTH_DETONATION.search(low):
            if _THE_JOB_S_OWN.search(low):
                named.add("")
            for match in _BARE_NTH.finditer(low):
                ends = sorted(_NTH.index(end) for end in match.group("nth", "last") if end)
                named.update(f"d{n + 1}" if n else "" for n in range(ends[0], ends[-1] + 1))
        return named


_NTH = ("first", "second", "third", "fourth", "fifth")
# "The first and the second detonation" names two, and no more than there are words for.
_NTH_DETONATION = re.compile(
    rf"\b(?:((?:{'|'.join(_NTH)})(?:(?:\s*,|\s+(?:and|or|nor|to))(?:\s+(?:and|or|in))?"
    rf"(?:\s+the)?\s+(?:{'|'.join(_NTH)})){{0,{len(_NTH) - 1}}}+)|job's\s+own)\s+detonations?\b"
)
_THE_JOB_S_OWN = re.compile(r"\bjob's\s+own\s+detonations?\b")
# Beside one of those, an ordinal without a noun of its own names one too: "unlike the first
# detonation, in the second it stops the spooler", "from the first to the third detonation". An
# adverb does not ("at first", "second, it deletes"), nor one that counts another thing ("the first
# or only process", "the first to write a note").
_BARE_NTH = re.compile(
    rf"\b(?:(?P<the>the\s+)|(?<!at ))\b(?P<nth>{'|'.join(_NTH)})\b"
    rf"(?:\s+(?:to|through)\s+(?:the\s+)?(?P<last>{'|'.join(_NTH)})\b)?"
    r"(?=\s+detonations?\b|\s*(?:[.;:)]|$)|\s+(?:it|they)\b"
    r"|(?:\s*,(?!\s+(?:the|in)\b))?\s+"
    r"(?:(?:and|or|but|nor|not|to|through|as|well|than|in|the)\s+){0,5}"
    rf"(?:{'|'.join(_NTH)})\b"
    r"|(?(the)\s*,(?!\s+an?\b)|(?!)))"
)
