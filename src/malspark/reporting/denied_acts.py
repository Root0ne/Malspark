"""A denial of an act another part of the report states on an entry.

A section 5 writer that was not shown an entry may deny the act its rows record, while a
claim or another passage states that act and cites the entry. The two stand in one report,
and nothing ties them. These readers tie a denial to such a statement where all of it can be
compared by code: a named value of the denial (its own, or one of its paragraph about the act
denied) that a sentence of the statement affirms, the denied act by a word of it in that same
sentence, and a row of the entry the sentence cites that holds the value, records the act, is
marked by the platform as of the sample's process tree and does not say that it failed.

The entry's row has to show the act, so a claim alone never sets a denial aside. A question
left open denies nothing. English texts of a model; each reader is one pass over its text.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from malspark.pipeline.validation import _sentence_pieces
from malspark.reporting.absence_answers import said_of
from malspark.reporting.entry_denials import (
    HeldRow,
    affirmed_values,
    denied_parts,
    held_rows,
)
from malspark.reporting.shown_acts import RUN, acts_of, says_it_failed, shows_acts
from malspark.reporting.unread_denials import denied_act, value_words
from malspark.schemas.evidence import entry_ids_in


@dataclass(frozen=True)
class Denial:
    """A sentence denying an act, and the named values of the act: its own, and those of its
    paragraph a word of the denial names; and the acts denied (``shown_acts.acts_of``)."""

    sentence: str
    values: tuple[str, ...]
    acts: frozenset[str]


@dataclass(frozen=True)
class Statement:
    """What a passage states on entries: where it stands, its text and what its record
    cites."""

    place: str
    text: str
    cites: frozenset[str] = frozenset()


@dataclass(frozen=True)
class Tied:
    """A denial, the place stating the act, the entry it cites and the rows that match."""

    denial: str
    place: str
    entry: str
    values: tuple[str, ...]
    rows: tuple[HeldRow, ...]


# The words of an act any value may be made of: one shared alone ties nothing.
_ACT_WORDS = frozenset(
    "add call change create delete get load open process read registry run service set start "
    "stop write".split()
)


def _names(clauses: str, value: str, words: frozenset[str]) -> bool:
    """Whether a denial names ``value``: written in it, or by half of the words it is made of,
    not by one word of any act alone."""
    if not clauses or value.lower() in clauses.lower():
        return bool(clauses)
    said = said_of(clauses)
    shared = said.count(words)
    return 2 * shared >= len(words) and (shared > 1 or said.count(words - _ACT_WORDS) > 0)


def denials_of(text: str) -> list[Denial]:
    """The sentences of ``text`` that deny an act on a value, each with the values it is
    about and the acts."""
    out: list[Denial] = []
    for paragraph in text.split("\n\n"):
        pieces = [s.strip() for s, _begin, _end in _sentence_pieces(paragraph) if s.strip()]
        denied = [s for s in pieces if denied_act(s)]
        if not denied:
            continue
        named = {
            value: value_words(value) for s in pieces for value in affirmed_values(s, denied=True)
        }
        for sentence in denied:
            # The clauses denying the act alone: what the sentence says beside them it affirms.
            clauses = " ; ".join(part for part in denied_parts(sentence) if denied_act(part))
            acts = acts_of(clauses)
            values = tuple(v for v, words in named.items() if _names(clauses, v, words))
            if acts and values:
                out.append(Denial(sentence, values, acts))
    return out


# The most entries a statement's record cites for them to stand for a sentence citing none.
_RECORD_CITES = 8


def _stated(statement: Statement) -> Iterator[tuple[str, frozenset[str], tuple[str, ...]]]:
    """Each value ``statement`` affirms, lowered, with the acts its clause states and the
    entries its sentence cites (else those of its record)."""
    record = tuple(sorted(statement.cites)) if len(statement.cites) <= _RECORD_CITES else ()
    for piece, _begin, _end in _sentence_pieces(statement.text):
        cited = tuple(sorted(entry_ids_in(piece))) or record
        if not cited:
            continue
        for value, clause in affirmed_values(piece).items():
            yield value.lower(), acts_of(clause) or frozenset(), cited


def _states(acts: frozenset[str], denied: frozenset[str]) -> bool:
    """Whether a statement of ``acts`` states what a denial of ``denied`` denies: every act
    of it, that something was run aside where another act is denied beside it."""
    return (denied - {RUN} or denied) <= acts


def tied_denials(
    denials: Sequence[Denial],
    statements: Iterable[Statement],
    entries: Mapping[str, Any],
    common: Callable[[str], bool],
) -> list[Tied]:
    """Each of ``denials`` the first of ``statements`` stands against on an entry whose rows
    show the act. ``entries`` by lowered id; ``common`` says which values tell nothing apart."""
    if not denials:
        return []
    by_value: dict[str, list[tuple[str, str, frozenset[str]]]] = {}
    for statement in statements:
        for value, acts, cited in _stated(statement):
            by_value.setdefault(value, []).extend((statement.place, one, acts) for one in cited)
    read: dict[tuple[str, str], list[HeldRow]] = {}

    def _rows(entry: str, value: str) -> list[HeldRow]:
        if (entry, value) not in read:
            held = entries.get(entry)
            read[(entry, value)] = held_rows(held, (value,)) if held is not None else []
        return read[(entry, value)]

    def _tied(denial: Denial) -> Tied | None:
        for value in denial.values:
            if common(value):
                continue
            for place, entry, acts in dict.fromkeys(by_value.get(value.lower(), ())):
                if not _states(acts, denial.acts):
                    continue
                rows = tuple(
                    row
                    for row in _rows(entry, value)
                    if row.in_tree
                    and not row.listed
                    and shows_acts(row.fields, value, denial.acts)
                    and not says_it_failed(row.fields, value)
                )
                if rows:
                    return Tied(denial.sentence, place, entry, (value,), rows)
        return None

    return [tied for denial in denials if (tied := _tied(denial))]
