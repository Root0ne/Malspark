"""A denial of a run another part of the report states on an entry.

A section 5 writer that was not shown an entry may deny what its rows record, while a claim or
another passage states it and cites the entry. The two stand in one report, and nothing ties
them. These readers tie a denial to such a statement in the two forms code can answer
(``entry_denials.certain_denials``): the statement affirms a value the denial is about, and a
row of the entry it cites, marked by the platform as of the sample's process tree, shows what
is denied (``entry_denials.rows_against``). Every other denial stays as its writer wrote it.

The entry's row has to show it, so a claim alone never sets a denial aside. English texts of a
model; each reader is one pass over its text.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from malspark.pipeline.validation import _sentence_pieces
from malspark.reporting.entry_denials import (
    CertainDenial,
    HeldRow,
    affirmed_values,
    certain_denials,
    rows_against,
)
from malspark.schemas.evidence import entry_ids_in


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


def denials_of(text: str) -> list[tuple[str, CertainDenial]]:
    """The sentences of ``text`` denying a run or a sighting alone, each with that clause."""
    out: list[tuple[str, CertainDenial]] = []
    for paragraph in text.split("\n\n"):
        for piece, begin, _end in _sentence_pieces(paragraph):
            # What stands before it in the paragraph may say which run it is about.
            before = paragraph[max(0, begin - _BEFORE_CHARS) : begin]
            out.extend((piece.strip(), denial) for denial in certain_denials(piece, before))
    return out


# How far back a denial's paragraph is read for a run or a place it is narrowed to.
_BEFORE_CHARS = 300
# The most entries a statement's record cites for them to stand for a sentence citing none.
_RECORD_CITES = 8


def _stated(statement: Statement) -> Iterator[tuple[dict[str, str], tuple[str, ...]]]:
    """The values each sentence of ``statement`` affirms, with the entries it cites (else
    those of its record)."""
    record = tuple(sorted(statement.cites)) if len(statement.cites) <= _RECORD_CITES else ()
    for piece, _begin, _end in _sentence_pieces(statement.text):
        cited = tuple(sorted(entry_ids_in(piece))) or record
        if cited and (affirmed := affirmed_values(piece)):
            yield affirmed, cited


def tied_denials(
    denials: Sequence[tuple[str, CertainDenial]],
    statements: Iterable[Statement],
    entries: Mapping[str, Any],
    common: Callable[[str], bool],
) -> list[Tied]:
    """Each of ``denials`` the first of ``statements`` stands against on an entry whose rows
    show otherwise. ``entries`` by lowered id; ``common`` says which values tell nothing apart."""
    if not denials:
        return []
    stated = [(s.place, affirmed, cited) for s in statements for affirmed, cited in _stated(s)]

    def _tied(sentence: str, denial: CertainDenial) -> Tied | None:
        if any(common(value) for value in denial.values):
            return None
        for place, affirmed, cited in stated:
            for entry in cited:
                values, rows = rows_against(denial, entry, entries.get(entry), affirmed)
                if rows := tuple(row for row in rows if row.in_tree):
                    return Tied(sentence, place, entry, values, rows)
        return None

    return [tied for one in denials if (tied := _tied(*one))]
