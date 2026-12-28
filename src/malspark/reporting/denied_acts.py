"""A denial of an act another part of the report states on an entry.

A section 5 writer that was not shown an entry may deny the act its rows record, while a
claim, an ATT&CK note or another passage states that act and cites the entry. The two stand
in one report, and nothing ties them. These readers tie a denial to such a statement by what
code can compare:

- a named value: the denial's own, or one of its paragraph about the act denied, that the
  statement affirms and that a row of the entry it cites holds, the row marked by the
  platform as of the sample's process tree;
- a technique: the denial writes its id or its name, or the kind of check its technique is,
  and a row of the entry the note cites holds a value the note names; for a denial set in
  what a run saw, a row of the sample's process tree.

The entry's rows have to match, so a claim alone never sets a denial aside. A question left
open denies nothing. English texts of a model; each reader is one pass over its text.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from malspark.pipeline.validation import _sentence_pieces
from malspark.reporting.absence_answers import said_of, set_in_a_run
from malspark.reporting.entry_denials import (
    HeldRow,
    affirmed_values,
    denied_parts,
    held_rows,
)
from malspark.reporting.unread_denials import denied_act, leaves_open, value_words
from malspark.schemas.evidence import entry_ids_in

# The checks a report denies by their kind, never by a technique's name, and the technique
# each kind is. The word denying stands before the kind: a sentence that names a debugger
# and denies what follows from it ("the debugger import gates nothing") denies no check.
_NO = r"\bno\s+(?:[\w-]{1,30}\s+){0,3}?"
_CHECK_KINDS = {
    "T1622": re.compile(
        _NO + r"(?:anti-?\s?(?:analysis|debug(?:ging)?)\b|debugger\b)", re.IGNORECASE
    ),
    "T1497": re.compile(
        _NO + r"(?:anti-?\s?(?:analysis|vm|sandbox)\b|sandbox\s+(?:check|detection|evasion))",
        re.IGNORECASE,
    ),
}
# A routine's name with its address, which a note on code names its evidence by.
_ROUTINE = re.compile(r"\b[A-Za-z]{2,12}_[0-9a-fA-F]{6,16}\b")
_TECHNIQUE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


@dataclass(frozen=True)
class Denial:
    """A sentence denying an act, and the named values of the act: its own, and those of its
    paragraph a word of the denial names."""

    sentence: str
    values: tuple[str, ...]

    def names_technique(self, technique_id: str, name: str) -> bool:
        """Whether the denial speaks of the technique: its id, its whole name, its kind."""
        if technique_id in _TECHNIQUE.findall(self.sentence):
            return True
        if " " in name and name.lower() in self.sentence.lower():
            return True
        kind = _CHECK_KINDS.get(technique_id.partition(".")[0])
        return kind is not None and kind.search(self.sentence) is not None


@dataclass(frozen=True)
class Statement:
    """What a passage states on entries: where it stands, its text, what its record cites,
    and the technique it is a note of (id and name), where it is one."""

    place: str
    text: str
    cites: frozenset[str] = frozenset()
    technique: tuple[str, str] = ("", "")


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


def _denies_a_check(sentence: str) -> bool:
    """Whether ``sentence`` denies a kind of check a technique is."""
    return any(kind.search(sentence) for kind in _CHECK_KINDS.values()) and not leaves_open(
        sentence
    )


def denials_of(text: str) -> list[Denial]:
    """The sentences of ``text`` that deny an act, each with the values it is about."""
    out: list[Denial] = []
    for paragraph in text.split("\n\n"):
        pieces = [s.strip() for s, _begin, _end in _sentence_pieces(paragraph) if s.strip()]
        denied = [s for s in pieces if denied_act(s) or _denies_a_check(s)]
        if not denied:
            continue
        named = {
            value: value_words(value) for s in pieces for value in affirmed_values(s, denied=True)
        }
        for sentence in denied:
            # The clauses denying the act alone: what the sentence says beside them it affirms.
            clauses = " ; ".join(part for part in denied_parts(sentence) if denied_act(part))
            out.append(
                Denial(
                    sentence, tuple(v for v, words in named.items() if _names(clauses, v, words))
                )
            )
    return out


# The most entries a statement's record cites for them to stand for a sentence citing none.
_RECORD_CITES = 8


def _stated(statement: Statement) -> Iterator[tuple[str, tuple[str, ...]]]:
    """Each value ``statement`` affirms, lowered, with the entries its sentence cites (else
    those of its record)."""
    record = tuple(sorted(statement.cites)) if len(statement.cites) <= _RECORD_CITES else ()
    for piece, _begin, _end in _sentence_pieces(statement.text):
        cited = tuple(sorted(entry_ids_in(piece))) or record
        if not cited:
            continue
        for value in affirmed_values(piece):
            yield value.lower(), cited
        if statement.technique[0]:
            for routine in dict.fromkeys(_ROUTINE.findall(piece)):
                yield routine.lower(), cited


def tied_denials(
    denials: Sequence[Denial],
    statements: Iterable[Statement],
    entries: Mapping[str, Any],
    common: Callable[[str], bool],
) -> list[Tied]:
    """Each of ``denials`` the first of ``statements`` stands against on an entry whose rows
    match. ``entries`` by lowered id; ``common`` says which values tell nothing apart."""
    if not denials:
        return []
    by_value: dict[str, list[tuple[str, str]]] = {}
    notes: list[tuple[Statement, list[tuple[str, tuple[str, ...]]]]] = []
    for statement in statements:
        stated = list(_stated(statement))
        if statement.technique[0]:
            notes.append((statement, stated))
        for value, cited in stated:
            by_value.setdefault(value, []).extend((statement.place, entry) for entry in cited)
    read: dict[tuple[str, tuple[str, ...]], list[HeldRow]] = {}

    def _rows(entry: str, values: tuple[str, ...]) -> list[HeldRow]:
        if (entry, values) not in read:
            held = entries.get(entry)
            read[(entry, values)] = held_rows(held, values) if held is not None else []
        return read[(entry, values)]

    def _by_value(denial: Denial) -> Tied | None:
        for value in denial.values:
            if common(value):
                continue
            for place, entry in dict.fromkeys(by_value.get(value.lower(), ())):
                rows = tuple(row for row in _rows(entry, (value,)) if row.in_tree)
                if rows:
                    return Tied(denial.sentence, place, entry, (value,), rows)
        return None

    def _by_technique(denial: Denial) -> Tied | None:
        seen = set_in_a_run(denial.sentence)
        for statement, stated in notes:
            if not denial.names_technique(*statement.technique):
                continue
            for value, cited in stated:
                for entry in () if common(value) else cited:
                    rows = tuple(row for row in _rows(entry, (value,)) if row.in_tree or not seen)
                    if rows:
                        return Tied(denial.sentence, statement.place, entry, (value,), rows)
        return None

    return [tied for denial in denials if (tied := _by_value(denial) or _by_technique(denial))]
