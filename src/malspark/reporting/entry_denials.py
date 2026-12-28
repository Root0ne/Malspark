"""What an entry a sentence cites holds against a rewrite that denies it.

A sentence of the report affirms something of a named value and cites the entry that
holds it; an answer of the agreement round turns it into a denial on another section's
words. The entry decides such a question, not the section, and code can read one part
of it: whether the value the sentence names stands in the entry it cites. These readers
serve that check (``section_agreement``) and the rows its question shows:

- :func:`affirmed_values` gives the named values the clauses of a sentence that deny
  nothing write: a path or a registry key, a command option, a name written in mixed
  case, a file's name, a hex number, an id of four digits or more;
- :class:`HeldValues` says which entries hold one, a value an entry writes only as bytes
  among them, and which values are too common to decide anything;
- :func:`new_denials` gives what a rewrite denies that its sentence did not, and
  :func:`same_denial` whether two denials say the same;
- :func:`rows_text` writes the rows of an entry that hold a value, each cut round it.

No tool, field or product is named here: a row is any object standing in a list of the
entry's answer, and a line of an answer that is no JSON. Every reader is one pass over
its text.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from malspark.agents.tool_fence import quoted_value
from malspark.pipeline.events import safe_finding_value
from malspark.pipeline.validation import _COMMON_EXECUTABLES, decidable
from malspark.reporting.absence_answers import (
    CLAUSE_SPLIT,
    carries_negation,
    content_words,
    said_of,
)
from malspark.reporting.entry_fields import _answer, _rows, plain_numbers

if TYPE_CHECKING:
    from malspark.pipeline.validation import EntryTexts

# A cited entry's id, with or without its bracket: no value of a sentence.
_CITED = re.compile(r"\[?\bev_\w+\]?,?", re.IGNORECASE)
# Where one statement of a sentence ends and the next, which may deny, begins. A comma or
# a bracket ends none: it stands inside commands and lists of values.
_STATEMENT_END = re.compile(r";|[.!?](?=\s|$)")
# A value a sentence names by its shape. Each branch is bounded, so the reading is linear.
_NAMED = re.compile(
    r"""(?<![\w\\/.%-])(?:
        (?P<path>(?:[A-Za-z]:|%\w{2,40}%|HK[A-Z_]{2,30}|\\\\[\w.-]{1,80})\\[^\s"'`,;<>|()\[\]]{1,260})
      | (?P<hex>0x[0-9a-fA-F]{3,16})(?!\w)
      | (?P<option>-{1,2}[A-Za-z][\w-]{2,60})(?!\w)
      | (?P<file>[\w-]{1,120}\.[A-Za-z][A-Za-z0-9]{1,4})(?![\w.])
      | (?P<name>(?=[\w-]{0,80}?[a-z][A-Z])[A-Za-z_][\w-]{2,120})(?!\w)
    )""",
    re.VERBOSE,
)
# Where a name in mixed case joins two words, and where a hyphen or a dot does.
_JOINED = re.compile(r"(?<=[a-z])(?=[A-Z])|[-_.]")
# The fewest digits of a number that names something (a process id, a port, an offset).
_ID_DIGITS = 4
# A value standing in more than this share of the entries tells none of them apart.
_COMMON_SHARE = 0.5
_COMMON_LEAST = 4
# A value read out of bytes is found inside a longer text from this length on: strings
# stored one after the other have no mark between them.
_IN_BYTES_FLOOR = 6
# What two denials share to be one: words, and the share of the shorter one's words.
_DENIAL_WORDS = 2
_DENIAL_SHARE = 0.6
# The share of a denied clause's words the sentence must already deny for it to be old.
_OLD_SHARE = 0.7


def affirmed_values(sentence: str, *, denied: bool = False) -> dict[str, str]:
    """The named values the statements of ``sentence`` that deny nothing write, each with
    the first statement writing it; with ``denied``, those of every statement."""
    out: dict[str, str] = {}
    for statement in _STATEMENT_END.split(_CITED.sub(" ", sentence)):
        if not statement or (carries_negation(statement) and not denied):
            continue
        for match in _NAMED.finditer(statement):
            value = match.group(0).rstrip(".:-")
            if match.lastgroup == "name" and value[0] == "-":
                continue
            out.setdefault(value, statement)
        for number in plain_numbers(statement):
            if len(number) >= _ID_DIGITS:
                out.setdefault(number, statement)
    return out


def _apart(text: str) -> str:
    """``text`` with the words a name in mixed case joins written apart."""
    return _JOINED.sub(" ", text)


def _about(statement: str, denials: Sequence[str]) -> bool:
    """Whether one of ``denials`` shares a word with ``statement``: a denial of something
    else beside a value left out denies nothing the statement says."""
    said = said_of(_apart(statement))
    return any(said.count(content_words(_apart(denial))) for denial in denials)


def denied_parts(text: str) -> list[str]:
    """The clauses of ``text`` that deny something, each with the bracket opened at its end,
    which says of what ("not A writing into B (12 to 34)")."""
    out: list[str] = []
    begin = 0
    ends = [(m.start(), m.end(), m.group(0)) for m in CLAUSE_SPLIT.finditer(text)]
    ends.append((len(text), len(text), ""))
    closes = -1
    for start, end, mark in ends:
        if start < closes:
            continue
        clause = text[begin:start]
        begin = end
        if not carries_negation(clause):
            continue
        if mark == "(":
            closes = text.find(")", end)
            clause += " " + text[end : closes if closes >= 0 else len(text)]
            closes = closes if closes >= 0 else len(text)
            begin = min(closes + 1, len(text))
        out.append(clause.strip())
    return out


def new_denials(sentence: str, rewrite: str) -> list[str]:
    """The clauses of ``rewrite`` that deny something ``sentence`` does not deny already."""
    held = [said_of(part) for part in denied_parts(sentence)]
    out = []
    for part in denied_parts(rewrite):
        words = content_words(part)
        if words and not any(said.count(words) >= _OLD_SHARE * len(words) for said in held):
            out.append(part)
    return out


def same_denial(a: str, b: str) -> bool:
    """Whether two denied clauses say the same: enough of the shorter one's words in both."""
    one, other = sorted((content_words(a), content_words(b)), key=len)
    shared = said_of(" ".join(sorted(other))).count(one)
    return shared >= _DENIAL_WORDS and shared >= _DENIAL_SHARE * len(one)


def _writes(text: str, value: str) -> bool:
    """Whether ``text`` writes ``value`` on its own, letter case aside."""
    return (
        re.search(rf"(?<!\w){re.escape(value.lower())}(?!\w)", text.lower()) is not None
        if value
        else False
    )


def names_no_one(value: str, given: Collection[str] = ()) -> bool:
    """Whether ``value`` is a name the platform gave (``given``) or a bare program every
    Windows host carries: whoever acted, the records hold it."""
    key = value.lower()
    return (
        key in {str(name).lower() for name in given}
        or key in _COMMON_EXECUTABLES
        or f"{key}.exe" in _COMMON_EXECUTABLES
    )


@dataclass
class HeldValues:
    """Which entries of the run hold a named value, and which values decide nothing.

    ``given`` are the names the platform gave (the submitted file's name, the members of an
    archive it built): every record of a run holds them, whoever acted.
    """

    entries: EntryTexts
    given: Collection[str] = ()
    _common: dict[str, bool] = field(default_factory=dict, repr=False)

    def common(self, value: str) -> bool:
        """Whether ``value`` is too common to tell: a name the platform gave, a bare program
        every Windows host carries, or a value standing in most of the run's entries."""
        key = value.lower()
        if key not in self._common:
            texts = self.entries.texts
            few = len(texts) < _COMMON_LEAST
            self._common[key] = names_no_one(key, self.given) or (
                not few
                and sum(1 for text in texts.values() if key in text) > _COMMON_SHARE * len(texts)
            )
        return self._common[key]

    def held(self, entry_id: str, value: str) -> bool:
        """Whether the entry holds ``value``: as a value of its own in its text, however
        spelt, or in the text its bytes write."""
        if not decidable(value):
            return _writes(self.entries.text_of(entry_id), value)
        if self.entries.holds(entry_id, value, as_bytes=True):
            return True
        return len(value) >= _IN_BYTES_FLOOR and any(
            value.lower() in text.lower()
            for text, _opens, _closes in self.entries.byte_readings_of(entry_id)
        )

    def denied(
        self, sentence: str, rewrite: str, denials: Sequence[str], cited: Iterable[str]
    ) -> dict[str, tuple[str, ...]]:
        """The values ``sentence`` affirms that ``rewrite`` denies, or drops beside a denial
        about the statement naming them, by the first cited entry holding each; ``{}`` where
        the rewrite denies nothing new (``denials``)."""
        if not denials:
            return {}
        out: dict[str, list[str]] = {}
        ids = [i for i in dict.fromkeys(cited) if self.entries.has_text(i)]
        ids = [i for i in ids if i.lower() not in self.entries.failed]
        said = " ; ".join(denials)
        for value, statement in affirmed_values(sentence).items() if ids else ():
            if not _writes(said, value) and (
                value.lower() in rewrite.lower() or not _about(statement, denials)
            ):
                continue
            if self.common(value):
                continue
            holder = next((i for i in ids if self.held(i, value)), None)
            if holder is not None:
                out.setdefault(holder, []).append(value)
        return {holder: tuple(values) for holder, values in out.items()}


# ---------------------------------------------------------------------------
# The rows shown
# ---------------------------------------------------------------------------

# The characters of one field's value a row shows, and what a cut leaves in its place.
_FIELD_CHARS = 400
_CUT = "[…]"


def _leaves(node: Any, path: str = "", depth: int = 0) -> Iterator[tuple[str, str]]:
    """Each scalar of a record with the path of keys to it; a list of records inside it is
    those records' own, not this one's."""
    if depth > 6:
        return
    if isinstance(node, dict):
        for key, value in node.items():
            yield from _leaves(value, f"{path}.{key}" if path else str(key), depth + 1)
    elif isinstance(node, list):
        if not any(isinstance(item, dict) for item in node):
            yield path, ", ".join(str(item) for item in node if not isinstance(item, list))
    elif node is not None:
        yield path, str(node)


def _round(text: str, values: Sequence[str], room: int) -> str:
    """``text`` on one line, cut to ``room`` characters round the first value it writes."""
    text = " ".join(text.split())
    if len(text) <= room:
        return text
    low = text.lower()
    at = min((p for v in values if (p := low.find(v.lower())) >= 0), default=0)
    begin = max(0, min(at - room // 3, len(text) - room))
    return (
        (_CUT if begin else "")
        + text[begin : begin + room]
        + (_CUT if begin + room < len(text) else "")
    )


@dataclass(frozen=True)
class HeldRow:
    """One row of an entry: its fields, how many of the values asked it holds, and whether
    the platform marked it as of the sample's process tree."""

    fields: tuple[tuple[str, str], ...]
    hits: int
    in_tree: bool = False

    def text(self, values: Sequence[str], room: int) -> str:
        """The row on one line in ``room`` characters: the fields holding a value first."""
        low = [value.lower() for value in values]

        def _rank(item: tuple[str, str]) -> int:
            return 0 if any(value in item[1].lower() for value in low) else 1

        said: list[str] = []
        used = 0
        ordered = sorted(self.fields, key=_rank)
        for key, value in ordered:
            shown = _shown(value, values, min(_FIELD_CHARS, room))
            one = f"{_plain(key)} {shown}" if key else shown
            if said and used + len(one) + 2 > room:
                break
            said.append(one)
            used += len(one) + 2
        left = len(ordered) - len(said)
        return "(" + "; ".join(said) + (f"; and {left} more fields" if left else "") + ")"


def _plain(key: str) -> str:
    return safe_finding_value(re.sub(r"[^\w.$ -]", "_", key)[:80])


def _shown(text: str, values: Sequence[str], room: int) -> str:
    return quoted_value(safe_finding_value(_round(text, values, room), whole=True))


def held_rows(entry: Any, values: Sequence[str]) -> list[HeldRow]:
    """The rows of ``entry`` holding one of ``values``, those holding the most first: each
    record standing in a list of its answer, else its answer whole, else the lines of a text."""
    from malspark.schemas.sandbox_report import SAMPLE_TREE_KEY

    low = [value.lower() for value in values if value]
    if not low:
        return []

    def _hits(text: str) -> int:
        text = text.lower()
        return sum(1 for value in low if value in text)

    data = _answer(entry)
    found: list[HeldRow] = []
    if data is not None:
        records, _cut = _rows(data)
        for record in records or [data]:
            fields = tuple(_leaves(record))
            hits = _hits("\n".join(value for _key, value in fields))
            if hits:
                tree = any(
                    key.rsplit(".", 1)[-1] == SAMPLE_TREE_KEY and value == "True"
                    for key, value in fields
                )
                found.append(HeldRow(fields, hits, tree))
        if not found and records and isinstance(data, dict):
            fields = tuple(_leaves(data))
            hits = _hits("\n".join(value for _key, value in fields))
            found = [HeldRow(fields, hits)] if hits else []
    else:
        for line in str(getattr(entry, "output", "") or "").splitlines():
            if hits := _hits(line):
                found.append(HeldRow((("", line.strip()),), hits))
    return sorted(found, key=lambda row: -row.hits)


def rows_text(
    entry: Any, values: Sequence[str], *, rows: int = 4, room: int = 600
) -> tuple[str, int]:
    """The rows of ``entry`` holding ``values`` as a question shows them, at most ``rows`` of
    ``room`` characters each, and how many more hold one; ``("", 0)`` where none does."""
    held = held_rows(entry, values)
    return " ".join(row.text(values, room) for row in held[:rows]), max(len(held) - rows, 0)


# An entry this short is shown whole; of a longer one, its rows holding a value.
ENTRY_WHOLE_CHARS = 5_000


def entry_shown(entry_id: str, entry: Any, values: Sequence[str], room: int) -> str:
    """What a question shows of ``entry`` in ``room`` characters: its answer whole where it is
    short, else its rows holding ``values``, how many more hold one said; that none does, or
    that the room left was too small, said as well."""
    name = safe_finding_value(entry_id)
    output = " ".join(str(getattr(entry, "output", "") or "").split())
    if output and len(output) <= min(ENTRY_WHOLE_CHARS, room):
        return f"{name}, whole: {quoted_value(safe_finding_value(output, whole=True))}"
    said, more = rows_text(entry, values) if values else ("", 0)
    if not said:
        return f"{name}: no row of it writes a value named here"
    said = f"{name}: {said}" + (f"; {more} more rows in {name}, not shown" if more else "")
    return said if len(said) <= room else f"{name}: its rows are not shown, for their length"
