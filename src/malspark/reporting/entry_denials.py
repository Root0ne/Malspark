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
    observes,
    said_of,
)
from malspark.reporting.entry_fields import _answer, _rows, plain_numbers
from malspark.reporting.shown_acts import RUN, UNNAMED, acts_of, says_it_failed, shows_acts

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
# A backslash written twice between two parts of a path, not the two a host's share opens with.
_DOUBLED = re.compile(r"(?<=[\w:.%$)-])\\\\(?=[\w.%$(-])")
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
# A denial about the family a sample is of, and one that only says a value does not stand in
# what was read.
_FAMILY = re.compile(r"\b(?:family|attribution)\b", re.IGNORECASE)
_READ_IN = re.compile(
    r"\b(?:shown?|cite[ds]?|names?|named|list(?:s|ed)|visible|appears?|contains?|holds?|carr(?:y|ies))"
    r"\b|\b(?:observed|seen|recorded|captured|logged)\b",
    re.IGNORECASE,
)
# The share of a denied clause's words the sentence must already deny for it to be old.
_OLD_SHARE = 0.7


def affirmed_values(sentence: str, *, denied: bool = False) -> dict[str, str]:
    """The named values the statements of ``sentence`` that deny nothing write, each with
    the first statement writing it; with ``denied``, those of every statement."""
    out: dict[str, str] = {}
    for statement in _STATEMENT_END.split(_CITED.sub(" ", _unescaped(sentence))):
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


def _unescaped(text: str) -> str:
    """``text`` with a doubled backslash inside a path read as the one it writes."""
    return _DOUBLED.sub(r"\\", text)


def _apart(text: str) -> str:
    """``text`` with the words a name in mixed case joins written apart."""
    return _JOINED.sub(" ", text)


def _about(statement: str, denials: Sequence[str]) -> bool:
    """Whether one of ``denials`` shares a word with ``statement``: a denial of something
    else beside a value left out denies nothing the statement says."""
    said = said_of(_apart(statement))
    return any(said.count(content_words(_apart(denial))) for denial in denials)


def _against(value: str, statement: str, rewrite: str, denials: Sequence[str]) -> list[str]:
    """The clauses of ``denials`` that deny ``value``: those writing it; or, where the rewrite
    leaves it out, those about what ``statement`` says and denying no other act than it. An
    address left out is denied by none: a rewrite drops one for its length."""
    if writing := [d for d in denials if _writes(d, value)]:
        return writing
    if value.lower() in rewrite.lower() or value[:2].lower() == "0x":
        return []
    stated = acts_of(statement) or frozenset()
    return [
        d for d in denials if _about(statement, [d]) and (acts_of(d) or stated) - {RUN} <= stated
    ]


def denied_parts(text: str) -> list[str]:
    """The clauses of ``text`` that deny something, each with the bracket opened at its end,
    which says of what ("not A writing into B (12 to 34)")."""
    out: list[str] = []
    begin = 0
    ends = [
        (m.start(), m.end(), m.group(0))
        for m in CLAUSE_SPLIT.finditer(text)
        if not _INSIDE.match(text, max(m.start() - 1, 0))
    ]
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
        out.append(_denied_alone(clause).strip())
    return out


# A mark that ends no clause: a drive's colon, and the marks inside a number or a time.
_INSIDE = re.compile(r"[A-Za-z]:[\\/]|\d[,:]\d")
_JOIN = re.compile(r"\s(?:and|or)\s", re.IGNORECASE)
# What a new statement begins with after "and": a subject of its own, or a denial.
_SUBJECT = re.compile(r"(?:the|its|it|this|these|their|a|an)\s", re.IGNORECASE)
_DENYING = re.compile(
    r"(?:no|none|nothing|neither|never|not|did|does|do|was|were|is|are|has|have|cannot|could)\b",
    re.IGNORECASE,
)
_PREDICATE = re.compile(
    r"\b(?:is|are|was|were|be|been|has|have|had|do|does|did|can|could)\b", re.IGNORECASE
)


def _denied_alone(clause: str) -> str:
    """``clause`` without the statements joined to its denial that deny nothing: "no A was
    seen" of "no A was seen and the B reads C", "no A was seen" of "B reads C and no A was
    seen". A value they name is affirmed."""
    begin, end = 0, len(clause)
    for join in _JOIN.finditer(clause):
        before, after = clause[begin : join.start()], clause[join.end() :]
        whole = _PREDICATE.search(before) is not None
        if carries_negation(before):
            if not carries_negation(after) and (whole or _SUBJECT.match(after)):
                end = join.start()
                break
        elif whole or _DENYING.match(after):
            begin = join.end()
    return clause[begin:end]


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
class Denied:
    """What a rewrite denies against an entry: the entry, the values it shows otherwise of,
    and the clauses denying them."""

    entry: str
    values: list[str] = field(default_factory=list)
    clauses: list[str] = field(default_factory=list)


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

    def refutes(self, entry_id: str, value: str, statement: str, clause: str) -> bool:
        """Whether the entry shows of ``value`` what ``clause`` denies: a row of it records the
        act, or, where the clause denies only that the value stands in something read, holds it.

        Never by the echo of the entry's own call, a list the value merely stands in, a row of
        a process that is not the sample's where the platform marked whose it is, or a row
        saying that the act failed; and no act by a tool that reads the file's own bytes."""
        if not self.held(entry_id, value) or self._echoed(entry_id, value):
            return False
        from malspark.reporting import tool_kinds

        entry = self.entries.entries.get(entry_id)
        named = str(getattr(entry, "tool", "") or "")
        if tool_kinds.sweeps_the_strings(entry, named):
            return False
        acts, stated = acts_of(clause), acts_of(statement)
        if acts is None and not _READ_IN.search(clause):
            acts = stated or frozenset({UNNAMED})
        ran = acts is not None or observes(clause)
        if ran and tool_kinds.second_source_standing(entry, named) == tool_kinds.REREADS:
            return False
        rows = held_rows(entry, [value])
        if not rows:
            return not ran
        return any(
            row.of_the_sample
            and not row.listed
            and not says_it_failed(row.fields, value)
            and (acts is None or shows_acts(row.fields, value, acts))
            for row in rows
        )

    def _echoed(self, entry_id: str, value: str) -> bool:
        """Whether the entry writes ``value`` in the echo of its own call alone."""
        low = value.lower()
        parts = self.entries.echo_free_parts(entry_id)
        return any(low in whole.lower() for whole, _free in parts) and not any(
            free is not None and low in free.lower() for _whole, free in parts
        )

    def denied(
        self, sentence: str, rewrite: str, denials: Sequence[str], cited: Iterable[str]
    ) -> Denied | None:
        """The values ``sentence`` affirms that ``rewrite`` denies, or drops beside a denial
        about the statement naming them, of the first cited entry showing otherwise of one
        (:meth:`refutes`), with the clauses of ``denials`` it refutes; ``None`` where no entry
        does or the rewrite denies nothing new."""
        # The family is the judge's to decide: a label an entry holds settles none.
        denials = [_unescaped(d) for d in denials if not _FAMILY.search(d)]
        rewrite = _unescaped(rewrite)
        ids = [i for i in dict.fromkeys(cited) if self.entries.has_text(i)]
        ids = [i for i in ids if i.lower() not in self.entries.failed]
        found: Denied | None = None
        for value, statement in affirmed_values(sentence).items() if denials and ids else ():
            against = _against(value, statement, rewrite, denials)
            if not against or self.common(value):
                continue
            for entry in ids:
                refuted = [c for c in against if self.refutes(entry, value, statement, c)]
                if not refuted:
                    continue
                if found is None:
                    found = Denied(entry)
                if entry == found.entry:
                    found.values.append(value)
                    found.clauses.extend(c for c in refuted if c not in found.clauses)
                break
        return found


# ---------------------------------------------------------------------------
# The rows shown
# ---------------------------------------------------------------------------

# The characters of one field's value a row shows, and what a cut leaves in its place.
_FIELD_CHARS = 400
_CUT = "[…]"


def _leaves(node: Any, path: str = "", depth: int = 0) -> Iterator[tuple[str, str, bool]]:
    """Each scalar of a record with the path of keys to it, a list of scalars as one marked
    so; a list of records inside it is those records' own, not this one's."""
    if depth > 6:
        return
    if isinstance(node, dict):
        for key, value in node.items():
            yield from _leaves(value, f"{path}.{key}" if path else str(key), depth + 1)
    elif isinstance(node, list):
        if not any(isinstance(item, dict) for item in node):
            yield path, ", ".join(str(item) for item in node if not isinstance(item, list)), True
    elif node is not None:
        yield path, str(node), False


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
    """One row of an entry: its fields, how many of the values asked it holds, whether the
    platform marked every process it names as of the sample's tree or marked one at all, and
    whether a value stands in it only as one of a list of bare values."""

    fields: tuple[tuple[str, str], ...]
    hits: int
    in_tree: bool = False
    marked: bool = False
    listed: bool = False

    @property
    def of_the_sample(self) -> bool:
        """Whether nothing marks the row as another process's."""
        return self.in_tree or not self.marked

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

    def _row(record: Any) -> HeldRow | None:
        read = list(_leaves(record))
        fields = tuple((key, value) for key, value, _listed in read)
        hits = _hits("\n".join(value for _key, value in fields))
        if not hits:
            return None
        marks = [value for key, value in fields if key.rsplit(".", 1)[-1] == SAMPLE_TREE_KEY]
        return HeldRow(
            fields,
            hits,
            in_tree=bool(marks) and all(value == "True" for value in marks),
            marked=bool(marks),
            listed=all(listed for _key, value, listed in read if _hits(value)),
        )

    data = _answer(entry)
    found: list[HeldRow] = []
    if data is not None:
        records, _cut = _rows(data)
        found = [row for record in records or [data] if (row := _row(record)) is not None]
        if not found and records and isinstance(data, dict):
            found = [row] if (row := _row(data)) is not None else []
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


def entry_shown(entry_id: str, entry: Any, values: Sequence[str], room: int) -> tuple[str, bool]:
    """What a question shows of ``entry`` in ``room`` characters: its answer whole where it is
    short, else its rows holding ``values``, how many more hold one said; that none does, or
    that the room left was too small, said as well. And whether anything of it is shown."""
    name = safe_finding_value(entry_id)
    output = " ".join(str(getattr(entry, "output", "") or "").split())
    if output and len(output) <= min(ENTRY_WHOLE_CHARS, room):
        return f"{name}, whole: {quoted_value(safe_finding_value(output, whole=True))}", True
    said, more = rows_text(entry, values) if values else ("", 0)
    if not said:
        return f"{name}: no row of it writes a value named here", False
    said = f"{name}: {said}" + (f"; {more} more rows in {name}, not shown" if more else "")
    if len(said) > room:
        return f"{name}: its rows are not shown, for their length", False
    return said, True
