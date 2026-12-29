"""What the entries a sentence cites hold of a denial a rewrite adds or takes away.

A sentence of the report affirms something of a named value and cites the entry that
holds it; an answer of the agreement round turns it into a denial on another section's
words, or a denial into an act. The entry decides such a question, not the section, and the
model reads the entry: which act a row shows is not read here from its words. These readers
say when to ask and what to show (``section_agreement``):

- :func:`affirmed_values` gives the named values the clauses of a sentence that deny
  nothing write: a path or a registry key, a command option, a name written in mixed
  case, a file's name, a hex number, an id of four digits or more;
- :func:`new_denials` gives what a rewrite denies that its sentence did not;
- :func:`stated_values` gives those a text writes outside what it denies, names in
  capitals or with an underscore among them, and :func:`new_hedge` says whether a rewrite is
  less sure than its sentence;
- :class:`HeldValues` says which values are too common to pick a row by;
- :func:`held_rows` gives the rows of an entry that hold a value, and :func:`entry_shown`
  what a question shows of an entry, each row cut round the value.

No tool, field or product is named here: a row is any object standing in a list of the
entry's answer, and a line of an answer that is no JSON. Every reader is one pass over
its text.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Collection, Iterator, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from malspark.agents.tool_fence import quoted_value
from malspark.pipeline.events import safe_finding_value
from malspark.pipeline.validation import _COMMON_EXECUTABLES
from malspark.reporting.absence_answers import (
    CLAUSE_SPLIT,
    carries_negation,
    content_words,
    said_of,
)
from malspark.reporting.entry_fields import _answer, _rows, plain_numbers
from malspark.schemas.sandbox_report import SAMPLE_TREE_KEY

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
# The fewest digits of a number that names something (a process id, a port, an offset).
_ID_DIGITS = 4
# A value standing in more than this share of the entries tells none of them apart.
_COMMON_SHARE = 0.5
_COMMON_LEAST = 4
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


# A name written in capitals or with an underscore in it.
_MARKED = re.compile(
    r"(?<![\w\\-])(?:[A-Z]{5,60}|(?=[A-Za-z0-9]{1,60}_)[A-Za-z]\w{2,120})(?![\w-]|\.\w)"
)
# A name a tool made of an address, which says where and not what.
_PLACE_NAME = re.compile(r"_[0-9a-fA-F]{5,16}$")
# A word that lowers how sure a sentence is of what it says.
_HEDGE = re.compile(
    r"\b(?:suggest(?:s|ed|ing)?|appears?|seems?|likely|probabl[ey]|possibl[ey]|may|might|could"
    r"|(?:low|moderate|medium)(?:[- ]to[- ]\w+)?[- ]confidence)\b",
    re.IGNORECASE,
)


def stated_values(text: str) -> list[str]:
    """The named values ``text`` writes outside what it denies: those of
    :func:`affirmed_values`, a name in capitals and one with an underscore, each once. A
    value it writes in a denied clause alone (:func:`denied_parts`) is none."""
    plain = _CITED.sub(" ", _unescaped(text))
    denied: list[str] = []
    at = 0
    for part in denied_parts(plain):
        found = plain.find(part[:_PART_READ], at)
        at = max(found, at)
        denied.append(_subject_before(plain, found, part) + part)
    return list(_values_in(plain) - _values_in("\n".join(denied)))


# What denies that a thing is shown, not that it did something ("not shown", and not "not
# shown to run").
_SHOWN = re.compile(
    r"\b(?:shown?|shows|seen|appears?|recorded|confirmed|established|observed|named|stated|given"
    r"|listed|identified|recovered|visible|present|known|determined|found|resolved)\b(?!\s+to\b)",
    re.IGNORECASE,
)
# Where a denied clause ends what it says before it denies ("A matches, and B shows no C"). A
# citation taken out leaves two spaces for its comma.
_BEFORE_DENIAL = re.compile(
    r"(?:,\s|\s\s)\s*(?:and|but|so|while|though)\s|\bwhether\b", re.IGNORECASE
)
# The most joins of one clause read for it, from its end.
_JOINS_READ = 8


def still_states(text: str, values: Sequence[str]) -> set[str]:
    """Those of ``values`` that ``text`` writes, in any case, elsewhere than where it calls them
    not shown. A denial of what was done with a value states the value."""
    plain = _CITED.sub(" ", _unescaped(text))
    rest: list[str] = []
    at = 0
    for part in denied_parts(plain):
        found = plain.find(part[:_PART_READ], at)
        if found < 0 or _SHOWN.search(part) is None:
            continue
        begin = max(
            (
                m.start()
                for m in list(_BEFORE_DENIAL.finditer(part))[-_JOINS_READ:]
                if carries_negation(part[m.end() :])
            ),
            default=-len(_subject_before(plain, found, part)),
        )
        rest.append(plain[at : max(found + begin, at)])
        at = found + len(part)
    said = " ".join((*rest, plain[at:]))
    return {
        value
        for value in values
        if re.search(rf"(?<!\w){re.escape(_unescaped(value))}(?!\w)", said, re.IGNORECASE)
    }


# How much of a denied clause finds its place, and how far back its subject is read.
_PART_READ = 60
_SUBJECT_REACH = 300


def _values_in(text: str) -> Counter[str]:
    """Each named value of ``text``, with how often it is written, in order."""
    named: Counter[str] = Counter()
    for match in _NAMED.finditer(text):
        value = match.group(0).rstrip(".:-")
        if match.lastgroup != "name" or value[0] != "-":
            named[value] += 1
    named.update(number for number in plain_numbers(text) if len(number) >= _ID_DIGITS)
    named.update(
        value for match in _MARKED.finditer(text) if (value := match.group(0)) not in named
    )
    return named


def _subject_before(text: str, at: int, part: str) -> str:
    """The subject a bracket parts from the denied clause at ``at`` ("the settings (A, B)"
    of "are not confirmed"), ``""`` where the clause has its own."""
    before = text[max(at - _SUBJECT_REACH, 0) : max(at, 0)].rstrip()
    if not before.endswith(")") or _PREDICATE.match(part) is None:
        return ""
    opened = max(before.rfind("("), 0)
    begin = max(before.rfind(mark, 0, opened) for mark in (";", ",", ". "))
    return before[begin + 1 :] + " "


# The condition a clause opens on, which denies nothing of what follows.
_CONDITION = re.compile(r"^\W*(?:and\s+|but\s+)?without\b", re.IGNORECASE)


def affirms(text: str, denied: str) -> bool:
    """Whether a sentence of ``text`` says, denying nothing, what the clause ``denied``
    denies: it holds half of that clause's words, two at least."""
    if not carries_negation(_CONDITION.sub("", denied, count=1)):
        # "Without arguments it showed A": a condition, and what follows is said.
        return False
    words = content_words(denied)
    least = max(2, (len(words) + 1) // 2)
    return any(
        not carries_negation(said) and said_of(said).count(words) >= least
        for said in _STATEMENT_END.split(text)
    )


def says_what(value: str) -> bool:
    """Whether a named value says what a thing is, not where in the file it stands: no number
    and no name made of an address."""
    return not value[:1].isdigit() and _PLACE_NAME.search(value) is None


def new_hedge(sentence: str, rewrite: str) -> bool:
    """Whether ``rewrite`` lowers how sure ``sentence`` is: a word of doubt it does not hold."""
    return _HEDGE.search(rewrite) is not None and _HEDGE.search(sentence) is None


def _unescaped(text: str) -> str:
    """``text`` with a doubled backslash inside a path read as the one it writes."""
    return _DOUBLED.sub(r"\\", text)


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
    """The entries of the run, and which named values pick no row out of them.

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


# ---------------------------------------------------------------------------
# The rows shown
# ---------------------------------------------------------------------------

# The characters of one field's value a row shows, and what a cut leaves in its place.
_FIELD_CHARS = 400
_CUT = "[…]"


def _leaves(node: Any, path: str = "", depth: int = 0) -> Iterator[tuple[str, str]]:
    """Each scalar of a record with the path of keys to it, a list of scalars as one; a list
    of records inside it is those records' own, not this one's."""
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
    """One row of an entry: its fields, how many of the values asked it holds, and whether the
    platform marked every process it names as of the sample's tree."""

    fields: tuple[tuple[str, str], ...]
    hits: int
    in_tree: bool = False

    def text(self, values: Sequence[str], room: int) -> str:
        """The row on one line in ``room`` characters: the fields holding a value first, then
        whose process it is."""
        low = [value.lower() for value in values]

        def _rank(item: tuple[str, str]) -> int:
            if any(value in item[1].lower() for value in low):
                return 0
            return 1 if item[0].rsplit(".", 1)[-1] == SAMPLE_TREE_KEY else 2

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
    low = [value.lower() for value in values if value]
    if not low:
        return []

    def _hits(text: str) -> int:
        text = text.lower()
        return sum(1 for value in low if value in text)

    def _row(record: Any) -> HeldRow | None:
        fields = tuple(_leaves(record))
        hits = _hits("\n".join(value for _key, value in fields))
        if not hits:
            return None
        marks = [value for key, value in fields if key.rsplit(".", 1)[-1] == SAMPLE_TREE_KEY]
        return HeldRow(
            fields,
            hits,
            in_tree=bool(marks) and all(value == "True" for value in marks),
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
