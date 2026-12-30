"""The rows of a run's entries a reader needs to judge one statement of its report.

:class:`RunRows` reads every entry of the run once into rows and says for a statement
(``reporting.statements``) what to put beside it, in :class:`StatementRows`:

- the entries named for it (cited by it, listed on its record, cited in its paragraph): a
  short one whole, of a longer one its head (the totals and the lengths of its lists), what the
  platform counts and searches in all of it (:class:`_Counted`, :meth:`RunRows._searched`) and
  the rows nearest to the statement, with a line saying what is left out;
- the claims in force nearest to it with their entries: a claim shows where to look and proves
  nothing;
- the nearest rows of every other entry of the run, more of them where it has no entry at all.

Nearest is measured by the words two texts share, a word weighing more the fewer rows of the run
hold it, so no list of common words and no tool's or field's name is read. The rarest words are
looked for first, and in a very large run those most rows hold are not looked for in the entries
nothing beside the statement names (:data:`_WALKED`). A row is shown with the place it stands at
in its answer, which may say the opposite of the row alone ("not_found"), and what is not shown
is counted. In a run of more than one detonation an entry read of one says which, wherever it is
shown: it is never left out for speaking of another than the statement. Every text of an entry
is data: quoted and escaped as the pack writes a sample's text, with no ledger id in it
readable as a citation. Nothing here asks a model or changes a report.
"""

from __future__ import annotations

import heapq
import json
import math
import re
from array import array
from bisect import bisect_left
from collections import Counter
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from itertools import combinations, zip_longest
from typing import TYPE_CHECKING, Any, Literal

from malspark.agents.tool_fence import quoted_value
from malspark.analysis.detonation_reads import later_detonation_name, own_detonation_read
from malspark.analysis.sandbox_sections import split_qualifier
from malspark.pipeline.events import safe_finding_value
from malspark.reporting.entry_denials import _as_number, checkable_values
from malspark.reporting.entry_fields import _answer
from malspark.reporting.statements import RECORD, Statement, cited_in
from malspark.schemas.evidence import ENTRY_ID_RE
from malspark.utils.written_forms import ids_written_out

if TYPE_CHECKING:
    from malspark.pipeline.validation import EntryTexts
    from malspark.reporting.models import ClaimInForceRow

# An entry this short is shown whole.
WHOLE_CHARS = 8_000
# The characters of rows shown of a longer one, and of one only a claim cites.
ROWS_CHARS = 6_000
CLAIM_ROWS_CHARS = 3_000
# The characters of its head.
HEAD_CHARS = 500
# The claims shown, and the rows of the other entries: for a statement with an entry to rest
# on, and for one with none.
CLAIMS = 6
LEDGER_ROWS = 12
LEDGER_ROWS_ALONE = 40
# The characters of entries one statement is given at most; the entries left out are named.
ROOM = 200_000
# A row, and a text's lines taken together as one.
_ROW_CHARS = 600
_LINES_CHARS = 300
# How far a long line's next piece reaches back, so a value at the cut stands whole in one.
_OVERLAP = 60
# The characters of one entry read into rows.
_READ_CHARS = 4_000_000
# The rows of the whole run walked for one statement's words, the rarest first: the words left,
# which the most rows hold, are not looked for, and named. A run of ordinary size never comes to it.
_WALKED = 60_000
_WORDS_NAMED = 10
# The characters of one key in a row's place, and of the place as shown.
_KEY_CHARS = 120
_PLACE_CHARS = 300
_CUT = "[…]"
# How deep an answer is read as rows; what stands deeper is read as text.
_DEEPEST = 12
# How a line of the platform's own on a whole entry opens: no row of the entry does.
COUNTED_BY = "counted by the platform"
SEARCHED_BY = "searched by the platform"
# The rows of an entry, and the words of a statement, read for two words that share a row.
_PAIRED = 400
_PAIRED_WORDS = 32
# The characters of the totals of one entry's lists, and of those of one field.
_TOTALS_CHARS = 600
_FIELD_CHARS = 250
# A field spoken of this many times less than the nearest one is left out.
_FAR_FIELD = 4
# A field is counted that has at most so many different values, each at most so long.
_VALUES_MOST = 20
_VALUE_CHARS = 60
# The fields counted of one list, and the lists of one entry.
_FIELDS_MOST = 100
_LISTS_MOST = 200
# The names of a statement searched for in each entry, and the length of one.
_NAMES_MOST = 12
_NAME_CHARS = 120
# The rows looked through for the one of another entry that holds a name.
_NAME_ROWS = 200
# The characters of folded entries kept, and the names whose places in them are.
_FOLDED_KEPT = 30_000_000
_PLACES_KEPT = 50_000

_WORD = re.compile(r"[^\W_]+(?:_+[^\W_]+)*")
_WORD_PART = re.compile(r"[A-Z]?[a-z]{3,}|[A-Z]{3,}")
_ENDS_IN_S = re.compile(r"[^s]s$")
_ADDRESS = re.compile(r"(?:.*_)?(?:0x)?0*([0-9a-f]{4,})")
_GROUPED = re.compile(r"\d{1,3}(?:,\d{3})+")
# The digits an address is known by whatever base it is written from.
_ADDRESS_TAIL = 5
_PART_CHARS = 6
_WORD_CHARS = 64
_KNOWN = 100_000

Why = Literal["the statement", "its record", "its paragraph", "a claim"]


# ---------------------------------------------------------------------------
# Words
# ---------------------------------------------------------------------------


def _forms(word: str) -> tuple[str, ...]:
    """What one word is found by: itself, the parts of a joined name, and for a number or an
    address its last hex digits, so ``FUN_00401c68``, ``0x1c68`` and ``7272`` meet."""
    low = word.lower()[:_WORD_CHARS]
    if len(low) < 2:
        return ()
    out = {low}
    if len(word) <= _WORD_CHARS:
        parts = [part.lower() for part in _WORD_PART.findall(word)]
        out.update(part[:_PART_CHARS] for part in parts)
        # A short word's stem is the word without its plural or verb ending ("stops").
        out.update(p[:-1] for p in parts if 4 <= len(p) <= _PART_CHARS and _ENDS_IN_S.search(p))
        if low.isascii() and any(ch.isdigit() for ch in low):
            if (found := _ADDRESS.fullmatch(low)) is not None:
                out.add("#" + found.group(1)[-_ADDRESS_TAIL:])
            if low.isdigit() and 10 <= int(low) < 2**64:
                out.add("#" + f"{int(low):x}"[-_ADDRESS_TAIL:])
    return tuple(out)


@dataclass
class _Words:
    """The words of texts, each word's forms worked out once and :data:`_KNOWN` of them kept."""

    known: dict[str, tuple[str, ...]] = field(default_factory=dict)

    def of(self, text: str) -> set[str]:
        found: set[str] = set()
        if len(self.known) > _KNOWN:
            self.known.clear()
        for word in set(_WORD.findall(text)):
            forms = self.known.get(word)
            if forms is None:
                forms = self.known[word] = _forms(word)
            found.update(forms)
        return found

    def asked(self, text: str) -> set[str]:
        """The words of a statement: a grouped number ("240,594") read as one as well."""
        joined = [match.group(0).replace(",", "") for match in _GROUPED.finditer(text)]
        return self.of(text) | self.of(" ".join(joined))


# ---------------------------------------------------------------------------
# An entry as rows
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Row:
    """One row of an entry: where in the answer it stands (the keys and places down to it), and
    its text as answered."""

    at: str
    text: str


def _dumped(node: Any) -> str:
    try:
        return json.dumps(node, ensure_ascii=False, default=str)
    except (RecursionError, ValueError):
        return ""


def _parsed(text: str) -> Any:
    """The object or the list ``text`` writes, ``None`` for any other text."""
    if not text.lstrip().startswith(("{", "[")):
        return None
    try:
        return json.loads(text)
    except (RecursionError, ValueError):
        return None


def _short(node: Any) -> str | None:
    """``node`` as JSON where that is one row's length, read no further than it takes to say."""
    left = _ROW_CHARS
    stack = [node]
    while stack:
        one = stack.pop()
        if isinstance(one, dict):
            left -= 2 + 4 * len(one)
            if left < 0:
                return None
            stack.extend(one)
            stack.extend(one.values())
        elif isinstance(one, (list, tuple)):
            left -= 2 + len(one)
            if left < 0:
                return None
            stack.extend(one)
        else:
            left -= len(one) if isinstance(one, str) else 1
        if left < 0:
            return None
    said = _dumped(node)
    return said if said and len(said) <= _ROW_CHARS else None


def _under(at: str, key: Any) -> str:
    """The place of what ``key`` holds at ``at`` ("answer > not_found"), in no path's form: a
    path is shortened where it is shown. A long key is cut: every row below bears it."""
    said = str(key) or '""'
    if len(said) > _KEY_CHARS:
        said = said[:_KEY_CHARS] + _CUT
    return f"{at} > {said}" if at else said


def _of_text(text: str, at: str) -> Iterator[Row]:
    """A text's lines, short ones taken together, a long one in pieces."""
    held: list[str] = []
    size = 0
    for line in text.split("\n"):
        begin = 0
        while len(line) - begin > _ROW_CHARS:
            yield Row(at, line[begin : begin + _ROW_CHARS])
            begin += _ROW_CHARS - _OVERLAP
        line = line[begin:]
        if held and size + len(line) > _LINES_CHARS:
            yield Row(at, "\n".join(held))
            held, size = [], 0
        held.append(line)
        size += len(line) + 1
    if any(line.strip() for line in held):
        yield Row(at, "\n".join(held))


def _of_fields(plain: dict[str, Any], at: str) -> Iterator[Row]:
    """The plain fields of an object longer than one row: a long one in rows of its own under
    its key, the short ones between two of them together, each after its key."""
    held: dict[str, Any] = {}
    size = 0
    for key, value in plain.items():
        pair = _dumped({key: value})
        if held and size + len(pair) > _LINES_CHARS:
            yield Row(at, _dumped(held))
            held, size = {}, 0
        if len(pair) <= _LINES_CHARS:
            held[key] = value
            size += len(pair)
        elif len(key) <= _KEY_CHARS:
            yield from _of_text(str(value), _under(at, key))
        else:
            # The place bears the key cut, so the key is read as text too.
            yield from _of_text(pair, _under(at, key))
    if held:
        yield Row(at, _dumped(held))


def _of_json(node: Any, head: list[str], at: str = "", depth: int = 0) -> Iterator[Row]:
    """The rows of an answer: an object or a list of one row's length is one, a longer one is
    its plain fields and then what it holds, no field without its key. The plain fields and the
    lengths of the lists near its top go to ``head``."""
    if at and (said := _short(node)) is not None:
        yield Row(at, said)
        return
    if depth > _DEEPEST:
        yield from _of_text(_dumped(node), at)
    elif isinstance(node, dict):
        plain: dict[str, Any] = {}
        deep: list[tuple[str, Any]] = []
        for key, value in node.items():
            if (value and isinstance(value, (dict, list))) or len(str(value)) > _ROW_CHARS:
                deep.append((str(key), value))
            else:
                plain[str(key)] = value
        if plain:
            said = _dumped(plain)
            if depth <= 1:
                head.append(f"{at} {said}".strip())
            if len(said) <= _ROW_CHARS:
                yield Row(at, said)
            else:
                yield from _of_fields(plain, at)
        for key, value in deep:
            if isinstance(value, list) and depth <= 1:
                head.append(f"{_under(at, key)} holds {len(value)}")
            yield from _of_json(value, head, _under(at, key), depth + 1)
    elif isinstance(node, list):
        if not at:
            head.append(f"a list of {len(node)}")
        plain_items: list[str] = []
        size = 0
        for number, value in enumerate(node):
            if isinstance(value, (dict, list)) or len(str(value)) > _ROW_CHARS:
                yield from _of_json(value, head, f"{at}[{number}]", depth + 1)
                continue
            plain_items.append(str(value))
            size += len(plain_items[-1]) + 2
            if size > _LINES_CHARS:
                yield Row(at, ", ".join(plain_items))
                plain_items, size = [], 0
        if plain_items:
            yield Row(at, ", ".join(plain_items))
    else:
        yield from _of_text(str(node), at)


# ---------------------------------------------------------------------------
# What is counted of a whole entry
# ---------------------------------------------------------------------------

_NUMBERED = re.compile(r"\[\d+\]$")


def _object(node: Any) -> dict[str, Any] | None:
    """``node`` as an object: itself, or the one a text writes."""
    if isinstance(node, str) and node.startswith("{"):
        node = _parsed(node)
    return node if isinstance(node, dict) else None


def _values_of(row: dict[str, Any]) -> Iterator[tuple[str, list[Any] | None]]:
    """The fields of a row with their plain values: a list of plain values has several, an empty
    list or object none, and one that holds more than plain values ``None``. An object in the row
    gives its own fields as well."""
    for key, value in row.items():
        yield str(key), _plain_values(value)
        if isinstance(value, dict):
            for inner, held in value.items():
                yield f"{key} > {inner}", _plain_values(held)


def _plain_values(value: Any) -> list[Any] | None:
    if not isinstance(value, (dict, list)):
        return [value]
    if isinstance(value, dict):
        return None if value else []
    return None if any(isinstance(one, (dict, list)) for one in value) else value


@dataclass
class _Counted:
    """The objects of one list, counted whole: how many hold each value of each field with few
    different values."""

    at: str
    # The objects, and the items of the list, which may hold others.
    count: int = 0
    items: int = 0
    # Each field's values, as JSON, with the objects holding them, None for a field with too many.
    fields: dict[str, Counter[str] | None] = field(default_factory=dict)
    # The objects that hold a plain value, nothing, or something else under a field.
    stated: Counter[str] = field(default_factory=Counter)
    empty: Counter[str] = field(default_factory=Counter)
    other: Counter[str] = field(default_factory=Counter)

    def add(self, row: dict[str, Any]) -> None:
        self.count += 1
        for key, values in _values_of(row):
            if key not in self.fields:
                if len(self.fields) >= _FIELDS_MOST or len(key) > _KEY_CHARS:
                    continue
                self.fields[key] = Counter()
            if (counts := self.fields[key]) is None:
                continue
            if not values:
                (self.other if values is None else self.empty)[key] += 1
                continue
            said = {_dumped(one) for one in values}
            counts.update(said)
            self.stated[key] += 1
            if len(counts) > _VALUES_MOST or any(len(one) > _VALUE_CHARS for one in said):
                self.fields[key] = None

    def repeating(self) -> dict[str, Counter[str]]:
        """The fields whose values repeat: half as many of them as rows, or fewer."""
        return {
            key: counts
            for key, counts in self.fields.items()
            if counts and 2 * len(counts) <= self.stated[key]
        }


def _lists_of(data: Any) -> list[_Counted]:
    """The lists of objects of an answer, each counted whole, the lists the objects of a list
    hold as one. Objects a text writes and those under numbered keys ("rows[3]") are items too."""
    out: dict[tuple[str, ...], _Counted] = {}
    stack: list[tuple[tuple[str, ...], Any]] = [((), data)]
    while stack:
        at, node = stack.pop()
        if len(at) > _DEEPEST:
            continue
        # Each list's objects, and how many items it has.
        lists: dict[tuple[str, ...], tuple[list[dict[str, Any]], int]] = {}
        if isinstance(node, dict):
            read = {str(key): (value, _object(value)) for key, value in node.items()}
            numbered: dict[str, list[dict[str, Any]]] = {}
            under: list[tuple[tuple[str, ...], Any]] = []
            for key, (value, row) in read.items():
                base = _NUMBERED.sub("", key)
                if row is not None and base != key:
                    numbered.setdefault(base, []).append(row)
                elif row is not None or isinstance(value, list):
                    under.append(((*at, key), value if row is None else row))
            rows = [row for _value, row in read.values() if row is not None]
            if len(rows) == len(read) > 2 and not numbered:
                # Objects under names of their own, as a listing by address has them.
                lists[at] = (rows, len(rows))
            else:
                stack += under
                lists = {(*at, key): (held, len(held)) for key, held in numbered.items()}
        elif isinstance(node, list):
            rows = [row for value in node if (row := _object(value)) is not None]
            if rows:
                lists[at] = (rows, len(node))
        for name, (rows, items) in lists.items():
            if name not in out:
                if len(out) >= _LISTS_MOST:
                    continue
                out[name] = _Counted(_named_place(name))
            out[name].items += items
            within = (*name[:-1], f"{name[-1] if name else ''}[]")
            for row in rows:
                out[name].add(row)
                stack += [
                    ((*within, str(key)), value)
                    for key, value in row.items()
                    if isinstance(value, (dict, list))
                ]
    names = Counter(one.at for one in out.values())
    # Of two places written alike a reader could not tell which is meant.
    return [one for one in out.values() if one.count > 1 and names[one.at] == 1]


def _named_place(path: tuple[str, ...]) -> str:
    at = ""
    for key in path:
        at = _under(at, key)
    return at


# ---------------------------------------------------------------------------
# Names looked for in a whole entry
# ---------------------------------------------------------------------------

_SPACE = re.compile(r"\s+")
_NUMBER_IN_LIST = re.compile(r"\[\d+\]")
# From the first backslash of a run only, or a long run is read anew from each.
_WRITTEN_OUT = re.compile(
    r"(?<!\\)\\+(?:u([0-9a-fA-F]{4})|U(000[0-9a-fA-F]{5}|0010[0-9a-fA-F]{4}))"
)
_WRITTEN_BYTE = re.compile(r"(?<!\\)\\+x([0-9a-fA-F]{2})")
_QUOTE_MARK = re.compile(r"(?<!\\)\\*[\"'`]")
_SLASHES = re.compile(r"[\\/]+")
_DOT = re.compile(r"[\[({](?:\.|dot)[\])}]")
_AT = re.compile(r"[\[({](?:@|at)[\])}]")
_COLON = re.compile(r"\[(://|:/|:|/)\]")
_SCHEME = re.compile(r"\bhxxp(?=s?:)|\bfxp(?=s?:)")


def _told(text: str) -> str:
    """``text`` as names are looked for in it: refanged, on one line, in lower case, however its
    path separators and its quotes are written and escaped."""
    # Read before the text is put in lower case: a capital is written out as well.
    low = _WRITTEN_OUT.sub(lambda match: chr(int(match.group(1) or match.group(2), 16)), text)
    low = _COLON.sub(r"\1", _AT.sub("@", _DOT.sub(".", low.lower())))
    low = _SCHEME.sub(lambda match: "http" if match.group() == "hxxp" else "ftp", low)
    return _SPACE.sub(" ", _SLASHES.sub("/", _QUOTE_MARK.sub("'", low))).strip()


def _text_told(text: str) -> str:
    """:func:`_told` of a text of an entry, and beside it, where it holds bytes written out
    ("\\\\x5a"), of the text with them read: a folder's name can open like one ("\\\\x64")."""
    read = _WRITTEN_BYTE.sub(lambda match: chr(int(match.group(1), 16)), text)
    return _told(text) if read == text else f"{_told(text)} | {_told(read)}"


def _row_told(row: Row) -> str:
    """A row with the keys of its place; its number in a list is the platform's, not the entry's."""
    return _text_told(f"{_NUMBER_IN_LIST.sub('', row.at)} {row.text}")


def _texts_of(data: Any) -> Iterator[str]:
    """Every key and every value of an answer as it reads, in order, those of an object or a list
    a text writes as well."""
    stack = [data]
    while stack:
        node = stack.pop()
        if isinstance(node, str) and (read := _parsed(node)) is not None:
            node = read
        if isinstance(node, dict):
            for key, value in reversed(node.items()):
                stack += [value, _Key(key)]
        elif isinstance(node, list):
            stack.extend(reversed(node))
        else:
            yield str(node) if isinstance(node, (str, _Key)) else _dumped(node)


class _Key:
    """A key of an object, whose text is never read as an object."""

    def __init__(self, text: Any) -> None:
        self.text = str(text)

    def __str__(self) -> str:
        return self.text


# A figure with decimals or a sign, and plain words joined ("run-key").
_NO_NAME = re.compile(r"[^\w.]*\d*(?:[.,-]\d*)?[^\w.]*|[a-z]{3,}(?:-[a-z]{3,})+")
# A number with its unit.
_MEASURE = re.compile(r"\d[\d,.]*-[a-z]+")
# What a statement shortened, or wrote for a whole kind of names.
_SHORTENED = re.compile(r"\.\.|…|[*<>]|[_.-]$")


@dataclass(frozen=True)
class _Name:
    """A name or a value of a statement as written, and the ways it is looked for: ``found`` as
    it is written, ``other`` for a number in another base or without its mark, ``unsure`` where
    the text can be read in two ways, ``within`` anywhere."""

    written: str
    found: re.Pattern[str]
    within: re.Pattern[str]
    unsure: re.Pattern[str]
    other: re.Pattern[str] | None = None

    @classmethod
    def of(cls, written: str) -> _Name | None:
        """``None`` for what is no name: a number in words, of one or two digits, or with
        decimals, which an entry may round otherwise; a number with its unit ("4,096-byte");
        and a name the statement shortened."""
        number = _as_number(written)
        told = _told(written).strip(" '=")
        if number is None:
            told = told.removesuffix("'s")
            if not 2 <= len(told) <= _NAME_CHARS or _NO_NAME.fullmatch(told):
                return None
            if _SHORTENED.search(told) or _MEASURE.fullmatch(told):
                return None
            text = re.escape(told)
            # A host or a file's name goes on over a point and a hyphen.
            dotted = "." in told or told[0].isdigit()
            begin = r"(?<![\w.-])" if dotted else r"(?<!\w)"
            end = r"(?!\w|[.-]\w)" if dotted else r"(?!\w)"
            begin, end = begin if told[0].isalnum() else "", end if told[-1].isalnum() else ""
            return cls(
                written,
                re.compile(f"{begin}{text}{end}"),
                re.compile(text),
                # "\\n" before it: a line break, or a folder that begins with the letter.
                re.compile(rf"(?<=/[nrt]){text}{end}"),
            )
        if not written[0].isdigit() or len(written) < 3 or number.bit_length() > 64:
            return None
        plain, after = r"(?<![\w.,+<>~-])", r"(?!\w|\.\d|,\d)"
        digits = rf"(?:{number}|{number:,})"
        based = rf"(?<!\w)0x0*{number:x}(?![0-9a-f])"
        if told.startswith("0x"):
            # A name ends in an address ("sub_401000"), a small number after "_" is its count.
            bare = rf"(?:(?<!\w)0*{number:x}h?{f'|_0*{number:x}' if number > 0xFFF else ''})(?!\w)"
            found, other = based, rf"{bare}|{plain}{digits}{after}"
        else:
            found, other = f"{plain}{digits}{after}", based
        return cls(
            written,
            re.compile(found),
            re.compile(re.escape(told)),
            # Beside a comma or a sign: a part of a figure, or an item of a list.
            re.compile(rf"(?!{plain}{digits}{after})(?<![\w.]){digits}(?!\w|\.\d)"),
            re.compile(other),
        )

    def stands(self, text: str) -> str:
        """How the name stands in ``text`` (:func:`_told`), in words, "" where that cannot be
        said for certain."""
        if self.found.search(text):
            return "found"
        if self.unsure.search(text):
            return ""
        if self.other is not None and (match := self.other.search(text)) is not None:
            begin = match.start()
            while begin and match.end() - begin < _NAME_CHARS and _WORD_SIGN.match(text[begin - 1]):
                begin -= 1
            return f"only as {_quoted(text[begin : match.end()])}"
        if self.within.search(text):
            return "only inside a longer name or number"
        return "in no row"


_WORD_SIGN = re.compile(r"\w")


@dataclass(frozen=True)
class _Asked:
    """A statement as it is asked of an entry: its words, its names, and its numbers."""

    words: set[str]
    names: tuple[_Name, ...]
    numbers: frozenset[int]
    # The names past :data:`_NAMES_MOST`, counted.
    left: int = 0

    @classmethod
    def of(cls, text: str, words: set[str]) -> _Asked:
        values = checkable_values(text)
        found: dict[str, _Name] = {}
        for value in values:
            if (name := _Name.of(value)) is not None:
                found.setdefault(name.found.pattern, name)
        names = list(found.values())
        numbers = frozenset(n for value in values if (n := _as_number(value)) is not None)
        return cls(words, tuple(names[:_NAMES_MOST]), numbers, max(0, len(names) - _NAMES_MOST))


@dataclass(frozen=True)
class _Read:
    """One entry read: the text it answered, its head, and which rows of the run are its own."""

    text: str
    head: str
    first: int
    last: int
    # Whether the entry was read to its end (:data:`_READ_CHARS`).
    to_its_end: bool


def _lines_with(pattern: re.Pattern[str], text: str, first: int) -> tuple[int, ...]:
    """The first :data:`_NAME_ROWS` lines of ``text`` that hold ``pattern``, counted from
    ``first``."""
    held: list[int] = []
    row, end = first, 0
    while len(held) < _NAME_ROWS and (match := pattern.search(text, end)) is not None:
        row += text.count("\n", end, match.start())
        held.append(row)
        if (end := text.find("\n", match.end()) + 1) == 0:
            break
        row += 1
    return tuple(held)


def _covered(holds: dict[int, int], weights: list[float]) -> list[int]:
    """Of the rows in ``holds``, each with a bit for everything it holds, the nearest first,
    those that cover it all: next comes the row whose things not yet covered weigh the most, of
    two alike the nearer one."""

    def _gain(held: int) -> float:
        total = 0.0
        while held:
            low = held & -held
            total += weights[low.bit_length() - 1]
            held ^= low
        return total

    # A row only ever adds less than it did, so the first that still adds what it was weighed
    # at adds the most.
    heap = [(-_gain(held), at, row) for at, (row, held) in enumerate(holds.items()) if held]
    heapq.heapify(heap)
    covered = 0
    out: list[int] = []
    while heap:
        gain, at, row = heapq.heappop(heap)
        if not (new := holds[row] & ~covered):
            continue
        if (now := -_gain(new)) > gain:
            heapq.heappush(heap, (now, at, row))
            continue
        out.append(row)
        covered |= new
    return out


# ---------------------------------------------------------------------------
# What a reader is given
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ShownEntry:
    """One entry as it is shown: what named it, its text, and what is left out of it."""

    entry: str
    why: Why
    text: str
    whole: bool
    left_out: str = ""
    # The detonation it was read of, "" for an entry of none and in a run of one.
    detonation: str = ""
    # The parts of an excerpt, for a text several statements share: its head and its rows, as
    # quoted in ``text``, each row under its number in the run.
    head: str = ""
    # What the platform itself says of the whole entry, a line each: totals, and names searched.
    counted: tuple[str, ...] = ()
    rows: tuple[tuple[int, str], ...] = ()
    # Its rows in all, what is to be said of it whatever is shown, and its place in the run.
    rows_in_all: int = 0
    remark: str = ""
    order: int = -1

    def lines(self) -> str:
        said = f"ENTRY {self.entry} (named by {self.why}{_of_detonation(self.detonation)})"
        shown = "whole" if self.whole else "excerpts, each after its place in the answer"
        said += f", {shown}:\n{self.text}"
        return said + (f"\n({self.left_out})" if self.left_out else "")


@dataclass(frozen=True)
class FoundRow:
    """One row of an entry nothing beside the statement names."""

    entry: str
    # The row after the place it stands at, both quoted.
    text: str
    detonation: str = ""
    failed: bool = False
    # Its number in the run, the rows of its entry in all, and that entry's place in the run.
    number: int = -1
    rows_in_all: int = 0
    order: int = -1

    def lines(self) -> str:
        said = f"ROW of {self.entry}{_of_detonation(self.detonation)}"
        return f"{said}{' (its call failed)' if self.failed else ''}: {self.text}"


@dataclass(frozen=True)
class NearClaim:
    """A claim in force that speaks of the same: where to look, never what proves."""

    text: str
    entries: tuple[str, ...]

    def lines(self) -> str:
        named = f" (cites {', '.join(self.entries)})" if self.entries else ""
        return f"CLAIM{named}: {self.text}"


@dataclass(frozen=True)
class StatementRows:
    """All a reader is given beside one statement, and what of it is not shown: the entries
    there was no room for, and how many claims and rows of other entries share a word with the
    statement in all."""

    entries: tuple[ShownEntry, ...] = ()
    claims: tuple[NearClaim, ...] = ()
    found: tuple[FoundRow, ...] = ()
    not_shown: tuple[str, ...] = ()
    # Ids it cites that name no entry of the run and no item whose text can be read.
    not_read: tuple[str, ...] = ()
    claims_near: int = 0
    rows_near: int = 0
    # Words of the statement no row of the other entries was looked for by, and the rows the
    # rarest of them has. The entries shown are read by every word.
    not_looked_for: tuple[str, ...] = ()
    held_by: int = 0
    rows_in_all: int = 0

    def text(self) -> str:
        said = [one.lines() for one in self.entries]
        said += [one.lines() for one in self.claims]
        said += [one.lines() for one in self.found]
        return "\n".join([*said, *self.notes()])

    def notes(self) -> list[str]:
        """What is not shown, a line each."""
        said: list[str] = []
        if self.claims_near > len(self.claims):
            said.append(
                f"({len(self.claims)} of {self.claims_near} claims sharing a word with the "
                "statement are shown, those nearest to it)"
            )
        if self.rows_near > len(self.found):
            said.append(
                f"({len(self.found)} of {self.rows_near} rows of other entries sharing a word "
                "with the statement are shown, those nearest to it)"
            )
        if self.not_looked_for:
            named = ", ".join(self.not_looked_for[:_WORDS_NAMED])
            more = len(self.not_looked_for) - _WORDS_NAMED
            named += f" and {more} more" if more > 0 else ""
            said.append(
                "(Not looked for in the other entries, each standing in "
                f"{self.held_by} or more of the run's {self.rows_in_all} rows: {named}. "
                "A row sharing only these words with the statement is not counted here.)"
            )
        if self.not_shown:
            said.append(f"Not shown, for want of room: {', '.join(self.not_shown)}.")
        if self.not_read:
            said.append(f"Cited, and not to be read here: {', '.join(self.not_read)}.")
        return said


def _of_detonation(name: str) -> str:
    return f", read of {name}" if name else ""


def _quoted(text: str) -> str:
    """A text of an entry as a reader sees it: one line, quoted and escaped as the pack writes
    a sample's text, a ledger id in it written out."""
    return ids_written_out(quoted_value(safe_finding_value(text, whole=True)))


def detonation_read(entry: Any, several: bool) -> str:
    """The detonation an entry was read of, in words: "" for an entry of none, and for the
    job's own where the run has not ``several``."""
    if name := later_detonation_name(entry):
        return f"detonation {name}"
    return "the job's own detonation" if several and own_detonation_read(entry) else ""


@dataclass
class RunRows:
    """The entries of a run as rows, with what is needed to find the ones near a statement."""

    entries: EntryTexts
    claims: Sequence[ClaimInForceRow] = ()
    _words: _Words = field(default_factory=_Words, repr=False)
    _rows: list[Row] = field(default_factory=list, repr=False)
    # The entry each row is of, and how much its length takes from what it shares.
    _of: list[str] = field(default_factory=list, repr=False)
    _long: list[float] = field(default_factory=list, repr=False)
    _read: dict[str, _Read] = field(default_factory=dict, repr=False)
    # The rows holding each word (:meth:`_rows_with`): most words stand in one, kept as it is.
    _holding: dict[str, int | array[int]] = field(default_factory=dict, repr=False)
    # Whether the run read a further detonation than the job's own.
    _later: bool = field(default=False, repr=False)
    _claim_words: list[set[str]] = field(default_factory=list, repr=False)
    # The texts quoted for a reader so far, by entry and by row.
    _quotes: dict[str | int, str] = field(default_factory=dict, repr=False)
    # The lists of the entries shown in part, counted, and the entries as names are looked for
    # in them: a line for each row, and one for each key and value of the answer.
    _lists: dict[str, list[_Counted]] = field(default_factory=dict, repr=False)
    _folded: dict[str, tuple[str, str]] = field(default_factory=dict, repr=False)
    _folded_chars: int = field(default=0, repr=False)
    # For an entry and a name how it stands there, and the rows that hold it.
    _places: dict[tuple[str, str], tuple[str, tuple[int, ...]]] = field(
        default_factory=dict, repr=False
    )

    @classmethod
    def of(cls, entries: EntryTexts, claims: Iterable[ClaimInForceRow] = ()) -> RunRows:
        """The run read once. A repeat of an answer is the answer's first entry's."""
        run = cls(entries, tuple(claims))
        for key, entry in entries.entries.items():
            if (entries.holder_of.get(key) or key) == key:
                run._add(key, entry)
        run._later = any(later_detonation_name(entry) for entry in entries.entries.values())
        run._claim_words = [run._words.asked(str(claim.claim)) for claim in run.claims]
        return run

    def _add(self, key: str, entry: Any) -> None:
        output = str(getattr(entry, "output", "") or "")
        # The rows are of the text the entry answered with, in its order: it is what a reader's
        # answer is held to. The stored fields are read only where there is no text.
        data = _parsed(output) if output else _answer(entry)
        if not output and data is not None:
            output = _dumped(data)
        error = str(getattr(entry, "error", "") or "")
        if error and error not in output:
            output = f"{output}\n{error}".strip()
        head: list[str] = []
        rows = _of_text(output, "") if data is None else _of_json(data, head)
        first, size = len(self._rows), 0
        for row in rows:
            if size > _READ_CHARS:
                break
            size += len(row.text)
            words = self._words.of(f"{row.at} {row.text}")
            number = len(self._rows)
            for word in words:
                held = self._holding.setdefault(word, number)
                if isinstance(held, array):
                    held.append(number)
                elif held != number:
                    self._holding[word] = array("I", (held, number))
            self._rows.append(row)
            self._of.append(key)
            self._long.append(1 + len(words) / 60)
        self._read[key] = _Read(
            output, "; ".join(head)[:HEAD_CHARS], first, len(self._rows), size <= _READ_CHARS
        )

    # -- nearness ----------------------------------------------------------

    def _rows_with(self, word: str) -> Sequence[int]:
        held = self._holding.get(word, ())
        return (held,) if isinstance(held, int) else held

    def _weight(self, word: str) -> float:
        return math.log((len(self._rows) + 1) / (len(self._rows_with(word)) + 0.5))

    def _looked_for(self, words: Iterable[str]) -> tuple[list[str], list[str]]:
        """Those of ``words`` whose rows are walked, the rarest first and :data:`_WALKED` rows
        in all, and those left."""
        held = sorted((len(self._rows_with(word)), word) for word in words if word in self._holding)
        walked = 0
        for at, (rows, _word) in enumerate(held):
            walked += rows
            if walked > _WALKED:
                return [word for _, word in held[:at]], [word for _, word in held[at:]]
        return [word for _, word in held], []

    def _near(self, words: Iterable[str]) -> dict[int, float]:
        """How near each row is to ``words``: the weights of those it holds, over its length."""
        shared: dict[int, float] = {}
        for word in words:
            if (weight := self._weight(word)) > 0:
                for row in self._rows_with(word):
                    shared[row] = shared.get(row, 0.0) + weight
        return {row: weight / self._long[row] for row, weight in shared.items()}

    def _near_in(
        self, words: Iterable[str], keys: Iterable[str]
    ) -> tuple[dict[int, float], dict[int, int], list[float]]:
        """:meth:`_near` over the rows of the entries ``keys`` alone, by every word: a word's
        rows are in order, so an entry's are found without walking the others. With it which of
        the words each row holds, a bit for each, and the words' weights."""
        spans = [(self._read[key].first, self._read[key].last) for key in keys]
        shared: dict[int, float] = {}
        holds: dict[int, int] = {}
        weights: list[float] = []
        for word in sorted(words):
            held = self._rows_with(word)
            if not held or (weight := self._weight(word)) <= 0:
                continue
            bit = 1 << len(weights)
            weights.append(weight)
            for first, last in spans:
                for at in range(bisect_left(held, first), len(held)):
                    if (row := held[at]) >= last:
                        break
                    shared[row] = shared.get(row, 0.0) + weight
                    holds[row] = holds.get(row, 0) | bit
        near = {row: weight / self._long[row] for row, weight in shared.items()}
        return near, holds, weights

    def _covering(
        self, rows: Sequence[int], holds: dict[int, int], weights: list[float]
    ) -> list[int]:
        """Of ``rows``, the nearest first, those that give every word a row before any gets a
        second one, and then, of the :data:`_PAIRED` nearest, those that do so for every two
        words that share a row (the :data:`_PAIRED_WORDS` rarest): of "net stop" for five names
        each name's own."""
        words = {row: holds[row] for row in rows}
        out = _covered(words, weights)
        rarest = sorted(range(len(weights)), key=lambda n: (-weights[n], n))[:_PAIRED_WORDS]
        place = {pair: n for n, pair in enumerate(combinations(sorted(rarest), 2))}
        pairs: dict[int, int] = {}
        for row in rows[:_PAIRED]:
            held = [n for n in sorted(rarest) if holds[row] >> n & 1]
            pairs[row] = sum(1 << place[pair] for pair in combinations(held, 2))
        # The rows taken for a word have given their pairs a row.
        had = 0
        for row in out:
            had |= pairs.get(row, 0)
        both = [min(weights[a], weights[b]) for a, b in place]
        return out + _covered({row: held & ~had for row, held in pairs.items()}, both)

    def _near_claims(self, words: set[str]) -> tuple[list[ClaimInForceRow], int]:
        """The claims nearest to ``words``, and how many share one of them."""
        scored = [
            (sum(self._weight(word) for word in sorted(words & held)) / (1 + len(held) / 60), -at)
            for at, held in enumerate(self._claim_words)
        ]
        near = [one for one in scored if one[0] > 0]
        return [self.claims[-at] for _score, at in sorted(near, reverse=True)[:CLAIMS]], len(near)

    # -- one statement -----------------------------------------------------

    def beside(self, statement: Statement) -> StatementRows:
        """What to put beside ``statement``."""
        own: dict[str, Why] = {}
        items: dict[str, Why] = {}
        not_read: list[str] = []
        of_record = statement.of_record if statement.kind == RECORD else ()
        named: tuple[tuple[Why, tuple[str, ...]], ...] = (
            ("the statement", statement.cites),
            ("its record", of_record),
            ("its paragraph", statement.of_paragraph),
        )
        for why, ids in named:
            for one in ids:
                if (key := self._key(one)) is not None:
                    own.setdefault(key, why)
                elif self._item(one) is not None:
                    items.setdefault(one, why)
                elif one not in not_read:
                    not_read.append(one)
        text = f"{statement.subject} {statement.text}"
        said = self._words.asked(text)
        asked = _Asked.of(text, said)
        looked_for, left = self._looked_for(said)
        near = self._near(looked_for)
        claims, claims_near = self._near_claims(said)
        shown: dict[str, Why] = dict(own)
        for claim in claims:
            for one in cited_in(claim.evidence_ref):
                if (key := self._key(one)) is not None:
                    shown.setdefault(key, "a claim")
        # An entry shown whole needs no row of it.
        cut = [key for key in shown if len(self._read[key].text) > WHOLE_CHARS]
        before = self._words.asked(statement.before) if own else set()
        by_entry = self._nearest_in(cut, asked, before)
        nearest_to = "the statement" + (" and the sentence before it" if before - said else "")
        out: list[ShownEntry] = []
        not_shown: list[str] = []
        used = 0
        for key, why in (*items.items(), *shown.items()):
            entry = (
                self._show_item(key, why)
                if key in items
                else self._show(key, why, by_entry.get(key, ()), nearest_to, asked)
            )
            if used and used + len(entry.text) > ROOM:
                not_shown.append(key)
                continue
            used += len(entry.text)
            out.append(entry)
        rest = [(score, -row) for row, score in near.items() if self._of[row] not in shown]
        most = LEDGER_ROWS if own or items else LEDGER_ROWS_ALONE
        found = self._holding_names(asked, shown, near)
        found += [-row for _score, row in heapq.nlargest(most, rest)]
        return StatementRows(
            entries=tuple(out),
            claims=tuple(
                NearClaim(
                    _quoted(claim.claim),
                    tuple(m.lower() for m in ENTRY_ID_RE.findall(claim.evidence_ref)),
                )
                for claim in claims
            ),
            found=tuple(self._found(row) for row in list(dict.fromkeys(found))[:most]),
            not_shown=tuple(not_shown),
            not_read=tuple(not_read),
            claims_near=claims_near,
            rows_near=len(rest),
            # A form made to find a number in another base is no word of the statement.
            not_looked_for=tuple(word for word in left if not word.startswith("#")),
            held_by=len(self._rows_with(left[0])) if left else 0,
            rows_in_all=len(self._rows),
        )

    def _nearest_in(
        self, keys: Sequence[str], asked: _Asked, before: set[str]
    ) -> dict[str, list[int]]:
        """The rows of each of ``keys``: first one for each name of the statement
        (:meth:`_naming`), then those that give every word of it one (:meth:`_covering`), then
        the nearest: in turn one nearest to the statement's words and those of the sentence
        before it, and one to the statement's own, so the sentence before it never takes all
        the room."""
        said = asked.words
        own, holds, weights = self._near_in(said, keys)
        orders = [own]
        if before - said:
            orders.insert(0, self._near_in(said | before, keys)[0])
        ranked: list[dict[str, list[int]]] = []
        for near in orders:
            ranked.append({key: [] for key in keys})
            for row in sorted(near, key=lambda row: (-near[row], row)):
                ranked[-1][self._of[row]].append(row)
        out: dict[str, list[int]] = {}
        for key in keys:
            covering = self._covering(ranked[-1][key], holds, weights)
            rows = dict.fromkeys([*self._naming(key, asked.names, covering), *covering])
            for both in zip_longest(*(order[key] for order in ranked)):
                rows.update((row, None) for row in both if row is not None)
            out[key] = list(rows)
        return out

    # -- what is said of a whole entry -------------------------------------

    def _fold(self, key: str) -> tuple[str, str]:
        """An entry as names are looked for in it: its rows, a line each, and the keys and values
        of all it answered, a line each, so no escape and no end of a row stands in a name."""
        if key not in self._folded:
            read = self._read[key]
            if self._folded_chars > _FOLDED_KEPT:
                self._folded.clear()
                self._folded_chars = 0
            self._folded_chars += 2 * len(read.text)
            rows = map(_row_told, self._rows[read.first : read.last])
            entry = self.entries.entries.get(key)
            output = str(getattr(entry, "output", "") or "")
            data = _parsed(output) if output else _answer(entry)
            beside = (getattr(entry, name, "") or "" for name in ("error", "embedded_text"))
            texts = [*_texts_of(output if data is None else data), *map(str, beside)]
            self._folded[key] = ("\n".join(rows), "\n".join(map(_text_told, texts)))
        return self._folded[key]

    def _stands(self, key: str, name: _Name) -> tuple[str, tuple[int, ...]]:
        """How ``name`` stands in an entry (:meth:`_Name.stands`), and the first
        :data:`_NAME_ROWS` rows that hold it, as written or else in any way."""
        at = (key, name.found.pattern)
        if at not in self._places:
            if len(self._places) >= _PLACES_KEPT:
                self._places.clear()
            rows, text = self._fold(key)
            first = self._read[key].first
            held = _lines_with(name.found, rows, first) or _lines_with(name.within, rows, first)
            if not held and name.other is not None:
                held = _lines_with(name.other, rows, first)
            self._places[at] = (name.stands(text), held)
        return self._places[at]

    def _naming(self, key: str, names: Iterable[_Name], covering: Sequence[int]) -> list[int]:
        """A row of an entry for each of ``names`` it holds, as written: one that covers the
        words, else the nearest. In a table of texts with nothing between them a name is no word."""
        place = {row: n for n, row in enumerate(covering)}
        out: list[int] = []
        for name in names:
            _how, held = self._stands(key, name)
            if held and not set(held) & set(out):
                out.append(min(held, key=lambda row: (place.get(row, len(place)), row)))
        return out

    def _part(self, key: str) -> str:
        """How much of an entry there is to read, in words."""
        if getattr(self.entries.entries.get(key), "truncated", False):
            return "the stored part of the entry, which was cut"
        return "the whole entry"

    def _searched(self, key: str, asked: _Asked) -> list[str]:
        """The line that says which names of a statement stand in an entry as written, and which
        in no row of it. A name of which neither is certain is not in it."""
        said: list[str] = []
        for name in asked.names:
            how, _rows = self._stands(key, name)
            if how:
                said.append(f"{_quoted(name.written)} {how}")
        if not said:
            return []
        more = f"; {asked.left} further names not searched" if asked.left else ""
        return [f"{SEARCHED_BY} through {self._part(key)}: {'; '.join(said)}{more}"]

    def _totals(self, key: str, asked: _Asked) -> list[str]:
        """The totals of an entry's lists of objects, a line for each list: those of the fields
        the statement speaks of, by a word or a number, the nearest first."""
        if key not in self._lists:
            self._lists[key] = _lists_of(_parsed(self._read[key].text))
        scored: list[tuple[float, int, str]] = []
        for number, one in enumerate(self._lists[key]):
            for name, counts in one.repeating().items():
                score = self._spoken_of(name, asked) / 2
                for value, count in counts.items():
                    score += self._spoken_of(value, asked) * (2 if count in asked.numbers else 1)
                if score > 0:
                    scored.append((-score, number, name))
        lines: dict[int, list[str]] = {}
        room = _TOTALS_CHARS
        for score, number, name in sorted(scored):
            if score * _FAR_FIELD > min(scored)[0]:
                break
            one = self._lists[key][number]
            said = self._field(one, name, asked)
            room -= len(said) + (0 if number in lines else 60 + len(one.at))
            if room < 0:
                break
            lines.setdefault(number, []).append(said)
        out = []
        for number, fields in lines.items():
            one = self._lists[key][number]
            of = f" of {_quoted(one.at)}" if one.at else ""
            all_of = f"all {one.count} objects"
            if one.items > one.count:
                all_of += f" among the {one.items} items"
            left = len(one.repeating()) - len(fields)
            more = f"; and {left} further field{'s' if left > 1 else ''}" if left else ""
            out.append(
                f"{COUNTED_BY} over {self._part(key)}, {all_of}{of}: {'; '.join(fields)}{more}"
            )
        return out

    def _spoken_of(self, text: str, asked: _Asked) -> float:
        return sum(self._weight(word) for word in sorted(self._words.of(text) & asked.words))

    def _field(self, one: _Counted, name: str, asked: _Asked) -> str:
        """A field's values with the objects that hold them, those the statement speaks of first."""
        counts = one.fields[name] or Counter()
        order = sorted(counts, key=lambda v: (-self._spoken_of(v, asked), -counts[v], v))
        said: list[str] = []
        room = _FIELD_CHARS
        for value in order:
            text = json.loads(value) if value else ""
            shown = f"{_quoted(text) if isinstance(text, str) else value} in {counts[value]}"
            room -= len(shown) + 2
            if said and room < 0:
                left = len(order) - len(said)
                said.append(f"{left} further value{'s' if left > 1 else ''}")
                break
            said.append(shown)
        empty, other = one.empty[name], one.other[name]
        for how, count in (
            ("empty", empty),
            ("other values", other),
            ("not stated", one.count - one.stated[name] - empty - other),
        ):
            if count > 0:
                said.append(f"{how} in {count}")
        return f"{_quoted(name)}: {', '.join(said)}"

    def _holding_names(
        self, asked: _Asked, shown: Iterable[str], near: dict[int, float]
    ) -> list[int]:
        """For each name of a statement that stands in no entry shown, its nearest row."""
        shown = list(shown)
        out: list[int] = []
        for name in asked.names:
            stands = {self._stands(key, name)[0] for key in shown}
            if "found" in stands:
                continue
            words = self._words.asked(name.written)
            held = min((self._rows_with(word) for word in sorted(words)), key=len, default=())
            rows = [row for row in held if row in near and self._of[row] not in shown]
            nearest = heapq.nsmallest(_NAME_ROWS, rows, key=lambda row: (-near[row], row))
            texts = {row: _row_told(self._rows[row]) for row in nearest}
            # Inside a longer name only where the entries shown do not hold it so either.
            for pattern in (name.found, name.within)[: 1 if stands - {"in no row"} else 2]:
                if (row := next((r for r in nearest if pattern.search(texts[r])), None)) is None:
                    continue
                out.append(row)
                break
        return out

    def _key(self, one: str) -> str | None:
        """The entry an id is read in: itself, the first with its answer, ``None`` for an id
        that is no entry of this run."""
        low = one.lower()
        key = self.entries.holder_of.get(low) or low
        return key if key in self._read else None

    def _quote(self, at: str | int, text: str) -> str:
        if at not in self._quotes:
            self._quotes[at] = _quoted(text)
        return self._quotes[at]

    def _row(self, number: int) -> str:
        """A row as shown: the place it stands at, then its text, each quoted."""
        row = self._rows[number]
        if not row.at:
            return self._quote(number, row.text)
        # The last keys say the most of the row.
        at = row.at if len(row.at) <= _PLACE_CHARS else _CUT + row.at[-_PLACE_CHARS:]
        return f"{self._quote(f'at {at}', at)}: {self._quote(number, row.text)}"

    def _found(self, number: int) -> FoundRow:
        key = self._of[number]
        read = self._read[key]
        return FoundRow(
            key,
            self._row(number),
            self._detonation(key),
            key in self.entries.failed,
            number,
            read.last - read.first,
            read.first,
        )

    def named_row(self, key: str, text: str, number: int) -> FoundRow | None:
        """``text`` of an entry as one more row beside a statement, under a ``number`` of its own
        (below those of :class:`Together`), ``None`` for an entry with no rows here."""
        if (held := self._key(key)) is None:
            return None
        read = self._read[held]
        failed = held in self.entries.failed
        size = read.last - read.first
        return FoundRow(
            held, _quoted(text), self._detonation(held), failed, number, size, read.first
        )

    def _detonation(self, key: str) -> str:
        return detonation_read(self.entries.entries.get(key), self._later)

    def _item(self, one: str) -> dict[str, Any] | None:
        """A cited sandbox item as the run's sandbox report holds it."""
        items = self.entries.items
        return items.item(one) if items is not None else None

    def _show_item(self, one: str, why: Why) -> ShownEntry:
        text = _dumped(self._item(one))
        name = split_qualifier(one)[0]
        left = f"the first {WHOLE_CHARS} of its {len(text)} characters are shown"
        return ShownEntry(
            one,
            why,
            _quoted(text[:WHOLE_CHARS]),
            len(text) <= WHOLE_CHARS,
            left if len(text) > WHOLE_CHARS else "",
            f"detonation {name}" if name else "",
            remark=left if len(text) > WHOLE_CHARS else "",
        )

    def _show(
        self, key: str, why: Why, near: Sequence[int], nearest_to: str, asked: _Asked
    ) -> ShownEntry:
        read = self._read[key]
        detonation = self._detonation(key)
        failed = "its call failed" if key in self.entries.failed else ""
        if len(read.text) <= WHOLE_CHARS:
            text = self._quote(key, read.text)
            return ShownEntry(
                key, why, text, True, failed, detonation, remark=failed, order=read.first
            )
        # The rows of an entry only a claim cites need all its room.
        counted: list[str] = []
        if why != "a claim":
            counted = [*self._totals(key, asked), *self._searched(key, asked)]
        room = (CLAIM_ROWS_CHARS if why == "a claim" else ROWS_CHARS) - len(read.head)
        room -= sum(map(len, counted))
        kept: list[int] = []
        for row in near:
            room -= len(self._rows[row].text)
            if room < 0:
                break
            kept.append(row)
        head = f"head: {_quoted(read.head)}" if read.head else ""
        rows = tuple((row, self._row(row)) for row in sorted(kept))
        in_all = read.last - read.first
        remark = f"{key} holds {len(read.text)} characters in all"
        if not read.to_its_end:
            remark += f", of which the rows of the first {_READ_CHARS} were read"
        if failed:
            remark += f"; {failed}"
        return ShownEntry(
            key,
            why,
            "\n".join([*([head] if head else []), *counted, *(said for _row, said in rows)]),
            False,
            f"{len(kept)} of {in_all} rows shown, those nearest to {nearest_to}; {remark}",
            detonation,
            head,
            tuple(counted),
            rows,
            in_all,
            remark,
            read.first,
        )
