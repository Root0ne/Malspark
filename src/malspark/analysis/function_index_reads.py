"""Which function index answers a run holds, who read them and in what form.

The pack makes one function index and keeps its rows as data. A server that
declares the kind ``function_index`` can hand an agent the same index in
another form: a table of text lines, one a routine
(``tools.artefact_index.row_line``), or the line of one routine asked for by
its address. Each is an index somebody read, and the writer of the report is
told of it as such: which entries, read by whom, whole or in part, and what the
form does not hold.

An index is whole only where that is proven: its answers state how many
routines it lists (``total``), and as many distinct routines holding artefacts
of their own were read. Several answers count together only where they are
answers of one index (the same image base, counts and joined sources). A line
that does not read as a row, a routine that holds nothing of its own, an
answer about another file, and one that says itself, or was asked in a way,
that it is a page, a cut or a filtered part (:func:`_extent`) prove nothing,
and beside an answer that states more routines than were read none is whole.

Where two answers list different routines, or name different calls in one, the
rows of both are read, each name under the entry that lists it
(:func:`unlisted`).

A text line names each call and resolved name, and counts the strings a
routine refers to without writing them, so a row read from one holds no text
(``STRINGS_COUNTED``) and no callee's address. An answer for one address gives
the texts beside its line; only the line is read here.

Linear in the answers' text: each line is read once, by patterns that never
go back over it.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Container, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import cached_property
from typing import Any

from malspark.agents.output_shortening import bounding_arguments, narrowing_arguments
from malspark.core.declared_reading import kind_of
from malspark.core.platform_sources import PIPELINE_AGENT
from malspark.schemas.answer_completeness import read_answer
from malspark.schemas.evidence import answer_not_shown
from malspark.tools.artefact_index import (
    IMPORTS_CUT,
    NAMED,
    NOT_JOINED,
    NOT_READ,
    OWN_CODE_SAID,
    SELF,
    SLOT_CALLS_SAID,
    UNDECODED_FUNCTIONS,
)
from malspark.utils.written_forms import pack_escaped, pack_reads

__all__ = [
    "ANSWERS_INDEX",
    "INDEX_KIND",
    "STRINGS_COUNTED",
    "WRITTEN_NAME",
    "IndexRead",
    "IndexReads",
    "index_reads",
    "library_stem",
    "name_key",
    "number_key",
    "plain_name",
    "table_row",
    "unlisted",
]

INDEX_KIND = "function_index"

# The forms an answer lists routines in.
ROWS = "rows"
TABLE = "table"
ROUTINE = "routine"
# Why an answer lists none, in the words said of its entry.
FAILED = "failed"
DROPPED = "its answer was dropped (evidence byte budget)"
NOT_SHOWN = "its answer was not shown to the agent that asked (no room in its conversation)"
NO_CODE = "it read none of this file's code"
NO_ROUTINE = "it answered no routine"
CUT = "its answer was cut, and no routine can be read from it"
OTHER_FORM = "its answer is in a form the platform reads no routines from"

# What a routine does with an API its row names, as :func:`unlisted` keeps it apart.
CALLS = "calls"

# Whose index was read whole where the pack's entry states more routines, or holds others.
ANSWERS_INDEX = "the index agents asked for"

# The key a row read from a text line holds its number of strings under.
STRINGS_COUNTED = "strings_counted"

# How many entries, and sources not joined, one sentence names; the rest are counted.
_NAMED = 6
# How many characters of an agent's or a source's name a sentence writes.
_NAME_CHARS = 60
# The keys a row names APIs under, and what each says the routine does with one.
_NAME_KEYS = {"slot_calls": CALLS, "imports": CALLS, "resolved": "resolves"}
# Counts of rows an answer may state beside its ``total``: one that differs says
# the answer holds a part.
_ROW_COUNTS = ("total_matched", "matched", "returned")
# Counts that may be of every function of the program, not of the index's rows: a larger
# one proves nothing whole, and does not say the index lists others.
_WIDER_COUNTS = ("total_count", "totalCount")
# The most a count can be: past it a number is no count of anything in a file.
_MOST = 1 << 63

_QUOTED = r'"(?:[^"\\]|\\.)*+"'
_SAID_OF_IT = rf"(?:(?:export|{NAMED}) {_QUOTED}|entry point|{OWN_CODE_SAID})"
_ROW_HEAD = re.compile(
    rf"- (0x[0-9a-f]{{1,16}})"
    rf"(?: \({_SAID_OF_IT}(?:, {_SAID_OF_IT})*+\))?+: "
)
_NAMES = tuple(
    (key, re.compile(rf"{re.escape(verb)} ({_QUOTED}(?:, {_QUOTED})*+) \([^()]*+\); "))
    for key, verb in (
        ("imports", "calls"),
        ("slot_calls", SLOT_CALLS_SAID),
        ("resolved", "resolves"),
    )
)
_STRINGS = re.compile(
    r"refers to (\d{1,9}) (?:decoded|plain) strings? \([^()]*+\)"
    r"(?:, (\d{1,9}) plain strings? \([^()]*+\))?+; "
)
_QUOTED_NAME = re.compile(_QUOTED)
# A name with its calling convention written on it, and an import by its ordinal.
_CONVENTION = re.compile(r"[_@]?([A-Za-z_]\w*+)@\d{1,5}")
_ORDINAL = re.compile(r"(?:#|ordinal_)0*(\d{1,5})", re.IGNORECASE)
# A name as a listing or a sentence writes one: a word, with the byte count of its calling
# convention (``_Name@8``), or an import by ordinal behind its library (``LIB.dll!#9``).
WRITTEN_NAME = re.compile(
    r"([A-Za-z_]\w*+)(?:@\d{1,5}(?!\w)|(?:[.\-]\w++){0,12}+!(?:#|ordinal_)\d{1,5}(?!\w))?+",
    re.ASCII | re.IGNORECASE,
)
# What follows the artefacts in every row; a line without it was cut.
_RELATED = re.compile(r"called by \d{1,9}, calls \d{1,9} functions?(?:;|\Z)")


@dataclass(frozen=True)
class IndexRead:
    """One function index answer: its entry, its agent, its form and the rows read from it."""

    entry: str
    agent: str
    form: str
    # The rows by their address; each holds artefacts of its own.
    rows: Mapping[int, Mapping[str, Any]] = field(default_factory=dict)
    # Routines the answer gave that hold nothing of their own.
    bare: frozenset[int] = frozenset()
    total: int | None = None
    # The most routines any of the answer's counts states, 0 where it states none, and the
    # most its counts of the index's own rows do.
    stated: int = 0
    lists: int = 0
    # Whether a line of it is a routine's and could not be read.
    odd: bool = False
    # Whether the answer says itself that it is a part, and whether its count of
    # rows can prove an index whole (:func:`_extent`).
    part: bool = False
    proves: bool = True
    # What the answers of one index state alike.
    index: str = ""
    not_joined: tuple[str, ...] = ()
    # What the answer states it lacks: how many functions the decoder stopped
    # in, and whether something is said of its import table.
    undecoded: int = 0
    imports_cut: bool = False


@dataclass(frozen=True)
class IndexReads:
    """The index answers of a run about its sample, in ledger order."""

    read: tuple[IndexRead, ...] = ()
    # The entries that list no routine, each with why.
    unread: tuple[tuple[str, str, str], ...] = ()
    # The answers in the pack's own form (``rows``): their readers are others, and
    # only the calls they list count here.
    listed: tuple[IndexRead, ...] = ()
    # The answers beside the pack's own rows with a routine's line that could not be read.
    odd: tuple[str, ...] = ()

    @cached_property
    def _routines(self) -> dict[str, set[int]]:
        """The distinct routines read of each index."""
        found: dict[str, set[int]] = {}
        for read in self.read:
            found.setdefault(read.index, set()).update(read.rows)
        return found

    @cached_property
    def _whole(self) -> dict[str, tuple[IndexRead, ...]]:
        """The indexes proven whole, each with the fewest answers that list all of it: one
        alone where one does. An index more routines were read of than it states is none."""
        groups: dict[str, list[IndexRead]] = {}
        for read in self.read:
            if read.proves and read.total == len(self._routines[read.index]):
                groups.setdefault(read.index, []).append(read)
        found: dict[str, tuple[IndexRead, ...]] = {}
        for index, reads in groups.items():
            total = reads[0].total
            alone = next((read for read in reads if len(read.rows) == total), None)
            if alone is not None:
                found[index] = (alone,)
                continue
            seen: set[int] = set()
            used: list[IndexRead] = []
            for read in reads:
                if not seen.issuperset(read.rows):
                    seen.update(read.rows)
                    used.append(read)
            if len(seen) == total:
                found[index] = tuple(used)
        return found

    @cached_property
    def _used(self) -> tuple[IndexRead, ...]:
        whole = self.whole()
        if not whole:
            return self.read
        first = {read.entry for read in whole}
        seen: set[tuple[Any, ...]] = set()
        used: list[IndexRead] = []
        for read in (*whole, *(read for read in self.read if read.entry not in first)):
            # Every row is taken in, so a list and not a generator that stops at one.
            adds = [unlisted(at, row, seen) is not None for at, row in read.rows.items()]
            if read.entry in first or any(adds):
                used.append(read)
        # Every answer that states more routines than were read, or holds a routine's line
        # that could not be read, is named with those read.
        named = {read.entry for read in used}
        known = len(_routines_of(used))
        used.extend(r for r in self.read if r.entry not in named and (r.stated > known or r.odd))
        return tuple(used)

    def whole(self) -> tuple[IndexRead, ...]:
        """The answers that together list every routine of one index, the fewest that do:
        one alone where one does. Empty where none is proven whole."""
        return min(self._whole.values(), key=len, default=())

    def used(self) -> tuple[IndexRead, ...]:
        """The answers a reader takes rows from: the whole ones first, then each that lists a
        routine or a name those before it do not, and each that states more routines than all
        of them list or holds a line that could not be read; every one where none is whole."""
        return self._used

    def complete(self) -> bool:
        """Whether every index a reader takes rows from is proven whole, and no answer
        states more routines than were read or holds a line that could not be."""
        known = len(_routines_of(self._used))
        return bool(self._used) and all(
            read.index in self._whole and read.stated <= known and not read.odd
            for read in self._used
        )

    def covers(self, rows: Any, stated: Any) -> bool:
        """Whether the routines read hold every one of ``rows`` (the pack's own, by their
        addresses) and as many as its index states."""
        read = _routines_of(self._used)
        listed = rows if isinstance(rows, list) else ()
        held = {_address(r.get("function")) for r in listed if isinstance(r, Mapping)}
        return held <= read and (_count(stated) or 0) <= len(read)

    def said(self, *, ids: bool = True) -> str:
        """How the index was read, by whom and what the form lacks; ``""`` where none was."""
        reads = self.used()
        if not reads:
            return ""
        # A line of a table that holds nothing of its own is a routine it listed too.
        listed = _routines_of(reads).union(*(read.bare for read in reads if read.form == TABLE))
        routines = listed.union(*(read.bare for read in reads))
        by = _listed(dict.fromkeys(_agent(read.agent) for read in reads))
        entries = _listed(dict.fromkeys(read.entry for read in reads))
        where = f" in {entries}" if ids else ""
        count = f"{len(routines)} {'routine' if len(routines) == 1 else 'routines'}"
        forms = {read.form for read in reads}
        if forms == {ROUTINE}:
            form = "one routine at a time"
        elif ROUTINE in forms:
            form = "as a table and one routine at a time"
        else:
            form = "as a table"
        if self.complete():
            how, others = "read whole", ""
        elif any(read.lists > len(listed) for read in reads) or (
            # What one page leaves out another may list, so only a page alone says it.
            len(reads) == 1 and reads[0].part
        ):
            how, others = "read in part", "; it lists others too"
        elif (counted := max(read.stated for read in reads)) > len(listed):
            how = "read"
            others = f"; it counts {counted}, and whether it lists others is not known"
        else:
            how, others = "read", "; whether it lists others is not known"
        said = f"{how}{where} by {by}, {form} ({count}{others})"
        return f"{said}; a routine's line counts its strings without their texts{_lacks(reads)}"

    def missing(self, *, ids: bool = True) -> str:
        """The entries that list no routine and why, one clause; ``""`` where there is none."""
        if ids:
            return _listed((f"{entry}: {why}" for entry, _by, why in self.unread), "; ")
        return _listed(dict.fromkeys(why for _entry, _by, why in self.unread), "; ")

    def odd_lines(self) -> str:
        """The entries of :attr:`odd`, the first few named."""
        return _listed(self.odd)


def _routines_of(reads: Iterable[IndexRead]) -> set[int]:
    """The distinct routines the answers list."""
    return {at for read in reads for at in read.rows}


def _lacks(reads: Sequence[IndexRead]) -> str:
    """What the answers state they do not hold: sources, code the decoder stopped in, imports."""
    said = ""
    absent = dict.fromkeys(name for read in reads for name in read.not_joined)
    if absent:
        alike = len({frozenset(read.not_joined) for read in reads}) == 1
        head = "sources it did not include" if alike else "sources not every answer included"
        said += f"; {head}: {_listed(_short(name) for name in absent)}"
    stopped = {read.undecoded for read in reads}
    if most := max(stopped):
        said += (
            f"; in {'' if len(stopped) == 1 else 'at least '}{most} "
            f"{'function' if most == 1 else 'functions'} the decoder stopped early, so calls and "
            "strings past that point are not in it"
        )
    if any(read.imports_cut for read in reads):
        said += "; its import table was read with gaps or doubts, which the answer states"
    return said


def _short(name: str) -> str:
    """A name a server or a configuration wrote, escaped and cut to ``_NAME_CHARS``."""
    kept = name[:_NAME_CHARS]
    said = pack_escaped(kept, ids=True)
    while len(said) > _NAME_CHARS:
        kept = kept[: len(kept) * 3 // 4]
        said = pack_escaped(kept, ids=True)
    return said if kept == name else f"{said}…"


def _agent(name: str) -> str:
    if not name:
        return "an agent"
    return "the triage pack" if name == PIPELINE_AGENT else _short(name)


def _listed(values: Iterable[str], mark: str = ", ") -> str:
    every = list(values)
    shown = mark.join(every[:_NAMED])
    return f"{shown} and {len(every) - _NAMED} more" if len(every) > _NAMED else shown


def library_stem(library: Any) -> str:
    """A library's name as libraries are compared: without ``.dll``, case aside."""
    return str(library or "").strip().lower().removesuffix(".dll")


def plain_name(name: Any, libraries: Container[str] = frozenset()) -> str:
    """An API's name in the one spelling an import list and an index row share.

    Without its library (``LIB.dll!Name``, and ``lib.Name`` where ``libraries`` holds the
    library's :func:`library_stem`), without the marks of an import slot (``__imp_Name``)
    and of a calling convention (``_Name@8``, ``@Name@8``). An import by ordinal
    (``#115``) is written as the import list writes it (``Ordinal_115``) and keeps the
    library it is named with: two libraries of a file can each have that number.
    """
    library, _, said = str(name or "").rpartition("!")
    said = said.strip()
    before, _, own = said.rpartition(".")
    if own and library_stem(before) in libraries:
        library, said = library or before, own
    said = said.removeprefix("__imp_") or said
    if convention := _CONVENTION.fullmatch(said):
        said = convention.group(1)
    if ordinal := _ORDINAL.fullmatch(said):
        said = f"Ordinal_{ordinal.group(1)}"
        return f"{library.strip()}!{said}" if library.strip() else said
    return said


def name_key(name: Any, libraries: Container[str] = frozenset()) -> str:
    """An API's name as names are compared: in its one spelling, case aside, the library
    of an import by ordinal by its stem (``netlib!ordinal_115``)."""
    library, mark, own = plain_name(name, libraries).rpartition("!")
    return f"{library_stem(library)}{mark}{own.lower()}"


def number_key(name: Any) -> str:
    """The number alone of an import by ordinal (``ordinal_115``), ``""`` of any other name."""
    own = name_key(name).rpartition("!")[2]
    return own if _ORDINAL.fullmatch(own) else ""


def unlisted(
    at: int,
    row: Mapping[str, Any],
    seen: set[tuple[Any, ...]],
    libraries: Container[str] = frozenset(),
) -> dict[str, Any] | None:
    """``row`` with the names ``seen`` does not hold for the routine at ``at``, ``None`` where
    it adds nothing; what it lists is ``seen`` from then on.

    ``seen`` holds ``(at,)`` for a routine, ``(at, CALLS or "resolves", name_key)`` for a
    name and ``(at, STRINGS_COUNTED)`` for a count of strings.
    """
    said = {key: value for key, value in row.items() if key not in _NAME_KEYS}
    new = (at,) not in seen
    seen.add((at,))
    if row.get(STRINGS_COUNTED) and (at, STRINGS_COUNTED) not in seen:
        new = True
        seen.add((at, STRINGS_COUNTED))
    for key, does in _NAME_KEYS.items():
        cells = row.get(key)
        kept = []
        for cell in cells if isinstance(cells, list) else ():
            if not isinstance(cell, Mapping):
                continue
            held = (at, does, name_key(cell.get("name"), libraries))
            if held not in seen:
                seen.add(held)
                kept.append(cell)
        if kept:
            said[key] = kept
            new = True
    return said if new else None


def _plain(quoted: str) -> str:
    """A name as the sample wrote it, out of the quotes and escapes a row writes it in."""
    text = quoted[1:-1]
    return next(iter(pack_reads(text)), text)


def table_row(line: str) -> tuple[int, dict[str, Any]] | None:
    """A routine's line (``artefact_index.row_line``) as an index row, or ``None``.

    The row holds the names in the index's own cells and how many strings the
    line counts. ``None`` for a line that is no row, or that ends before what
    every row ends with.
    """
    head = _ROW_HEAD.match(line)
    if head is None:
        return None
    row: dict[str, Any] = {"function": head.group(1)}
    at = head.end()
    for key, pattern in _NAMES:
        found = pattern.match(line, at)
        if found is not None:
            row[key] = [
                {"name": _plain(m.group()), "sources": [SELF]}
                for m in _QUOTED_NAME.finditer(found.group(1))
            ]
            at = found.end()
    strings = _STRINGS.match(line, at)
    if strings is not None:
        row[STRINGS_COUNTED] = sum(int(n) for n in strings.groups() if n)
        at = strings.end()
    related = _RELATED.search(line, at)
    if related is None or line.startswith(("calls ", "resolves ", "refers to "), at):
        return None
    # Rules matched in the routine stand between its strings and its callers.
    row["own"] = at > head.end() or related.start() > at
    return int(head.group(1), 16), row


def _take(rows: dict[int, dict[str, Any]], at: int, row: Mapping[str, Any]) -> None:
    """``row`` into ``rows``; one more row of the same routine adds the names it lists."""
    held = rows.get(at)
    if held is None:
        held = rows[at] = {**row, **{key: [] for key in _NAME_KEYS}}
    elif row.get(STRINGS_COUNTED):
        held[STRINGS_COUNTED] = row[STRINGS_COUNTED]
    for key in _NAME_KEYS:
        cells = row.get(key)
        held[key].extend(cells if isinstance(cells, list) else ())


def _rows(lines: Iterable[str]) -> tuple[dict[int, dict[str, Any]], frozenset[int], bool]:
    """The rows the lines hold, the routines that hold nothing, and whether a line is a
    routine's and does not read as a row: what it lists is not known."""
    rows: dict[int, dict[str, Any]] = {}
    bare: set[int] = set()
    odd = False
    for line in lines:
        if not line.startswith("- 0x"):
            continue
        read = table_row(line)
        if read is None:
            odd = True
            continue
        at, row = read
        if row.pop("own"):
            _take(rows, at, row)
        else:
            bare.add(at)
    return rows, frozenset(bare), odd


def _answer(entry: Any) -> Any:
    held = getattr(entry, "structured", None)
    if isinstance(held, Mapping):
        return held
    try:
        return json.loads(str(getattr(entry, "output", "") or ""))
    except (ValueError, TypeError, RecursionError):
        return None


def _address(value: Any) -> int | None:
    try:
        return value if isinstance(value, int) else int(str(value).strip(), 16)
    except ValueError:
        return None


def _count(value: Any) -> int | None:
    if not isinstance(value, int) or isinstance(value, bool):
        return None
    return value if 0 <= value < _MOST else None


def _narrowed(args: Any, given: int) -> bool:
    """Whether the call's arguments may have kept routines out of an answer of ``given``.

    A filter or a place to start from may (``output_shortening.narrowing_arguments``); a
    bound may only where the answer reached it.
    """
    held = args if isinstance(args, Mapping) else {}
    bounds = bounding_arguments(held)
    for name in narrowing_arguments(held):
        value = held[name].strip() if isinstance(held[name], str) else held[name]
        if not value or value in ("0", "null"):
            continue
        if isinstance(value, str) and value.isdecimal() and len(value) < 19:
            value = int(value)
        bound = _count(value) if name in bounds else None
        if bound is None or given >= bound:
            return True
    return False


def _extent(entry: Any, data: Mapping[str, Any], form: str, given: int) -> tuple[bool, bool]:
    """Whether the answer says it is a part, and whether its count can prove an index whole.

    Read off the answer's own paging words (``schemas.answer_completeness``), its lists
    left out: the routines are text here, and that module would hold ``total`` against
    another list. A document the platform shortened may carry the platform's own flag, so
    that proves nothing and says nothing.
    """
    args = getattr(entry, "args", None)
    reading = read_answer({k: v for k, v in data.items() if not isinstance(v, list)})
    marks = [top for *_, top in (*reading.flags, *reading.nexts, *reading.pages)]
    total = _count(data.get("total"))
    counts = [_count(data.get(key)) for key in _ROW_COUNTS]
    part = any(marks) and not reading.shortened
    proves = not (marks or reading.malformed or reading.page_unknown)
    wider = [_count(data.get(key)) for key in _WIDER_COUNTS]
    if form == TABLE:
        differs = any(count is not None and count != total for count in counts)
        after = any(start > 0 for start, _top in (*reading.starts, *reading.block_starts))
        part = part or differs or after
        proves = proves and not _narrowed(args, given)
        proves = proves and all(count is None or count == total for count in wider)
    return part, proves and not part


def _names(joined: Any) -> list[str] | None:
    """The sources an index says it joined, in order: named in a text, in older runs in a list."""
    if isinstance(joined, str):
        joined = joined.split(", ")
    return sorted(map(str, joined)) if isinstance(joined, list) else None


def _read(entry: Any) -> IndexRead | str:
    """What ``entry`` lists, or why it lists nothing."""
    if not getattr(entry, "ok", True):
        return FAILED
    if answer_not_shown(entry):
        return NOT_SHOWN
    data = _answer(entry)
    if not isinstance(data, Mapping):
        if not getattr(entry, "truncated", False):
            return OTHER_FORM
        return CUT if getattr(entry, "output", "") else DROPPED
    if data.get(NOT_READ):
        return NO_CODE
    rows: dict[int, dict[str, Any]] = {}
    bare: frozenset[int] = frozenset()
    odd = False
    unreadable = CUT if getattr(entry, "truncated", False) else OTHER_FORM
    if isinstance(data.get("rows"), list):
        form = ROWS
        for row in data["rows"]:
            at = _address(row.get("function")) if isinstance(row, Mapping) else None
            if at is not None:
                _take(rows, at, row)
    elif isinstance(data.get("table"), str):
        form = TABLE
        rows, bare, odd = _rows(data["table"].split("\n"))
        if not rows and data.get("total") != 0:
            return unreadable
    elif isinstance(data.get("row"), str):
        form = ROUTINE
        rows, bare, odd = _rows([data["row"]])
        if not rows and not bare:
            return unreadable if odd else NO_ROUTINE
    else:
        return OTHER_FORM
    part, proves = (
        (False, False) if form == ROWS else _extent(entry, data, form, len(rows) + len(bare))
    )
    absent = data.get(NOT_JOINED)
    joined = data.get("joined")
    return IndexRead(
        entry=str(getattr(entry, "id", "") or ""),
        agent=str(getattr(entry, "agent", "") or ""),
        form=form,
        rows=rows,
        bare=bare,
        total=_count(data.get("total")),
        stated=max(_count(data.get(key)) or 0 for key in ("total", *_ROW_COUNTS, *_WIDER_COUNTS)),
        lists=max(_count(data.get(key)) or 0 for key in ("total", *_ROW_COUNTS)),
        odd=odd,
        part=part,
        proves=proves and not odd,
        index=repr(
            (
                data.get("image_base"),
                data.get("functions_known"),
                data.get("total"),
                _names(joined),
                sorted(map(str, absent)) if isinstance(absent, Mapping) else None,
            )
        ),
        not_joined=tuple(map(str, absent)) if isinstance(absent, Mapping) else (),
        undecoded=_count(data.get(UNDECODED_FUNCTIONS)) or 0,
        imports_cut=bool(data.get(IMPORTS_CUT)),
    )


def index_reads(
    entries: Iterable[Any], about_the_sample: Callable[[Any], bool] | None = None
) -> IndexReads:
    """The function index answers among ``entries`` (kind ``function_index``), read once.

    An answer in the pack's own form is left to its readers
    (``agents.function_map.function_artefacts``) and is kept apart (``listed``).
    ``about_the_sample`` leaves out an answer about another file. A repeat
    holds a note in place of the answer the earlier entry holds.
    """
    read: list[IndexRead] = []
    listed: list[IndexRead] = []
    unread: list[tuple[str, str, str]] = []
    for entry in entries:
        if kind_of(entry) != INDEX_KIND or getattr(entry, "repeated_of", None):
            continue
        if about_the_sample is not None and not about_the_sample(entry):
            continue
        found = _read(entry)
        if isinstance(found, str):
            unread.append(
                (str(getattr(entry, "id", "") or ""), str(getattr(entry, "agent", "") or ""), found)
            )
        else:
            (listed if found.form == ROWS else read).append(found)
    return IndexReads(tuple(read), tuple(unread), tuple(listed))
