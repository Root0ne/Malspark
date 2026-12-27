"""Which function index answers a run holds, who read them and in what form.

The pack makes one function index and keeps its rows as data. A server that
declares the kind ``function_index`` can hand an agent the same index in
another form: a table of text lines, one a routine
(``tools.artefact_index.row_line``), or the line of one routine asked for by
its address. Each is an index somebody read, and the writer of the report is
told of it as such: which entries, read by whom, whole or in part, and what the
form does not hold.

An answer is whole only where that is proven: the answer states how many
routines its index lists (``total``), and as many distinct routines holding
artefacts of their own were read. Several answers count together only where
they are answers of one index (the same image base, counts and joined
sources). A line that does not read as a row, a routine that holds nothing of
its own, and an answer about another file prove nothing.

A text line names each call and resolved name, and counts the strings a
routine refers to without writing them, so a row read from one holds no text
(``STRINGS_COUNTED``) and no callee's address. The check of a claim about a
function (``pipeline.function_claims``) needs both, and does not read these
rows.

Linear in the answers' text: each line is read once, by patterns that never
go back over it.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from malspark.core.declared_reading import kind_of
from malspark.core.platform_sources import PIPELINE_AGENT
from malspark.schemas.evidence import answer_not_shown
from malspark.tools.artefact_index import NOT_READ, SELF, SLOT_CALLS_SAID
from malspark.utils.written_forms import pack_escaped, pack_reads

__all__ = [
    "INDEX_KIND",
    "STRINGS_COUNTED",
    "IndexRead",
    "IndexReads",
    "index_reads",
    "rows_for_names",
    "table_row",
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
OTHER_FORM = "its answer is in a form the platform reads no routines from"

# The key a row read from a text line holds its number of strings under.
STRINGS_COUNTED = "strings_counted"

# How many entries, and sources not joined, one sentence names; the rest are counted.
_NAMED = 6

_QUOTED = r'"(?:[^"\\]|\\.)*+"'
_ROW_HEAD = re.compile(
    rf"- (0x[0-9a-f]{{1,16}})"
    rf"(?: \((?:export {_QUOTED}|entry point)(?:, (?:export {_QUOTED}|entry point))*+\))?+: "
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
    # What the answers of one index state alike.
    index: str = ""
    not_joined: tuple[str, ...] = ()


@dataclass(frozen=True)
class IndexReads:
    """The index answers of a run about its sample, in ledger order."""

    read: tuple[IndexRead, ...] = ()
    # The entries that list no routine, each with why.
    unread: tuple[tuple[str, str, str], ...] = ()

    def whole(self) -> tuple[IndexRead, ...]:
        """The answers that together list every routine of one index, the fewest that do:
        one alone where one does. Empty where none is proven whole."""
        groups: dict[str, list[IndexRead]] = {}
        for read in self.read:
            if read.total is None:
                continue
            if len(read.rows) == read.total:
                return (read,)
            groups.setdefault(read.index, []).append(read)
        for reads in groups.values():
            seen: set[int] = set()
            used: list[IndexRead] = []
            for read in reads:
                if not seen.issuperset(read.rows):
                    seen.update(read.rows)
                    used.append(read)
            if used and len(seen) == used[0].total:
                return tuple(used)
        return ()

    def used(self) -> tuple[IndexRead, ...]:
        """The answers a reader takes rows from: the whole ones, else every one."""
        return self.whole() or self.read

    def said(self, *, ids: bool = True) -> str:
        """How the index was read, by whom and what the form lacks; ``""`` where none was."""
        reads = self.used()
        if not reads:
            return ""
        whole = bool(self.whole())
        routines = {at for read in reads for at in (*read.rows, *read.bare)}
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
        said = f"read {'whole' if whole else 'in part'}{where} by {by}, {form} ({count}"
        said += "" if whole else "; the others were not read"
        said += "); it counts a routine's strings without their texts"
        missing = dict.fromkeys(name for read in reads for name in read.not_joined)
        if missing:
            said += f"; not joined in it: {_listed(pack_escaped(m, ids=True) for m in missing)}"
        return said

    def missing(self, *, ids: bool = True) -> str:
        """The entries that list no routine and why, one clause; ``""`` where there is none."""
        if ids:
            return _listed((f"{entry}: {why}" for entry, _by, why in self.unread), "; ")
        return _listed(dict.fromkeys(why for _entry, _by, why in self.unread), "; ")


def _agent(name: str) -> str:
    if not name:
        return "an agent"
    return "the triage pack" if name == PIPELINE_AGENT else pack_escaped(name, ids=True)


def _listed(values: Iterable[str], mark: str = ", ") -> str:
    every = list(values)
    shown = mark.join(every[:_NAMED])
    return f"{shown} and {len(every) - _NAMED} more" if len(every) > _NAMED else shown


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


def _rows(lines: Iterable[str]) -> tuple[dict[int, dict[str, Any]], frozenset[int]]:
    rows: dict[int, dict[str, Any]] = {}
    bare: set[int] = set()
    for line in lines:
        read = table_row(line) if line.startswith("- 0x") else None
        if read is None:
            continue
        at, row = read
        if row.pop("own"):
            rows[at] = row
        else:
            bare.add(at)
    return rows, frozenset(bare)


def _answer(entry: Any) -> Any:
    held = getattr(entry, "structured", None)
    if isinstance(held, Mapping):
        return held
    try:
        return json.loads(str(getattr(entry, "output", "") or ""))
    except (ValueError, TypeError, RecursionError):
        return None


def _count(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _read(entry: Any) -> IndexRead | str:
    """What ``entry`` lists, or why it lists nothing."""
    if not getattr(entry, "ok", True):
        return FAILED
    if answer_not_shown(entry):
        return NOT_SHOWN
    data = _answer(entry)
    if not isinstance(data, Mapping):
        dropped = getattr(entry, "truncated", False) and not getattr(entry, "output", "")
        return DROPPED if dropped else OTHER_FORM
    if data.get(NOT_READ):
        return NO_CODE
    rows: dict[int, dict[str, Any]] = {}
    bare: frozenset[int] = frozenset()
    if isinstance(data.get("rows"), list):
        form = ROWS
    elif isinstance(data.get("table"), str):
        form = TABLE
        rows, bare = _rows(data["table"].split("\n"))
        if not rows and data.get("total") != 0:
            return OTHER_FORM
    elif isinstance(data.get("row"), str):
        form = ROUTINE
        rows, bare = _rows([data["row"]])
        if not rows and not bare:
            return NO_ROUTINE
    else:
        return OTHER_FORM
    absent = data.get("absent")
    joined = data.get("joined")
    return IndexRead(
        entry=str(getattr(entry, "id", "") or ""),
        agent=str(getattr(entry, "agent", "") or ""),
        form=form,
        rows=rows,
        bare=bare,
        total=_count(data.get("total")),
        index=repr(
            (
                data.get("image_base"),
                data.get("functions_known"),
                data.get("total"),
                sorted(map(str, joined)) if isinstance(joined, list) else None,
                sorted(map(str, absent)) if isinstance(absent, Mapping) else None,
            )
        ),
        not_joined=tuple(map(str, absent)) if isinstance(absent, Mapping) else (),
    )


def index_reads(
    entries: Iterable[Any], about_the_sample: Callable[[Any], bool] | None = None
) -> IndexReads:
    """The function index answers among ``entries`` (kind ``function_index``), read once.

    An answer in the pack's own form is left to its readers
    (``agents.function_map.function_artefacts``) and is not among these.
    ``about_the_sample`` leaves out an answer about another file. A repeat
    holds a note in place of the answer the earlier entry holds.
    """
    read: list[IndexRead] = []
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
        elif found.form != ROWS:
            read.append(found)
    return IndexReads(tuple(read), tuple(unread))


def rows_for_names(reads: Sequence[IndexRead]) -> list[tuple[str, Mapping[str, Any]]]:
    """Each routine the answers list once, with the entry that lists it first."""
    out: dict[int, tuple[str, Mapping[str, Any]]] = {}
    for read in reads:
        for at, row in read.rows.items():
            out.setdefault(at, (read.entry, row))
    return list(out.values())
