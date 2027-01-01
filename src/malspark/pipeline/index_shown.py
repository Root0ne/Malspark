"""A function index as a request after the pack shows it: by its rows, never whole.

The index of a large program takes most of a megabyte. An entry the pack holds
to a room of its own (``schemas.evidence``, by its declared kind) is therefore
shown to a model as the pack shows it (``pipeline.index_lines``):

* where claims cite it, the lines of the functions those claims name, by an
  address in any form the platform reads or by a name, then of the functions
  that refer to a text they quote; where they name none the index knows, the
  program's own functions, or the first rows where the file states none. An
  index that fits the bound is given as it is stored;
* where ``read_evidence`` reads it without an offset or a limit, the
  program's own functions and then the other rows, in the pack's order. An
  answer that fits the read's bound is given as it is stored.

The program's own functions come first in both, and the last line says how much
of it is shown and which calls give the rest. An index with no readable rows is
cut at the bound and says so. A check that asks whether the entry holds a value
reads the ledger and is not served from here. Linear in the answer and in the
claims' texts; a quoted text no row holds whole is looked for once in them all.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from malspark.agents.tool_answer_clearing import INDEX_READ_CHARS
from malspark.analysis.handed_calls import VALUES, has_a_gap
from malspark.analysis.program_map import ProgramFunction, ProgramMap, answer_map, row_texts
from malspark.pipeline.index_lines import (
    NAME_CHARS,
    _bare_line,
    _fitting,
    _own_line,
    _own_lines,
    _row_line,
    bounded_text,
    index_head,
    rows_cut,
)
from malspark.schemas.evidence import (
    ENTRY_ID_RE,
    LedgerEntry,
    _has_a_room_of_its_own,
    parse_structured,
    repeat_holders,
)
from malspark.tools import artefact_index
from malspark.tools.index_answer import left_out_of
from malspark.utils.answer_fields import listed
from malspark.utils.marked_cut import marked_cut
from malspark.utils.written_forms import pack_escaped

__all__ = [
    "INDEX_NOT_SHOWN",
    "INDEX_READ_CHARS",
    "INDEX_SHOWN_CHARS",
    "SHOWN_BY_ROWS_MARK",
    "index_ids",
    "index_read",
    "index_read_of",
    "index_shown",
    "indexes_shown",
]

# What an index takes in a question, or in a turn after the loop, of a revision or of a
# mediation.
INDEX_SHOWN_CHARS = 20_000
# What the entry's heading says of it there.
SHOWN_BY_ROWS_MARK = "a function index, shown by some of its rows"
# What stands there where its rows could not be read.
INDEX_NOT_SHOWN = "(its rows could not be read for this question)"

# The shortest text a claim quotes that functions are looked up by.
_LEAST_QUOTED = 4
# The part of the room the head, and the line on functions with no row, may take.
_HEAD_SHARE = 2
_QUIET_SHARE = 8

_PAGED = "read_evidence with evidence_id {entry}, an offset and a limit gives the stored answer"
_BY_TOOL = " and {tool} one function by its address"
_NAMED_SHOWN = (
    "functions of this index named by the claims that cite it: {named}, shown here: "
    "{shown}{above}; functions it lists: {rows}{cut}; {paged} page by page{tool}, where this "
    "turn offers {them}"
)
_NONE_NAMED = (
    "the claims citing it name no function this index knows; {shown} of the {rows} functions it "
    "lists are shown here{own}{cut}; {paged} page by page{tool}, where this turn offers {them}"
)
_ABOVE = ", standing in the pack above: {n}"
_OWN_FIRST = ", first {own} of the {all} that are the program's own code"
_ALL_OWN_FIRST = ", first all {all} that are the program's own code"
_READ_SHOWN = (
    "{shown} of the {rows} functions this index lists are shown here{own}, each on a line{cut}; "
    "read_evidence with evidence_id {entry}, offset 0 and a limit gives the stored answer from "
    "its start, and each page names the offset the next one starts at{tool}"
)
_TEXT_SHOWN = (
    "the first {shown:,} of the {all:,} characters of this function index are shown here; "
    "{paged} page by page"
)

# A text a claim quotes, in any of the marks it is quoted with.
_QUOTED = re.compile(r"\"([^\"\n]*+)\"|`([^`\n]*+)`|“([^”\n]*+)”|(?<!\w)'([^'\n]*+)'(?!\w)")
# The same with a mark inside, as the pack writes it (``\\"``).
_QUOTED_AS_WRITTEN = re.compile(r"\"((?:[^\"\\\n]|\\[^\n]){1,400}+)\"")
_WORD = re.compile(r"[^\s\"'`“”,;]++")
_AROUND_A_NAME = ".:!?*()[]{}<>"
# A name's last part that is no plain word of a sentence: it has a capital inside, a digit
# or an underscore.
_CODED_WORD = re.compile(r"\w*(?:[a-z][A-Z]|\d|_)\w*")
# Digits alone: an address where they spell a known one, or an offset where the word says so.
_DIGITS = re.compile(r"(?<![\w.])(?:(offset|rva)[ ]{1,4})?(\d{4,16})(?!\w)", re.IGNORECASE)
# How many names that begin with one word are looked for behind it (``operator new``).
_OF_ONE_WORD = 200


@dataclass
class _Index:
    """One index answer, read once: its rows as the pack orders them."""

    entry_id: str
    lead: str
    data: Mapping[str, Any]
    read: ProgramMap
    labels: Mapping[str, str]
    # The program's own functions' rows, and the others, each in rank order.
    own: list[tuple[Mapping[str, Any], ProgramFunction]] = field(default_factory=list)
    others: list[tuple[Mapping[str, Any], ProgramFunction | None]] = field(default_factory=list)

    @classmethod
    def of(cls, entry: LedgerEntry, text: str, labels: Mapping[str, str]) -> _Index | None:
        """The index ``entry`` holds, or ``None`` where it lists no readable rows."""
        from malspark.pipeline.triage_pack import _label_of

        data = entry.structured if isinstance(entry.structured, dict) else parse_structured(text)
        if not entry.ok or not isinstance(data, Mapping) or not isinstance(data.get("rows"), list):
            return None
        read = answer_map(entry.id, data)
        index = cls(entry.id, f"{_label_of(entry)}: ", data, read, labels)
        for row in artefact_index.rows_of(data):
            at = artefact_index._hex(row.get("function"))
            held = read.function_at(at) if at is not None else None
            if held is not None and held.own:
                index.own.append((row, held))
            else:
                index.others.append((row, held))
        return index

    @property
    def bare(self) -> list[ProgramFunction]:
        """The program's own functions that hold nothing the index lists."""
        rows = {function.address for _row, function in self.own}
        return [self.read.functions[at] for at in self.read.own() if at not in rows]

    @property
    def cut(self) -> int:
        """How many rows the entry was kept without."""
        return left_out_of(self.data).get("rows", 0)

    @property
    def cut_said(self) -> str:
        return f"; {rows_cut(self.cut)}" if self.cut else ""


def _is_index(entry: Any) -> LedgerEntry | None:
    """``entry`` where it is an index with a room of its own, read from its dump where it is one."""
    if not _has_a_room_of_its_own(entry):
        return None
    try:
        return entry if isinstance(entry, LedgerEntry) else LedgerEntry.model_validate(entry)
    except ValueError:
        return None


def _known(read: ProgramMap) -> set[int]:
    """Every function the index states anything of."""
    known = {*read.functions, *read.names, *read.calls, *read.address_takers}
    known.update(callee for callees in read.calls.values() for callee in callees)
    return known


def _names(index: _Index) -> dict[str, dict[int, None]]:
    """The functions of each name: the table's, an export's, and an own one's last part."""
    named: dict[str, dict[int, None]] = {}
    last: dict[str, dict[int, None]] = {}
    for at, name in index.read.names.items():
        named.setdefault(name, {})[at] = None
        function = index.read.functions.get(at)
        short = re.split(r"[^\w]", name)[-1]
        if function is not None and function.own and short != name:
            if len(short) >= _LEAST_QUOTED and _CODED_WORD.fullmatch(short):
                last.setdefault(short, {})[at] = None
    for row, function in (*index.own, *index.others):
        if function is not None:
            for name in listed(row, "names"):
                if isinstance(name, str) and name:
                    named.setdefault(name, {})[function.address] = None
    for short, functions in last.items():
        if len(functions) == 1:
            named.setdefault(short, functions)
    return named


def _spellings(word: str) -> Iterable[str]:
    """``word`` as a sentence may hold a name: with what stands around it, and without."""
    yield word
    for _ in range(4):
        shorter = word.removesuffix("()")
        if shorter == word:
            shorter = word[:-1] if word[-1:] in _AROUND_A_NAME else word
        if shorter == word:
            shorter = word[1:] if word[:1] in _AROUND_A_NAME else word
        if shorter == word or not shorter:
            return
        word = shorter
        yield word


def _named_in(said: Sequence[str], index: _Index) -> dict[int, None]:
    """The functions ``said`` names by address or by name, then those of a text it quotes."""
    from malspark.pipeline.validation import _addresses_written

    known, base = _known(index.read), index.read.image_base
    names = _names(index)
    # The names of several words, by the first of them.
    longer: dict[str, list[str]] = {}
    for name in names:
        first = _WORD.match(name)
        if first is not None and first.end() < len(name):
            behind = longer.setdefault(first.group(0), [])
            if len(behind) < _OF_ONE_WORD:
                behind.append(name)
    found: dict[int, None] = {}
    quoted: dict[str, None] = {}
    for text in said:
        for address in _addresses_written(text):
            if address in known:
                found[address] = None
            elif 0 <= address < base and address + base in known:
                found[address + base] = None
        for offset, digits in _DIGITS.findall(text):
            address = int(digits, 16)
            if address in known:
                found[address] = None
            elif offset and address + base in known:
                found[address + base] = None
        for at in _WORD.finditer(text):
            for name in longer.get(at.group(0), ()):
                if text.startswith(name, at.start()):
                    found.update(names[name])
            for spelling in _spellings(at.group(0)):
                if spelling in names:
                    found.update(names[spelling])
                    break
        marked = [next((part for part in parts if part), "") for parts in _QUOTED.findall(text)]
        for quote in (*marked, *_QUOTED_AS_WRITTEN.findall(text)):
            if len(quote.strip()) >= _LEAST_QUOTED:
                quoted[quote] = None
                quoted[quote.replace("\\\\", "\\")] = None
    for quote in quoted:
        found.update(names.get(quote, {}))
    wanted = [q for q in quoted if q not in names]
    if wanted:
        found.update(_referring(wanted, index))
    return found


def _referring(quotes: Sequence[str], index: _Index) -> dict[int, None]:
    """The functions that refer to one of ``quotes``: to that very text, else to one holding it.

    A text is found as it is and as the pack writes it, with its line breaks and marks escaped."""
    as_written = any("\\" in quote for quote in quotes)
    whole: dict[str, dict[int, None]] = {}
    joined: list[tuple[int, str]] = []
    for row, function in (*index.own, *index.others):
        if function is None:
            continue
        texts = dict.fromkeys(text for _key, text, _cell in row_texts(row))
        if as_written:
            texts |= dict.fromkeys(pack_escaped(text, ids=True) for text in tuple(texts))
        for text in texts:
            whole.setdefault(text, {})[function.address] = None
        if texts:
            joined.append((function.address, "\0".join(texts)))
    found: dict[int, None] = {}
    for quote in quotes:
        if quote in whole:
            found.update(whole[quote])
        elif quote.strip() in whole:
            found.update(whole[quote.strip()])
        else:
            found.update((at, None) for at, held in joined if quote in held)
    return found


def _quiet_line(
    functions: Sequence[int], read: ProgramMap, room: int, cut: int = 0
) -> tuple[str, int]:
    """The named functions the index has no row of, on one line, and how many it shows.

    Such a function has no artefact, unless the entry was kept without ``cut`` rows."""
    callers: dict[int, int] = {at: 0 for at in functions}
    for callees in read.calls.values():
        for callee in callees:
            if callee in callers:
                callers[callee] += 1
    lead, shown = "- named, with no artefact of their own: ", 0
    if cut:
        lead = f"- named, with no row kept here ({rows_cut(cut)}): "
    line = ""
    for at in functions:
        name = read.name_at(at)
        said = hex(at) + (f" {bounded_text(name, NAME_CHARS)}" if name else "")
        said += f" (called by {callers[at]}, calls {len(read.calls.get(at, ()))})"
        longer = f"{line}, {said}" if line else f"{lead}{said}"
        if len(longer) > room:
            break
        line, shown = longer, shown + 1
    return line, shown


def _own_said(shown: int, index: _Index) -> str:
    """How many of the program's own functions with a row are shown; nothing where none is."""
    said = _ALL_OWN_FIRST if shown == len(index.own) else _OWN_FIRST
    return said.format(own=shown, all=len(index.own)) if index.own else ""


def _tool_said(tool: str) -> str:
    return _BY_TOOL.format(tool=tool) if tool else ""


def _of_a_text(entry: LedgerEntry, text: str, room: int) -> str:
    """An index with no readable rows, cut at ``room``, a cut said; ``""`` where it fits."""
    data = entry.structured if isinstance(entry.structured, dict) else parse_structured(text)
    table = data.get("table") if isinstance(data, Mapping) else None
    said = table if isinstance(table, str) else text
    if len(text) <= room:
        return ""

    def closing(shown: int) -> str:
        paged = _PAGED.format(entry=entry.id)
        return _TEXT_SHOWN.format(shown=shown, all=len(said), paged=paged) + "."

    kept = said[: max(0, room - len(closing(len(said))) - 1)]
    return f"{kept}\n{closing(len(kept))}"


@dataclass
class _Shown:
    """The lines that fit a room, and how many functions of each part they show."""

    lines: list[str]
    own: int
    others: int
    quiet: int


def _laid_out(
    index: _Index,
    own: Sequence[tuple[Mapping[str, Any], ProgramFunction]],
    others: Sequence[tuple[Mapping[str, Any], ProgramFunction | None]],
    room: int,
    *,
    bare: Sequence[ProgramFunction] = (),
    quiet: Sequence[int] = (),
    above: frozenset[str] = frozenset(),
) -> tuple[_Shown, int]:
    """The head and the lines of the given functions in ``room``, and how many of them stand
    in ``above`` and are left out for it."""
    marks = any(
        has_a_gap(call)
        for _row, held in (*own, *others)
        if held is not None
        for call in index.read.lists_of.get(held.address, ())
    )

    def head(shown: bool) -> str:
        own_functions = len(index.read.own())
        said = index_head(index.data, index.entry_id, own_functions, shown=shown, marks=marks)
        return marked_cut(f"{index.lead}{said}", max(1, room // _HEAD_SHARE))

    left = room - max(len(head(True)), len(head(False))) - 1
    quiet_room = min(left, room // _QUIET_SHARE)
    quiet_line, quiet_shown = _quiet_line(quiet, index.read, quiet_room, index.cut)
    left -= len(quiet_line) + 1 if quiet_line else 0
    # The own functions with no row keep the room of their number at least.
    counted = len(_bare_line(bare, 0, index.cut)) + 1 if bare else 0
    room_left = max(0, left - counted)
    own_lines = _own_lines(own, index.entry_id, index.labels, room_left, index.read)
    fresh = [line for line in own_lines if line not in above]
    kept_own, _gone = _fitting(fresh, left - counted)
    left -= sum(len(line) + 1 for line in kept_own)
    named = _bare_line(bare, left - 1, index.cut) if bare and left > counted else ""
    left -= len(named) + 1 if named else 0
    rows = [_row_line(row, index.entry_id, index.labels, held, index.read) for row, held in others]
    # A row that alone takes more than the room is written within the bound of an own one.
    for at, (row, held) in enumerate(others):
        if held is not None and len(rows[at]) >= left:
            rows[at] = _own_line(row, index.entry_id, index.labels, held, index.read)
    fresh_rows = [line for line in rows if line not in above]
    kept, _gone = _fitting(fresh_rows, left)
    stand_above = len(own_lines) - len(fresh) + len(rows) - len(fresh_rows)
    marks = marks and any(VALUES in line for line in (*kept_own, *kept))
    lines = [head(bool(kept_own or named)), *kept_own, named, *kept, quiet_line]
    shown = _Shown([x for x in lines if x], len(kept_own), len(kept), quiet_shown)
    return shown, stand_above


def index_shown(
    entry: LedgerEntry,
    text: str,
    said: Sequence[str],
    *,
    labels: Mapping[str, str] | None = None,
    above: str = "",
    tool: str = "",
    room: int = INDEX_SHOWN_CHARS,
) -> str:
    """The index ``entry`` as a question shows it beside the claims that cite it (``said``).

    ``text`` is its answer as read. ``labels`` name the entries its rules come
    from (``triage_pack.rule_labels``). A line that stands in ``above``, the text
    in front of the question, is not repeated and is counted. ``tool`` is the
    reader's own tool that answers a function by its address, where it holds one.
    """
    index = _Index.of(entry, text, labels or {})
    if index is None:
        return _of_a_text(entry, text, room) or text
    paged = _PAGED.format(entry=entry.id)
    ends = {"paged": paged, "tool": _tool_said(tool), "them": "them" if tool else "it"}
    ends["cut"] = index.cut_said
    rows = len(index.own) + len(index.others)
    named = _named_in(said, index)
    if named:
        own = [(row, held) for row, held in index.own if held.address in named]
        others = [(r, held) for r, held in index.others if held and held.address in named]
        listed_at = {held.address for _row, held in (*own, *others)}
        quiet = [at for at in named if at not in listed_at]
        count = len(listed_at) + len(quiet)

        def closing(shown: int, stand_above: int) -> str:
            told = _ABOVE.format(n=stand_above) if stand_above else ""
            return _NAMED_SHOWN.format(shown=shown, named=count, above=told, rows=rows, **ends)

        inside = room - len(closing(count, count)) - 2
        lines = frozenset(above.split("\n")) if above else frozenset()
        found, stand = _laid_out(index, own, others, inside, quiet=quiet, above=lines)
        last = closing(found.own + found.others + found.quiet, stand)
        return "\n".join([*found.lines, f"{last}."])

    def none_named(shown: int, own_shown: int) -> str:
        told = _own_said(own_shown, index)
        return _NONE_NAMED.format(shown=shown, rows=rows, own=told, **ends)

    inside = room - len(none_named(rows, rows + 1)) - 2
    others_shown = [] if index.own or index.bare else index.others
    found, _stand = _laid_out(index, index.own, others_shown, inside, bare=index.bare)
    return "\n".join([*found.lines, f"{none_named(found.own + found.others, found.own)}."])


def index_read(
    entry: LedgerEntry,
    text: str,
    *,
    labels: Mapping[str, str] | None = None,
    tool: str = "",
    room: int = INDEX_READ_CHARS,
) -> str | None:
    """What a read of the index ``entry`` that names no page answers in ``room`` characters.

    ``None`` where its answer (``text``) fits: it is then given as it is stored.
    """
    if len(text) <= room:
        return None
    index = _Index.of(entry, text, labels or {})
    if index is None:
        return _of_a_text(entry, text, room) or None
    rows = len(index.own) + len(index.others)

    def closing(shown: int, own_shown: int) -> str:
        told = _own_said(own_shown, index)
        by_tool = f"; {tool} gives one function by its address" if tool else ""
        ends = {"entry": entry.id, "tool": by_tool, "cut": index.cut_said}
        return _READ_SHOWN.format(shown=shown, rows=rows, own=told, **ends)

    inside = room - len(closing(rows, rows + 1)) - 2
    found, _stand = _laid_out(index, index.own, index.others, inside, bare=index.bare)
    return "\n".join([*found.lines, f"{closing(found.own + found.others, found.own)}."])


def index_read_of(
    row: Any, text: Callable[[], str], ledger: Sequence[Any], *, tool: str, room: int
) -> str | None:
    """:func:`index_read` of the ledger ``row`` where it is an index, else ``None``."""
    entry = _is_index(row)
    if entry is None or len(answer := text()) <= room:
        return None
    from malspark.pipeline.triage_pack import rule_labels

    return index_read(entry, answer, labels=rule_labels(ledger), tool=tool, room=room)


def index_ids(ledger: Iterable[Any], cited: Iterable[str]) -> list[str]:
    """The ``cited`` ids, lower-cased, whose answer is a function index's with a room of its own."""
    held = {str(getattr(e, "id", "") or "").strip().lower(): e for e in ledger}
    holders = repeat_holders(held.values())
    return [
        entry_id
        for entry_id in dict.fromkeys(cited)
        if (holder := holders.get(entry_id, entry_id)) in held
        and _has_a_room_of_its_own(held[holder])
    ]


def _said_by(item: Any) -> str:
    """The text of a claim, a finding or a line, the entries it cites among it."""
    if isinstance(item, str):
        return item
    if hasattr(item, "claim"):
        return f"{item.claim} {getattr(item, 'evidence_ref', '') or ''}"
    ids = " ".join(str(i) for i in getattr(item, "evidence_ids", None) or ())
    return f"{getattr(item, 'title', '')} {getattr(item, 'detail', '') or ''} {ids}"


def indexes_shown(
    ledger: Sequence[Any],
    cited: Iterable[str],
    texts: Callable[[str], str],
    said: Iterable[Any],
    *,
    above: str = "",
    tool: str = "",
) -> dict[str, str]:
    """Each of the ``cited`` ids that is a function index with a room of its own, as it is shown.

    ``cited`` are lower-cased ids; a repeat is shown as the entry that holds its
    answer. ``texts`` gives the answer of an id, ``said`` are the claims, findings
    and lines of the request: those citing the index, by its id or a repeat's,
    say which functions are shown. An index that fits the bound is left out: it is
    shown as it is stored. Empty for a request that cites none.
    """
    held = {str(getattr(e, "id", "") or "").strip().lower(): e for e in ledger}
    holders = repeat_holders(ledger)
    out: dict[str, str] = {}
    labels: dict[str, str] | None = None
    written: list[tuple[frozenset[str], str]] | None = None
    for entry_id in index_ids(ledger, cited):
        holder = holders.get(entry_id, entry_id)
        entry = _is_index(held[holder])
        text = texts(entry_id) if entry is not None else ""
        if entry is None or len(text) <= INDEX_SHOWN_CHARS:
            continue
        if labels is None or written is None:
            from malspark.pipeline.triage_pack import rule_labels

            labels = rule_labels(ledger)
            written = [
                (frozenset(i.lower() for i in ENTRY_ID_RE.findall(one)), one)
                for one in map(_said_by, said)
            ]
        citing = [one for ids, one in written if any(holders.get(i, i) == holder for i in ids)]
        out[entry_id] = index_shown(entry, text, citing, labels=labels, above=above, tool=tool)
    return out
