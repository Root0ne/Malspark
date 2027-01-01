"""The function index's lines in the pack: the program's own functions first, with their texts.

The index has a room of its own beside the pack's other lines. The functions
the file's own function table places in the program's own code
(``analysis.program_map``) may take, with the index's head, as much as the
pack's whole room, and every other row what the other lines leave. A file that
states no such functions has its head and its rows in what the other lines leave
and a quarter of the pack's room beyond it. Only what there is to say is
written. A row is one line; a line that does not fit is counted at the end and
the next is tried, so the lines shown stay in rank order.

A text the code hands to a call stands in that call, in its order
(``analysis.handed_calls``), behind where the values set at run time in the calls shown come
from; a text none of the row's calls takes stands apart.
A text of the sample is quoted with the pack's escaping and bounded, and every
bound says what it left out. Linear in the rows and their cells.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence, Set
from dataclasses import dataclass
from typing import Any

from malspark.analysis.handed_calls import (
    MADE_SAID,
    VALUES,
    CallWords,
    Numbers,
    by_callee,
    callee_said,
    has_a_gap,
    own_characters,
    texts_handed,
    whole_numbers,
)
from malspark.analysis.program_map import (
    TEXTS_APART,
    CodeHead,
    HandedList,
    ProgramFunction,
    ProgramMap,
    TextTable,
    answer_map,
    row_texts,
)
from malspark.tools import artefact_index
from malspark.tools.artefact_index import sample_text
from malspark.tools.index_answer import kept_in_part, left_out_of
from malspark.utils.answer_fields import cells, listed, mapped

__all__ = [
    "INDEX_ROWS_LEFT_OUT",
    "OWN_LINE_CHARS",
    "OWN_SAID",
    "SERVES_IT_WHOLE",
    "index_head",
    "index_lines",
]

# What one text, one text of a table and one name may take, in written characters.
OWN_TEXT_CHARS = 160
TABLE_TEXT_CHARS = 60
ROW_TEXT_CHARS = 80
NAME_CHARS = 120
# How many texts a row of a function not known to be the program's own shows.
ROW_TEXTS = 5
# Of how many values of its calls such a row says where they come from.
ROW_VALUES = 20
# What one line of a function of the program's own takes: each is written whole, its texts
# too, where all of them together take no more than this each and fit the pack's room; else
# no line takes more, and one that left something out says so.
OWN_LINE_CHARS = 1500
# How many of the functions that call it that line names.
OWN_CALLERS = 3
# How many of its export names that line shows.
OWN_EXPORTS = 3
# What the index takes of a pack at most, however large the window is: every request of a run
# carries the pack, so what stands here is reading matter, and any other row is one call away.
# The head and the program's own functions have the first; the other functions the second where
# the file does not say which are the program's own, for each may be, and the third where it does.
OWN_ROOM_CHARS = 40_000
OTHERS_ROOM_CHARS = 20_000
BESIDE_OWN_CHARS = 5_000
# The part of the pack's room the rows may take beyond what is left, where the file does not
# say which functions are the program's own.
_OTHERS_SHARE = 4

# The index's last line when the room cut its rows.
INDEX_ROWS_LEFT_OUT = (
    "{n} more {noun} not shown here (pack room){own}; every row is in [{entry}]'s full output, "
    "and " + artefact_index.SERVED_BY
)
# The same where the entry itself does not keep every row (``tools.index_answer``).
ROWS_NOT_KEPT = (
    "{n} {noun} not kept in [{entry}] (evidence byte budget); " + artefact_index.SERVED_BY
)
# Said in the head, for what the lines below it are good for; how many functions the program's
# own code has, and what named them, the index's own head says (``artefact_index.head_text``)
# where the answer states what named them; else the number stands here.
OWN_SAID = "; the {noun} of the program's own code {stand} first"
# The same where the room holds none of them.
OWN_NOT_SHOWN_SAID = "; the {noun} of the program's own code {stand} not shown here"
TEXTS_SAID = "; the texts shown are read from the file, not from a run"
SOURCE_SAID = "; what a line cites no entry for is [{entry}]'s own"
# Said after a thread start or an address taken, for ``artefact_index.NOT_A_CALL``.
_NO_CALL = "(no call)"
# A text may be handed to several calls: how many times the room their texts may take before
# the line is written out to be measured.
_HANDED_AGAIN = 4
# Said at the end of a line that left something out.
SERVES_IT_WHOLE = "the analysis server's function_index tool gives this function whole"
# The line naming the program's own functions that hold nothing the index lists.
OWN_BARE = "- own functions with no artefact of their own ({n}): "
# The same where the entry does not keep every row: which of them hold one is then not known.
OWN_WITHOUT_A_ROW = "- own functions with no row kept here ({n}; {cut}): "
ROWS_CUT = "{cut:,} {noun} left out of the entry for its byte budget"
# The line naming the functions that call others, hold nothing the index lists and are called
# by none it knows: a call through a register, a table or a pointer leads to them, or none.
HEADS = "- {own}functions with no artefact that no call the index knows reaches ({n}): "
# How many of them it names, the ones most code is reached through first.
HEADS_SHOWN = 5
# The part of the pack's room that line may take before the rows have theirs.
_HEADS_SHARE = 8


def bounded_text(value: Any, room: int, numbers: Numbers = ()) -> str:
    """A text of the sample, quoted, its written form at most ``room`` characters, a cut said.
    The ``numbers`` of values in it are none of its characters, and none is cut in two."""
    text = str(value or "")
    kept = text[: whole_numbers(room, numbers)]
    said = sample_text(kept)
    while (over := len(said) - 2 - room) > 0 and kept:
        # A character is written in ten at the most, so this never passes the room by far.
        kept = kept[: whole_numbers(len(kept) - max(1, over // 10), numbers)]
        said = sample_text(kept)
    size = own_characters(len(text), numbers)
    return said if len(kept) == len(text) else f"{said} (cut: {size} characters)"


@dataclass(frozen=True)
class _SaidOfValues:
    """How much a line says of the values in its calls: what their makers call and hold,
    whether only those that stand in a call are said, not what those were given, and whether
    anything is."""

    makers_texts: bool = True
    in_calls_alone: bool = False
    origins: bool = True


_ALL_OF_VALUES = _SaidOfValues()


@dataclass
class _Group:
    """One list on a line: what it is, its items as written, and what closes it."""

    lead: str
    items: list[str]
    tail: str = ""
    noun: str = "items"
    shown: int = 0
    # The calls its items write, where they are calls.
    calls: Sequence[HandedList] = ()

    def grow(self, room: int) -> int:
        """Show as many more items as fit ``room``; what is left of it."""
        while self.shown < len(self.items):
            cost = len(self.items[self.shown]) + 2
            if cost > room:
                break
            room -= cost
            self.shown += 1
        return room

    def text(self) -> str:
        more = len(self.items) - self.shown
        said = ", ".join(self.items[: self.shown])
        if more:
            said += f" and {more} more" if said else f"{more} {self.noun} not shown here"
        return f"{self.lead}{said}{self.tail}"


# What the lines of the own functions say of those values, tried in turn until all of them fit.
_TRIES = (
    _ALL_OF_VALUES,
    _SaidOfValues(makers_texts=False),
    _SaidOfValues(makers_texts=False, in_calls_alone=True),
    _SaidOfValues(origins=False),
)


def _cited(stated: Iterable[Any], entry_id: str) -> str:
    """The entries that state the cells ``stated``; none where the index itself does, as its
    head says."""
    ids = artefact_index._ids(stated, entry_id)
    return f" ({', '.join(ids)})" if ids != [entry_id] else ""


def _name_groups(row: Mapping[str, Any], entry_id: str) -> list[_Group]:
    """The calls and names of a row, each list as :func:`artefact_index.row_parts` writes it."""
    out = []
    for key, verb in (
        ("imports", "calls"),
        ("slot_calls", artefact_index.SLOT_CALLS_SAID),
        ("resolved", "resolves"),
    ):
        if named := cells(row, key):
            items = [sample_text(cell.get("name")) for cell in named]
            out.append(_Group(f"{verb} ", items, _cited(named, entry_id), "names"))
    return out


def _rule_groups(row: Mapping[str, Any], entry_id: str, labels: Mapping[str, str]) -> list[_Group]:
    grouped: dict[str, list[Mapping[str, Any]]] = {}
    for cell in artefact_index.rule_cells(row):
        cited = [str(source) for source in listed(cell, "sources")]
        label = next((labels[s] for s in cited if s in labels), artefact_index.RULES_UNLABELLED)
        grouped.setdefault(label, []).append(cell)
    return [
        _Group(
            f"{label}: ",
            [artefact_index.plain_name(cell.get("rule") or "") for cell in matched],
            _cited(matched, entry_id),
            "rules",
        )
        for label, matched in grouped.items()
    ]


def _call_text(text: str, numbers: Numbers, chars: int | None) -> str:
    """A text of a call, quoted, no longer than ``chars`` where given."""
    said = sample_text(text) if chars is None else bounded_text(text, chars, numbers)
    return said.replace("`", "\\x60")


def _call_groups(
    calls: Sequence[HandedList], words: CallWords, read: ProgramMap, chars: int | None = None
) -> list[_Group]:
    """The calls of a function that are handed texts, those one callee gets together; no text
    of them longer than ``chars``."""

    def said(name: str) -> str:
        return bounded_text(name, NAME_CHARS)

    out = []
    for of_one in by_callee(calls):
        first = of_one[0]
        name = first.name
        if not name and not first.through and first.callee is not None:
            name = read.name_at(first.callee)
        noun = "call" if len(of_one) == 1 else "calls"
        lead = f"{len(of_one)} {noun} {callee_said(first, name, said)} handed texts: "
        items = [words.said(one, lambda text, of: _call_text(text, of, chars)) for one in of_one]
        out.append(_Group(lead, items, noun="calls", calls=of_one))
    return out


def _value_groups(
    groups: Iterable[_Group],
    words: CallWords,
    chars: int | None = None,
    said_of: _SaidOfValues = _ALL_OF_VALUES,
) -> list[_Group]:
    """Where the values set at run time in the calls ``groups`` show come from, said once."""
    shown = [one for group in groups for one in group.calls[: group.shown]]
    if not said_of.origins:
        said = "where they come from is not said here" if words.standing(shown) else ""
        return [_Group(f"{VALUES}: ", [said], shown=1)] if said else []
    numbers = words.numbers(shown, most=None if chars is None else ROW_VALUES)
    if said_of.in_calls_alone:
        numbers = words.standing(shown)
    said = words.values(
        numbers, lambda text, of: _call_text(text, of, chars), texts=said_of.makers_texts
    )
    if said_of.in_calls_alone:
        if left := sorted({*words.numbers(shown)} - {*numbers}):
            listed = ", ".join(f"{{{number}}}" for number in left)
            said += f"; {listed}: where {'it comes' if len(left) == 1 else 'they come'} from"
            said += " is not said here"
    elif more := len(words.numbers(shown)) - len(numbers):
        said += f" and {more} more not said here"
    return [_Group(f"{VALUES}: ", [said], shown=1)] if said else []


def _text_groups(
    row: Mapping[str, Any], entry_id: str, chars: int, calls: Sequence[HandedList] = ()
) -> list[_Group]:
    """The texts a row refers to, less the plain ones its ``calls`` are handed."""
    handed = set(texts_handed(calls))
    out = []
    for key, one, many in (
        ("decoded_strings", "decoded string", "decoded strings"),
        ("plain_strings", "plain string", "plain strings"),
    ):
        texts, apart = cells(row, key), ""
        if handed and key == "plain_strings":
            texts = [cell for cell in texts if str(cell.get("text")) not in handed]
            apart = " in none of these calls"
        if texts:
            noun = one if len(texts) == 1 else many
            lead = f"{len(texts)} {noun}{apart}{_cited(texts, entry_id)}: "
            items = [bounded_text(cell.get("text"), chars) for cell in texts]
            out.append(_Group(lead, items, noun="texts"))
    return out


def _table_groups(
    tables: Sequence[TextTable], chars: int = TABLE_TEXT_CHARS, *, own: bool = True
) -> list[_Group]:
    """The tables of texts a function refers to; for one of the program's ``own``, first the
    texts of another form than the rest (:attr:`TextTable.apart`)."""
    out = []
    for table in tables:
        apart = table.apart if own else ()
        texts = [*apart, *(text for text in table.texts if text not in apart)]
        items = [bounded_text(text, chars) for text in texts]
        unread = table.entries - len(items)
        tail = f" ({unread} of them not read)" if unread > 0 and items else ""
        lead = f"table of {table.counted()}{',' * bool(table.ended)} at {hex(table.address)}: "
        if apart:
            lead = f"{lead[:-2]}, first the {TEXTS_APART.format(n=len(apart))}: "
        out.append(_Group(lead, items or ["none of them read"], tail, "texts"))
    return out


def _where(row: Mapping[str, Any], function: ProgramFunction | None) -> str:
    own = function is not None and function.own
    said = []
    if function is not None and function.name:
        said.append(bounded_text(function.name, NAME_CHARS))
    if function is not None and own:
        said.append("own code" + (f", {function.size:,} bytes" if function.size else ""))
    exports = listed(row, "names")
    shown = exports[:OWN_EXPORTS] if own else exports
    for name in shown:
        said.append(f"export {bounded_text(name, NAME_CHARS) if own else sample_text(name)}")
    if len(exports) > len(shown):
        said.append(f"{len(exports) - len(shown)} more exports")
    if row.get("entry_point"):
        said.append("entry point")
    stated = str(row.get("function") or "")
    where = stated if artefact_index._ADDRESS.fullmatch(stated) else sample_text(stated)
    return f"- {where} ({', '.join(said)}): " if said else f"- {where}: "


def _joined(head: str, groups: Sequence[_Group], closing: Sequence[str]) -> str:
    return head + "; ".join([*(group.text() for group in groups), *closing])


def _own_lines(
    rows: Sequence[tuple[Mapping[str, Any], ProgramFunction]],
    entry_id: str,
    labels: Mapping[str, str],
    room: int | None,
    read: ProgramMap,
) -> list[str]:
    """The lines of the functions of the program's own: whole, else with less or nothing said of
    where the values in their calls come from, else without the calls that are handed texts and
    the callers' names, or each within its bound."""
    most = OWN_LINE_CHARS * len(rows)
    if room is not None:
        most = min(most, room)
    for said_of in (*_TRIES, None):
        left, whole = most, []
        for row, function in rows:
            line = _whole_line(row, entry_id, labels, function, left, read, said_of)
            if line is None:
                break
            whole.append(line)
            left -= len(line) + 1
        else:
            return whole
    return [_own_line(row, entry_id, labels, function, read) for row, function in rows]


def _whole_line(
    row: Mapping[str, Any],
    entry_id: str,
    labels: Mapping[str, str],
    function: ProgramFunction,
    room: int,
    read: ProgramMap,
    said_of: _SaidOfValues | None,
) -> str | None:
    """The line with all the row states written out, or ``None`` where it does not fit ``room``.

    ``said_of`` is how much it says of the values in its calls; without it the texts stand apart
    and the calls that take them are counted."""
    # Nothing is written before its bare characters are known to fit: a file can hold a text
    # of any length, and a character is written in ten at the most.
    bare = sum(len(text) for _key, text, _cell in row_texts(row))
    if bare + sum(len(table.texts) for table in function.tables) > room:
        return None
    calls = read.lists_of.get(function.address, ()) if said_of else ()
    if bare + sum(map(len, texts_handed(calls))) > room * _HANDED_AGAIN:
        return None
    words = CallWords(calls, read)
    groups = [
        *_call_groups(calls, words, read),
        *_text_groups(row, entry_id, room, calls),
        *_table_groups(function.tables, room),
        *_name_groups(row, entry_id),
        *_rule_groups(row, entry_id, labels),
    ]
    for group in groups:
        group.shown = len(group.items)
    closing = _closing(row, read) if said_of else _closing_without_calls(row, function, read)
    values = _value_groups(groups, words, said_of=said_of) if said_of else []
    line = _joined(_where(row, function), [*values, *groups], closing)
    return line if len(line) < room else None


def _own_line(
    row: Mapping[str, Any],
    entry_id: str,
    labels: Mapping[str, str],
    function: ProgramFunction,
    read: ProgramMap,
) -> str:
    """The line of a function of the program's own, within :data:`OWN_LINE_CHARS`: its texts
    alone, since the calls that take them would leave room for fewer."""
    names = [*_name_groups(row, entry_id), *_rule_groups(row, entry_id, labels)]
    texts = [
        *_text_groups(row, entry_id, OWN_TEXT_CHARS),
        *_table_groups(function.tables),
    ]
    groups = [*texts, *names]
    head, closing = _where(row, function), _closing(row, read)
    for group in groups:
        group.shown = len(group.items)
    whole = _joined(head, groups, _closing_without_calls(row, function, read, named=True))
    if len(whole) <= OWN_LINE_CHARS:
        return whole
    for group in groups:
        group.shown = 0
    if len(_joined(head, groups, [*closing, SERVES_IT_WHOLE])) > OWN_LINE_CHARS:
        closing = _closing(row, read, counted=True)
    closing.append(SERVES_IT_WHOLE)
    room = max(0, OWN_LINE_CHARS - len(_joined(head, groups, closing)))
    # Three quarters are the texts', which say what the function works with; each list has
    # an even share, so a long one leaves the next its own, and then what is left.
    for share, held in ((room * 3 // 4, texts), (room // 4, names)):
        for group in held:
            part = share // len(held)
            room -= part - group.grow(part)
    for group in groups:
        room = group.grow(room)
    return _joined(head, groups, closing)


def _row_line(
    row: Mapping[str, Any],
    entry_id: str,
    labels: Mapping[str, str],
    function: ProgramFunction | None,
    read: ProgramMap,
) -> str:
    """The line of a row nothing says is the program's own: all it holds, its first texts."""
    calls = read.lists_of.get(function.address, ()) if function is not None else ()
    words = CallWords(calls, read)
    texts = _call_groups(calls, words, read, ROW_TEXT_CHARS)
    texts += _text_groups(row, entry_id, ROW_TEXT_CHARS, calls)
    if function is not None:
        texts += _table_groups(function.tables, own=False)
    groups = [*_name_groups(row, entry_id), *texts, *_rule_groups(row, entry_id, labels)]
    for group in groups:
        group.shown = len(group.items)
    left = ROW_TEXTS
    for group in texts:
        group.shown = min(left, len(group.items))
        left -= group.shown
    values = _value_groups(texts, words, ROW_TEXT_CHARS)
    return _joined(_where(row, function), [*values, *groups], _closing(row))


def _callers_said(callers: Sequence[Any], read: ProgramMap | None) -> str:
    """How many functions call one, the first of them by address and name where ``read`` is
    given."""
    named = []
    for address in callers[:OWN_CALLERS] if read is not None else ():
        at = artefact_index._hex(address)
        name = read.name_at(at) if read is not None and at is not None else ""
        if at is not None:
            named.append(hex(at) + (f" {bounded_text(name, NAME_CHARS)}" if name else ""))
    more = len(callers) - len(named)
    if not named:
        return f"called by {more}"
    return f"called by {', '.join(named)}" + (f" and {more} more" if more else "") + ";"


def _closing(
    row: Mapping[str, Any], read: ProgramMap | None = None, *, counted: bool = False
) -> list[str]:
    """What closes a row's line: its neighbours and how many artefacts its callees hold, then
    its thread starts and addresses taken; ``counted``: all by number alone. The functions that
    call it are named where ``read`` is given."""
    callees = len(listed(row, "callees"))
    callers = _callers_said(listed(row, "callers"), None if counted else read)
    said = f"{callers}{'' if callers.endswith(';') else ','} calls {callees}"
    indirect = mapped(row, "indirect")
    if reached := artefact_index._number(indirect, "artefacts"):
        through = artefact_index._number(indirect, "through")
        noun = "artefact" if reached == 1 else "artefacts"
        said += f" ({through} of them {'holds' if through == 1 else 'hold'} {reached} {noun}"
        said += f", {artefact_index.PER_CALLEE})" if through > 1 else ")"
    if not counted:
        relations = artefact_index.relation_parts(row)
        return [
            said,
            *(part.removesuffix(artefact_index.NOT_A_CALL) + _NO_CALL for part in relations),
        ]
    count = sum(len(listed(row, key)) for key in artefact_index._RELATION_KEYS)
    if not count:
        return [said]
    return [said, f"{count:,} thread starts and addresses taken, not shown here"]


def _closing_without_calls(
    row: Mapping[str, Any], function: ProgramFunction, read: ProgramMap, *, named: bool = False
) -> list[str]:
    """:func:`_closing` of a line that leaves out the calls that are handed texts, which says
    how many; the callers are named where ``named``."""
    closing = _closing(row, read if named else None)
    if calls := len(read.lists_of.get(function.address, ())):
        noun = "call" if calls == 1 else "calls"
        closing.append(f"{calls:,} {noun} handed texts, not shown here")
    return closing


def rows_cut(cut: int) -> str:
    """How many rows the entry itself was kept without."""
    return ROWS_CUT.format(cut=cut, noun="row" if cut == 1 else "rows")


def _bare_line(functions: Sequence[ProgramFunction], room: int | None, cut: int = 0) -> str:
    """The own functions with no artefact on one line within ``room``, or counted on it alone.

    ``cut`` rows the entry was kept without: they may be theirs, so none is called bare."""
    lead = OWN_WITHOUT_A_ROW if cut else OWN_BARE
    group = _Group(
        lead.format(n=f"{len(functions):,}", cut=rows_cut(cut)),
        [
            hex(one.address)
            + (f" {bounded_text(one.name, NAME_CHARS)}" if one.name else "")
            + (f" ({one.size:,} bytes)" if one.size else "")
            for one in functions
        ],
    )
    group.shown = len(group.items)
    whole = group.text()
    if room is None or len(whole) <= room:
        return whole
    group.shown = 0
    closing = f"; {artefact_index.SERVED_BY}"
    group.grow(room - len(group.text()) - len(closing))
    return f"{group.text() if group.shown else f'{group.lead}not shown here'}{closing}"


def _heads(read: ProgramMap, listed: Set[int], starts: Set[int], *, own: bool) -> list[CodeHead]:
    """The heads (``program_map.heads``) no row lists, less the ``starts`` the run states; where
    the file states the program's ``own`` functions, those among them alone."""
    owned = frozenset(read.own()) if own else None
    return [
        head
        for head in read.heads
        if head.address not in listed
        and starts.isdisjoint((head.address, head.address - read.image_base))
        and (owned is None or head.address in owned)
    ]


def _heads_line(heads: Sequence[CodeHead], read: ProgramMap, room: int | None, *, own: bool) -> str:
    """The line on ``heads``: the first few that fit ``room``, each with what it leads to, and
    how many more; the number alone where none fits."""

    def said(head: CodeHead) -> str:
        parts = [f"calls {head.calls}"]
        if head.alone:
            parts.append(f"{head.alone} reached only through it")
        if head.taken_in:
            more = len(head.taken_in) - 1
            parts.append(
                f"its address is taken in {hex(head.taken_in[0])}"
                + (f" and {more} more" if more else "")
            )
        function = read.functions.get(head.address)
        name = f" {bounded_text(function.name, NAME_CHARS)}" if function and function.name else ""
        return f"{hex(head.address)}{name} ({', '.join(parts)})"

    lead = HEADS.format(own="own " if own else "", n=f"{len(heads):,}")
    named: list[str] = []
    line = f"{lead}not shown here"
    for head in heads[:HEADS_SHOWN]:
        named.append(said(head))
        more = len(heads) - len(named)
        longer = f"{lead}{', '.join(named)}" + (f" and {more:,} more" if more else "")
        if room is not None and len(longer) > room:
            break
        line = longer
    return line


def index_head(
    data: Mapping[str, Any], entry_id: str, own: int, *, shown: bool = True, marks: bool = False
) -> str:
    """The head of the index's lines: what it holds, and what the lines are good for.

    ``own`` functions are the program's own; ``shown``: lines of theirs follow; ``marks``: a
    call in them may be handed what the file does not fix."""
    rows = len(artefact_index.rows_of(data)) + left_out_of(data).get("rows", 0)
    said = artefact_index.head_text(data, rows)
    note = TEXTS_SAID + SOURCE_SAID.format(entry=entry_id) if rows else ""
    if marks and shown:
        note += f"; {MADE_SAID[0].lower()}{MADE_SAID[1:]}"
    if own:
        noun, stand = ("function", "stands") if own == 1 else ("functions", "stand")
        if own > 1 and not data.get(artefact_index.NAMED_BY):
            noun = f"{own:,} {noun}"
        said_of = OWN_SAID if shown else OWN_NOT_SHOWN_SAID
        stand = stand if shown else "is" if own == 1 else "are"
        note = said_of.format(noun=noun, stand=stand) + note
    before, mark, after = said.partition("; address = image base ")
    return f"{before}{note}{mark}{after}"


def _rows_left_out(n: int, own: int, entry_id: str, *, kept: bool) -> str:
    """How many rows the pack's room left out, and where they are."""
    said = INDEX_ROWS_LEFT_OUT if kept else INDEX_ROWS_LEFT_OUT.replace("every row is", "each is")
    return said.format(
        n=n,
        noun="row" if n == 1 else "rows",
        own=f", {own} of them of the program's own code" if own else "",
        entry=entry_id,
    )


def _fitting(lines: Sequence[str], room: int) -> tuple[list[str], int]:
    """The lines that fit ``room``, in order, and how many do not."""
    kept = []
    for line in lines:
        if len(line) + 1 <= room:
            room -= len(line) + 1
            kept.append(line)
    return kept, len(lines) - len(kept)


def index_lines(
    entry: Any,
    lead: str,
    labels: Mapping[str, str],
    left: int,
    max_chars: int,
    starts: Set[int] = frozenset(),
) -> list[str] | None:
    """The lines of a readable index in the pack, or ``None`` where not even its head fits.

    ``left`` is what the pack's other lines leave of ``max_chars``, the pack's
    room; ``max_chars`` at or below zero is no bound, and in any other room the
    lines take no more than the bounds above. ``lead`` is the entry's
    id and label, before the words of the head. ``starts`` are where the run's
    answers say the code starts: that no call reaches one says nothing.
    """
    data = entry.structured
    entry_id = str(entry.id)
    read = answer_map(entry_id, data)
    own = [read.functions[at] for at in read.own()]
    held_own: list[tuple[Mapping[str, Any], ProgramFunction]] = []
    other_rows: list[str] = []
    listed: set[int] = set()
    every: set[int] = set()
    for row in artefact_index.rows_of(data):
        at = artefact_index._hex(row.get("function"))
        held = read.function_at(at) if at is not None else None
        if at is not None:
            every.add(held.address if held is not None else at)
        if held is not None and held.own:
            listed.add(held.address)
            held_own.append((row, held))
        else:
            other_rows.append(_row_line(row, entry_id, labels, held, read))
    bare = [one for one in own if one.address not in listed]
    gone = left_out_of(data).get("rows", 0)
    # Whether a line may hold a value the file does not fix.
    marks = any(has_a_gap(one) for one in read.lists)
    plain = f"{lead}{index_head(data, entry_id, len(own))}"
    first = f"{lead}{index_head(data, entry_id, len(own), marks=marks)}"
    last = [_not_kept(gone, entry_id)] if gone else []
    # An index kept in part lacks calls, so it does not say which functions none reaches.
    heads = [] if kept_in_part(data) else _heads(read, every, starts, own=bool(own))
    if max_chars <= 0:
        led = [_heads_line(heads, read, None, own=bool(own))] if heads else []
        quiet = [_bare_line(bare, None, gone)] if bare else []
        own_rows = _own_lines(held_own, entry_id, labels, None, read)
        return _marks_told([first, *own_rows, *quiet, *led, *other_rows, *last], first, plain)
    # What the lines have of this pack's room, and the line on ``heads`` in its share of it.
    most = OWN_ROOM_CHARS if own else OTHERS_ROOM_CHARS
    room_of_all = max_chars if own else left + max_chars // _OTHERS_SHARE
    free = min(room_of_all, most) - _chars([first, *last])
    max_chars = min(max_chars, most)
    share = min(free - 1, max_chars // _HEADS_SHARE)
    led = [_heads_line(heads, read, share, own=bool(own))] if heads else []
    if own:
        # What stands beside those lines at its longest: they are written whole only where the
        # own functions with no artefact keep their names too.
        of_bare = (_bare_line(bare, None, gone), _bare_line(bare, 0, gone))
        named = max(of_bare, key=len) if bare else ""
        of_all = len(held_own) + len(other_rows), len(held_own)
        beside = [
            *led,
            *([named] if bare else []),
            _rows_left_out(*of_all, entry_id, kept=not gone),
        ]
        own_rows = _own_lines(held_own, entry_id, labels, free - _chars(beside), read)
        lines = _with_own_room(
            _Rows(entry_id, first, own_rows, bare, led, other_rows, last, gone),
            f"{lead}{index_head(data, entry_id, len(own), shown=False)}",
            min(left, BESIDE_OWN_CHARS),
            max_chars,
        )
        return _marks_told(lines, first, plain)
    room = free - _chars(led)
    if room < 0:
        return None
    kept, others_gone = _fitting(other_rows, room)
    if others_gone:
        # Room for the line that counts them, at its longest.
        longest = _rows_left_out(len(other_rows), 0, entry_id, kept=not gone)
        kept, others_gone = _fitting(other_rows, room - len(longest) - 1)
        last = [_rows_left_out(others_gone, 0, entry_id, kept=not gone), *last]
    return _marks_told([first, *led, *kept, *last], first, plain)


def _marks_told(lines: list[str] | None, head: str, plain: str) -> list[str] | None:
    """The lines; where none holds such a value, with the ``plain`` head, which explains none."""
    if not lines or lines[0] != head or any(VALUES in line for line in lines[1:]):
        return lines
    return [plain, *lines[1:]]


@dataclass
class _Rows:
    """The written lines of an index that states the program's own functions."""

    entry_id: str
    head: str
    own: list[str]
    bare: list[ProgramFunction]
    led: list[str]
    others: list[str]
    last: list[str]
    # How many rows the entry does not keep.
    cut: int


def _chars(lines: Iterable[str]) -> int:
    return sum(len(line) + 1 for line in lines)


def _with_own_room(rows: _Rows, bare_head: str, left: int, max_chars: int) -> list[str] | None:
    """The lines where the file states the program's own functions: the head, those functions
    and the lines that count what is left out in ``max_chars``, the other rows in ``left``.

    ``bare_head`` is the head where the room holds no line of an own function."""

    def counted(own: int, others: int) -> str:
        return _rows_left_out(own + others, own, rows.entry_id, kept=not rows.cut)

    counted_bare = [_bare_line(rows.bare, 0, rows.cut)] if rows.bare else []
    always = [rows.head, *rows.led, *rows.last, *counted_bare]
    room = max_chars - _chars(always)
    others, others_gone = _fitting(rows.others, left)
    own, own_gone = _fitting(rows.own, room)
    if own_gone or others_gone:
        # Room for the line that counts them, at its longest.
        room -= len(counted(len(rows.own), len(rows.others))) + 1
        own, own_gone = _fitting(rows.own, room)
    if room < 0:
        # Not all that is always said fits: the head, which counts the own functions, and
        # how many rows are not shown, or nothing.
        gone = len(rows.own), len(rows.others)
        lines = [bare_head, *rows.led, *([counted(*gone)] if any(gone) else []), *rows.last]
        return lines if _chars(lines) <= max_chars else None
    last = [counted(own_gone, others_gone), *rows.last] if own_gone or others_gone else rows.last
    named = []
    if rows.bare:
        room += len(counted_bare[0]) - _chars(own)
        named = [_bare_line(rows.bare, room, rows.cut)]
    head = rows.head if own or named else bare_head
    return [head, *own, *named, *rows.led, *others, *last]


def _not_kept(n: int, entry_id: str) -> str:
    return ROWS_NOT_KEPT.format(n=n, noun="row" if n == 1 else "rows", entry=entry_id)
