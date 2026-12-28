"""The function index's lines in the pack: the program's own functions first, with their texts.

The index has a room of its own beside the pack's other lines. The functions
the file's own function table places in the program's own code
(``analysis.program_map``) may take as much as the pack's whole room, every
other row what the other lines leave and a quarter of the pack's room beyond
it. Only what there is to say is written. A row is one line; a line that does
not fit is counted at the end and the next is tried, so the lines shown stay in
rank order.

A text of the sample is quoted with the pack's escaping and bounded, and every
bound says what it left out. Linear in the rows and their cells.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from malspark.analysis.program_map import ProgramFunction, TextTable, answer_map
from malspark.tools import artefact_index
from malspark.tools.artefact_index import sample_text
from malspark.tools.index_answer import left_out_of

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
# The most one line of a function of the program's own takes.
OWN_LINE_CHARS = 1500
# How many of its export names that line shows.
OWN_EXPORTS = 3
# The part of the pack's room the rows of no stated owner may take beyond what is left.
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
# Said in the head, for what the lines below it are good for.
OWN_SAID = (
    "; the {n} {noun} of the program's own code, by the file's own function table, {stand} first"
)
TEXTS_SAID = "; the texts shown are read from the file, not from a run"
# Said at the end of a line that left something out.
SERVES_IT_WHOLE = "the analysis server's function_index tool gives this function whole"
# The line naming the program's own functions that hold nothing the index lists.
OWN_BARE = "- own functions with no artefact of their own ({n}): "


def bounded_text(value: Any, room: int) -> str:
    """A text of the sample, quoted, its written form at most ``room`` characters, a cut said."""
    text = str(value or "")
    kept = text[:room]
    said = sample_text(kept)
    while (over := len(said) - 2 - room) > 0 and kept:
        # A character is written in ten at the most, so this never passes the room by far.
        kept = kept[: len(kept) - max(1, over // 10)]
        said = sample_text(kept)
    return said if len(kept) == len(text) else f"{said} (cut: {len(text)} characters)"


@dataclass
class _Group:
    """One list on a line: what it is, its items as written, and what closes it."""

    lead: str
    items: list[str]
    tail: str = ""
    noun: str = "items"
    shown: int = 0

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


def _cells(row: Mapping[str, Any], key: str) -> list[Mapping[str, Any]]:
    return [cell for cell in row.get(key) or [] if isinstance(cell, Mapping)]


def _cited(cells: Iterable[Any], entry_id: str) -> str:
    return f" ({', '.join(artefact_index._ids(cells, entry_id))})"


def _name_groups(row: Mapping[str, Any], entry_id: str) -> list[_Group]:
    """The calls and names of a row, each list as :func:`artefact_index.row_parts` writes it."""
    out = []
    for key, verb in (
        ("imports", "calls"),
        ("slot_calls", artefact_index.SLOT_CALLS_SAID),
        ("resolved", "resolves"),
    ):
        if cells := _cells(row, key):
            items = [sample_text(cell.get("name")) for cell in cells]
            out.append(_Group(f"{verb} ", items, _cited(cells, entry_id), "names"))
    return out


def _rule_groups(row: Mapping[str, Any], entry_id: str, labels: Mapping[str, str]) -> list[_Group]:
    grouped: dict[str, list[Mapping[str, Any]]] = {}
    for cell in artefact_index.rule_cells(row):
        cited = [str(source) for source in cell.get("sources") or []]
        label = next((labels[s] for s in cited if s in labels), artefact_index.RULES_UNLABELLED)
        grouped.setdefault(label, []).append(cell)
    return [
        _Group(
            f"{label}: ",
            [str(cell.get("rule") or "") for cell in cells],
            _cited(cells, entry_id),
            "rules",
        )
        for label, cells in grouped.items()
    ]


def _text_groups(row: Mapping[str, Any], entry_id: str, chars: int) -> list[_Group]:
    out = []
    for key, one, many in (
        ("decoded_strings", "decoded string", "decoded strings"),
        ("plain_strings", "plain string", "plain strings"),
    ):
        if cells := _cells(row, key):
            noun = one if len(cells) == 1 else many
            lead = f"refers to {len(cells)} {noun}{_cited(cells, entry_id)}: "
            items = [bounded_text(cell.get("text"), chars) for cell in cells]
            out.append(_Group(lead, items, noun="texts"))
    return out


def _table_groups(tables: Sequence[TextTable]) -> list[_Group]:
    out = []
    for table in tables:
        noun = "text" if table.entries == 1 else "texts"
        items = [bounded_text(text, TABLE_TEXT_CHARS) for text in table.texts]
        unread = table.entries - len(items)
        tail = f" ({unread} of them not read)" if unread > 0 and items else ""
        lead = f"table of {table.entries} {noun} at {hex(table.address)}: "
        out.append(_Group(lead, items or ["none of them read"], tail, "texts"))
    return out


def _where(row: Mapping[str, Any], function: ProgramFunction | None) -> str:
    own = function is not None and function.own
    said = []
    if function is not None and function.name:
        said.append(bounded_text(function.name, NAME_CHARS))
    if function is not None and own:
        said.append("own code" + (f", {function.size:,} bytes" if function.size else ""))
    exports = list(row.get("names") or [])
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


def _own_line(
    row: Mapping[str, Any], entry_id: str, labels: Mapping[str, str], function: ProgramFunction
) -> str:
    """The line of a function of the program's own, within :data:`OWN_LINE_CHARS`."""
    names = [*_name_groups(row, entry_id), *_rule_groups(row, entry_id, labels)]
    texts = [*_text_groups(row, entry_id, OWN_TEXT_CHARS), *_table_groups(function.tables)]
    groups = [*texts, *names]
    head, closing = _where(row, function), _closing(row)
    for group in groups:
        group.shown = len(group.items)
    whole = _joined(head, groups, closing)
    if len(whole) <= OWN_LINE_CHARS:
        return whole
    for group in groups:
        group.shown = 0
    if len(_joined(head, groups, [*closing, SERVES_IT_WHOLE])) > OWN_LINE_CHARS:
        closing = _closing(row, counted=True)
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
) -> str:
    """The line of a row nothing says is the program's own: all it holds, its first texts."""
    texts = _text_groups(row, entry_id, ROW_TEXT_CHARS)
    if function is not None:
        texts += _table_groups(function.tables)
    groups = [*_name_groups(row, entry_id), *texts, *_rule_groups(row, entry_id, labels)]
    for group in groups:
        group.shown = len(group.items)
    left = ROW_TEXTS
    for group in texts:
        group.shown = min(left, len(group.items))
        left -= group.shown
    return _joined(_where(row, function), groups, _closing(row))


def _closing(row: Mapping[str, Any], *, counted: bool = False) -> list[str]:
    """What closes a row's line: its neighbours, thread starts, addresses taken and callees'
    artefacts, as ``artefact_index`` writes them; ``counted``: the relations by number alone."""
    relations = {k: row[k] for k in artefact_index._RELATION_KEYS if row.get(k)}
    bare = {k: row.get(k) for k in ("callers", "callees", "indirect")}
    if not counted:
        return [artefact_index.row_parts({**bare, **relations}, "")]
    said = [artefact_index.row_parts(bare, "")]
    if relations:
        count = sum(len(held) for held in relations.values())
        said.append(f"{count:,} thread starts and addresses taken, not shown here")
    return said


def _bare_line(functions: Sequence[ProgramFunction], room: int | None) -> str:
    """The own functions with no artefact on one line, within ``room``; ``""`` with none named."""
    group = _Group(
        OWN_BARE.format(n=f"{len(functions):,}"),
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
    return f"{group.text()}{closing}" if group.shown else ""


def index_head(data: Mapping[str, Any], own: int) -> str:
    """The head of the index's lines: what it holds, and what the lines are good for."""
    rows = len(artefact_index.rows_of(data)) + left_out_of(data).get("rows", 0)
    said = artefact_index.head_text(data, rows)
    note = TEXTS_SAID if rows else ""
    if own:
        noun, stand = ("function", "stands") if own == 1 else ("functions", "stand")
        note = OWN_SAID.format(n=f"{own:,}", noun=noun, stand=stand) + note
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
    entry: Any, lead: str, labels: Mapping[str, str], left: int, max_chars: int
) -> list[str] | None:
    """The lines of a readable index in the pack, or ``None`` where not even its head fits.

    ``left`` is what the pack's other lines leave of ``max_chars``, the pack's
    room; ``max_chars`` at or below zero is no bound. ``lead`` is the entry's
    id and label, before the words of the head.
    """
    data = entry.structured
    entry_id = str(entry.id)
    read = answer_map(entry_id, data)
    own = [read.functions[at] for at in read.own()]
    own_rows: list[str] = []
    other_rows: list[str] = []
    listed: set[int] = set()
    for row in artefact_index.rows_of(data):
        at = artefact_index._hex(row.get("function"))
        held = read.function_at(at) if at is not None else None
        if held is not None and held.own:
            listed.add(held.address)
            own_rows.append(_own_line(row, entry_id, labels, held))
        else:
            other_rows.append(_row_line(row, entry_id, labels, held))
    bare = [one for one in own if one.address not in listed]
    gone = left_out_of(data).get("rows", 0)
    first = f"{lead}{index_head(data, len(own))}"
    last = [_not_kept(gone, entry_id)] if gone else []
    if max_chars <= 0:
        return [first, *own_rows, *([_bare_line(bare, None)] if bare else []), *other_rows, *last]
    room = left + max_chars // _OTHERS_SHARE - len(first) - 1 - sum(len(x) + 1 for x in last)
    if room < 0:
        return None
    own_kept, own_gone = _fitting(own_rows, max_chars)
    own_left = max_chars - sum(len(line) + 1 for line in own_kept)
    named = _bare_line(bare, own_left - 1) if bare else ""
    kept, others_gone = _fitting(other_rows, room)
    if own_gone or others_gone:
        # Room for the line that counts them, at its longest.
        longest = _rows_left_out(len(own_rows) + len(other_rows), own_gone, entry_id, kept=not gone)
        kept, others_gone = _fitting(other_rows, room - len(longest) - 1)
        last = [_rows_left_out(own_gone + others_gone, own_gone, entry_id, kept=not gone), *last]
    return [first, *own_kept, *([named] if named else []), *kept, *last]


def _not_kept(n: int, entry_id: str) -> str:
    return ROWS_NOT_KEPT.format(n=n, noun="row" if n == 1 else "rows", entry=entry_id)
