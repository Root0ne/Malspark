"""The program's own functions as the report keeps them, from the run's function index.

The index (``analysis.program_map``) states which functions the file's own
function table places in the program's own code. The report keeps one row for
each: where it starts, its name, its size, what it calls and the texts it
refers to, and the tables of texts those functions refer to. They are read
from the file by the platform and were not observed running; nothing of the
report but its printed table reads them (a drafted file rule reads the texts from
the index itself, ``reporting.own_texts``).

``read_by`` is the one reading of which functions an agent had listed, whole
or not whole, with the entries to look at (``agents.own_code``).
Without it the report says nothing of who read what. Linear in the index.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import TYPE_CHECKING, Any

from malspark.analysis.program_map import ProgramFunction, program_map
from malspark.reporting.models import OwnFunction, OwnFunctions, OwnTextTable
from malspark.utils.marked_cut import marked_cut
from malspark.utils.written_forms import sample_written_out

if TYPE_CHECKING:
    from malspark.agents.own_code import Listed

__all__ = ["FUNCTIONS_KEPT", "TABLES_KEPT", "TEXT_CHARS", "TEXTS_CHARS", "own_functions"]

# How many functions and tables of texts are kept, the characters of one text,
# and those of all the texts of one row.
FUNCTIONS_KEPT = 500
TABLES_KEPT = 200
TEXT_CHARS = 200
TEXTS_CHARS = 1_000


def _kept_texts(texts: Iterable[str]) -> list[str]:
    """The first texts of a row that fit it, each cut to its own bound; control characters
    and ledger ids are written out, since the stored report is read for the ids it cites."""
    out: list[str] = []
    room = TEXTS_CHARS
    for text in texts:
        cut = marked_cut(sample_written_out(text), TEXT_CHARS)
        if len(cut) > room:
            break
        out.append(cut)
        room -= len(cut)
    return out


def _said_name(name: str) -> str:
    """A function's name where it says something: one made of its address says nothing."""
    from malspark.reporting.claim_coverage import addresses_in

    return "" if addresses_in(name) else name


def _row(function: ProgramFunction, read_by: Listed | None, *, all_rows: bool) -> OwnFunction:
    """``all_rows`` is whether the index's entry kept every row, so one without says nothing."""
    whole = read_by.whole.get(function.address, ()) if read_by is not None else ()
    in_part = read_by.in_part.get(function.address, ()) if read_by is not None else ()
    without_row = function.calls is None
    return OwnFunction(
        address=hex(function.address),
        name=marked_cut(sample_written_out(_said_name(function.name)), TEXT_CHARS),
        size=function.size,
        calls=function.calls,
        texts=_kept_texts(text.text for text in function.texts),
        # A text without an address is a text all the same: their number is then not stated.
        texts_total=(
            None if function.unplaced or (without_row and not all_rows) else len(function.texts)
        ),
        listed_in=None if read_by is None else list(whole or in_part),
        in_part=bool(in_part) and not whole,
    )


def own_functions(entries: Iterable[Any], read_by: Listed | None = None) -> OwnFunctions | None:
    """The program's own functions the run's index states; ``None`` where it states none.

    Past :data:`FUNCTIONS_KEPT` the functions that refer to a text are kept
    first; the rows are in the order of their addresses.
    """
    held = program_map(entries)
    own = [held.functions[address] for address in held.own()]
    if not own:
        return None
    kept = sorted(
        own, key=lambda function: not (function.texts or function.unplaced or function.tables)
    )
    kept = sorted(kept[:FUNCTIONS_KEPT], key=lambda function: function.address)
    users: dict[int, list[str]] = {}
    for function in own:
        for table in function.tables:
            users.setdefault(table.address, []).append(hex(function.address))
    tables = sorted(users)
    return OwnFunctions(
        entry=held.entry,
        named_by=held.named_by,
        total=len(own),
        listed=None if read_by is None else sum(1 for f in own if f.address in read_by.whole),
        listed_in_part=(
            0 if read_by is None else sum(1 for f in own if f.address in read_by.in_part)
        ),
        rows=[_row(function, read_by, all_rows=not held.rows_left_out) for function in kept],
        tables_total=len(tables),
        tables=[
            OwnTextTable(
                address=hex(address),
                entries=held.tables[address].entries,
                entries_read=held.tables[address].ended,
                functions=list(dict.fromkeys(users[address])),
                texts=_kept_texts(held.tables[address].texts),
            )
            for address in tables[:TABLES_KEPT]
        ],
    )
