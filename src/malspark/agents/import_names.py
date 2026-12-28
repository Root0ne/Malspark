"""What stands beside a tool's answer that names Windows functions or grades what it found.

A tool may list strings and imports in one table, or match an API's name inside a
longer one, and a reader then calls the name an import or a call. The sample's import
table is read whole by a format reading (declared kind ``format_info``); a name of the
vendored export catalogue that stands whole in an answer and is not in that table is
said beside the answer, with the longer names the table holds instead. A module the
table imports by ordinal is read by no name, so none of its names is said. A severity an
answer gives is the tool's own rule at work, and is said to be one. Both are read off
the answer itself, for any tool, declared or not; the answer stays as it was.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

# One name in an answer; a name is compared whole.
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# A function name's shape: a lower-case letter followed by an upper-case one.
_SHAPE = re.compile(r"[a-z][A-Z]")
# A field or a line that grades what the tool found.
_GRADED = re.compile(r"\bseverity\b[\"']?[ \t]{0,8}[:=]", re.IGNORECASE)
# How many names the line spells out; it counts the rest.
_NAMED = 12

HEURISTIC_NOTE = "The severities and categories here are this tool's own heuristic."


@dataclass(frozen=True)
class ImportTable:
    """The sample's imported function names, read whole, and the entry that holds them."""

    names: frozenset[str]
    entry: str = ""
    # The modules of which it imports a function by ordinal alone, lower-cased, no extension.
    by_ordinal: frozenset[str] = frozenset()

    def may_hold(self, name: str) -> bool:
        """Whether the table holds ``name``, an ``A`` or ``W`` form counting for the bare name,
        or imports by ordinal from a module that exports it."""
        if not self.names.isdisjoint((name, f"{name}A", f"{name}W")):
            return True
        return any(name in _exports().get(module, ()) for module in self.by_ordinal)


def import_table(rows: Iterable[tuple[str, str]], entry: str = "") -> ImportTable | None:
    """The table of ``(module, function)`` rows, or ``None`` where no row names a function."""
    names: set[str] = set()
    by_ordinal: set[str] = set()
    for module, function in rows:
        if function and not function.startswith(("Ordinal_", "#")):
            names.add(function)
        else:
            by_ordinal.add(module.lower().rsplit(".", 1)[0])
    return ImportTable(frozenset(names), entry, frozenset(by_ordinal)) if names else None


def import_table_of(entries: Iterable[Any]) -> ImportTable | None:
    """The sample's import table by the first entry that read it whole, else ``None``."""
    from malspark.reporting.ledger_projection import whole_import_reads

    for entry_id, rows in whole_import_reads(list(entries)):
        if table := import_table(rows, entry_id):
            return table
    return None


class ImportTableReader:
    """:func:`import_table_of`, read again only when the entries have grown and none was found."""

    def __init__(self) -> None:
        self._read = -1
        self._table: ImportTable | None = None

    def __call__(self, entries: Sequence[Any]) -> ImportTable | None:
        if self._table is None and len(entries) != self._read:
            self._table = import_table_of(entries)
            self._read = len(entries)
        return self._table


@lru_cache(maxsize=1)
def _exports() -> Mapping[str, frozenset[str]]:
    """Each common Windows module, no extension, with its exports in a function name's shape."""
    from malspark.tools.api_hashes import load_export_names

    try:
        dlls = load_export_names().get("dlls") or {}
    except (OSError, ValueError):
        return {}
    return {
        str(dll).lower().rsplit(".", 1)[0]: frozenset(n for n in names if _SHAPE.search(n))
        for dll, names in dlls.items()
    }


@lru_cache(maxsize=1)
def _export_names() -> frozenset[str]:
    """Every name of :func:`_exports`."""
    return frozenset().union(*_exports().values())


def names_not_imported(text: str, table: ImportTable | None) -> list[str]:
    """The export names that stand whole in ``text`` and not in ``table``, once each, in order."""
    if table is None:
        return []
    known = _export_names()
    found = dict.fromkeys(m.group() for m in _NAME.finditer(text) if m.group() in known)
    return [name for name in found if not table.may_hold(name)]


def answer_note(text: str, table: ImportTable | None) -> str:
    """The sentences that belong beside an answer (module docstring), or ``""``."""
    said: list[str] = []
    missing = names_not_imported(text, table)
    if missing and table is not None:
        shown = [_with_the_longer(name, table) for name in missing[:_NAMED]]
        rest = f" and {len(missing) - _NAMED} more" if len(missing) > _NAMED else ""
        where = f" ({table.entry})" if table.entry else ""
        said.append(
            f"Not in the sample's import table{where}, so no import: {', '.join(shown)}{rest}."
        )
    if _GRADED.search(text):
        said.append(HEURISTIC_NOTE)
    return " ".join(said)


def _with_the_longer(name: str, table: ImportTable) -> str:
    """``name``, with the longer names the table holds that start with it.

    A name in the table is the sample author's text and the note is the platform's: one the
    export catalogue has is spelled out, any other is only counted.
    """
    longer = [held for held in table.names if held.startswith(name)]
    if not longer:
        return name
    shown = sorted(_export_names().intersection(longer))[:3]
    if rest := len(longer) - len(shown):
        shown.append(f"{rest} {'other ' if shown else ''}longer name{'s' if rest > 1 else ''}")
    return f"{name} (it holds {', '.join(shown)})"
