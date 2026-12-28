"""The rows of a run's asserting tools that name a technique, by the entry a claim cites.

A rule that matched the sample, or a signature its detonation raised, names a
technique in its row beside the row's own name ("link function at runtime").
A claim that cites the entry and says in its own words what that row says is
about the technique, whatever words the technique's own data describe it with.
Which tools assert, and which of their rows speak of the sample, is decided
where corroboration decides it (``evidence_summary.asserting_source``,
``technique_ids.rows_of_the_sample``).
"""

from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping
from functools import cached_property
from typing import Any

from malspark.schemas.evidence import LedgerEntry

# How deep in an answer a row is looked for, as ``evidence_summary`` looks.
_ROW_DEPTH = 6
# What a row calls itself, where its tool's declaration does not say
# (``ToolFacts.values``): the declared names first, then the keys of the same name.
_NAME_KEYS = ("rule", "title", "name")


class TechniqueRows:
    """The names of the rows that name each technique, per entry, each entry read once."""

    def __init__(self, entries: Iterable[Any]) -> None:
        self._given = entries
        self._read: dict[str, dict[str, tuple[str, ...]]] = {}

    @cached_property
    def _entries(self) -> dict[str, Any]:
        """The entries by id, a stored row read as the entry it is; only once a claim is asked."""
        held: dict[str, Any] = {}
        for entry in self._given or ():
            if isinstance(entry, Mapping):
                try:
                    entry = LedgerEntry.model_validate(entry)
                except ValueError:
                    continue
            held[str(getattr(entry, "id", "") or "").strip().lower()] = entry
        return held

    @cached_property
    def _ordered(self) -> Mapping[str, Collection[str]]:
        from malspark.analysis.launch_ordered import launch_ordered

        return launch_ordered(list(self._entries.values()))

    def names(self, entry_ids: Iterable[str], technique_id: str) -> list[str]:
        """The name of each row of ``entry_ids`` that names ``technique_id``, once each.

        A row naming a sub-technique names its parent too.
        """
        tid = str(technique_id or "").strip().upper()
        found: dict[str, None] = {}
        for entry_id in entry_ids:
            for named, names in self._rows(str(entry_id).strip().lower()).items():
                if named == tid or named.startswith(f"{tid}."):
                    found.update(dict.fromkeys(names))
        return list(found)

    def _rows(self, entry_id: str) -> dict[str, tuple[str, ...]]:
        if entry_id not in self._read:
            entry = self._entries.get(entry_id)
            # A repeated call's entry holds no answer of its own.
            first = str(getattr(entry, "repeated_of", "") or "").strip().lower()
            entry = self._entries.get(first, entry) if first else entry
            self._read[entry_id] = self._read_entry(entry) if entry is not None else {}
        return self._read[entry_id]

    def _read_entry(self, entry: Any) -> dict[str, tuple[str, ...]]:
        from malspark.analysis.technique_ids import rows_of_the_sample
        from malspark.core.declared_reading import facts_of
        from malspark.core.tool_declarations import select
        from malspark.pipeline.evidence_summary import asserting_source

        facts = facts_of(entry)
        if asserting_source(entry) is None or facts is None:
            return {}
        asked = self._ordered.get(str(getattr(entry, "id", "") or "").strip().lower(), ())
        answer = rows_of_the_sample(getattr(entry, "structured", None), asked)
        found: dict[str, dict[str, None]] = {}
        for row in select(answer, facts.rows) if facts.rows else (answer,):
            for names, technique_ids in _named_rows(row, facts):
                for tid in technique_ids:
                    found.setdefault(tid.upper(), {}).update(dict.fromkeys(names))
        return {tid: tuple(names) for tid, names in found.items()}


def _named_rows(value: Any, facts: Any, depth: int = 0) -> list[tuple[list[str], list[str]]]:
    """The names and technique ids of the rows ``value`` holds: the innermost that state both,
    so an answer with a title of its own does not lend it to every row in it."""
    from malspark.core.tool_declarations import first
    from malspark.reporting.tool_kinds import row_technique_ids

    if depth > _ROW_DEPTH or not isinstance(value, Mapping | list):
        return []
    held = value.values() if isinstance(value, Mapping) else value
    inner = [row for part in held for row in _named_rows(part, facts, depth + 1)]
    if inner or not isinstance(value, Mapping):
        return inner
    paths = [facts.values[key] for key in _NAME_KEYS if key in facts.values]
    read = [first(value, path) for path in paths] or [value.get(key) for key in _NAME_KEYS]
    names = [name for name in read if isinstance(name, str) and name.strip()]
    technique_ids = row_technique_ids(value, facts) if names else []
    return [(names, technique_ids)] if technique_ids else []
