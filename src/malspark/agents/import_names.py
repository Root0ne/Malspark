"""What stands beside a tool's answer that names Windows functions or grades what it found.

A tool may list strings and imports in one table, or match an API's name inside a
longer one, and a reader then calls the name an import or a call. The sample's import
table is read whole by a format reading (declared kind ``format_info``); a name of the
vendored export catalogue that stands whole in an answer and is not in that table is
said beside the answer, with the longer names the table holds instead, and so is what the
table cannot show. A module the table imports by ordinal is read by no name, so none of
its names is said; neither is a name the run resolved, nor any beside an answer about
another file. A severity an answer gives is a rule at work, and is said to be one. Fields of
matches that are all empty beside a false are named, and said to be no proof. All three
are read off the answer itself, for any tool, declared or not; the answer stays as it was.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from functools import cached_property, lru_cache
from typing import Any

# One name in an answer; a name is compared whole.
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# A function name's shape: a lower-case letter followed by an upper-case one.
_SHAPE = re.compile(r"[a-z][A-Z]")
# A field, or a line, that grades what the tool found and holds a value. A string of the
# sample's own that writes the word stands inside a JSON value or behind its address.
_GRADED = re.compile(
    r"(?:(?<!\\)\"severity\"|^[ \t]{0,40}(?:[-*][ \t]{1,8})?severity)"
    r"[ \t]{0,8}[:=][ \t]{0,8}(?!null\b|none\b)\"?[A-Za-z0-9]",
    re.IGNORECASE | re.MULTILINE,
)
# A field that holds or counts what the tool matched, by a whole word of its name.
_MATCHES = frozenset({"hit", "hits", "match", "matches", "matched", "detection", "detections"})
# The words of a field that holds something found, whatever its matches say.
_HOLDS = _MATCHES | {"detected", "found", "finding", "findings"}
_FIELD = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,39}")
_WORDS = re.compile(r"[A-Z]?[a-z]+")
# The words of a flag that speaks of the answer itself, not of what was looked for.
_ANSWER_STATE = frozenset(
    "truncated capped cut partial more timed timeout error cached complete paged".split()
)
# The words of a flag that says whether the tool ran, and the fields that say why it did not.
_RAN = frozenset(
    "ok success successful succeeded scanned executed ran run performed completed finished "
    "checked analyzed analysed loaded available supported enabled".split()
)
_FAILED = frozenset({"error", "errors", "failed", "failure", "skipped", "reason", "unavailable"})
_DONE = frozenset({"ok", "success", "completed", "complete", "done", "finished"})
# The fields whose number, if it is not zero, says that there is more than the answer lists.
_ELSEWHERE = frozenset({"total", "count", "offset"})
# The longest answer read as JSON for it, and how many of the fields the line names.
_JSON_CHARS = 200_000
_FIELDS = 4
# How many names the line spells out; it counts the rest.
_NAMED = 12

HEURISTIC_NOTE = "A severity in this answer is the rating of the tool or its rule."
# Said where an answer holds a false beside fields of matches, every one of them empty.
NO_MATCH_NOTE = (
    "Empty in this answer: {fields}. An empty field of matches does not show that the file is "
    "without what was looked for."
)
# What an import table does not show, said wherever it is told not to list a name.
_NOT_SHOWN = (
    "it shows no name resolved at run time, declared by managed code or imported by another file"
)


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
        forms = (name, f"{name}A", f"{name}W")
        if not self.names.isdisjoint(forms):
            return True
        return any(
            not _exports().get(module, frozenset()).isdisjoint(forms) for module in self.by_ordinal
        )


def table_of_rows(rows: Iterable[tuple[str, str]], entry: str = "") -> ImportTable:
    """The table of ``(module, function)`` rows; with no named row it holds no name."""
    names: set[str] = set()
    by_ordinal: set[str] = set()
    for module, function in rows:
        if function and not function.startswith(("Ordinal_", "#")):
            names.add(function)
        else:
            by_ordinal.add(module.lower().rsplit(".", 1)[0])
    return ImportTable(frozenset(names), entry, frozenset(by_ordinal))


def import_table(rows: Iterable[tuple[str, str]], entry: str = "") -> ImportTable | None:
    """:func:`table_of_rows`, or ``None`` where no row names a function."""
    table = table_of_rows(rows, entry)
    return table if table.names else None


def import_table_of(entries: Iterable[Any]) -> ImportTable | None:
    """The sample's import table by the first entry that read it whole, else ``None``."""
    from malspark.reporting.ledger_projection import whole_import_reads

    for entry_id, rows in whole_import_reads(list(entries)):
        if table := import_table(rows, entry_id):
            return table
    return None


class RunRecord:
    """What the run's entries say of an answer's names, read only once an answer needs it."""

    def __init__(self, entries: Sequence[Any]) -> None:
        self._entries = entries

    @cached_property
    def _file_of(self) -> Callable[[Any], str | None]:
        from malspark.analysis.evidence_roots import files_read

        return files_read(self._entries)

    @cached_property
    def resolved(self) -> frozenset[str]:
        """The names the run resolved, as the catalogue compares them."""
        from malspark.reporting.ledger_projection import names_the_run_resolved

        return names_the_run_resolved(list(self._entries))

    def of_the_sample(self, entry: Any) -> bool:
        """Whether ``entry`` answered about the sample, a repeat read as the entry it repeats."""
        holder = getattr(entry, "repeated_of", None)
        held = next((e for e in self._entries if holder and e.id == holder), entry)
        return self._file_of(held) == ""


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

    def note(self, entries: Sequence[Any], entry: Any, text: str) -> str:
        """:func:`answer_note` beside ``entry``, one of ``entries``, whose answer reads ``text``."""
        return answer_note(text, self(entries), entry, RunRecord(entries))


@lru_cache(maxsize=1)
def _exports() -> Mapping[str, frozenset[str]]:
    """Each common Windows module, no extension, with its exports."""
    from malspark.tools.api_hashes import load_export_names

    try:
        dlls = load_export_names().get("dlls") or {}
    except (OSError, ValueError):
        return {}
    exports = {
        str(dll).lower().rsplit(".", 1)[0]: frozenset(map(str, names))
        for dll, names in dlls.items()
    }
    # The older socket library, which the export catalogue leaves out: its
    # functions have the names of ws2_32's.
    exports.setdefault("wsock32", exports.get("ws2_32", frozenset()))
    return exports


@lru_cache(maxsize=1)
def _export_names() -> frozenset[str]:
    """Every name of :func:`_exports` in a function name's shape: ``send`` alone is a word."""
    return frozenset(n for names in _exports().values() for n in names if _SHAPE.search(n))


def names_not_imported(text: str, table: ImportTable | None) -> list[str]:
    """The export names that stand whole in ``text`` and not in ``table``, once each, in order."""
    if table is None:
        return []
    known = _export_names()
    found = dict.fromkeys(m.group() for m in _NAME.finditer(text) if m.group() in known)
    return [name for name in found if not table.may_hold(name)]


def _words(name: str) -> set[str]:
    return {word.lower() for word in _WORDS.findall(name)}


def _unmatched_fields(text: str) -> list[str]:
    """The empty fields of matches an answer's objects hold beside a false, as it gives them.

    None where any object holds a match, where a total says that there is more than the answer
    lists, and where the tool failed or did not run.
    """
    if "false" not in text or len(text) > _JSON_CHARS:
        return []
    try:
        pending = [json.loads(text)]
    except (ValueError, RecursionError):
        return []
    found: dict[str, None] = {}
    while pending:
        held = pending.pop()
        if isinstance(held, list):
            pending.extend(held)
        if not isinstance(held, dict):
            continue
        pending.extend(held.values())
        if any(_speaks_against(_words(name), value) for name, value in held.items()):
            return []
        if any(v is False and not _ANSWER_STATE & _words(n) for n, v in held.items()):
            found.update(
                dict.fromkeys(
                    f"{name} {'0' if value == 0 else 'empty'}"
                    for name, value in held.items()
                    if not isinstance(value, bool | str | float) and value is not None
                    if _FIELD.fullmatch(name) and _MATCHES & _words(name)
                )
            )
    return list(found)


def _speaks_against(words: set[str], value: Any) -> bool:
    """Whether a field says that there is a match, here or elsewhere, or that the tool did not
    look."""
    if not value:
        return value is False and bool(_RAN & words)
    if _HOLDS & words or (words and words <= _FAILED):
        return True
    if "status" in words and isinstance(value, str):
        return value.lower() not in _DONE
    if value is True:
        return bool({"timed", "timeout", "truncated", "partial", "capped", "cut"} & words)
    counts = "total" in words or (bool(words) and words <= _ELSEWHERE)
    return counts and isinstance(value, int | float)


def answer_note(
    text: str, table: ImportTable | None, entry: Any = None, run: RunRecord | None = None
) -> str:
    """The sentences that belong beside an answer (module docstring), or ``""``.

    ``run`` holds the entries of the run, ``entry`` among them where the answer is known to be
    one; without them the answer is read as one about the sample and no name as resolved.
    """
    from malspark.analysis.api_capability_db import canonical_name

    said: list[str] = []
    missing = names_not_imported(text, table)
    if missing and run is not None:
        if entry is not None and not run.of_the_sample(entry):
            missing = []
        else:
            missing = [name for name in missing if canonical_name(name) not in run.resolved]
    if missing and table is not None:
        shown = [_with_the_longer(name, table) for name in missing[:_NAMED]]
        rest = f" and {len(missing) - _NAMED} more" if len(missing) > _NAMED else ""
        where = f" ({table.entry})" if table.entry else ""
        said.append(
            f"The sample's own import table{where} does not list {', '.join(shown)}{rest}; "
            f"{_NOT_SHOWN}."
        )
    if _GRADED.search(text):
        said.append(HEURISTIC_NOTE)
    if getattr(entry, "ok", True) and (fields := _unmatched_fields(text)):
        rest = f" and {len(fields) - _FIELDS} more" if len(fields) > _FIELDS else ""
        said.append(NO_MATCH_NOTE.format(fields=", ".join(fields[:_FIELDS]) + rest))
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
