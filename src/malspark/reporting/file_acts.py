"""What the record says was done with a file, and whether a drafted rule may match on its name.

The Sigma category ``file_event`` selects the creation of a file. A sandbox
records more than that of a file: opened for modification, renamed, dropped.
A name taken into such a rule from any of these selects an event nobody saw,
so each file and folder a draft would select on is held to the record
(:func:`left_out_of_file_events`):

* **Created.** A sandbox's words that say a process of the sample's tree
  created the file (:func:`file_act`) admit it.
* **Listed as dropped.** The list states no act, so a row of the sample's tree
  counts as a creation only where nothing else says how the name came about:
  no row says it was renamed or opened for modification, and the name is no
  other file's whole name with an ending appended. A file dropped with one
  content in several folders is a new file whatever word stands beside it: a
  changed original keeps a content of its own.
* **No row at all.** A name the run read in the sample itself, which no
  detonation shows, stands on that reading: the record says nothing against it.

A name the platform's launcher gave (``platform_names``) and a name that
carries one of several different endings, none of them common to the files
(``analysis.appended_endings``), are no sign of the sample on another machine:
no rule matches on either (:func:`never_matched_on`).

Every reading is of the rows the report holds, whichever sandbox wrote them.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

from malspark.analysis.appended_endings import (
    AppendedEndings,
    appended_ending,
    endings_of,
    last_component,
)

FileAct = Literal["created", "changed", "renamed"]

# The words a sandbox says each act of a file in, read as whole words. A
# renaming is read first, then a change: "opened for modification" of a file
# just created is still no word of its creation.
_RENAMED = frozenset({"rename", "renamed", "renames", "renaming", "move", "moved", "moves"})
_CHANGED = frozenset(
    {
        "open", "opened", "opens", "modification", "modified", "modifies", "modify", "change",
        "changed", "changes", "overwrite", "overwrites", "overwritten", "append", "appended",
    }
)  # fmt: skip
_CREATED = frozenset(
    {"create", "created", "creates", "creation", "drop", "dropped", "drops", "new"}
)
_FILE_WORDS = frozenset({"file", "files"})
_WORD_RE = re.compile(r"[A-Za-z]+")

# Why a file name is in no rule, or not in a rule over the creation of files,
# as a draft counts it.
PLATFORM_NAMED = "named by the platform's launcher, not by the sample"
ENDING_DIFFERS = "carrying one of several different endings, none of them common to the files"
RENAMED = "recorded as renamed, never as created"
CHANGED = "recorded as opened or changed, never as created"
ENDING_APPENDED = (
    "another file's whole name with an ending appended, which no record says was created"
)
NOT_CREATED = "not recorded as created by a process of the sample's tree"
NOT_IN_THE_FILE = "known from a sandbox run only and found nowhere in the sample's bytes"

# The digest of no bytes at all, which any two empty files share.
_EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def file_act(*said: Any) -> FileAct | None:
    """What a sandbox's words say was done with a file, or ``None`` where they say no such act.

    ``said`` are the texts beside the value (a description, an event's name).
    Only words that speak of a file are read, whole: an API's name is one word
    and says neither whether it opened a file or made one. Linear.
    """
    words: set[str] = set()
    for text in said:
        if isinstance(text, str):
            words.update(word.lower() for word in _WORD_RE.findall(text))
    if not words & _FILE_WORDS:
        return None
    if words & _RENAMED:
        return "renamed"
    if words & _CHANGED:
        return "changed"
    return "created" if words & _CREATED else None


def _folded(path: str) -> str:
    return path.strip().replace("/", "\\").lower()


def _paths_of(row: Mapping[str, Any]) -> list[str]:
    """The guest paths a written file's row gives it, else the name it is listed under."""
    held = row.get("path")
    paths = [p for p in (held if isinstance(held, list) else [held]) if isinstance(p, str) and p]
    return paths or [str(row.get("name") or "")]


@dataclass(frozen=True)
class FileRecord:
    """The report's rows of files, folded once: what each draft's names are held against."""

    # Each path an act is stated of by a process of the sample's tree or one
    # the record does not place, with the act; and the paths of the files the
    # sample's tree is recorded to have written, no act stated.
    acts: tuple[tuple[str, FileAct], ...] = ()
    written: tuple[str, ...] = ()
    # Every path a row of either kind holds, whichever process it is of.
    held: tuple[str, ...] = ()
    # The file names written with one content in more than one folder.
    copied: frozenset[str] = frozenset()
    endings: AppendedEndings = field(default_factory=AppendedEndings)


def file_record(report: Any) -> FileRecord:
    """Read ``report``'s rows of files: a signature's indicators and the dropped files.

    A row whose process is stated outside the sample's tree is no act of the
    sample. One that states no side counts only where no row of its kind does:
    a sandbox that settles none says nothing against its own list.
    """
    dynamic = getattr(report, "dynamic", None)
    records = [r for r in getattr(dynamic, "indicator_records", None) or () if r.file_acts]
    rows = [
        row
        for row in getattr(dynamic, "file_operations", None) or ()
        if isinstance(row, Mapping) and row.get("operation") == "write"
    ]

    def _counted(sides: list[Any]) -> list[bool]:
        settled = any(isinstance(side, bool) for side in sides)
        return [side is True or (side is None and not settled) for side in sides]

    acts: list[tuple[str, FileAct]] = []
    for record, mine in zip(
        records, _counted([r.sample_process_tree for r in records]), strict=True
    ):
        for act in record.file_acts:
            # Only a creation is taken as the sample's: whoever renamed or
            # changed a file, its name came about so.
            if mine or act != "created":
                acts.append((_folded(record.value), act))
    written: list[str] = []
    held = [_folded(record.value) for record in records]
    folders: dict[tuple[str, str], set[str]] = {}
    for row, mine in zip(
        rows, _counted([row.get("sample_process_tree") for row in rows]), strict=True
    ):
        paths = [_folded(path) for path in _paths_of(row)]
        held.extend(paths)
        if not mine:
            continue
        written.extend(paths)
        digest = str(row.get("sha256") or "").strip().lower()
        if digest and digest != _EMPTY_SHA256:
            for path in paths:
                folder, _, name = path.rpartition("\\")
                folders.setdefault((name, digest), set()).add(folder)
    return FileRecord(
        acts=tuple(acts),
        written=tuple(written),
        held=tuple(held),
        copied=frozenset(name for (name, _), where in folders.items() if len(where) > 1),
        endings=endings_of(path for row in rows for path in _paths_of(row)[:1]),
    )


def never_matched_on(report: Any, record: FileRecord, path: str) -> str:
    """Why no drafted rule matches on the file ``path`` names, or ``""``."""
    from malspark.reporting.platform_names import named_by_the_platform

    if named_by_the_platform(report, path):
        return PLATFORM_NAMED
    return ENDING_DIFFERS if record.endings.differs(path) else ""


def left_out_of_file_events(
    report: Any, record: FileRecord, row: Any, element: str, *, folder: bool = False
) -> str:
    """Why a rule over the creation of files does not select ``element``, or ``""``.

    ``element`` is what the rule matches the path of an event with: the end of
    a file's path, or with ``folder`` a part of it. The record's rows it would
    match are the ones asked. ``row`` is the IOC table's row of the value.
    """
    if not folder:
        why = never_matched_on(report, record, str(row.value))
        if why:
            return why
    wanted = _folded(element)

    def _selected(path: str) -> bool:
        path = path if path.startswith("\\") else "\\" + path
        return wanted in path if folder else path.endswith(wanted)

    acts = {act for path, act in record.acts if _selected(path)}
    if "created" in acts:
        return ""
    written = [path for path in record.written if _selected(path)]
    names = {last_component(path) for path in written}
    if names & record.copied and not all(appended_ending(name) for name in names):
        return ""
    if "renamed" in acts:
        return RENAMED
    if "changed" in acts:
        return CHANGED
    if written:
        return ENDING_APPENDED if all(appended_ending(name) for name in names) else ""
    if any(_selected(path) for path in record.held) or seen_only_in_a_detonation(report, row):
        return NOT_CREATED
    return ""


def seen_only_in_a_detonation(report: Any, row: Any) -> bool:
    """Whether every entry behind an IOC-table row is a sandbox's record of a run.

    ``False`` where the row names no entry: nothing then says where the value
    was read.
    """
    from malspark.analysis.detonation_reads import own_detonation_read

    index = {entry.id: entry for entry in getattr(report, "evidence_index", None) or ()}
    behind = [index[ref] for ref in getattr(row, "evidence_ids", None) or () if ref in index]
    return bool(behind) and all(entry.observed_in or own_detonation_read(entry) for entry in behind)


def counted_reasons(reasons: Iterable[str]) -> str:
    """``2 recorded as …; 1 named by …``: each reason once, with how many names it left out."""
    counts: dict[str, int] = {}
    for why in reasons:
        counts[why] = counts.get(why, 0) + 1
    return "; ".join(f"{count} {why}" for why, count in counts.items())
