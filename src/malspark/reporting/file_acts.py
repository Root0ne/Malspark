"""What the record says was done with a file, and whether a drafted rule may match on its name.

The Sigma category ``file_event`` selects the creation of a file. A sandbox
records more than that of a file: opened, changed, renamed. A rule over a name
recorded only so selects an event nobody saw. A name leaves the rule for a
reason read in the record and for nothing else: where the record holds nothing
of the file, or speaks both ways, the name stays
(:func:`left_out_of_file_events`).

* **Created.** A sandbox's words that say the file was created
  (:func:`file_act`) admit it, whatever else is said of it, unless they are of
  a process outside the sample's tree.
* **Listed as dropped or written.** The lists state no act. A file on one stays
  where it was opened besides; a renaming or a change by a process of the
  sample's tree refuses it. A sandbox's words that such a process wrote a file
  list it too, and a row that names no folder is the file of that name.
* **One content in several folders** under one name is a new file whatever
  stands beside it: a changed original keeps a content of its own.
* **An ending the run appended.** A name with an ending that many recorded
  files carry behind a complete name (``analysis.appended_endings``) is an
  original's, renamed or encrypted, unless a row says it was created.

A name the platform's launcher gave (``platform_names``) and one with an
appended ending in a run that gave its files different ones are no sign of the
sample on another machine: no rule matches on either
(:func:`never_matched_on`).

Every reading is of the rows the report holds, whichever sandbox wrote them.
One file has several spellings (a drive's letter, the device's path, the
guest's user name), which are read as one (:func:`_place`).
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal, NamedTuple

from malspark.analysis.appended_endings import AppendedEndings, endings_of, last_component

FileAct = Literal["created", "written", "changed", "renamed", "opened"]

# The words a sandbox says each act of a file in, read as whole words.
_RENAMED = frozenset({"rename", "renamed", "renames", "renaming", "move", "moved", "moves"})
_CHANGED = frozenset(
    {
        "modification", "modified", "modifies", "modify", "change", "changed", "changes",
        "overwrite", "overwrites", "overwritten", "append", "appended", "appends",
    }
)  # fmt: skip
_CREATED = frozenset({"create", "created", "creates", "creation", "drop", "dropped", "drops"})
_WRITTEN = frozenset({"write", "writes", "writing", "written", "wrote"})
_OPENED = frozenset({"open", "opened", "opens", "read", "reads"})
_FILE_WORDS = frozenset({"file", "files"})
# Words beside which none of the above says what was done with the file: an act
# that was denied or only tried, and one on something of the file that is not
# its content.
_NOT_THE_ACT = frozenset(
    {
        "not", "no", "never", "without", "failed", "fails", "cannot", "denied", "attempt",
        "attempts", "attempted", "tries", "tried", "permission", "permissions", "attribute",
        "attributes", "time", "times", "timestamp", "timestamps", "association", "associations",
        "owner", "ownership",
    }
)  # fmt: skip
_WORD_RE = re.compile(r"[A-Za-z]+")

# Why a file name is in no rule, or not in a rule over the creation of files,
# as a draft counts it.
PLATFORM_NAMED = "named by the platform's launcher, not by the sample"
ENDING_DIFFERS = "carrying an ending that differs from file to file"
RENAMED = "recorded as renamed by the sample"
CHANGED = "recorded as opened for modification or changed by the sample"
OPENED = "read from the run's records only as opened, acts of other processes aside"
ENDING_APPENDED = "another file's whole name with an ending appended, of which no creation was read"
NOT_IN_THE_FILE = "known from a sandbox run only and found nowhere in the sample's bytes"

# The digest of no bytes at all, which any two empty files share.
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def file_act(*said: Any) -> FileAct | None:
    """What a sandbox's words say was done with a file, or ``None`` where they say no such act.

    ``said`` are the texts beside the value (a description, an event's name).
    Only words that speak of a file are read, whole: an API's name is one word
    and says neither whether it opened a file or made one. Words that say a
    creation and a change or a renaming both, or that the act was not done, say
    none; a file opened read-only was not changed, and one opened and written
    to was written. Linear.
    """
    words: set[str] = set()
    for text in said:
        if isinstance(text, str):
            words.update(word.lower() for word in _WORD_RE.findall(text))
    if not words & _FILE_WORDS or words & _NOT_THE_ACT:
        return None
    if words & _CREATED:
        return None if words & (_RENAMED | _CHANGED) else "created"
    if words & _RENAMED:
        return "renamed"
    if words & _CHANGED and not {"read", "only"} <= words:
        return "changed"
    if words & _WRITTEN:
        return "written"
    return "opened" if words & _OPENED else None


class _Place(NamedTuple):
    """Where a path lies: its volume as written (a drive, a device or none), and the rest."""

    volume: str
    path: str


# A path's root in the forms a sandbox writes it, on a folded path.
_ROOT_RE = re.compile(
    r"(?:\\\\[?.]\\|\\\?\?\\)?([a-z]:|\\?device\\harddisk[^\\]*|volume\{[^\\}]*\})(?=\\|$)"
)
# The folder of one user, by the folder that holds them; those every guest has
# are no user's.
_USER_RE = re.compile(
    r"^\\(users|documents and settings|home)\\"
    r"(?!(?:public|default|default user|all users)\\)[^\\]+(?=\\)"
)


def _folded(path: str) -> str:
    return path.strip().replace("/", "\\").lower()


def _place(path: str) -> _Place:
    """``path``'s volume and the rest of it, the guest user's name taken out."""
    folded = _folded(path)
    root = _ROOT_RE.match(folded)
    volume = root.group(1) if root else ""
    rest = folded[root.end() :] if root else folded
    return _Place(volume, _USER_RE.sub(r"\\\1\\*", rest))


def _one_place(a: _Place, b: _Place) -> bool:
    """Whether two places are one: the same path, on volumes nothing tells apart.

    A device's path does not say which drive it is, nor does a path without a
    root, so only two drives are told apart by their letters.
    """
    return a.path == b.path and (
        a.volume == b.volume or not (a.volume.endswith(":") and b.volume.endswith(":"))
    )


def _folders(places: set[_Place]) -> int:
    """How many different folders ``places`` are, a device's path of a drive's folder as one."""
    on_drives = {place for place in places if place.volume.endswith(":")}
    known = {place.path for place in on_drives}
    return len(on_drives) + len({place.path for place in places - on_drives} - known)


def _paths_of(row: Mapping[str, Any]) -> list[str]:
    """The guest paths a written file's row gives it, else the name it is listed under."""
    held = row.get("path")
    paths = [p for p in (held if isinstance(held, list) else [held]) if isinstance(p, str) and p]
    return paths or [str(row.get("name") or "")]


class _File(NamedTuple):
    """A recorded path: as folded text, where it lies, and whether it is whole, its root named."""

    text: str
    place: _Place
    whole: bool


def _file(path: str) -> _File:
    folded, place = _folded(path), _place(path)
    if folded.startswith("\\"):
        return _File(folded, place, True)
    return _File("\\" + folded, place, bool(place.volume))


@dataclass(frozen=True)
class FileRecord:
    """The report's rows of files, folded once: what each draft's names are held against."""

    # Each path an act is stated of that counts for or against its name.
    acts: tuple[tuple[_File, FileAct], ...] = ()
    # The files listed as dropped or written, no act stated.
    listed: tuple[_File, ...] = ()
    # The files a process stated outside the sample's tree wrote or created.
    others: tuple[_File, ...] = ()
    # The file names written with one content in more than one folder.
    copied: frozenset[str] = frozenset()
    endings: AppendedEndings = field(default_factory=AppendedEndings)


def file_record(report: Any) -> FileRecord:
    """Read ``report``'s rows of files: a signature's indicators, the dropped and written files.

    A creation counts unless its process is stated outside the sample's tree;
    any other act only where its process is stated inside it.
    """
    from malspark.reporting.ledger_projection import marks_of

    dynamic = getattr(report, "dynamic", None)
    acts: list[tuple[_File, FileAct]] = []
    others: list[_File] = []
    for record in getattr(dynamic, "indicator_records", None) or ():
        side = record.sample_process_tree
        for act in record.file_acts:
            if (side is not False) if act == "created" else (side is True):
                acts.append((_file(record.value), act))
            elif act in ("created", "written") and side is False:
                others.append(_file(record.value))
    names: list[str] = []
    listed: list[_File] = []
    folders: dict[tuple[str, str, str], set[_Place]] = {}
    for row in getattr(dynamic, "file_operations", None) or ():
        if not isinstance(row, Mapping) or row.get("operation") != "write":
            continue
        paths = _paths_of(row)
        names.append(paths[0])
        if row.get("sample_process_tree") is False:
            others.extend(map(_file, paths))
            continue
        files = [_file(path) for path in paths]
        listed.extend(files)
        digest = str(row.get("sha256") or "").strip().lower()
        if not digest or digest == EMPTY_SHA256:
            continue
        for mark in marks_of(row):
            for one in files:
                folder, inside, name = one.place.path.rpartition("\\")
                if inside:  # a name alone says no folder
                    held = folders.setdefault((name, digest, mark.detonation), set())
                    held.add(_Place(one.place.volume, folder))
    # A sandbox that keeps the files it saw written names them twice.
    dropped = {one.place.path for one in listed}
    for path in getattr(dynamic, "listed_writes", None) or ():
        one = _file(path)
        listed.append(one)
        if one.place.path not in dropped:
            names.append(path)
    return FileRecord(
        acts=tuple(acts),
        listed=tuple(listed),
        others=tuple(others),
        copied=frozenset(name for (name, *_), places in folders.items() if _folders(places) > 1),
        endings=endings_of(names),
    )


def _acts_on(record: FileRecord, path: str, element: str) -> tuple[set[FileAct], bool]:
    """The acts recorded of the file ``path`` names, and whether it is listed as written.

    A path with its root is that file alone. A name without one is every file
    a rule over ``element`` (the end of a path) would match. A listed row
    without one is the file whose path ends so; words that a file was written
    list the one path they are said of.
    """
    this = _file(path)
    wanted = _folded(element)

    def _is_it(one: _File) -> bool:
        return _one_place(one.place, this.place) if this.whole else one.text.endswith(wanted)

    def _lists_it(one: _File) -> bool:
        return _is_it(one) or (not one.whole and this.text.endswith(one.text))

    acts = {act for one, act in record.acts if _is_it(one)}
    return acts, "written" in acts or any(map(_lists_it, record.listed))


def recorded_file_event(
    record: FileRecord, path: str, element: str, *, inside: bool = False
) -> bool:
    """Whether a run recorded the making of a file a rule over ``element`` would match.

    A creation, a sandbox's words that it was written, or a list of dropped or
    written files. ``element`` is the end of ``path``, or with ``inside`` a folder
    anywhere in a recorded path.
    """
    if inside:
        wanted = _folded(element)
        made = [one for one, act in record.acts if act in ("created", "written")]
        return any(wanted in one.text for one in (*made, *record.listed))
    acts, listed = _acts_on(record, path, element)
    return listed or "created" in acts


def written_by_another(record: FileRecord, path: str, element: str) -> bool:
    """Whether processes outside the sample's tree alone are recorded to have made the file."""
    acts, listed = _acts_on(record, path, element)
    return not acts and not listed and _acts_on(FileRecord(listed=record.others), path, element)[1]


def never_matched_on(report: Any, record: FileRecord, path: str) -> str:
    """Why no drafted rule matches on the file ``path`` names, or ``""``."""
    from malspark.reporting.platform_names import named_by_the_platform

    if named_by_the_platform(report, path):
        return PLATFORM_NAMED
    if not record.endings.differs(path):
        return ""
    # An ending none of the counted files carries may be the sample's own
    # choice, which a recorded creation says.
    if not record.endings.counts[record.endings.of(path)]:
        acts, _listed = _acts_on(record, path, "\\" + last_component(path))
        if "created" in acts:
            return ""
    return ENDING_DIFFERS


def left_out_of_file_events(report: Any, record: FileRecord, path: str, element: str) -> str:
    """Why a rule over the creation of files does not select the file ``path``, or ``""``.

    ``element`` is what the rule matches an event's path with, the end of
    ``path``. ``""`` wherever the record gives no reason.
    """
    why = never_matched_on(report, record, path)
    if why:
        return why
    acts, listed = _acts_on(record, path, element)
    if "created" in acts:
        return ""
    if record.endings.shares(path):
        return ENDING_APPENDED
    if listed and last_component(path).lower() in record.copied:
        return ""
    if "renamed" in acts:
        return RENAMED
    if "changed" in acts:
        return CHANGED
    return OPENED if "opened" in acts and not listed else ""


def seen_only_in_a_detonation(report: Any) -> Callable[[Any], bool]:
    """Whether only a detonation showed an IOC-table row's value, asked by row.

    So where every entry behind it is a sandbox's record of a run. A row that
    names no entry says it by its source: the sandbox's record brought it, or
    nothing tells where the value was read. The evidence index is read once.
    """
    from malspark.analysis.detonation_reads import own_detonation_read

    index = {entry.id: entry for entry in getattr(report, "evidence_index", None) or ()}

    def _asked(row: Any) -> bool:
        behind = [index[ref] for ref in getattr(row, "evidence_ids", None) or () if ref in index]
        if not behind:
            return bool(getattr(row, "source", None) == "sandbox")
        return all(entry.observed_in or own_detonation_read(entry) for entry in behind)

    return _asked


def counted_reasons(reasons: Iterable[str]) -> str:
    """``2 recorded as …; 1 named by …``: each reason once, with how many names it left out.

    A ``Counter`` of the reasons is read as its counts.
    """
    return "; ".join(f"{count} {why}" for why, count in Counter(reasons).items())
