"""The files a run recorded as written that stand out and whose digest no analyst named.

The publish rule takes a file the sandbox recorded only as an indicator the judge
names, and a digest no analyst wrote never comes before the judge, also where one
wrote the file's name. Most such files say nothing: a run of ransomware writes
hundreds. Two facts of the record
tell the others apart, and only those are offered:

* one content was written into several folders, which no document of the
  machine is;
* the name is a whole text of the program's own code, or the last part of one.

The offer asks nothing and forces nothing. A run without such a file has no
block. Linear in the rows and in the texts searched.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from malspark.analysis.appended_endings import endings_of, last_component

__all__ = ["OFFERED", "outstanding_files_block"]

# How many files are offered; the rest are counted.
OFFERED = 8
# How much of one path a line shows.
_PATH_CHARS = 200

HEAD = "=== WRITTEN FILES WHOSE DIGEST NO ANALYST NAMED ==="
INTRO = (
    "The sandbox recorded these files as written, and each stands out for the reason given. "
    "An Indicator may name one by its digest or its name where it marks this sample; none of "
    "them needs one."
)
SEVERAL_FOLDERS = "the same content in {count} folders"
NAME_IN_CODE = "its name is a text of the program's own code"
LEFT_OUT = "{count} more such {files} not listed here; the first of them is in {entry}."
LEFT_OUT_UNLISTED = "{count} more such {files} not listed here."


def folder_of(path: str) -> str:
    """The folder a path names its file in, as it is written, ``""`` for none."""
    return path[: max(path.rfind("\\"), path.rfind("/"), 0)]


def _folder(path: str) -> str:
    return folder_of(path).replace("/", "\\").lower()


def _names_in_code(entries: Iterable[Any]) -> frozenset[str]:
    """The last part of each whole text the program's own functions alone refer to, folded."""
    from malspark.reporting.own_texts import own_rows

    names = (last_component(t).strip().lower() for r in own_rows(entries).texts.values() for t in r)
    return frozenset(name for name in names if "." in name)


def _entry_of(entries: Iterable[Any], digest: str) -> str:
    """The first entry whose answer holds ``digest``, or ``""``."""
    for entry in entries:
        if digest in str(getattr(entry, "output", "") or "").lower() or digest in str(
            getattr(entry, "structured", "") or ""
        ):
            return str(getattr(entry, "id", "") or "")
    return ""


def outstanding_files_block(
    file_operations: Iterable[Any], entries: Iterable[Any], said: Iterable[str]
) -> str:
    """The block that offers the judge these files, or ``""`` where there is none.

    ``said`` are the analysts' reports and claims: a digest one of them writes was
    named. A file a process outside the sample's tree
    wrote, an empty one, and one whose name ends as many of the run's files do
    (a document the sample encrypted) are no candidates.
    """
    from malspark.reporting.file_acts import EMPTY_SHA256
    from malspark.tools.artefact_index import sample_text

    held = list(entries)
    paths: dict[str, list[str]] = {}
    for row in file_operations:
        if not isinstance(row, Mapping) or row.get("operation") != "write":
            continue
        digest = str(row.get("sha256") or "").strip().lower()
        if not digest or digest == EMPTY_SHA256 or row.get("sample_process_tree") is False:
            continue
        stated = row.get("path")
        for path in stated if isinstance(stated, list) else [stated or row.get("name")]:
            if isinstance(path, str) and path:
                paths.setdefault(digest, []).append(path)
    if not paths:
        return ""
    endings = endings_of([path for each in paths.values() for path in each])
    in_code = _names_in_code(held)
    text = "\n".join(said).lower()
    found: list[tuple[int, str, str, str]] = []
    for digest, each in paths.items():
        folders = len({_folder(path) for path in each if _folder(path)})
        named = next((p for p in each if last_component(p).lower() in in_code), "")
        if folders < 2 and not named:
            continue
        if digest in text:
            continue
        shown = named or each[0]
        if not named and (endings.shares(shown) or endings.differs(shown)):
            continue
        why = [SEVERAL_FOLDERS.format(count=folders)] if folders > 1 else []
        why += [NAME_IN_CODE] if named else []
        found.append((folders, digest, shown, " and ".join(why)))
    if not found:
        return ""
    # A name of the code first, then the content in the most folders.
    found.sort(key=lambda one: (NAME_IN_CODE not in one[3], -one[0]))
    lines = [HEAD, INTRO]
    for _folders, digest, path, reason in found[:OFFERED]:
        entry = _entry_of(held, digest)
        lines.append(
            f"- {sample_text(path[-_PATH_CHARS:])}, SHA-256 {digest}"
            f"{f' ({entry})' if entry else ''}: {reason}"
        )
    rest = len(found) - OFFERED
    if rest > 0:
        entry = _entry_of(held, found[OFFERED][1])
        words = LEFT_OUT if entry else LEFT_OUT_UNLISTED
        files = "file is" if rest == 1 else "files are"
        lines.append(words.format(count=rest, files=files, entry=entry))
    return "\n".join(lines)
