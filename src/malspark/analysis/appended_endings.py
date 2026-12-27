"""The endings recorded files carry behind a complete file name: how many, and how alike.

Ransomware that renames what it encrypts puts an ending behind each file's
whole name (``report.docx.<ending>``). Whether every file gets the same one or
each its own decides what the ending is worth: one common to all is a sign of
the family, one of many matches no file on another machine. This module reads
that from the names of the recorded files alone, for every sandbox alike.

An ending is appended where it stands behind a name that already has an
extension of its own (:func:`appended_ending`). An ordinary file type's
extension is not one (``setup.exe.log``, ``archive.tar.gz``): software writes
such names itself. Linear in the names.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field

# The line's key in an answer that lists the files.
APPENDED_ENDINGS_KEY = "appended_endings"
# An extension of a name's own: short, letters and digits, one letter at least.
_EXTENSION_RE = re.compile(r"(?=[0-9]*[A-Za-z])[A-Za-z0-9]{1,10}")
# What a sentence names of an ending: whole up to this length, plain characters only.
_SHOWN_RE = re.compile(r"[A-Za-z0-9_-]{1,32}")
# File types beside those ``ledger_projection.FILE_LABELS`` names, and the
# extensions software itself writes behind a complete file name.
_ORDINARY = frozenset(
    """
    appx asc aspx cache cat config css csv eot ico jpeg js manifest map msix msp mui mum node old
    orig otf pak pf pri sig sst svg ts ttf url wasm webp woff woff2 xaml yaml yml
    """.split()
)


def last_component(path: str) -> str:
    """The file name a path ends in, in either separator, without a trailing one."""
    return path.strip().replace("\\", "/").rstrip("/").rpartition("/")[2]


def appended_ending(name: str) -> str:
    """The ending ``name`` carries behind a complete file name, lower case, or ``""``."""
    from malspark.reporting.ledger_projection import FILE_LABELS

    whole, dot, ending = last_component(name).rpartition(".")
    stem, inner_dot, extension = whole.rpartition(".")
    if not dot or not inner_dot or not stem or not ending:
        return ""
    folded = ending.lower()
    if folded in FILE_LABELS or folded in _ORDINARY:
        return ""
    return folded if _EXTENSION_RE.fullmatch(extension) else ""


@dataclass(frozen=True)
class AppendedEndings:
    """How many of ``files`` recorded files carry each appended ending."""

    files: int = 0
    counts: Counter[str] = field(default_factory=Counter)

    @property
    def carrying(self) -> int:
        return sum(self.counts.values())

    @property
    def most(self) -> int:
        return max(self.counts.values(), default=0)

    def differs(self, name: str) -> bool:
        """Whether ``name`` carries one of several endings, none of them the rule for its files.

        True where the files carry more than one ending and no more than half
        of them the one of ``name``.
        """
        ending = appended_ending(name)
        return bool(ending) and len(self.counts) > 1 and self.counts[ending] * 2 <= self.carrying

    def sentence(self) -> str:
        """The endings in one line, ``""`` where fewer than two files carry one."""
        if self.carrying < 2:
            return ""
        said = (
            f"{self.carrying} of the {self.files} files listed carry an ending appended to a "
            "complete file name"
        )
        if len(self.counts) == 1:
            ending = next(iter(self.counts))
            named = f" (.{ending})" if _SHOWN_RE.fullmatch(ending) else ""
            return f"{said}: one ending{named}, common to all of them"
        on = f"{self.most} files" if self.most > 1 else "one file"
        said += f": {len(self.counts)} different endings, the most frequent on {on}"
        if self.most * 2 <= self.carrying:
            said += ", so no one ending is common to the files"
        return said


def endings_of(names: Iterable[str]) -> AppendedEndings:
    """The appended endings of the recorded files ``names``, one name per row."""
    files = 0
    counts: Counter[str] = Counter()
    for name in names:
        files += 1
        ending = appended_ending(name)
        if ending:
            counts[ending] += 1
    return AppendedEndings(files, counts)
