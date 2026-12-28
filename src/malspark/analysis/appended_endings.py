"""The endings recorded files carry behind a complete file name: how many, and how alike.

Ransomware that renames what it encrypts puts an ending behind each file's
whole name (``report.docx.<ending>``). Whether every file gets the same one or
each its own decides what the ending is worth: one common to all is a sign of
the family, one of many matches no file on another machine. This module reads
that from the names of the recorded files alone, for every sandbox alike.

An ending is appended where it stands behind a complete name of a known file
type and is no file type itself (:func:`appended_ending`): ``archive.tar.gz``
ends in a type, ``lib.so.1`` in a version and ``Vendor.Service.Helper`` is one
dotted name. A few files say nothing yet (:data:`DECIDING_FILES`). Linear in
the names.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field

# The line's key in an answer that lists the files.
APPENDED_ENDINGS_KEY = "appended_endings"
# How many files must carry an appended ending before the record says that the
# run appended them, and how many different ones before each file has its own.
# Software leaves a few such names itself (a template, a copy per host, a part
# of a download); what renames files takes every one it reaches.
DECIDING_FILES = 10
# What a sentence names of an ending: whole up to this length, plain characters only.
_SHOWN_RE = re.compile(r"[A-Za-z0-9_-]{1,32}")
# File types beside those ``ledger_projection.FILE_LABELS`` names: documents,
# images, media, sources and data, and the extensions software itself writes
# behind a complete file name.
_ORDINARY = frozenset(
    """
    7zip accdb appx asc aspx avi back backup bmp bz2 cache cat cer class config cpp crt csproj css
    csv dotx dwg emf eml eot epub flac h ico java jpeg jsx key kt less lib lock lua m4a manifest
    map mdb mdf mkv msg msix msp mui mum node nupkg obj odp ods odt old one orig ost otf p12 pak
    part pdb pem pf pfx plist potx pps ppsx pri properties psd pst pub py3 rb reg resx rll rtx sav
    scss sig sln sql sst svg swp sxw tgz tif tiff tlb toml ts tsx ttf tsv url vdi vhd vhdx vmdk
    vsdx wasm wav wbk webm webp wim wma wmf wmv woff woff2 wpd wps xaml xlsb xlt xltx xps xsd xsl
    xz yaml yml zst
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
    # Digits alone count something: a version, a part, a rotated log.
    if folded in FILE_LABELS or folded in _ORDINARY or folded.isdigit():
        return ""
    known = extension.lower()
    return folded if known in FILE_LABELS or known in _ORDINARY else ""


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
        """Whether ``name`` carries an appended ending in a run that gave its files different ones.

        True where :data:`DECIDING_FILES` different endings or more were
        counted and none stands on more than half of the files that carry one.
        """
        return (
            bool(appended_ending(name))
            and len(self.counts) >= DECIDING_FILES
            and self.most * 2 <= self.carrying
        )

    def shares(self, name: str) -> bool:
        """Whether ``name`` carries an ending :data:`DECIDING_FILES` files or more carry."""
        return self.counts[appended_ending(name)] >= DECIDING_FILES

    def sentence(self) -> str:
        """The endings in one line, ``""`` below :data:`DECIDING_FILES` carriers."""
        if self.carrying < DECIDING_FILES:
            return ""
        said = (
            f"{self.carrying} of the {self.files} files listed carry an ending appended to a "
            "complete file name"
        )
        if len(self.counts) == 1:
            ending = next(iter(self.counts))
            named = f" (.{ending})" if _SHOWN_RE.fullmatch(ending) else ""
            return f"{said}: one ending{named}, common to all of them"
        on = "one file" if self.most == 1 else f"{self.most} files"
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
