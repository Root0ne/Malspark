"""The endings recorded files carry behind a complete file name: how many, and how alike.

Ransomware that renames what it encrypts puts an ending behind each file's
whole name (``report.docx.<ending>``). Whether every file gets the same one or
each its own decides what the ending is worth: one common to all is a sign of
the family, one of many matches no file on another machine. This module reads
that from the names of the recorded files alone, for every sandbox alike.

An ending is appended where it stands behind a complete name of a known file
type and is no file type itself (:func:`appended_ending`): ``archive.tar.gz``
ends in a type, ``lib.so.1`` in a version and ``Vendor.Service.Helper`` is one
dotted name. No list of types is complete, so the names are read twice
(:func:`endings_of`): behind a type no list knows, an ending the first reading
found is appended too, and so is one written like them where the files got
different ones. A few files say nothing yet (:data:`DECIDING_FILES`). Linear in
the names.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace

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
    csv dotx dwg emf eml eot epub flac h ico java jpeg jsx kt less lib lua m4a manifest map mdb mdf
    mkv msg msix msp mui mum node nupkg obj odp ods odt one orig ost otf p12 pak pdb pem pf pfx
    plist potx pps ppsx pri properties psd pst pub py3 rb reg resx rll rtx sav scss sig sln sql sst
    svg swp sxw tgz tif tiff tlb toml ts tsx ttf tsv url vdi vhd vhdx vmdk vsdx wasm wav wbk webm
    webp wim wma wmf wmv woff woff2 wpd wps xaml xlsb xlt xltx xps xsd xsl xz yaml yml zst
    """.split()
)
# Types behind a stem, and behind a complete name an ending like any other:
# what renames files uses them too, so the files that carry one decide.
_APPENDED_TOO = frozenset({"key", "lock", "old", "part"})


def last_component(path: str) -> str:
    """The file name a path ends in, in either separator, without a trailing one."""
    return path.strip().replace("\\", "/").rstrip("/").rpartition("/")[2]


def _extensions(name: str) -> tuple[str, str]:
    """The last two extensions of the file ``name`` as written, or two empty ones."""
    whole, _, ending = last_component(name).rpartition(".")
    stem, _, extension = whole.rpartition(".")
    return (extension, ending) if stem and extension and ending else ("", "")


def _is_type(extension: str) -> bool:
    from malspark.reporting.ledger_projection import FILE_LABELS

    return extension.lower() in FILE_LABELS or extension.lower() in _ORDINARY


def appended_ending(name: str) -> str:
    """The ending ``name`` carries behind a complete name of a known type, lower case, or ``""``."""
    extension, ending = _extensions(name)
    # Digits alone count something: a version, a part, a rotated log.
    if _is_type(ending) or ending.isdigit():
        return ""
    known = _is_type(extension) or extension.lower() in _APPENDED_TOO
    return ending.lower() if known else ""


def _form(name: str) -> tuple[int, bool, bool]:
    """What the endings one program makes up share, read off that of ``name``: their length, and
    whether they hold digits and capitals."""
    _, ending = _extensions(name)
    return len(ending), any(map(str.isdigit, ending)), any(map(str.isupper, ending))


@dataclass(frozen=True)
class AppendedEndings:
    """How many of ``files`` recorded files carry each appended ending."""

    files: int = 0
    counts: Counter[str] = field(default_factory=Counter)
    # The forms of the endings behind a known type, where the files got different ones.
    forms: frozenset[tuple[int, bool, bool]] = frozenset()

    @property
    def carrying(self) -> int:
        return sum(self.counts.values())

    @property
    def most(self) -> int:
        return max(self.counts.values(), default=0)

    @property
    def none_common(self) -> bool:
        """Whether the run gave its files different ones.

        True where :data:`DECIDING_FILES` different endings or more were
        counted and none stands on more than half of the files that carry one.
        """
        return len(self.counts) >= DECIDING_FILES and self.most * 2 <= self.carrying

    def of(self, name: str) -> str:
        """The appended ending ``name`` carries, read beside these files, or ``""``.

        Whatever stands before it, one of theirs is one and so is, where each
        file may have its own, one of their form (:func:`_form`): digits alone
        too, since an ending made up at random may hold nothing else.
        """
        _, ending = _extensions(name)
        folded = ending.lower()
        if folded in self.counts or (_form(name) in self.forms and not _is_type(ending)):
            return folded
        return appended_ending(name)

    def differs(self, name: str) -> bool:
        """Whether ``name`` carries an appended ending, and the files got different ones."""
        return self.none_common and bool(self.of(name))

    def shares(self, name: str) -> bool:
        """Whether ``name`` carries an ending :data:`DECIDING_FILES` files or more carry."""
        return self.counts[self.of(name)] >= DECIDING_FILES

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
    """The appended endings of the recorded files ``names``, one name per row.

    The endings behind a known type say what the run appends; then every name
    is read beside them (:meth:`AppendedEndings.of`).
    """
    listed = list(names)

    def _counted(ending_of: Callable[[str], str]) -> Counter[str]:
        return Counter(ending for name in listed if (ending := ending_of(name)))

    first = AppendedEndings(len(listed), _counted(appended_ending))
    if first.none_common:
        first = replace(first, forms=frozenset(_form(n) for n in listed if appended_ending(n)))
    return replace(first, counts=_counted(first.of))
