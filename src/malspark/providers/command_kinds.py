"""The distinct command lines of a long process list, one example of each kind.

A process list can hold thousands of rows, most of them one command repeated
over many names. A reader of its first pages takes them for the whole, so the
process view (``sandbox_tools.sandbox_processes``) says beside a page what
every row holds. Two command lines are one kind where they have the same
program and the same options in the same order and differ only

* in a number (a time or a hexadecimal number too), or
* in a name, word or path at a place where more than :data:`FEW_VALUES`
  different ones stand among the lines of that form.

A place of few values keeps them apart: whether a word names a thing
(``stop <service>``) or a mode (``/SC ONCE``, ``/SC ONSTART``) cannot be read
from the word, and a mode has few values. What differs is counted, never
hidden: each kind says how many different lines it stands for.

Every line is the sample's text, read as data: one pass over it, linear in its
length.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

# How many different values one place may hold and still keep its lines apart.
FEW_VALUES = 8

# One argument as written: runs of quoted and unquoted text up to a space. An
# escaped quote neither opens nor closes; a quote left open runs to the end.
_TOKEN = re.compile(r'(?:\\"|"(?:\\"|[^"])*"?|[^\s"])+')
_NUMBER = re.compile(r"\d+(?::\d+){0,2}|\d+[.,]\d+|0x[0-9a-f]+", re.IGNORECASE)
# ``-name``, ``--name``, ``/name``, each with a value after ``=`` or ``:``.
_OPTION = re.compile(r"((?:--?|/)[^\s/\\=:]+[=:]?)(.*)", re.DOTALL)
_NAMED = re.compile(r"([A-Za-z_][\w.-]*=)(.*)", re.DOTALL)
_PATH_START = re.compile(r"[A-Za-z]:[\\/]|\\\\|/|[%$~][^\s\\/]*[\\/]")
_OPTION_INSIDE = re.compile(r"\s(?:-|/\w)")
_EXTENSION_END = re.compile(r"[\\/][^\\/\s]*\.\w{1,8}$")

_VALUE = "\0value"
_A_NUMBER = "\0number"


@dataclass(frozen=True)
class CommandKind:
    """One kind: its program, its first line, and the rows and different lines it stands for."""

    program: str
    example: str
    rows: tuple[int, ...]
    lines: int


def command_kinds(lines: Iterable[tuple[int, str]]) -> list[CommandKind]:
    """The kinds of ``(row, command line)``, in the order of each one's first row."""
    rows_of: dict[str, list[int]] = {}
    for row, line in lines:
        if line.strip():
            rows_of.setdefault(line, []).append(row)
    read = {line: _read(line) for line in rows_of}
    values: dict[tuple[str, ...], list[set[str]]] = {}
    for form, held in read.values():
        places = values.setdefault(form, [set() for _ in held])
        for place, value in zip(places, held, strict=True):
            if len(place) <= FEW_VALUES:
                place.add(value)
    grouped: dict[tuple[tuple[str, ...], tuple[str, ...]], list[str]] = {}
    for line, (form, held) in read.items():
        kept = tuple(
            value if len(place) <= FEW_VALUES else ""
            for place, value in zip(values[form], held, strict=True)
        )
        grouped.setdefault((form, kept), []).append(line)
    kinds = [
        CommandKind(
            program=form[0],
            example=alike[0],
            rows=tuple(sorted(row for line in alike for row in rows_of[line])),
            lines=len(alike),
        )
        for (form, _kept), alike in grouped.items()
    ]
    return sorted(kinds, key=lambda kind: kind.rows[0])


def _read(line: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """A line's form (its program, options and where values stand) and its values."""
    tokens = _TOKEN.findall(line)
    folder, program = _program(_bare(tokens[0]))
    form, held = [program, _VALUE], [folder]
    for part in _parts(tokens[1:]):
        if _NUMBER.fullmatch(part):
            form.append(_A_NUMBER)
            continue
        named = _OPTION.fullmatch(part) or _NAMED.fullmatch(part)
        # ``/usr/bin`` is a path and no option.
        if named is None or (named[2].startswith("/") and named[1][-1] not in "=:"):
            form.append(_VALUE)
            held.append(part.casefold())
            continue
        form.append(named[1].casefold())
        value = named[2].strip('"')
        if _NUMBER.fullmatch(value):
            form.append(_A_NUMBER)
        elif value:
            form.append(_VALUE)
            held.append(value.casefold())
    return tuple(form), tuple(held)


def _parts(tokens: list[str]) -> Iterator[str]:
    """The arguments; a quoted text that is no path as the words of a command of its own."""
    for token in tokens:
        part = _bare(token)
        words = part.split()
        if token[0] != '"' or len(words) < 2 or _is_path(part):
            yield part
            continue
        # The first word is what the text runs or names: it tells kinds apart.
        yield f"-\0{_bare(words[0])}"
        yield from (_bare(word) for word in words[1:])


def _is_path(text: str) -> bool:
    return bool(
        (_PATH_START.match(text) or _EXTENSION_END.search(text)) and not _OPTION_INSIDE.search(text)
    )


def _bare(token: str) -> str:
    """``token`` without the quotes around it, escaped ones too."""
    return token.strip().removeprefix("\\").strip('"').removesuffix("\\").strip('"') or token


def _program(path: str) -> tuple[str, str]:
    """The folder a program is started from and its name, without ``.exe``."""
    folded = path.casefold()
    cut = max(folded.rfind("\\"), folded.rfind("/")) + 1
    return folded[:cut], folded[cut:].removesuffix(".exe")
