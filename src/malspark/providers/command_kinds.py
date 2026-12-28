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
from the word, and a mode has few values. The word may as well be the command
itself (``net <verb>``, ``sudo <tool>``), so what differs is said, never
hidden: each kind counts the different lines it stands for and gives the first
values of each place they differ in, with their number.

A quoted text of several words is a command of its own, whose program is told
by its name as the line's own program is, whatever folder either starts from.

Every line is the sample's text, read as data: one pass over it, linear in its
length.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from itertools import islice

# How many different values one place may hold and still keep its lines apart.
FEW_VALUES = 8

# One argument as written: runs of quoted and unquoted text up to a space. An
# escaped quote neither opens nor closes; a quote left open runs to the end. The
# repeats are possessive: no match needs a way back, and keeping one for every
# character costs hundreds of megabytes on a line of millions.
_TOKEN = re.compile(r'(?:\\"|"(?:\\"|[^"])*+"?|[^\s"\\]++|\\)++')
_NUMBER = re.compile(r"\d+(?::\d+){0,2}|\d+[.,]\d+|0x[0-9a-f]+", re.IGNORECASE)
# ``-name``, ``--name``, ``/name``, each with a value after ``=`` or ``:``.
_OPTION = re.compile(r"((?:--?|/)[^\s/\\=:]+[=:]?)(.*)", re.DOTALL)
_NAMED = re.compile(r"([A-Za-z_][\w.-]*=)(.*)", re.DOTALL)
_PATH_START = re.compile(r"[A-Za-z]:[\\/]|\\\\|/|[%$~][^\s\\/]*[\\/]")
# A path, a host's too (``\\host``, held without its first backslash), or digits alone.
_COUNTED = re.compile(rf"{_PATH_START.pattern}|\\|\d[\d.]*\Z")
_OPTION_INSIDE = re.compile(r"\s(?:-|/\w)")
_EXTENSION_END = re.compile(r"[\\/][^\\/\s]*\.\w{1,8}$")

_VALUE = "\0value"
_A_NUMBER = "\0number"
_RUNS = "\0runs "


@dataclass(frozen=True)
class DifferingPlace:
    """A place where the lines of a kind differ: its first values and how many there are.

    ``counted_through``: every value there is a path or is written in digits
    alone (an IPv4 address too), so none of them is a name or a mode.
    """

    values: tuple[str, ...]
    different: int
    counted_through: bool = field(default=False, compare=False)


@dataclass(frozen=True)
class CommandKind:
    """One kind: its program, its first line, the rows and different lines it stands for.

    ``differs_in``: the places of names, words and paths its lines differ in.
    """

    program: str
    example: str
    rows: tuple[int, ...]
    lines: int
    differs_in: tuple[DifferingPlace, ...] = ()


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
                place.add(value.casefold())
    grouped: dict[tuple[tuple[str, ...], tuple[str, ...]], list[str]] = {}
    for line, (form, held) in read.items():
        kept = tuple(
            value.casefold() if len(place) <= FEW_VALUES else ""
            for place, value in zip(values[form], held, strict=True)
        )
        grouped.setdefault((form, kept), []).append(line)
    kinds = [
        CommandKind(
            program=form[0],
            example=alike[0],
            rows=tuple(sorted(row for line in alike for row in rows_of[line])),
            lines=len(alike),
            differs_in=_differing(read[line][1] for line in alike),
        )
        for (form, _kept), alike in grouped.items()
    ]
    return sorted(kinds, key=lambda kind: kind.rows[0])


def arguments_of(line: str) -> str:
    """What a command line hands its program: the line after its first argument."""
    first = _TOKEN.match(line := line.strip())
    return line[first.end() :].strip() if first else ""


def _differing(lines: Iterable[tuple[str, ...]]) -> tuple[DifferingPlace, ...]:
    """The places at which the values of ``lines``, all of one form, are not all the same."""
    places: list[dict[str, str]] = []
    for held in lines:
        places = places or [{} for _ in held]
        for place, value in zip(places, held, strict=True):
            place.setdefault(value.casefold(), value)
    return tuple(
        DifferingPlace(
            values=tuple(islice(place.values(), FEW_VALUES)),
            different=len(place),
            counted_through=all(_COUNTED.match(value) for value in place),
        )
        for place in places
        if len(place) > 1
    )


def _read(line: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """A line's form (its program, options and where values stand) and its values."""
    tokens = _TOKEN.findall(line)
    folder, program = _program(_bare(tokens[0]))
    form, held = [program, _VALUE], [folder]
    for part, runs in _parts(tokens[1:]):
        if runs:
            folder, program = _program(part)
            form += [_RUNS + program, _VALUE]
            held.append(folder)
            continue
        if _NUMBER.fullmatch(part):
            form.append(_A_NUMBER)
            continue
        named = _OPTION.fullmatch(part) or _NAMED.fullmatch(part)
        # ``/usr/bin`` is a path and no option.
        if named is None or (named[2].startswith("/") and named[1][-1] not in "=:"):
            form.append(_VALUE)
            held.append(part)
            continue
        form.append(named[1].casefold())
        value = named[2].strip('"')
        if _NUMBER.fullmatch(value):
            form.append(_A_NUMBER)
        elif value:
            form.append(_VALUE)
            held.append(value)
    return tuple(form), tuple(held)


def _parts(tokens: list[str]) -> Iterator[tuple[str, bool]]:
    """The arguments, each with whether it is the program of a command of its own.

    A quoted text of several words that is no path is read as such a command.
    """
    for token in tokens:
        part = _bare(token)
        words = part.split()
        if token[0] != '"' or len(words) < 2 or _is_path(part):
            yield part, False
            continue
        yield _bare(words[0]), True
        yield from ((_bare(word), False) for word in words[1:])


def _is_path(text: str) -> bool:
    return bool(
        (_PATH_START.match(text) or _EXTENSION_END.search(text)) and not _OPTION_INSIDE.search(text)
    )


def _bare(token: str) -> str:
    """``token`` without the quotes around it, escaped ones too."""
    return token.strip().removeprefix("\\").strip('"').removesuffix("\\").strip('"') or token


def _program(path: str) -> tuple[str, str]:
    """The folder a program is started from and its name in lower case, without ``.exe``."""
    cut = max(path.rfind("\\"), path.rfind("/")) + 1
    return path[:cut], path[cut:].casefold().removesuffix(".exe")
