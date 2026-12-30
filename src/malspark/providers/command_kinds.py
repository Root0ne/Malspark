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
_DIGITS = re.compile(r"\d+")
_SEPARATOR = re.compile(r"[\\/]")
# White space after a name with an extension: a program followed by words.
_WORDS_AFTER_A_FILE = re.compile(r"\.\w{1,8}[\"']?\s")
# What may stand after a command inside another's line: its end, or a shell's next command.
_COMMAND_END = re.compile(r"[\"')]{0,8}\s{0,8}(?:\Z|[&|;<>]|\d>)")
_OPTION_INSIDE = re.compile(r"\s(?:-|/\w)")
_EXTENSION_END = re.compile(r"[\\/][^\\/\s]*\.\w{1,8}$")

_VALUE = "\0value"
_A_NUMBER = "\0number"
_RUNS = "\0runs "


@dataclass(frozen=True)
class DifferingPlace:
    """A place where the lines of a kind differ: its first values and how many there are.

    ``counted_through``: every value there is a path alone or is written in
    digits alone (an IPv4 address too), so none of them is a name or a mode,
    nor a program followed by words (:func:`_counted_through`).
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


def hands_on(line: str, command: str, within: int) -> bool:
    """Whether ``line`` hands ``command`` on whole in its first ``within`` characters.

    After the line's own program stands the command's program, its folder and
    ``.exe`` aside, directly followed by the command's arguments and by nothing
    more of that command. Two folders that are both stated must be the same one.
    """
    first, own = _TOKEN.match(command := command.strip()), _TOKEN.match(line, 0, within)
    if first is None or own is None or own.end() >= within:
        return False
    folder, program = _program(_bare(first.group()))
    arguments = command[first.end() :].strip()
    if not program or len(arguments) > within:
        return False
    for end in _ends(line, arguments, program, own.end(), within):
        if not _COMMAND_END.match(line, end):
            continue
        before = line[own.end() : end - len(arguments)]
        if arguments and not before[-1:].isspace():
            continue
        named = before.rstrip().rstrip("\"'").casefold().removesuffix(".exe")
        if not named.endswith(program):
            continue
        stated = named[: -len(program)]
        if stated and not (stated[-1].isspace() or stated[-1] in "\\/\"'&|;(@"):
            continue
        if folder and stated[-1:] in ("\\", "/") and not stated.endswith(folder.casefold()):
            continue
        return True
    return False


def _ends(line: str, arguments: str, program: str, start: int, within: int) -> Iterator[int]:
    """Where ``arguments``, or ``program`` where there are none, ends in ``line``, each in turn.

    Arguments are looked for as the text they are: a pattern of their own for
    every command costs its compiling each time, once a list has more commands
    than ``re`` keeps patterns for.
    """
    if not arguments:
        named = re.compile(rf"{re.escape(program)}(?:\.exe)?", re.IGNORECASE)
        yield from (found.end() for found in named.finditer(line, start, within))
        return
    while (at := line.find(arguments, start, within)) >= 0:
        start = at + len(arguments)
        yield start


def _counted_through(values: Iterable[str]) -> bool:
    """Whether every value is a path alone or digits alone.

    A path with white space in it is one only where nothing can be a word
    after a program: no name with an extension stands before white space, its
    last part holds none, and the folders that hold some are the same in every
    value, numbers aside. What cannot be told from a command is no path.
    """
    spaced: set[tuple[str, ...]] = set()
    for value in values:
        if not _COUNTED.match(value):
            return False
        if not any(map(str.isspace, value)):
            continue
        *folders, last = _SEPARATOR.split(value)
        if _WORDS_AFTER_A_FILE.search(value) or any(map(str.isspace, last)):
            return False
        spaced.add(tuple(_DIGITS.sub("0", part) for part in folders if any(map(str.isspace, part))))
    return len(spaced) <= 1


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
            counted_through=_counted_through(place),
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
