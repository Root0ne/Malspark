"""What the whole commands of the program's own code say, told where it is asked or written.

``own_commands`` reads the commands the program's own functions hand to a call. An analyst who
is shown only the texts of such a function calls a creation "a string-level lead"; a writer who
meets a value of a command built for another host tells it as seen in a run. This module
says the same reading to each of them:

* :func:`pack_line` — a line of the pack, so to the analysts, the judge and the writers: what
  the code creates by whole commands, whether the command names another host, and which of
  the names and values no command line of a run holds;
* :func:`claimed_commands` — beside a technique the judge is asked about, the commands its
  claims speak of;
* :func:`command_facts` — for the question whether the report's passages agree, one fact for
  each such name or value a passage writes.

What a run did not run is said only of the runs' process lists, by the entries that hold
them, and only where every detonation with a process list has one the ledger holds whole. A
value is one a named parameter takes (``-ExclusionPath C:\\Store``): a path from its drive, a
share or a URL. It counts as run where one command line holds the parameter and the value,
in whatever order, so that a doubt is never said as an absence. Left out, and not said: a value
behind a switch of one or two letters, one written in part, and a command whose program was not
read. Linear in the commands and, for each name and value, in the runs' distinct lines.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from typing import Any

from malspark.analysis.launch_in_code import _PLACE
from malspark.reporting.absence_answers import carries_negation
from malspark.reporting.own_commands import _GAP, REGISTRY, CodeCommand, commands_held, task_name
from malspark.schemas.evidence import entry_ids_in

__all__ = [
    "ELSEWHERE",
    "CommandFact",
    "OwnCommandWords",
    "claimed_commands",
    "command_facts",
    "pack_line",
]

ELSEWHERE = "on another host, which the command names"
# How many names, and how many values, a line lists; how many commands stand beside a
# technique, and how much of one is written.
NAMES_SHOWN = 12
VALUES_SHOWN = 6
CALLS_SHOWN = 3
BESIDE_A_TECHNIQUE = 3
COMMAND_CHARS = 160
COMMAND_IN_A_FACT = 90

# A parameter with a name of its own and the value behind it, inside a script's text.
_PARAMETER = r"(?<![\w-])(-[a-z]{5,40})"
_TAKES_RE = re.compile(
    _PARAMETER + r"(?:\s{1,8}|[:=])(?:'([^'\0]*)'|\"([^\"\0]*)\"|([^\s'\"\0;,|&)}]+)(?!\0))",
    re.IGNORECASE,
)
_ENDS_ON_PARAMETER_RE = re.compile(_PARAMETER + r"$", re.IGNORECASE)
_BEFORE = r"(?<![^\s\"'`=:(\[{,;|<>])"
_AFTER = r"(?![^\s\"'`)\]},;|<>])"


@dataclass(frozen=True)
class CommandFact:
    """One name or value of the code's commands that no command line of a run holds, or that
    the code creates on another host alone: as the agreement question states it."""

    value: str
    parameter: str
    text: str
    qualifier: str
    cites: tuple[str, ...]

    def named_in(self, sentence: str) -> bool:
        """Whether ``sentence`` writes the value, with a word of the parameter that takes it,
        and does not tell it of the code: it denies something, or does not cite the index."""
        if self.cites[0] in entry_ids_in(sentence) and not carries_negation(sentence):
            return False
        if not _written(self.value.lower()).search(sentence.lower()):
            return False
        said = sentence.lower()
        return not self.parameter or any(stem in said for stem in _stems(self.parameter))


@dataclass(frozen=True)
class _Held:
    """A name created or a value handed over, with the commands that hold it."""

    kind: str
    value: str
    commands: tuple[CodeCommand, ...]
    parameter: str = ""
    # Whether a run's command line holds it; ``None`` where that is not known.
    ran: bool | None = None

    @property
    def elsewhere(self) -> bool:
        return all(command.elsewhere for command in self.commands)


def _written(value: str) -> re.Pattern[str]:
    """``value`` standing whole in a text, a folder with or without its last mark."""
    bare = value.rstrip("\\") or value
    return re.compile(f"{_BEFORE}\\\\?{re.escape(bare)}\\\\?{_AFTER}")


def _stems(parameter: str) -> list[str]:
    """The first letters of the long words of a parameter's name (``-ExclusionPath``:
    ``exclu``), by which a sentence speaks of it."""
    words = re.findall(r"[A-Z]?[a-z]+", parameter)
    return [word[:5].lower() for word in words if len(word) > 4] or [parameter[1:].lower()]


class OwnCommandWords:
    """The names and values of the code's commands, each asked of the runs' command lines."""

    def __init__(self, entries: Iterable[Any]) -> None:
        held = list(entries)
        self.entry, self.commands = commands_held(held)
        self._lists, lines = _runs_lines(held) if self.commands else ((), ())
        self.lists = self._lists
        self._lines = lines
        self._names = _names_of(held)
        names: dict[tuple[str, str], list[CodeCommand]] = {}
        values: dict[tuple[str, str], list[CodeCommand]] = {}
        spelled: dict[tuple[str, str], tuple[str, str]] = {}
        for command in self.commands:
            if command.creates is not None:
                kind, name = command.creates
                if kind == REGISTRY and command.writes is not None:
                    name = command.writes[1] or name
                key = (kind, task_name(name))
                spelled.setdefault(key, (kind, name.strip("\\")))
                names.setdefault(key, []).append(command)
            for parameter, value in dict.fromkeys(_values(command)):
                key = (parameter.lower(), value.lower().rstrip("\\"))
                spelled.setdefault(key, (parameter, value))
                values.setdefault(key, []).append(command)
        self.names = [
            _Held(*spelled[key], tuple(of), ran=self._ran(spelled[key][1]))
            for key, of in names.items()
        ]
        self.values = [
            _Held("value", spelled[key][1], tuple(of), spelled[key][0], self._ran(*key[::-1]))
            for key, of in values.items()
        ]

    def _ran(self, value: str, parameter: str = "") -> bool | None:
        if not self._lists:
            return None
        whole, bare = _written(value.lower()), value.lower().rstrip("\\")
        return any(
            bare in line and parameter in line and whole.search(line) for line in self._lines
        )

    def at(self, commands: Sequence[CodeCommand]) -> str:
        """Where commands stand: the calls, or the function whose text holds one."""
        places = list(
            dict.fromkeys(hex(c.call if c.call is not None else c.function) for c in commands)
        )
        more = len(places) - CALLS_SHOWN
        return ", ".join(places[:CALLS_SHOWN]) + (f" and {more} more" if more > 0 else "")

    def function(self, commands: Sequence[CodeCommand]) -> str:
        """The functions commands stand in, by name and address."""
        from malspark.analysis.launch_in_code import _functions_named

        found = dict.fromkeys(command.function for command in commands)
        return _functions_named((at, self._names.get(at, "")) for at in found)

    def in_no_run(self) -> str:
        return f"no command line of the runs' process lists ({', '.join(self.lists)})"


def _names_of(entries: list[Any]) -> dict[int, str]:
    from malspark.analysis.program_map import program_map

    return dict(program_map(entries).names)


def _values(command: CodeCommand) -> Iterator[tuple[str, str]]:
    """The places the named parameters of ``command`` take, each with its parameter."""
    for word, behind in zip(command.words, (*command.words, "")[1:], strict=True):
        found = [(m[1], m[2] or m[3] or m[4] or "") for m in _TAKES_RE.finditer(word)]
        last = _ENDS_ON_PARAMETER_RE.search(word)
        if last is not None:
            found.append((last[1], behind))
        for parameter, value in found:
            text = value.strip().strip("\"'")
            if _GAP not in text and "\n" not in text and _PLACE.fullmatch(text):
                yield parameter, text


def _runs_lines(entries: Iterable[Any]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """The entries that hold a run's whole process list and the distinct command lines of them
    all, lower case; nothing where a detonation has only a part of one.

    A list is whole where its answer states how many rows there are and holds as many
    (``total``), and was not cut."""
    from malspark.reporting.recorded_events import _with_decoded
    from malspark.reporting.stated_host_values import recorded_command_lines
    from malspark.schemas.evidence import read_text

    lines: dict[str, None] = {}
    whole: dict[str, str] = {}
    seen: set[str] = set()
    for entry in entries:
        text = read_text(entry) if getattr(entry, "ok", True) else ""
        if "pid" not in text.lower():
            continue
        recorded = recorded_command_lines(text)
        if not recorded:
            continue
        data = getattr(entry, "structured", None)
        data = data if isinstance(data, dict) else {}
        run = str(data.get("detonation") or "")
        seen.add(run)
        rows = max((len(held) for held in data.values() if isinstance(held, list)), default=0)
        if data.get("total") == rows and not getattr(entry, "truncated", False):
            whole.setdefault(run, str(getattr(entry, "id", "") or ""))
        lines.update(dict.fromkeys(_with_decoded(row.line) for row in recorded))
    return (tuple(whole.values()), tuple(lines)) if seen and seen == set(whole) else ((), ())


def _safe(text: str) -> str:
    """A command's or a value's text on one line, inert, what was not read written ``…``."""
    from malspark.reporting.detonation_marks import launch_text

    return launch_text(" ".join(text.replace(_GAP, "…").split()))


def command_text(command: CodeCommand, room: int = COMMAND_CHARS) -> str:
    """A command as its words were handed over, cut at ``room`` characters."""
    from malspark.utils.marked_cut import marked_cut

    return marked_cut(_safe(" ".join([command.program, *command.words])), room)


def _listed(held: Sequence[_Held], words: OwnCommandWords) -> str:
    """Names with the calls that create them, by kind."""
    shown = held[:NAMES_SHOWN]
    parts = []
    for kind in dict.fromkeys(one.kind for one in shown):
        of = [one for one in shown if one.kind == kind]
        said = ", ".join(f"{_safe(one.value)} ({words.at(one.commands)})" for one in of)
        parts.append(f"{kind}{'s' if len(of) > 1 else ''} {said}")
    more = len(held) - len(shown)
    return "; ".join(parts) + (f"; {more} more" if more else "")


def pack_line(entries: Iterable[Any]) -> str:
    """The pack's line on the program's own whole commands; ``""`` where it holds none that
    creates a task, a service or a registry value, and no value no run holds."""
    words = OwnCommandWords(entries)
    there = [one for one in words.names if one.elsewhere]
    here = [one for one in words.names if not one.elsewhere]
    absent = [one for one in words.values if one.ran is False]
    parts = []
    if there:
        of = [command for one in there for command in one.commands]
        parts.append(f"{ELSEWHERE}: {_listed(there, words)}, in {words.function(of)}")
    if here:
        parts.append(f"with no other host named: {_listed(here, words)}")
    said = []
    if parts:
        said.append(
            "whole commands the program's own code hands to a call (read at the call's address, "
            "not strings alone) create, " + "; ".join(parts)
        )
    unrun = [_safe(one.value) for one in words.names if one.ran is False]
    if unrun:
        more = f" and {len(unrun) - NAMES_SHOWN} more" if len(unrun) > NAMES_SHOWN else ""
        said.append(f"{words.in_no_run()} names {', '.join(unrun[:NAMES_SHOWN])}{more}")
    said.extend(_value_said(one, words) for one in absent[:VALUES_SHOWN])
    if len(absent) > VALUES_SHOWN:
        said.append(f"so do {len(absent) - VALUES_SHOWN} more such values")
    return f"[{words.entry}] {'. '.join(_opened(part) for part in said)}." if said else ""


def _opened(text: str) -> str:
    return text[:1].upper() + text[1:]


def _value_said(one: _Held, words: OwnCommandWords) -> str:
    """That a value stands in the code's commands and in none a run recorded."""
    where = f", to run {ELSEWHERE}" if one.elsewhere else ""
    return (
        f"`{one.parameter} {_safe(one.value)}` stands in commands of the program's own code"
        f"{where} (call at {words.at(one.commands)}), and {words.in_no_run()} holds it"
    )


def claimed_commands(words: OwnCommandWords, claims: Sequence[str]) -> list[str]:
    """The commands the ``claims`` of a technique speak of, as the question on it shows them.

    One is spoken of where a claim writes its program and the function it stands in, or the
    name it creates; those that share the most words with the claims come first.
    """
    said = {word.lower() for claim in claims for word in re.findall(r"[\w$.-]+", claim)}
    ranked = []
    for order, command in enumerate(words.commands):
        made = task_name(command.creates[1]) if command.creates is not None else ""
        name = words._names.get(command.function, "").lower()
        at = f"{command.function:x}"
        cited = name in said or any(word.endswith(at) for word in said)
        if not (made in said or (cited and command.program in said)):
            continue
        shared = {w for w in re.findall(r"[\w$.-]{2,}", " ".join(command.words).lower())} & said
        ranked.append((-len(shared), order, command))
    return [
        f"[{words.entry}] `{command_text(command)}`, handed to the call at "
        f"{words.at([command])} in {words.function([command])}"
        + (f", {ELSEWHERE}" if command.elsewhere else "")
        for _shared, _order, command in sorted(ranked)[:BESIDE_A_TECHNIQUE]
    ]


def command_facts(entries: Iterable[Any]) -> list[CommandFact]:
    """A :class:`CommandFact` for each name the code creates on another host alone or that no
    run's command line holds, and for each value none holds."""
    words = OwnCommandWords(entries)
    out = []
    for one in words.names:
        if one.ran is not False and not one.elsewhere:
            continue
        host = f" {ELSEWHERE}" if one.elsewhere else ""
        text = (
            f"the program's own code holds the command "
            f"`{command_text(one.commands[0], COMMAND_IN_A_FACT)}` (call at "
            f"{words.at(one.commands)}), which creates the {one.kind} {_safe(one.value)}{host}"
        )
        unrun = f"; {words.in_no_run()} names it" if one.ran is False else ""
        out.append(_fact(one, text + unrun, words))
    out += [_fact(one, _value_said(one, words), words) for one in words.values if one.ran is False]
    return out


def _fact(one: _Held, text: str, words: OwnCommandWords) -> CommandFact:
    cites = (words.entry, *(words.lists if one.ran is False else ()))
    return CommandFact(one.value, one.parameter, text, text, cites)
