"""What the whole commands of the program's own code say, told where it is asked or written.

``own_commands`` reads the commands the program's own functions hand to a call. An analyst who
is shown only the texts of such a function calls a creation "a string-level lead"; a writer who
meets a value of a command that no run ran tells it as seen in one. This module
says the same reading to each of them:

* :func:`pack_line` — a line of the pack, so to the analysts, the judge and the writers: what
  the code creates by whole commands that name a host or that no run shows, and which of the
  values no command line of a run holds;
* :func:`claimed_commands` — beside a technique the judge is asked about, the commands its
  claims speak of;
* :func:`command_facts` — for the question whether the report's passages agree, one fact for
  each such name or value a passage writes.

What a run did not run is said only of the runs' process lists, by the entries that hold
them, and only where every detonation with a process list has one the ledger holds whole. A
value is one a named parameter takes (``-ExclusionPath C:\\Store``): a path from its drive, a
share or a URL. It counts as run where one command line holds the parameter and the value,
in whatever order, so that a doubt is never said as an absence. Left out, and not said: a value
behind a switch of one or two letters, one written in part, a registry key without a named
value, and a command whose program was not read. A text a function prints is no command; one
listed behind the name of the call that prints it reads as the words of a program, and is taken
for one. Linear in the commands and, for each name and value, in the runs' distinct lines.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, replace
from typing import Any

from malspark.analysis.handed_calls import VALUE_RE
from malspark.analysis.launch_in_code import _PLACE
from malspark.reporting.absence_answers import carries_negation, rules_out_the_rest
from malspark.reporting.own_commands import _GAP, REGISTRY, CodeCommand, commands_held, task_name
from malspark.schemas.evidence import entry_ids_in

__all__ = [
    "ON_NAMED_HOST",
    "CommandFact",
    "OwnCommandWords",
    "claimed_commands",
    "command_facts",
    "pack_line",
]

# Which host it is the code may fill in, so nothing more is said of it.
ON_NAMED_HOST = "on a host the command names"
# How many names, and how many values, a line lists; how many commands stand beside a
# technique, and how much of one is written.
NAMES_SHOWN = 12
VALUES_SHOWN = 6
CALLS_SHOWN = 3
BESIDE_A_TECHNIQUE = 3
COMMAND_CHARS = 160
COMMAND_IN_A_FACT = 90
# Of how many values of such a command it is said where they come from.
VALUES_TOLD = 6

# A parameter with a name of its own and the value behind it, inside a script's text. No
# letter of a value is given back: one that goes on into what was not read is none.
_PARAMETER = r"(?<![\w-])(-[a-z]{5,40})"
_TAKES_RE = re.compile(
    _PARAMETER + r"(?:\s{1,8}|[:=])(?:'([^'\0]*)'|\"([^\"\0]*)\"|([^\s'\"\0;,|&)}]++)(?!\0))",
    re.IGNORECASE,
)
_ENDS_ON_PARAMETER_RE = re.compile(_PARAMETER + r"$", re.IGNORECASE)
# Between two places of one word that lists several.
_NEXT_PLACE_RE = re.compile(r"['\"]?\s*,\s*['\"]?(?=[a-z]:\\|\\\\)", re.IGNORECASE)
_BEFORE = r"(?<![^\s\"'`=:(\[{,;|<>])"
_AFTER = r"(?=[.:!?]*(?:[\s\"'`)\]},;|<>]|$))"
# Where a sentence goes on to say another thing, and the words that tell one of a run.
_PART_RE = re.compile(r";|,\s+and\s|,?\s(?:but|while|whereas|although|though)\s")
_OF_A_RUN_RE = re.compile(
    r"\b(?:observed|seen|recorded|shown|detonat\w*|sandbox\w*|"
    r"(?:an?|any|both|either|no|the) runs?)\b"
)


@dataclass(frozen=True)
class CommandFact:
    """A name the code's commands create, or a value a parameter of theirs takes, with the
    commands that hold it; ``text`` and ``cites`` as the agreement question states it."""

    kind: str
    value: str
    commands: tuple[CodeCommand, ...]
    parameter: str = ""
    # Whether a run's command line holds it; ``None`` where that is not known.
    ran: bool | None = None
    text: str = ""
    cites: tuple[str, ...] = ()
    # The same as the report's own sentence may say it: the command as its words were handed
    # over, with no number of a value and nothing on where one comes from.
    qualifier: str = ""

    @property
    def on_named_host(self) -> bool:
        return all(command.on_named_host for command in self.commands)

    def named_in(self, sentence: str) -> bool:
        """Whether ``sentence`` writes the value, with a word of the parameter that takes it,
        and does not already tell it as the code's alone."""
        said, times = _written(self.value.lower()).subn(_GAP, sentence.lower())
        if not times or (self.parameter and not any(s in said for s in _stems(self.parameter))):
            return False
        return not self._told_of_the_code(said)

    def _told_of_the_code(self, said: str) -> bool:
        """Whether a sentence tells the value, a gap in it, of the code: it cites the index or
        writes where the command stands, tells the value of no run and by no other entry, plays
        nothing down, and denies nothing but that a run showed it."""
        index = self.cites[0].lower()
        places = {f"{at:#x}" for c in self.commands for at in (c.function, c.call) if at}
        of_code = index in entry_ids_in(said) or any(place in said for place in places)
        for part in _PART_RE.split(said):
            of_a_run = _OF_A_RUN_RE.search(part) is not None
            if carries_negation(part) and (_GAP in part or not of_a_run):
                return False
            other = of_a_run or set(entry_ids_in(part)) - {index} or rules_out_the_rest(part)
            if _GAP in part and (other or not of_code):
                return False
        return True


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
        from malspark.analysis.program_map import program_map

        held = list(entries)
        self.entry, self.commands = commands_held(held)
        self.lists, self._lines = _runs_lines(held) if self.commands else ((), ())
        self.functions = dict(program_map(held).names) if self.commands else {}
        found: dict[tuple[str, str, str], list[CodeCommand]] = {}
        spelled: dict[tuple[str, str, str], tuple[str, str]] = {}
        for command in self.commands:
            for kind, value, parameter in dict.fromkeys(_held_by(command)):
                key = (kind, task_name(value), parameter.lower())
                spelled.setdefault(key, (value, parameter))
                found.setdefault(key, []).append(command)
        held_all = [
            CommandFact(key[0], value, tuple(found[key]), parameter, self._ran(value, parameter))
            for key, (value, parameter) in spelled.items()
        ]
        self.names = [one for one in held_all if not one.parameter]
        self.values = [one for one in held_all if one.parameter]

    def _ran(self, value: str, parameter: str) -> bool | None:
        if not self.lists:
            return None
        whole, bare, option = _written(value.lower()), value.lower().rstrip("\\"), parameter.lower()
        return any(bare in line and option in line and whole.search(line) for line in self._lines)

    def shown_made(self, one: CommandFact) -> bool:
        """Whether a run's command line holds a name with the word that creates it: one that only
        asks for it, starts or deletes it shows no creation."""
        return bool(self._ran(one.value, "add" if one.kind == REGISTRY else "create"))

    def at(self, commands: Sequence[CodeCommand]) -> str:
        """Where commands stand: the calls they are handed to, or the function a text of which
        holds one."""
        places = list(
            dict.fromkeys(
                f"a text of {c.function:#x}" if c.call is None else f"{c.call:#x}" for c in commands
            )
        )
        more = len(places) - CALLS_SHOWN
        return ", ".join(places[:CALLS_SHOWN]) + (f" and {more} more" if more > 0 else "")

    def function(self, commands: Sequence[CodeCommand]) -> str:
        """The functions commands stand in, by name and address."""
        from malspark.analysis.launch_in_code import _functions_named

        found = dict.fromkeys(command.function for command in commands)
        return _functions_named((at, self.functions.get(at, "")) for at in found)


def _held_by(command: CodeCommand) -> Iterator[tuple[str, str, str]]:
    """What ``command`` creates, by kind and name, and the places its named parameters take,
    each with its parameter. A key alone, or its default value, has no name to ask a run for."""
    if command.creates is not None:
        kind, name = command.creates
        if kind == REGISTRY:
            name = command.writes[1] if command.writes is not None else ""
        if name:
            yield kind, name.strip("\\"), ""
    for word, behind in zip(command.words, (*command.words, "")[1:], strict=True):
        found = [(m[1], m[2] or m[3] or m[4] or "") for m in _TAKES_RE.finditer(word)]
        last = _ENDS_ON_PARAMETER_RE.search(word)
        if last is not None:
            found.extend((last[1], one) for one in _NEXT_PLACE_RE.split(behind))
        for parameter, value in found:
            text = value.strip().strip("\"'")
            if _GAP not in text and "\n" not in text and _PLACE.fullmatch(text):
                yield "value", text, parameter


def _runs_lines(entries: Iterable[Any]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """The entries that hold a run's whole process list and the distinct command lines of them
    all, lower case; nothing where a detonation has only a part of one.

    A list is whole where its answer holds as many rows as the most any answer of the detonation
    states (``total``), was not cut, and names nothing it read in part."""
    from malspark.reporting.recorded_events import _ENCODED_RE, _with_decoded
    from malspark.reporting.stated_host_values import recorded_command_lines
    from malspark.schemas.evidence import read_text

    lines: dict[str, None] = {}
    whole: dict[str, tuple[int, str]] = {}
    stated: dict[str, int] = {}
    for entry in entries:
        text = read_text(entry) if getattr(entry, "ok", True) else ""
        recorded = recorded_command_lines(text) if "pid" in text.lower() else ()
        if not recorded:
            continue
        data = getattr(entry, "structured", None)
        data = data if isinstance(data, dict) else {}
        run, total = str(data.get("detonation") or ""), data.get("total")
        rows = max((len(held) for held in data.values() if isinstance(held, list)), default=0)
        stated[run] = max(stated.get(run, 0), total if isinstance(total, int) else 0)
        if total == rows and not (getattr(entry, "truncated", False) or data.get("read_in_part")):
            whole[run] = max(whole.get(run, (0, "")), (rows, str(getattr(entry, "id", "") or "")))
        lines.update(dict.fromkeys(row.line for row in recorded))
        # A script handed over encoded is read as it was written: its letters' case counts.
        encoded = _ENCODED_RE.finditer(text.replace('\\"', '"'))
        lines.update(dict.fromkeys(_with_decoded(found[0]).lower() for found in encoded))
    if {run: rows for run, (rows, _entry) in whole.items()} != stated:
        return (), ()
    return tuple(entry for _rows, entry in whole.values()), tuple(lines)


def _safe(text: str) -> str:
    """A command's or a value's text on one line, inert, what was not read written ``…``."""
    from malspark.reporting.detonation_marks import launch_text

    return launch_text(" ".join(text.replace(_GAP, "…").split()))


def _call_written(said: str) -> str:
    """What ``handed_calls`` writes of a call, inert, the numbers of its values as they are."""
    parts = VALUE_RE.split(said)
    return "".join(f"{{{part}}}" if n % 2 else _safe_part(part) for n, part in enumerate(parts))


def _safe_part(text: str) -> str:
    from malspark.reporting.detonation_marks import launch_text

    return launch_text(re.sub(r"\s+", " ", text))


def command_text(command: CodeCommand, room: int = COMMAND_CHARS) -> str:
    """A command as the call it is handed to is written beside a listing, or as the text it
    stands in has it, cut at ``room`` characters."""
    from malspark.utils.marked_cut import marked_cut

    if command.written is not None and command.handed is not None:
        said = _call_written(command.written.words(command.handed)[1:-1])
        # No number of a value is cut in two.
        for number in VALUE_RE.finditer(said):
            if number.start() < room - 1 < number.end() and len(said) > room:
                return marked_cut(said, number.start() + 1)
    else:
        said = _safe(" ".join([command.program, *command.words]))
    return marked_cut(said, room)


def _in_words(command: CodeCommand, room: int) -> str:
    """A command as its words were handed over, ``…`` for each part the file does not fix, cut at
    ``room`` characters."""
    from malspark.analysis.program_map import FileText
    from malspark.utils.marked_cut import marked_cut

    words = [command.program, *command.words]
    if command.written is not None and command.handed is not None:
        words = [
            "".join(
                part if isinstance(part, str) and not isinstance(part, FileText) else _GAP
                for part in parts
            )
            for parts in command.written.parts(command.handed)
        ]
    return marked_cut(_safe(" ".join(words)), room)


def _values_told(command: CodeCommand, text: str, function: str) -> str:
    """What the numbers in the ``text`` of a command of ``function`` are and where those values come
    from, by the address and the name of what made each; ``""`` where it holds none."""
    numbers = sorted({int(number) for number in VALUE_RE.findall(text)})
    if command.written is None or not numbers:
        return ""
    shown, left = numbers[:VALUES_TOLD], len(numbers) - VALUES_TOLD
    said = (
        f"each number in braces is a value set at run time in {function} (in your own text say "
        "what it is, never its number): "
    )
    said += _call_written(command.written.brief(shown))
    if left > 0:
        said += f"; where {left} more of these numbers {'come' if left > 1 else 'comes'} from "
        said += "is not said here"
    return said


def _listed(held: Sequence[CommandFact], words: OwnCommandWords) -> str:
    """Names with where the commands that create them stand, by kind."""
    shown = held[:NAMES_SHOWN]
    parts = []
    for kind in dict.fromkeys(one.kind for one in shown):
        of = [one for one in shown if one.kind == kind]
        said = ", ".join(f"{_safe(one.value)} ({words.at(one.commands)})" for one in of)
        parts.append(f"{kind}{'s' if len(of) > 1 else ''} {said}")
    more = len(held) - len(shown)
    return "; ".join(parts) + (f"; {more} more" if more else "")


def pack_line(entries: Iterable[Any]) -> str:
    """The pack's line on the program's own whole commands: what they create on a host they
    name, or that no run shows, and the values no run holds; ``""`` where there is neither."""
    words = OwnCommandWords(entries)
    there = [one for one in words.names if one.on_named_host]
    here = [one for one in words.names if not (one.on_named_host or words.shown_made(one))]
    absent = [_value_said(one, words) for one in words.values if one.ran is False]
    parts = [f"{ON_NAMED_HOST}: {_listed(there, words)}"] if there else []
    parts += [f"naming no host to create it on: {_listed(here, words)}"] if here else []
    said = []
    if parts:
        of = words.function([command for one in (*there, *here) for command in one.commands])
        said.append(
            f"The program's own code holds whole commands, in {of} (an address is the call one "
            f"is handed to), that create, {'; '.join(parts)}"
        )
    no_line = f"No command line of the runs' process lists ({', '.join(words.lists)})"
    unrun = [_safe(one.value) for one in (*there, *here) if one.ran is False]
    if unrun:
        every = len(unrun) == len(there) + len(here)
        names = "any of them" if every else ", ".join(unrun[:NAMES_SHOWN])
        if not every and len(unrun) > NAMES_SHOWN:
            names += f" and {len(unrun) - NAMES_SHOWN} more"
        said.append(f"{no_line} names {names}")
    if absent:
        more = len(absent) - VALUES_SHOWN
        listed = "; ".join(absent[:VALUES_SHOWN]) + (f"; {more} more" if more > 0 else "")
        said.append(f"{no_line} holds these of the code's commands: {listed}")
    return f"[{words.entry}] {'. '.join(said)}." if said else ""


def _value_said(one: CommandFact, words: OwnCommandWords) -> str:
    """A value with its parameter, and where the commands that hold it stand."""
    where = f", to run {ON_NAMED_HOST}" if one.on_named_host else ""
    return f"`{one.parameter} {_safe(one.value)}`{where} (at {words.at(one.commands)})"


def claimed_commands(words: OwnCommandWords, claims: Sequence[str]) -> list[str]:
    """The commands the ``claims`` of a technique speak of, as the question on it shows them.

    One is spoken of where a claim writes the name it creates, or the function or the call it
    stands at with its program and one more of its words; those a claim shares the most words
    with come first.
    """
    read = [
        (claim, {word.strip(".").removesuffix(".exe") for word in re.findall(r"[\w$.-]+", claim)})
        for claim in map(str.lower, claims)
    ]
    ranked = []
    for order, command in enumerate(words.commands):
        made = _written(task_name(command.creates[1])) if command.creates is not None else None
        name = words.functions.get(command.function, "").lower()
        at = tuple(f"{one:x}" for one in (command.function, command.call) if one is not None)
        own = set(re.findall(r"[\w$.-]{2,}", " ".join(command.words).lower()))
        shared = [
            len(own & said)
            for claim, said in read
            if (made is not None and made.search(claim))
            or (
                ((name and name in said) or any(word.endswith(at) for word in said))
                and command.program.removesuffix(".exe") in said
                and own & said
            )
        ]
        if shared:
            ranked.append((-max(shared), order, command))
    said = []
    for _shared, _order, command in sorted(ranked)[:BESIDE_A_TECHNIQUE]:
        text = command_text(command)
        values = _values_told(command, text, "that function")
        said.append(
            f"[{words.entry}] `{text}` (at {words.at([command])}), in {words.function([command])}"
            + (f", {ON_NAMED_HOST}" if command.on_named_host else "")
            + (f"; {values}" if values else "")
        )
    return said


def command_facts(entries: Iterable[Any]) -> list[CommandFact]:
    """Each name the code creates on a named host alone or that no run's command line holds,
    and each value none holds, with what the agreement question says of it."""
    words = OwnCommandWords(entries)
    out = []
    for one in (*words.names, *words.values):
        if one.ran is not False and (one.parameter or not one.on_named_host):
            continue
        no_line = "no command line of the runs' process lists"
        if one.parameter:
            text = f"the program's own code holds {_value_said(one, words)}, and {no_line} holds it"
            qualifier = text
        else:
            command = command_text(one.commands[0], COMMAND_IN_A_FACT)
            values = _values_told(one.commands[0], command, words.function(one.commands[:1]))
            holds = "the program's own code holds the command"
            behind = (
                f"(at {words.at(one.commands)}), which creates the {one.kind} {_safe(one.value)}"
                + (f" {ON_NAMED_HOST}" if one.on_named_host else "")
                + (f"; {no_line} names it" if one.ran is False else "")
            )
            text = f"{holds} `{command}` {behind}" + (f"; {values}" if values else "")
            qualifier = f"{holds} `{_in_words(one.commands[0], COMMAND_IN_A_FACT)}` {behind}"
        cites = (words.entry, *(words.lists if one.ran is False else ()))
        out.append(replace(one, text=text, cites=cites, qualifier=qualifier))
    return out
