"""What the program's own code creates by a whole command it holds.

A program that starts ``schtasks``, ``sc`` or ``reg`` hands over the words of a command,
and the function index lists them: as the list of texts a function hands to a call
(``program_map.HandedList``), or as one text of it. Such a command states a creation as
the command line of a process does, and shows it of the code, not of a run.

Only a whole command counts, of a function the file's own function table places in the
program's own code: the verb, the name, and what the task or the service is to run. A word
that was not read, or that the code fills in, names nothing; neither does a name a text
ends with, since the code may go on writing behind it. A text states commands where its first
line is one, or where it is a batch text: a help text that shows a command creates nothing.

A command may name the host it is for (:attr:`CodeCommand.on_named_host`): the service tool's
``\\\\<host>``, a remote key of ``reg``, ``/S <host>`` of the tools of Windows that take a
system, ``/node:<host>`` and ``-ComputerName <host>``. A name of this machine is none, and a
command with no such argument is said to name none, never to be for this host. What is said
of it all is ``reporting.own_command_words``. Linear in the index's lists and texts.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from functools import cached_property
from typing import TYPE_CHECKING, Any

from malspark.analysis.program_map import FileText
from malspark.reporting.dedupe import registry_command_write
from malspark.reporting.recorded_events import (
    _COMMAND_SHELL,
    _POWERSHELL,
    _TASK_TOOL,
    _TASK_VERBS,
    _behind,
    _CommandLine,
    _options,
)

if TYPE_CHECKING:
    from malspark.analysis.handed_calls import CallWords
    from malspark.analysis.program_map import HandedList

# What a command of ``reg`` creates, as :attr:`CodeCommand.creates` calls it.
REGISTRY = "registry value"
# What stands for a word, or a part of one, the index does not state.
_GAP = "\0"
_SERVICE_TOOL = frozenset({"sc", "sc.exe"})
# The tools of Windows whose ``/S`` takes the system to act on.
_TAKES_A_SYSTEM = _TASK_TOOL | {
    name + end
    for name in ("taskkill", "tasklist", "systeminfo", "driverquery", "getmac", "openfiles",
                 "eventcreate")
    for end in ("", ".exe")
}  # fmt: skip
# ``\\\\<host>`` alone, or before a hive; and the options a host is written against, as a word of
# the command itself: one inside a word is of another command, which this one only arranges.
_HOST_RE = re.compile(r"\\\\([^\\/\s]+)(?:\\HK.*)?", re.IGNORECASE | re.DOTALL)
_HOST_OPTION_RE = re.compile(r"(?:/node:|-computername:)[\"']?([^\s\"',;]*)", re.IGNORECASE)
# The first word of a command: a program, alone or at its place, and no option or sentence.
_PROGRAM_RE = re.compile(
    r"(?![-/]\w*$)(?:(?:[a-z]:|%\w+%|\\)[^\0\n:]*[\\/]|\S*[\\/])?[\w.$~][\w.$~+-]*", re.IGNORECASE
)
_THIS_HOST = frozenset(
    {"", ".", "localhost", "127.0.0.1", "::1", "%computername%", "$env:computername"}
)
# What each tool can be asked to do.
_VERBS = {
    **dict.fromkeys(_TASK_TOOL, _TASK_VERBS),
    **dict.fromkeys(
        _SERVICE_TOOL, frozenset({"create", "config", "start", "stop", "delete", "query"})
    ),
    **dict.fromkeys(("reg", "reg.exe"), frozenset({"add", "delete", "query"})),
}
_NAMES_A_TOOL_RE = re.compile(r"\b(?:schtasks|sc|reg)\b", re.IGNORECASE)


@dataclass(frozen=True)
class CodeCommand:
    """One command the program's own code holds: its words, a gap where one or a part of one
    was not read, the function and the call it is handed to, and the text it stands in where
    it stands in one. ``handed`` is that call's list and ``written`` the words its function's
    calls are written in."""

    program: str
    words: tuple[str, ...]
    function: int
    call: int | None = None
    text: str = ""
    handed: HandedList | None = field(default=None, repr=False, compare=False)
    written: CallWords | None = field(default=None, repr=False, compare=False)

    @cached_property
    def on_named_host(self) -> bool:
        """Whether an argument names a host for the command to act on, by no name that is always
        this machine's. Which host it is is not known where the code fills it in."""
        words = [word.strip().strip('"') for word in self.words]
        hosts = [found[1] for found in map(_HOST_OPTION_RE.match, words) if found is not None]
        for word, behind in zip(words, (*words, "")[1:], strict=True):
            option = word.lower()
            if option in ("-computername", "/node:") or (
                option in ("/s", "-s") and self.program in _TAKES_A_SYSTEM
            ):
                hosts.append("" if behind.startswith(("/", "-")) else behind)
        # What was not read behind two backslashes may be a share; the service tool takes none.
        first = _HOST_RE.fullmatch(words[0]) if words else None
        if self.program in _SERVICE_TOOL and first is not None:
            hosts.append(first[1])
        elif self.program in _SERVICE_TOOL and len(words) > 1 and _GAP in words[0]:
            # Nothing but a host stands before what the service tool is to do.
            hosts.extend(words[:1] if words[1].lower() in _VERBS["sc"] else ())
        elif self.program in ("reg", "reg.exe") and len(words) > 1:
            hosts.extend(found[1] for found in [_HOST_RE.fullmatch(words[1])] if found)
        return any(host.lower() not in _THIS_HOST for host in hosts)

    @cached_property
    def creates(self) -> tuple[str, str] | None:
        """What the command creates whole: a ``"task"``, a ``"service"`` or a ``"registry
        value"`` with its name (a value's whole path, as a key's)."""
        words = list(self.words)
        if self.program in _TASK_TOOL:
            kind, name = "task", _task_made(words)
        elif self.program in _SERVICE_TOOL:
            kind, name = "service", _service_made(words)
        else:
            kind, name = REGISTRY, self.writes[2] if self.writes else ""
        if not name or _ends_with(self.text, (name, *(self.writes or ()))):
            return None
        return kind, name

    @cached_property
    def writes(self) -> tuple[str, str, str] | None:
        """The registry write it is (``dedupe.registry_command_write``), its name stated."""
        write = registry_command_write([self.program, *self.words])
        return write if write is not None and _is_stated(write[2]) else None


@dataclass(frozen=True)
class OwnCommands:
    """What the commands of the program's own code create, with the index entry that states
    them: the tasks and services by their names (:func:`task_name`), and each registry write as
    its key, its value's name and the whole path of it (``dedupe.registry_command_write``)."""

    entry: str = ""
    tasks: frozenset[str] = frozenset()
    services: frozenset[str] = frozenset()
    writes: tuple[tuple[str, str, str], ...] = ()
    # The tasks and the services every such command creates on a host it names, as (kind, name).
    on_named_host: frozenset[tuple[str, str]] = frozenset()


def task_name(name: str) -> str:
    """A task's or a service's name as two writings of it are compared: folded, and without the
    mark of the folder every task is under."""
    return name.strip().replace("/", "\\").strip("\\").lower()


def commands_held(entries: Iterable[Any]) -> tuple[str, list[CodeCommand]]:
    """The index entry and each command the program's own functions hold; none where no index
    says which functions are the program's own."""
    from malspark.analysis.handed_calls import CallWords
    from malspark.analysis.program_map import program_map
    from malspark.reporting.own_texts import own_rows

    held = list(entries)
    known = program_map(held)
    own = frozenset(known.own())
    if not own:
        return "", []
    commands: list[CodeCommand] = []
    of_function: dict[int, CallWords] = {}
    for handed in known.lists:
        whole = handed.entries == len(handed.items)
        if handed.function in own and whole and not (handed.shortened or handed.before_left_out):
            at = handed.function
            written = of_function.get(at) or CallWords.of(known, at)
            of_function[at] = written
            words = [_word(parts, written) for parts in written.parts(handed)]
            commands.extend(
                CodeCommand(program, tuple(rest), at, handed.call, "", handed, written)
                for program, rest in _of_a_list(words)
            )
    for function, texts in sorted(own_rows(held).texts.items()):
        for text in sorted(texts):
            if _NAMES_A_TOOL_RE.search(text) and _is_commands(text):
                commands.extend(
                    CodeCommand(program, tuple(rest), function, text=text)
                    for program, rest in _CommandLine(text).commands()
                )
    return known.entry, commands


def own_commands(entries: Iterable[Any]) -> OwnCommands:
    """:class:`OwnCommands` of a run's entries; empty where no index says which functions are
    the program's own."""
    entry, commands = commands_held(entries)
    made: dict[tuple[str, str], bool] = {}
    writes: dict[tuple[str, str, str], None] = {}
    for command in commands:
        if command.creates is None:
            continue
        kind, name = command.creates
        if kind == REGISTRY and command.writes is not None:
            writes[command.writes] = None
            continue
        key = (kind, task_name(name))
        made[key] = made.get(key, True) and command.on_named_host
    return OwnCommands(
        entry,
        frozenset(name for kind, name in made if kind == "task"),
        frozenset(name for kind, name in made if kind == "service"),
        tuple(writes),
        frozenset(key for key, on_named_host in made.items() if on_named_host),
    )


def _is_commands(text: str) -> bool:
    """Whether ``text`` is a batch text (its first line opens with ``@``), or its first line a
    command of one of the tools read."""
    first = text.lstrip().partition("\n")[0]
    if first.startswith("@"):
        return True
    program, words = next(_CommandLine(first).commands(), ("", []))
    asked = _options(words) if program in _TASK_TOOL else [w.lower() for w in _asked(words)[:1]]
    return any(word in _VERBS.get(program, ()) for word in asked)


def _asked(words: list[str]) -> list[str]:
    """The words from what the tool is to do on, without a machine written before them."""
    return words[1:] if words and (words[0].startswith("\\\\") or _GAP in words[0]) else words


def _ends_with(text: str, names: Iterable[str]) -> bool:
    """Whether ``text`` ends with one of ``names``: the code may go on writing it."""
    held = text.rstrip("\"'").lower()
    return any(name and held.endswith(name.lower()) for name in names)


def _word(parts: Sequence[str | int], written: CallWords, seen: set[int] | None = None) -> str:
    """A word of a call as the texts the file holds for good: a gap for a value of it, and of a
    call's result the texts that call was given with a gap between them, since what it makes of
    them is not said; of one of several values, or of one met again, a gap alone."""
    said = []
    seen = set() if seen is None else seen
    for part in parts:
        if isinstance(part, str):
            said.append(_GAP if isinstance(part, FileText) else part)
            continue
        given = [] if part in seen else written.given(part)
        seen.add(part)
        inner = [_GAP if one is None else _word(one, written, seen) for one in given]
        if not any(_GAP in one for one in inner):
            inner.append(_GAP)
        text = _GAP.join(inner)
        if len(parts) > 1:
            # How a value begins and ends is not known where a text stands beside it.
            text = f"{_GAP}{text.strip(_GAP)}{_GAP}" if text.strip(_GAP) else _GAP
        said.append(text)
    return "".join(said)


def _of_a_list(words: Sequence[str]) -> Iterator[tuple[str, list[str]]]:
    """The commands a call's words run: the program's own, or those of the line a shell is
    handed; none where the first word is no program's name. Several words behind a shell, one
    with a quote of its own, are not told apart."""
    if not words or _PROGRAM_RE.fullmatch(words[0].strip().strip('"')) is None:
        return
    program = re.split(r"[\\/]", words[0].strip().strip('"'))[-1].lower()
    rest = list(words[1:])
    if program not in _COMMAND_SHELL and program not in _POWERSHELL:
        yield program, rest
        return
    # Nothing is read of a word only a part of which is known.
    rest = [_GAP if _GAP in word else word for word in rest]
    at = 0
    while at < len(rest) and rest[at].startswith(("/", "-")):
        at += 1
    if len(rest) - at > 1:
        if any('"' in word for word in rest):
            return
        rest = [f'"{word}"' if re.search(r"\s", word) else word for word in rest]
    line = _CommandLine(" ".join([program, *rest]))
    yield from (found for found in line.commands() if _GAP not in found[0])


def _is_stated(name: str) -> bool:
    """Whether the code states ``name`` whole: no gap in it and nothing it fills in."""
    from malspark.reporting.stated_host_values import is_expanded, is_template

    return bool(name) and _GAP not in name and not is_template(name) and not is_expanded(name)


def _task_made(words: list[str]) -> str:
    """The task the task tool's words create with what it runs, or ``""``."""
    runs = _behind(words, "-tr") or _behind(words, "-xml")
    name = _behind(words, "-tn")
    return name if runs and "-create" in _options(words) and _is_stated(name) else ""


def _service_made(words: list[str]) -> str:
    """The service the service tool's words create with what it runs, or ``""``."""
    verb, name, *behind = [*_asked(words), "", ""]
    if verb.lower() != "create":
        return ""
    runs = any(_GAP in word or word.lower().startswith("binpath=") for word in behind)
    return name if runs and _is_stated(name) else ""
