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
Linear in the index's lists and texts.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from typing import Any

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

# What stands for a word, or a part of one, the index does not state.
_GAP = "\0"
_SERVICE_TOOL = frozenset({"sc", "sc.exe"})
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
class OwnCommands:
    """What the commands of the program's own code create, with the index entry that states
    them: the tasks and services by their names (:func:`task_name`), and each registry write as
    its key, its value's name and the whole path of it (``dedupe.registry_command_write``)."""

    entry: str = ""
    tasks: frozenset[str] = frozenset()
    services: frozenset[str] = frozenset()
    writes: tuple[tuple[str, str, str], ...] = ()


def task_name(name: str) -> str:
    """A task's or a service's name as two writings of it are compared: folded, and without the
    mark of the folder every task is under."""
    return name.strip().replace("/", "\\").strip("\\").lower()


def own_commands(entries: Iterable[Any]) -> OwnCommands:
    """:class:`OwnCommands` of a run's entries; empty where no index says which functions are
    the program's own."""
    from malspark.analysis.program_map import program_map
    from malspark.reporting.own_texts import own_rows

    held = list(entries)
    known = program_map(held)
    own = frozenset(known.own())
    if not own:
        return OwnCommands()
    # Each command, with the text it stands in where that text may go on behind it.
    commands: list[tuple[str, list[str], str]] = []
    for handed in known.lists:
        whole = handed.entries == len(handed.items)
        if handed.function in own and whole and not (handed.shortened or handed.before_left_out):
            words = [_word(one) for one in (*handed.before, *handed.items)]
            commands.extend((program, rest, "") for program, rest in _of_a_list(words))
    for texts in own_rows(held).texts.values():
        for text in texts:
            if _NAMES_A_TOOL_RE.search(text) and _is_commands(text):
                commands.extend((*one, text) for one in _CommandLine(text).commands())
    tasks: dict[str, None] = {}
    services: dict[str, None] = {}
    writes: dict[tuple[str, str, str], None] = {}
    for program, words, text in commands:
        if program in _TASK_TOOL:
            _keep(tasks, _task_made(words), text)
        elif program in _SERVICE_TOOL:
            _keep(services, _service_made(words), text)
        else:
            write = registry_command_write([program, *words])
            if write is not None and _is_stated(write[2]) and not _ends_with(text, write):
                writes[write] = None
    return OwnCommands(known.entry, frozenset(tasks), frozenset(services), tuple(writes))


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
    return words[1:] if words and (words[0].startswith("\\\\") or words[0] == _GAP) else words


def _keep(names: dict[str, None], name: str, text: str) -> None:
    """Take up a name a command creates, but one that ends the text it stands in."""
    if name and not _ends_with(text, (name,)):
        names[task_name(name)] = None


def _ends_with(text: str, names: Iterable[str]) -> bool:
    """Whether ``text`` ends with one of ``names``: the code may go on writing it."""
    held = text.rstrip("\"'").lower()
    return any(name and held.endswith(name.lower()) for name in names)


def _word(item: Any) -> str:
    """An item of a list as a word: a text the file holds for good, else a gap."""
    from malspark.analysis.program_map import FileText

    return item if isinstance(item, str) and not isinstance(item, FileText) else _GAP


def _of_a_list(words: Sequence[str]) -> Iterator[tuple[str, list[str]]]:
    """The commands a call's words run: the program's own, or those of the line a shell is
    handed. Several words behind a shell, one with a quote of its own, are not told apart."""
    if not words:
        return
    program = re.split(r"[\\/]", words[0].strip().strip('"'))[-1].lower()
    rest = list(words[1:])
    if program not in _COMMAND_SHELL and program not in _POWERSHELL:
        yield program, rest
        return
    at = 0
    while at < len(rest) and rest[at].startswith(("/", "-")):
        at += 1
    if len(rest) - at > 1:
        if any('"' in word for word in rest):
            return
        rest = [f'"{word}"' if re.search(r"\s", word) else word for word in rest]
    yield from _CommandLine(" ".join([program, *rest])).commands()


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
    runs = any(word == _GAP or word.lower().startswith("binpath=") for word in behind)
    return name if runs and _is_stated(name) else ""
