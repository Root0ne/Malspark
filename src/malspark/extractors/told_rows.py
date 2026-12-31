"""Whether a row told in words is one record of an answer, and nothing beside it.

A judge asked for a row often copies a record as a person tells it: the fields
by name with a comma between them, a program by its file name, the process in
brackets behind the command, or a signature's event in the line the platform
itself wrote of it. :func:`tells_a_record` reads such a row from its first
character to its last as parts of one record:

- a command, a description, a call or a signature, whole, and the program that
  acted by its path or its file name;
- a field's name and behind it that field's value;
- what an act was done on (a path, a key, an address), without its field's name
  only where the record has no second one: of two, the order would say which is
  which;
- the process that acted by its number, or by the sample's tree, never straight
  behind what the act was done on, which it would seem to number; and its
  parent by a number that is called one, never with a program behind it;
- and between two parts a space, a comma, a colon, a bracket.

The row is told of the record where every part is read and every text of the
record's event is among them. A record that names a target, or two programs, is
not told so: who did it to whom would hang on the order. Linear in the records.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Collection, Iterable, Iterator, Mapping
from typing import Any

from malspark.extractors.foreign_techniques import IN_THE_TREE, OUTSIDE_THE_TREE

# An event is told from so many characters of it on: a shorter one stands in any text.
LEAST_TOLD_CHARS = 12

_BACKSLASHES_RE = re.compile(r"\\{2,}")
_QUOTES_RE = re.compile("\\\\?[\"'`\u2018\u2019\u201c\u201d]")
# What may stand between two parts.
_BETWEEN_RE = re.compile(r"(?:[ ,;:=()\[\]]|\.(?= |$)|\bindicator\b)*")
_NAMED_RE = re.compile(r" ?[:=] ?| ")
# The process that acted by its number: a pid, the one inside the guest, or the sandbox's own;
# and its parent by a number, behind which a program is the parent's but in a list of fields.
_NUMBERED_RE = re.compile(
    r"(?:(?P<guest>guest(?:[ _]pid)?)|(?P<pid>pid)|process(?:[ _]?id)?|proc(?:[ _]?id)?)"
    r"(?: is)?[ :=#]{1,3}(?P<number>\d{1,10})(?![\w.])"
)
_PARENT_RE = re.compile(
    r"(?:(?P<field>ppid)|parent(?:[ _](?:pid|process|id))*)"
    r"(?: is)?[ :=#]{1,3}(?P<number>\d{1,10})(?![\w.])(?P<listed>,)?"
)
_ID_FIELDS = frozenset({"id", "procid"})
_NUMBER_FIELDS = frozenset({"pid", "process_id", "processid", "procid", "guest_pid"})
_PARENT_FIELDS = frozenset({"ppid", "parent_pid"})
_PROCESS, _TARGET, _PARENT, _NAME = "process", "target", "parent", "name"
_OBJECT, _FIELD = "object", "field"
# The records a record keeps what it saw in, beside the processes it names.
_HOLDERS = frozenset({"values", "fields", "arguments", "args"})
# The fields that say what was done; every other text of an event says on what.
_SAYINGS = frozenset(
    {"command_line", "commandline", "cmd_line", "cmdline", "cmd", "description"}
    | {"api", "api_call", "call", "event", "operation", "action"}
)
# The fields a program is named in, by its path or its file name, and the others whose
# value is told without the field's name.
_PROGRAM_FIELDS = frozenset({"image", _NAME, _PROCESS, "process_name", "processname"})
_TEXT_FIELDS = frozenset({"signature", "task"})
_TREE_FIELD = "sample_process_tree"
# The fields that are the acting process's where the record names it in no record of its own.
_PROCESS_FIELDS = _PROGRAM_FIELDS | _NUMBER_FIELDS | _PARENT_FIELDS | {_TREE_FIELD}


def _plain(text: Any) -> str:
    """``text`` as two copies of a value are compared: one case, one space, no quotation marks."""
    said = _QUOTES_RE.sub("", _BACKSLASHES_RE.sub(r"\\", str(text)))
    said = unicodedata.normalize("NFC", _BACKSLASHES_RE.sub(r"\\", said).lower())
    return " ".join(said.split())


_TREES = {"true": _plain(IN_THE_TREE), "false": _plain(OUTSIDE_THE_TREE)}


def records_in(data: Any) -> Iterator[Mapping[str, Any]]:
    """Every record ``data`` holds, at any depth."""
    waiting = [data]
    while waiting:
        node = waiting.pop()
        if isinstance(node, list | tuple):
            waiting.extend(node)
        elif isinstance(node, Mapping):
            yield node
            waiting.extend(node.values())


class _Record:
    """What a row may say of one record: texts that stand for themselves, fields by name, and
    the numbers, the parent's numbers and the tree of the process that acted."""

    def __init__(self, record: Mapping[str, Any], events: Collection[str], row: str):
        self.row = row
        self.events = events
        self.texts: set[str] = set()
        self.programs: set[str] = set()
        self.fields: dict[str, set[str]] = {}
        self.pids: set[str] = set()
        self.guests: set[str] = set()
        self.ids: set[str] = set()
        self.parents: set[str] = set()
        self.trees: set[str] = set()
        # What the act was done on, as often as the record says it.
        self.objects: list[str] = []
        # The event's fields that are neither.
        self.aside: set[str] = set()
        fields = _lowered(record)
        own = {k: held for k, held in fields.items() if k in _PROCESS_FIELDS}
        apart = isinstance(own.get(_PROCESS), Mapping)
        self._of_process(_lowered(own[_PROCESS]) if apart else own)
        for key, held in fields.items():
            if isinstance(held, Mapping):
                if key in _HOLDERS:
                    self._of_event(_lowered(held), within=True)
                elif key == _PARENT:
                    self.parents.update(v for k, v in _values(_lowered(held)) if k == "pid")
            elif key not in _PROCESS_FIELDS:
                self._of_event({key: held})
        if len(self.objects) == 1 and re.search(r"[\\/:]", self.objects[0]):
            self.texts |= self._in_the_row(self.objects)

    def _of_event(self, fields: Mapping[str, Any], *, within: bool = False) -> None:
        """The event's own fields; a program or a number among them is not who acted, and is
        not read."""
        for key, value in _values(fields):
            if key in _PROCESS_FIELDS:
                continue
            if key in _TEXT_FIELDS or (key in _SAYINGS and value in self.events and not within):
                self.texts |= self._in_the_row({value})
            elif value in self.events:
                self.objects.append(value)
            else:
                self.aside.add(key)
            self._by_name(key, {value})

    def _of_process(self, fields: Mapping[str, Any]) -> None:
        """The process that acted; a name beside its program is another thing's."""
        named = [key for key in fields if key in _PROGRAM_FIELDS and key != _NAME]
        for key, value in _values(fields):
            values = {value}
            if key == _NAME and named:
                continue
            if key in _PARENT_FIELDS:
                self.parents.add(value)
            elif key == _TREE_FIELD:
                self.trees.add(value)
            elif key == "guest_pid":
                self.guests.add(value)
                self.pids.add(value)
            elif key in _ID_FIELDS:
                self.ids.add(value)
            elif key in _NUMBER_FIELDS:
                self.pids.add(value)
            elif key in _PROGRAM_FIELDS:
                values.add(re.split(r"[\\/]", value)[-1])
                self.programs |= self._in_the_row(values)
            self._by_name(key, values)

    def numbered(self, m: re.Match[str]) -> bool:
        """Whether the number read is the process's: the sandbox's own number is no pid."""
        if m["guest"] or m["pid"]:
            return m["number"] in (self.guests if m["guest"] else self.pids)
        return m["number"] in (self.ids or self.pids)

    def _by_name(self, key: str, values: Collection[str]) -> None:
        if in_row := self._in_the_row(values):
            self.fields.setdefault(key, set()).update(in_row)

    def _in_the_row(self, values: Collection[str]) -> set[str]:
        return {value for value in values if value and value in self.row}


def _values(fields: Mapping[str, Any]) -> Iterator[tuple[str, str]]:
    """Each text and number ``fields`` holds, as it is compared, by its key."""
    for key, held in fields.items():
        for one in held if isinstance(held, list | tuple) else (held,):
            if one not in (None, "") and not isinstance(one, Mapping | list | tuple):
                yield key, _plain(one)


def _lowered(fields: Mapping[str, Any]) -> dict[str, Any]:
    return {str(key).lower(): held for key, held in fields.items()}


def _ends(row: str, at: int) -> bool:
    """Whether a part that ends at ``at`` ends there whole and is no piece of a longer one."""
    after = row[at : at + 1]
    return not after or after in " ,;=()[]" or (after in ".:" and row[at + 1 : at + 2] in ("", " "))


def _longest(row: str, at: int, values: Iterable[str]) -> str:
    """The longest of ``values`` that stands whole at ``at``, or nothing."""
    whole = (v for v in values if row.startswith(v, at) and _ends(row, at + len(v)))
    return max(whole, key=len, default="")


def _tells(row: str, record: Mapping[str, Any], events: Collection[str]) -> bool:
    said = {_plain(event) for event in events} - {""}
    if sum(map(len, said)) < LEAST_TOLD_CHARS or not all(event in row for event in said):
        return False
    if _names_two(record):
        return False
    held = _Record(record, said, row)
    trees = [_TREES[tree] for tree in held.trees if tree in _TREES]
    told: set[str] = set()
    # What the part read last was, where what stands behind it would be read as its own: what
    # the act was done on, a parent's number outside a list, another field of the event.
    last, numbered = "", False
    at = 0
    while (begins := _behind(row, at)) < len(row):
        if last == _FIELD and re.search(r"[,;]", row[at:begins]):
            last = ""
        at, kind = begins, ""
        if part := _longest(row, at, held.texts):
            at, refused = at + len(part), last == _PARENT
        elif m := _PARENT_RE.match(row, at):
            at, refused = m.end(), bool(last) or m["number"] not in held.parents
            kind = "" if m["field"] and m["listed"] else _PARENT
        elif m := _NUMBERED_RE.match(row, at):
            at, refused = m.end(), bool(last) or not held.numbered(m)
            numbered = True
        elif part := _longest(row, at, held.programs):
            at, refused = at + len(part), last in (_PARENT, _FIELD)
        elif part := _longest(row, at, trees):
            at, refused = at + len(part), bool(last)
        else:
            name, part, at = _named(row, at, held.fields)
            refused = not part or (last == _PARENT and not numbered)
            kind = _FIELD if name in held.aside else ""
        if refused:
            return False
        told.add(part)
        last = _OBJECT if part in held.objects else kind
    return all(any(event in part for part in told) for event in said)


def _names_two(record: Mapping[str, Any]) -> bool:
    """Whether a record names two processes: one an act was done to, two programs, or a list of
    numbers."""
    fields = _lowered(record)
    programs = {
        re.split(r"[\\/]", value)[-1]
        for key, value in _values(fields)
        if key in _PROGRAM_FIELDS and key != _NAME
    }
    listed = any(isinstance(fields.get(key), list | tuple) for key in _NUMBER_FIELDS)
    return bool(fields.get(_TARGET)) or listed or len(programs) > 1


def _behind(row: str, at: int) -> int:
    between = _BETWEEN_RE.match(row, at)
    return between.end() if between else at


def _named(row: str, at: int, fields: Mapping[str, Collection[str]]) -> tuple[str, str, int]:
    """The field ``row`` names at ``at``, its value and where that ends, or nothing."""
    name = max((n for n in fields if n and row.startswith(n, at)), key=len, default="")
    behind = _NAMED_RE.match(row, at + len(name)) if name else None
    value = _longest(row, behind.end(), fields[name]) if behind else ""
    return name, value, behind.end() + len(value) if behind else at


def tells_a_record(row: str, records: Iterable[tuple[Mapping[str, Any], Collection[str]]]) -> bool:
    """Whether ``row`` is one of ``records`` told in words, each given with its event's texts."""
    said = _plain(row)
    return any(_tells(said, record, events) for record, events in records)
