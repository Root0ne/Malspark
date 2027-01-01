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
- and between two parts a space, a comma, a colon, a bracket, or the mark of
  something left out ("...").

Such a mark may stand in a text or in a field's value too: in front of it the
value is told by its beginning, up to a whole word, and behind it by its end,
from a separator of a path or a key on. What is written of the value is as long
as an event has to be, and no other record the row fits has another value there.

The row is told of the record where every part is read and every text of the
record's event is among them. A record that names a target, or two programs, is
not told so: who did it to whom would hang on the order. Linear in the records.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Collection, Iterable, Iterator, Mapping
from typing import Any

from malspark.analysis.handed_calls import VALUES
from malspark.extractors.foreign_techniques import IN_THE_TREE, OUTSIDE_THE_TREE

# An event is told from so many characters of it on: a shorter one stands in any text.
LEAST_TOLD_CHARS = 12

_BACKSLASHES_RE = re.compile(r"\\{2,}")
_QUOTES_RE = re.compile("\\\\?[\"'`\u2018\u2019\u201c\u201d]")
# What the index's lines write where the file holds no fixed text: words in angle brackets, or
# the number of a value; and the words a row has of its own for such a value.
_MARK_RE = re.compile(r"<[^<>]*>|\{\d+\}")
_OWN_WORDS_RE = re.compile(r"<[^<>]*>")
# For how many values between two marks of something left out a row may have such words.
_OWN_WORDS = 16
_VALUE_RE = re.compile(r"\{\d+\}")
# Where a row begins to say where values come from, and how the pack counts the calls it lists.
_VALUES_TOLD_RE = re.compile(r"(?<![^\s,;(.\u2026])(?P<numbers>\{\d+\}(?:, \{\d+\})*): ")
# What a line says of values where it does not say where they come from.
_NOT_SAID_RE = re.compile(r"where (?:it comes|they come) from is not said here")
_MORE_NOT_SAID_RE = re.compile(r" and \d+ more not said here$")
_CALLS_COUNTED_RE = re.compile(r"(?<!\S)\d+ calls? (?=(?:to|through) )")
_HANDED_RE = re.compile(r" handed texts: ")
_WORD_RE = re.compile(r"\w")
# The mark of something left out.
_LEFT_OUT_RE = re.compile(r"\.{3,}|\u2026")
# What may stand between two parts.
_BETWEEN_RE = re.compile(rf"(?:[ ,;:=()\[\]]|{_LEFT_OUT_RE.pattern}|\.(?= |$)|\bindicator\b)*")
_NAMED_RE = re.compile(r" ?[:=] ?| ")
# The process that acted by its number: a pid, the one inside the guest, or the sandbox's own;
# and its parent by a number, behind which a program is the parent's but in a list of fields.
_NUMBERED_RE = re.compile(
    r"(?:(?P<guest>guest(?:[ _]pid)?)|(?P<pid>pid)|process(?:[ _]?id)?|proc(?:[ _]?id)?)"
    r"(?: is)?[ :=#]{1,3}(?P<number>\d{1,10})(?![\w.\u2026])"
)
_PARENT_RE = re.compile(
    r"(?:(?P<field>ppid)|parent(?:[ _](?:pid|process|id))*)"
    r"(?: is)?[ :=#]{1,3}(?P<number>\d{1,10})(?![\w.\u2026])(?P<listed>,)?"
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
        self.marks = [mark.span() for mark in _LEFT_OUT_RE.finditer(row)]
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
        """The ``values`` the row holds, and every one where the row may tell it in part."""
        return {value for value in values if value and (self.marks or value in self.row)}

    def in_part(self, at: int, values: Iterable[str]) -> tuple[str, int]:
        """Which of ``values`` the row tells from ``at`` on with a part left out at a mark, by
        its beginning, its end or both, and where that ends; or nothing."""
        row = self.row
        start, behind = next((mark for mark in self.marks if mark[0] >= at), (at, at))
        begun = row[at:start].rstrip(" ,;([")
        # The end of a value begins behind the mark, or at ``at`` where a mark stands before it.
        behind += len(row[behind:]) - len(row[behind:].lstrip(" )]"))
        before = max((end for _start, end in self.marks if end <= at), default=None)
        is_behind = before is not None and not row[before:at].strip(" )]")
        found = ("", at)

        def rank(one: tuple[str, int]) -> tuple[int, bool, str]:
            # Of two values told as far, the event; and always the same one of the rest.
            return one[1], one[0] in self.events, one[0]

        for value in values:
            left = value[len(begun) :]
            whole_word = not (begun[-1:].isalnum() and left[:1].isalnum())
            if start < behind and value.startswith(begun) and whole_word:
                end = _end_told(row, behind, left)
                if len(begun) + len(end) >= LEAST_TOLD_CHARS:
                    to = behind + len(end) if end else at + len(begun)
                    found = max(found, (value, to), key=rank)
            if is_behind and len(end := _end_told(row, at, value)) >= LEAST_TOLD_CHARS:
                found = max(found, (value, at + len(end)), key=rank)
        return found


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
    if not after or after in " ,;=()[]" or _LEFT_OUT_RE.match(row, at):
        return True
    return after in ".:" and row[at + 1 : at + 2] in ("", " ")


def _longest(row: str, at: int, values: Iterable[str]) -> str:
    """The longest of ``values`` that stands whole at ``at``, or nothing."""
    whole = (v for v in values if row.startswith(v, at) and _ends(row, at + len(v)))
    return max(whole, key=len, default="")


def _end_told(row: str, at: int, value: str) -> str:
    """The longest end of ``value``, from a separator of a path or a key on, whole at ``at``."""
    if row[at : at + 4] not in value:
        return ""
    last = value[-(len(row) - at) - 1 :]
    begins = (m.start() + n for m in re.finditer(r"[\\/]", last) for n in (0, 1))
    return _longest(row, at, (last[begin:] for begin in begins if begin < len(last)))


def _tells(row: str, record: Mapping[str, Any], events: Collection[str]) -> frozenset[str] | None:
    """The values ``row`` tells in part where it is ``record`` told in words, else ``None``."""
    said = {_plain(event) for event in events} - {""}
    if sum(map(len, said)) < LEAST_TOLD_CHARS or _names_two(record):
        return None
    if not (_LEFT_OUT_RE.search(row) or all(event in row for event in said)):
        return None
    held = _Record(record, said, row)
    trees = [_TREES[tree] for tree in held.trees if tree in _TREES]
    told: set[str] = set()
    in_part: set[str] = set()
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
        elif (found := held.in_part(at, held.texts))[0]:
            (part, at), refused = found, last == _PARENT
            in_part.add(part)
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
            name, part, at, whole = _named(held, at)
            in_part |= set() if whole else {part}
            refused = not part or (last == _PARENT and not numbered)
            kind = _FIELD if name in held.aside else ""
        if refused:
            return None
        told.add(part)
        last = _OBJECT if part in held.objects else kind
    return (
        frozenset(in_part) if all(any(event in part for part in told) for event in said) else None
    )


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


def _named(held: _Record, at: int) -> tuple[str, str, int, bool]:
    """The field the row names at ``at``, its value, where that ends and whether it is told
    whole, or nothing."""
    name = max((n for n in held.fields if n and held.row.startswith(n, at)), key=len, default="")
    behind = _NAMED_RE.match(held.row, at + len(name)) if name else None
    if behind is None:
        return name, "", at, True
    if value := _longest(held.row, behind.end(), held.fields[name]):
        return name, value, behind.end() + len(value), True
    return name, *held.in_part(behind.end(), held.fields[name]), False


def tells_a_line(row: str, lines: Iterable[str]) -> bool:
    """Whether ``row`` names the call of one of ``lines`` by its address, the one before the line's
    backtick, and every part of the row its marks leave stands there whole and in order. Words
    of its own in angle brackets may stand for one value the line has by its number. Without
    a text behind that address the row says nothing of what the call is given.

    The calls of one function may stand together, and below them in lines of its own where its
    values come from (``listing_notes.lists_told``). A row may tell that of some of them, before the
    call or behind it, or that a note above said it; each is read beside its value alone, so the
    words of a helper are none of the call's."""
    said = _plain(row)
    parts = _parts_of(said)
    if sum(map(len, parts)) < LEAST_TOLD_CHARS:
        return False
    for block in lines:
        calls, head, values = block.partition(f"\n{VALUES.capitalize()} in ")
        below = [_plain(one) for one in f"{head}{values}".split("\n")[1:]]
        for line in calls.split("\n"):
            call = line.partition(" `")[0].rpartition(" ")[2]
            if call not in said:
                continue
            told = _plain(line)
            if _gives(said, call) and _in_order(parts, told):
                return True
            if below and _told_apart(said, call, told, below):
                return True
    return False


def _parts_of(said: str) -> list[str]:
    parts = (part.strip(" ,;") for part in _LEFT_OUT_RE.split(said))
    return [part for part in parts if part]


def _gives(said: str, call: str) -> bool:
    """Whether a text stands behind the address of ``call``."""
    return bool(_WORD_RE.search(_MARK_RE.sub("", said.rpartition(call)[2])))


def _told_apart(row: str, call: str, told: str, values: list[str]) -> bool:
    """Whether ``row`` tells the call ``told`` and, apart from it, where ``values`` of it come
    from: their head first, then a line for each."""
    row = _HANDED_RE.sub(": ", _CALLS_COUNTED_RE.sub("", row))
    head = values[0]
    # Where the line of the call may begin in the row: its function, what it goes to, itself.
    to = told.partition(f" {call} ")[0]
    function, _mark, callee = to.partition(": ")
    begins = [one for one in (to, function, callee, call) if one]
    above = f"said above for {function.rpartition(' ')[2]}"
    marks = "|".join(re.escape(one) for one in (VALUES, *begins))
    found = list(re.finditer(rf"{_VALUES_TOLD_RE.pattern}|(?<!\w)(?:{marks})(?!\w)", row))
    places = [0, *(one.start() for one in found), len(row)]
    of_call = [row[: places[1]]]
    for one, end in zip(found, places[2:], strict=True):
        part = row[one.start() : end].strip(" ,;.")
        if one["numbers"]:
            origin = row[one.end() : end].strip(" ,;.")
            if not _value_told(one["numbers"], origin, values, above):
                return False
        elif one[0] == VALUES:
            # The pack's line has the function's address before it, a note has it in the head.
            said = part.removeprefix(VALUES).strip(": ")
            if said and part != head and not _NOT_SAID_RE.fullmatch(said):
                return False
        else:
            of_call.append(part)
    of_call = [part for one in of_call for part in _parts_of(one)]
    given = " ".join(of_call)
    return call in given and _gives(given, call) and _in_order(of_call, told)


def _value_told(numbers: str, origin: str, values: Iterable[str], above: str) -> bool:
    """Whether each of ``numbers`` has a line of ``values`` that holds ``origin``, or any where that
    only says that the origin stands ``above``, or not here."""
    origin = _MORE_NOT_SAID_RE.sub("", origin)
    elsewhere = origin == above or _NOT_SAID_RE.fullmatch(origin) is not None
    parts = _parts_of(origin.removeprefix("each ") if "," in numbers else origin)
    for number in numbers.split(", "):
        lines = [one for one in values if number in one.partition(": ")[0].split(", ")]
        if elsewhere and lines:
            continue
        if not any(_in_order(parts, one.partition(": ")[2]) for one in lines):
            return False
    return bool(parts)


def _in_order(parts: Iterable[str], line: str) -> bool:
    at = 0
    for part in parts:
        # As the line has it, else with a value of the line at each of the row's own words.
        end = _stands_from(line, [part], at)
        texts = _OWN_WORDS_RE.split(part) if end < 0 else []
        if 1 < len(texts) <= _OWN_WORDS + 1:
            end = _stands_from(line, texts, at)
        if end < 0:
            return False
        at = end
    return True


def _stands_from(line: str, texts: list[str], at: int) -> int:
    """Where ``texts`` end in ``line`` from ``at`` on, whole, with one value between each two;
    below zero where they do not stand there. A value's brace bounds a text as a space does."""
    while (at := line.find(texts[0], at)) >= 0:
        end = at + len(texts[0])
        for text in texts[1:]:
            value = _VALUE_RE.match(line, end)
            if value is None or not line.startswith(text, value.end()):
                break
            end = value.end() + len(text)
        else:
            if not (line[at - 1 : at] + line[end : end + 1]).strip(" ,;(){}"):
                return end
        if at == len(line):
            break
        at += 1
    return -1


def tells_a_record(row: str, records: Iterable[tuple[Mapping[str, Any], Collection[str]]]) -> bool:
    """Whether ``row`` is one of ``records`` told in words, each given with its event's texts."""
    said = _plain(row)
    in_part: set[frozenset[str]] = set()
    for record, events in records:
        told = _tells(said, record, events)
        if told is not None and not told:
            return True
        in_part |= {told} if told else set()
    # Told in part of two records with different values, it does not say which is meant.
    return len(in_part) == 1
