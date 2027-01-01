"""How a call that is handed texts is written: as handed over, each value set at run time a number.

The function index states which texts the code hands to a call (``program_map.HandedList``).
The note beside a code listing, the index's lines in the pack, the commands told of the
program's own code and whoever reads a quoted line again write such a call with the functions
here, so it reads the same everywhere::

    {1}: what 0x401200 tool.Name (calls GetNameW) gives back; {2}: an argument of this function, …
    0x401080 `tool /on:{1} "a name" {2}`

A text of one plain word stands as it is and any other in quotation marks. ``{1}`` is a value the
file does not fix, at its place, and where it comes from is said once for the function
(:meth:`CallWords.values`), the texts of what made it at the first value it made alone. A number
is one value: one the index numbers, as it does those a function hands on twice, has the number
its row gives it (``value``), and any other place has one above those, whatever stands there.

Texts are joined with what stands beside them only where the value's maker is a routine the
file's own function table names and its language documents to join its texts in order
(:data:`_JOINING`), and only where every text it joins is accounted for. Any other maker is never
taken to join: its value is a number, and what it was given stands with its origin.

A text may itself hold ``{1}``. That brace is written ``\\x7b``, as a backtick of a text is
``\\x60``, so each ``{1}`` in a line is one of these numbers.

Linear in the texts, but for a value joined of values joined, which is followed up to
:data:`_JOINED_PARTS`.
"""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Callable, Collection, Iterable, Iterator, Sequence
from dataclasses import dataclass

from malspark.analysis.program_map import FileText, HandedList, MadeFrom, ProgramMap

__all__ = [
    "MADE_SAID",
    "VALUES",
    "VALUE_RE",
    "CallWords",
    "by_callee",
    "callee_said",
    "has_a_gap",
    "own_characters",
    "texts_handed",
    "values_headed",
    "whole_numbers",
]

# What the values of a function are headed with, by which a line that holds one is known.
VALUES = "values set at run time"
# A value's number where it stands in a call.
VALUE_RE = re.compile(r"\{(\d+)\}")
# What a reader of such lines is told once of the numbers.
MADE_SAID = (
    "A {1} or {2} in a call is a value set at run time, at its place in the call as it is "
    "handed over; before the calls of its function stands where it comes from, as far as the code "
    "shows it. In your own text say what the value is, never its number. "
    "In one function the same number is the same value; two numbers may be equal or not. What "
    "was not read, a ? too, is one argument or more: it may be made, loaded, handed in or "
    "chosen among fixed texts while the program runs, or be fixed bytes that are no plain text; "
    "see the code at the call"
)
# The routines of a language's own library that give back their texts joined in order, each
# with how many it takes (none: a list of them), and those that give back the one text they take.
_JOINING: dict[str, int | None] = {
    **{f"runtime.concatstring{n}": n for n in range(2, 6)},
    "runtime.concatstrings": None,
}
_SAME = frozenset({"runtime.convTstring"})
# How many parts one joined text is written of, and how deep joined ones are followed.
_JOINED_PARTS = 64
_JOINED_DEEP = 16
# What is said of the function that made a value: its imports, and its texts of such a size.
_IMPORTS, _TEXTS, _TEXT_SIZES = 3, 2, range(4, 61)
_NAME_CHARS = 120
_UNREAD = "where it comes from was not read"
# A text that stands without quotation marks: no white space, no quotation mark and no bracket
# a mark of ours is written in.
_PLAIN_WORD = re.compile(r"[^\s\"'`<>\u2018-\u201f\u2026]+")

_Item = str | MadeFrom | None
# Where the numbers of values stand in a text, each by its start and its end.
Numbers = Sequence[tuple[int, int]]
# Writes a text of a call in quotation marks, given where such numbers stand in it.
_Quoted = Callable[[str, Numbers], str]


def _quoted(text: str, _numbers: Numbers = ()) -> str:
    from malspark.tools.artefact_index import sample_text

    return sample_text(text).replace("`", "\\x60")


@dataclass(frozen=True)
class _Word:
    """A word of a call: its texts and the numbers of its values, in order."""

    parts: tuple[str | int, ...]

    def said(self, quoted: _Quoted, *, always: bool = False) -> str:
        """The word as the line holds it, in quotation marks where it needs them or ``always``."""
        if len(self.parts) == 1 and isinstance(self.parts[0], int):
            return f"{{{self.parts[0]}}}"
        text, numbers = "", []
        for part in self.parts:
            if isinstance(part, int):
                part = f"{{{part}}}"
                numbers.append((len(text), len(text) + len(part)))
            text += part
        said = quoted(text, numbers)
        ours = {start for start, _end in numbers}
        # The braces stand in the same order in both, a cut text only has fewer.
        own = [match.start() in ours for match in VALUE_RE.finditer(text)]
        if not all(own):
            held = iter(own)
            said = VALUE_RE.sub(lambda m: m[0] if next(held) else f"\\x7b{m[0][1:]}", said)
        bare = _PLAIN_WORD.fullmatch(text) is not None and said == f'"{text}"' and not always
        held_so = any(isinstance(part, FileText) for part in self.parts)
        mark = " <as the file holds it, the program may change it>" if held_so else ""
        return (text if bare else said) + mark

    @property
    def numbers(self) -> Iterator[int]:
        return (part for part in self.parts if isinstance(part, int))


class CallWords:
    """How the calls one function hands texts to are written, and where their values come from.

    ``lists`` are all such calls of the function, in order, so a value has one number wherever
    some of them are written; ``read`` names what made it.
    """

    def __init__(self, lists: Iterable[HandedList], read: ProgramMap) -> None:
        self._read = read
        self._lists = tuple(lists)
        # A value the index numbers, by where it stands with its origin.
        self._full: dict[int, MadeFrom] = {}
        self._gather()
        # What is joined of each numbered value, and by their numbers the values themselves with
        # the words of what they were given.
        self._joined: dict[int, tuple[str | int, ...]] = {}
        self._last = max(self._full, default=0)
        self._values: dict[int, MadeFrom | None] = {}
        self._given: dict[int, tuple[_Word | None, ...]] = {}
        self._met: deque[int] = deque()
        self._calls: dict[HandedList, tuple[list[_Word], list[_Word]]] = {}
        for one in self._lists:
            self._calls[one] = [*map(self._word, one.before)], [*map(self._word, one.items)]
            self._follow()

    @classmethod
    def of(cls, read: ProgramMap, function: int) -> CallWords:
        """Those of ``function`` in the index ``read``."""
        return cls(read.lists_of.get(function, ()), read)

    def _gather(self) -> None:
        stack: list[_Item] = [v for one in self._lists for v in (*one.before, *one.items)]
        while stack:
            value = stack.pop()
            if not isinstance(value, MadeFrom):
                continue
            held = self._full.get(value.number)
            if value.number and (held is None or _told(value) > _told(held)):
                self._full[value.number] = value
            stack.extend(value.given)
            stack.append(value.read_from)

    def _follow(self) -> None:
        """Read what the values met were given, those met there too."""
        while self._met:
            number = self._met.popleft()
            value = self._values[number]
            inner = () if value is None else (*value.given, value.read_from)
            words = [None if one is None else self._word(one) for one in inner]
            self._given[number] = tuple(words)

    def _word(self, item: _Item) -> _Word:
        return _Word(self._parts(item, 0))

    def _parts(self, item: _Item, deep: int) -> tuple[str | int, ...]:
        if isinstance(item, str):
            return (item,)
        made = self._full.get(item.number, item) if item is not None else None
        if made is None or not made.number:
            return self._parts_of(made, deep)
        if made.number not in self._joined:
            # A value that leads back to itself is not joined.
            self._joined[made.number] = ()
            self._joined[made.number] = self._parts_of(made, deep)
        return self._joined[made.number] or (self._number(made),)

    def _parts_of(self, made: MadeFrom | None, deep: int) -> tuple[str | int, ...]:
        pieces = self._pieces(made) if made is not None and deep < _JOINED_DEEP else ()
        parts: list[str | int] = []
        for piece in pieces:
            parts += self._parts(piece, deep + 1)
            if len(parts) > _JOINED_PARTS:
                parts = []
                break
        return tuple(parts) or (self._number(made),)

    def _pieces(self, made: MadeFrom) -> tuple[_Item, ...]:
        """The texts and values ``made`` is for certain the joined text of; none for any other."""
        from malspark.tools.data_texts import TABLE_TEXT_CHARS

        given = made.given
        name = self._name(made.by)
        if made.chosen or made.left_out or not given or name not in _SAME | _JOINING.keys():
            return ()
        # A text written in part is joined with nothing behind it.
        if any(isinstance(one, str) and len(one) >= TABLE_TEXT_CHARS for one in given):
            return ()
        if name in _SAME:
            return given if len(given) == 1 and given[0] is not None else ()
        count = _JOINING[name]
        if count is None:
            return () if None in given else given
        # What was not read may be the buffer that goes before the texts, and is that alone
        # where every text stands behind it.
        if given[0] is None:
            return given[1:] if len(given) == count + 1 else ()
        # What was not read at the end is all the rest.
        return given if len(given) == count or (given[-1] is None and len(given) < count) else ()

    def _number(self, made: MadeFrom | None) -> int:
        number = made.number if made is not None else 0
        if not number:
            self._last += 1
            number = self._last
        if number not in self._values:
            self._values[number] = made
            self._met.append(number)
        return number

    def _name(self, by: str) -> str:
        at = _address(by)
        return self._read.name_at(at) if at is not None else ""

    def words(self, one: HandedList, quoted: _Quoted = _quoted) -> str:
        """The texts of one call in order, those before its list and the list's, as one line.

        ``quoted`` writes a text in quotation marks, cut where the caller has no room for it whole.
        """

        def count(n: int, noun: str) -> str:
            return f"<{n} more {noun}{'' if n == 1 else 's'} not written here>"

        before, items = self._calls[one]
        said = [word.said(quoted) for word in before]
        if one.before_left_out:
            said.append(count(one.before_left_out, "text"))
        for word, item in zip(items, one.items, strict=True):
            said.append(word.said(quoted))
            if one.to_null and not isinstance(item, str):
                said.append("<or the end of the list>")
        if more := one.entries - len(one.items):
            said.append(count(more, "value"))
        if one.shortened:
            noun = "text" if one.shortened == 1 else "texts"
            said.append(f"<{one.shortened} {noun} written in part>")
        return f"`{' '.join(said)}`"

    def said(self, one: HandedList, quoted: _Quoted = _quoted) -> str:
        """The call by its address, with what it is handed."""
        return f"{hex(one.call)} {self.words(one, quoted)}"

    def parts(self, one: HandedList) -> list[tuple[str | int, ...]]:
        """The words of one call, each as its texts and the numbers of its values."""
        return [word.parts for of_one in self._calls[one] for word in of_one]

    def given(self, number: int) -> list[tuple[str | int, ...] | None]:
        """The same of what the call that made a value was given, ``None`` for what was not read;
        nothing of a value chosen."""
        value = self._values[number]
        if value is None or value.chosen:
            return []
        words = [word.parts if word else None for word in self._given[number][:-1]]
        return [*words, None] if value.left_out else words

    def standing(self, calls: Iterable[HandedList]) -> list[int]:
        """The values that stand in ``calls`` themselves, in order."""
        words = (word for one in calls for of in self._calls[one] for word in of)
        return sorted({number for word in words for number in word.numbers})

    def numbers(
        self,
        calls: Iterable[HandedList],
        *,
        told: Collection[int] = (),
        most: int | None = None,
    ) -> list[int]:
        """The values that stand in ``calls``, and those that what is said of them names, as
        :meth:`reached` gives them."""
        words = (word for one in calls for of in self._calls[one] for word in of)
        return self.reached((n for word in words for n in word.numbers), told=told, most=most)

    def reached(
        self, numbers: Iterable[int], *, told: Collection[int] = (), most: int | None = None
    ) -> list[int]:
        """``numbers`` and those that what is said of them names, in order; no more than the
        nearest ``most``, and none of those ``told`` nor what only leads on from them."""
        found: dict[int, None] = {}
        queue = deque(numbers)
        while queue and (most is None or len(found) < most):
            number = queue.popleft()
            if number not in found and number not in told:
                found[number] = None
                queue.extend(n for word in self._given[number] if word for n in word.numbers)
        return sorted(found)

    def told_before(self, calls: Iterable[HandedList], told: Collection[int]) -> list[int]:
        """The values ``told`` that stand in ``calls`` or in what is said of the values that are
        new in them."""
        calls = list(calls)
        met = set(self.standing(calls))
        for number in self.numbers(calls, told=told):
            met.update(n for word in self._given[number] if word for n in word.numbers)
        return sorted(met.intersection(told))

    def values(
        self,
        numbers: Iterable[int],
        quoted: _Quoted = _quoted,
        *,
        told: Collection[int] = (),
        texts: bool = True,
    ) -> str:
        """Where each of ``numbers`` comes from, less those ``told``, on one line: those of which
        the same is to be said together. ``texts`` as for :meth:`lines`."""
        alike: dict[str, list[int]] = {}
        made = self._makers(told) if texts else None
        for number in numbers:
            if number in told:
                continue
            alike.setdefault(self._origin(number, quoted), []).append(number)
        said = []
        for origin, of in alike.items():
            # What holds the texts is said with the first value of its maker.
            origin = self._origin(of[0], quoted, made)
            each = "each " if len(of) > 1 and origin != _UNREAD else ""
            said.append(f"{_listed(of)}: {each}{origin}")
        return "; ".join(said)

    def lines(
        self,
        numbers: Iterable[int],
        quoted: _Quoted = _quoted,
        *,
        told: Collection[int] = (),
        texts: bool = True,
    ) -> list[str]:
        """The same with one value a line, those not read on one. The imports and ``texts`` of
        what made a value stand with the first it made, and not where one ``told`` has them."""
        made = self._makers(told) if texts else None
        said: dict[int, str] = {}
        unread: list[int] = []
        for number in numbers:
            if number in told:
                continue
            origin = self._origin(number, quoted, made)
            if origin == _UNREAD:
                unread.append(number)
            said[unread[0] if origin == _UNREAD else number] = origin
        return [
            f"{_listed(unread) if origin == _UNREAD else _listed([number])}: {origin}"
            for number, origin in said.items()
        ]

    def _makers(self, told: Collection[int]) -> set[str]:
        values = (self._values[number] for number in told)
        return {value.by for value in values if value is not None and not value.chosen}

    def brief(self, numbers: Iterable[int]) -> str:
        """Where ``numbers`` come from in a few words each, which name no other value and hold no
        text: the address and the name of what made one."""
        alike: dict[str, list[int]] = {}
        for number in numbers:
            value = self._values[number]
            if value is None:
                said = _UNREAD
            elif value.chosen:
                said = f"one of {len(value.given) + value.left_out} by the path taken"
            elif value.handed_in:
                said = "an argument of this function"
            elif value.read_from is not None:
                said = "read from memory"
            elif value.by:
                said = f"what {self._maker(value.by, _quoted)} gives back"
            else:
                said = "what a call gives back" if value.given else _UNREAD
            alike.setdefault(said, []).append(number)
        return "; ".join(
            f"{_listed(of)}: {'each ' if len(of) > 1 and said != _UNREAD else ''}{said}"
            for said, of in alike.items()
        )

    def _origin(self, number: int, quoted: _Quoted, made: set[str] | None = None) -> str:
        """Where a value comes from; what its maker calls and holds only where ``made``, the
        makers of which that is said, is given and has it not, which then has it too."""
        value, words = self._values[number], self._given[number]
        if value is None:
            return _UNREAD
        more = [f"{value.left_out} more"] if value.left_out else []
        if value.chosen:
            ways = [f"`{word.said(quoted)}`" if word else "one not read" for word in words[:-1]]
            return f"by the path taken: {' or '.join([*ways, *more])}"
        if value.handed_in:
            return f"an argument of this function, as it came in ({value.handed_in})"
        if words[-1] is not None:
            return f"read from memory that {words[-1].said(quoted)} leads to"
        given = [word.said(quoted, always=True) if word else "?" for word in words[:-1]]
        if not value.by and not given:
            return _UNREAD
        holds = self._holds(value.by, quoted) if made is not None and value.by not in made else ""
        if made is not None:
            made.add(value.by)
        said = f"what {self._maker(value.by, quoted)}{holds} gives back"
        if any(words) or more:
            said += f", given {', '.join([*given, *more])}"
        return said

    def _maker(self, by: str, quoted: _Quoted) -> str:
        """What made a value: its address and name."""
        at = _address(by)
        if at is None:
            return _named(by, quoted) if by else "a call the index does not name"
        name = self._read.name_at(at)
        return by + (f" {_named(name, quoted)}" if name else "")

    def _holds(self, by: str, quoted: _Quoted) -> str:
        """The imports that what made a value calls and texts it holds, in brackets."""
        at = _address(by)
        if at is None:
            return ""
        function = self._read.functions.get(at)
        texts = [t.text for t in (function.texts if function else ()) if len(t.text) in _TEXT_SIZES]
        holds = []
        if calls := self._read.imports_of.get(at, ())[:_IMPORTS]:
            holds.append(f"calls {', '.join(_named(one, quoted) for one in calls)}")
        if texts := list(dict.fromkeys(texts))[:_TEXTS]:
            said = ", ".join(_Word((text,)).said(quoted, always=True) for text in texts)
            holds.append(f"holds the text{'s' if len(texts) > 1 else ''} {said}")
        return f" ({'; '.join(holds)})" if holds else ""


def _listed(numbers: Iterable[int]) -> str:
    return ", ".join(f"{{{number}}}" for number in numbers)


def whole_numbers(size: int, numbers: Numbers) -> int:
    """``size``, or less where a text cut there would hold a part of one of ``numbers``."""
    return next((start for start, end in numbers if start < size < end), size)


def own_characters(size: int, numbers: Numbers) -> int:
    """How many of the first ``size`` characters of a text stand in none of ``numbers``."""
    return size - sum(end - start for start, end in numbers if end <= size)


def values_headed(function: int) -> str:
    """What stands over the lines of a function's values in a note."""
    return (
        f"{VALUES.capitalize()} in {hex(function)}; each number is a value of its own, the same "
        "wherever it stands. In your own text say what it is, never its number:"
    )


def _address(by: str) -> int | None:
    return int(by, 16) if re.fullmatch(r"0x[0-9a-fA-F]{1,16}", by) else None


def _named(name: str, quoted: _Quoted) -> str:
    return _Word((name if len(name) <= _NAME_CHARS else f"{name[:_NAME_CHARS]} …",)).said(quoted)


def _told(value: MadeFrom) -> int:
    """How much one mention of a value says of it: what it was made from, where from, or that
    it is one."""
    return 2 * bool(value.given) + bool(value.by or value.handed_in or value.read_from)


def has_a_gap(one: HandedList) -> bool:
    """Whether a call is handed something else than a text of the file."""
    return any(value is None or isinstance(value, MadeFrom) for value in (*one.before, *one.items))


def texts_handed(lists: Iterable[HandedList]) -> Iterator[str]:
    """Every text these calls are handed, those a value was made from too."""
    stack: list[_Item] = [value for one in lists for value in (*one.before, *one.items)]
    while stack:
        value = stack.pop()
        if isinstance(value, MadeFrom):
            stack.extend(value.given)
        elif value:
            yield str(value)


def callee_said(one: HandedList, name: str, said: Callable[[str], str]) -> str:
    """What a call goes to, behind ``to`` or ``through``: its address, its name or both."""
    if one.callee is None and not name:
        return "to a function the index does not name"
    where = hex(one.callee) if one.callee is not None else ""
    parts = (where, said(name) if name else "")
    return f"{'through' if one.through else 'to'} {' '.join(part for part in parts if part)}"


def by_callee(lists: Iterable[HandedList]) -> list[list[HandedList]]:
    """The calls of each callee together, the callees in the order of their first calls."""
    found: dict[tuple[int | None, str, bool], list[HandedList]] = {}
    for one in lists:
        found.setdefault((one.callee, one.name, one.through), []).append(one)
    return list(found.values())
