"""How a call that is handed texts is written: as it is run, each value set at run time a number.

The function index states which texts the code hands to a call (``program_map.HandedList``).
The note beside a code listing, the index's lines in the pack, the commands told of the
program's own code and whoever reads a quoted line again write such a call with the functions
here, so it reads the same everywhere::

    {1}: what 0x401200 tool.Name (calls GetNameW) gives back; {2}: an argument of this function, …
    0x401080 `tool /on:{1} "a name" {2}`

A text of one plain word stands as it is and any other in quotation marks. ``{1}`` is a value the
file does not fix, at its place, and where it comes from is said once for the function
(:meth:`CallWords.values`). A number is one value: the index numbers those a function hands on
twice, and any other place has a number of its own, whatever stands there.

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
from collections.abc import Callable, Collection, Iterable, Iterator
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
    "texts_handed",
]

# What the values of a function are headed with, by which a line that holds one is known.
VALUES = "values set at run time"
# A value's number where it stands in a call.
VALUE_RE = re.compile(r"\{(\d+)\}")
# What a reader of such lines is told once of the numbers.
MADE_SAID = (
    "A {1} or {2} in a call is a value set at run time, at its place in the call as it is run; "
    "before the calls of its function stands where it comes from, as far as the code shows it. "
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
_Quoted = Callable[[str], str]


def _quoted(text: str) -> str:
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
        text, ours = "", set()
        for part in self.parts:
            if isinstance(part, int):
                ours.add(len(text))
                part = f"{{{part}}}"
            text += part
        said = quoted(text)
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
        # What is joined of each numbered value, and by our numbers the values themselves with
        # the words of what they were given.
        self._joined: dict[int, tuple[str | int, ...]] = {}
        self._numbers: dict[int, int] = {}
        self._values: list[MadeFrom | None] = []
        self._given: list[tuple[_Word | None, ...]] = []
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
        while len(self._given) < len(self._values):
            value = self._values[len(self._given)]
            inner = () if value is None else (*value.given, value.read_from)
            words = [None if one is None else self._word(one) for one in inner]
            self._given.append(tuple(words))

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
        held = self._numbers.get(made.number) if made is not None and made.number else None
        if held is not None:
            return held
        self._values.append(made)
        if made is not None and made.number:
            self._numbers[made.number] = len(self._values)
        return len(self._values)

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
        value = self._values[number - 1]
        if value is None or value.chosen:
            return []
        words = [word.parts if word else None for word in self._given[number - 1][:-1]]
        return [*words, None] if value.left_out else words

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
                queue.extend(n for word in self._given[number - 1] if word for n in word.numbers)
        return sorted(found)

    def values(
        self, numbers: Iterable[int], quoted: _Quoted = _quoted, *, told: Collection[int] = ()
    ) -> str:
        """Where each of ``numbers`` comes from, less those ``told``: those of which the same is
        to be said together."""
        alike: dict[str, list[int]] = {}
        for number in numbers:
            if number not in told:
                alike.setdefault(self._origin(number, quoted), []).append(number)
        return "; ".join(
            f"{', '.join(f'{{{n}}}' for n in of)}: "
            f"{'each ' if len(of) > 1 and origin != _UNREAD else ''}{origin}"
            for origin, of in alike.items()
        )

    def _origin(self, number: int, quoted: _Quoted) -> str:
        value, words = self._values[number - 1], self._given[number - 1]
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
        said = f"what {self._maker(value.by, quoted)} gives back"
        if any(words) or more:
            said += f", given {', '.join([*given, *more])}"
        return said

    def _maker(self, by: str, quoted: _Quoted) -> str:
        """What made a value: its address and name, the imports it calls and texts it holds."""
        at = _address(by)
        if at is None:
            return _named(by, quoted) if by else "a call the index does not name"
        name = self._read.name_at(at)
        function = self._read.functions.get(at)
        texts = [t.text for t in (function.texts if function else ()) if len(t.text) in _TEXT_SIZES]
        holds = []
        if calls := self._read.imports_of.get(at, ())[:_IMPORTS]:
            holds.append(f"calls {', '.join(_named(one, quoted) for one in calls)}")
        if texts := list(dict.fromkeys(texts))[:_TEXTS]:
            said = ", ".join(_Word((text,)).said(quoted, always=True) for text in texts)
            holds.append(f"holds the text{'s' if len(texts) > 1 else ''} {said}")
        return (
            by
            + (f" {_named(name, quoted)}" if name else "")
            + (f" ({'; '.join(holds)})" if holds else "")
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
