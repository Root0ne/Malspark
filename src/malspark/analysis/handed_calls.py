"""How a call that is handed texts is written: the texts as the code hands them over, in order.

The function index states which texts the code hands to a call (``program_map.HandedList``).
The note beside a code listing, the index's lines in the pack and whoever reads a quoted line
again write such a call with the functions here, so it reads the same everywhere::

    0x401080 `tool /in "a name" <set at run time> <set at run time by 0x401200 from "%s.bat", ?>`

A text of one plain word stands as it is and any other in quotation marks. What the code does
not fix stands between angle brackets, which no plain word holds:

* ``<set at run time>`` is one argument or more for which the index has no fixed text;
* ``<set at run time by 0x401200 from …>`` is what a call of that function gave back, by what
  that call was given. What it did with it is not known, so texts are never joined; ``?`` among
  them is one argument or more without a fixed text;
* ``handed in (…)`` is an argument of the function that makes the call, ``read from (…)`` what
  was loaded from memory the value named leads to, and ``one of … or …`` what depends on the
  path taken;
* ``value 1`` is the number of a value in its function: the same number is the same value, and
  where it comes from stands where the number comes first.

Linear in the texts.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator

from malspark.analysis.program_map import FileText, HandedList, MadeFrom

__all__ = [
    "MADE_SAID",
    "MARK",
    "by_callee",
    "call_said",
    "callee_said",
    "handed_words",
    "has_a_gap",
    "texts_handed",
]

MADE = "set at run time"
# How each such mark begins, by which a line that holds one is known.
MARK = f"<{MADE}"
# What a reader of such lines is told once of the marks.
MADE_SAID = (
    "Where <set at run time> or ? stands, the index has read no one fixed text for an argument "
    "or more: it may be made, loaded, handed in or chosen among fixed texts while the program "
    "runs, or be fixed bytes that are no plain text; see the code at the call. What the code "
    "shows of it stands beside: by which call it was made and from what, handed in as an "
    "argument of the function, or read from memory. In one function the same value number is "
    "the same value, said in full where it first stands"
)
# A text that stands without quotation marks: no white space, no quotation mark and no bracket
# a mark of ours is written in.
_PLAIN_WORD = re.compile(r"[^\s\"'`<>\u2018-\u201f\u2026]+")

_Item = str | MadeFrom | None


def _quoted(text: str) -> str:
    from malspark.tools.artefact_index import sample_text

    return sample_text(text).replace("`", "\\x60")


def _word(text: str, quoted: Callable[[str], str]) -> str:
    """A text as a word of the line: as it is where nothing in it needs a quotation mark.

    A question mark alone stands in one, since it is a mark of ours without."""
    said = quoted(text)
    bare = _PLAIN_WORD.fullmatch(text) is not None and said == f'"{text}"' and text != "?"
    return text if bare else said


def _made(item: MadeFrom | None, quoted: Callable[[str], str], end: str) -> str:
    """A value the file does not fix, with what is known of it; ``end`` is what else it may be."""
    if item is None:
        return f"{MARK}{end}>"

    def inner(one: _Item) -> str:
        if one is None:
            return "?"
        if isinstance(one, MadeFrom):
            return f"({origin(one)})"
        return quoted(one)

    def origin(one: MadeFrom) -> str:
        said = [f"value {one.number}"] if one.number else []
        more = [f"{one.left_out} more"] if one.left_out else []
        if one.chosen:
            return " ".join([*said, "one of", " or ".join([*map(inner, one.given), *more])])
        if one.handed_in:
            said.append(f"handed in ({one.handed_in})")
        if one.read_from is not None:
            said.append(f"read from {inner(one.read_from)}")
        if one.by:
            said.append(f"by {one.by}")
        if one.given:
            said.append(f"from {', '.join([*map(inner, one.given), *more])}")
        return " ".join(said)

    return f"{MARK} {origin(item)}{end}>"


def handed_words(one: HandedList, quoted: Callable[[str], str] = _quoted) -> str:
    """The texts of one call in order, those before its list and the list's, as one line.

    ``quoted`` writes a text in quotation marks, cut where the caller has no room for it whole.
    """

    def item(value: _Item, end: str = "") -> str:
        if value is None or isinstance(value, MadeFrom):
            return _made(value, quoted, end)
        held = " <as the file holds it, the program may change it>"
        return _word(value, quoted) + (held if isinstance(value, FileText) else "")

    def count(n: int, noun: str) -> str:
        return f"<{n} more {noun}{'' if n == 1 else 's'} not written here>"

    said = [item(value) for value in one.before]
    if one.before_left_out:
        said.append(count(one.before_left_out, "text"))
    end = ", or the end of the list" if one.to_null else ""
    said += [item(value, end) for value in one.items]
    if more := one.entries - len(one.items):
        said.append(count(more, "value"))
    if one.shortened:
        noun = "text" if one.shortened == 1 else "texts"
        said.append(f"<{one.shortened} {noun} written in part>")
    return f"`{' '.join(said)}`"


def has_a_gap(one: HandedList) -> bool:
    """Whether a call is handed something the file does not fix."""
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


def call_said(one: HandedList, quoted: Callable[[str], str] = _quoted) -> str:
    """The call by its address, with what it is handed."""
    return f"{hex(one.call)} {handed_words(one, quoted)}"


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
