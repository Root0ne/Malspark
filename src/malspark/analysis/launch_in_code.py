"""The values of a launch that the program's own code holds as a text too.

A further detonation is started with arguments an agent chose. Where one of
them, a folder say, is also a text of the program's own code, what the run did
there may come from the argument or from that text, and the run cannot tell the
two apart. The pack says so where it states the launch, and the tool that asks
for a further detonation says so in its answer.

Two kinds of value are read:

* a place: a path from its drive, a share or a URL. It is held where a text of
  the code writes it from one delimiter to the next (``share=C:\\Store``,
  ``C:\\Store\\``). What a run did there is said to be unsettled, but not where
  the program names the place in the text of its usage alone;
* a word of at least :data:`WORD_MIN` characters: a dotted name or a path from
  the root ``/``, held in the same way, or another word, held where it is the
  whole of a text. Whether the code acts on a word or only compares the argument
  with it (a password may hold a dot or a slash) is not told by the word, so no
  conclusion is said.

An option's name is no value. Only the function index is read
(``analysis.program_map``): the functions the file's own table places in the
program's code, or every function where the file states none. Linear in the
texts of the index for each value.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from malspark.analysis.option_texts import states_usage
from malspark.analysis.program_map import index_rows, program_map, row_texts

__all__ = ["HeldValue", "in_code_words", "values_in_code"]

WORD_MIN = 5
# How many of a launch's values are looked for, and how many functions one names.
VALUES_READ = 20
FUNCTIONS_NAMED = 2

_OPTION = re.compile(r"-.*|/[^/\\]*", re.DOTALL)
_WORD = re.compile(r"(?=.*[^\W\d_])[\w-]+")
_PLACE = re.compile(
    r"[a-z]:[\\/].+"  # a path from a drive
    r"|\\\\[^\\\s]+\\.+"  # a share
    r"|[a-z][a-z0-9+.-]*://\S+",  # a URL
    re.IGNORECASE | re.DOTALL,
)
_DOTTED = re.compile(r"[\w$~-]+(?:\.[\w$~-]+)+")
_ROOTED = re.compile(r"/[^/\s]+/.+", re.DOTALL)
_NUMBERS = re.compile(r"\d+(?:\.\d+){0,2}")
# What may stand on either side of a value inside a longer text.
_BEFORE = r"(?<![^\s\"'`=(\[{,;|<>])"
_BEFORE_A_NAME = r"(?<![^\s\"'`=(\[{,;|<>\\/@:])"
_AFTER = r"(?![^\s\"'`)\]},;|<>\\:])"


@dataclass(frozen=True)
class HeldValue:
    """One value of the launch and the functions whose texts hold it, by address and name.

    ``place``: a place the code names elsewhere than in the text of its usage.
    """

    value: str
    place: bool
    functions: tuple[tuple[int, str], ...]
    entry: str
    own: bool


def _values(arguments: str) -> list[tuple[str, bool]]:
    """The places and words the launch text hands over, each once, with whether it is a place."""
    from malspark.reporting.launch_echo import _written_values
    from malspark.reporting.stated_host_values import _arguments

    out: dict[str, bool] = {}
    for argument in _arguments(arguments):
        for text in _written_values(argument):
            value = text.strip()
            if _NUMBERS.fullmatch(value) or _OPTION.fullmatch(value):
                continue
            place = bool(_PLACE.fullmatch(value))
            if place or (len(value) >= WORD_MIN and _written_inside(value)):
                out.setdefault(value, place)
            elif _OPTION.fullmatch(argument) and text == argument[2:]:
                # ``-name`` read as ``-n`` with ``ame`` against it.
                continue
            elif len(value) >= WORD_MIN and _WORD.fullmatch(value):
                out.setdefault(value, False)
    return list(out.items())[:VALUES_READ]


def _written_inside(value: str) -> bool:
    """Whether a value that is no place is looked for inside longer texts too."""
    return bool(_DOTTED.fullmatch(value) or _ROOTED.fullmatch(value))


def _form(text: str) -> str:
    """A text as it is compared: without case, ``/`` read as ``\\``."""
    return text.lower().replace("/", "\\")


def values_in_code(arguments: str, entries: Iterable[Any]) -> list[HeldValue]:
    """The values of ``arguments`` that a text of the program's own code holds too, in order.

    ``entries`` are the pack's, the function index among them.
    """
    values = _values(arguments)
    pack = list(entries) if values else []
    held = program_map(pack)
    if not held:
        return []
    own = bool(held.own())
    read = {at for at, function in held.functions.items() if function.own or not own}
    texts = [
        (at, _form(text))
        for at, row in index_rows(pack, held.entry)
        if at in read
        for _key, text, _cell in row_texts(row)
    ]
    texts += [
        (one.function, _form(text))
        for one in held.lists
        if one.function in read
        for text in one.texts
    ]
    out: list[HeldValue] = []
    for value, place in values:
        wanted = _form(value).rstrip("\\") or _form(value)
        before = _BEFORE_A_NAME if _DOTTED.fullmatch(value) else _BEFORE
        inside = place or _written_inside(value)
        written = re.compile(f"{before}{re.escape(wanted)}{_AFTER}") if inside else None
        found = [
            (address, text)
            for address, text in texts
            if (wanted in text and written.search(text) if written else text.strip() == wanted)
        ]
        if found:
            used = [one for one in found if not states_usage(one[1])] if place else []
            place = bool(used)
            named = tuple((at, held.name_at(at)) for at in sorted({at for at, _ in used or found}))
            out.append(HeldValue(value, place, named, held.entry, own))
    return out


def _functions_named(functions: Iterable[tuple[int, str]]) -> str:
    from malspark.utils.written_forms import pack_escaped

    said = [f"{pack_escaped(name)} ({at:#x})" if name else f"{at:#x}" for at, name in functions]
    more = len(said) - FUNCTIONS_NAMED
    return ", ".join(said[:FUNCTIONS_NAMED]) + (f" and {more} more" if more > 0 else "")


def in_code_words(values: Iterable[HeldValue], *, ran: bool = True) -> str:
    """That the program's code holds these values of the launch too, and where; ``""`` for none.

    ``ran``: said of a run that was made, else of one still to come.
    """
    from malspark.reporting.detonation_marks import launch_text

    said = []
    for one in values:
        whose = "the program's own code" if one.own else "the program's code"
        words = (
            f"{whose} holds `{launch_text(one.value)}` too, "
            f"in {_functions_named(one.functions)} [{one.entry}]"
        )
        if one.place:
            words += (
                ": the record does not settle whether what the run did there came from the argument"
                if ran
                else ": the record will not settle whether what the run does there comes from it"
            )
        said.append(words)
    return "; ".join(said)
