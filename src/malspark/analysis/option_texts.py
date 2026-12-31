"""The texts of the file that read like the options of its own command line.

Read by the question about a further detonation (``agents.own_question``): a
program that takes arguments shows little when it is started without any. Only
what the triage pack's tools answered is read, by the declared kind of each
entry: the strings answers (``STRING_KINDS``) and the function index, through
``analysis.program_map``. Never a word a model wrote.

What counts, line by line of a text:

* a usage line, one that begins with ``usage:`` or ``usage of <name>:``;
* an option, a line that begins with ``-x``, ``--name`` or ``/name`` and ends
  there or goes on after a space or a sign that introduces its value. The
  spellings of numbers that are none (``-inf``, ``-nan``) are not options;
* a name a parser declares: a program whose usage line is filled in when it
  runs (it holds a ``%``) may hold its options as bare words, so where such a
  line stands and the index states the program's own functions, the single
  words of the one own function with the most words beside phrases are taken,
  at least :data:`DECLARED_MIN` of each. They are likely names, not certain
  ones, and :attr:`OptionTexts.declared_in` says which function it is.

``/name`` is the form of a program for Windows; elsewhere it is a path
(``/tmp``), so the caller says whether it counts (``slash``).

One option alone may be anything (a path, a fragment), so without a usage line
the file is said to hold options only where one function, or one strings
answer, holds :data:`OPTIONS_MIN` of them. Where the index states which
functions are the program's own, options in any other function count only
beside a usage line there: a runtime's messages are not the program's options.

Whether another text names one of the options is read in one place too
(:class:`OptionNames`), for claims and for tool output alike.

Linear in the entries read.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from malspark.analysis.program_map import ProgramFunction, ProgramMap, program_map
from malspark.core.declared_reading import facts_of

__all__ = ["OptionNames", "OptionTexts", "option_texts"]

STRING_KINDS = frozenset({"strings", "listing_strings", "emulated_strings", "decoded_strings"})
OPTIONS_MIN = 2
DECLARED_MIN = 3
# How much of one line is read: an option or a usage line shows itself at its start.
LINE_READ = 200

_USAGE = re.compile(r"\s*usage(?:\s+of\s+\S+)?\s*:", re.IGNORECASE)
_OPTION = re.compile(
    r"\s*(?:--?[a-z](?:[\w-]*\w)?|/(?:\?|[a-z](?:[\w-]*\w)?))(?=$|[\s=:,\[<{(])",
    re.IGNORECASE | re.ASCII,
)
_NO_NUMBER = re.compile(r"\s*-(?:inf|infinity|nan)\b", re.IGNORECASE)
_WORD = re.compile(r"[a-z][\w-]{0,30}", re.IGNORECASE | re.ASCII)
_PHRASE = re.compile(r"[a-z][\w,.()'%!/:;+-]*(?: +[\w,.()'%!/:;+-]+)+", re.IGNORECASE)

# An option as a text writes it, sign included: a whole token, so ``--log`` is
# not read in ``--logger``. Before and after ``/name`` no further part of a path.
# A line break a structured answer writes as ``\\n`` ends the token before it.
_SIGNED = re.compile(
    r"(?:(?<![\w-])|(?<=\\[nrt]))--?[a-z][\w-]*"
    r"|(?:(?<![\w/\\.:-])|(?<=\\[nrt]))/(?:\?|[a-z][\w-]*)(?![\w/-]|\\(?![nrt]))",
    re.IGNORECASE,
)
# A word the text quotes, in quotes of any kind or escaped ones; the key of a
# structured answer (``"key": 1``) is none.
_QUOTED = re.compile(r"""(["'`])([a-z][\w-]*)\\?\1(?!\s*:)""", re.IGNORECASE)
# A name without its sign is looked for from this length on: ``'a'`` is a character.
BARE_MIN = 3


class OptionNames:
    """The rule for "a text names an option", for one set of options.

    An option with a sign is named where the text holds it whole, sign
    included. A bare word (a name a parser declares, or an option without its
    sign) is an ordinary word of any text, so it counts only where the text
    quotes it. In a tool's answer the quotes are no mark, since a structured
    answer quotes every value: an option the file writes with a sign counts
    there only with it (:meth:`named_in_answer`).
    """

    def __init__(self, names: Iterable[str]) -> None:
        kept = tuple(names)
        self._signed = {name for name in kept if name[:1] in ("-", "/")}
        self._unsigned = {name for name in kept if name not in self._signed}
        self._bare = {
            bare
            for name in kept
            if len(bare := name.lstrip("-/")) >= BARE_MIN or name not in self._signed
        }

    def __len__(self) -> int:
        return len(self._bare | {name.lstrip("-/") for name in self._signed})

    def named_in(self, text: str) -> set[str]:
        """The options a sentence names, each without its sign."""
        return self._named(text, self._bare)

    def named_in_answer(self, output: str) -> set[str]:
        """The options a tool's answer holds, each without its sign."""
        return self._named(output, self._unsigned)

    def _named(self, text: str, quoted: set[str]) -> set[str]:
        signed = {
            m.group().lstrip("-/") for m in _SIGNED.finditer(text) if m.group() in self._signed
        }
        return signed | {m.group(2) for m in _QUOTED.finditer(text) if m.group(2) in quoted}


@dataclass(frozen=True)
class OptionTexts:
    """The option-like texts, the program's own functions first, and where they stand.

    ``entries`` are the ledger entries that hold them; ``functions`` the
    functions, where the index states them; ``declared_in`` the function whose
    single words stand among them, ``None`` where none was read so.
    """

    texts: tuple[str, ...] = ()
    entries: tuple[str, ...] = ()
    functions: tuple[int, ...] = ()
    declared_in: int | None = None

    def __bool__(self) -> bool:
        return bool(self.texts)

    def names(self) -> tuple[str, ...]:
        """The options alone, without the words after them: no usage line, each once."""
        found: dict[str, None] = {}
        for text in self.texts:
            option = _OPTION.match(text[:LINE_READ])
            if option:
                found[option.group().strip()] = None
            elif _WORD.fullmatch(text):
                found[text] = None
        return tuple(found)


def states_usage(text: str) -> bool:
    """Whether a line of ``text`` is a usage line: what the text names there is an example."""
    return any(_USAGE.match(line[:LINE_READ]) for line in text.splitlines())


@dataclass(frozen=True)
class _Holder:
    """The lines one function, or one strings answer, holds."""

    entry: str
    usage: tuple[str, ...]
    options: tuple[str, ...]
    function: int | None = None
    own: bool = False


def _lines(texts: Iterable[str], slash: bool) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """The usage lines and the options among ``texts``, once each, in order."""
    usage: dict[str, None] = {}
    options: dict[str, None] = {}
    for text in texts:
        for line in text.splitlines():
            head = line[:LINE_READ]
            if _USAGE.match(head):
                usage[line.strip()] = None
            elif (
                _OPTION.match(head)
                and not _NO_NUMBER.match(head)
                and (slash or not head.lstrip().startswith("/"))
            ):
                options[line.strip()] = None
    return tuple(usage), tuple(options)


def _texts_of(function: ProgramFunction) -> list[str]:
    return [t.text for t in function.texts] + [t for table in function.tables for t in table.texts]


def _strings_of(entry: Any) -> list[str]:
    """The texts a strings answer lists, by its declaration; none of any other entry."""
    if getattr(entry, "ok", True) is False:
        return []
    facts = facts_of(entry)
    structured = getattr(entry, "structured", None)
    if facts is None or facts.kind not in STRING_KINDS or structured is None:
        return []
    return [
        value
        for row in facts.row_values(structured)
        for value in row.get("text") or ()
        if isinstance(value, str)
    ]


def _declared(found: ProgramMap) -> tuple[int, tuple[str, ...]] | None:
    """The own function with the most single words beside phrases, and its words."""
    best: tuple[int, int, tuple[str, ...]] | None = None
    for address in found.own():
        texts = dict.fromkeys(t.strip() for t in _texts_of(found.functions[address]))
        words = tuple(t for t in texts if _WORD.fullmatch(t))
        phrases = sum(1 for t in texts if _PHRASE.fullmatch(t[:LINE_READ]))
        score = min(len(words), phrases)
        if score >= DECLARED_MIN and (best is None or score > best[0]):
            best = (score, address, words)
    return None if best is None else best[1:]


def option_texts(pack: Sequence[Any], *, slash: bool = True) -> OptionTexts:
    """The option-like texts the pack's entries hold; empty where the file shows none.

    ``slash``: whether ``/name`` is an option of the file's platform.
    """
    found = program_map(pack)
    own_known = bool(found.own())
    holders: list[_Holder] = []
    for address, function in sorted(found.functions.items()):
        usage, options = _lines(_texts_of(function), slash)
        if usage or (options and (function.own or not own_known)):
            holders.append(_Holder(found.entry, usage, options, address, function.own))
    for entry in pack:
        usage, options = _lines(_strings_of(entry), slash)
        if usage or options:
            holders.append(_Holder(str(getattr(entry, "id", "") or ""), usage, options))
    used = [u for holder in holders for u in holder.usage]
    if not used and all(len(holder.options) < OPTIONS_MIN for holder in holders):
        return OptionTexts()

    declared = _declared(found) if any("%" in u for u in used) else None
    # A function that prints a usage line lists the program's own options; the
    # program's own code comes before what a library or the whole file holds.
    holders.sort(key=lambda h: (not h.own, not h.usage, h.function is None))
    texts: dict[str, None] = {}
    entries: dict[str, None] = {}
    functions: dict[int, None] = {}
    if declared is not None:
        texts.update(dict.fromkeys(declared[1]))
        entries[found.entry] = None
        functions[declared[0]] = None
    for holder in holders:
        new = [t for t in (*holder.usage, *holder.options) if t not in texts]
        if not new:
            continue
        texts.update(dict.fromkeys(new))
        entries[holder.entry] = None
        if holder.function is not None:
            functions[holder.function] = None
    return OptionTexts(
        tuple(texts),
        tuple(e for e in entries if e),
        tuple(functions),
        None if declared is None else declared[0],
    )
