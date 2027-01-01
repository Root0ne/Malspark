"""What stands beside a code listing: what the function index states at the addresses it names.

A decompiler or a disassembler writes a datum or a callee by its address
wherever its own analysis found no text or name there: always for texts counted
by their length, and for a program without names. The pack's function index
(``analysis.program_map``) states many of them, read from the file itself, so
they are said at once beside the listing, with the index's entry to cite.

An answer is a listing by the kind its tool declares, or, for a tool that
declares none, by the platform's rules for one (its name, or an answer that
reads as code: ``core.undeclared_tools``). Whatever such a tool is for, an
answer that reads as code gets the note; a declared memory read, search or
cross-reference list does not. Nor does an answer about another file.

An address is ``0x…``, an assembler's ``…h``, bare hex digits, or the
hexadecimal run that ends an identifier. A listing that writes no address of
the image is read for offsets from its base, and there only what cannot be a
plain number: a label, the start of an instruction's line, a bracketed
address, the target of a call or a jump.
Only an address where a text, its header, a table or a function starts is said,
never one inside. A text or a name the listing shows is not said again, nor what stands
beside an earlier answer of the same conversation that is still in it. Linear
in the answer; the answer itself stays as it was.

A call of any tool on the file may ask about an address itself, and a search for what
refers to a place inside a text finds nothing, since code refers to its start.
So beside any answer, an empty or a failed one too, stands what the index
states of the address asked for and the answer does not show: the text it lies
in and the functions that refer to it, or the function that starts there.

A search by text or by name that found nothing may have looked where the file
does not say it so: a text counted by its length ends at no terminator, and a
name may be an import's. Where such a call's answer holds nothing, the literal
texts among its arguments are looked for in the index's texts, names and
imports, and what holds them is said. A text the index does not hold either is
not mentioned: the index holds what code refers to, not every byte of the file.
And where the argument is a word of its tool's own making that an earlier answer
gave beside an import's name, the import and the functions that call it are said.

A sentence stands only where it is certain what the call was about; else nothing
is said. The call was about the sample: every value it gives is understood, and
neither it nor an earlier call of the same source names or takes up another file
(``analysis.call_subject``), and the tool reads no detonation's record and no
reference. Whatever is said names the sample as what it is said of. The argument
was a text searched for, a name or an address by what its own schema says of it,
else by its name. What is a reading is worded as one: an address below the image
base is read as an offset from it.
"""

from __future__ import annotations

import json
import re
import threading
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from malspark.agents.number_texts import NumberText, number_texts
from malspark.analysis.call_subject import argument_words, surely_of_the_sample
from malspark.analysis.handed_calls import (
    MADE_SAID,
    CallWords,
    Numbers,
    by_callee,
    callee_said,
    own_characters,
    texts_handed,
    values_headed,
    whole_numbers,
)
from malspark.analysis.program_map import (
    INDEX_KIND,
    TEXTS_APART,
    HandedList,
    ProgramMap,
    ProgramText,
    Sighting,
    TextTable,
    name_family,
    program_map,
)
from malspark.core.declared_reading import declarations, kind_of, reads_as
from malspark.core.program_reading import PROGRAM_ROLES
from malspark.core.tool_declarations import SANDBOX, SANDBOX_ROLE, ToolDeclarations
from malspark.core.undeclared_tools import (
    declares_a_kind,
    entry_address_arguments,
    entry_facts,
    entry_is_strings_source,
    entry_lists_any_code,
    holds_code,
    named_as_address,
    reads_xrefs,
)
from malspark.pipeline.validation import (
    _BARE_ADDRESS,
    _HEX_ADDRESS,
    _SUFFIXED_ADDRESS,
    _address_value,
    generic_function_name,
)
from malspark.schemas.evidence import ENTRY_ID_RE
from malspark.tools.artefact_index import SERVED_BY, sample_text

if TYPE_CHECKING:
    from malspark.agents.failed_call_notes import OfferedTool

__all__ = [
    "LISTS_SIZES",
    "MAX_LISTS_CHARS",
    "MAX_NOTE_CHARS",
    "NOTE_SIZES",
    "ListingNotes",
    "OfferedArguments",
    "ProgramMapReader",
    "is_a_listing",
    "offered_arguments",
    "offers_code",
]

# The longest note, and the most characters of one text or name in it.
MAX_NOTE_CHARS = 4_500
# What the calls of one function that are handed texts have beside that, so they take no room
# from the rest nor from another function's; and the sizes all of them together have, the
# largest the conversation has room for.
MAX_LISTS_CHARS = 6_000
LISTS_SIZES = (24_000, MAX_LISTS_CHARS, 0)
# The sizes a note is written in, the largest the conversation has room for.
NOTE_SIZES = (MAX_NOTE_CHARS, 1_000)
MAX_TEXT_CHARS = 200
# How many texts of one table are spelled out; the rest are counted.
_TABLE_TEXTS = 6
# How many functions outside the program's own code one listing is told by name.
_LIBRARY_NAMES = 8
# How many texts of a function that a listing calls are quoted, and how much of each.
_CALLED_TEXTS = 2
_CALLED_TEXT_CHARS = 80
# How many imports such a function calls are named where no text says what it does.
_CALLED_IMPORTS = 3
# How much of a text that stands in a call above is repeated beside its address.
_HANDED_TEXT_CHARS = 32
# How many of the calls of one listing that never return are named; the rest are counted.
_ENDS = 12
# The characters of a note kept for the sentence that names what it leaves out.
_LEFT_OUT_ROOM = 320
# How much of a text a listing shows where it shows the text.
_SHOWN_CHARS = 16
# The shortest text looked for at the start of a quoted one.
_OPENING_FLOOR = 4
# The longest word of a listing read for the names it uses.
_WORD_CHARS = 256

# How many functions that refer to one text are named; the rest are counted.
_REFERRING = (6, 2, 0)
# How many bytes of a text a dump shows where it shows the text.
_DUMPED_BYTES = 8
# The longest argument read for an address where its name says nothing of one.
_ASKED_CHARS = 80

# The hexadecimal run that ends an identifier (``DAT_0053d593``, ``PTR_s_a_0053d593``).
_LABEL = re.compile(r"(?<=[_.])(?:0x)?([0-9a-f]{4,16})(?![0-9a-z_])", re.IGNORECASE)
# The same as a disassembler pads it, which no local variable's offset is.
_PADDED_LABEL = re.compile(r"(?<=[_.])(?:0x)?([0-9a-f]{8,16})(?![0-9a-z_])", re.IGNORECASE)
# Data whose address a decompiled listing takes (``&DAT_00409000``).
_ADDRESS_TAKEN = re.compile(r"&[a-z]{1,16}_(?:0x)?([0-9a-f]{4,16})(?![0-9a-z_])", re.IGNORECASE)
# An address a memory operand is, no segment before it, and a call's or a jump's target.
_OPERAND = re.compile(
    r"(?<![:\w])\[[ \t]{0,4}0x([0-9a-f]{4,16})[ \t]{0,4}\]"
    r"|\b(?:call|j[a-z]{1,4})[ \t]{1,16}(?:0x)?([0-9a-f]{4,16})(?![0-9a-z_])",
    re.IGNORECASE,
)
# The address an instruction's line begins with, behind a disassembler's gutter.
_LINE_START = re.compile(
    r"^[ \t│>*|]{0,16}(?:0x)?([0-9a-f]{6,16})(?=[ \t:])", re.IGNORECASE | re.MULTILINE
)
# A short text between two quotes of one kind; every quote may open one.
_SHORT_QUOTED = re.compile(r"(?=([\"'])(.{1,15}?)\1)", re.DOTALL)
# The words of a listing as a name may stand in it, and what a decompiler writes as ``_``.
_WORD = re.compile(r"[^\s,;=&|!<>+{}\"']+")
_NOT_A_NAME_CHARACTER = re.compile(r"[^0-9A-Za-z]+")
# A name that reads as one word and holds nothing a note's own punctuation is.
_PLAIN_NAME = re.compile(r"[\w.$@?*()/:~-]{1,200}", re.ASCII)
# An escape of a JSON text that no longer parses.
_JSON_ESCAPE = re.compile(r"\\([nrt\"\\/])")
_JSON_ESCAPES = {"n": "\n", "r": "\r", "t": "\t"}

HEAD = (
    "The function index [{entry}], read from the sample, states what stands at addresses this "
    "listing names; cite [{entry}] for it."
)
# The opening of a later listing note: the first of the conversation says what the index is.
HEAD_AGAIN = "[{entry}] also states:"
SEARCHED = (
    "The function index [{entry}], read from the sample, holds what this search did not find; "
    "cite [{entry}] for it: {facts}."
)
SEARCHED_AGAIN = "[{entry}] also holds what this search did not find: {facts}."
# The same of a call that failed, or that asked for a name and is no search.
HELD = (
    "{outcome}; the function index [{entry}], read from the sample, holds this; "
    "cite [{entry}] for it: {facts}."
)
HELD_AGAIN = "{outcome}; [{entry}] also holds: {facts}."
FAILED = "This call failed"
FOUND_NOTHING = "This call found nothing"
SEARCHED_MORE = " Of the other texts searched for, {counts}; {served}."
IMPORTED = (
    "[{beside}] gives {word} beside the import {name}, which the function index [{entry}] says "
    "is {callers}."
)
ASKED = (
    "The function index [{entry}], read from the sample, states this; "
    "cite [{entry}] for it: {facts}."
)
ASKED_AGAIN = "[{entry}] also states: {facts}."
ASKED_MORE = " It also knows {count} more of the addresses asked for; {served}."
OFFSETS = (
    " The addresses in this listing are below the image base {base}; they are read as offsets "
    "from it."
)
NOT_SHOWN = " Not shown here, and so not absent: {named}; {served}."
SAID_BEFORE = " Said beside an earlier answer above: {named}."
# The calls of a listing that never return, and the same again.
ENDS = (
    "Calls in this listing that never return, as [{entry}] states: {named}. What stands directly "
    "behind one of them in the same block is not reached from it, though the listing runs on."
)
ENDS_AGAIN = "Calls here that never return ([{entry}]): {named}."
# What a listing quotes or comments on, and a disassembler's comment behind an instruction.
_QUOTED_OR_COMMENT = re.compile(
    r"""/\*.*?(?:\*/|\Z)|//[^\n]*|"(?:[^"\\\n]|\\.)*+"?|'(?:[^'\\\n]|\\.)*+'?""", re.DOTALL
)
_LINE_COMMENT = re.compile(
    r"^([^\w;\n]*+(?:(?:0x)?[0-9a-f]{6,16}\b[^;\n]*+)?);[^\n]*", re.IGNORECASE | re.MULTILINE
)
# The form of a call: a name before a bracket, or what a call instruction names.
_CALL_WRITTEN = re.compile(r"(?<![\w@?$.~:])([\w@?$.~]++(?:::[\w@?$.~]++)*+)[ \t]*+\(")
_CALL_OPERAND = re.compile(r"\bcallq?[ \t]++([^;#\n]{1,200})", re.IGNORECASE)
_OPERAND_NAME = re.compile(r"[\w@?$.~:!]+")
# A type before the name makes it a declaration, unless its last word is one of these.
_TYPE_BEFORE = re.compile(r"[ \t]*[A-Za-z_](?:\w|::|[ \t*&])*[ \t*&]")
_LAST_WORD = re.compile(r"(\w+)[ \t]*$")
_NO_TYPES = frozenset({"return", "else", "do", "co_return", "co_await", "await"})
# How much of a line is read for such a type.
_LINE_BEFORE = 200
# What a decompiler writes around the name of an import or a function.
_NAME_PREFIX = re.compile(
    r"^(?:.*\.(?:dll|drv|exe)(?:::|[_!.]))?(?:_*(?:sym|sub|imp|go|j|thunk)[._]+)*|@[0-9]+$",
    re.IGNORECASE,
)


def _plain(text: str) -> str:
    """The answer's words as its tool meant them: a JSON answer's keys and strings, one a line."""
    said = text.lstrip()
    if said[:1] not in ("{", "["):
        return text
    try:
        document: Any = json.loads(said)
    except (ValueError, RecursionError):
        return _JSON_ESCAPE.sub(lambda m: _JSON_ESCAPES.get(m.group(1), m.group(1)), text)
    out: list[str] = []
    stack: list[Any] = [document]
    while stack:
        value = stack.pop()
        if isinstance(value, str):
            out.append(value)
        elif isinstance(value, Mapping):
            stack.extend(part for pair in reversed(list(value.items())) for part in reversed(pair))
        elif isinstance(value, list):
            stack.extend(reversed(value))
    return "\n".join(out)


def is_a_listing(entry: Any, plain: str) -> bool:
    """Whether an answer lists code: by its tool's kind or name, else by how it reads."""
    if entry_lists_any_code(entry):
        return True
    return not declares_a_kind(entry_facts(entry)) and holds_code(plain)


def _found(text: str, patterns: Iterable[re.Pattern[str]]) -> list[int]:
    """The addresses ``patterns`` read in ``text``, once each, in the order they stand."""
    at: dict[int, int] = {}
    for pattern in patterns:
        for match in pattern.finditer(text):
            address = int(next(group for group in match.groups() if group), 16)
            at[address] = min(at.get(address, match.start()), match.start())
    return sorted(at, key=at.__getitem__)


def _addresses(
    entry: Any, text: str, held: ProgramMap, offered: OfferedArguments | None = None
) -> tuple[list[int], bool]:
    """The virtual addresses a listing names, and whether it writes them as offsets.

    Offsets in the file are no offsets from the image base: they are not read.
    """
    called = generic_function_name()
    offered = offered or OfferedArguments()
    written = (_HEX_ADDRESS, called, _LABEL, _SUFFIXED_ADDRESS, _BARE_ADDRESS)
    named = _found(text, (*written, _LINE_START, _OPERAND))
    base = held.image_base
    if not base:
        return named, False
    stated: tuple[Mapping[int, Any], ...] = (held.functions, held.names, held.texts, held.tables)
    end = max((max(part) for part in stated if part), default=base)
    args = getattr(entry, "args", None) or {}
    asked = [_address_value(args[name]) for name in entry_address_arguments(entry) if name in args]
    if any(address is not None and base <= address <= end for address in [*asked, *named]):
        return [address for address in named if address >= base], False
    if any(_is_a_file_offset(name, offered) and _is_given(args[name]) for name in args):
        return [], False
    offsets = _found(text, (called, _PADDED_LABEL, _LINE_START, _OPERAND))
    return [base + offset for offset in offsets if offset < base], True


def _windows(text: str) -> Iterator[str]:
    return (text[at : at + _SHOWN_CHARS] for at in range(len(text) - _SHOWN_CHARS + 1))


class _Shown:
    """Which of the texts and names a note could say the listing already shows."""

    def __init__(self, listing: str, texts: Iterable[str], names: Iterable[str]) -> None:
        heads = {head for text in texts for head in self._heads(text) if len(head) == _SHOWN_CHARS}
        self._heads_shown = heads.intersection(_windows(listing)) if heads else set()
        self._quoted = {match.group(2) for match in _SHORT_QUOTED.finditer(listing)}
        wanted = {_as_a_word(name) for name in names}
        self._names = wanted.intersection(_words(listing)) if wanted else set()

    @staticmethod
    def _heads(text: str) -> tuple[str, str]:
        """The start of a text as it is and as a listing writes it, its breaks written out."""
        head = text[:_SHOWN_CHARS]
        return head, sample_text(head)[1:-1][:_SHOWN_CHARS]

    def text(self, text: str) -> bool:
        return any(
            head in (self._heads_shown if len(head) == _SHOWN_CHARS else self._quoted)
            for head in self._heads(text)
        )

    def name(self, name: str) -> bool:
        return _as_a_word(name) in self._names


def _as_a_word(name: str) -> str:
    """A name with every run of other characters as one ``_``, as decompilers write it."""
    return _NOT_A_NAME_CHARACTER.sub("_", name).strip("_")


def _words(listing: str) -> Iterator[str]:
    """Every name a word of the listing may be: its starts at a part's end, a prefix taken off."""
    for match in _WORD.finditer(listing):
        parts = _as_a_word(match.group()[:_WORD_CHARS]).split("_")
        for first in (0, 1):
            said = ""
            for part in parts[first:]:
                said = f"{said}_{part}" if said else part
                yield said


def _quoted(
    text: str,
    length: int | None = None,
    most: int = MAX_TEXT_CHARS,
    numbers: Numbers = (),
) -> str:
    """A text of the sample, quoted, escaped and bounded, with its length where it is cut.

    ``length`` is its size in bytes where the index states one: the index may hold less of it.
    ``most`` is how many characters of it are quoted. The ``numbers`` of values that stand in
    it are none of its characters, and none is cut in two.
    """
    head = text[: whole_numbers(most, numbers)]
    said = sample_text(head)
    while len(said) > most + 2:
        size = min(len(head) - 1, len(head) * most // len(said))
        head = head[: whole_numbers(size, numbers)]
        said = sample_text(head)
    if length is not None and length > len(text.encode("utf-8", "surrogatepass")):
        return f"{said} (the first {len(head)} characters of its {length} bytes)"
    if len(head) == len(text):
        return said
    first, size = (own_characters(len(one), numbers) for one in (head, text))
    return f"{said} (the first {first} of its {size} characters)"


def _counted(count: int, one: str, many: str) -> str:
    return f"{count} {one if count == 1 else many}"


@dataclass(frozen=True)
class _Fact:
    """One thing to say: what it is, where it stands, and its words, written only when asked."""

    part: str
    address: int
    words: Callable[[], str]
    # A function the index places outside the program's own code.
    library: bool = False
    # The call that is handed texts; the text a part is of, and its words where that text
    # stands in such a call.
    call: HandedList | None = None
    text: str = ""
    short: Callable[[], str] | None = None


# How many values of one call a copy of its line may say behind it.
_VALUES_BEHIND = 20
# How far the values beyond those are counted.
_VALUES_COUNTED = 200
# What a conversation was told where it was told what the numbers in such a call are.
_MARKS = ("marks", "")
# The parts of a note in its order: what each is headed with, and what one and several of it
# are called where they are named by address alone.
_CALLS = "Calls that are handed texts, the texts in their order"
_PARTS = {
    "elsewhere": (
        "Calls handed texts this answer does not show, as where the listing goes on on another page"
    ),
    "inside": (
        "Calls that enter a function behind its start, so the result and the arguments this "
        "listing shows for them are the decompiler's making, and the code right before the call "
        "sets what it works on; each with the function it lies in"
    ),
    "number": "Numbers of this listing whose bytes read as text, the lowest byte first",
    "text": "Texts",
    "table": "Tables of texts",
    "function": "Functions",
    "unread": (
        "Data this listing takes the address of at which the index has read no table and no text "
        "of two characters or more"
    ),
    "handed": "Where the texts of these calls stand",
}
_SEVERAL = {
    "list": ("the call at", "the calls at"),
    "elsewhere": ("the call at", "the calls at"),
    "inside": ("the place called at", "the places called at"),
    "number": ("the number", "the numbers"),
    "text": ("the text at", "the texts at"),
    "table": ("the table of texts at", "the tables of texts at"),
    "function": ("the function", "the functions"),
    "unread": ("the data without a text at", "the data without a text at"),
}


def _table_words(table: TextTable) -> str:
    """How many texts a table holds, as the file states it or as far as it reads, and the first."""
    texts, entries = table.texts, table.entries
    apart = table.apart
    rest = [text for text in texts if text not in apart][:_TABLE_TEXTS]
    listed = ", ".join(map(_quoted, rest))
    more = entries - len(apart) - len(rest)
    held = table.counted()
    if not listed:
        return held
    if apart:
        held += (
            f", {TEXTS_APART.format(n=len(apart))}: {', '.join(map(_quoted, apart))}; the others"
        )
    return f"{held}: {listed}" + (f" ({more} more)" if more else "")


def _function_words(name: str, own: bool) -> str:
    # The names come from the file: one that is no plain word is quoted as a text is.
    said = name if _PLAIN_NAME.fullmatch(name) else _quoted(name) if name else ""
    return " ".join(part for part in (said, "(the program's own code)" if own else "") if part)


# What a format fills in, and what is read as a word of a text.
_FILLED_IN = re.compile(
    r"%[-+ #0]*[\d*]*(?:\.[\d*]+)?(?:hh?|ll?|I64|[zjtLw])?[A-Za-z]|\{[^{}]{0,20}\}"
)
_TEXT_WORD = re.compile(r"[^\W\d_]{3,24}(?![^\W\d_])")


def _says_something(text: str) -> int:
    """How many words a text holds beside what a format fills in; 0 where it is no words.

    A text of one word says something from four letters on. One that is mostly no
    words is data, and letters that follow each other as in an alphabet are no word.
    """
    said = _FILLED_IN.sub(" ", text[:MAX_TEXT_CHARS])
    words = [word for word in _TEXT_WORD.findall(said) if not _is_a_series(word)]
    letters = sum(map(len, words))
    if 2 * letters < len("".join(said.split())) or (len(words) == 1 and letters < 4):
        return 0
    return len(words)


def _is_a_series(word: str) -> bool:
    """Whether most letters of a word are the one before or the next of the alphabet."""
    steps = [ord(b) - ord(a) for a, b in zip(word, word[1:], strict=False)]
    return 2 * sum(step in (0, 1) for step in steps) > len(steps)


def _telling(texts: Iterable[ProgramText], held: ProgramMap) -> list[str]:
    """The texts of a function that say most of what it does, at most ``_CALLED_TEXTS``.

    First those of several words, then those the fewest functions refer to, then
    the shorter ones: all by what the text and the index state, whatever its language.
    """
    ranked: dict[str, tuple[bool, bool, int, int]] = {}
    for text in texts:
        words = _says_something(text.text)
        if words:
            users = len(held.referring_to(text.address))
            size = len(text.text)
            ranked.setdefault(text.text, (words < 2, size > _CALLED_TEXT_CHARS, users, size))
    return sorted(ranked, key=lambda text: (ranked[text], text))[:_CALLED_TEXTS]


def _called_words(name: str, texts: Sequence[str], imports: Sequence[str] = ()) -> str:
    """A called function's name and texts of its own code, said as that function's; where none
    says anything, the imports it calls."""
    said = _function_words(name, False)
    if not texts and imports:
        listed = ", ".join(_function_words(one, False) for one in imports[:_CALLED_IMPORTS])
        more = len(imports) - _CALLED_IMPORTS
        listed += f" and {_counted(more, 'more import', 'more imports')}" if more > 0 else ""
        return f"{said} (that function calls {listed})".lstrip()
    if not texts:
        return said
    listed = ", ".join(_quoted(text, most=_CALLED_TEXT_CHARS) for text in texts)
    return f"{said} (that function's texts: {listed})".lstrip()


def _text_words(at: int, text: ProgramText, quotes: bool = True, most: int = MAX_TEXT_CHARS) -> str:
    """A text at the address ``at``: itself, or the header there with where the text stands."""
    said = _quoted(text.text, text.length, most) if quotes else ""
    if at == text.address:
        return said
    return f"(pointer and length of the text at {hex(text.address)}) {said}".rstrip()


def lists_told(held: ProgramMap) -> Iterator[str]:
    """Each call that is handed texts, for who reads a quoted one again (``extractors.told_rows``):
    a line with its function, what it goes to and the call, as a note says it beside a listing and
    the pack in its function's line; then the head of its values and a line for each, twice where
    its maker's texts are said with it, and how many are left out."""
    for function, lists in held.lists_of.items():
        words = CallWords.of(held, function)
        for one in lists:
            name = one.name or ("" if one.through else _callee_name(one.callee, held))
            to = callee_said(one, name, lambda n: _function_words(n, False))
            lines = [f"The calls of {hex(function)}: {to}: {words.said(one)}"]
            if numbers := words.numbers([one], most=_VALUES_BEHIND):
                bare = words.lines(numbers, texts=False)
                whole = [line for n in numbers for line in words.lines([n])]
                lines += [values_headed(function), *dict.fromkeys([*bare, *whole])]
                found = len(words.numbers([one], most=_VALUES_COUNTED))
                if more := found - len(numbers):
                    least = "at least " if found >= _VALUES_COUNTED else ""
                    said = _counted(more, "more value", "more values")
                    lines.append(f"{least}{said} not said here")
            yield "\n".join(lines)


def _opening(text: str) -> str:
    """How C code writes the start of a text, its quote with it; nothing for a very short one."""
    if len(text) < _OPENING_FLOOR:
        return ""
    return json.dumps(text[:_SHOWN_CHARS], ensure_ascii=False)[:-1][: _SHOWN_CHARS + 1]


def _list_facts(
    listing: str, addresses: Iterable[int], asked: Iterable[int], held: ProgramMap
) -> list[_Fact]:
    """The lists of texts the code of a listing hands to a call, in the order of their calls.

    A list is of a listing that names its function or its call, names or shows
    every text of it, and names what is called where it names any function
    that its own calls. Two kinds of text are not asked for: one the index
    places nowhere, as a very short one, and one a result was made from, since a
    decompiler may leave out an argument of a call. The texts of a list may
    each have been said already; their order was not. Where the listing names
    the call and not every text, as one page of a long one, the call is said
    with the row that states its list whole.
    """
    if not held.lists:
        return []
    named = {*addresses, *asked}
    texts = {text.text for a in named if (text := held.text_at(a))}
    of_lists = {text for one in held.lists for text in one.texts}
    called = {one.function: held.calls.get(one.function, ()) for one in held.lists}
    names = {name for one in held.lists if (name := one.name)}
    names |= {held.name_at(a) for f, callees in called.items() for a in (f, *callees)} - {""}
    shown = _Shown(listing, of_lists, names)

    # How a listing opens a quoted text, which may run on into the texts behind it.
    quotes = [match.start() for match in re.finditer('"', listing)]
    sizes = {len(_opening(text)) for text in of_lists} - {0}
    opened = {listing[at : at + size] for size in sizes for at in quotes}

    def names_it(address: int | None) -> bool:
        if address is None:
            return False
        name = held.name_at(address)
        return address in named or bool(name and shown.name(name))

    # The functions of which the listing names one they call.
    calling = {function for function, callees in called.items() if any(map(names_it, callees))}
    found: dict[int, HandedList] = {}
    elsewhere: dict[int, int] = {}
    for one in held.lists:
        if one.call not in named and not names_it(one.function):
            continue
        there = {text for text in one.texts if text in texts or shown.text(text)}
        there |= {text for text in one.texts - there if _opening(text) in opened}
        entries = {item for item in one.items if isinstance(item, str)}
        if not there or any(text in held.placed_texts for text in entries - there):
            if one.call in named:
                elsewhere[one.call] = one.function
            continue
        if (one.callee is not None or one.name) and one.call not in named:
            is_named = names_it(one.callee) or bool(one.name and shown.name(one.name))
            if not is_named and one.function in calling:
                continue
        found[one.call] = one
    facts = [
        _Fact("list", call, lambda c=call: hex(c), call=one)  # type: ignore[misc]
        for call, one in sorted(found.items())
    ]
    for call, function in sorted(elsewhere.items()):
        whole = f"(whole in the row of {hex(function)} in [{held.entry}])"
        facts.append(_Fact("elsewhere", call, lambda w=whole: w))  # type: ignore[misc]
    return facts


def _inside_facts(
    listing: str, addresses: Sequence[int], asked: Iterable[int], held: ProgramMap, offsets: bool
) -> list[_Fact]:
    """The places a decompiled listing calls as functions that lie inside one the file states.

    A decompiler makes a function of its own of every place a call goes to, with a result and
    arguments; the file's function table says which of them start none (``ProgramMap.lies_in``).
    """
    if not held.named_by:
        return []
    base = held.image_base if offsets else 0
    called = {
        base + int(match.group(1), 16)
        for match in generic_function_name().finditer(listing)
        if listing[match.end() : match.end() + 4].lstrip().startswith("(")
    }
    named = {*addresses, *asked}

    def said(start: int) -> str:
        return f"in {_function_words(held.name_at(start), False)} {hex(start)}".replace("  ", " ")

    return [
        _Fact("inside", address, lambda s=start: said(s))  # type: ignore[misc]
        for address in addresses
        if address in called and (start := held.lies_in(address, named)) is not None
    ]


def _unread_facts(
    listing: str, addresses: Iterable[int], held: ProgramMap, offsets: bool
) -> list[_Fact]:
    """The data whose address a listing of the program's own code takes and the index reads no
    text at, among the addresses it states texts at."""
    stated = [*held.texts, *held.tables]
    if not stated or held.rows_left_out:
        return []
    low, high, base = min(stated), max(stated), held.image_base if offsets else 0
    taken = {base + int(match.group(1), 16) for match in _ADDRESS_TAKEN.finditer(listing)}
    named = set(addresses)
    if not any((one := held.function_at(a)) is not None and one.own for a in named):
        return []
    return [
        _Fact("unread", address, str)
        for address in addresses
        if address in taken
        and low <= address <= high
        and not (held.text_at(address) or held.table_at(address) or held.text_over(address))
        and not (held.function_at(address) or held.name_at(address))
    ]


def _names_called(listing: str) -> list[str]:
    """What a listing calls, as it writes it: outside quotes and comments, and no declaration.

    A name that starts its line is the head of a definition, its type on the line above.
    """
    code = _LINE_COMMENT.sub(r"\1", _QUOTED_OR_COMMENT.sub(" ", listing))
    found = []
    for match in _CALL_WRITTEN.finditer(code):
        start = match.start()
        since = max(code.rfind("\n", max(0, start - _LINE_BEFORE), start) + 1, start - _LINE_BEFORE)
        before = code[max(0, since) : start]
        last = _LAST_WORD.search(before)
        if start and code[start - 1] == "\n":
            continue
        if not _TYPE_BEFORE.fullmatch(before) or (last and last.group(1) in _NO_TYPES):
            found.append(match.group(1))
    for match in _CALL_OPERAND.finditer(code):
        found += _OPERAND_NAME.findall(match.group(1))
    return list(dict.fromkeys(found))


def _ends_named(
    listing: str,
    addresses: Iterable[int],
    asked: Iterable[int],
    held: ProgramMap,
    read: Callable[[str], Iterable[int]],
) -> str:
    """The functions and imports a listing writes a call of and that never return to it.

    Each is one the function asked for (with none, a function named in the listing) calls, as
    the index states it, and the listing calls by its address, which ``read`` reads, or by its
    name. None is a function where the caller, any caller while the call asked for none, may
    hold an exception handler, which may go on right behind a call that raises. The program's
    own functions come first.
    """
    if not (held.never_return or held.imports_never_return):
        return ""
    asked = set(asked)
    named = asked or set(addresses)
    callees = {c for a in named for c in held.calls.get(a, ()) if c != a and c in held.never_return}
    handling = held.callers_that_handle
    handling = handling & {*asked, *addresses} if asked else handling
    callees.difference_update(*(held.calls.get(a, ()) for a in handling))
    imports = {
        n for a in named for n in held.imports_of.get(a, ()) if n in held.imports_never_return
    }
    if not (callees or imports):
        return ""
    calls = _names_called(listing)
    shown_at = set(addresses).intersection(read("\n".join(f"call {call}" for call in calls)))
    shown = {_as_a_word(said) for call in calls for said in (call, _NAME_PREFIX.sub("", call))}
    found = [
        f"{hex(a)} {_function_words(held.name_at(a), _is_own(held, a))}".rstrip()
        for a in sorted(callees, key=lambda a: (not _is_own(held, a), a))
        if a in shown_at or _as_a_word(held.name_at(a) or "?") in shown
    ]
    found += [name for name in sorted(imports) if _as_a_word(name) in shown]
    if more := len(found[_ENDS:]):
        found[_ENDS:] = [f"{more} more"]
    return ", ".join(found)


def _number_facts(listing: str) -> list[_Fact]:
    """The numbers of a listing that are the bytes of a text, as a compiler stores a short one."""

    def said(one: NumberText) -> str:
        if not one.behind:
            return f"is {_quoted(one.text)}"
        behind = ", ".join(map(hex, one.behind))
        return f"with {behind} stored right behind it is {_quoted(one.text)}"

    return [
        _Fact("number", one.number, lambda o=one: said(o))  # type: ignore[misc]
        for one in number_texts(listing)
    ]


def _facts(
    listing: str, addresses: Sequence[int], held: ProgramMap, asked: Iterable[int] = ()
) -> list[_Fact]:
    """What the index states at ``addresses`` and the listing does not show, in a note's order.

    ``asked`` are the addresses the call asked for. A function outside the program's own
    code that a function named here calls is said with texts of its own code.
    """
    # A text stands where it starts, or behind the header at the address the listing names.
    texts = [(a, text) for a in addresses if (text := held.text_at(a)) and text.text]
    tables = [table for a in addresses if (table := held.table_at(a))]
    functions = []
    named = {*addresses, *asked}
    called = {callee for a in named for callee in held.calls.get(a, ()) if callee != a}
    of_called: dict[int, list[ProgramText]] = {}
    # What a called function calls itself, where neither a name nor a text says what it is.
    imports: dict[int, tuple[str, ...]] = {}
    for address in addresses:
        function = held.function_at(address)
        name, own = held.name_at(address), function is not None and function.own
        if function is not None and not own and address in called:
            of_called[address] = [text for text in function.texts if text.address not in named]
            if not name and not any(_says_something(text.text) for text in function.texts):
                imports[address] = held.imports_of.get(function.address, ())
        if name or own or of_called.get(address) or imports.get(address):
            functions.append((address, name, own))
    if not (texts or tables or functions):
        return []
    # A runtime's helpers, the largest part of all names, say least of what a routine does:
    # where the index knows the program's own code, the names of the smallest part come first.
    placed = bool(held.own())
    sizes = held.families if placed else {}
    shown = _Shown(
        listing,
        [t.text for _, t in texts]
        + [t for table in tables for t in table.texts[:_TABLE_TEXTS]]
        + [t.text for held_by in of_called.values() for t in held_by],
        [name for _, name, _ in functions if name],
    )
    found = []
    # A text named by its start and by a header is quoted once.
    quoted = {a for a, text in texts if a == text.address}
    for a, text in texts:
        if shown.text(text.text):
            continue
        quotes = a == text.address or text.address not in quoted
        quoted.add(text.address)
        found.append(
            _Fact(
                "text",
                a,
                lambda a=a, t=text, q=quotes: _text_words(a, t, q),  # type: ignore[misc]
                text=text.text,
                short=lambda a=a, t=text, q=quotes: _text_words(a, t, q, _HANDED_TEXT_CHARS),  # type: ignore[misc]
            )
        )
    found += [
        _Fact("table", t.address, lambda t=t: _table_words(t))  # type: ignore[misc]
        for t in tables
        if t.entries > len(t.texts[:_TABLE_TEXTS])
        or not all(shown.text(text) for text in t.texts[:_TABLE_TEXTS])
    ]
    telling = {
        a: _telling((t for t in theirs if not shown.text(t.text)), held)
        for a, theirs in of_called.items()
    }
    # Of the functions outside it, one whose texts say something goes before a bare name.
    found += [
        _Fact(
            "function",
            a,
            lambda a=a, n=name, o=own: (  # type: ignore[misc]
                _function_words(n, True)
                if o
                else _called_words(n, telling.get(a, ()), imports.get(a, ()))
            ),
            placed and not own,
        )
        for a, name, own in sorted(
            functions,
            key=lambda row: (
                not row[2],
                not telling.get(row[0]),
                not imports.get(row[0]),
                0 if row[2] else sizes.get(name_family(row[1]), 0),
            ),
        )
        if telling.get(a) or imports.get(a) or ((name or own) and not (name and shown.name(name)))
    ]
    return found


def _named(facts: Iterable[_Fact], room: int) -> str:
    """The facts by their addresses, those of one part together, in about ``room`` characters;
    what does not fit is counted behind its part."""
    parts: dict[tuple[str, str], list[int]] = {}
    for fact in facts:
        where = f" in {hex(fact.call.function)}" if fact.call is not None else ""
        parts.setdefault((fact.part, where), []).append(fact.address)
    said: list[str] = []
    for (part, where), addresses in parts.items():
        lead = _SEVERAL[part][len(addresses) > 1]
        shown: list[str] = []
        # Each part may take an even share of what is left, a short one leaves the rest.
        share = room // (len(parts) - len(said))
        for address in addresses:
            if len(lead) + len(where) + 2 + 20 > share - sum(map(len, shown)) - 2 * len(shown):
                break
            shown.append(hex(address))
        more = len(addresses) - len(shown)
        if not shown:
            words = f"{len(addresses)} {lead.removeprefix('the ').removesuffix(' at')}{where}"
        else:
            words = f"{lead} {', '.join(shown)}{f' and {more} more' if more else ''}{where}"
        said.append(words)
        room -= len(words) + 2
    return ", ".join(said)


def _calls_written(
    facts: Sequence[_Fact],
    where: Callable[[int], str],
    held: ProgramMap,
    room: int,
    known: Collection[tuple[str, int | str]] = (),
) -> tuple[str, list[_Fact], list[_Fact]]:
    """The calls that are handed texts in at most ``room`` characters, those one callee gets
    together, each function's behind where its values come from, one value and one call a line;
    the facts it spells out, those values too, and the calls it leaves out. What the conversation
    has of ``known`` values is not said again but pointed to.

    The calls of one function have :data:`MAX_LISTS_CHARS` of it, their values with them. Where
    they do not fit whole their long texts are cut; what still does not fit is left out from the
    last call on, so no call stands there without its values.
    """
    by_function: dict[int, list[_Fact]] = {}
    for fact in facts:
        if fact.call is not None:
            by_function.setdefault(fact.call.function, []).append(fact)
    told: list[_Fact] = []
    left: list[_Fact] = []
    groups: list[str] = []
    for function, of_one in by_function.items():
        words, part = CallWords.of(held, function), f"value of {function:x}"
        before = {at for of, at in known if of == part and isinstance(at, int)}
        # What is said of a callee is at most this, and it stands once.
        callees = {(f.call.callee, f.call.name, f.call.through) for f in of_one if f.call}
        heads = f"{values_headed(function)}\n{_calls_headed(function)}\n"
        share = min(room, MAX_LISTS_CHARS) - len(heads) - 1
        share -= sum(
            40 + len(_function_words(name or _callee_name(at, held), False))
            for at, name, _through in callees
        )
        share -= len(_said_above(words.told_before(_calls_of(of_one), before), function))
        for quoted in (_whole, _cut):
            said = {c.call: f"{where(c.call)} {words.words(c, quoted)}" for c in _calls_of(of_one)}
            values = words.lines(words.numbers(_calls_of(of_one), told=before), quoted, told=before)
            lines = [*said.values(), *values]
            if sum(map(len, lines)) + len(lines) <= share:
                break
        spent, shown, named = 0, 0, set(before)
        for fact in of_one:
            more = words.numbers(_calls_of([fact]), told=named)
            lines = [said[fact.address], *words.lines(more, quoted, told=named)]
            size = sum(map(len, lines)) + len(lines)
            if spent + size > share:
                break
            spent += size
            shown += 1
            named.update(more)
        left += of_one[shown:]
        calls = _calls_of(of_one[:shown])
        if not calls:
            continue
        pointed = _said_above(words.told_before(calls, before), function)
        room -= spent + len(pointed) + len(heads)
        told += of_one[:shown]
        told += [_Fact(part, n, str) for n in sorted(named - before)]
        values = words.lines(sorted(named), quoted, told=before)
        if values or pointed:
            groups += [values_headed(function), *([pointed] if pointed else []), *values]
        groups.append(_calls_headed(function))
        for of_callee in by_callee(calls):
            first = of_callee[0]
            name = first.name or ("" if first.through else _callee_name(first.callee, held))
            to = callee_said(first, name, lambda n: _function_words(n, False))
            groups += [f"{to[0].upper()}{to[1:]}:", *(said[c.call] for c in of_callee)]
    return "\n".join([f" {_CALLS}.", *groups, ""]) if groups else "", told, left


def _calls_headed(function: int) -> str:
    return f"The calls of {hex(function)}:"


def _said_above(numbers: Iterable[int], function: int) -> str:
    """Of ``numbers`` that a note above says where they come from, or ``""`` for none."""
    listed = ", ".join(f"{{{number}}}" for number in numbers)
    return f"{listed}: said above for {hex(function)}" if listed else ""


def _calls_of(facts: Iterable[_Fact]) -> list[HandedList]:
    return [fact.call for fact in facts if fact.call is not None]


def _callee_name(callee: int | None, held: ProgramMap) -> str:
    return held.name_at(callee) if callee is not None else ""


def _whole(text: str, _numbers: Numbers = ()) -> str:
    return sample_text(text).replace("`", "\\x60")


def _cut(text: str, numbers: Numbers = ()) -> str:
    return _quoted(text, numbers=numbers).replace("`", "\\x60")


def _written(
    facts: Sequence[_Fact],
    before: Sequence[_Fact],
    held: ProgramMap,
    offsets: bool,
    limit: int,
    again: bool,
    above: str = "",
    beside: str = "",
    lists: int = 0,
    known: Collection[tuple[str, int | str]] = (),
) -> tuple[str, list[_Fact]]:
    """The note of ``facts`` in at most ``limit`` characters, and the facts it spells out.

    The calls handed texts among them have ``lists`` characters beside that limit.
    ``again`` is whether a note above has said what the index is, and ``known`` holds which
    values of such calls one has said, and whether it said what their numbers are. What
    ``above``, the other notes of the conversation, or ``beside``, the rest of this one, say in
    the same words is not repeated; it and ``before``, what was said of this listing above, are
    named by address.
    """

    def where(address: int) -> str:
        return hex(address) + (
            f" (offset {hex(address - held.image_base)})" if offsets and address >= 0 else ""
        )

    read_as = OFFSETS.format(base=hex(held.image_base)) if offsets else ""
    if again:
        head = f"{read_as} {HEAD_AGAIN.format(entry=held.entry)}".lstrip()
    else:
        head = HEAD.format(entry=held.entry) + read_as
    calls, called, calls_left = _calls_written(
        [fact for fact in facts if fact.part == "list"], where, held, lists, known
    )
    if _MARKS not in known and any(fact.call is None for fact in called):
        calls += f"{MADE_SAID}."
    # What these calls go to is named there.
    callees = {
        (one.callee, _function_words(one.name or _callee_name(one.callee, held), False))
        for one in (fact.call for fact in called)
        if one is not None
    }
    named = {at for at, _name in callees}
    before = [fact for fact in before if fact.part != "function" or fact.address not in named]
    handed = set(texts_handed(fact.call for fact in called if fact.call is not None))
    # A text one of these calls is handed stands there whole: its address comes after the rest.
    rest: dict[str, list[_Fact]] = {part: [] for part in _PARTS}
    for fact in facts:
        if fact.part != "list":
            rest["handed" if fact.part == "text" and fact.text in handed else fact.part].append(
                fact
            )
    said: dict[str, list[str]] = {}
    for reserved in (0, _LEFT_OUT_ROOM):
        room = limit - len(head) - reserved
        if before or above:
            room -= _LEFT_OUT_ROOM // 2
        said = {}
        told, left, repeated = [*called], [*calls_left], [*before]
        libraries = 0
        for part, of_part in rest.items():
            opening = len(_PARTS[part]) + 4
            for fact in of_part:
                if room <= opening or (fact.library and libraries >= _LIBRARY_NAMES):
                    left.append(fact)
                    continue
                words = fact.short() if part == "handed" and fact.short else fact.words()
                at = hex(fact.address) if part == "number" else where(fact.address)
                if len(at) + len(words) + 3 + opening > room:
                    left.append(fact)
                    continue
                told.append(fact)
                if part == "function" and (fact.address, words) in callees:
                    continue
                plain = f"{hex(fact.address)} {words}"
                if (above or beside) and (plain in beside or plain in above):
                    repeated += [] if plain in beside else [fact]
                    continue
                room -= len(at) + len(words) + 3 + opening
                opening = 0
                said.setdefault(part, []).append(f"{at} {words}".rstrip())
                libraries += fact.library
        if not left:
            break
    if not said and not calls and not left:
        return "", told
    behind = "".join(f" {_PARTS[p]}: {'; '.join(said[p])}." for p in _PARTS if p in said)
    note = head + calls + (behind.lstrip() if calls.endswith("\n") else behind)
    if left:
        room = _LEFT_OUT_ROOM - len(NOT_SHOWN) - len(SERVED_BY)
        # What those texts say stands in the calls, so their addresses are counted alone.
        of_calls = {id(fact) for fact in rest["handed"]}
        parts = [_named((fact for fact in left if id(fact) not in of_calls), room)]
        if count := sum(id(fact) in of_calls for fact in left):
            parts.append(f"where {_counted(count, 'text', 'texts')} of these calls stand")
        note += NOT_SHOWN.format(named=", ".join(filter(None, parts)), served=SERVED_BY)
    if repeated:
        note += SAID_BEFORE.format(named=_named(repeated, _LEFT_OUT_ROOM // 2 - len(SAID_BEFORE)))
    return note, told


def _argument_words(name: Any) -> set[str]:
    return {word.lower() for word in _NAME_WORDS.findall(str(name))}


def _is_given(value: Any) -> bool:
    return value is not None and str(value).strip().lower() not in ("", "null", "none")


def _is_a_file_offset(name: Any, offered: OfferedArguments) -> bool:
    """Whether an argument is an offset in the file, by its name's words or its schema's."""
    words = _argument_words(name)
    if words & {"offset", "offsets"} and words & {"file", "raw", "disk"}:
        return True
    return bool(_FILE_OFFSET_SAID.search(offered.described.get(str(name), "")))


def _takes_a_place(name: str, offered: OfferedArguments) -> bool:
    """Whether an argument not named for an address holds one: by its schema's words, else its own."""
    words = _argument_words(name)
    if words & (_MEASURES | _NO_SEARCH) or not (words & _PLACE_WORDS or words & _ADDRESSES):
        return False
    described = offered.described.get(name, "")
    return not described or bool(_PLACE_SAID.search(described))


def _asked_for(
    entry: Any, held: ProgramMap, offered: OfferedArguments | None = None
) -> dict[int, bool]:
    """The virtual addresses a call's own arguments are, each with whether it was given as an offset.

    An argument named for an address holds one, or an offset from the image
    base; one named for a place of code or data only where a word of a short
    value is written as an address of the image; and a command's is the word
    behind its ``@``.
    """
    offered = offered or OfferedArguments()
    args = getattr(entry, "args", None)
    if not isinstance(args, Mapping):
        return {}
    named = set(entry_address_arguments(entry))
    named.update(name for name in args if named_as_address(name))
    found: dict[int, bool] = {}
    for name, value in args.items():
        command = bool(_argument_words(name) & _COMMANDS)
        if not (name in named or command or _takes_a_place(str(name), offered)):
            continue
        for item in value if isinstance(value, list | tuple) else (value,):
            address = _address_value(item) if name in named else None
            if address is not None:
                if address < held.image_base and _is_a_file_offset(name, offered):
                    continue
                offset = address < held.image_base
                found.setdefault(address + held.image_base if offset else address, offset)
            elif isinstance(item, str) and len(item) <= _ASKED_CHARS:
                for word in _AT.findall(item) if command else re.split(r"[\s,;@]+", item):
                    for one in _found(word, (_HEX_ADDRESS, generic_function_name(), _LABEL)):
                        if one >= held.image_base and word.lower().endswith(f"{one:x}"):
                            found.setdefault(one, False)
    return found


def _shows_from(answer: str, text: str, skipped: int) -> bool:
    """Whether an answer shows a text from its byte ``skipped`` on, as text or as a dump of bytes."""
    raw = text.encode("utf-8", "surrogatepass")[skipped:]
    rest = raw.decode("utf-8", "ignore")[:_SHOWN_CHARS]
    if len(rest) >= 3 and any(form in answer for form in (rest, sample_text(rest)[1:-1])):
        return True
    head = raw[:_DUMPED_BYTES]
    # Where a dump or a line of one begins, so two digits inside a number are no byte.
    dumps = "|".join({head.hex(), head.hex(" "), head.hex(" ", -2)})
    return bool(re.search(rf"(?<![0-9a-z])(?:{dumps})", answer, re.IGNORECASE))


@dataclass(frozen=True)
class _Asked:
    """What the index states of one address asked for, its words by how many functions they name."""

    address: int
    words: Callable[[int], str]


def _asked_facts(
    answer: str, asked: Iterable[int], told: Collection[int], held: ProgramMap
) -> list[_Asked]:
    """What the index states of the addresses ``asked`` for and ``answer`` does not show.

    ``told`` are the functions named elsewhere in the note or the conversation.
    """
    found: list[_Asked] = []
    named: set[int] | None = None
    for address in asked:
        text, table = held.text_over(address), held.table_at(address)
        behind = held.text_at(address) if text is None and table is None else None
        if behind is not None and behind.text:
            if _Shown(answer, (behind.text,), ()).text(behind.text):
                continue
            at, said = hex(behind.address), _quoted(behind.text, behind.length)
            what = f"is the pointer and length of the text at {at} {said}"
            users = sorted(held.referring_to(behind.address), key=lambda a: not _is_own(held, a))
            found.append(
                _Asked(address, lambda n, w=what, r=users: w + _referring_words(r, n, held, True))  # type: ignore[misc]
            )
            continue
        if text is None and table is None:
            function = held.function_at(address)
            name, own = held.name_at(address), function is not None and function.own
            if address in told or not (name or own):
                continue
            if name and _Shown(answer, (), (name,)).name(name):
                continue
            words = _function_words(name, own)
            found.append(_Asked(address, lambda _n, w=words: f"is the function {w}"))  # type: ignore[misc]
            continue
        # A table that starts there is what the code refers to there, not a text around it.
        inside = text is not None and table is None and text.address != address
        if text is not None and (
            _Shown(answer, (text.text,), ()).text(text.text)
            or _shows_from(answer, text.text, address - text.address)
        ):
            continue
        start = text.address if text is not None and table is None else address
        referring = sorted(held.referring_to(start), key=lambda a: not _is_own(held, a))
        if not inside:
            if named is None:
                written = (_HEX_ADDRESS, generic_function_name(), _LABEL, _SUFFIXED_ADDRESS)
                named = set(_found(answer, (*written, _BARE_ADDRESS, _LINE_START)))
            names = [name for a in referring if (name := held.name_at(a))]
            shown = _Shown(answer, (), names)
            if any(a in named or a - held.image_base in named for a in referring) or any(
                shown.name(name) for name in names
            ):
                continue
        if table is not None:
            what = f"is the start of a table of {_table_words(table)}"
        elif text is not None:
            said = _quoted(text.text, text.length)
            size = f" ({_counted(text.size, 'byte', 'bytes')})" if said.endswith('"') else ""
            where = (
                f"lies inside the text at {hex(start)}" if inside else "is the start of the text"
            )
            what = f"{where} {said}{size}"
        found.append(
            _Asked(address, lambda n, w=what, r=referring: w + _referring_words(r, n, held))  # type: ignore[misc]
        )
    return found


def _is_own(held: ProgramMap, address: int) -> bool:
    function = held.function_at(address)
    return function is not None and function.own


def _referring_words(
    referring: Sequence[int], count: int, held: ProgramMap, behind: bool = False
) -> str:
    """The functions that refer to a text or a table, ``count`` of them named."""
    if not referring:
        return ""
    listed = [
        f"{hex(a)} {_function_words(held.name_at(a), _is_own(held, a))}".rstrip()
        for a in referring[:count]
    ]
    if more := len(referring) - len(listed):
        rest = "more " if listed else ""
        listed.append(_counted(more, f"{rest}function", f"{rest}functions"))
    said = " and ".join(part for part in (", ".join(listed[:-1]), listed[-1]) if part)
    return f"; {said} {'refers' if len(referring) == 1 else 'refer'} to {'that text' if behind else 'it'}"


def _asked_written(
    facts: Sequence[_Asked],
    offsets: Mapping[int, bool],
    held: ProgramMap,
    limit: int,
    again: bool,
) -> tuple[str, list[int]]:
    """The sentence of ``facts`` in at most ``limit`` characters, and the addresses it is of."""
    room = limit - len(ASKED) - 2 * len(held.entry) - len(ASKED_MORE) - len(SERVED_BY)
    said: list[str] = []
    told: list[int] = []
    for fact in facts:
        where = f"the address asked for, {hex(fact.address)}, "
        if offsets.get(fact.address):
            where = (
                f"the address asked for, {hex(fact.address - held.image_base)}, is below the image "
                f"base {hex(held.image_base)}; read as an offset from it, it is "
                f"{hex(fact.address)}, which "
            )
        for count in _REFERRING:
            words = f"{where}{fact.words(count)}"
            if len(words) + 2 <= room:
                room -= len(words) + 2
                said.append(words)
                told.append(fact.address)
                break
    more = len(facts) - len(said)
    opening = ASKED_AGAIN if again else ASKED
    note = opening.format(entry=held.entry, facts="; ".join(said)) if said else ""
    if more and said:
        note += ASKED_MORE.format(count=more, served=SERVED_BY)
    return note, told


# How many texts one call is searched for, and how many places of one are named.
_TERMS = 16
_PLACES = (5, 2, 1)
# With more texts than this found, each is said with the second of those counts.
_FEW_TERMS = 3
_TERM_FLOOR = 4
# How much of a text that holds one is shown, and how much of it before the place.
_EXCERPT = 120
_BEFORE = 30
# The longest answer without a row, and the longest argument read as one text.
_NOTHING_CHARS = 400
_TERM_CHARS = 1_000
# An argument whose name holds one of these words chooses or places, and searches for nothing.
_NO_SEARCH = frozenset(
    {
        *("new", "old", "replace", "replacement", "engine", "backend", "model", "agent", "role"),
        *("user", "host", "domain", "url", "title", "output", "variable", "register", "registers"),
        *("type", "kind", "mode", "format", "encoding", "order", "sort", "direction"),
        *("program", "project", "binary", "sample", "file", "path", "carved", "detonation"),
        *("section", "reason", "platform", "language", "id", "ids", "comment"),
    }
)
_NAME_WORDS = re.compile(r"[a-z]+|[A-Z][a-z]*")
# An argument whose name holds one of these holds what is searched for.
_SEARCH_WORDS = frozenset(
    {
        *("search", "query", "q", "pattern", "patterns", "filter", "needle", "contains", "find"),
        *("regex", "regexp", "term", "terms", "keyword", "keywords", "substring", "literal"),
    }
)
# One of these holds a text, searched for or written; and one of only these a name.
_TEXT_WORDS = frozenset({"text", "texts", "string", "strings"})
_NAMED_BY = frozenset(
    {"name", "names", "function", "func", "symbol", "import", "api", "routine", "label", "export"}
)
# What a schema says of an argument that is searched for, and of one that is a place.
_SEARCH_SAID = re.compile(
    r"\bsearch(?:ed)? for\b|\bto (?:find|search)\b|\blook(?:ed)? for\b|\bsubstring\b"
    r"|\bregex|\bregular expression",
    re.IGNORECASE,
)
_PLACE_SAID = re.compile(r"\b(?:address|function|symbol|label|location|rva)", re.IGNORECASE)
_FILE_OFFSET_SAID = re.compile(r"\b(?:file|raw|on-disk)[ -]offset", re.IGNORECASE)
# The words an argument that holds a place is named by, and a measure is.
_PLACE_WORDS = frozenset(
    {
        *("to", "from", "at", "start", "target", "ref", "reference", "location", "locations"),
        *("where", "place", "function", "functions", "routine", "symbol", "label", "name", "names"),
    }
)
_ADDRESSES = frozenset({"address", "addresses", "addr", "addrs", "ea", "eas", "va", "vas", "rva"})
_MEASURES = frozenset(
    {
        *("length", "len", "size", "count", "limit", "end", "max", "min", "value", "mask"),
        *("timeout", "base", "stop", "until", "number", "bytes", "register", "registers"),
        *("ip", "mac", "email", "remote", "bind", "host", "new", "old", "pattern"),
        *("hash", "key", "seed", "constant", "data"),
    }
)
_COMMANDS = frozenset({"command", "commands", "cmd"})
# The place a command of the ``what @ where`` kind works at.
_AT = re.compile(r"@+\s*([^\s,;@|]+)")
# A sentence that says nothing was found.
_NOTHING_SAID = re.compile(
    r"\bno\b[^.\n]{0,60}\b(?:found|match\w*|results?|references?|strings?|functions?|symbols?|"
    r"imports?|hits?|entries|rows|occurrences?|data)\b"
    r"|\bnot found\b|\bnothing (?:was |is )?(?:found|matche[sd])\b|\b(?:nothing|none)\W*$"
    r"|\bnone (?:was |were )?(?:found|match\w*)\b|\b(?:0|zero) (?:of \d+|match|result|hit|string|function|"
    r"reference|occurrence|row|entr)",
    re.IGNORECASE,
)
# One that says something was, beside what was not.
_ROWS_SAID = re.compile(
    r"(?<!\bof )(?<!\d)[1-9]\d*\s+(?:\w+\s+){0,2}(?:match|found\b|results?\b|hits?\b)",
    re.IGNORECASE,
)
_MATCHED_KEY = re.compile(r"match|found|hits|results", re.IGNORECASE)
_COUNT_KEY = re.compile(r"total|count|match|found|hits|results", re.IGNORECASE)
# The dress of a regular expression around a literal.
_FLAGS = re.compile(r"\(\?[a-zA-Z-]{1,8}\)|\(\?:")
# What splits a pattern or nests in it; an escaped character and a set in brackets are neither.
_PATTERN_MARK = re.compile(r"\\.|\[\^?\]?(?:[^\]\\]|\\.){0,200}\]|[()|]", re.DOTALL)
_WHOLE_GROUP = re.compile(r"(?:\(\?[a-zA-Z-]{1,8}\))?\^?\((?:\?:)?(.*)\)\$?", re.DOTALL)
_BYTE_PATTERN = re.compile(r"(?:(?:\\x|0x)?[0-9a-f]{2}[\s_,]*)+", re.IGNORECASE)
_NUMBER = re.compile(r"(?=.*\d)(?:0x)?[0-9a-f]+h?|0x[0-9a-f]+", re.IGNORECASE)


def _is_no_row(value: Any, told: list[bool]) -> bool:
    """Whether a JSON answer holds no row; ``told`` is added to where it says it found none.

    Not one with a list that holds something, a count above zero or a long
    text. A total above zero beside a count of zero matches is how much was
    searched. Nested only as deep as an envelope is.
    """
    stack: list[tuple[str, Any, int]] = [("", value, 0)]
    while stack:
        key, held, depth = stack.pop()
        if held is None or held is False or held == "" or held == 0:
            if held == 0 and held is not False and _COUNT_KEY.search(key):
                told.append(True)
        elif isinstance(held, str):
            if len(held) > _NOTHING_CHARS or "\n" in held.strip():
                return False
            if _ROWS_SAID.search(held):
                return False
            if _NOTHING_SAID.search(held):
                told.append(True)
        elif isinstance(held, bool | int | float):
            if _COUNT_KEY.search(key):
                return False
        elif not held:
            told.append(True)
        elif depth > 4 or len(held) > 12:
            return False
        elif isinstance(held, Mapping):
            none = any(
                v == 0 and type(v) is int and _MATCHED_KEY.search(str(k)) for k, v in held.items()
            )
            stack.extend(
                (str(k), v, depth + 1)
                for k, v in held.items()
                if not (none and type(v) is int and "total" in str(k).lower())
            )
            told.extend([True] * none)
        elif isinstance(held, list):
            # A list's one member may be the sentence that it is empty.
            inside: list[bool] = []
            if len(held) > 1 or not _is_no_row(held[0], inside) or not inside:
                return False
            told.append(True)
    return True


def _found_nothing(entry: Any, text: str) -> bool:
    """Whether an answer holds nothing: empty, no row and none counted, a sentence, a failure."""
    if not getattr(entry, "ok", True):
        return True
    return text.strip().lower() in ("", "null", "none", "{}") or _says_nothing(entry, text)


def _says_nothing(entry: Any, text: str) -> bool:
    """Whether an answer states that it holds no row, or that what was asked for is not there."""
    said = text.strip()
    if said == "[]":
        return True
    if not said:
        return False
    if len(said) > _NOTHING_CHARS * 2:
        return False
    if said[0] in "{[":
        try:
            document = json.loads(said)
        except (ValueError, RecursionError):
            return False
        told: list[bool] = []
        return _is_no_row(document, told) and bool(told)
    if len(said) > _NOTHING_CHARS or "\n" in said or not _NOTHING_SAID.search(said):
        return False
    if _ROWS_SAID.search(said):
        return False
    asked = {str(value).lower() for value in (getattr(entry, "args", None) or {}).values()}
    # An address nobody asked about is a row.
    return all(any(m.group().lower() in a for a in asked) for m in _HEX_ADDRESS.finditer(said))


def _may_read_the_file(entry: Any) -> bool:
    """Whether an answer may be about the file: no detonation's record, no reference."""
    ref = ToolDeclarations.source_of(entry)
    if ref == SANDBOX or getattr(entry_facts(entry), "observes", False):
        return False
    args = getattr(entry, "args", None)
    if isinstance(args, Mapping) and args.get("detonation"):
        return False
    source = declarations().source(ref) if ref is not None else None
    if source is not None and SANDBOX_ROLE in source.roles:
        return False
    return not any(reads_as(entry, consumer) for consumer in _ELSEWHERE)


def _reads_the_file(
    entry: Any, offered: OfferedArguments, entries: Callable[[], Sequence[Any]]
) -> bool:
    """Whether a call certainly reads the program: a search may as well be one of the web.

    By its tool's kind or name, by an argument that is an address or names the
    program, because its source declares that it decompiles or disassembles or
    offers a tool that does, or because another answer of the same source is of
    such a call.
    """
    if offered.beside_code or _is_of_the_program(entry, offered.names):
        return True
    source = ToolDeclarations.source_of(entry)
    declared = declarations().source(source) if source is not None else None
    if declared is not None and not PROGRAM_ROLES.isdisjoint(declared.roles):
        return True
    return source is not None and any(
        ToolDeclarations.source_of(other) == source and _is_of_the_program(other)
        for other in entries()
    )


def _reads_a_program(argument: str) -> bool:
    """Whether an argument's name says its tool reads a program: an address, or a program."""
    return named_as_address(argument) or bool(_argument_words(argument) & _PROGRAM_WORDS)


def _names_a_file(argument: str) -> bool:
    """Whether an argument's name says its value is a file: ``program``, ``binary_name``."""
    words = set(argument_words(str(argument)))
    return bool(words & _FILE_WORDS) and not words & _OF_A_FILE


def _is_of_the_program(entry: Any, offered: Iterable[str] = ()) -> bool:
    facts, tool = entry_facts(entry), getattr(entry, "tool", "")
    if entry_lists_any_code(entry) or entry_is_strings_source(entry) or reads_xrefs(facts, tool):
        return True
    args = getattr(entry, "args", None)
    given = args if isinstance(args, Mapping) else {}
    return any(_reads_a_program(name) for name in (*given, *offered)) or any(
        _names_a_file(name) and isinstance(v, str) and v.strip() for name, v in given.items()
    )


# An argument named by one of these says its tool reads a program.
_PROGRAM_WORDS = frozenset({"program", "binary", "sample", "executable"})
# The words an argument's name says a file by, and those that make it a property of one, a
# place in one or another file than the one read.
_FILE_WORDS = _PROGRAM_WORDS | {
    *("exe", "module", "image", "dump", "file", "filename", "filepath", "path", "target"),
    *("carved", "artifact", "sha256"),
}
_OF_A_FILE = frozenset(
    {
        *("type", "kind", "format", "mode", "offset", "size", "base", "address", "addr"),
        *("function", "symbol", "output", "out", "rule", "folder", "dir"),
    }
)
# The kinds that read a record of behaviour, a reference or a service's word on the file.
_ELSEWHERE = (
    "evidence_bundles.SANDBOX_TOOL_PREFIXES",
    "network_analyst._PCAP_TOOLS",
    "evidence_roots._REFERENCE_TOOLS",
    "evidence_roots.FILE_ASSESSMENT_TOOLS",
)


def _alternatives(pattern: str) -> list[str]:
    """The parts of a pattern between each ``|`` that stands in no brackets, or, where one
    group is the whole pattern, between each of that group."""
    said = pattern.strip()
    group = _WHOLE_GROUP.fullmatch(said)
    # ``(a)|(b)`` is no group: a bracket closes in it that did not open in it.
    inner = _split_outside(group.group(1)) if group else None
    if inner is None:
        inner = _split_outside(said)
    return inner if inner is not None else [said]


def _split_outside(pattern: str) -> list[str] | None:
    """``pattern`` split at each ``|`` outside brackets, ``None`` where a bracket closes that
    was not opened. One nothing closes is a character of a text and nests nothing."""
    outside: list[int] = []
    nested: list[int] = []
    depth = 0
    for match in _PATTERN_MARK.finditer(pattern):
        mark = match.group()
        if mark == "(":
            depth += 1
        elif mark == ")":
            depth -= 1
            if depth < 0:
                return None
        elif mark == "|":
            (nested if depth else outside).append(match.start())
    ends = sorted(outside + nested) if depth else outside
    starts = [0, *(end + 1 for end in ends)]
    return [pattern[a:b] for a, b in zip(starts, [*ends, len(pattern)], strict=True)]


def _undressed(part: str) -> str:
    """The literal a simple regular expression matches, or ``""`` where it is none.

    Nothing is matched: flags, anchors, a group's brackets and a wildcard at an
    end are taken off, an escaped character is that character, and any other
    operator makes the part no literal.
    """
    said = _FLAGS.sub("", part).strip().lstrip("^").removesuffix("$")
    said = said.replace("\\b", "") if said.startswith("\\b") or said.endswith("\\b") else said
    said = said.removeprefix("(").removesuffix(")") if not said.endswith("\\)") else said
    for wild in (".*", ".+", "*", "%"):
        said = said.removeprefix(wild).removesuffix(wild)
    out: list[str] = []
    at = 0
    while at < len(said):
        char = said[at]
        if char == "\\":
            at += 1
            if at >= len(said) or said[at].isalnum():
                return ""
            char = said[at]
        elif char in "*+?[]{}()^$":
            return ""
        out.append(char)
        at += 1
    return "".join(out)


def _text_of_bytes(value: str) -> str:
    """The printable text a byte pattern writes, in one or two bytes a character, or ``""``."""
    raw = bytes.fromhex(re.sub(r"\\x|0x|[\s_,]", "", value, flags=re.IGNORECASE))
    for first, rest in ((raw[::2], raw[1::2]), (raw[1::2], raw[::2])):
        if len(raw) > 3 and not any(rest):
            raw = first
            break
    text = raw.rstrip(b"\0").decode("ascii", "ignore")
    return text if len(text) == len(raw.rstrip(b"\0")) and text.isprintable() else ""


def _search_terms(
    entry: Any, answer: str, offered: OfferedArguments, sample: Collection[str]
) -> tuple[list[tuple[str, ...]], int, bool]:
    """The texts a call searched for, each as written and as the literal it matches, how many
    more there are than are looked for, and whether all are of a search and none of a name.
    """
    args = getattr(entry, "args", None)
    found: dict[tuple[str, ...], None] = {}
    more = 0
    searches = True
    for name, value in args.items() if isinstance(args, Mapping) else ():
        if not isinstance(value, str) or offered.sets(str(name), value):
            continue
        how = _asks_by(str(name), entry, answer, offered)
        if not how:
            continue
        for part in _alternatives(value):
            part = part.strip()
            if not _TERM_FLOOR <= len(part) <= _TERM_CHARS or part in sample:
                continue
            if len(found) >= _TERMS:
                more += 1
                continue
            if _BYTE_PATTERN.fullmatch(part) and (text := _text_of_bytes(part)):
                forms: tuple[str, ...] = (text,)
            elif _NUMBER.fullmatch(part) or ENTRY_ID_RE.search(part) or _LABEL.search(part):
                continue
            else:
                forms = (part, _undressed(part))
            forms = tuple(dict.fromkeys(form for form in forms if len(form) >= _TERM_FLOOR))
            if forms and forms[-1] not in sample:
                found[forms] = None
                searches = searches and how == "search"
    return list(found), more, searches


def _asks_by(name: str, entry: Any, answer: str, offered: OfferedArguments) -> str:
    """How an argument asks for its value: ``search``, ``name``, or ``""`` where that is not sure.

    A name counts where the answer says it is not there, and a text, which a
    call may also write, where one that asks about no address says so.
    """
    words = _argument_words(name)
    if words & _NO_SEARCH:
        return ""
    if words & _SEARCH_WORDS or _SEARCH_SAID.search(offered.described.get(name, "")):
        return "search"
    if not words or not _says_nothing(entry, answer):
        return ""
    if words <= _NAMED_BY:
        return "name"
    placed = any(named_as_address(other) for other in getattr(entry, "args", None) or ())
    if words & _TEXT_WORDS and getattr(entry, "ok", True) and not placed:
        return "search"
    return ""


@dataclass(frozen=True)
class _Sought:
    """A text searched for and every place of the index that holds it, the program's own first."""

    term: str
    any_case: bool
    places: tuple[Sighting, ...]


def _users(place: Sighting, held: ProgramMap) -> list[int]:
    """The functions a place is of: an import's callers, a text's users, a function itself."""
    if place.part == "import":
        found: Iterable[int] = held.imports.get(place.value, ())
    elif place.address is None:
        found = ()
    else:
        found = (place.address,) if place.part == "function" else held.referring_to(place.address)
    return sorted(found, key=lambda address: not _is_own(held, address))


def _sought(terms: Iterable[tuple[str, ...]], answer: str, held: ProgramMap) -> list[_Sought]:
    """The terms the index holds, each by the first of its forms found, else in any case."""
    found: list[_Sought] = []
    shown = answer[: 2 * _NOTHING_CHARS]
    for forms in terms:
        for form, any_case in [*((f, False) for f in forms), *((f, True) for f in forms)]:
            places = held.holding(form, any_case=any_case)
            if not places:
                continue
            # An answer that is one of these texts found it.
            if any(len(p.value) > len(form) and p.value in shown for p in places):
                break
            places.sort(key=lambda p: not any(_is_own(held, a) for a in _users(p, held)[:1]))
            found.append(_Sought(form, any_case, tuple(places)))
            break
    return found


def _callers(functions: Sequence[int], count: int, held: ProgramMap) -> str:
    """The functions of a place, ``count`` of them named, the rest counted."""
    listed = [
        f"{hex(a)} {_function_words(held.name_at(a), _is_own(held, a))}".rstrip()
        for a in functions[:count]
    ]
    if more := len(functions) - len(listed):
        listed.append(f"{more} more")
    return " and ".join(part for part in (", ".join(listed[:-1]), listed[-1]) if part)


# What the places of each part are called, one and many; a table's are texts too.
_HELD_IN = {
    "import": ("an import", "imports"),
    "function": ("the name of a function", "names of functions"),
    "text": ("a text", "texts"),
}


def _excerpt(value: str, at: int, size: int | None = None) -> str:
    """The part of a text around the place found, quoted, with how much of it that is and where.

    ``size`` is the text's bytes where the index counts them: it may hold less.
    """
    start = min(max(0, at - _BEFORE), max(0, len(value) - _EXCERPT))
    part = value[start : start + _EXCERPT]
    if len(sample_text(part)) > MAX_TEXT_CHARS + 2:
        # Escapes take the room: from the place itself on, as much as fits.
        start, part = at, value[at : at + _EXCERPT]
        while len(sample_text(part)) > MAX_TEXT_CHARS + 2:
            part = part[: min(len(part) - 1, len(part) * MAX_TEXT_CHARS // len(sample_text(part)))]
    said = sample_text(part)
    of_it = f"{len(part)} of its {len(value)} characters"
    if size is not None and size > len(value.encode("utf-8", "surrogatepass")):
        of_it = f"{len(part)} characters of its {size} bytes"
    elif len(part) == len(value):
        return said
    after = f", after the first {start}" if start else ""
    return f"{said} ({of_it}{after})"


def _sought_words(sought: _Sought, count: int, held: ProgramMap) -> str:
    """One text searched for, and at most ``count`` places that hold it, one of each part first."""
    parts: dict[str, list[Sighting]] = {part: [] for part in _HELD_IN}
    for place in sought.places:
        parts["text" if place.part == "table" else place.part].append(place)
    shown = dict.fromkeys(parts, 0)
    left = min(count, len(sought.places))
    while left:
        for part, places in parts.items():
            if left and shown[part] < len(places):
                shown[part] += 1
                left -= 1
    said = []
    for part, places in parts.items():
        if not places:
            continue
        one, many = _HELD_IN[part]
        listed = []
        for place in places[: shown[part]]:
            users = _users(place, held)
            if part == "function":
                listed.append(_callers(users, 1, held))
            elif part == "import":
                name = _function_words(place.value, False)
                listed.append(f"{name} (called by {_callers(users, 5, held)})")
            else:
                where = "in the table at " if place.part == "table" else ""
                used = f" (used by {_callers(users, 2, held)})" if users else ""
                held_at = held.text_at(place.address or 0) if place.part == "text" else None
                text = _excerpt(place.value, place.at, held_at.length if held_at else None)
                listed.append(f"{where}{hex(place.address or 0)} {text}{used}")
        more = len(places) - len(listed)
        if more:
            listed.append(f"{more} more")
        what = one if len(places) == 1 else f"{len(places)} {many}"
        said.append(f"in {what}: {', '.join(listed)}")
    case = " in another case" if sought.any_case else ""
    return f"{sample_text(sought.term[:_SHOWN_TERM])}{case} {'; '.join(said)}"


# How much of a text searched for is repeated.
_SHOWN_TERM = 80


def _sought_written(
    sought: Sequence[_Sought],
    unread: int,
    held: ProgramMap,
    limit: int,
    again: bool,
    outcome: str,
) -> tuple[str, list[str]]:
    """The sentence of what a search did not find, and the texts it is of.

    ``outcome`` is what became of a call that failed or is no search, else ``""``.
    """
    room = limit - len(SEARCHED) - len(SEARCHED_MORE) - 2 * len(held.entry) - len(SERVED_BY) - 80
    said: list[str] = []
    told: list[str] = []
    for one in sought:
        for count in _PLACES if len(sought) <= _FEW_TERMS else _PLACES[1:]:
            words = _sought_words(one, count, held)
            if len(words) + 2 <= room:
                room -= len(words) + 2
                said.append(words)
                told.append(one.term)
                break
    if not said:
        return "", []
    if outcome:
        opening = HELD_AGAIN if again else HELD
    else:
        opening = SEARCHED_AGAIN if again else SEARCHED
    note = opening.format(entry=held.entry, facts=". ".join(said), outcome=outcome)
    counts = []
    if more := len(sought) - len(said):
        counts.append(f"{more} {'stands' if more == 1 else 'stand'} in it too")
    if unread:
        counts.append(f"{unread} {'was' if unread == 1 else 'were'} not looked for")
    if counts:
        note += SEARCHED_MORE.format(counts=" and ".join(counts), served=SERVED_BY)
    return note, told


class _ImportWords:
    """The words an agent's earlier answers gave beside one import's name, and the entry of each.

    Read only once a call needs them, and each answer once. A word given
    beside two imports of one source names neither. A server counts such words
    for each file, so one is taken only from an answer certainly about the sample
    and answers only a call of the same source. A bare number or address is taken
    from a listing of imports only, where it is the import's own: beside a name in
    any other answer it may be the caller's address, an ordinal or a size.
    """

    MOST = 20_000

    def __init__(self) -> None:
        self._read: set[int] = set()
        # Held, so no answer's identity is another's later.
        self._entries: list[Any] = []
        self._beside: dict[tuple[str, str], tuple[str, str]] = {}

    def of(
        self,
        word: str,
        entries: Iterable[Any],
        held: ProgramMap,
        source: str = "",
        sure: Callable[[Any], bool] = lambda entry: True,
    ) -> tuple[str, str] | None:
        """The import ``word`` stood beside and the entry that said so, else ``None``.

        ``source`` is the asking call's, and ``sure`` whether an entry is of the sample.
        """
        for entry in entries:
            if id(entry) in self._read:
                continue
            self._read.add(id(entry))
            self._entries.append(entry)
            if (
                getattr(entry, "ok", True)
                and not getattr(entry, "repeated_of", None)
                and sure(entry)
            ):
                self._take(entry, held)
        found = self._beside.get((source, word.strip().lower()))
        return found if found and found[0] else None

    def _take(self, entry: Any, held: ProgramMap) -> None:
        if kind_of(entry) == INDEX_KIND:
            return
        listing = reads_as(entry, _IMPORT_LISTINGS)
        source = _source(entry)
        text = str(getattr(entry, "output", "") or "")
        entry_id = str(getattr(entry, "id", "") or "")
        # An object of a JSON answer, or a line of any other, whole or cut.
        for row in re.split(r"[\n}]|\\n", text):
            words = re.findall(r"[^\s,{}\[\]\"'|]+", row)
            names = {word for word in words if word in held.imports}
            if len(names) != 1:
                continue
            name = names.pop()
            for word in words:
                if word == name or not _is_its_own_word(word, listing, held):
                    continue
                key = (source, word.lower())
                known = self._beside.get(key)
                if known is not None and known[0] != name:
                    self._beside[key] = ("", "")
                elif known is None and len(self._beside) < self.MOST:
                    self._beside[key] = (name, entry_id)


def _source(entry: Any) -> str:
    """What answered a call: its recorded source, else its server."""
    return str(getattr(entry, "source", None) or getattr(entry, "server", None) or "")


_IMPORT_LISTINGS = "evidence_roots._IMPORT_LISTINGS"
# A word of a tool's own making: letters and a number joined by a mark (``EXTERNAL:0000000c``).
_OWN_WORD = re.compile(r"[A-Za-z_][A-Za-z_]*[:!#@]+(?:0x)?([0-9a-f]{1,16})", re.IGNORECASE)
_WHOLE_ADDRESS = re.compile(r"0x([0-9a-f]{4,16})|([0-9a-f]{8}|[0-9a-f]{16})", re.IGNORECASE)
# From here on the number of such a word may be a place in the program (``.text:00401000``).
_A_PLACE = 0x1000


def _is_its_own_word(word: str, listing: bool, held: ProgramMap) -> bool:
    """Whether a word beside an import's name can be a word for that import alone."""
    if own := _OWN_WORD.fullmatch(word):
        return int(own.group(1), 16) < _A_PLACE
    address = _WHOLE_ADDRESS.fullmatch(word) if listing else None
    if address is None:
        return False
    at = int(address.group(1) or address.group(2), 16)
    return at >= _A_PLACE and not (held.function_at(at) or held.name_at(at))


@dataclass(frozen=True)
class OfferedArguments:
    """What a tool's own argument schema says of its arguments."""

    names: frozenset[str] = frozenset()
    # The values the schema lists for any argument to take.
    listed: frozenset[str] = frozenset()
    defaults: Mapping[str, Any] = field(default_factory=dict)
    described: Mapping[str, str] = field(default_factory=dict)
    # Whether its source offers a tool that lists code or takes an address or a program.
    beside_code: bool = False

    def sets(self, name: str, value: str) -> bool:
        """Whether ``value`` is a setting of the tool: one its schema lists, or its default."""
        return value in self.listed or self.defaults.get(name) == value


def offers_code(offered: Iterable[OfferedTool], source: str) -> bool:
    """Whether a tool of ``source`` among ``offered`` lists code or takes an address or a program."""
    return bool(source) and any(
        tool.source == source
        and (tool.code or any(_reads_a_program(name) for name in tool.arguments))
        for tool in offered
    )


def offered_arguments(args_schema: Any, beside_code: bool = False) -> OfferedArguments:
    """What ``args_schema``, a model or a JSON schema, says of the arguments."""
    try:
        schema = (
            args_schema if isinstance(args_schema, Mapping) else args_schema.model_json_schema()
        )
    except Exception:  # noqa: BLE001 — a schema that cannot be written lists nothing
        return OfferedArguments(beside_code=beside_code)
    found: set[str] = set()
    stack: list[Any] = [schema]
    while stack:
        held = stack.pop()
        if isinstance(held, Mapping):
            listed = held.get("enum")
            if isinstance(listed, list):
                found.update(value for value in listed if isinstance(value, str))
            stack.extend(held.values())
        elif isinstance(held, list):
            stack.extend(held)
    properties = schema.get("properties") if isinstance(schema, Mapping) else None
    rows = {
        str(name): row
        for name, row in (properties.items() if isinstance(properties, Mapping) else ())
        if isinstance(row, Mapping)
    }
    return OfferedArguments(
        frozenset(rows),
        frozenset(found),
        {name: row["default"] for name, row in rows.items() if "default" in row},
        {name: str(row.get("description") or "") for name, row in rows.items()},
        beside_code,
    )


def _said_by_schema(entry: Any, offered: OfferedArguments) -> dict[str, str]:
    """What the schema of ``entry``'s tool says its arguments are, by a word a name would say it by."""
    found = {}
    for name, value in (getattr(entry, "args", None) or {}).items():
        described = offered.described.get(str(name), "")
        if any(map(_names_a_file, _WORD.findall(described))):
            continue
        if _SEARCH_SAID.search(described):
            found[str(name)] = "query"
        elif _PLACE_SAID.search(described):
            found[str(name)] = "address"
        elif isinstance(value, str) and offered.sets(str(name), value):
            found[str(name)] = "mode"
    return found


def _surely_the_sample(
    entry: Any,
    entries: Callable[[], Sequence[Any]],
    names: Collection[str],
    held: ProgramMap,
    offered: OfferedArguments,
    read: dict[Any, Any],
) -> Callable[[Any], bool]:
    """Whether ``entry``, or one of ``entries`` before it, is certainly the sample's.

    Read once, when first asked; ``read`` keeps what each call's arguments say.
    """
    known: tuple[Mapping[int, Any], ...] = (held.functions, held.names, held.texts, held.tables)
    told: list[Callable[[Any], bool]] = []

    def sure(asked: Any) -> bool:
        if not told:
            rows = list(entries())
            if not any(row is entry for row in rows):
                rows.append(entry)
            schemas = {id(entry): _said_by_schema(entry, offered)}
            told.append(surely_of_the_sample(rows, names, is_a_place, read, schemas))
        return told[0](asked)

    def is_a_place(address: int) -> bool:
        return address == held.image_base or any(address in part for part in known)

    return sure


class ProgramMapReader:
    """The map of an agent's pack, read once for the index entry it holds."""

    def __init__(self) -> None:
        self._key: tuple[str, ...] | None = None
        self._map = ProgramMap()

    def __call__(self, job: str, pack: Sequence[Any]) -> ProgramMap:
        key = (job, *(str(getattr(e, "id", "")) for e in pack if kind_of(e) == INDEX_KIND))
        if key != self._key or not self._map:
            self._map = program_map(pack)
            self._key = key
        return self._map


class ListingNotes:
    """The notes of one conversation: each address is said once while its note stands in it.

    ``held`` gives the map, ``entries`` the run's entries the agent may read,
    and ``cleared`` how many answers the conversation has lost to references
    (``agents.tool_answer_clearing``): once it has grown, which notes went with
    them is not looked up, and every address may be said again. ``run`` gives
    the calls of the job's ledger, every agent's of the stages before: read once,
    and only for which file a source holds. ``introduced`` is the entry of the index where
    the caller says itself what it is.
    """

    def __init__(
        self,
        held: Callable[[], ProgramMap],
        entries: Callable[[], Sequence[Any]],
        cleared: Callable[[], int] = lambda: 0,
        sample: Callable[[], Collection[str]] = tuple,
        run: Callable[[], Iterable[Any]] = tuple,
        introduced: str = "",
    ) -> None:
        self._held = held
        self._entries = entries
        self._cleared = cleared
        self._sample = sample
        self._run = run
        self._earlier: list[Any] | None = None
        self._import_words = _ImportWords()
        # What each call's arguments say of the file it read, by entry.
        self._read: dict[Any, Any] = {}
        self._cleared_then = 0
        # The index entry a note still in the conversation has introduced.
        self._introduced = introduced
        self._told: set[tuple[str, int | str]] = set()
        # What was said of addresses asked for and of searches, in its words.
        self._above = ""
        # The calls of one turn answer side by side.
        self._lock = threading.Lock()

    def _calls(self) -> list[Any]:
        """Every call at hand: the entries the agent may read and the job's before them."""
        if self._earlier is None:
            self._earlier = list(self._run())
        entries = list(self._entries())
        held = {str(getattr(entry, "id", "") or "") for entry in entries}
        return [e for e in self._earlier if str(getattr(e, "id", "") or "") not in held] + entries

    def _not_found(
        self,
        entry: Any,
        text: str,
        plain: str,
        held: ProgramMap,
        offered: OfferedArguments,
        sure: Callable[[Any], bool],
    ) -> tuple[list[_Sought], int, str, list[tuple[str, str]]]:
        """What the index holds of a search that found nothing, how many texts of it were not
        looked for, what became of the call where it failed or is no search, and a sentence
        for each argument that is a word for an import."""
        terms, more, searches = _search_terms(entry, text, offered, self._sample())
        sought = _sought(terms, plain, held)
        if sought and not _reads_the_file(entry, offered, self._entries):
            sought = []
        outcome = FAILED if not getattr(entry, "ok", True) else "" if searches else FOUND_NOTHING
        imported: list[tuple[str, str]] = []
        args = getattr(entry, "args", None)
        for value in args.values() if held.imports and isinstance(args, Mapping) else ():
            if not isinstance(value, str) or not 4 <= len(value.strip()) <= 64:
                continue
            if not re.search(r"\d", value):
                continue
            found = self._import_words.of(value, self._entries(), held, _source(entry), sure)
            if found is None:
                continue
            name, beside = found
            functions = _users(Sighting("import", name, None, 0), held)
            imported.append(
                (
                    value.strip(),
                    IMPORTED.format(
                        beside=beside,
                        word=sample_text(value.strip()),
                        name=_function_words(name, False),
                        entry=held.entry,
                        callers=f"called by {_callers(functions, 5, held)}",
                    ),
                )
            )
        return sought, more, outcome, imported

    def note(
        self,
        entry: Any,
        text: str,
        limit: int = MAX_NOTE_CHARS,
        offered: OfferedArguments | None = None,
        lists: int = LISTS_SIZES[0],
        apart: Collection[int] = (),
    ) -> str:
        """What stands beside ``entry``'s answer ``text``, or ``""`` where nothing is to be said.

        ``offered`` is what the tool's schema says of its arguments, and ``lists`` how many
        characters the calls that are handed texts have beside ``limit``. ``apart`` are the
        functions the caller names itself: only offsets of a listing are said of them too.
        """
        offered = offered or OfferedArguments()
        if kind_of(entry) == INDEX_KIND or not _may_read_the_file(entry):
            return ""
        held = self._held()
        if not held or not (held.texts or held.tables or held.names or held.imports or held.own()):
            return ""
        plain = _plain(text)
        asked = _asked_for(entry, held, offered)
        sure = _surely_the_sample(entry, self._calls, self._sample(), held, offered, self._read)
        offsets = False
        found: list[_Fact] = []
        ends = ""
        if getattr(entry, "ok", True) and is_a_listing(entry, plain):
            addresses, offsets = _addresses(entry, plain, held, offered)
            found = _list_facts(plain, addresses, asked, held)
            found += _inside_facts(plain, addresses, asked, held, offsets)
            found += _number_facts(plain)
            found += _facts(plain, addresses, held, asked)
            found += _unread_facts(plain, addresses, held, offsets)
            ends = _ends_named(
                plain, addresses, asked, held, lambda t: _addresses(entry, t, held, offered)[0]
            )
        if apart and not offsets:
            found = [f for f in found if f.part != "function" or f.address not in apart]
        named = {f.address for f in found if f.part == "function"}
        questions = _asked_facts(plain, asked, named.union(apart), held)
        sought: list[_Sought] = []
        unread, outcome = 0, ""
        imported: list[tuple[str, str]] = []
        if not found and _found_nothing(entry, text):
            sought, unread, outcome, imported = self._not_found(
                entry, text, plain, held, offered, sure
            )
        if not (found or ends or questions or sought or imported) or not sure(entry):
            return ""
        with self._lock:
            cleared = self._cleared()
            if cleared != self._cleared_then:
                self._told.clear()
                self._above = ""
                self._introduced = ""
                self._cleared_then = cleared
            fresh = [fact for fact in found if (fact.part, fact.address) not in self._told]
            questions = [
                q
                for q in questions
                if ("asked", q.address) not in self._told
                and ("function", q.address) not in self._told
            ]
            limit = min(limit, MAX_NOTE_CHARS)
            notes: list[str] = []
            for word, said in imported:
                if ("word", word) not in self._told and len(said) < limit // 2:
                    self._told.add(("word", word))
                    notes.append(said)
                    limit -= len(said) + 1
            sought = [one for one in sought if ("term", one.term) not in self._told]
            again = self._introduced == held.entry
            if questions:
                room = limit // 2 if fresh or sought else limit
                said, of = _asked_written(questions, asked, held, room, again)
                self._told.update(("asked", address) for address in of)
                if said:
                    notes.append(said)
                    limit -= len(said) + 1
                    again = True
            if sought:
                said, terms = _sought_written(sought, unread, held, limit, again, outcome)
                self._told.update(("term", term) for term in terms)
                if said:
                    notes.append(said)
                    again = True
            if fresh:
                before = [fact for fact in found if (fact.part, fact.address) in self._told]
                beside = " ".join(notes)
                note, told = _written(
                    fresh,
                    before,
                    held,
                    offsets,
                    limit,
                    again,
                    self._above,
                    beside,
                    lists,
                    self._told,
                )
                self._told.update((fact.part, fact.address) for fact in told)
                if MADE_SAID in note:
                    self._told.add(_MARKS)
                if note:
                    notes.append(note)
                    again = True
            if ends:
                # Beside the limit, so it takes the place of nothing else.
                form = ENDS_AGAIN if ("ends", "") in self._told else ENDS
                notes.append(form.format(entry=held.entry, named=ends))
                self._told.add(("ends", ""))
            if questions or sought:
                self._above += " ".join(notes) + "\n"
            self._introduced = held.entry if again else ""
        return " ".join(notes)
