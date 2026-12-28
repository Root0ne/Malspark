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
Only an address where a text, a table or a function starts is said, never one
inside. A text or a name the listing shows is not said again, nor what stands
beside an earlier answer of the same conversation that is still in it. Linear
in the answer; the answer itself stays as it was.
"""

from __future__ import annotations

import json
import re
import threading
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from malspark.analysis.program_map import INDEX_KIND, ProgramMap, program_map
from malspark.core.declared_reading import kind_free_facts, kind_of
from malspark.core.undeclared_tools import (
    declares_a_kind,
    entry_address_arguments,
    entry_facts,
    entry_lists_any_code,
    holds_code,
)
from malspark.pipeline.validation import (
    _BARE_ADDRESS,
    _HEX_ADDRESS,
    _SUFFIXED_ADDRESS,
    _address_value,
    generic_function_name,
)
from malspark.tools.artefact_index import SERVED_BY, sample_text

__all__ = ["MAX_NOTE_CHARS", "NOTE_SIZES", "ListingNotes", "ProgramMapReader", "is_a_listing"]

# The longest note, and the most characters of one text or name in it.
MAX_NOTE_CHARS = 4_000
# The sizes a note is written in, the largest the conversation has room for.
NOTE_SIZES = (MAX_NOTE_CHARS, 1_000)
MAX_TEXT_CHARS = 200
# How many texts of one table are spelled out; the rest are counted.
_TABLE_TEXTS = 6
# The part of a note kept for its last sentences, which count what it leaves out.
_COUNTS_ROOM = 320
# How much of a text a listing shows where it shows the text.
_SHOWN_CHARS = 16
# The longest word of a listing read for the names it uses.
_WORD_CHARS = 256

# The hexadecimal run that ends an identifier (``DAT_0053d593``, ``PTR_s_a_0053d593``).
_LABEL = re.compile(r"(?<=[_.])(?:0x)?([0-9a-f]{4,16})(?![0-9a-z_])", re.IGNORECASE)
# The same as a disassembler pads it, which no local variable's offset is.
_PADDED_LABEL = re.compile(r"(?<=[_.])(?:0x)?([0-9a-f]{8,16})(?![0-9a-z_])", re.IGNORECASE)
# An address a memory operand is, no segment before it, and a call's or a jump's target.
_OPERAND = re.compile(
    r"(?<![:\w])\[[ \t]{0,4}0x([0-9a-f]{4,16})[ \t]{0,4}\]"
    r"|\b(?:call|j[a-z]{1,4})[ \t]{1,16}(?:0x)?([0-9a-f]{4,16})(?![0-9a-z_])",
    re.IGNORECASE,
)
# The address an instruction's line begins with, behind a disassembler's gutter.
_LINE_START = re.compile(
    r"^[ \t│|>*]{0,16}(?:0x)?([0-9a-f]{6,16})(?=[ \t:])", re.IGNORECASE | re.MULTILINE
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
    "The function index [{entry}] states what stands at addresses this listing names, read from "
    "the file; cite [{entry}] for it."
)
OFFSETS = " The listing writes offsets from the image base {base}."
NOT_SHOWN = " Not shown here: {counts}; {served}."
SAID_BEFORE = " {count} more {stands} beside an earlier answer above."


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


def _addresses(entry: Any, text: str, held: ProgramMap) -> tuple[list[int], bool]:
    """The virtual addresses a listing names, and whether it writes them as offsets."""
    called = generic_function_name()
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


def _quoted(text: str, length: int | None = None) -> str:
    """A text of the sample, quoted, escaped and bounded, with its length where it is cut.

    ``length`` is its size in bytes where the index states one: the index may hold less of it.
    """
    head = text[:MAX_TEXT_CHARS]
    said = sample_text(head)
    while len(said) > MAX_TEXT_CHARS + 2:
        head = head[: min(len(head) - 1, len(head) * MAX_TEXT_CHARS // len(said))]
        said = sample_text(head)
    if length is not None and length > len(text.encode("utf-8", "surrogatepass")):
        return f"{said} (the first {len(head)} characters of its {length} bytes)"
    if len(head) == len(text):
        return said
    return f"{said} (the first {len(head)} of its {len(text)} characters)"


def _counted(count: int, one: str, many: str) -> str:
    return f"{count} {one if count == 1 else many}"


@dataclass(frozen=True)
class _Fact:
    """One thing to say: what it is, where it stands, and its words, written only when asked."""

    part: str
    address: int
    words: Callable[[], str]


# The parts of a note in its order: what each is headed with, and one and many of it.
_PARTS = {"text": "Texts", "table": "Tables of texts", "function": "Functions"}
_COUNTED = {
    "text": ("text", "texts"),
    "table": ("table of texts", "tables of texts"),
    "function": ("function", "functions"),
}


def _table_words(texts: Sequence[str], entries: int) -> str:
    listed = ", ".join(_quoted(text) for text in texts[:_TABLE_TEXTS])
    more = entries - min(len(texts), _TABLE_TEXTS)
    held = _counted(entries, *_COUNTED["text"])
    if not listed:
        return held
    return f"{held}: {listed}" + (f" ({more} more)" if more else "")


def _function_words(name: str, own: bool) -> str:
    # The names come from the file: one that is no plain word is quoted as a text is.
    said = name if _PLAIN_NAME.fullmatch(name) else _quoted(name) if name else ""
    return " ".join(part for part in (said, "(the program's own code)" if own else "") if part)


def _facts(listing: str, addresses: Sequence[int], held: ProgramMap) -> list[_Fact]:
    """What the index states at ``addresses`` and the listing does not show, in a note's order."""
    texts = [text for a in addresses if (text := held.text_at(a)) and text.text]
    tables = [table for a in addresses if (table := held.table_at(a))]
    functions = []
    for address in addresses:
        function = held.function_at(address)
        name, own = held.name_at(address), function is not None and function.own
        if name or own:
            functions.append((address, name, own))
    if not (texts or tables or functions):
        return []
    shown = _Shown(
        listing,
        [t.text for t in texts] + [t for table in tables for t in table.texts[:_TABLE_TEXTS]],
        [name for _, name, _ in functions if name],
    )
    found = [
        _Fact("text", t.address, lambda t=t: _quoted(t.text, t.length))  # type: ignore[misc]
        for t in texts
        if not shown.text(t.text)
    ]
    found += [
        _Fact("table", t.address, lambda t=t: _table_words(t.texts, t.entries))  # type: ignore[misc]
        for t in tables
        if t.entries > len(t.texts[:_TABLE_TEXTS])
        or not all(shown.text(text) for text in t.texts[:_TABLE_TEXTS])
    ]
    found += [
        _Fact("function", a, lambda n=name, o=own: _function_words(n, o))  # type: ignore[misc]
        for a, name, own in sorted(functions, key=lambda row: not row[2])
        if not (name and shown.name(name))
    ]
    return found


def _written(
    facts: Sequence[_Fact], before: int, held: ProgramMap, offsets: bool, limit: int
) -> tuple[str, list[_Fact]]:
    """The note of ``facts`` in at most ``limit`` characters, and the facts it spells out."""
    head = HEAD.format(entry=held.entry)
    if offsets:
        head += OFFSETS.format(base=hex(held.image_base))
    room = limit - len(head) - _COUNTS_ROOM
    said: dict[str, list[str]] = {}
    told: list[_Fact] = []
    left: dict[str, int] = {}
    for fact in facts:
        opening = 0 if fact.part in said else len(_PARTS[fact.part]) + 4
        words = ""
        if room > opening:
            where = hex(fact.address)
            if offsets:
                where += f" (offset {hex(fact.address - held.image_base)})"
            words = f"{where} {fact.words()}"
        if not words or len(words) + 2 + opening > room:
            left[fact.part] = left.get(fact.part, 0) + 1
            continue
        room -= len(words) + 2 + opening
        said.setdefault(fact.part, []).append(words)
        told.append(fact)
    note = head + "".join(f" {_PARTS[p]}: {'; '.join(said[p])}." for p in _PARTS if p in said)
    if left:
        counts = ", ".join(_counted(left[p], *_COUNTED[p]) for p in _PARTS if p in left)
        note += NOT_SHOWN.format(counts=counts, served=SERVED_BY)
    if before:
        note += SAID_BEFORE.format(count=before, stands="stands" if before == 1 else "stand")
    return note, told


def _of_the_sample(entry: Any, entries: Callable[[], Sequence[Any]]) -> bool:
    """Whether a listing is the sample's: no file of the run's own is named by its call."""
    from malspark.agents.import_names import RunRecord

    args = getattr(entry, "args", None)
    declared = getattr(kind_free_facts(entry), "arguments", None) or {}
    carved = str(declared.get("carved") or "carved_path")
    if isinstance(args, Mapping) and str(args.get(carved) or "").strip():
        return False
    rows = list(entries())
    if not any(row is entry for row in rows):
        rows.append(entry)
    return RunRecord(rows).of_the_sample(entry)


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
    them is not looked up, and every address may be said again.
    """

    def __init__(
        self,
        held: Callable[[], ProgramMap],
        entries: Callable[[], Sequence[Any]],
        cleared: Callable[[], int] = lambda: 0,
    ) -> None:
        self._held = held
        self._entries = entries
        self._cleared = cleared
        self._cleared_then = 0
        self._told: set[tuple[str, int]] = set()
        # The calls of one turn answer side by side.
        self._lock = threading.Lock()

    def note(self, entry: Any, text: str, limit: int = MAX_NOTE_CHARS) -> str:
        """What stands beside ``entry``'s answer ``text``, or ``""`` where nothing is to be said."""
        held = self._held()
        if not (held and (held.texts or held.tables or held.names or held.own())):
            return ""
        plain = _plain(text)
        if not is_a_listing(entry, plain):
            return ""
        addresses, offsets = _addresses(entry, plain, held)
        found = _facts(plain, addresses, held)
        if not found or not _of_the_sample(entry, self._entries):
            return ""
        with self._lock:
            cleared = self._cleared()
            if cleared != self._cleared_then:
                self._told.clear()
                self._cleared_then = cleared
            fresh = [fact for fact in found if (fact.part, fact.address) not in self._told]
            if not fresh:
                return ""
            note, told = _written(
                fresh, len(found) - len(fresh), held, offsets, min(limit, MAX_NOTE_CHARS)
            )
            self._told.update((fact.part, fact.address) for fact in told)
        return note
