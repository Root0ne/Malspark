"""The material for a section written from the code that carries its subject.

A section on what a program does to other machines, or destroys, is written best from the
whole code of the few functions that do it, beside what a sandbox recorded of the program's
own processes. This module prepares both halves of that work from the run's ledger, with no
model call and without naming a tool, a sandbox or a sample:

* :meth:`SubjectSource.offer`: what the choice is made from. A few lines on each of the
  program's own functions, a function the index has no row of by the beginning of its code,
  and every other answer by its entry, its length and its beginning. What the room does not
  hold is counted.
* :meth:`SubjectSource.material`: what the writer gets for the functions and the entries
  chosen. Each function whole or not at all, the lines read from the file before its listing;
  the chosen answers, in at most a quarter of the room; the command lines of the sample's own
  process tree, what the sandbox's signatures say these processes did, and the files they
  wrote, over every detonation, with how this analysis started each later one. The functions
  come first: where one would be left out, the other parts give up to three quarters of theirs.

Which answer lists code is what ``agents.own_code.code_shown`` reads, of a declared tool by its
kind and of any other by its text, and :meth:`SubjectSource.code_of` is the one lookup of a
function's code by address over them. A sandbox's rows are read by the kind its tool declares;
an answer of one that declares none is offered as any other answer is. What stands beside a
listing for an analyst is not in the ledger and is asked for again
(``agents.listing_notes.ListingNotes``). Each answer is read once for both subjects and every
step is linear in the ledger.
"""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import cached_property
from itertools import groupby
from typing import TYPE_CHECKING, Any, NamedTuple

from malspark.agents.listing_notes import (
    HEAD_AGAIN,
    LISTS_SIZES,
    MAX_NOTE_CHARS,
    ListingNotes,
    _table_words,
    _telling,
    _text_words,
)
from malspark.agents.own_code import ListedText, cited, code_shown, of_the_sample, weight
from malspark.agents.tool_fence import excerpt_view, fenced_text
from malspark.analysis.detonation_reads import later_detonation_name
from malspark.analysis.detonation_record import OWN
from malspark.analysis.handed_calls import (
    MADE_SAID,
    CallWords,
    Numbers,
    by_callee,
    callee_said,
    texts_handed,
)
from malspark.analysis.handed_calls import (
    VALUES as VALUES_SET,
)
from malspark.analysis.program_map import INDEX_KIND, ProgramMap, index_rows, program_map
from malspark.core.undeclared_tools import entry_lists_any_code, function_address
from malspark.pipeline.index_lines import bounded_text
from malspark.pipeline.triage_pack import pack_entries
from malspark.reporting import tool_kinds
from malspark.reporting.outstanding_files import folder_of
from malspark.schemas.evidence import answer_not_shown, repeat_holders
from malspark.schemas.sandbox_report import SAMPLE_TREE_KEY
from malspark.schemas.signature_indicators import DESCRIPTION, EVENT, PROCESS, TARGET, VALUES
from malspark.tools.artefact_index import (
    SLOT_CALLS_SAID,
    plain_name,
    relation_parts,
    rule_cells,
    sample_text,
)
from malspark.utils.answer_fields import cells

if TYPE_CHECKING:
    from malspark.core.spend import Price
    from malspark.reporting.models import MalwareReport, ProcessNode
    from malspark.schemas.evidence import LedgerEntry

__all__ = ["FunctionListing", "Material", "Offer", "SubjectSource", "material_room"]

# The characters a token of decompiled code and sandbox rows holds, where the run's own
# requests were not measured lower.
CODE_CHARS_PER_TOKEN = 1.9

# What one function takes in an offer: the first size at which all of them fit the room.
OFFER_SIZES = (6_000, 1_500, 500)
# The beginning of a listing there, and of an answer: whole sizes first, then the short ones.
OFFERED_CODE_CHARS = 4_000
OFFERED_ANSWER_CHARS = (400, 120)
# The part of an offer's room the answers may take where not everything fits.
_ANSWERS_OFFERED = 3
# What one text takes in an offer, and how much of a called function's own texts is said.
OFFERED_TEXT_CHARS = 200
_CALLED_TEXTS, _CALLED_TEXT_CHARS, _CALLED_TEXT_LEAST = 3, 90, 6
_CALLED_IMPORTS = 3
_CALLERS = 12
# What the lines and the notes read from the function index are, once for every function.
INDEX_SAID = (
    "The function index [{entry}] is read from the sample: it states the lines given as read from "
    'the file and, behind "{again}" above a listing, what stands at addresses the listing names; '
    "cite [{entry}] for both."
)

# The parts of a material's room its answers, command lines, signature rows and files may take.
ANSWERS_SHARE = 4
COMMANDS_SHARE = 4
MARKS_SHARE = 9
FILES_SHARE = 18
# The parts of those shares tried, from all to the quarter each keeps beside the functions.
_KEPT_SHARES = tuple(n / 16 for n in range(16, 3, -1))
# The most the names of the functions left out take, as a part of the room and at least.
_NAMES_SHARE, _NAMES_LEAST = 10, 120
# How many of the other functions a listing shows are named, and at how many places of a
# listing a further one is looked for in it.
_OTHERS, _PLACES_TRIED = 5, 8

# How many acts of one signature are written out, the first size at which all signatures fit.
_ACTS = (12, 4, 1)
# The part of the signatures' room the names of those left out may take.
_LEFT_NAMED = 4
# How many values of one act of a signature, and how many files of a folder, are written out;
# from how many files on a machine's are told by folder.
_VALUES, _VALUE_CHARS = 4, 256
# A line of a note on where values set at run time come from: their numbers, and where from.
_ORIGIN_RE = re.compile(r"(?m)^(\{\d+\}(?:, \{\d+\})*): (.*)$")
_FILES_EACH, _FOLDER_FILES, _FOLDER_DEPTH, _ENDINGS = 30, 2, 5, 12


class FunctionListing(NamedTuple):
    """The code one run holds of a function: its pieces, each with the entry to cite.

    One piece where an entry holds it whole; else the pages or ranges that show it whole
    together, or every different piece there is, each in the order of the code.
    """

    pieces: tuple[ListedText, ...]
    whole: bool

    @property
    def entries(self) -> tuple[str, ...]:
        return tuple(piece.entry for piece in self.pieces)


@dataclass(frozen=True)
class Offer:
    """What a choice is made from, and how much of it the room did not hold."""

    functions: str
    answers: str
    offered: tuple[int, ...] = ()
    entries: tuple[str, ...] = ()
    functions_left: int = 0
    answers_left: int = 0


@dataclass(frozen=True)
class Material:
    """The material of one subject. ``left`` are the functions there was no room for,
    ``elsewhere`` the chosen entries that stand in another part than the answers, as the text
    says, and ``unknown`` what was chosen and the run does not hold."""

    text: str = ""
    shown: tuple[int, ...] = ()
    left: tuple[int, ...] = ()
    entries: tuple[str, ...] = ()
    unknown: tuple[str, ...] = ()
    elsewhere: tuple[str, ...] = ()


def material_room(
    price: Price | None, measured: float | None = None, window: int | None = None
) -> int | None:
    """The characters a request with such a material may take, ``None`` where nothing bounds it.

    Below the price step of its model, at the lower of :data:`CODE_CHARS_PER_TOKEN` and the rate
    ``measured`` on this run, and never more than ``window``, what every section's request has.
    """
    from malspark.core.spend import price_step_chars
    from malspark.reporting.composer import BELOW_THE_STEP

    rate = min(CODE_CHARS_PER_TOKEN, measured) if measured else CODE_CHARS_PER_TOKEN
    step = price_step_chars(price, rate)
    rooms = [window] if window is not None else []
    if step is not None:
        rooms.append(int(step * BELOW_THE_STEP))
    return min(rooms, default=None)


def _fitting(lines: Sequence[str], room: int | None, what: str) -> list[str]:
    """The lines that fit ``room``, each tried in order, and a last one that counts the others."""
    if room is None or sum(len(line) + 1 for line in lines) <= room:
        return list(lines)
    room -= len(what) + 50
    kept = []
    for line in lines:
        if len(line) + 1 <= room:
            room -= len(line) + 1
            kept.append(line)
    return [*kept, f"({len(lines) - len(kept):,} more {what} not shown here for room)"]


def _names_left(names: Sequence[str], room: int, what: str) -> str:
    """A line that names what was left out as far as ``room`` goes, and counts the others."""
    line = f"({len(names):,} more {what} not shown here for room"
    room -= len(line) + 20
    named = []
    for name in names:
        room -= len(name) + 2
        if room < 0:
            break
        named.append(name)
    if not named:
        return f"{line})"
    more = len(names) - len(named)
    return f"{line}: {'; '.join(named)}{f' and {more:,} more' if more else ''})"


def _in_all(texts: Iterable[str]) -> int:
    """The characters texts take with a blank line behind each."""
    return sum(len(text) + 2 for text in texts)


def _plain(value: Any) -> str:
    """A name the sample may have chosen: as it is where it holds no blank and no mark that
    parts one row from the next, else quoted."""
    said = str(value)
    return plain_name(said) if re.fullmatch(r"[\w.$~@()+:\\/<>-]+", said) else sample_text(said)


def _distinct(pieces: Sequence[ListedText]) -> list[ListedText]:
    """The pieces whose text no longer one holds, in their order.

    Linear: a piece is looked for where its longest line stands, at a few places at most, so one
    made of lines that are all alike may stay beside another.
    """
    held: list[str] = []
    at: dict[str, list[tuple[int, int]]] = {}
    kept: set[int] = set()
    for piece in sorted(pieces, key=lambda piece: -len(piece.text)):
        text = piece.text.strip()
        lines: list[tuple[str, int]] = []
        place = 0
        for line in text.split("\n"):
            lines.append((line, place))
            place += len(line) + 1
        # The first and the last line may be parts of one.
        longest, before = max(lines[1:-1] or lines, key=lambda line: len(line[0]))
        if any(
            there >= before and held[n].startswith(text, there - before)
            for n, there in at.get(longest, ())
        ):
            continue
        for line, place in lines:
            places = at.setdefault(line, [])
            if len(places) < _PLACES_TRIED:
                places.append((len(held), place))
        held.append(text)
        kept.add(id(piece))
    return [piece for piece in pieces if id(piece) in kept]


def _view(text: str) -> str:
    """A tool's text as the system text of a section says it arrives."""
    from malspark.reporting.composer import CAPTURED_OUTPUT_FENCE_ID

    return fenced_text(CAPTURED_OUTPUT_FENCE_ID, text)


class SubjectSource:
    """One run's ledger, read once for the offer and the materials of every subject."""

    def __init__(self, report: MalwareReport, ledger: Iterable[LedgerEntry]) -> None:
        self._report = report
        self._ledger = list(ledger)
        pack = pack_entries(self._ledger)
        self.index: ProgramMap = program_map(pack)
        self._rows = dict(index_rows(pack, self.index.entry)) if self.index else {}
        self._by_id = {str(entry.id): entry for entry in self._ledger}
        _listed, self._shown = code_shown(self.index, of_the_sample(self._ledger, pack))
        self._rows_read: defaultdict[tuple[str, str], _RowsRead] = defaultdict(_RowsRead)
        self._listings: dict[int, FunctionListing | None] = {}
        self._texts_of: dict[int, list[str]] = {}
        self._units: dict[int, tuple[list[str], list[tuple[ListedText, str]]]] = {}

    # -- the code ------------------------------------------------------------------------

    def start_of(self, where: int | str) -> int | None:
        """The function an address, an offset from the image base or a name is of."""
        if isinstance(where, str):
            address = function_address(where)
            if address is None:
                address = self._shown.places.named.get(where.strip())
        else:
            address = where
        return None if address is None else self._shown.places.of(address)

    def code_of(self, where: int | str) -> FunctionListing | None:
        """A function's code by its address, whichever tool listed it, alone or among others.

        A whole listing before a part, decompiled code before instructions, a text of this
        function alone before one of several, and of two alike the first. Where no entry holds
        it whole, every piece no longer one holds.
        """
        start = self.start_of(where)
        if start is None:
            return None
        if start not in self._listings:
            self._listings[start] = self._listing(start)
        return self._listings[start]

    def _listing(self, start: int) -> FunctionListing | None:
        found = self._shown.texts.get(start, [])
        if whole := [piece for piece in found if piece.whole]:
            best = min(whole, key=lambda piece: (piece.disassembled, bool(piece.shows)))
            return FunctionListing((best,), True)
        together = self._shown.together.get(start, {})
        of_one = [piece for piece in found if piece.entry in together]
        if len({piece.entry for piece in of_one}) < len(together):
            of_one = []
        ordered = sorted(of_one or found, key=lambda piece: piece.begins)
        return FunctionListing(tuple(_distinct(ordered)), bool(of_one)) if ordered else None

    def _not_listed(self, at: int) -> str:
        """What is said of a function no listing is of: that its code was not read only where no
        answer may hold it, as one that was asked for it or has code nobody can place."""
        shown = self._shown
        if shown.unplaced or shown.unfiled or at in shown.untold or at in shown.asked:
            return "no answer of this run is known to show its code"
        return "its code was not read in this run"

    @cached_property
    def functions(self) -> tuple[int, ...]:
        """The functions there is something to say of: the program's own, every one of the index
        where it does not state which these are, and each with a listing."""
        own = self.index.own() or tuple(sorted(self.index.functions))
        return tuple(dict.fromkeys([*own, *sorted(self._shown.texts)]))

    def _named(self, at: int) -> str:
        name = self.index.name_at(at)
        return f"{hex(at)} {plain_name(name)}" if name else hex(at)

    def _own(self, at: int) -> bool:
        function = self.index.function_at(at)
        return function is not None and function.own

    def _called(self, at: int, quoted: Callable[[str], str]) -> str:
        """A called function: its address, its name and a few of its own texts, those that say
        most first; the imports it calls where it has neither a name nor a text."""
        function = self.index.function_at(at)
        if at not in self._texts_of:
            texts = function.texts if function is not None else ()
            held = [text.text for text in texts if len(text.text) >= _CALLED_TEXT_LEAST]
            telling = [*_telling(texts, self.index), *held]
            self._texts_of[at] = [*dict.fromkeys(telling)][:_CALLED_TEXTS]
        texts_said = [quoted(text[:_CALLED_TEXT_CHARS]) for text in self._texts_of[at]]
        said = ["own code"] if function is not None and function.own else []
        said += [f"its texts: {', '.join(texts_said)}"] if texts_said else []
        imports = self.index.imports_of.get(at, ())
        if imports and not texts_said and not self.index.name_at(at):
            more = len(imports) - _CALLED_IMPORTS
            named = ", ".join(map(plain_name, imports[:_CALLED_IMPORTS]))
            said.append(f"calls the imports {named}{f' and {more} more' if more > 0 else ''}")
        return self._named(at) + (f" ({'; '.join(said)})" if said else "")

    def _facts(self, at: int, beside: str = "", chars: int | None = None) -> list[str]:
        """What the function index states of a function, a fact a line, the most telling first.

        ``beside`` is the note on its listing: what stands there is not said again. ``chars``
        bounds a text, and then no text says where it stands and the calls come first.
        """
        index, row = self.index, self._rows.get(at, {})
        function = index.functions.get(at)

        def quoted(text: str, numbers: Numbers = ()) -> str:
            return sample_text(text) if chars is None else bounded_text(text, chars, numbers)

        size = f", {function.size:,} bytes" if function is not None and function.size else ""
        own = ", the program's own code" if self._own(at) else ""
        lines = [f"Function {self._named(at)}{size}{own}"]
        lists = index.lists_of.get(at, ())
        lines += self._calls_said(at, beside, quoted, values_first=chars is None)
        handed = set(texts_handed(lists))
        texts = function.texts if function is not None else ()
        if chars is not None:
            apart = [quoted(text.text) for text in texts if text.text not in handed]
            lines += [f"Texts: {', '.join(apart)}"] if apart else []
        else:
            for text in texts:
                where, whole = hex(text.address), quoted(text.text)
                places = [at for at in (text.address, text.header) if at]
                words = [f"{hex(at)} {_text_words(at, text)}" for at in places]
                if any(whole in one and one in beside for one in words):
                    continue
                # Whole in the call it is handed to, and here by its beginning.
                if text.text in handed and any(one[:32] in beside for one in words):
                    continue
                through = f", reached through {hex(text.header)}" if text.header else ""
                lines.append(f"Text at {where}{through}: {whole}")
        if decoded := [quoted(str(one.get("text") or "")) for one in cells(row, "decoded_strings")]:
            lines.append(f"Decoded texts: {', '.join(decoded)}")
        for table in function.tables if function is not None else ():
            told = f"{hex(table.address)} {_table_words(table)}"
            if told in beside and all(quoted(text) in told for text in table.texts):
                continue
            listed = ", ".join(map(quoted, table.texts))
            lines.append(f"Table of {table.counted()} at {hex(table.address)}: {listed}")
        for key, verb in (
            ("imports", "Calls the imports"),
            ("slot_calls", SLOT_CALLS_SAID[:1].upper() + SLOT_CALLS_SAID[1:]),
            ("resolved", "Resolves"),
        ):
            if names := [plain_name(cell.get("name") or "") for cell in cells(row, key)]:
                lines.append(f"{verb}: {', '.join(names)}")
        if callees := index.calls.get(at):
            lines.append(f"Calls: {'; '.join(self._called(one, quoted) for one in callees)}")
        if callers := index.callers.get(at):
            named = [
                self._named(one) + (" (own code)" if self._own(one) else "")
                for one in callers[:_CALLERS]
            ]
            more = len(callers) - len(named)
            lines.append(f"Called from: {', '.join(named)}{f' and {more} more' if more else ''}")
        lines += [f"{part[:1].upper()}{part[1:]}" for part in relation_parts(row)]
        if rules := [
            f"{plain_name(cell.get('rule') or '')} ({', '.join(map(str, cells_of))})"
            if (cells_of := cell.get("sources"))
            else plain_name(cell.get("rule") or "")
            for cell in rule_cells(row)
        ]:
            lines.append(f"Rules that matched in it: {', '.join(rules)}")
        return lines

    def _calls_said(
        self, at: int, beside: str, quoted: Callable[[str, Numbers], str], *, values_first: bool
    ) -> list[str]:
        """The calls that are handed texts, a callee a line, and a line on where the values set
        at run time in them come from; neither where the note ``beside`` has it."""

        def of_call(text: str, numbers: Numbers = ()) -> str:
            return quoted(text, numbers).replace("`", "\\x60")

        words, calls, told = CallWords.of(self.index, at), [], []
        for of_one in by_callee(self.index.lists_of.get(at, ())):
            first = of_one[0]
            name = first.name or (
                "" if first.through or first.callee is None else self.index.name_at(first.callee)
            )
            said = {one: words.said(one, of_call) for one in of_one}
            if left := [one for one in of_one if said[one] not in beside]:
                told += left
                to = callee_said(first, name, plain_name)
                calls.append(f"Hands texts {to}: {'; '.join(said[one] for one in left)}")
        numbers = words.numbers(told)
        noted = {
            f"{number}: {line[2]}"
            for line in _ORIGIN_RE.finditer(beside)
            for number in line[1].split(", ")
        }
        there = {
            number
            for number in numbers
            for texts in (True, False)
            if noted.issuperset(words.lines([number], of_call, texts=texts))
        }
        # What a maker calls and holds stands with the functions this one calls.
        origins = words.values(numbers, of_call, told=there, texts=False)
        values = [f"{VALUES_SET.capitalize()}: {origins}"] if origins else []
        return [*values, *calls] if values_first else [*calls, *values]

    def _notes(self, at: int, pieces: Sequence[ListedText], stated: bool) -> list[str]:
        """What stands beside each of a function's listings for an analyst, asked for again.

        The entry is read as a call for this one function, so nothing is said of the others its
        answer lists; nor of the functions it calls where its own lines are ``stated`` above.
        """
        # One conversation for each function: another may be left out, and its notes with it.
        notes = ListingNotes(lambda: self.index, lambda: (), introduced=self.index.entry)
        apart = {at, *self.index.calls.get(at, ())} if stated else set()
        said = []
        for piece in pieces:
            entry = self._by_id.get(piece.entry)
            if entry is None or not self.index:
                said.append("")
                continue
            alone = entry.model_copy(
                update={"args": {"address": hex(at)}, "output": piece.text, "structured": None}
            )
            note = notes.note(alone, piece.text, MAX_NOTE_CHARS, lists=LISTS_SIZES[0], apart=apart)
            said.append(note.replace(f"{MADE_SAID}. ", "").replace(f"\n{MADE_SAID}.", ""))
        return said

    def _names(self, functions: Sequence[int], most: int) -> str:
        """Functions by address and name, at most ``most`` of them, and the others counted."""
        more = len(functions) - most
        named = ", ".join(map(self._named, functions[:most]))
        return named + (f" and {more:,} more" if more > 0 else "")

    def _unit_parts(self, at: int) -> tuple[list[str], list[tuple[ListedText, str]]]:
        """The lines on a function, and its listings, each with the note beside it."""
        if at in self._units:
            return self._units[at]
        listing, stated = self.code_of(at), at in self.index.functions or at in self.index.names
        pieces = listing.pieces if listing is not None else ()
        cite = []
        if listing is not None:
            named = ", ".join(f"[{entry}]" for entry in dict.fromkeys(listing.entries))
            cite.append(f"cite its listing as {named}")
            for piece in pieces:
                if others := [one for one in piece.shows if one != at]:
                    cite.append(f"[{piece.entry}] also lists {self._names(others, _OTHERS)}")
                if piece.named:
                    cite.append(f"[{piece.entry}] calls the function {_plain(piece.named)}")
            if not listing.whole:
                cite.append("no answer of this run is known to show it to its end")
        else:
            cite.append(self._not_listed(at))
        if stated:
            cite.append(f"cite the lines read from the file as [{self.index.entry}]")
        head = [f"FUNCTION {self._named(at)}" + (f" ({'; '.join(cite)})" if cite else "")]
        notes = self._notes(at, pieces, stated)
        if stated:
            head += ["Read from the file itself (exact):", *self._facts(at, "\n".join(notes))]
        self._units[at] = head, list(zip(pieces, notes, strict=True))
        return self._units[at]

    def _unit(self, at: int, above: Mapping[tuple[str, str], int] | None = None) -> str:
        """A function whole: the lines read from the file, then its listing.

        A text of several functions that stands ``above``, under another of them, is named.
        """
        head, listings = self._unit_parts(at)
        parts = list(head)
        for piece, note in listings:
            what = "The instructions" if piece.disassembled else "The decompiler's listing"
            parts += [note] if note else []
            if (held := (above or {}).get((piece.entry, piece.text))) is not None:
                parts.append(f"{what} [{piece.entry}] stands above, under {self._named(held)}.")
            else:
                parts += [f"{what} [{piece.entry}]:", _view(piece.text.strip("\n"))]
        return "\n".join(parts)

    def _units_in(self, chosen: Iterable[int], room: int | None) -> dict[int, str]:
        """The functions that fit ``room``, each whole, in the order of the choice; one that
        does not fit makes way for the next."""
        kept: dict[int, str] = {}
        above: dict[tuple[str, str], int] = {}
        for at in chosen:
            text = self._unit(at, above)
            if room is not None:
                if len(text) + 2 > room:
                    continue
                room -= len(text) + 2
            kept[at] = text
            for piece, _note in self._unit_parts(at)[1]:
                above.setdefault((piece.entry, piece.text), at)
        return kept

    # -- the other answers ---------------------------------------------------------------

    @cached_property
    def answers(self) -> dict[str, LedgerEntry]:
        """The answers that stand in no other part: no index, no listing, no process list read."""
        code: Counter[str] = Counter()
        for pieces in self._shown.texts.values():
            for piece in pieces:
                code[piece.entry] += len(piece.text)
        told = {view.entry for view in self._processes if view.told}
        out = {}
        for entry in self._ledger:
            text = str(entry.output or "")
            if not entry.ok or entry.repeated_of or not text.strip() or answer_not_shown(entry):
                continue
            # A tool nobody declared may say more than the code it shows.
            listing = code[entry.id] and (
                entry_lists_any_code(entry) or 2 * code[entry.id] >= len(text)
            )
            if listing or entry.id in told or tool_kinds.kind_of(entry) == INDEX_KIND:
                continue
            out[str(entry.id)] = entry
        return out

    def _answer_lines(self, chars: int) -> dict[str, str]:
        lines = {}
        for entry_id, entry in self.answers.items():
            text = str(entry.output)
            begins = re.sub(r"\s+", " ", text[: 4 * chars]).strip()[:chars]
            tool = plain_name(tool_kinds.tool_of(entry) or "a tool")
            lines[entry_id] = (
                f"[{entry_id}] {tool}, {len(text):,} characters: {excerpt_view(begins)}"
            )
        return lines

    def _offered(self, at: int, chars: int) -> str:
        """The lines on one function in an offer, in at most about ``chars`` characters."""
        lines = self._facts(at, chars=min(OFFERED_TEXT_CHARS, chars // 4))
        kept: list[str] = []
        room = chars
        for line in lines:
            if len(line) > room:
                left = len(lines) - len(kept)
                kept.append(line[:room] + " …" if not kept else f"({left} more lines on it)")
                break
            kept.append(line)
            room -= len(line) + 1
        listing = self.code_of(at)
        if listing is None:
            if self.index.functions.get(at) is not None:
                kept.append(f"({self._not_listed(at)})")
        elif at not in self._rows:
            begins = listing.pieces[0].text.strip("\n")[: min(OFFERED_CODE_CHARS, chars)]
            kept += ["The beginning of its code:", _view(begins)]
        return "\n".join(kept)

    def offer(self, room: int | None = None) -> Offer:
        """What the choice of a subject's functions and entries is made from, in ``room``."""
        answers = self._answer_lines(OFFERED_ANSWER_CHARS[0])
        size = sum(len(line) + 1 for line in answers.values())
        of_functions: dict[int, str] = {}
        for chars in OFFER_SIZES:
            # Not every one is written out where that many cannot fit anyway.
            first = sorted(self.functions, key=self._telling)
            if room is not None:
                first = first[: max(1, room // 40)]
            of_functions = {at: self._offered(at, chars) for at in first}
            taken = sum(len(text) + 2 for text in of_functions.values())
            if room is None or taken + size <= room:
                break
        else:
            assert room is not None
            held = min(size, max(room // _ANSWERS_OFFERED, room - taken))
            if size > held:
                answers = self._answer_lines(OFFERED_ANSWER_CHARS[1])
                # The longest answers hold the rows of a run; the shortest say least.
                order = sorted(answers, key=lambda e: -len(str(self.answers[e].output)))
                answers = {e: answers[e] for e in _taken(order, answers, held)}
            left = room - sum(len(line) + 1 for line in answers.values())
            of_functions = {at: of_functions[at] for at in _taken(first, of_functions, left)}
        offered = tuple(at for at in self.functions if at in of_functions)
        entries = tuple(entry for entry in self.answers if entry in answers)
        return Offer(
            "\n\n".join(of_functions[at] for at in offered),
            "\n".join(answers[entry] for entry in entries),
            offered,
            entries,
            len(self.functions) - len(offered),
            len(self.answers) - len(entries),
        )

    def _telling(self, at: int) -> tuple[bool, int, int]:
        """The order functions are offered in where the room does not hold all of them: one
        whose code was read, then the one with the most artefacts."""
        function = self.index.functions.get(at)
        return (at not in self._shown.texts, -(weight(function) if function else 0), at)

    # -- the run -------------------------------------------------------------------------

    @cached_property
    def _processes(self) -> list[_ProcessView]:
        """What each process list of a sandbox holds that no earlier one did, with its entry."""
        from malspark.reporting.dedupe import process_identity
        from malspark.reporting.ledger_projection import _as_tree, _payloads, _process_nodes
        from malspark.schemas.sandbox_report import PLACED_IN_TREE, placement_by_task

        views: list[_ProcessView] = []
        seen: dict[str, set[Any]] = {}
        every: dict[str, list[ProcessNode]] = {}
        for entry, data in _payloads(self._ledger, "sandbox_processes", detonations=True):
            view = _ProcessView(str(entry.id), later_detonation_name(entry) or OWN)
            self._rows_read["processes", view.detonation].add(data, "processes")
            for node in _process_nodes(data):
                key = (process_identity(node), node.task)
                if key not in seen.setdefault(view.detonation, set()):
                    seen[view.detonation].add(key)
                    view.nodes.append(node)
                    every.setdefault(view.detonation, []).append(node)
            views.append(view)
        identity = self._report.identity
        name, sha256 = str(identity.file_name or ""), str(identity.hashes.sha256 or "")
        own = {
            id(node)
            for nodes in every.values()
            for node, place in placement_by_task(_as_tree(nodes), name, sha256)
            if place == PLACED_IN_TREE
        }
        for view in views:
            view.own = [node for node in view.nodes if id(node) in own]
        # A list is told where each row it is the first to hold has its command line printed.
        printed = {id(node) for view in views for node in view.own if node.command_line.strip()}
        told = {view.detonation for view in views if any(id(n) in printed for n in view.own)}
        for view in views:
            view.told = view.detonation in told and all(id(n) in printed for n in view.nodes)
        return views

    @cached_property
    def _own_ids(self) -> set[tuple[str, str, str]]:
        """The processes of the sample's tree, by detonation, task and the report's number."""
        return {
            (view.detonation, node.task, str(node.pid))
            for view in self._processes
            for node in view.own
        }

    @cached_property
    def _starts(self) -> list[str]:
        """What this analysis started each later detonation with, and on which machines."""
        from malspark.analysis.launch_facts import (
            GIVEN_NAMES_KEY,
            LAUNCH_TASKS_KEY,
            names_sentence,
            tasks_sentence,
        )
        from malspark.reporting.detonation_marks import LAUNCH_TEXT_CHARS

        read: dict[str, tuple[str, str, str, str]] = {}
        for entry in self._ledger:
            name = later_detonation_name(entry)
            if not name or not isinstance(entry.structured, Mapping):
                continue
            data = entry.structured
            tasks = tasks_sentence(data.get(LAUNCH_TASKS_KEY))
            # The first read that says on which machines.
            if name not in read or (tasks and not read[name][2]):
                launch = str(data.get("launched_with") or "").strip()
                launch = bounded_text(launch, LAUNCH_TEXT_CHARS) if launch else ""
                named = names_sentence(data.get(GIVEN_NAMES_KEY))
                read[name] = (str(entry.id), launch, tasks, named)
        lines = []
        for name, (entry_id, launch, tasks, named) in read.items():
            asked = f"to start the sample with {launch}" if launch else "for it with no arguments"
            line = f"[{entry_id}] detonation {name}: this analysis asked the sandbox {asked}"
            if launch:
                line += ", so these arguments are not the sample's choice; "
                ran = tasks.removeprefix("of its tasks, ")
                line += f"of its machines, {ran}" if ran else "on which machines is not stated"
            lines.append(line + (f"; {named}" if named else ""))
        return lines

    def _commands(self, room: int | None) -> list[str]:
        """Each command line of the sample's own process tree once, with how often it ran.

        In the order of the run, those that follow each other with one entry, detonation and
        count under one head. Where they do not fit, lines that differ in names, numbers or
        paths stand as one, those that save the most first.
        """
        from malspark.providers.command_kinds import command_kinds

        times: dict[tuple[str, str], Counter[str]] = {}
        entries: dict[tuple[str, str], dict[str, None]] = {}
        machines: dict[str, set[str]] = {}
        for view in self._processes:
            machines.setdefault(view.detonation, set()).update(n.task for n in view.nodes)
            for node in view.own:
                if line := re.sub(r"\s+", " ", node.command_line).strip():
                    times.setdefault((view.detonation, line), Counter())[node.task] += 1
                    entries.setdefault((view.detonation, line), {})[view.entry] = None

        def said(alike: Sequence[tuple[str, str]]) -> _Commands:
            detonation, line = alike[0]
            ran: Counter[str] = Counter()
            for key in alike:
                ran.update(times[key])
            often = _often(ran.total())
            if len(machines[detonation]) > 1:
                often = " and ".join(
                    _often(n) + (f" on {_plain(task)}" if task else "") for task, n in ran.items()
                )
            more = len(alike) - 1
            like_it = f" (and {more:,} different lines like it)" if more else ""
            held = cited([*dict.fromkeys(entry for key in alike for entry in entries[key])])
            return _Commands(
                place[alike[0]],
                f"{held} detonation {detonation}",
                often,
                f"{sample_text(line)}{like_it}",
                bool(more),
            )

        place = {key: n for n, key in enumerate(times)}
        names = dict.fromkeys(name for name, _line in times)
        unread = [
            line
            for name in names
            if (line := self._rows_read["processes", name].said(name, "process list"))
        ]
        apart = {key: said([key]) for key in times}
        whole = [*unread, *_under_heads(apart.values())]
        if room is None or sum(len(line) + 1 for line in whole) <= room:
            return whole
        room -= sum(len(line) + 1 for line in unread)
        kinds = [
            [(detonation, lines[row]) for row in kind.rows]
            for detonation in names
            if (lines := [line for name, line in times if name == detonation])
            for kind in command_kinds(enumerate(lines))
        ]
        # A kind stands as its own lines again as far as the room goes, the cheapest first.
        folded = [(said(alike), [apart[key] for key in alike]) for alike in kinds]
        folded.sort(key=lambda kind: sum(len(one.text) + 3 for one in kind[1]) - len(kind[0].text))

        def shown(unfolded: int) -> list[_Commands]:
            lines = [one for _line, alike in folded[:unfolded] for one in alike]
            return sorted([*lines, *(line for line, _alike in folded[unfolded:])])

        def fits(unfolded: int) -> bool:
            return sum(len(line) + 1 for line in _under_heads(shown(unfolded))) <= room

        if not fits(0):
            return [*unread, *_commands_in(shown(0), room)]
        least, most = 0, len(folded)
        while least < most:
            middle = (least + most + 1) // 2
            least, most = (middle, most) if fits(middle) else (least, middle - 1)
        return [*unread, *_under_heads(shown(least))]

    def _is_own(self, detonation: str, task: str, process: Any) -> bool | None:
        """Whether a process a signature's row names is of the sample's tree, ``None`` if unsaid."""
        if not isinstance(process, Mapping):
            return None
        stated = process.get(SAMPLE_TREE_KEY)
        if isinstance(stated, bool):
            return stated
        return (detonation, task, str(process.get("id"))) in self._own_ids or None

    def _marks(self, room: int | None) -> list[str]:
        """What the sandbox's signatures say a process of the sample's tree did to what."""
        from malspark.providers.sandbox_tools import (
            INDICATOR_TASK,
            _signature_name,
            _written_name,
        )
        from malspark.reporting.indicator_records import _listed_apart
        from malspark.reporting.indicator_records import _times as stands_for
        from malspark.reporting.ledger_projection import _payloads, _record_parts

        found: dict[tuple[str, str], _Signature] = {}
        kinds = ("sandbox_signatures", "sandbox_items")
        for entry, data in _payloads(self._ledger, *kinds, detonations=True):
            detonation = later_detonation_name(entry) or OWN

            def of(name: str, where: str = detonation, at: str = str(entry.id)) -> _Signature:
                return found.setdefault((where, name), _Signature(at))

            counts = data.get("indicators_stated")
            stated = list(counts.items()) if isinstance(counts, Mapping) else []
            for item in cells(data, "items"):
                fields = item.get("fields")
                if "indicators_stated" in item and isinstance(fields, dict):
                    name = _written_name(_signature_name(fields))
                    stated.append((name, item["indicators_stated"]))
            for name, count in stated:
                if type(count) is int:
                    of(str(name)).stated = max(of(str(name)).stated, count)
            for row in cells(data, "signatures"):
                if row.get(SAMPLE_TREE_KEY) is True:
                    of(_written_name(str(row.get("name") or ""))).in_tree = True
            for path in _record_parts(entry):
                for place, name, one in _listed_apart(data, path):
                    task = str(one.get(INDICATOR_TASK) or "")
                    own = self._is_own(detonation, task, one.get(PROCESS))
                    of(name).add(one, task, own, stands_for(one), (str(entry.id), path, place))
        told = [
            (f"{where} {plain_name(name)}", [one.said(where, name, acts) for acts in _ACTS])
            for (where, name), one in found.items()
            if one.in_tree or any(row[0] for row in one.rows.values())
        ]
        shown = [lines[0] for _name, lines in told]
        if room is None or sum(len(line) + 1 for line in shown) <= room:
            return shown
        shown = [lines[-1] for _name, lines in told]
        free = room - sum(len(line) + 1 for line in shown)
        if free < 0:
            names = [name for name, _lines in told]
            free = room - min(_in_all(names) + 80, max(80, room // _LEFT_NAMED))
            kept: list[str] = []
            left: list[str] = []
            for name, line in zip(names, shown, strict=True):
                if len(line) + 1 > free:
                    left.append(name)
                    continue
                free -= len(line) + 1
                kept.append(line)
            return [*kept, _names_left(left, room - _in_all(kept), "signatures")]
        # Every signature stands with one act; the others stand again as far as the room goes.
        for size in range(len(_ACTS) - 2, -1, -1):
            for n in sorted(range(len(told)), key=lambda n: len(told[n][1][size]) - len(shown[n])):
                more = len(told[n][1][size]) - len(shown[n])
                if more <= free:
                    free -= more
                    shown[n] = told[n][1][size]
        return shown

    def _files(self, room: int | None) -> list[str]:
        """The files processes of the sample's tree wrote, by folder and ending where many."""
        from malspark.reporting.ledger_projection import _payloads, _pids_of
        from malspark.schemas.sandbox_report import dumped_from_memory

        wrote: dict[tuple[str, str], dict[str, dict[str, None]]] = {}
        # The entries that name a machine's files, each where it says what no earlier one does.
        named_by: defaultdict[tuple[str, str], dict[str, None]] = defaultdict(dict)
        read: defaultdict[str, _RowsRead] = defaultdict(_RowsRead)
        for entry, data in _payloads(self._ledger, "sandbox_dropped_files", detonations=True):
            detonation = later_detonation_name(entry) or OWN
            read[detonation].add(data, "dropped")
            for row in cells(data, "dropped"):
                task, path = str(row.get("task") or ""), str(row.get("path") or "")
                own = row.get(SAMPLE_TREE_KEY)
                if not isinstance(own, bool):
                    pids = _pids_of(row.get("pids"))
                    own = any((detonation, task, pid) in self._own_ids for pid in pids)
                path = path or str(row.get("name") or "")
                if not own or not path or dumped_from_memory(row, data):
                    continue
                key = (detonation, task)
                size = row.get("size")
                said = [f"{size:,}"] if type(size) is int else []
                if path not in wrote.get(key, {}) or not wrote[key][path].keys() >= {*said}:
                    named_by[key][str(entry.id)] = None
                wrote.setdefault(key, {}).setdefault(path, {}).update(dict.fromkeys(said))
        lines: list[str] = []
        unread = {at: read[at].said(at, "file list") for at, _task in wrote}
        for (detonation, task), files in wrote.items():
            machine = f", machine {_plain(task)}" if task else ""
            head = f"{_ids(named_by[detonation, task])} detonation {detonation}{machine}: "
            head += f"{len(files):,} {'file' if len(files) == 1 else 'files'}"
            if of_all := unread[detonation]:
                head += " in the rows read"
                # Once, before the first machine's.
                lines += [of_all] if of_all not in lines else []
            lines += _files_said(head, files)
        return _fitting(lines, room, "lines on files")

    # -- the material --------------------------------------------------------------------

    def _chosen_answers(self, entries: Sequence[str], room: int | None) -> list[str]:
        """The chosen answers, a short one whole and the others an even part of what is left."""
        out: dict[str, str] = {}
        left, waiting = room, len(entries)
        for entry_id in sorted(entries, key=lambda e: len(str(self.answers[e].output))):
            text = str(self.answers[entry_id].output)
            tool = plain_name(tool_kinds.tool_of(self.answers[entry_id]) or "a tool")
            head = f"ANSWER [{entry_id}] of {tool}"
            shown = text
            if left is not None:
                # The fence and its escapes take room too.
                most = max(0, left // waiting)
                over = len(_view(text)) + len(head) + 2 - most
                if over > 0:
                    shown = text[: max(0, len(text) - over - 60)]
                    head += f", the first {len(shown):,} of its {len(text):,} characters"
            out[entry_id] = f"{head}\n{_view(shown)}" if shown else head
            left = None if left is None else left - len(out[entry_id]) - 2
            waiting -= 1
        return [out[entry_id] for entry_id in entries]

    @cached_property
    def _lists(self) -> dict[str, list[int]]:
        """The functions each entry lists code of."""
        found: dict[str, dict[int, None]] = {}
        for at, pieces in self._shown.texts.items():
            for piece in pieces:
                found.setdefault(piece.entry, {})[at] = None
        return {entry: list(starts) for entry, starts in found.items()}

    def _stands(self, entry_id: str) -> str:
        """Where a chosen entry went that is shown as no answer."""
        if any(view.entry == entry_id and view.told for view in self._processes):
            return (
                f"[{entry_id}] is a list of processes: the command lines of the sample's own stand "
                "below"
            )
        if tool_kinds.kind_of(self._by_id[entry_id]) == INDEX_KIND:
            return (
                f"[{entry_id}] is read from the function index, whose lines stand with a function"
            )
        if starts := self._lists.get(entry_id):
            of = self._names(starts, _OTHERS)
            return f"[{entry_id}] lists the code of {of}: it stands with a function that is shown"
        return f"[{entry_id}] holds no answer to show"

    def _parts(self, entries: Sequence[str], room: int | None, kept: float = 1) -> list[str]:
        """What stands beside the code, each part in ``kept`` of its share of the room."""

        def share(part: int) -> int | None:
            return None if room is None else int(room / part * kept)

        parts = [
            (
                "ANSWERS OF TOOLS",
                self._chosen_answers(entries, share(ANSWERS_SHARE)),
                "\n\n",
            ),
            (
                "COMMAND LINES THE SANDBOX RECORDED IN THE SAMPLE'S OWN PROCESS TREE (each once)",
                self._commands(share(COMMANDS_SHARE)),
                "\n",
            ),
            (
                "WHAT THE SANDBOX'S SIGNATURES SAY PROCESSES OF THE SAMPLE'S OWN TREE DID "
                "(its words, without the numbers of processes; an act that ends with an entry "
                "rests on that one)",
                self._marks(share(MARKS_SHARE)),
                "\n",
            ),
            (
                "FILES PROCESSES OF THE SAMPLE'S OWN TREE WROTE",
                self._files(share(FILES_SHARE)),
                "\n",
            ),
        ]
        return [f"{head}\n{between.join(lines)}" if lines else "" for head, lines, between in parts]

    def material(
        self,
        functions: Iterable[int | str] = (),
        entries: Iterable[str] = (),
        room: int | None = None,
    ) -> Material:
        """The material of one subject, for what was chosen, in ``room`` characters.

        Empty where nothing chosen is held: the run's rows alone are no subject. Before a chosen
        function is left out, each other part is cut, to a quarter of its share at the least.
        """
        unknown: list[str] = []
        chosen: dict[int, None] = {}
        known = set(self.functions) | set(self.index.functions)
        for where in functions:
            start = self.start_of(where)
            if start is None or start not in known:
                unknown.append(where if isinstance(where, str) else hex(where))
            else:
                chosen[start] = None
        holders = repeat_holders(self._ledger)
        answers: dict[str, None] = {}
        elsewhere: dict[str, None] = {}
        for entry_id in entries:
            held = holders.get(entry_id, entry_id)
            if held in self.answers:
                answers[held] = None
            elif held in self._by_id:
                elsewhere[held] = None
            else:
                unknown.append(entry_id)
        if not chosen and not answers:
            return Material(unknown=tuple(unknown), elsewhere=tuple(elsewhere))
        beside = self._parts([*answers], room)
        went = [f"Chosen too: {'; '.join(map(self._stands, elsewhere))}."] if elsewhere else []
        starts = ["HOW THE LATER DETONATIONS WERE STARTED", *self._starts] if self._starts else []
        starts = ["\n".join(starts)] if starts else []
        again = HEAD_AGAIN.format(entry=self.index.entry)
        index_said = INDEX_SAID.format(entry=self.index.entry, again=again) if self.index else ""
        units = self._units_in(chosen, None)
        if room is not None:
            free = room - _in_all(["THE CODE", index_said, MADE_SAID, *went, *starts]) - 1
            shares = (ANSWERS_SHARE, COMMANDS_SHARE, MARKS_SHARE, FILES_SHARE)

            def taken(kept: float) -> int:
                """What the other parts take at most in this part of their shares."""
                return sum(
                    min(len(part) + 2, part.find("\n") + 3 + int(room / share * kept))
                    for part, share in zip(beside, shares, strict=True)
                    if part
                )

            if _in_all(units.values()) + taken(_KEPT_SHARES[-1]) > free:
                # Room for the names of all that may be left out.
                names = sum(len(self._named(at)) + 2 for at in chosen) + 80
                free -= min(names, max(_NAMES_LEAST, room // _NAMES_SHARE))
                units = self._units_in(chosen, free - taken(_KEPT_SHARES[-1]))
            free -= _in_all(units.values())
            kept = next((kept for kept in _KEPT_SHARES if taken(kept) <= free), _KEPT_SHARES[-1])
            if kept < 1:
                beside = self._parts([*answers], room, kept)
        left = tuple(at for at in chosen if at not in units)
        code = list(units.values())
        if any(VALUES_SET.capitalize() in text for text in code):
            code.insert(0, f"{MADE_SAID}.")
        if any(at in self.index.functions or at in self.index.names for at in units):
            code.insert(0, index_said)
        code = ["THE CODE", *code] if code else []
        if left:
            most = len(left)
            if room is not None:
                most = max(1, _names_that_fit(map(self._named, left), room))
            code.append(f"Chosen, and not shown here for room: {self._names(left, most)}")
        parts = [*code, *went, *filter(None, [beside[0], *starts, *beside[1:]])]
        if room is not None:
            # A room smaller than what a part says of its own cut holds fewer parts.
            while parts and _in_all(parts) - 2 > room:
                parts.pop()
        shown = tuple(units) if all(text in parts for text in units.values()) else ()
        if units and not shown:
            parts = []
        answered = tuple(answers) if beside[0] in parts else ()
        return Material(
            "\n\n".join(parts),
            shown,
            tuple(at for at in chosen if at not in shown),
            answered,
            tuple(unknown),
            tuple(elsewhere),
        )


def _names_that_fit(names: Iterable[str], room: int) -> int:
    """How many names of functions left out are written."""
    left = max(_NAMES_LEAST, room // _NAMES_SHARE) - 80
    count = 0
    for name in names:
        left -= len(name) + 2
        if left < 0:
            break
        count += 1
    return count


def _taken[T](order: Iterable[T], texts: Mapping[T, str], room: int) -> list[T]:
    """What fits ``room`` of ``order``, each whole; one that does not fit makes way for the next."""
    kept = []
    for key in order:
        if len(texts[key]) + 2 <= room:
            room -= len(texts[key]) + 2
            kept.append(key)
    return kept


def _times(n: int) -> str:
    return f"{n:,} {'time' if n == 1 else 'times'}"


def _often(n: int) -> str:
    return {1: "once", 2: "twice"}.get(n, f"{n:,} times")


class _Commands(NamedTuple):
    """A command line, or several that are alike, as it is said: its place in the run, where it
    is recorded, how often it ran and its text."""

    place: int
    where: str
    often: str
    text: str
    alike: bool


def _under_heads(lines: Iterable[_Commands]) -> list[str]:
    """The lines in their order, those that follow each other with the same head under one."""
    out: list[str] = []
    for (where, often, _alone), group in groupby(
        lines, key=lambda one: (one.where, one.often, one.alike and one.place)
    ):
        texts = [one.text for one in group]
        if len(texts) == 1:
            out.append(f"{where}, {often}: {texts[0]}")
        else:
            out += [f"{where}, each {often}:", *(f"  {text}" for text in texts)]
    return out


def _commands_in(lines: Iterable[_Commands], room: int) -> list[str]:
    """The lines that fit ``room``, each tried in order, and a last one that counts the others."""
    room -= 90
    kept: list[_Commands] = []
    left = 0
    for line in lines:
        joins = kept and not line.alike and kept[-1][1:3] == line[1:3] and not kept[-1].alike
        size = len(line.text) + (3 if joins else len(line.where) + len(line.often) + 15)
        if size > room:
            left += 1
            continue
        room -= size
        kept.append(line)
    said = f"({left:,} more lines or kinds of command line not shown here for room)"
    return [*_under_heads(kept), said]


@dataclass
class _RowsRead:
    """How many rows of one list of a sandbox were read, over the answers that show parts of it."""

    total: int = 0
    # The places in the list the answers say they show, and, where one does not say its place,
    # each different row as often as one answer holds it.
    places: set[int] = field(default_factory=set)
    rows: Counter[str] = field(default_factory=Counter)
    placed: bool = True

    def add(self, data: Mapping[str, Any], key: str) -> None:
        held = cells(data, key)
        total = data.get("total")
        self.total = max(self.total, total if type(total) is int else 0)
        self.rows |= Counter(json.dumps(row, sort_keys=True, default=str) for row in held)
        page = re.match(r"(\d+) of \d+ rows, from offset (\d+)", str(data.get("shown") or ""))
        if page is not None:
            self.places.update(range(int(page[2]), int(page[2]) + int(page[1])))
        elif type(total) is int and total == len(held):
            self.places.update(range(total))
        else:
            self.placed = False

    def said(self, detonation: str, what: str) -> str:
        """The rows read beside the rows in all, ``""`` where every one was read."""
        read = len(self.places) if self.placed else self.rows.total()
        if self.total <= read:
            return ""
        return (
            f"detonation {detonation}: {read:,} rows of the sandbox's {what} were read, of "
            f"{self.total:,} in all; a count here is of the rows read"
        )


@dataclass
class _ProcessView:
    """One process list: what it holds first, which of it is of the sample's tree, and whether
    all of that is told with the command lines."""

    entry: str
    detonation: str
    nodes: list[ProcessNode] = field(default_factory=list)
    own: list[ProcessNode] = field(default_factory=list)
    told: bool = False


@dataclass
class _Signature:
    """One signature of one detonation: the rows read of it, each once."""

    entry: str
    stated: int = 0
    in_tree: bool = False
    # A row's own text: whose it is, its words, its machine and its values.
    rows: dict[str, tuple[bool | None, str, str, list[str]]] = field(default_factory=dict)
    # How often each row stands in each list that holds it: the same rows are read again in
    # another list, and two that are alike in one list are two.
    stands: dict[str, Counter[tuple[str, str, int]]] = field(default_factory=dict)
    # How often a row says itself that it is stated.
    says: dict[str, int] = field(default_factory=dict)

    def add(
        self,
        one: Mapping[str, Any],
        task: str,
        own: bool | None,
        times: int,
        listed: tuple[str, str, int],
    ) -> None:
        key = json.dumps(
            [task, *(one.get(part) for part in (PROCESS, TARGET, EVENT, DESCRIPTION, VALUES))],
            sort_keys=True,
            default=str,
        )
        self.stands.setdefault(key, Counter())[listed] += times
        self.says[key] = max(self.says.get(key, 0), times)
        if key in self.rows:
            return
        acting, other = one.get(PROCESS), one.get(TARGET)
        words = " ".join(str(one.get(part) or "") for part in (EVENT, DESCRIPTION))
        # The number of a process is another on each machine; its image says which it is.
        if numbers := _numbers(acting, other):
            words = re.sub(rf"\bPID (?:{numbers})\b ?", "", words)
        if numbers := _numbers(other):
            # Behind another number it may be a count: "4 of 44".
            words = re.sub(rf"^(\D*) of (?:{numbers})(?=\s*(?:[.,;:)]|$))", r"\1", words)
        said = _image(acting) + (f" on {_image(other)}" if isinstance(other, Mapping) else "")
        said += f": {sample_text(words)}" if (words := " ".join(words.split())) else ""
        held = one.get(VALUES)
        values = [
            bounded_text(value if isinstance(value, str) else json.dumps(value), _VALUE_CHARS)
            for value in (held.values() if isinstance(held, Mapping) else ())
            if value not in (None, "")
        ]
        self.rows[key] = (own, said, task, values)

    def said(self, detonation: str, name: str, most: int) -> str:
        """The signature's line, with at most ``most`` of the acts of the sample's tree."""
        own = {key: row for key, row in self.rows.items() if row[0]}
        times = {key: max(held.values()) for key, held in self.stands.items()}
        if 0 < self.stated < sum(times.values()):
            # Lists that hold the same rows were not known as such: each different row once.
            times = self.says
        read = sum(times.values())
        total = max(self.stated, read)
        counted = f"{_rows(total)} "
        # A total no answer states is no total.
        counted += "in all" if total == self.stated else "read here"
        if total > read:
            counted += f", {read:,} of them read here (whose the others are is not said)"
        if elsewhere := sum(times[key] for key, row in self.rows.items() if row[0] is False):
            counted += f", {elsewhere:,} of another process"
        if unsaid := sum(times[key] for key, row in self.rows.items() if row[0] is None):
            counted += f", {unsaid:,} that name no process of the tree"
        holders = {key: [*dict.fromkeys(at[0] for at in self.stands[key])] for key in own}
        # The entry that holds most of the rows stands at the head, another behind its act.
        held_by = Counter(entry for entries in holders.values() for entry in entries)
        cite = max(held_by, key=held_by.__getitem__, default=self.entry)
        acts: dict[str, tuple[Counter[str], dict[str, None], dict[str, None]]] = {}
        for key, (_own, said, task, values) in own.items():
            machines, held, entries = acts.setdefault(said, (Counter(), {}, {}))
            machines[task] += times[key]
            held.update(dict.fromkeys(values))
            entries[cite if cite in holders[key] else holders[key][0]] = None
        parts = []
        for said, (machines, held, entries) in [*acts.items()][:most]:
            where = ", ".join(
                f"{n:,} on machine {_plain(task)}" if task else _times(n)
                for task, n in machines.items()
            )
            shown = "; ".join([*held][:_VALUES])
            more = len(held) - _VALUES
            parts.append(
                f"{said}, {where}"
                + (f": {shown}" if shown else "")
                + (f"; and {more:,} more values" if more > 0 else "")
                + ("" if [*entries] == [cite] else f" {_ids(entries)}")
            )
        if left := [*acts.values()][most:]:
            rows = sum(machines.total() for machines, _held, _entries in left)
            parts.append(f"and {len(left):,} more acts of its processes, {_rows(rows)}")
        did = " | ".join(parts) or "marked as of the sample's tree, with no row read that says more"
        return f"[{cite}] detonation {detonation}, {plain_name(name)}, {counted}: {did}"


def _ids(entries: Iterable[str]) -> str:
    """Entries to cite, every one."""
    return " ".join(f"[{entry}]" for entry in entries)


def _rows(n: int) -> str:
    return f"{n:,} {'row' if n == 1 else 'rows'}"


def _image(process: Any) -> str:
    """What a signature's row calls a process: its image, else its name."""
    held = process if isinstance(process, Mapping) else {}
    image = held.get("image") or held.get("name")
    return _plain(image) if image else "a process"


def _numbers(*processes: Any) -> str:
    """The numbers of these processes, as a pattern of one of them, ``""`` for none."""
    found = {
        str(process[key])
        for process in processes
        if isinstance(process, Mapping)
        for key in ("id", "guest_pid")
        if process.get(key)
    }
    return "|".join(map(re.escape, sorted(found)))


def _ending(path: str) -> str:
    """A file's ending; one of many hex digits is a file's own, so only its form is said."""
    ending = re.search(r"\.([^.\\/]+)$", path)
    if ending is None:
        return "no ending"
    if re.fullmatch(r"[0-9a-fA-F]{8,}", ending[1]):
        return f"an added ending of {len(ending[1])} hex digits"
    return f".{plain_name(ending[1])}"


def _folder(path: str) -> str:
    """The folder of a file, at most :data:`_FOLDER_DEPTH` names deep."""
    folder = path[: len(folder_of(path)) + 1]
    return "".join(re.findall(r"[^\\/]*[\\/]", folder)[:_FOLDER_DEPTH]) or "no folder"


def _files_said(head: str, files: Mapping[str, Iterable[str]]) -> list[str]:
    """One machine's files: each with its sizes, or by folder and ending where there are many."""

    def one(path: str, name: str) -> str:
        sizes = " and ".join(files[path])
        return sample_text(name) + (f" ({sizes} bytes)" if sizes else "")

    if len(files) <= _FILES_EACH:
        return [f"{head}: {'; '.join(one(path, path) for path in files)}"]
    groups: dict[tuple[str, str], list[str]] = {}
    for path in files:
        groups.setdefault((_folder(path), _ending(path)), []).append(path)
    endings: Counter[str] = Counter()
    for (_where, ending), paths in groups.items():
        endings[ending] += len(paths)
    common = [f"{ending} {n:,}" for ending, n in endings.most_common(_ENDINGS)]
    if more := len(endings) - len(common):
        common.append(f"{more:,} more endings")
    lines = [f"{head}; by ending: {', '.join(common)}"]
    for (where, ending), paths in sorted(groups.items(), key=lambda group: -len(group[1])):
        named = "; ".join(one(path, path.removeprefix(where)) for path in paths[:_FOLDER_FILES])
        folder = sample_text(where.rstrip("\\/") or where)
        lines.append(f"  {folder}: {len(paths):,} with {ending}, for example {named}")
    return lines
