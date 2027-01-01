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
  wrote, over every detonation.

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
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import cached_property
from typing import TYPE_CHECKING, Any, NamedTuple

from malspark.agents.listing_notes import LISTS_SIZES, MAX_NOTE_CHARS, ListingNotes
from malspark.agents.own_code import ListedText, code_shown, of_the_sample, weight
from malspark.agents.tool_fence import excerpt_view, fenced_text
from malspark.analysis.detonation_reads import later_detonation_name
from malspark.analysis.detonation_record import OWN
from malspark.analysis.handed_calls import (
    MADE_SAID,
    MARK,
    by_callee,
    call_said,
    callee_said,
    texts_handed,
)
from malspark.analysis.program_map import INDEX_KIND, ProgramMap, index_rows, program_map
from malspark.core.undeclared_tools import entry_lists_any_code, function_address
from malspark.pipeline.index_lines import bounded_text
from malspark.pipeline.triage_pack import pack_entries
from malspark.reporting import tool_kinds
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
_CALLERS = 12

# The parts of a material's room its answers, command lines, signature rows and files may take.
ANSWERS_SHARE = 4
COMMANDS_SHARE = 4
MARKS_SHARE = 9
FILES_SHARE = 18

# How many values of one act of a signature, and how many files of a folder, are written out;
# from how many files on a machine's are told by folder.
_VALUES, _VALUE_CHARS = 4, 256
_FILES_EACH, _FOLDER_FILES, _FOLDER_DEPTH, _ENDINGS = 30, 2, 5, 12


class FunctionListing(NamedTuple):
    """The code one run holds of a function: its pieces, each with the entry to cite.

    One piece where an entry holds it whole; else every different one there is.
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
    """The material of one subject. ``left`` are the functions there was no room for, and
    ``unknown`` what was chosen and the run does not hold."""

    text: str = ""
    shown: tuple[int, ...] = ()
    left: tuple[int, ...] = ()
    entries: tuple[str, ...] = ()
    unknown: tuple[str, ...] = ()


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


def _share(room: int | None, part: int) -> int | None:
    return None if room is None else room // part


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
        self._units: dict[int, str] = {}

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

        A whole listing before a part, decompiled code before instructions, and of two alike the
        first. Where no entry holds it whole, every piece no longer one holds.
        """
        start = self.start_of(where)
        found = self._shown.texts.get(start, []) if start is not None else []
        whole = [piece for piece in found if piece.whole]
        if whole:
            return FunctionListing((min(whole, key=lambda piece: piece.disassembled),), True)
        pieces: list[ListedText] = []
        for piece in sorted(found, key=lambda piece: -len(piece.text)):
            if not any(piece.text.strip() in held.text for held in pieces):
                pieces.append(piece)
        kept = {id(piece) for piece in pieces}
        ordered = tuple(piece for piece in found if id(piece) in kept)
        return FunctionListing(ordered, False) if ordered else None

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
        """A called function: its address, its name and the first of its own texts."""
        function = self.index.function_at(at)
        texts = [
            quoted(text.text[:_CALLED_TEXT_CHARS])
            for text in (function.texts if function is not None else ())
            if len(text.text) >= _CALLED_TEXT_LEAST
        ][:_CALLED_TEXTS]
        said = ["own code"] if function is not None and function.own else []
        said += [f"its texts: {', '.join(texts)}"] if texts else []
        return self._named(at) + (f" ({'; '.join(said)})" if said else "")

    def _facts(self, at: int, beside: str = "", chars: int | None = None) -> list[str]:
        """What the function index states of a function, a fact a line, the most telling first.

        ``beside`` is the note on its listing: what stands there is not said again. ``chars``
        bounds a text, and then no text says where it stands.
        """
        index, row = self.index, self._rows.get(at, {})
        function = index.functions.get(at)

        def quoted(text: str) -> str:
            return sample_text(text) if chars is None else bounded_text(text, chars)

        size = f", {function.size:,} bytes" if function is not None and function.size else ""
        own = ", the program's own code" if self._own(at) else ""
        lines = [f"Function {self._named(at)}{size}{own}"]
        lists = index.lists_of.get(at, ())
        for of_one in by_callee(lists):
            first = of_one[0]
            name = first.name or (
                "" if first.through or first.callee is None else index.name_at(first.callee)
            )
            said = [call_said(one, lambda t: quoted(t).replace("`", "\\x60")) for one in of_one]
            if said := [one for one in said if one not in beside]:
                lines.append(
                    f"Hands texts {callee_said(first, name, plain_name)}: {'; '.join(said)}"
                )
        handed = set(texts_handed(lists))
        texts = function.texts if function is not None else ()
        if chars is not None:
            apart = [quoted(text.text) for text in texts if text.text not in handed]
            lines += [f"Texts: {', '.join(apart)}"] if apart else []
        else:
            for text in texts:
                where, whole = hex(text.address), quoted(text.text)
                if f"{where} {whole}" in beside or (text.text in handed and f'{where} "' in beside):
                    continue
                through = f", reached through {hex(text.header)}" if text.header else ""
                lines.append(f"Text at {where}{through}: {whole}")
        if decoded := [quoted(str(one.get("text") or "")) for one in cells(row, "decoded_strings")]:
            lines.append(f"Decoded texts: {', '.join(decoded)}")
        for table in function.tables if function is not None else ():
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

    def _note(self, at: int, piece: ListedText) -> str:
        """What stands beside this listing for an analyst, asked for again.

        The entry is read as a call for this one function, so nothing is said of the others its
        answer lists.
        """
        entry = self._by_id.get(piece.entry)
        if entry is None or not self.index:
            return ""
        alone = entry.model_copy(
            update={"args": {"address": hex(at)}, "output": piece.text, "structured": None}
        )
        # A new conversation for each: a function may be left out, and its note with it.
        notes = ListingNotes(lambda: self.index, lambda: ())
        return notes.note(alone, piece.text, MAX_NOTE_CHARS, lists=LISTS_SIZES[0])

    def _unit(self, at: int) -> str:
        """A function whole: the lines read from the file, then its listing."""
        if at in self._units:
            return self._units[at]
        listing, stated = self.code_of(at), at in self.index.functions or at in self.index.names
        cite = []
        if listing is not None:
            cited = ", ".join(f"[{entry}]" for entry in dict.fromkeys(listing.entries))
            cite.append(f"cite its listing as {cited}")
            if not listing.whole:
                cite.append("no answer of this run is known to show it to its end")
        else:
            cite.append("its code was not read in this run")
        if stated:
            cite.append(f"cite the lines read from the file as [{self.index.entry}]")
        parts = [f"FUNCTION {self._named(at)} ({'; '.join(cite)})"]
        notes = [self._note(at, piece) for piece in listing.pieces] if listing is not None else []
        beside = "\n".join(filter(None, notes)).replace(f" {MADE_SAID}.", "")
        if stated:
            parts += ["Read from the file itself (exact):", *self._facts(at, beside)]
        if beside:
            parts.append(beside)
        for piece in listing.pieces if listing is not None else ():
            what = "The instructions" if piece.disassembled else "The decompiler's listing"
            parts += [f"{what} [{piece.entry}]:", _view(piece.text.strip("\n"))]
        self._units[at] = "\n".join(parts)
        return self._units[at]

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
                kept.append("(its code was not read in this run)")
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
        # A list that holds nothing new of a run whose tree is told is told with it.
        told = {view.detonation for view in views if view.own}
        for view in views:
            view.told = bool(view.own) or (not view.nodes and view.detonation in told)
        return views

    @cached_property
    def _own_ids(self) -> set[tuple[str, str, str]]:
        """The processes of the sample's tree, by detonation, task and the report's number."""
        return {
            (view.detonation, node.task, str(node.pid))
            for view in self._processes
            for node in view.own
        }

    def _commands(self, room: int | None) -> list[str]:
        """Each command line of the sample's own process tree once, with how often it ran.

        Where they do not fit, lines that differ in names, numbers or paths stand as one.
        """
        from malspark.providers.command_kinds import command_kinds

        times: Counter[tuple[str, str]] = Counter()
        entry: dict[tuple[str, str], str] = {}
        for view in self._processes:
            for node in view.own:
                if line := re.sub(r"\s+", " ", node.command_line).strip():
                    times[view.detonation, line] += 1
                    entry.setdefault((view.detonation, line), view.entry)

        def said(key: tuple[str, str], n: int, more: int = 0) -> str:
            alike = f" (and {more:,} different lines like it)" if more else ""
            return f"[{entry[key]}] detonation {key[0]}, {_times(n)}: {sample_text(key[1])}{alike}"

        whole = [said(key, n) for key, n in times.items()]
        if room is None or sum(len(line) + 1 for line in whole) <= room:
            return whole
        folded = []
        for detonation in dict.fromkeys(name for name, _line in times):
            lines = [line for name, line in times if name == detonation]
            for kind in command_kinds(enumerate(lines)):
                alike = [(detonation, lines[row]) for row in kind.rows]
                folded.append(said(alike[0], sum(times[key] for key in alike), len(alike) - 1))
        return _fitting(folded, room, "kinds of command line")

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
        from malspark.reporting.indicator_records import _listed_by_name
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
                for name, one in _listed_by_name(data, path):
                    task = str(one.get(INDICATOR_TASK) or "")
                    own = self._is_own(detonation, task, one.get(PROCESS))
                    of(name).add(one, task, own, stands_for(one))
        lines = [line for (where, name), one in found.items() if (line := one.said(where, name))]
        return _fitting(lines, room, "signatures")

    def _files(self, room: int | None) -> list[str]:
        """The files processes of the sample's tree wrote, by folder and ending where many."""
        from malspark.reporting.ledger_projection import _payloads, _pids_of
        from malspark.schemas.sandbox_report import dumped_from_memory

        wrote: dict[tuple[str, str], dict[str, dict[str, None]]] = {}
        entry_of: dict[tuple[str, str], str] = {}
        rows_read: dict[str, set[str]] = {}
        total: dict[str, int] = {}
        for entry, data in _payloads(self._ledger, "sandbox_dropped_files", detonations=True):
            detonation = later_detonation_name(entry) or OWN
            if type(data.get("total")) is int:
                total[detonation] = max(total.get(detonation, 0), data["total"])
            for row in cells(data, "dropped"):
                read = rows_read.setdefault(detonation, set())
                read.add(json.dumps(row, sort_keys=True, default=str))
                task, path = str(row.get("task") or ""), str(row.get("path") or "")
                own = row.get(SAMPLE_TREE_KEY)
                if not isinstance(own, bool):
                    pids = _pids_of(row.get("pids"))
                    own = any((detonation, task, pid) in self._own_ids for pid in pids)
                path = path or str(row.get("name") or "")
                if not own or not path or dumped_from_memory(row, data):
                    continue
                key = (detonation, task)
                entry_of.setdefault(key, str(entry.id))
                size = row.get("size")
                sizes = wrote.setdefault(key, {}).setdefault(path, {})
                if type(size) is int:
                    sizes[f"{size:,}"] = None
        lines: list[str] = []
        for (detonation, task), files in wrote.items():
            machine = f", machine {plain_name(task)}" if task else ""
            head = f"[{entry_of[detonation, task]}] detonation {detonation}{machine}: "
            head += f"{len(files):,} {'file' if len(files) == 1 else 'files'}"
            missing = total.get(detonation, 0) - len(rows_read[detonation])
            if missing > 0:
                head += f" in the rows read ({missing:,} rows of the sandbox's list were not read)"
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

    def material(
        self,
        functions: Iterable[int | str] = (),
        entries: Iterable[str] = (),
        room: int | None = None,
    ) -> Material:
        """The material of one subject, for what was chosen, in ``room`` characters.

        Empty where nothing chosen is held: the run's rows alone are no subject.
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
        cited: dict[str, None] = {}
        for entry_id in entries:
            held = holders.get(entry_id, entry_id)
            if held in self.answers:
                cited[held] = None
            elif held not in self._by_id:
                unknown.append(entry_id)
        if not chosen and not cited:
            return Material(unknown=tuple(unknown))
        parts = [
            (
                "ANSWERS OF TOOLS",
                self._chosen_answers([*cited], _share(room, ANSWERS_SHARE)),
                "\n\n",
            ),
            (
                "COMMAND LINES THE SANDBOX RECORDED IN THE SAMPLE'S OWN PROCESS TREE (each once)",
                self._commands(_share(room, COMMANDS_SHARE)),
                "\n",
            ),
            (
                "WHAT THE SANDBOX'S SIGNATURES SAY PROCESSES OF THE SAMPLE'S OWN TREE DID",
                self._marks(_share(room, MARKS_SHARE)),
                "\n",
            ),
            (
                "FILES PROCESSES OF THE SAMPLE'S OWN TREE WROTE",
                self._files(_share(room, FILES_SHARE)),
                "\n",
            ),
        ]
        beside = [f"{head}\n{between.join(lines)}" for head, lines, between in parts if lines]
        units = {at: self._unit(at) for at in chosen}
        shown = tuple(chosen)
        if room is not None:
            # Room for the sentence on the marks and the names of all that may be left out.
            named = sum(len(self._named(at)) + 2 for at in chosen) + 120
            free = room - sum(len(part) + 2 for part in beside) - len(MADE_SAID) - named
            if sum(len(text) + 2 for text in units.values()) > free:
                shown = tuple(_taken(chosen, units, free))
        left = tuple(at for at in chosen if at not in shown)
        code = [units[at] for at in shown]
        if any(MARK in text for text in code):
            code.insert(0, f"{MADE_SAID}.")
        if left:
            names = ", ".join(map(self._named, left))
            code.append(f"Chosen too, and not shown here for room: {names}")
        text = "\n\n".join([*(["THE CODE", *code] if code else []), *beside])
        return Material(text, shown, left, tuple(cited), tuple(unknown))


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


@dataclass
class _ProcessView:
    """One process list: what it holds first, which of it is of the sample's tree, and whether
    all of it is told with the command lines."""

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
    # A row's own text: whose it is, its words, its machine, its values and how often it stands.
    rows: dict[str, tuple[bool | None, str, str, list[str], int]] = field(default_factory=dict)

    def add(self, one: Mapping[str, Any], task: str, own: bool | None, times: int) -> None:
        key = json.dumps(
            [task, *(one.get(part) for part in (PROCESS, TARGET, EVENT, DESCRIPTION, VALUES))],
            sort_keys=True,
            default=str,
        )
        if key in self.rows:
            return
        acting, other = one.get(PROCESS), one.get(TARGET)
        ids = {
            str(process[key])
            for process in (acting, other)
            if isinstance(process, Mapping)
            for key in ("id", "guest_pid")
            if process.get(key)
        }
        words = " ".join(str(one.get(part) or "") for part in (EVENT, DESCRIPTION))
        if ids:
            # The number of a process is another on each machine; its image says which it is.
            numbers = "|".join(map(re.escape, sorted(ids)))
            words = re.sub(rf"(?:\bPID )?\b(?:{numbers})\b ?", "", words)
        said = _image(acting) + (f" on {_image(other)}" if isinstance(other, Mapping) else "")
        said += f": {plain_name(words)}" if (words := " ".join(words.split())) else ""
        held = one.get(VALUES)
        values = [
            bounded_text(value if isinstance(value, str) else json.dumps(value), _VALUE_CHARS)
            for value in (held.values() if isinstance(held, Mapping) else ())
            if value not in (None, "")
        ]
        self.rows[key] = (own, said, task, values, times)

    def said(self, detonation: str, name: str) -> str:
        """The signature's line, ``""`` where nothing read says a process of the tree did it."""
        own = [row for row in self.rows.values() if row[0]]
        if not own and not self.in_tree:
            return ""
        read = sum(row[4] for row in self.rows.values())
        total = max(self.stated, read)
        counted = f"{total:,} {'row' if total == 1 else 'rows'} in all"
        if total > read:
            counted += f", {read:,} of them read here (whose the others are is not said)"
        if elsewhere := sum(row[4] for row in self.rows.values() if row[0] is False):
            counted += f", {elsewhere:,} of another process"
        if unsaid := sum(row[4] for row in self.rows.values() if row[0] is None):
            counted += f", {unsaid:,} that name no process of the tree"
        acts: dict[str, tuple[Counter[str], dict[str, None]]] = {}
        for _own, said, task, values, times in own:
            machines, held = acts.setdefault(said, (Counter(), {}))
            machines[task] += times
            held.update(dict.fromkeys(values))
        parts = []
        for said, (machines, held) in acts.items():
            where = ", ".join(
                f"{n:,} on machine {plain_name(task)}" if task else _times(n)
                for task, n in machines.items()
            )
            shown = "; ".join([*held][:_VALUES])
            more = len(held) - _VALUES
            parts.append(
                f"{said}, {where}"
                + (f": {shown}" if shown else "")
                + (f"; and {more:,} more values" if more > 0 else "")
            )
        did = " | ".join(parts) or "marked as of the sample's tree, with no row read that says more"
        return f"[{self.entry}] detonation {detonation}, {plain_name(name)}, {counted}: {did}"


def _image(process: Any) -> str:
    """What a signature's row calls a process: its image, else its name."""
    held = process if isinstance(process, Mapping) else {}
    return plain_name(held.get("image") or held.get("name") or "a process")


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
    return "".join(re.findall(r"[^\\/]*[\\/]", path)[:_FOLDER_DEPTH]) or "no folder"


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
