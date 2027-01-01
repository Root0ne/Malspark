"""How much of the program's own code the run's listings hold: one reading for every reader.

The function index states which functions the file's own function table places
in the program's own code (``analysis.program_map.ProgramMap.own``). This
module says of each what the run's code listings hold of it, and in which
entries, for the question about code nobody read (``agents.callees_question``),
the run-state block, the report's limitations and the bundle. Every sentence
on it reads one of three states here:

* **Listed whole**: the kept answers prove that they show its code to the end. A
  disassembly by its addresses: they run without a gap (what aligns code aside) from the
  function's start to its last byte by the size the index states or, where it states none,
  to an instruction nothing runs on from; where the call's own bound or a mark of a cut may
  have ended it, what its last line shows has to reach that byte. A decompiled text by its
  form: from its first line on it closes every body it opens; or, without braces, each line
  is led by an address of the function, the first by its start, with two lines of code under
  the signature and fewer lines than the call allowed. It carries no mark of a cut, and its
  document states no error and no part. Pages that run on from each other are read as the one
  text they make.
* **Not listed**: nothing asked for it, or more than an answer's wording proves that it
  shows nothing of it: the call failed, the answer is empty or no model was shown it, a
  document or a row holds an error or an empty field for the code, the text has an error's
  form (``prose_error``) or only data and bytes, the call names another file by an argument
  its tool declares for one (:func:`of_the_sample`).
* **Not listed whole**: everything else a listing call asked for: a part, a form this
  reading does not know, an error in plain words. It says no more than that, and names the
  entries to look at. The code calls it ``in_part``.
* An answer the evidence budget blanked was read before, and counts by its call. The
  function is the one a first page's signature starts, else the one the address asked for
  starts or stands in, else the one of the name asked for.
* **What an answer shows of one place** (:class:`CodeShown`) is read from its text alone, of a
  tool nobody declared as of any other: a function's body, or instruction lines around the place.
* **An address stands in a function** when it is within the bytes the index
  states for it; or, where the table names every function, when that function
  is the last one to start before it.

The ones not listed, and the ones not listed whole, are each ordered by the
artefacts the index states for them by power of two, then the larger, then the
lower address. Linear in the entries, their text and the index; each address is
one dict lookup or one bisection.
"""

from __future__ import annotations

import json
import re
from bisect import bisect_right
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import suppress
from copy import copy
from dataclasses import dataclass, field
from functools import cached_property, lru_cache
from typing import Any, NamedTuple

from pydantic import ValidationError

from malspark.agents.function_callees import (
    _NOTHING_KEPT,
    _SIGNATURE,
    _about_the_sample,
    _shown,
    kept_listing,
    printed_signature,
)
from malspark.agents.function_map import _listed_at
from malspark.agents.output_shortening import bounding_arguments, our_key_in, paging_arguments
from malspark.analysis.program_map import ProgramFunction, ProgramMap, program_map
from malspark.core.declared_reading import kind_of
from malspark.core.undeclared_tools import (
    _STORAGE_CUT_MARKS,
    CODE_LISTING_KINDS,
    DECOMPILE_KINDS,
    FUNCTION_LISTING_KINDS,
    ListedLine,
    code_text,
    entry_address_arguments,
    entry_code_kind,
    holds_code,
    listed_lines,
    prose_error,
    rows_as_lines,
    shows_no_instruction,
)
from malspark.pipeline.validation import (
    _SUFFIXED_ADDRESS,
    _argument_functions,
    _batch_members,
    _entry_functions,
    _generic_address,
)
from malspark.schemas import entry_reading as reading
from malspark.schemas.evidence import LedgerEntry

__all__ = [
    "CodeShown",
    "Listed",
    "ListedText",
    "OwnCode",
    "OwnFunction",
    "cited",
    "code_shown",
    "functions_listed",
    "library_functions",
    "of_the_sample",
    "own_code",
    "own_code_line",
    "own_code_of_ledger",
    "weight",
]

# The most artefacts one function is counted for: a count the sample's code
# inflates past it ranks no higher.
_COUNT_BOUND = 1 << 20

# The most characters the run-state line takes; the addresses that do not fit
# are counted.
LINE_CHARS = 320
# How many of the functions not listed whole that line names at most.
_PARTS_NAMED = 3

# The most bytes one instruction takes: two addresses shown further apart than
# this have code between them that is not shown.
_INSTRUCTION_BYTES = 15
# The bytes a line shows are all of its instruction's below this many: a listing
# may wrap or cut a longer run.
_WHOLE_BYTES = 6
# The most bytes a stated size may hold past a function's last instruction: what
# pads it to where the next one starts.
_PADDING_BYTES = 32
# The bytes compilers align the code behind a jump to.
_ALIGNED_TO = 16
# The most lines an answer adds around a page of as many as the call allowed.
_AROUND_A_PAGE = 3

# An instruction a function's code can end in: where its bytes are not shown, the only kind
# that may stand before what pads the function.
_LAST_INSTRUCTION = re.compile(
    r"(?:(?:bnd|notrack|rep[ez]?)[ \t]+)?(?:i?ret[a-z]?|reta[ab]|jmp\w*|call\w*|ud\d\w*|udf|hlt|"
    r"int3?|brk|sysret\w*|sysexit|syscall|eret|b|br|bx|bl|blx|blr|j|jr|jal|jalr|tail)(?![\w.])",
    re.IGNORECASE,
)
# Of those, the ones that may come back: without a stated size they prove no end.
_COMES_BACK = re.compile(r"(?:call\w*|bl|blx|blr|jal|jalr|syscall|int)(?![\w.])", re.IGNORECASE)
# Comments, texts and characters of a decompiled listing: a brace in one opens nothing.
_ASIDE = re.compile(
    r"//[^\n]*|/\*.*?(?:\*/|\Z)|\"(?:[^\"\\\n]|\\.)*+\"?|'(?:[^'\\\n]|\\.){1,8}+'", re.DOTALL
)
# The address a line of a lifted text is led by, and what a line of code in it holds: an
# assignment, a call or a word that steers.
_LED_BY = re.compile(r"^[ \t]*(?:0x)?([0-9A-Fa-f]{6,16}):?(?=[ \t])")
_CODE_LINE = re.compile(r"=|\w[ \t]*\(|\b(?:return|if|else|while|for|do|goto|break|continue)\b")
# What stands before a body that is a block of a function, or a value, not the function.
_BLOCK = re.compile(
    r"^[ \t]*+(?:else|if|while|for|switch|do|try|catch|case)\b|;|[:=,(\[][ \t\r\n]*+\Z",
    re.MULTILINE,
)
# A statement that ends its line, but for the braces it closes.
_STATEMENT = re.compile(r";[ \t}]*$", re.MULTILINE)
# A line that is a mark of a cut and nothing else: ``...``, ``[... truncated ...]``, ``// ...``.
_MARK_ALONE = re.compile(
    r"^[ \t]*+(?://+|#+|;+|/\*+)?[ \t]*+(?:(?:[\[(<]|--+)?[ \t]*+(?:\.{3,}|\u2026)(?=[ \t\]>]|$)"
    r"|(?:[\[(<]|--+)[ \t]*+(?:\w{1,16}[ \t])?(?:truncated|omitted|snip(?:ped)?|cut|more)\b)[^;={}\n]*$",
    re.MULTILINE | re.IGNORECASE,
)
# A line that says more follows: a next page or offset, a number of further lines, a cut.
_MORE_FOLLOWS = re.compile(
    r"(?<![\w])next[ _-]?(?:page|offset|cursor|chunk|part|line|address|start)\b"
    r"(?![\"' \t]*[:=]?[ \t]*(?:none|null|nil|n/a|-|$))"
    r"|(?<![\w.,])(?!0+\b)\d[\d,]*[ \t]+(?:more|further|additional|remaining|other|omitted)\b"
    r"|(?<!no )(?<!0 )(?<!\w)(?:more|further|remaining|additional)[ \t]+(?:lines?|instructions?|"
    r"bytes|rows?|pages?|code|output|results?|characters|items|entries)\b"
    r"|(?<!\w)(?:continue[sd]?|truncated|omitted|cut (?:off|short|here))\b(?![\"']?[ \t]*[:=][ \t]*(?:false|no|0))"
    r"|(?<!\w)(?:use|with|at|from|pass|set|try)[ \t]+[^\n]{0,40}?(?:offset|page|cursor|start\w*)[ \t]*[:=]?[ \t]*\d"
    r"|(?:\.\.\.|\u2026)[)\]]?[ \t]*$",
    re.IGNORECASE,
)
# How far a listing goes of how much, as such a line writes it: ``lines 1-40 of 120``.
_SO_FAR = re.compile(
    r"(?<![\w.])(\d{1,18})[ \t]+(?:[a-z]{2,16}[ \t]+)?of[ \t]+(\d{1,18})(?![\w.])", re.I
)
# How many lines at each end of a listing are read for words that say more follows.
_ENDS_READ = 3


def weight(function: ProgramFunction) -> int:
    """The artefacts the index states for a function, bounded.

    Its count holds the texts of the tables the function refers to already, so
    a table adds nothing to it here.
    """
    return min(function.artefacts, _COUNT_BOUND)


def library_functions(index: ProgramMap) -> frozenset[int]:
    """The functions the file's own table names and does not place in the program's own code.

    None where the index states no function as the program's own: a name alone
    says nothing of whose code it is.
    """
    own = index.own()
    return frozenset(index.names).difference(own) if own else frozenset()


def _order(function: ProgramFunction) -> tuple[int, int, int]:
    return (-weight(function).bit_length(), -function.size, function.address)


def cited(entries: Sequence[str]) -> str:
    """The entries that list a function, the first by its id and the others counted."""
    more = len(entries) - 1
    return f"[{entries[0]}]" + (f" and {more} more" if more > 0 else "")


@dataclass(frozen=True)
class Listed:
    """What the listings of some entries hold, by function start, with the entries.

    ``whole`` is the functions listed whole, ``in_part`` the ones not listed whole; no
    function is in both. A function in neither is not listed.
    """

    whole: Mapping[int, tuple[str, ...]] = field(default_factory=dict)
    in_part: Mapping[int, tuple[str, ...]] = field(default_factory=dict)


class ListedText(NamedTuple):
    """The listing one entry holds of one function, and whether it proves to be whole."""

    entry: str
    text: str
    whole: bool
    disassembled: bool
    # Where its part of the function begins: an address, or the place of a page.
    begins: int = 0
    # Every function the text shows, where it shows several.
    shows: tuple[int, ...] = ()
    # The name its signature prints, where the index does not give this function that name.
    named: str = ""


@dataclass
class CodeShown:
    """Which entries show the code of a place, by the text each holds (:func:`code_shown`).

    What was asked for proves nothing: a message, an error or a listing that ends before
    the place shows nothing of it.
    """

    places: _Places
    # Each instruction line shown, by its address: per entry the address its code ends before.
    lines: dict[int, dict[str, int]] = field(default_factory=dict)
    # The entries that hold the whole body of a function, and those that hold its beginning.
    bodies: dict[int, dict[str, None]] = field(default_factory=dict)
    begun: dict[int, dict[str, None]] = field(default_factory=dict)
    # What each entry lists of a function, in the order read: the one place that gives the text.
    texts: dict[int, list[ListedText]] = field(default_factory=dict)
    # The entries whose listings show a function whole only together, as pages or ranges do.
    together: dict[int, dict[str, None]] = field(default_factory=dict)
    # The functions an answer may show more of than its text proves.
    untold: set[int] = field(default_factory=set)
    # The functions a call of a tool nobody declared names, whatever its answer shows.
    asked: set[int] = field(default_factory=set)
    # Whether an answer shows a function nobody can place.
    unplaced: bool = False
    # The entries that hold code which stands under no function of ``texts``.
    unfiled: set[str] = field(default_factory=set)

    def at(self, address: int) -> tuple[str, ...]:
        """The entries that show the code at a virtual address."""
        start = self.places.of(address)
        found = dict.fromkeys(self.bodies.get(start, ()))
        if start == address:
            found |= dict.fromkeys(self.begun.get(start, ()))
        for before in range(_INSTRUCTION_BYTES + 1):
            shown = self.lines.get(address - before)
            if shown:
                found |= dict.fromkeys(e for e, end in shown.items() if not before or address < end)
        return tuple(found)

    def _file(self, start: int, piece: ListedText) -> None:
        """What one entry lists of the function at ``start``."""
        self.texts.setdefault(start, []).append(piece)

    def add_instructions(
        self, entry_id: str, said: str, text: _Text, asked: Iterable[int], less: bool | None
    ) -> tuple[int, ...]:
        """One text of instructions, under every function it shows; gives those.

        ``less`` is whether its document says that it is a part, ``None`` where no text alone is
        read for a whole function.
        """
        found = self.places.shown_in(text.at, asked)
        shows = tuple(found) if len(found) > 1 else ()
        for start, lines in found.items():
            whole = less is False and _Shown(self.places).whole(
                start, text._replace(at=tuple(lines)) if shows else text, False, True
            )
            begins = min(self.places.virtual(line.address) for line in lines)
            self._file(start, ListedText(entry_id, said, whole, True, begins, shows))
        return tuple(found)

    def add_function(self, entry_id: str, said: str, text: _Text, asked: int, proved: bool) -> None:
        """One disassembly of the function at ``asked``, ``proved`` to be whole or not, under it
        and every other it runs on through."""
        at = self.places.of(asked)
        found = self.places.shown_in(text.at, [asked])
        # A text in no form read here is of the function that was asked for.
        found = found or {at: []}
        shows = tuple(found) if len(found) > 1 else ()
        for start, lines in found.items():
            begins = min((self.places.virtual(line.address) for line in lines), default=0)
            proof = proved and start == at
            self._file(start, ListedText(entry_id, said, proof, True, begins, shows))

    def add_bodies(
        self,
        start: int | None,
        entry_id: str,
        said: str,
        whole: bool,
        part: bool,
        begins: int = 0,
        printed: str = "",
    ) -> None:
        """One decompiled text, under the function it is of and every other whose body it holds.

        ``whole`` is of the function at ``start``, ``part`` whether the answer is not all, and
        ``printed`` the name its signature has, which is said where the index gives another or none.
        """
        found = {} if start is None else {start: whole}
        for name, closed in _bodies(_ASIDE.sub(" ", said)):
            at = self._start(name) if name else None
            if at is not None:
                found.setdefault(at, closed and not part)
        shows = tuple(found) if len(found) > 1 else ()
        for at, held in found.items():
            at_page = begins if at == start else 0
            other = printed if at == start and self._is_another(printed, at) else ""
            self._file(at, ListedText(entry_id, said, held, False, at_page, shows, other))

    def _is_another(self, printed: str, start: int) -> bool:
        """Whether a printed name is neither made of an address nor the index's of ``start``."""
        if not printed or _generic_address(printed) is not None:
            return False
        return _folded(printed) != _folded(self.places.index.name_at(start))

    def add_lines(
        self, entry_id: str, lines: Iterable[ListedLine], *, joined: bool = False
    ) -> None:
        """The instruction lines of one text, ``joined`` for those next to another one alone."""
        held = {self.places.virtual(line.address): line for line in lines}
        shown = sorted(held)
        follows = False
        for number, at in enumerate(shown):
            line = held[at]
            after = shown[number + 1] if number + 1 < len(shown) else None
            runs_on = after is not None and after - at <= _INSTRUCTION_BYTES
            if not line.data and (runs_on or follows or not joined):
                end = after if runs_on and after is not None else at + max(line.size, 1)
                self.lines.setdefault(at, {})[entry_id] = end
            follows = runs_on

    def add_text(self, entry: Any) -> None:
        """An answer of a tool nobody declared, as far as its text shows code and says of what."""
        output = _without_the_map(str(getattr(entry, "output", "") or ""))
        members = _members(output)
        unread = code = False
        for key, (said, less) in members.items() if members else (("", _listing(output)),):
            text = _read_text(said)
            if text.nothing:
                continue
            code = True
            if _instructions(text.at):
                lines = text.at
                if not _surely_instructions(lines):
                    # Texts may read so too: nothing but the index says that code stands there.
                    known = self.places.known
                    lines = tuple(one for one in lines if self.places.of(one.address) in known)
                if lines:
                    text = text._replace(at=lines)
                    self.add_lines(entry.id, lines, joined=True)
                    self.add_instructions(entry.id, said, text, self._named_in_call(entry), less)
                continue
            if "{" not in said or not text.starts or not holds_code(said):
                unread = True
                if text.body and holds_code(said):
                    self._add_unnamed(entry, key, said, not (text.cut or less), text.starts)
                elif holds_code(said):
                    self.unfiled.add(entry.id)
                continue
            # A text may hold several functions: the first body is of the name it starts with.
            named = [m["name"] for m in _SIGNATURE.finditer(_ASIDE.sub(" ", said))]
            starts = [at for name in dict.fromkeys(named) if (at := self._start(name)) is not None]
            first = self._start(text.starts)
            whole = text.body and not (text.cut or less)
            if first is None:
                self._add_unnamed(entry, key, said, whole, text.starts)
            self.add_bodies(first, entry.id, said, whole, text.cut or less)
            if first is not None and whole and len(starts) == 1:
                self.bodies.setdefault(first, {})[entry.id] = None
                continue
            if first is not None:
                self.begun.setdefault(first, {})[entry.id] = None
            else:
                starts += self._named_in_call(entry)
                self.unplaced |= not starts
            self.untold.update(starts)
        if unread:
            # No error, and in no form read here: it may show the function it was asked for.
            self.untold.update(self._named_in_call(entry))
        if code:
            self.asked.update(self._named_in_call(entry))

    def _add_unnamed(
        self, entry: Any, key: int | str, said: str, whole: bool, printed: str
    ) -> None:
        """A listing that names no function by an address: of the one its key in the answer
        writes, or of the only one the call names.

        ``printed`` is the name its signature has, if any. Where the index names that function
        otherwise, the code is another's; where it does not name it, the code may be.
        """
        asked = [self.places.of(key)] if isinstance(key, int) else self._named_in_call(entry)
        stated = self.places.index.name_at(asked[0]) if len(set(asked)) == 1 else ""
        if len(set(asked)) != 1 or (printed and stated and _folded(printed) != _folded(stated)):
            self.unfiled.add(entry.id)
            return
        other = printed if self._is_another(printed, asked[0]) else ""
        self._file(asked[0], ListedText(entry.id, said, whole and not other, False, named=other))

    def _named_in_call(self, entry: Any) -> list[int]:
        """The starts of the functions whose addresses the arguments of a call write."""
        from malspark.reporting.claim_coverage import addresses_in

        asked = json.dumps(getattr(entry, "args", None) or {}, default=str)
        return [self.places.of(at) for at in addresses_in(asked)]

    def _start(self, name: str) -> int | None:
        """The start of the function a printed name is of, ``None`` where the name tells none."""
        address = _generic_address(name)
        found = self.places.named.get(name) if address is None else address
        return None if found is None else self.places.of(found)


def _folded(name: str) -> str:
    """A name as two tools' spellings of it are compared: its letters and digits alone."""
    return re.sub(r"[\W_]+", "", name).lower()


def _bodies(said: str) -> list[tuple[str, bool]]:
    """The functions whose bodies a decompiled text opens, in order, by the name each signature
    prints (``""`` for none), and whether the body is closed. ``said`` is without its comments."""
    found: list[tuple[str, bool]] = []
    depth = behind = 0
    for brace in re.finditer(r"[{}]", said):
        if brace.group() == "{":
            if not depth:
                signature = printed_signature(said[behind : brace.start()].rpartition(";")[2])
                found.append((signature["name"] if signature is not None else "", False))
            depth += 1
        elif depth:
            depth -= 1
            if not depth:
                found[-1] = (found[-1][0], True)
                behind = brace.end()
    return found


# What an operand holds and prose does not: a number, a bracket, a sign that opens no field of a
# format text (``%s``), a register's name.
_REGISTER = r"[re]?(?:[abcd]x|[sd]i|[sb]p)|[abcd][lh]|r\d{1,2}[dwb]?|[xw]\d{1,2}|sp|lr|pc"
_CAPITALS = r"[RE]?(?:[ABCD]X|[SD]I|[SB]P)|[ABCD][LH]|R\d{1,2}[DWB]?|[XW]\d{1,2}|SP|LR|PC"
_OPERAND = re.compile(
    r"\b0[xX][0-9A-Fa-f]|[\[\]#$]|%(?![-+ .\d]|(?:ll?|hh?|z)?[A-Za-z]\b|$)|"
    rf"\b(?:{_REGISTER})\b"
)
_MNEMONIC = re.compile(r"\.?[A-Za-z][\w.]{1,11}(?:\s|$)")
# Registers in capitals, which are words too (``PC``): only behind a mnemonic in capitals.
_CAPITAL_OPERAND = re.compile(rf"\.?[A-Z][A-Z0-9.]*\s.*?\b(?:{_CAPITALS})\b")
# Two operands with a comma between them, behind a mnemonic.
_TWO_OPERANDS = re.compile(r"\.?[A-Za-z][\w.]*[ \t]+[^\s,]+(?:[ \t]+[^\s,]+){0,3},[ \t]*\S")


def _has_operand(text: str) -> bool:
    return _OPERAND.search(text) is not None or _CAPITAL_OPERAND.match(text) is not None


def _instructions(lines: Sequence[ListedLine]) -> bool:
    """Whether lines led by addresses are instructions, of a tool that does not say so: each
    but a few begins with one short word, and half of them have an operand."""
    held = [line for line in lines if not line.data]
    words = sum(1 for line in held if _MNEMONIC.match(line.text))
    operands = sum(1 for line in held if _has_operand(line.text))
    return len(held) > 1 and 10 * words >= 9 * len(held) and 2 * operands >= len(held)


def _surely_instructions(lines: Sequence[ListedLine]) -> bool:
    """Whether more than one sign says that lines read as instructions are some, and no texts:
    they run on from each other, show their bytes, have two operands, or one leaves."""
    held = [line for line in lines if not line.data]
    at = sorted(line.address for line in held)
    near = sum(1 for a, b in zip(at, at[1:], strict=False) if b - a <= _INSTRUCTION_BYTES)
    pairs = sum(1 for one in held if _TWO_OPERANDS.match(one.text) and _has_operand(one.text))
    signs = (
        10 * near >= 9 * (len(at) - 1),
        2 * sum(1 for line in held if line.size) >= len(held),
        2 * pairs >= len(held),
        any(map(_leaves, held)),
    )
    return sum(signs) > 1


@dataclass(frozen=True)
class OwnFunction:
    """One function of the program's own code, with the entries that listed it or were asked to.

    ``in_part`` where they do not show it whole.
    """

    function: ProgramFunction
    listed_in: tuple[str, ...] = ()
    in_part: bool = False


@dataclass(frozen=True)
class OwnCode:
    """The program's own functions, by address, and what the run's listings hold of them.

    ``index`` is the map they were read from. Empty where no index states any.
    """

    index: ProgramMap
    functions: tuple[OwnFunction, ...] = ()
    # What the listings hold of every function, the program's own or not.
    listed: Listed = field(default_factory=Listed)

    @cached_property
    def _places(self) -> _Places:
        return _Places(self.index)

    def start_of(self, address: int) -> int:
        """The start of the function ``address`` is of, or its virtual address where none is."""
        return self._places.of(address)

    def __bool__(self) -> bool:
        return bool(self.functions)

    def read(self) -> tuple[OwnFunction, ...]:
        """The ones listed, by address."""
        return tuple(f for f in self.functions if f.listed_in and not f.in_part)

    def read_in_part(self) -> tuple[ProgramFunction, ...]:
        """The ones not listed whole, the ones the index ties most to first."""
        return tuple(sorted((f.function for f in self.functions if f.in_part), key=_order))

    def unread(self) -> tuple[ProgramFunction, ...]:
        """The ones not listed, the ones the index ties most to first."""
        left = [f.function for f in self.functions if not f.listed_in]
        return tuple(sorted(left, key=_order))


class _Places:
    """The function of the index an address is of."""

    def __init__(self, index: ProgramMap) -> None:
        self.index = index
        self.starts = sorted({*index.functions, *index.names})
        self.known = set(self.starts)
        # Only a table that names the other functions too bounds one by the next.
        self.whole_table = bool(library_functions(index))
        self.named: dict[str, int | None] = {}
        for address, name in index.names.items():
            # A name two functions carry names neither.
            self.named[name] = None if name in self.named else address

    def virtual(self, address: int) -> int:
        """The virtual address of an address or an offset from the image base."""
        if address not in self.known and 0 <= address < self.index.image_base:
            return address + self.index.image_base
        return address

    def of(self, address: int) -> int:
        """The start of the function ``address`` is of, or its virtual address where none is."""
        at = self.virtual(address)
        if at in self.known:
            return at
        after = bisect_right(self.starts, at)
        if not after:
            return at
        start = self.starts[after - 1]
        held = self.index.functions.get(start)
        inside = held is not None and at < start + held.size
        return start if inside or (self.whole_table and after < len(self.starts)) else at

    def shown_in(
        self, lines: Iterable[ListedLine], asked: Iterable[int] = ()
    ) -> dict[int, list[ListedLine]]:
        """The functions whose instructions ``lines`` are, each with its own of them.

        A line far from every other is one only where it reads as an instruction: a heading may
        be led by a number (``4549: entry0 ();``). Where the index knows none of the functions,
        all is of the address ``asked`` for if a line stands there, else of the first one.
        """
        held = {self.virtual(line.address): line for line in lines if not line.data}
        if not held:
            return {}
        order = sorted(held)
        near = [b - a <= _INSTRUCTION_BYTES for a, b in zip(order, order[1:], strict=False)]
        read = [
            at
            for at, before, after in zip(order, [False, *near], [*near, False], strict=True)
            if before or after or _leaves(held[at]) or _has_operand(held[at].text)
        ]
        found: dict[int, list[ListedLine]] = {}
        for at in read:
            if (start := self.of(at)) in self.known:
                found.setdefault(start, []).append(held[at])
        there = next((at for one in asked if (at := self.virtual(one)) in held), None)
        if there is None and not found:
            there = (read or order)[0]
        if there is not None and self.of(there) not in found:
            rest = [at for at in read if self.of(at) not in found]
            found[self.of(there)] = [held[at] for at in sorted({there, *rest})]
        return found


def _address_given(entry: Any) -> int | None:
    """The address a call gave as a decompiler's name for a function or in an assembler's
    spelling (``402000h``), which a plain reading of the argument takes for no address."""
    args = getattr(entry, "args", None) or {}
    for argument in entry_address_arguments(entry):
        value = str(args.get(argument) or "").strip()
        suffixed = _SUFFIXED_ADDRESS.fullmatch(value)
        address = int(suffixed.group(1), 16) if suffixed else _generic_address(value)
        if address is not None:
            return address
    return None


def _asked_for(entry: Any) -> list[tuple[int | None, list[str]]]:
    """The ``(address, names)`` of each function an entry's call or its batch's keys give."""
    kind = entry_code_kind(entry)
    if not kind or not _shown(entry) or not _about_the_sample(entry):
        return []
    output = str(getattr(entry, "output", "") or "")
    if not output.strip() and not (not output and getattr(entry, "truncated", False)):
        return []
    if kind not in DECOMPILE_KINDS:
        found = [_listed_at(entry)]
    elif _members(output) is not None:
        found = _entry_functions(entry)
    else:
        # From the call alone: a name in the answer may be of a function it calls.
        found = _argument_functions(entry, getattr(entry, "args", None) or {}, "")
    if len(found) == 1 and found[0][0] is None:
        return [(_address_given(entry), found[0][1])]
    return found


def _leaves(line: ListedLine) -> bool:
    """Whether a line is an instruction nothing runs on from, whatever it calls."""
    return (
        not line.data
        and _LAST_INSTRUCTION.match(line.text) is not None
        and _COMES_BACK.match(line.text) is None
    )


def _joined_on(line: ListedLine, at: int, after: int) -> bool:
    """Whether no code stands between a line at ``at`` and the next one shown, at ``after``.

    Behind an instruction nothing runs on from, what aligns the next one may be left out.
    """
    if after - at <= _INSTRUCTION_BYTES:
        return True
    aligned = after % _ALIGNED_TO == 0 and after - at < _INSTRUCTION_BYTES + _ALIGNED_TO
    return aligned and _leaves(line)


def _least_size(last: ListedLine, shown: Sequence[int]) -> int:
    """The bytes the last line of a listing takes at least: the ones it writes, else as many as
    the closest two of the addresses ``shown`` stand apart."""
    apart = (b - a for a, b in zip(shown, shown[1:], strict=False))
    return last.size or min(apart, default=1)


class _Text(NamedTuple):
    """What one listing's text shows: its lines (all, and the filled ones), characters and
    instructions."""

    lines: int
    filled: int
    chars: int
    at: tuple[ListedLine, ...]
    # Whether it shows nothing, by its form, and whether it carries a mark of a cut.
    nothing: bool
    cut: bool
    # The name its signature starts; whether it holds a function from its first line to its
    # end, and whether in braces.
    starts: str
    body: bool
    braces: bool
    # The addresses the lines of a body without braces are led by.
    led: tuple[int, ...] = ()


@lru_cache(maxsize=1024)
def _read_text(text: str) -> _Text:
    filled = [line for line in text.splitlines() if line.strip()]
    # Of the same length, so that a place in one is a place in the other.
    said = _ASIDE.sub(lambda aside: re.sub(r"[^\n]", " ", aside.group()), text)
    head, opened, _rest = said.partition("{")
    signature = printed_signature(head) if opened else None
    starts = signature["name"] if signature is not None else ""
    around = [*filled[:_ENDS_READ], *filled[_ENDS_READ:][-_ENDS_READ:]]
    led: tuple[int, ...] = ()
    body = braces = _closes_its_body(said, text)
    if braces:
        # What a comment or a text of the program says between its braces is no mark.
        before = text[: len(head) if signature is None else signature.start()].splitlines()
        behind = text[said.rindex("}") + 1 :].splitlines()
        around = [*filter(str.strip, before)][:_ENDS_READ]
        around += [*filter(str.strip, behind)][-_ENDS_READ:]
    elif (
        len(filled) > 2
        and said.count("{") == said.count("}")
        and all(leads := [_LED_BY.match(line) for line in filled])
    ):
        bare = [line for line in map(_without_lead, said.splitlines()) if line.strip()]
        signature = printed_signature(bare[0]) if bare else None
        under = [line for line in bare[1:] if _indent(line) > _indent(bare[0])]
        if signature is not None and sum(1 for line in under if _CODE_LINE.search(line)) > 1:
            body, starts = True, ""
            led = tuple(int(lead.group(1), 16) for lead in leads if lead)
            depth = _indent(bare[0])
            around = [line for line in around[1:] if _indent(_without_lead(line)) <= depth]
    return _Text(
        lines=len(text.splitlines()),
        filled=len(filled),
        chars=len(text),
        at=tuple(listed_lines(text)),
        nothing=prose_error(text) is not None or all(map(shows_no_instruction, filled)),
        cut=_MARK_ALONE.search(text) is not None or any(map(_more_follows, around)),
        starts=starts,
        body=body,
        braces=braces,
        led=led,
    )


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def _without_lead(line: str) -> str:
    return _LED_BY.sub("", line)


def _closes_its_body(said: str, text: str) -> bool:
    """Whether a text opens the body of a function and closes every one it opens, in order.

    ``said`` is ``text`` without its comments and texts, each place in one the same in the other.
    """
    head, opened, rest = said.partition("{")
    if not opened or _BLOCK.search(head) or (head.strip() and ")" not in head):
        return False
    depth = 1
    for brace in re.finditer(r"[{}]", rest):
        depth += 1 if brace.group() == "{" else -1
        if depth < 0:
            return False
    if depth:
        return False
    body = rest[: rest.rfind("}")]
    if _STATEMENT.search(body):
        return True
    # Under a head a language may end no statement with a sign, and a body may hold nothing: one
    # that holds a comment alone is no code shown.
    written = text[len(head) + 1 :][: len(body)]
    return ")" in head and (_CODE_LINE.search(body) is not None or not written.strip())


def _more_follows(line: str) -> bool:
    """Whether a line around the code says there is more than the listing shows."""
    if listed_lines(line):
        return False
    so_far = _SO_FAR.search(line)
    return _MORE_FOLLOWS.search(line) is not None or (
        so_far is not None and int(so_far.group(1)) < int(so_far.group(2))
    )


@lru_cache(maxsize=512)
def _listing(output: str) -> tuple[str, bool]:
    """The listing one answer holds, and whether a document says that it is not all of it.

    A text as it is; a document's code, else its rows; ``""`` for one that shows none.
    """
    if output.lstrip()[:1] not in ("{", "[", '"'):
        return output, False
    try:
        document = json.loads(output)
    except (ValueError, RecursionError):
        return code_text(output) or output, False
    if isinstance(document, str):
        return document, False
    rows, less = rows_as_lines(document)
    code = code_text(output)
    # A text of several lines is the listing; a line of one is a row among the others.
    return (code if "\n" in code and code != output.strip() else rows), less


@lru_cache(maxsize=512)
def _without_the_map(output: str) -> str:
    """A shortened answer without the shortener's own map, so that a batch is read as one."""
    try:
        document = json.loads(output) if output.lstrip()[:1] == "{" else {}
    except (ValueError, RecursionError):
        return output
    ours = our_key_in(document)
    if not ours:
        return output
    return json.dumps({k: v for k, v in document.items() if k not in (ours, "truncated")})


@lru_cache(maxsize=512)
def _members(output: str) -> dict[int | str, tuple[str, bool]] | None:
    """The listing of each member of a batch answer (``pipeline.validation._batch_members``),
    by the address its key writes, else the key; ``None`` where it is no batch."""
    members = _batch_members(output)
    if members is None:
        return None
    try:
        document = json.loads(output)
    except (ValueError, RecursionError):
        document = {}
    found: dict[int | str, tuple[str, bool]] = {}
    for address, key, text in members:
        held = document.get(key, text)
        at = address if address is not None else _generic_address(key)
        said = text if isinstance(held, str) else json.dumps(held)
        found[key.strip() if at is None else at] = _listing(said)
    return found


def _number(value: Any) -> int | None:
    """A call argument as a whole number, ``0`` for one left empty; ``None`` for any other."""
    if value in (None, "", False):
        return 0
    said = str(value).strip()
    return int(said) if said.isdecimal() and len(said) < 19 else None


@dataclass(frozen=True)
class _Page:
    """What a call says of the part it asks for: the most it takes, and where it starts
    (``None`` where the argument is no number)."""

    bounds: tuple[int, ...]
    start: int | None

    def __bool__(self) -> bool:
        return bool(self.bounds) or self.start != 0

    def filled(self, text: _Text) -> bool:
        """Whether the answer is as long as the call allowed, so that more may follow."""
        shown = sum(1 for line in text.at if not line.data)
        return any(
            bound in (shown, text.chars)
            or any(bound <= n <= bound + _AROUND_A_PAGE for n in (text.lines, text.filled))
            for bound in self.bounds
        )


def _page(entry: Any) -> _Page:
    args = getattr(entry, "args", None) or {}
    addresses = set(entry_address_arguments(entry))
    paging = [name for name in paging_arguments(args) if name not in addresses]
    bounding = bounding_arguments(paging)
    starts = [
        value if name.lower() != "page" else (0 if value in (0, 1) else None)
        for name in paging
        if name not in bounding
        for value in (_number(args[name]),)
    ]
    start = next((value for value in starts if value != 0), 0)
    return _Page(tuple(n for name in bounding if (n := _number(args[name]))), start)


@dataclass
class _Shown:
    """What the listings show of the functions, piece by piece, and the functions they are of."""

    places: _Places
    # The lines shown, by address, and the entries that show some code of each function.
    lines: dict[int, ListedLine] = field(default_factory=dict)
    # Of those, the ones every listing of them may have been stopped behind, by its call's bound
    # or a cut, each with the bytes it takes at least.
    stops: dict[int, int] = field(default_factory=dict)
    of: dict[int, dict[str, None]] = field(default_factory=dict)
    # The pages of each function's listing, by the tool that gave them: where each starts, its
    # text, whether it is as long as the call allowed, and whether it is a disassembly.
    pages: dict[tuple[int, str], list[tuple[int, str, bool, bool, str]]] = field(
        default_factory=dict
    )

    def add(self, entry_id: str, asked: int | None, text: _Text | None, full: bool = False) -> None:
        """One entry's piece, ``full`` where it is as long as the call allowed; ``text`` is
        ``None`` for one whose answer is not kept."""
        shown = {self.places.virtual(line.address): line for line in text.at} if text else {}
        last = max(shown, default=0) if text is not None and (full or text.cut) else None
        for at, line in shown.items():
            if at == last and (at in self.stops or at not in self.lines):
                self.stops[at] = _least_size(line, sorted(shown))
            else:
                self.stops.pop(at, None)
            self.lines[at] = line
        starts = {self.places.of(at) for at, line in shown.items() if not line.data}
        starts &= self.places.known
        if asked is not None:
            starts.add(self.places.of(asked))
        for start in sorted(starts):
            self.of.setdefault(start, {})[entry_id] = None

    def whole(self, start: int, text: _Text, full: bool, disassembled: bool) -> bool:
        """Whether a listing from its first line proves that it shows a function to its end:
        a text by its form, a disassembly by the addresses it shows.

        ``full`` is whether it is as long as the call allowed.
        """
        function = self.places.index.functions.get(start)
        size = function.size if function is not None else 0
        if not disassembled:
            led = [self.places.virtual(at) for at in text.led]
            # Without braces the addresses say that the text is of this function.
            within = led[:1] == [start] == [min(led)] and (not size or max(led) < start + size)
            return text.body and not text.cut and (text.braces or (within and not full))
        lines = {self.places.virtual(line.address): line for line in text.at}
        inside = sorted(at for at in lines if not size or start <= at < start + size)
        # Without a size the first line is the start: the address asked for may stand behind it.
        if not inside or not inside[0] <= start <= inside[-1] or (size and inside[0] != start):
            return False
        if not all(_joined_on(lines[a], a, b) for a, b in zip(inside, inside[1:], strict=False)):
            return False
        last = lines[inside[-1]]
        # One line alone may be words behind an address: it proves an end only as a jump or a
        # return, or with its bytes.
        if not size or (len(inside) == 1 and not last.size):
            return _leaves(last) and not (full or text.cut)
        if full or text.cut:
            return inside[-1] + _least_size(last, inside) >= start + size
        # Only behind an instruction code can end in may the rest be what pads the function.
        ends = not last.data and _LAST_INSTRUCTION.match(last.text) is not None
        shown = last.size if 0 < last.size < _WHOLE_BYTES else _INSTRUCTION_BYTES
        return inside[-1] + (_PADDING_BYTES if ends else shown) >= start + size

    def covered(self) -> set[int]:
        """The functions shown from the start to the end, by their bytes or by their pages."""
        ends: dict[int, int] = {}
        last: int | None = None
        for address in sorted(self.lines, reverse=True):
            joined = last is not None and _joined_on(self.lines[address], address, last)
            ends[address] = ends[last] if joined and last is not None else self._end(address)
            last = address
        functions = self.places.index.functions
        return {
            start
            for start in self.of
            if start in ends
            and start in functions
            and 0 < functions[start].size <= ends[start] - start
        } | {start for start, _entries in self.paged()}

    def paged(self) -> Iterator[tuple[int, list[str]]]:
        """Each function whose pages make a whole listing, with the entries they are of."""
        for (start, _tool), pages in self.pages.items():
            if entries := self._joined(start, pages):
                yield start, entries

    def _joined(self, start: int, pages: Sequence[tuple[int, str, bool, bool, str]]) -> list[str]:
        """The entries whose pages of one listing, each on from the last, make a whole one."""
        lines: list[str] = []
        entries: list[str] = []
        last = (True, False)
        for page in sorted(pages, key=lambda page: page[0]):
            if page[0] == len(lines):
                lines += page[1].splitlines()
                entries.append(page[4])
                last = page[2:4]
        whole = len(entries) > 1 and self.whole(start, _read_text("\n".join(lines)), *last)
        return entries if whole else []

    def _end(self, address: int) -> int:
        """Where the instruction at ``address`` ends at most, from what its line shows."""
        line = self.lines[address]
        if address in self.stops:
            return address + self.stops[address]
        if 0 < line.size < _WHOLE_BYTES:
            return address + line.size
        if line.size or _leaves(line):
            return address + _INSTRUCTION_BYTES
        return address + 1


def _texts_of(
    functions: Sequence[tuple[int | None, list[str]]], output: str
) -> list[tuple[str | None, bool]]:
    """Per function of an entry its listing's text, and whether it is known to be of it and all
    the answer has.

    A batch's member by the address or the name its key writes. A function no key is of is
    there only where the keys that write no address are as many, each of them whole.
    """
    members = _members(output)
    if members is None or len(functions) == len(members) == 1:
        said, less = _listing(output) if members is None else next(iter(members.values()))
        return [(said, not less)] * len(functions)
    keys = [
        next((key for key in (address, *names) if key in members), None)
        for address, names in functions
    ]
    rest = [members[key] for key in members if isinstance(key, str) and key not in keys]
    there = 0 < keys.count(None) <= len(rest) and all(
        _read_text(said).braces and not less for said, less in rest
    )
    return [
        (None, there) if key is None else (members[key][0], not members[key][1]) for key in keys
    ]


def code_shown(index: ProgramMap, entries: Iterable[Any]) -> tuple[Listed, CodeShown]:
    """What the listings among ``entries`` hold of each function (:func:`functions_listed`), and
    what the text of every one of ``entries`` shows of the code, whichever tool gave it.

    Of a tool that declares another kind of answer than a listing nothing is read.
    """
    held = list(entries)
    shows = CodeShown(_Places(index))
    listed = functions_listed(index, held, shows)
    for entry in held:
        if not entry_code_kind(entry) and not kind_of(entry) and _shown(entry):
            shows.add_text(entry)
    shows.untold.update(listed.whole, listed.in_part)
    return listed, shows


def functions_listed(
    index: ProgramMap, entries: Iterable[Any], shows: CodeShown | None = None
) -> Listed:
    """What the listings of ``entries`` hold of each function, by its start.

    The one place that says of an entry whether it lists a function whole, not whole or not
    at all. A function the index does not know is held at the address asked for. ``shows``
    takes what the text of each entry shows.
    """
    places = _Places(index)
    bases = (index.image_base,) if index.image_base else ()
    whole: dict[int, dict[str, None]] = {}
    shown = _Shown(places)
    seen: set[str] = set()
    for entry in entries:
        entry_id = str(getattr(entry, "id", "") or "")
        if entry_id in seen:
            continue
        stored, output = entry, _without_the_map(str(getattr(entry, "output", "") or ""))
        if output != getattr(entry, "output", ""):
            entry = copy(stored)
            entry.output = output
        functions = _asked_for(entry)
        if not functions:
            continue
        seen.add(entry_id)
        kind = entry_code_kind(entry)
        disassembled = kind in FUNCTION_LISTING_KINDS
        in_range = kind in CODE_LISTING_KINDS - FUNCTION_LISTING_KINDS
        page = _page(entry)
        read, texts, cut = _entry_texts(stored, functions, output)
        for (asked, names), (said, there) in zip(functions, texts, strict=True):
            text = _read_text(said) if said is not None and output else None
            if text is not None and text.nothing:
                continue
            # The start a first page's signature prints, else the function asked for.
            printed = text.starts if text is not None and page.start == 0 else ""
            start = _generic_address(printed) if printed else None
            if len(functions) > 1 and asked is not None and _members(output) is None:
                # One text for several functions is of the one its signature names.
                there = there and start is not None and places.of(asked) == places.of(start)
                start = None
            address = asked if start is None else start
            if address is None:
                named = (places.named.get(name) for name in (*names, printed))
                address = next((at for at in named if at), None)
            if read is not None:
                kept = kept_listing(read, asked, names, bases, alone=len(functions) == 1)
                if kept.state in _NOTHING_KEPT:
                    continue
                part = kept.state != reading.MEMBER_WHOLE or not there
            else:
                part = cut or not there or (not output and bool(page))
            # Asked for by a name nobody knows, a text is of the functions its lines stand in.
            lines = text if in_range or disassembled or address is None else None
            if shows is not None and lines is not None:
                shows.add_lines(entry_id, lines.at)
            full = text is not None and page.filled(text)
            if address is None or in_range:
                shown.add(entry_id, address, lines, full)
                if shows is not None and text is not None and said:
                    # A range may run through several functions.
                    filed = (in_range or _instructions(text.at)) and shows.add_instructions(
                        entry_id, said, text, [] if address is None else [address], None
                    )
                    if not filed and holds_code(said):
                        shows.unfiled.add(entry_id)
                continue
            at = places.of(address)
            if text is None or said is None:
                proved = not part
            else:
                proved = not part and page.start == 0 and shown.whole(at, text, full, disassembled)
                if not part and not proved and page.start is not None:
                    tool = str(getattr(entry, "tool", "") or "")
                    held = shown.pages.setdefault((at, tool), [])
                    held.append((page.start, said, full, disassembled, entry_id))
            if shows is not None and text is not None and said is not None:
                # A name the index has elsewhere is of that function, whatever was asked for.
                of = at if disassembled else places.named.get(printed) or at
                if disassembled:
                    shows.add_function(entry_id, said, text, address, proved)
                else:
                    shows.add_bodies(
                        places.of(of), entry_id, said, proved, part, page.start or 0, printed
                    )
            if shows is not None and text is not None and said is not None and not disassembled:
                if proved:
                    shows.bodies.setdefault(places.of(of), {})[entry_id] = None
                elif printed and holds_code(said):
                    shows.begun.setdefault(places.of(of), {})[entry_id] = None
            if proved:
                whole.setdefault(at, {})[entry_id] = None
            if disassembled or not proved:
                # A disassembly may run on through a function behind this one.
                shown.add(entry_id, address, lines, full)
    covered = shown.covered()
    for start in covered:
        whole.setdefault(start, {})
    if shows is not None:
        for start in covered:
            listing = {p.entry for p in shows.texts.get(start, ()) if p.disassembled}
            if listing.issuperset(shown.of.get(start, ())):
                shows.together[start] = dict(shown.of.get(start, {}))
        for start, paged in shown.paged():
            shows.bodies.setdefault(start, {}).update(dict.fromkeys(paged))
            shows.together[start] = dict.fromkeys(paged)
    return Listed(
        {at: tuple({**ids, **shown.of.get(at, {})}) for at, ids in whole.items()},
        {at: tuple(ids) for at, ids in shown.of.items() if at not in whole},
    )


def _entry_texts(
    entry: Any, functions: Sequence[tuple[int | None, list[str]]], output: str
) -> tuple[reading.EntryReading | None, list[tuple[str | None, bool]], bool]:
    """An entry's state where the platform cut it, its functions' listings, and whether the
    answer says itself that it is a part."""
    if not output:
        return None, [(None, True)] * len(functions), False
    cut = output.rstrip().endswith(_STORAGE_CUT_MARKS)
    shortened = bool(getattr(entry, "truncated", False) or getattr(entry, "chars_dropped", 0))
    document = output.lstrip()[:1] == "{"
    read = reading.entry_reading(entry) if shortened or document else None
    if read is not None and not shortened:
        # A document of its own paging words: a next page, a place in the listing.
        addressed = {*paging_arguments(getattr(entry, "args", None) or {})} & {
            *entry_address_arguments(entry)
        }
        cut = cut or reading.ONE_PAGE in read.states or (read.paging_unknown and not addressed)
        read = None
    return read, _texts_of(functions, output), cut


def of_the_sample(entries: Iterable[Any], pack: Iterable[Any]) -> list[Any]:
    """The entries whose call read the sample: no file the run produced, and no program or path
    that is not one of the sample's by the arguments the tool declares for them.

    A listing of another program holds nothing of the sample's functions, whatever address it is
    at. The sample's names are the ones ``pack``'s answers record; without one every entry counts.
    """
    from malspark.agents.image_range import _sample_names
    from malspark.reporting.ledger_entities import _about_the_sample as about

    names = _sample_names(pack)
    return [entry for entry in entries if not names or about(entry, lambda: names)]


def own_code(index: ProgramMap, entries: Iterable[Any]) -> OwnCode:
    """The program's own functions ``index`` states and what ``entries`` list of them."""
    own = index.own()
    if not own:
        return OwnCode(index)
    listed = functions_listed(index, entries)
    return OwnCode(
        index,
        tuple(
            OwnFunction(
                index.functions[at],
                listed.whole.get(at) or listed.in_part.get(at, ()),
                at in listed.in_part,
            )
            for at in own
        ),
        listed,
    )


def own_code_of_ledger(rows: Iterable[Any], pack: Sequence[Any] | None = None) -> OwnCode:
    """:func:`own_code` of a run's ledger rows: the pack's index, every agent's listings.

    ``pack`` is the pack's entries when the caller read them out of ``rows`` already.
    """
    from malspark.pipeline.triage_pack import pack_entries

    rows = list(rows)
    pack = pack_entries(rows) if pack is None else pack
    index = program_map(pack)
    if not index.own():
        return OwnCode(index)
    listings: list[LedgerEntry] = []
    for row in rows:
        if not entry_code_kind(row):
            continue
        # A row that is no ledger entry is logged and left out by ``pack_entries``.
        with suppress(ValidationError):
            listings.append(
                row if isinstance(row, LedgerEntry) else LedgerEntry.model_validate(row)
            )
    return own_code(index, of_the_sample(listings, pack))


def _named(functions: Sequence[ProgramFunction], room: int) -> str:
    """The addresses of ``functions`` that fit ``room`` characters, one at least; the rest counted."""
    said: list[str] = []
    for at, function in enumerate(functions):
        cell = hex(function.address)
        left = len(functions) - at - 1
        closing = len(f" and {left} more") if left else 0
        if said and len(", ".join([*said, cell])) + closing > room:
            return f"{', '.join(said)} and {left + 1} more"
        said.append(cell)
    return ", ".join(said)


def own_code_line(code: OwnCode) -> str:
    """The run-state line: how many own functions are stated and listed, and the first that
    are not listed whole and not listed.

    ``""`` where none is stated and where every one is listed. At most
    :data:`LINE_CHARS` characters; the addresses that do not fit are counted.
    """
    unread, in_part = code.unread(), code.read_in_part()
    if not unread and not in_part:
        return ""
    line = (
        f"program's own functions: {len(code.functions)} stated by [{code.index.entry}], "
        f"{len(code.read())} listed by an agent in the answers read as code"
    )
    if in_part:
        named = ", ".join(hex(function.address) for function in in_part[:_PARTS_NAMED])
        more = len(in_part) - _PARTS_NAMED
        line += f"; not listed whole: {named}" + (f" and {more} more" if more > 0 else "")
    if unread:
        line += "; not listed: "
        line += _named(unread, LINE_CHARS - len(line))
    return line
