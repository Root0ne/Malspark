"""How much of the program's own code the run's listings hold: one reading for every reader.

The function index states which functions the file's own function table places
in the program's own code (``analysis.program_map.ProgramMap.own``). This
module says of each what the run's code listings hold of it, and in which
entries, for the question about code nobody read (``agents.callees_question``),
the run-state block, the report's limitations and the bundle. Every sentence
on it reads one of three states here:

* **Listed**: the kept answers show the function's code to its end. Either a
  listing whose call reads whole functions holds it (a decompiled listing or a
  function's disassembly, by the tool's declared kind or, for a tool that
  declares nothing, by what its name says) and nothing in the call or the
  answer speaks against that (:func:`_speaks_against`); or its pages, or the
  instructions the listings show, run together from its start to its end.
  The function is the one the listing's signature starts, else the one the
  address asked for starts or stands in, else the one asked for by the name the
  table gives it.
* **Listed in part**: some code of it is shown, and not to its end: a cut left a
  part of it, a page ends inside it, a listing of a number of instructions or
  bytes covers less than the bytes the index states or the index states none, a
  function's listing starts inside it or stops before its last instruction, its last
  line says that more follows, or the answer is in a form this reading does not know.
* **Not listed**: neither. A listing of a function that calls it, an error, an
  empty answer, one that says itself that it shows no code (a status, a sentence,
  bytes that are no instruction; :func:`_says_no_code`), an answer
  no model was shown, a listing of a file the run produced, and a member of a
  batch the cut left nothing of say nothing of it. An answer the evidence budget
  blanked was read before it was blanked, and counts by its call.
* **An address stands in a function** when it is within the bytes the index
  states for it; or, where the table names every function, when that function
  is the last one to start before it.

The ones not listed, and the ones listed in part, are each ordered by the
artefacts the index states for them by power of two, then the larger, then the
lower address. Linear in the entries, their text and the index; each address is
one dict lookup or one bisection.
"""

from __future__ import annotations

import json
import re
from bisect import bisect_right
from collections.abc import Iterable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, field
from functools import cached_property, lru_cache
from typing import Any, NamedTuple

from pydantic import ValidationError

from malspark.agents.function_callees import (
    _NOTHING_KEPT,
    _about_the_sample,
    _shown,
    kept_listing,
    listing_is_error,
)
from malspark.agents.function_map import _listed_at
from malspark.agents.output_shortening import bounding_arguments, paging_arguments
from malspark.analysis.program_map import ProgramFunction, ProgramMap, program_map
from malspark.core.undeclared_tools import (
    _STORAGE_CUT_MARKS,
    CODE_LISTING_KINDS,
    DECOMPILE_KINDS,
    FUNCTION_LISTING_KINDS,
    ListedLine,
    code_text,
    entry_address_arguments,
    entry_code_kind,
    listed_lines,
    prose_error,
    rows_as_lines,
    shows_no_instruction,
)
from malspark.pipeline.validation import (
    _SUFFIXED_ADDRESS,
    _batch_members,
    _entry_functions,
    _generic_address,
    generic_function_name,
)
from malspark.schemas import entry_reading as reading
from malspark.schemas.evidence import LedgerEntry

__all__ = [
    "Listed",
    "OwnCode",
    "OwnFunction",
    "cited",
    "functions_listed",
    "library_functions",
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
# How many of the functions listed in part that line names at most.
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
# The most lines an answer adds around a page of as many as the call allowed.
_AROUND_A_PAGE = 3

# An instruction nothing runs on from: where its bytes are not shown, the only kind
# a function whose last bytes it stands before can end in.
_LAST_INSTRUCTION = re.compile(
    r"(?:(?:bnd|notrack|rep[ez]?)[ \t]+)?(?:i?ret\w*|jmp\w*|call\w*|ud\d\w*|udf|hlt|int3?|brk|"
    r"sysret\w*|sysexit|syscall|eret|b|br|bx|bl|blx|blr|j|jr|jal|jalr|tail)(?![\w.])",
    re.IGNORECASE,
)
# Comments, texts and characters of a decompiled listing: a brace in one opens nothing.
_ASIDE = re.compile(
    r"//[^\n]*|/\*.*?(?:\*/|\Z)|\"(?:[^\"\\\n]|\\.)*+\"?|'(?:[^'\\\n]|\\.){1,8}+'", re.DOTALL
)
_ON_ONE_LINE = re.compile(r"\{[^{}\n]*\}")
# What a line of code has and a sentence does not: an end of statement, an assignment, an
# instruction with its operand.
_STATEMENT = re.compile(
    r"[;{}][ \t]*$|[\w)\]][ \t]*[-+*/|&^]?=[ \t]*[^= \t]"
    r"|^[ \t]*(?!(?:no|not|none|bad|tool|error|failed|unknown|invalid|empty|done)\b)"
    r"[a-z]{2,7}[ \t]+[\w\[$%#-][^ \t\n]*(?:[ \t]*,[^\n]*)?$",
    re.MULTILINE | re.IGNORECASE,
)
# What a line of an answer without code is, all of it: a tag, one value, a field with one value.
_STATUS_LINE = re.compile(
    r"(?:</?[\w:-]{1,40}>|\W*+|(?:[\w -]{1,40}[:=][ \t]*)?[\"'#]?[\w.:/\\-]{1,128}[\"']?)$"
)
# A sentence: an error's label or a word of refusal, or words, the first one's capital first.
_SAID = re.compile(
    r"[ \t]*(?:\[?(?:error|err|warn(?:ing)?|info|fail(?:ed|ure)?|note|status|message)\b"
    r"|(?:no|not|none|cannot|could|unable|unknown|invalid|empty|nothing|done)[ \t]+[a-z]{2,}"
    r"|(?-i:[A-Z][a-z]+(?:\(s\))?,?[ \t]+(?:[\w\"'.()/-]+[ \t]+){0,4}[a-z]{2,}))",
    re.IGNORECASE,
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
    r"|(?<!-)--+[ \t]*more[ \t]*--+|(?:\.\.\.|\u2026)[)\]]?[ \t]*$",
    re.IGNORECASE,
)
# How far a listing goes of how much, as such a line writes it: ``lines 1-40 of 120``.
_SO_FAR = re.compile(
    r"(?<![\w.])(\d{1,18})[ \t]+(?:[a-z]{2,16}[ \t]+)?of[ \t]+(\d{1,18})(?![\w.])", re.I
)
# A line of marks alone, which closes no body: a fence, a rule, a tag.
_MARKS_ONLY = re.compile(r"[ \t`~=_*#>-]*+(?:</[\w:-]{1,40}>)?$")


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

    ``whole`` is the functions listed, ``in_part`` the ones listed in part; no
    function is in both. A function in neither is not listed.
    """

    whole: Mapping[int, tuple[str, ...]] = field(default_factory=dict)
    in_part: Mapping[int, tuple[str, ...]] = field(default_factory=dict)


@dataclass(frozen=True)
class OwnFunction:
    """One function of the program's own code, with the entries whose listing holds it.

    ``in_part`` where they hold a part of it only.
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
        """The ones listed in part, the ones the index ties most to first."""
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


def _generic_start(names: Sequence[str]) -> int | None:
    """The start a decompiler's own name for a function carries, the signature's name first."""
    for name in reversed(names):
        match = generic_function_name().fullmatch(name)
        if match is not None:
            return int(match.group(1), 16)
    return None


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
    """The ``(address, names)`` of each function an entry's listing is of."""
    kind = entry_code_kind(entry)
    if not kind or not _shown(entry) or not _about_the_sample(entry):
        return []
    blanked = not getattr(entry, "output", "") and bool(getattr(entry, "truncated", False))
    if not blanked and (
        not str(getattr(entry, "output", "") or "").strip() or listing_is_error(entry)
    ):
        return []
    found = _entry_functions(entry) if kind in DECOMPILE_KINDS else [_listed_at(entry)]
    if len(found) == 1 and found[0][0] is None:
        return [(_address_given(entry), found[0][1])]
    return found


class _Text(NamedTuple):
    """What one listing's text shows: whether it says that it shows no code, whether its form
    is known as code, its lines (all, and the filled ones), the bodies it opens and does not
    close, whether it opens or closes any, its instructions, and whether its last line says
    that more follows."""

    nothing: bool
    known: bool
    lines: int
    filled: int
    depth: int
    braces: bool
    at: tuple[ListedLine, ...]
    chars: int
    more: bool


@lru_cache(maxsize=512)
def _read_text(text: str) -> _Text:
    said = _ASIDE.sub("", text)
    # A pair within one line is an operand's or a list's, no body.
    bodies = _ON_ONE_LINE.sub("", said)
    opened, closed = bodies.count("{"), bodies.count("}")
    lines = text.splitlines()
    filled = [line for line in lines if line.strip()]
    at = tuple(listed_lines(text))
    shown = any(not line.data and _SAID.match(line.text) is None for line in at)
    code = shown or bool(opened or closed or _STATEMENT.search(said))
    error = prose_error(text) is not None
    return _Text(
        error or (not code and _says_no_code(filled)),
        code,
        len(lines),
        len(filled),
        opened - closed,
        bool(opened or closed),
        at,
        len(text),
        _more_follows(filled),
    )


def _says_no_code(lines: Iterable[str]) -> bool:
    """Whether every line is a status, a sentence or an address whose bytes are no instruction.

    One line in any other form may be code this reading does not know.
    """
    return all(
        shows_no_instruction(line)
        or any(_SAID.match(said) for said in (line, *(at.text for at in listed_lines(line))))
        or (
            _STATUS_LINE.match(line.strip()) is not None
            and _LAST_INSTRUCTION.match(line.strip()) is None
        )
        for line in lines
    )


def _more_follows(lines: Sequence[str]) -> bool:
    """Whether the last line, marks aside, says there is more than the listing shows."""
    last = next((line for line in reversed(lines) if _MARKS_ONLY.match(line.strip()) is None), "")
    if listed_lines(last):
        return False
    so_far = _SO_FAR.search(last)
    return _MORE_FOLLOWS.search(last) is not None or (
        so_far is not None and int(so_far.group(1)) < int(so_far.group(2))
    )


def _listing(output: str) -> str:
    """The listing one answer holds: a text as it is, a document's code, else its rows."""
    if output.lstrip()[:1] not in ("{", "["):
        return output
    code = code_text(output)
    try:
        document = json.loads(output)
    except (ValueError, RecursionError):
        return code or output
    # A text of several lines is the listing; a line of one is a row among the others.
    return code if "\n" in code and code != output.strip() else rows_as_lines(document)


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


def _speaks_against(text: _Text, page: _Page) -> bool:
    """Whether a listing of a whole function says itself that it is not all of it.

    It starts after the function's first line, a body it opens is not closed, its last line
    says that more follows, or, where it closes none, it is as long as the call allowed.
    """
    if page.start != 0 or text.depth != 0 or text.more:
        return True
    return not text.braces and page.filled(text)


@dataclass
class _Shown:
    """What the listings show of the functions, piece by piece, and the functions they are of."""

    places: _Places
    # The lines shown, by address, and the entries that show some code of each function.
    lines: dict[int, ListedLine] = field(default_factory=dict)
    of: dict[int, dict[str, None]] = field(default_factory=dict)
    # The pages of each function's listing, by the tool that gave them.
    pages: dict[tuple[int, str], list[tuple[int, _Text, bool]]] = field(default_factory=dict)

    def add(self, entry_id: str, asked: int | None, text: _Text | None) -> None:
        """One entry's piece; ``text`` is ``None`` for one whose answer is not kept."""
        starts: set[int] = set()
        for line in text.at if text is not None else ():
            at = self.places.virtual(line.address)
            self.lines[at] = line
            if not line.data:
                starts.add(self.places.of(at))
        starts &= self.places.known
        if asked is not None:
            starts.add(self.places.of(asked))
        for start in sorted(starts):
            self.of.setdefault(start, {})[entry_id] = None

    def add_page(self, start: int, tool: str, page: _Page, text: _Text) -> None:
        if page.start is not None:
            held = self.pages.setdefault((start, tool), [])
            held.append((page.start, text, text.more or page.filled(text)))

    def stops_short(self, start: int, text: _Text) -> bool:
        """Whether a function's disassembly leaves out its start or its last bytes, by the size
        the index states. Where it shows no address of the function, whether its lines are too
        few for that size."""
        function = self.places.index.functions.get(start)
        size = function.size if function is not None else 0
        if not size:
            return False
        inside = {
            at: line
            for line in text.at
            if start <= (at := self.places.virtual(line.address)) < start + size
        }
        if not inside:
            return text.filled * _INSTRUCTION_BYTES < size
        last = max(inside)
        # Only behind an instruction nothing runs on from may the rest be what pads the function.
        ends = _LAST_INSTRUCTION.match(inside[last].text) is not None
        shown = inside[last].size
        most = shown if 0 < shown < _WHOLE_BYTES else _INSTRUCTION_BYTES
        return start not in inside or last + (_PADDING_BYTES if ends else most) < start + size

    def covered(self) -> set[int]:
        """The functions shown from the start to the end, by their bytes or by their pages."""
        ends: dict[int, int] = {}
        last: int | None = None
        for address in sorted(self.lines, reverse=True):
            joined = last is not None and last - address <= _INSTRUCTION_BYTES
            ends[address] = ends[last] if joined and last is not None else self._end(address)
            last = address
        functions = self.places.index.functions
        return {
            start
            for start in self.of
            if start in ends
            and start in functions
            and 0 < functions[start].size <= ends[start] - start
        } | {start for (start, _tool), pages in self.pages.items() if _to_the_end(pages)}

    def _end(self, address: int) -> int:
        """Where the instruction at ``address`` ends at most, from what its line shows."""
        line = self.lines[address]
        if 0 < line.size < _WHOLE_BYTES:
            return address + line.size
        if line.size or _LAST_INSTRUCTION.match(line.text):
            return address + _INSTRUCTION_BYTES
        return address + 1


def _to_the_end(pages: Sequence[tuple[int, _Text, bool]]) -> bool:
    """Whether the pages of one listing run from its first line, each on from the last, to its
    end: every body closed, or, where it has none, a page shorter than the call allowed; none
    whose last page says that more follows."""
    at = depth = 0
    braces = False
    full = more = True
    for start, text, filled in sorted(pages, key=lambda page: page[0]):
        if start != at:
            continue
        at += text.lines
        depth += text.depth
        braces = braces or text.braces
        full, more = filled, text.more
    return at > 0 and not more and (depth == 0 if braces else not full)


def _texts_of(
    functions: Sequence[tuple[int | None, list[str]]], output: str
) -> list[tuple[str | None, bool]]:
    """Per function of an entry its listing's text, and whether it is known to be there.

    A batch's member by the address or the name its key writes. A function no key is of is
    there only where the keys that write no address are as many.
    """
    members = _batch_members(output)
    if members is None:
        said = _listing(output)
        return [(said, True)] * len(functions)
    by_address = {address: text for address, _key, text in members if address is not None}
    by_name = {key.strip(): text for address, key, text in members if address is None}
    if len(functions) == len(members) == 1:
        return [(members[0][2], True)]
    found = [
        by_address[address]
        if address in by_address
        else next((by_name[name] for name in names if name in by_name), None)
        for address, names in functions
    ]
    there = found.count(None) <= len(by_name) - sum(
        1
        for text, (address, _names) in zip(found, functions, strict=True)
        if text is not None and address not in by_address
    )
    return [(text, text is not None or there) for text in found]


def functions_listed(index: ProgramMap, entries: Iterable[Any]) -> Listed:
    """What the listings of ``entries`` hold of each function, by its start.

    The one place that says of an entry whether it lists a function, lists it in part or
    lists nothing of it. A function the index does not know is held at the address asked for.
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
        functions = _asked_for(entry)
        if not functions:
            continue
        seen.add(entry_id)
        in_range = entry_code_kind(entry) in CODE_LISTING_KINDS - FUNCTION_LISTING_KINDS
        disassembled = entry_code_kind(entry) in FUNCTION_LISTING_KINDS
        output = str(getattr(entry, "output", "") or "")
        page = _page(entry)
        read, texts, cut = _entry_texts(entry, functions, output)
        for (asked, names), (said, there) in zip(functions, texts, strict=True):
            start = _generic_start(names)
            address = asked if start is None else start
            if address is None:
                address = next((at for n in names if (at := places.named.get(n))), None)
            text = _read_text(said) if said is not None and output else None
            if read is not None:
                kept = kept_listing(read, asked, names, bases, alone=len(functions) == 1)
                if kept.state in _NOTHING_KEPT:
                    continue
                part = kept.state != reading.MEMBER_WHOLE
            else:
                part = cut or not there or (not output and bool(page))
            if text is not None and text.nothing:
                continue
            part = part or (text is not None and not text.known)
            if address is None or in_range:
                shown.add(entry_id, address, text)
                continue
            at = places.of(address)
            if text is not None and not part and _speaks_against(text, page):
                shown.add_page(at, str(getattr(entry, "tool", "") or ""), page, text)
                part = True
            if part or (disassembled and text is not None and shown.stops_short(at, text)):
                shown.add(entry_id, address, text if disassembled else None)
            else:
                whole.setdefault(at, {})[entry_id] = None
                if disassembled:
                    # It may run on through a function behind this one.
                    shown.add(entry_id, address, text)
    for start in shown.covered():
        whole.setdefault(start, {})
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
    index = program_map(pack_entries(rows) if pack is None else pack)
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
    return own_code(index, listings)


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
    are listed in part and not at all.

    ``""`` where none is stated and where every one is listed. At most
    :data:`LINE_CHARS` characters; the addresses that do not fit are counted.
    """
    unread, in_part = code.unread(), code.read_in_part()
    if not unread and not in_part:
        return ""
    line = (
        f"program's own functions: {len(code.functions)} stated by [{code.index.entry}], "
        f"{len(code.read())} listed by an agent"
    )
    if in_part:
        named = ", ".join(hex(function.address) for function in in_part[:_PARTS_NAMED])
        more = len(in_part) - _PARTS_NAMED
        line += f"; listed in part: {named}" + (f" and {more} more" if more > 0 else "")
    if unread:
        line += "; not listed: "
        line += _named(unread, LINE_CHARS - len(line))
    return line
