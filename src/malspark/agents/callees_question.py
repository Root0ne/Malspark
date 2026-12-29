"""The unread functions around the routines an analyst read, asked about once.

An analyst reading code stopped on its own with the routine that reads its
configuration file, the one that writes it and the cipher wrapper of its
channel unread: each was a callee of a routine it had read, and the function
map listed each as named and not read, a fact that asks for nothing. This
module turns that fact into one question before the analyst's answer stands:

* **Read** routines are the functions a code listing of the analyst lists
  (``function_callees.read_routines``). A listing asked for at an address
  inside a function, where the function index states the starts around it,
  reads the function that address falls in.
* **Unread** functions are the callees of read routines no listing of the
  analyst holds, from its own listings and the run's function index, and the
  functions on the path from where the code starts down to the routines it
  read that no listing holds. One whose code a listing of the analyst shows in
  part only, or whose listing shows no code, is among them and said so
  (``agents.own_code.functions_listed``).
* **The main path** is what the run's answers state starts the code: the
  entry point and the exports any declared format header answer states, the
  functions a function index answer states are started as threads (a loop
  such as a beacon runs in one) and its rows marked as entry points. Where
  none is stated, the read routines a claim calls an entry, main,
  dispatcher, beacon, start-up or command routine stand in for it (the
  address the claim writes nearest that word).
* **The rank** puts first the functions on the path from a start down to a
  routine read: the analyst read what lies below each, so its code is the
  gap in a chain the analyst followed. Then what the run already ties to the
  function: the artefacts the pack's function index states as its own (its
  ``direct`` count: imports, calls through resolved slots, names its hashes
  resolve to, strings it refers to, rules that matched in it), plus those of
  the unread functions reached only through it (every chain of calls into
  each, from where code can start or from a routine read, passes through
  it), so a routine whose callee holds the strings is not ranked as empty.
  That sum is compared by its power of two (none, 1, 2-3, 4-7, ...): between
  two functions holding about as many, distance
  decides, not a few artefacts more. Then its distance from the path: the
  calls between it and the nearest start, plus one for each function beyond
  the first that calls it (a routine called from everywhere is a shared
  helper, not a step of the path); one no start reaches comes after. Ties go
  to the one calling more functions itself, then to the lower address. No
  address, tool or sample is special to the platform.

Where the function index states which functions are the program's own code
(``agents.own_code``), the list is another one: every own function no listing
of any analyst of the job holds whole, called by a read routine or not, since a
routine reached through a closure or a pointer is nobody's stated callee.
They are ranked by what the index ties to them by power of two, then by size.
One not listed whole says so and where, and is never counted as not listed.
A function around a read routine that the file's table names as not the
program's is left out and counted. Where no call is known at all, the
functions the index lists that no listing holds are ranked the same way. What
another analyst of the job was already asked about stands last in both.

Where the index states no own functions, a routine called through a register, a
table or a pointer is around nothing: no call names it. Such a **head** calls
functions of the index, is called by none and by no listing, is no stated start,
and no listing of the job holds any of it. The heads are ranked as the callees
are, by their own artefacts and those of the unread functions reached only
through them by power of two, then by how many functions no listing holds that
only they lead to, then by how many they lead to, then by size, then by
address; the ones put to another analyst already stand last. Beside other
functions at most :data:`HEADS_FOR_IDLE` are listed: in free places and in
those of functions on no path with nothing tied to them, else in
:data:`HEADS_KEPT` places. The one that holds most goes first, and each takes the
place of a function that would be shown and holds less than it. They stand
before the first function nothing is tied to. One with no artefact that leads to no unread code alone is
listed only where nothing else is. Where none is listed, the question says how many
there are and names the one that holds most.

The question lists at most :data:`CALLEES_SHOWN` of them, says how many there
are, and gives each its reason in the platform's own words: addresses and
counts, never a name or a string the sample or a tool wrote. The analyst
decides: it may read any of them with its tools, or none; nothing is forced
and no call is refused. When more are unread than it lists, the last
:data:`NEAREST_KEPT` places go to the nearest of the rest by distance alone,
so a routine the index ties nothing to is not buried, and the rest follow as
bare addresses in rank order, at most :data:`OTHERS_NAMED`, then how many
more. Each entry is read once, the path is one breadth-first walk each way,
every lookup is a dict, a set or a bisection; what is reached only through
each function is read off one dominator tree built over the calls once (each
call times the bits of the function count).
"""

from __future__ import annotations

import re
from bisect import bisect_right
from collections import deque
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any

from malspark.agents.function_callees import call_edges, read_routines
from malspark.agents.function_map import (
    _INDEX_KIND,
    _hex,
    _map_kind,
    _parsed,
    address_spellings,
    build_function_map,
    one_spelling,
    same_function,
)
from malspark.agents.own_code import (
    OwnCode,
    cited,
    functions_listed,
    library_functions,
    of_the_sample,
    own_code,
    weight,
)
from malspark.analysis.program_map import ProgramMap, program_map, reached_only_through
from malspark.core.agent_category import CODE_READER, declared_category
from malspark.core.declared_reading import kind_of
from malspark.core.undeclared_tools import (
    declares_a_kind,
    entry_decompiles,
    entry_facts,
    entry_lists_any_code,
)
from malspark.pipeline.events import safe_finding_value
from malspark.pipeline.validation import (
    _BARE_ADDRESS,
    _HEX_ADDRESS,
    _SUFFIXED_ADDRESS,
    Violation,
    generic_function_name,
)
from malspark.tools.index_answer import left_out_of
from malspark.utils.answer_fields import cells

__all__ = [
    "CALLEES_SHOWN",
    "UNREAD_CALLEES_CODE",
    "CalleeToRead",
    "CalleesFound",
    "callees_asked_record",
    "callees_to_read",
    "functions_asked_about",
    "reads_code",
    "states_why",
    "unread_callees_violation",
]

# An analyst reading code stopped on its own with the main-path callees of
# routines it read unread. Those functions, ranked by the main path and by
# the artefacts the run ties to them, or, where the file's own function table
# says which functions are the program's, those of them no analyst read, are
# listed to it, once per job, and it decides whether to read them. Where that
# table says nothing, functions no known call reaches are listed too.
UNREAD_CALLEES_CODE = "isr.callees_not_read"

# How many functions the question lists at most; the question says how many
# there are in all and that the others are left out.
CALLEES_SHOWN = 12

# Of those, how many places go to the nearest of the rest by distance alone.
NEAREST_KEPT = 2

# How many places of a full list go to heads (functions that call others and that no
# known call reaches), and how many at most in free places and in those of functions
# that are on no path and have nothing tied to them.
HEADS_KEPT = 2
HEADS_FOR_IDLE = 4

# How many heads the functions they lead to are walked for: the first by what only
# they lead to and by the calls they make. One walk each, so a bounded number.
_HEADS_WALKED = 16

# What a question's list was read from: the calls around the routines read, the
# program's own functions the index states, or, where no call is known, the
# functions the index lists.
FROM_CALLS = "calls"
FROM_OWN_CODE = "own_code"
FROM_INDEX = "index"

# How many of the functions past those the question names by address alone,
# in rank order; it says how many more there are.
OTHERS_NAMED = 100

# The kind of answer that states a file's format header, whatever the format:
# its entry point and its exports start the code.
_HEADER_KIND = "format_info"

# How the question says where the code starts, by what the starts were read from.
STARTS_STATED = "the entry point, the exports and the thread starts the run's answers state"
STARTS_CLAIMED = (
    "the routines you read that your claims call an entry, main, dispatcher, beacon, "
    "start-up or command routine, since no answer states where the code starts"
)
STARTS_NONE = "no answer states where the code starts and no claim names such a routine"
# Said after the functions listed where the function index's entry keeps a part of the
# index (``tools.index_answer``).
INDEX_IN_PART = (
    " The function index's entry keeps only a part of the index, so a function may have callers "
    "and calls not counted here, and a start may reach one that none is known to reach."
)


# A claim that calls a routine one of these is the analyst's own word that it
# starts or steers the code; read only where no answer states a start.
_CENTRAL_WORDS = re.compile(
    r"\b(?:entry(?:[\s-]?point)?|main|dispatch(?:er|es|ing)?|beacon(?:ing)?|start[\s-]?up|"
    r"command\s+(?:loop|handler|router)|c2\s+loop)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class CalleeToRead:
    """One unread function, with what ranks it.

    ``callers`` are the read routines that call it (none for a function only
    on the path); ``on_path`` whether it lies on the path from a start down to
    a read routine; ``depth`` the calls between it and the nearest start
    (``None``: no start reaches it); ``called_from`` how many functions call
    it; ``calls`` how many it calls. ``artefacts`` is what the function
    index states as its own, ``reached`` the artefacts of the unread
    functions reached only through it. ``size`` is the bytes of its code the
    index states; ``own`` whether it is the program's own code; ``in_part``
    the entries to look at for one not listed whole, none for one not listed. ``head`` is
    whether it calls others and no known call reaches it; ``leads_to`` is then
    how many functions its calls lead to, ``alone`` how many of those no
    listing holds and nothing else leads to, and ``taken_in`` the functions
    whose code takes its address.
    """

    address: int
    callers: tuple[int, ...]
    depth: int | None
    start: int | None
    called_from: int
    calls: int
    on_path: bool = False
    artefacts: int = 0
    reached: int = 0
    size: int = 0
    own: bool = False
    in_part: tuple[str, ...] = ()
    head: bool = False
    leads_to: int = 0
    alone: int = 0
    taken_in: tuple[int, ...] = ()

    def code_rank(self) -> tuple[bool, int, int, int]:
        """The order where the index says whose code it is, or no call is known: the program's
        own, then more artefacts by power of two, then larger, then the lower address."""
        return (not self.own, -self.artefacts.bit_length(), -self.size, self.address)

    def distance(self) -> int | None:
        """Calls from the nearest start, plus one per further caller; ``None``: unreached."""
        if self.depth is None:
            return None
        return self.depth + max(0, self.called_from - 1)

    def rank(self) -> tuple[bool, int, bool, int, int, int]:
        """The order: on the path, then more artefacts by power of two, then nearer; stable ties."""
        distance = self.distance()
        return (
            not self.on_path,
            -self.held(),
            distance is None,
            distance or 0,
            -self.calls,
            self.address,
        )

    def tied(self) -> int:
        """The artefacts the function holds, and those reached only through it."""
        return self.artefacts + self.reached

    def held(self) -> int:
        """:meth:`tied` by power of two."""
        return self.tied().bit_length()

    def nearness(self) -> tuple[bool, int, int, int]:
        """The order by distance alone: nearer first, then calling more, then the lower address."""
        distance = self.distance()
        return (distance is None, distance or 0, -self.calls, self.address)

    def reason(self) -> str:
        """Why it is listed, in the platform's words: addresses and counts."""
        said: list[str] = []
        if self.artefacts and self.reached:
            said.append(f"{self.artefacts} artefact(s), {self.reached} more only through it")
        elif self.artefacts:
            said.append(f"{self.artefacts} artefact(s)")
        elif self.reached:
            said.append(f"{self.reached} artefact(s) only through it")
        if self.size:
            said.append(f"{self.size} bytes")
        if self.in_part:
            said.append(f"not listed whole, see {cited(self.in_part)}")
        if self.head:
            said.append(
                f"no known call to it; calls {self.calls}; leads to {self.leads_to} function(s), "
                f"{self.alone} of them unread and led to by nothing else"
            )
            if self.taken_in:
                more = len(self.taken_in) - 1
                said.append(
                    f"its address is taken in {hex(self.taken_in[0])}"
                    + (f" and {more} more" if more else "")
                )
            return "; ".join(said)
        if not self.callers and not self.on_path:
            # Listed for what it is, not for a call: it is around nothing read.
            return "; ".join(said) or "no artefact"
        if self.callers:
            # One caller by address, and the counts before the start's
            # address: a bound on the row cuts the start first.
            more = len(self.callers) - 1
            said.append(f"called by {hex(self.callers[0])}" + (f" and {more} more" if more else ""))
        if self.on_path:
            said.append("on the path to routines you read")
        said.append(f"{self.called_from} caller(s); calls {self.calls}")
        if self.depth is not None and self.start is not None:
            said.append(f"{self.depth} call(s) from the start {hex(self.start)}")
        else:
            said.append("no start is known to reach it")
        return "; ".join(said)


# Why the question was not put, in the words the run's events and record say
# it. The first is a fact, not a gap: the analyst reads no code, and nothing
# is said. Every other one is what the platform could not tell, and is said.
NOT_RUN_NO_LISTING = (
    "no entry of this analyst lists code: no tool it called declares a decompile, "
    "disassembly or function-listing kind, and no tool that declares nothing is named as one"
)
NOT_RUN_NO_LISTING_UNDECLARED = (
    "no entry of this analyst lists code; {count} undeclared tool(s) it called ({tools}) "
    "answered, and neither a declared kind nor the tool's name says its answer is a code "
    "listing, so no routine it read is known"
)
NOT_RUN_NO_ROUTINE = (
    "its code listings name no function the platform can place: no address it was asked "
    "for, and no signature or batch key it could read"
)
NOT_RUN_NO_CALLS = (
    "neither its listings nor a function index state what the routines it read call, or the "
    "path from a start to them"
)
# Said for an analyst whose category is a code reader's when no entry of it
# lists code: it is meant to read code, so where none is known is a gap.
NOT_RUN_CODE_READER_NO_LISTING = (
    "it is in the code reader category, and no entry of it lists code: no tool it called "
    "declares a decompile, disassembly or function-listing kind, and no tool that declares "
    "nothing is named as one"
)
# Said where the turn after the loop cannot carry the analyst's tools, so the
# question could not be answered with a read.
NOT_RUN_NO_TOOLS = "the turn after its loop carries no tools ({why}), so no function could be read"
# Said where the check raised.
NOT_RUN_FAILED = "the check could not run ({kind})"
# How many undeclared tools the not-run sentence names at most.
_TOOLS_NAMED = 5


@dataclass(frozen=True)
class CalleesFound:
    """The ranked functions, how the question says where the code starts, and why none.

    ``not_run`` is why the platform did not tell which functions are unread
    (one of the ``NOT_RUN_*`` sentences); ``""`` when it did, the list empty
    or not.
    """

    ranked: tuple[CalleeToRead, ...] = ()
    starts: str = STARTS_NONE
    not_run: str = ""
    # What the list was read from (``FROM_*``). Of the program's own functions:
    # how many the index states and how many a listing of the job holds; how
    # many functions around the routines read were left out because the file's
    # own table names them as not the program's; and how many of the list were
    # put to another analyst of the job already and stand last.
    source: str = FROM_CALLS
    own_stated: int = 0
    own_read: int = 0
    library: int = 0
    put_before: int = 0
    # How many heads there are; the ones listed are in ``ranked`` (``head``), and how
    # many of those were put to another analyst of the job already.
    heads: int = 0
    heads_put_before: int = 0
    # The head that holds most.
    most: CalleeToRead | None = None
    # Whether the function index's entry keeps only a part of the index.
    index_in_part: bool = False

    def says_why(self) -> bool:
        """Whether its reason is one the run states (:func:`states_why`)."""
        return states_why(self.not_run)


def states_why(not_run: str) -> bool:
    """Whether a reason the question was not put is said: a gap, not a fact.

    "Reads no code" is a fact about the analyst, and nothing is said for it.
    """
    return bool(not_run) and not_run != NOT_RUN_NO_LISTING


def reads_code(
    definition: Any, ledger: Sequence[Any], declarations: Any = None
) -> tuple[bool, str]:
    """Whether an analyst reads code, and, when it does not, why: the one place that decides.

    From the ledger, whatever the analyst's category: an entry whose tool
    declares a decompile, disassembly or function-listing kind (the
    declaration each entry stored), or, for a tool that declares nothing,
    whose name says it is one. The category declared on the definition
    (``core.agent_category``) only adds: an analyst in ``code_reader`` none
    of whose entries lists code is told why, where any other is left alone as
    before. Neither the analyst's name nor a tool's or a server's name is
    read. ``declarations`` is taken so that a reading keyed on them can stand
    in front of the ledger's; it is not read yet.
    """
    del declarations
    category = declared_category(definition)
    if any(entry_decompiles(e) or entry_lists_any_code(e) for e in ledger):
        return True, ""
    why = _no_listing(ledger)
    if category == CODE_READER and why == NOT_RUN_NO_LISTING:
        return False, NOT_RUN_CODE_READER_NO_LISTING
    return False, why


def _no_listing(entries: Sequence[Any]) -> str:
    """Why no routine is known: the undeclared tools that answered are named, bounded."""
    undeclared = list(
        dict.fromkeys(
            str(getattr(e, "tool", "") or "")
            for e in entries
            if getattr(e, "ok", True) is not False and not declares_a_kind(entry_facts(e))
        )
    )
    undeclared = [t for t in undeclared if t]
    if not undeclared:
        return NOT_RUN_NO_LISTING
    named = ", ".join(safe_finding_value(t)[:60] for t in undeclared[:_TOOLS_NAMED])
    more = len(undeclared) - _TOOLS_NAMED
    if more > 0:
        named += f" and {more} more"
    return NOT_RUN_NO_LISTING_UNDECLARED.format(count=len(undeclared), tools=named)


def _written_at(text: str) -> list[tuple[int, int]]:
    """Every address ``text`` writes, in the forms the map reads, with where it is written."""
    return [
        (match.start(), int(match.group(1), 16))
        for pattern in (_HEX_ADDRESS, generic_function_name(), _SUFFIXED_ADDRESS, _BARE_ADDRESS)
        for match in pattern.finditer(text)
    ]


def _int_of(value: Any) -> int | None:
    """An address a header states: an integer, or hex text."""
    if isinstance(value, int) and not isinstance(value, bool):
        return value if value > 0 else None
    return _hex(value)


def _rows_at(data: Mapping[str, Any], key: str) -> list[Mapping[str, Any]]:
    """The readable rows an answer lists under ``key``; none where it holds no list."""
    return cells(data, key)


def _stated_starts(entries: Iterable[Any], bases: Sequence[int]) -> list[int]:
    """The starts the run's answers state: entry point, exports, thread starts, entry rows."""
    starts: dict[int, None] = {}
    for entry in entries:
        if getattr(entry, "ok", True) is False:
            continue
        data = _parsed(entry)
        if not isinstance(data, Mapping):
            continue
        if _is_header(entry):
            point = _int_of(data.get("entry_point"))
            if point is not None:
                starts[one_spelling(point, bases)] = None
            for row in _rows_at(data, "export_rows"):
                rva = _int_of(row.get("rva"))
                if rva is not None:
                    starts[one_spelling(rva, bases)] = None
        elif _map_kind(entry) == _INDEX_KIND:
            for row in _rows_at(data, "thread_starts"):
                started = _hex(row.get("started"))
                if started is not None:
                    starts[one_spelling(started, bases)] = None
            for row in _rows_at(data, "rows"):
                function = _hex(row.get("function")) or _hex(row.get("offset"))
                if function is not None and (row.get("entry_point") or row.get("names")):
                    starts[one_spelling(function, bases)] = None
    return sorted(starts)


def _depths(
    graph: Mapping[int, Iterable[int]], starts: Sequence[int]
) -> dict[int, tuple[int, int]]:
    """Each function's ``(calls from the nearest start, that start)``, one walk from all starts."""
    out: dict[int, tuple[int, int]] = {start: (0, start) for start in starts}
    queue = deque(starts)
    while queue:
        at = queue.popleft()
        depth, start = out[at]
        for callee in graph.get(at, ()):
            if callee not in out:
                out[callee] = (depth + 1, start)
                queue.append(callee)
    return out


def _reaching(callers_of: Mapping[int, Iterable[int]], targets: Iterable[int]) -> set[int]:
    """Every function from which one of ``targets`` is reached by calls, one walk back."""
    seen = set(targets)
    queue = deque(sorted(seen))
    while queue:
        at = queue.popleft()
        for caller in callers_of.get(at, ()):
            if caller not in seen:
                seen.add(caller)
                queue.append(caller)
    return seen


@dataclass
class _Reading:
    """What the analyst's entries and the pack state of the code, read once."""

    context: list[Any]
    bases: tuple[int, ...]
    graph: dict[int, dict[int, None]]
    callers_of: dict[int, set[int]]
    read: dict[int, list[str]]


def _reading(entries: Sequence[Any], pack: Sequence[Any]) -> _Reading:
    """The call graph, one spelling per function, and the routines read, placed in it."""
    context = _context(pack)
    every = [*context, *entries]
    mapped = build_function_map(every, None, ())
    bases = tuple(mapped.image_bases)
    edges = call_edges(every)
    graph: dict[int, dict[int, None]] = {}
    callers_of: dict[int, set[int]] = {}
    for caller, callees in edges.calls.items():
        at = one_spelling(caller, bases)
        held = graph.setdefault(at, {})
        for callee in callees:
            to = one_spelling(callee, bases)
            if to != at:
                held[to] = None
                callers_of.setdefault(to, set()).add(at)
    known = {*graph, *callers_of}
    # The function starts the index's own rows state: a function no row is
    # (a leaf no call was stated for) is never one an address is placed in.
    starts = sorted(_index_starts(every, bases))
    # A decompiled listing names its own function; an instruction listing is
    # of the address it was asked for, which may stand inside one.
    decompiled = {str(getattr(e, "id", "") or "") for e in entries if entry_decompiles(e)}
    read: dict[int, list[str]] = {}
    for address, listed in read_routines(every, mapped, edges).items():
        key = _held_in(address, known, bases)
        if key is None and starts and not decompiled.issuperset(listed):
            # An address inside a function: the function whose start is the
            # last one the index states before it, where a later start bounds it.
            at = bisect_right(starts, address)
            key = starts[at - 1] if 0 < at < len(starts) else None
        key = address if key is None else key
        held_listed = read.setdefault(key, [])
        held_listed.extend(e for e in listed if e not in held_listed)
    return _Reading(context, bases, graph, callers_of, read)


def _index_starts(entries: Iterable[Any], bases: Sequence[int]) -> set[int]:
    """The function starts the function index answers state as their rows."""
    out: set[int] = set()
    for entry in entries:
        data = _parsed(entry) if _map_kind(entry) == _INDEX_KIND else None
        rows = data.get("rows") if isinstance(data, Mapping) else None
        for row in rows if isinstance(rows, list) else ():
            if isinstance(row, Mapping):
                function = _hex(row.get("function")) or _hex(row.get("offset"))
                if function is not None:
                    out.add(one_spelling(function, bases))
    return out


def _artefact_counts(entries: Iterable[Any], bases: Sequence[int]) -> dict[int, int]:
    """Each function's own artefacts, as the pack's function index states them.

    ``entries`` are the pack's: a sample's code shapes what an analyst's own
    calls answer, the pack's index is the one the platform built. Read from a
    whole index's ``rows`` and from the row an answer by address states as a
    mapping (``function``); a row an answer gives as a line of text is not
    read. A row's ``direct`` count where it states one, bounded by
    :data:`_COUNT_BOUND`; else the cells of its lists other than calls,
    threads and names. The most any row states for a function counts.
    """
    out: dict[int, int] = {}
    for entry in entries:
        if getattr(entry, "ok", True) is False or _map_kind(entry) != _INDEX_KIND:
            continue
        data = _parsed(entry)
        if not isinstance(data, Mapping):
            continue
        rows = data.get("rows")
        for row in [*(rows if isinstance(rows, list) else ()), data.get("function")]:
            if not isinstance(row, Mapping):
                continue
            function = _hex(row.get("function")) or _hex(row.get("offset"))
            if function is None:
                continue
            direct = row.get("direct")
            if isinstance(direct, int) and not isinstance(direct, bool):
                count = direct
            else:
                count = sum(
                    len(value)
                    for key, value in row.items()
                    if isinstance(value, list) and key not in _NOT_ARTEFACTS
                )
            key = one_spelling(function, bases)
            out[key] = max(out.get(key, 0), min(max(0, count), _COUNT_BOUND))
    return out


# The list fields of an index row that state calls, threads and names, not artefacts.
_NOT_ARTEFACTS = frozenset(
    {"callers", "callees", "starts_threads", "started_as_thread_by", "names"}
)

# The most artefacts one function is counted for: a count the sample's code
# inflates past it ranks no higher, and the reason stays short.
_COUNT_BOUND = 1 << 20


def callees_to_read(
    claims: Iterable[Any],
    entries: Sequence[Any],
    pack: Sequence[Any] = (),
    definition: Any = None,
    *,
    job: Sequence[Any] = (),
    put_to_others: Collection[int] = (),
    heads: bool = True,
) -> CalleesFound:
    """The unread functions around the routines the analyst read, ranked.

    ``entries`` are the analyst's own ledger entries, ``pack`` the triage
    pack's: its function index adds the calls the analyst's listings do not
    state, the threads it starts and the artefacts each function holds, its
    format header the entry point and exports. ``claims`` give the starts
    only where no answer states one. ``definition`` is the analyst's, handed
    to :func:`reads_code`. Empty when the analyst reads no code, and when
    every function around what it read is read.

    Where the index states the program's own functions, those no listing of
    ``entries`` or of ``job`` (the other analysts' entries up to now) holds
    whole are the list, whether or not a call to them is known (:func:`_own_to_read`);
    where no call is known, the functions the index lists (:func:`_index_to_read`).
    ``put_to_others`` are the functions another analyst of the job was asked
    about already: they stand last in those two lists and among the heads.
    ``heads`` is whether the functions no known call reaches are looked for
    (:func:`_heads`), where the index states no own functions.
    """
    found = _found_to_read(claims, entries, pack, definition, job, put_to_others, heads)
    in_part = any(_map_kind(e) == _INDEX_KIND and left_out_of(_parsed(e)) for e in _context(pack))
    return replace(found, index_in_part=in_part)


def _found_to_read(
    claims: Iterable[Any],
    entries: Sequence[Any],
    pack: Sequence[Any],
    definition: Any,
    job: Sequence[Any],
    put_to_others: Collection[int],
    heads: bool,
) -> CalleesFound:
    """:func:`callees_to_read`, whether the index is whole aside."""
    own = list(entries)
    code, why = reads_code(definition, own)
    if not code:
        return CalleesFound(not_run=why)
    own, job = of_the_sample(own, pack), of_the_sample(job, pack)
    found = _reading(own, pack)
    read, graph, bases = found.read, found.graph, found.bases
    if not read:
        return CalleesFound(not_run=NOT_RUN_NO_ROUTINE)
    starts = _stated_starts([*found.context, *own], bases)
    said_starts = STARTS_STATED
    if not starts:
        starts = sorted(_claimed_starts(claims, read, bases))
        said_starts = STARTS_CLAIMED if starts else STARTS_NONE
    depths = _depths(graph, starts)
    index = program_map(pack)
    in_part, shows_none = _not_read_whole(index, own, read, bases)
    left = {*in_part, *shows_none}
    seen = [routine for routine in read if routine not in shows_none]
    # The functions on the path from a start down to a routine read: reached
    # from a start, and reaching a routine read.
    path = (
        {
            n
            for n in _reaching(found.callers_of, seen)
            if n in depths and (n not in read or n in left)
        }
        if starts
        else set()
    )
    callers: dict[int, list[int]] = {}
    for routine in seen:
        for callee in graph.get(routine, ()):
            if callee not in read or callee in left:
                callers.setdefault(callee, []).append(routine)
    program = own_code(index, [*own, *job])
    if program:
        return _own_to_read(program, found, callers, path, depths, said_starts, put_to_others)
    listings = [*own, *job]
    found_heads = _heads(index, found, starts, listings, put_to_others) if heads else []
    if not callers and not path:
        if any(graph.get(r) for r in read):
            return _found_by_calls([], found_heads, said_starts, put_to_others)
        rest = _index_to_read(index, listings, put_to_others, found_heads)
        return rest or CalleesFound(starts=said_starts, not_run=NOT_RUN_NO_CALLS)
    unread = {*callers, *path}
    held = _artefact_counts(found.context, bases)
    behind = reached_only_through(graph, found.callers_of, read, held, starts)
    out: list[CalleeToRead] = []
    for address in unread:
        depth, start = depths.get(address, (None, None))
        out.append(
            CalleeToRead(
                address=address,
                callers=tuple(sorted(callers.get(address, ()))),
                depth=depth,
                start=start,
                called_from=len(found.callers_of.get(address, ())),
                calls=len(graph.get(address, ())),
                on_path=address in path,
                artefacts=held.get(address, 0),
                reached=min(behind.get(address, 0), _COUNT_BOUND),
                in_part=in_part.get(address, ()),
            )
        )
    out.sort(key=CalleeToRead.rank)
    return _found_by_calls(out, found_heads, said_starts, put_to_others)


def _found_by_calls(
    ranked: list[CalleeToRead],
    heads: Sequence[CalleeToRead],
    starts: str,
    put_to_others: Collection[int],
) -> CalleesFound:
    """What the calls around the routines read give, with the heads that have a place."""
    listed = _with_heads(ranked, heads, put_to_others)
    return CalleesFound(
        listed,
        starts,
        heads=len(heads),
        heads_put_before=_heads_put(listed, put_to_others),
        most=_holding_most(heads),
    )


def _holding_most(heads: Sequence[CalleeToRead]) -> CalleeToRead | None:
    """The head that holds most, the first in rank among those that hold as much."""
    return max(heads, key=CalleeToRead.tied, default=None)


def _heads_put(listed: Iterable[CalleeToRead], put_to_others: Collection[int]) -> int:
    return sum(1 for c in listed if c.head and c.address in put_to_others)


def _not_read_whole(
    index: ProgramMap,
    entries: Sequence[Any],
    read: Mapping[int, Sequence[str]],
    bases: Sequence[int],
) -> tuple[dict[int, tuple[str, ...]], set[int]]:
    """Of the routines ``read``, the ones ``entries`` do not list whole, with those entries, and
    the ones whose entries show no code at all (``own_code.functions_listed``)."""
    listed = functions_listed(index, entries)
    in_part = {one_spelling(at, bases): ids for at, ids in listed.in_part.items()}
    whole = {one_spelling(at, bases) for at in listed.whole}
    shows = {entry for ids in (*listed.whole.values(), *listed.in_part.values()) for entry in ids}
    return (
        {at: in_part[at] for at in read if at in in_part and at not in whole},
        {at for at, ids in read.items() if at not in in_part and shows.isdisjoint(ids)},
    )


def _heads(
    index: ProgramMap,
    found: _Reading,
    starts: Sequence[int],
    entries: Sequence[Any],
    put_to_others: Collection[int] = (),
) -> list[CalleeToRead]:
    """The functions that call others and that no known call reaches, best first, the ones
    another analyst was asked about last.

    Read from the calls the index states; a call any listing of ``entries``
    makes counts against one, a stated start is none, and neither is one a
    listing holds or was asked for. The functions each leads to are walked for
    the first :data:`_HEADS_WALKED` only; the others are counted.
    """
    calling = {one_spelling(head.address, found.bases) for head in index.heads}
    calling.difference_update(found.callers_of)
    calling.difference_update(starts, found.read)
    if not calling:
        return []
    listed = functions_listed(index, entries)
    known = {one_spelling(at, found.bases) for at in (*listed.whole, *listed.in_part)}
    calling -= known
    for caller, callees in call_edges(entries).calls.items():
        calling.difference_update(
            one_spelling(callee, found.bases) for callee in callees if callee != caller
        )
    if not calling:
        return []
    graph = found.graph
    begun = dict.fromkeys((*found.read, *known))
    unread = {at: 1 for at in (*graph, *found.callers_of) if at not in begun}
    alone = reached_only_through(graph, found.callers_of, begun, unread, starts)
    rows, takers = index.functions, index.address_takers
    own = {one_spelling(at, found.bases): weight(row) for at, row in rows.items()}
    behind = reached_only_through(graph, found.callers_of, begun, own, starts)

    def order(c: CalleeToRead) -> tuple[bool, int, int, int, int, int]:
        """``leads_to`` is known for the ones walked only; the calls stand in before."""
        return (
            c.address in put_to_others,
            -c.held(),
            -c.alone,
            -(c.leads_to or c.calls),
            -c.size,
            c.address,
        )

    ranked = sorted(
        (
            CalleeToRead(
                address=at,
                callers=(),
                depth=None,
                start=None,
                called_from=0,
                calls=len(graph.get(at, ())),
                artefacts=own.get(at, 0),
                reached=min(behind.get(at, 0), _COUNT_BOUND),
                size=rows[at].size if at in rows else 0,
                head=True,
                alone=alone.get(at, 0),
                taken_in=takers.get(at, ()),
            )
            for at in calling
        ),
        key=order,
    )
    walked = [
        replace(c, leads_to=len(_depths(graph, [c.address])) - 1) for c in ranked[:_HEADS_WALKED]
    ]
    return [*sorted(walked, key=order), *ranked[_HEADS_WALKED:]]


def _idle(callee: CalleeToRead) -> bool:
    """Whether a function is on no path and the index ties nothing to it."""
    return not callee.on_path and not callee.artefacts and not callee.reached


def _heads_listed(
    ranked: Sequence[CalleeToRead],
    heads: Sequence[CalleeToRead],
    making_room: Callable[[Sequence[CalleeToRead], int], Sequence[CalleeToRead]],
    put_to_others: Collection[int],
) -> Sequence[CalleeToRead]:
    """The heads a list of ``ranked`` has places for, at most :data:`HEADS_FOR_IDLE`.

    Beside other functions only a head that holds artefacts or leads to unread code
    nothing else leads to: one that only calls a shared helper is no gap of its own. Head
    by head, the one that holds most first and those another analyst was asked about last,
    each takes a free place or that of a function shown which holds less than it.
    ``making_room`` orders ``ranked`` for a number of places, the ones that get them first.
    """
    if not ranked:
        return heads[:CALLEES_SHOWN]
    most = sorted((h for h in heads if h.alone or h.held()), key=lambda h: -h.tied())
    put = [h for h in most if h.address in put_to_others][:HEADS_FOR_IDLE]
    fresh = [h for h in most if h.address not in put_to_others][:HEADS_FOR_IDLE]
    taken: set[int] = set()
    shown = making_room(ranked, CALLEES_SHOWN)[:CALLEES_SHOWN]
    for head in (*fresh, *put):
        places = len(taken) + 1
        if places > HEADS_FOR_IDLE:
            break
        room = CALLEES_SHOWN - places
        # A head that is a function of the list too leaves its own place there.
        others = [c for c in ranked if c.address != head.address]
        left = making_room(others, room)[:room]
        kept = {head.address, *(c.address for c in left)}
        if all(
            _idle(c) or (places <= HEADS_KEPT and c.tied() < head.tied())
            for c in shown
            if c.address not in kept
        ):
            taken.add(head.address)
            ranked, shown = others, left
    return [head for head in heads if head.address in taken]


def _making_room(ranked: Sequence[CalleeToRead], room: int) -> tuple[CalleeToRead, ...]:
    """:func:`_with_nearest` for ``room`` places, the ones given up taken from the functions
    that hold the least, the last in rank first."""
    first = ranked[: CALLEES_SHOWN - NEAREST_KEPT]
    given = len(first) - (room - NEAREST_KEPT)
    if len(ranked) <= room or given <= 0:
        return _with_nearest(ranked, room)
    least = sorted(range(len(first)), key=lambda at: (first[at].tied(), -at))[:given]
    kept = [c for at, c in enumerate(first) if at not in least]
    rest = [first[at] for at in sorted(least)]
    return _with_nearest([*kept, *rest, *ranked[len(first) :]], room)


def _with_heads(
    ranked: list[CalleeToRead], heads: Sequence[CalleeToRead], put_to_others: Collection[int]
) -> tuple[CalleeToRead, ...]:
    """``ranked`` with its nearest kept (:func:`_with_nearest`) and the heads it has places for,
    before the first function on no path that nothing is tied to."""
    listed = _heads_listed(ranked, heads, _making_room, put_to_others)
    room = CALLEES_SHOWN - len(listed)
    rest = _making_room(ranked, room)
    last = len(rest) if len(rest) <= room else room - NEAREST_KEPT
    return _placed(rest, listed, last)


def _placed(
    ranked: Sequence[CalleeToRead], heads: Sequence[CalleeToRead], last: int
) -> tuple[CalleeToRead, ...]:
    """``ranked`` with ``heads`` before its first function nothing is tied to, or at ``last``."""
    at = next((place for place, c in enumerate(ranked[:last]) if _idle(c)), last)
    return (*ranked[:at], *heads, *ranked[at:])


def _own_to_read(
    code: OwnCode,
    found: _Reading,
    callers: Mapping[int, Sequence[int]],
    path: Collection[int],
    depths: Mapping[int, tuple[int, int]],
    starts: str,
    put_to_others: Collection[int],
) -> CalleesFound:
    """The program's own functions no listing of the job holds whole, and the functions around
    the routines read that none holds whole and the file's table names as nobody's.

    A function the table names as another's (the runtime's, a library's) is
    left out and counted; an own one around a routine read keeps that reason.
    """
    stated = code.index.functions
    around = {*callers, *path}
    library = around & library_functions(code.index)
    others = {at for at in around - library if at not in code.listed.whole}
    others -= {f.function.address for f in code.functions}
    out: list[CalleeToRead] = []
    left = {function.address for function in (*code.unread(), *code.read_in_part())}
    for address in {*others, *left}:
        depth, start = depths.get(address, (None, None))
        function = stated.get(address)
        out.append(
            CalleeToRead(
                address=address,
                callers=tuple(sorted(callers.get(address, ()))),
                depth=depth,
                start=start,
                called_from=len(found.callers_of.get(address, ())),
                calls=len(found.graph.get(address, ())),
                on_path=address in path,
                artefacts=weight(function) if function is not None else 0,
                size=function.size if function is not None else 0,
                own=function is not None and function.own,
                in_part=code.listed.in_part.get(address, ()),
            )
        )
    ranked, put_before = _put_last(out, put_to_others)
    return CalleesFound(
        ranked,
        starts,
        source=FROM_OWN_CODE,
        own_stated=len(code.functions),
        own_read=len(code.read()),
        library=len(library),
        put_before=put_before,
    )


def _index_to_read(
    index: ProgramMap,
    entries: Sequence[Any],
    put_to_others: Collection[int],
    heads: Sequence[CalleeToRead] = (),
) -> CalleesFound | None:
    """The functions the index lists with an artefact or a size and no listing of ``entries``
    holds whole, for a program none of whose calls is known; ``None`` where there is none."""
    listed = functions_listed(index, entries)
    out = [
        CalleeToRead(
            address=at,
            callers=(),
            depth=None,
            start=None,
            called_from=0,
            calls=0,
            artefacts=weight(function),
            size=function.size,
            in_part=listed.in_part.get(at, ()),
        )
        for at, function in index.functions.items()
        if at not in listed.whole and (weight(function) or function.size)
    ]
    if not out and not heads:
        return None
    # A head that is a row of the index is listed once, as a head where it is one of those listed.
    first = [c for c in _put_last(out, put_to_others)[0] if c.address not in put_to_others]
    listed_heads = _heads_listed(first or out, heads, lambda ranked, _room: ranked, put_to_others)
    taken = {c.address for c in listed_heads}
    ranked, put_before = _put_last([c for c in out if c.address not in taken], put_to_others)
    last = min(CALLEES_SHOWN - len(listed_heads), len(ranked) - put_before)
    return CalleesFound(
        _placed(ranked, listed_heads, last),
        source=FROM_INDEX,
        put_before=put_before,
        heads=len(heads),
        heads_put_before=_heads_put(listed_heads, put_to_others),
        most=_holding_most(heads),
    )


def _put_last(
    found: list[CalleeToRead], put_to_others: Collection[int]
) -> tuple[tuple[CalleeToRead, ...], int]:
    """``found`` by :meth:`CalleeToRead.code_rank`, the ones another analyst was asked about
    last, and how many those are: two analysts are asked about different code first."""
    ranked = sorted(found, key=lambda c: (c.address in put_to_others, c.code_rank()))
    return tuple(ranked), sum(1 for c in ranked if c.address in put_to_others)


def _with_nearest(
    ranked: Sequence[CalleeToRead], room: int = CALLEES_SHOWN
) -> tuple[CalleeToRead, ...]:
    """``ranked``, the last :data:`NEAREST_KEPT` of its first ``room`` places given to the nearest
    of the rest.

    Nearest by distance alone, the order before artefacts counted: a short
    routine the index ties nothing to (a loop, a check) is not buried under
    every function holding strings.
    """
    head = room - NEAREST_KEPT
    if len(ranked) <= room:
        return tuple(ranked)
    rest = ranked[head:]
    nearest = sorted(rest, key=CalleeToRead.nearness)[:NEAREST_KEPT]
    kept = {c.address for c in nearest}
    return (*ranked[:head], *nearest, *(c for c in rest if c.address not in kept))


def _claimed_starts(
    claims: Iterable[Any], read: Mapping[int, Any], bases: Sequence[int]
) -> set[int]:
    """The read routines a claim calls central: per word, the read address written nearest it."""
    out: set[int] = set()
    for claim in claims:
        sentence = str(getattr(claim, "claim", "") or "")
        words = [m.start() for m in _CENTRAL_WORDS.finditer(sentence)]
        if not words:
            continue
        written = [
            (place, key)
            for place, address in _written_at(sentence)
            if (key := _held_in(address, read, bases)) is not None
        ]
        for word in words:
            if written:
                out.add(min(written, key=lambda w: (abs(w[0] - word), w[0]))[1])
    return out


def _is_header(entry: Any) -> bool:
    return kind_of(entry) == _HEADER_KIND


def _context(pack: Sequence[Any]) -> list[Any]:
    """The pack's entries the question reads: its function index and its format header."""
    return [e for e in pack if _map_kind(e) == _INDEX_KIND or _is_header(e)]


def _held_in(address: int, keys: Iterable[int], bases: Sequence[int]) -> int | None:
    """The key of ``keys`` that is ``address``'s function by the map's rule, or ``None``."""
    for key in address_spellings(address, bases):
        if key in keys and same_function(key, address, bases):
            return key
    return None


def unread_callees_violation(found: CalleesFound) -> Violation | None:
    """The one question about ``found``, or ``None`` when there is none.

    At most :data:`CALLEES_SHOWN` are listed with their reasons, in rank
    order; the others follow as bare addresses in rank order, at most
    :data:`OTHERS_NAMED` of them, and the question says how many more there
    are. It asks whether to read them and forces nothing, so it is advisory:
    a question never answered is no finding left unfixed.
    """
    ranked = found.ranked
    if not ranked:
        return None
    if all(c.head for c in ranked):
        return _heads_violation(found)
    if found.source != FROM_CALLS:
        return _code_violation(found)
    shown = ranked[:CALLEES_SHOWN]
    left = len(ranked) - len(shown)
    around = sum(1 for c in ranked if not c.head)
    heads = around < len(ranked)
    parts = sum(1 for c in ranked if c.in_part)
    already = f"{parts} of them asked for or partly shown already, see the entries named"
    in_part = f" whole ({already})" if parts else ""
    # Each item is the platform's own words (addresses and counts), held to
    # the row rule all the same, item by item, so a bound cuts one reason and
    # never the list.
    listed = "; ".join(safe_finding_value(f"{hex(c.address)} ({c.reason()})") for c in shown)
    nearest = (
        f"; the last {NEAREST_KEPT} places go to the nearest of the rest by distance alone"
        + ("; those with no known call take places of the ones holding least" if heads else "")
        if left
        else ""
    )
    others = ranked[len(shown) : len(shown) + OTHERS_NAMED]
    beyond = left - len(others)
    bound = (
        f" The first {around - left} of {around} are listed with their reasons (the "
        f"question gives at most {CALLEES_SHOWN} reasons); the other {left}, in rank order: "
        + ", ".join(_bare(others))
        + (f", and {beyond} more" if beyond > 0 else "")
        + "."
        if left
        else ""
    )
    return Violation(
        code=UNREAD_CALLEES_CODE,
        message=(
            f"{around} function(s) around the routines you read have code none of your "
            f"listings holds{in_part}: callees of those routines, and functions on the path from "
            "where the code starts down to them. Where the code starts: "
            f"{safe_finding_value(found.starts)}. {_order_of(ranked)} first by whether it lies "
            "on the path to routines you read, then by the artefacts the function index ties to it and "
            "to the unread functions reached only through it, by power of two, then by "
            "distance from those starts (the calls between, plus one for each further function "
            f"calling it, since a routine called from many places is a shared helper){nearest}. "
            "A function's counts may include those of other functions listed: "
            f"{listed}.{_heads_said(found)}{bound}{_in_part_said(found)} Decide whether any "
            "matters to this analysis: you may read any "
            "of them with your tools and add or change claims for what their code does, "
            "citing the entries that list it, or leave them unread and change nothing. This "
            "is asked once."
        ),
        advisory=True,
    )


# What the question asks after what it lists.
_DECIDE = " Decide whether any"


def functions_asked_about(found: CalleesFound) -> str:
    """What the question lists of ``found``, without what it asks: an item of a longer list."""
    question = unread_callees_violation(found)
    return question.message.partition(_DECIDE)[0] if question is not None else ""


def _in_part_said(found: CalleesFound) -> str:
    """That the counts rest on a part of the index, where its entry keeps no more."""
    return INDEX_IN_PART if found.index_in_part else ""


def _bare(others: Sequence[CalleeToRead]) -> list[str]:
    return [f"{hex(c.address)}{' (not listed whole)' if c.in_part else ''}" for c in others]


def _order_of(ranked: Sequence[CalleeToRead]) -> str:
    """Which part of the list the order said next is of: the heads have one of their own."""
    return "All but those with no known call to them are ranked" if _any_head(ranked) else "Ranked"


def _any_head(ranked: Sequence[CalleeToRead]) -> bool:
    return any(c.head for c in ranked)


def _heads_said(found: CalleesFound) -> str:
    """How many heads there are, what they are and what orders them; where the list holds none,
    the one that holds most."""
    listed = sum(1 for c in found.ranked if c.head)
    if not listed:
        if found.most is None:
            return ""
        tied = found.most.tied()
        held = (
            f"{hex(found.most.address)} holds most: {tied} artefact(s), those only through it included"
            if tied
            else "none holds an artefact"
        )
        return (
            f" Besides, {found.heads} function(s) that call others are reached by no call the "
            f"function index or a listing states; none is listed for that, and {held}."
        )
    put = found.heads_put_before
    stand = "stands" if put == 1 else "stand"
    last = f"; {put} put to another analyst too {stand} last among them" if put else ""
    return (
        f" Those with no known call to them are {listed} of the {found.heads} function(s) that "
        "call others and that no call the function index or a listing states reaches, by their "
        "artefacts and those only through them, by power of two, then by how many unread "
        f"functions only they lead to{last}: each may be called through a register, a table or a "
        "pointer, or not at all."
    )


def _heads_violation(found: CalleesFound) -> Violation:
    """The question where only heads are left to read: advisory, asked once."""
    listed = "; ".join(safe_finding_value(f"{hex(c.address)} ({c.reason()})") for c in found.ranked)
    known = (
        "No unread function is known around the routines you read"
        if found.source == FROM_CALLS
        else "No call from the routines you read is known"
    )
    return Violation(
        code=UNREAD_CALLEES_CODE,
        message=(
            f"{known}, but the function index states functions no listing of this run holds: "
            f"{listed}.{_heads_said(found)}{_in_part_said(found)} Decide whether any matters to "
            "this analysis: you may "
            "read any of them with your tools and add or change claims for what their code does "
            "with its values (names, paths, commands, constants), citing the entries that list "
            "it, or leave them unread and change nothing. This is asked once."
        ),
        advisory=True,
    )


def _code_violation(found: CalleesFound) -> Violation:
    """The question about the program's own functions nobody read, or, where no call is known,
    about the functions the index lists: held to the same bounds, as advisory, asked once."""
    ranked = found.ranked
    shown = ranked[:CALLEES_SHOWN]
    others = ranked[len(shown) : len(shown) + OTHERS_NAMED]
    beyond = len(ranked) - len(shown) - len(others)
    listed = "; ".join(safe_finding_value(f"{hex(c.address)} ({c.reason()})") for c in shown)
    bound = (
        f" The other {len(ranked) - len(shown)}, in that order: "
        + ", ".join(_bare(others))
        + (f", and {beyond} more." if beyond > 0 else ".")
        if others
        else ""
    )
    mixed = len({c.own for c in ranked}) > 1
    order = "The program's own first, each" if mixed else _order_of(ranked)
    if found.put_before:
        last = "last was" if found.put_before == 1 else f"last {found.put_before} were"
        bound += f" The {last} put to another analyst too."
    if found.library:
        bound += (
            f" Left out: {found.library} function(s) around the routines you read that the "
            "table names as not the program's own."
        )
    return Violation(
        code=UNREAD_CALLEES_CODE,
        message=(
            f"{_not_listed_whole(found)}. {order} by artefacts and texts, by power of two, then "
            f"size: {listed}."
            f"{_heads_said(found)}{bound}{_in_part_said(found)} Decide whether any matters to this "
            "analysis: you may read "
            "any of them with your tools and add or change claims for what their code does with its "
            "values (names, paths, commands, constants), citing the entries that list it, or "
            "leave them unread and change nothing. This is asked once."
        ),
        advisory=True,
    )


def _not_listed_whole(found: CalleesFound) -> str:
    """How many functions of the list are not listed and how many are not listed whole."""
    listed_so = [c for c in found.ranked if not c.head]
    left = [c for c in listed_so if not c.in_part]
    in_part = len(listed_so) - len(left)
    part = f"; {in_part} more {'is' if in_part == 1 else 'are'} not listed whole" if in_part else ""
    if found.source == FROM_INDEX:
        opening, listed = (
            "No call from the routines you read is known. ",
            "the function index lists",
        )
    else:
        opening, listed = "", "of the program's own code or around the routines you read"
    if not left:
        return f"{opening}{in_part} function(s) {listed} are not listed whole"
    own = sum(1 for c in left if c.own)
    around = len(left) - own
    if not own:
        listed = listed if found.source == FROM_INDEX else "around the routines you read"
        return f"{opening}No listing of this run holds {around} function(s) {listed}{part}"
    others = f", nor {around} other function(s) around the routines you read" if around else ""
    return (
        f"No listing of this run holds {own} of the {found.own_stated} functions the file's "
        f"function table places in the program's own code{others}{part}"
    )


def callees_asked_record(
    found: CalleesFound,
    now: Sequence[Any],
    pack: Sequence[Any] = (),
    *,
    job: Sequence[Any] = (),
) -> tuple[dict[str, Any], Violation | None]:
    """What became of the question: the loop's record and the run's answered row.

    ``found`` is what the question was put about; ``now`` the entries after
    the analyst answered. Of the functions listed, the ones a listing in
    ``now`` holds whole were read since; one not listed whole, or read by
    another analyst of the job since, is said as that and not as unread.
    ``job`` is the other analysts' entries up to now: with them the record says
    how much of the program's own code the run had read before the question and
    has read after it. ``({}, None)`` when none was listed.
    """
    if not found.ranked:
        return {}, None
    now, job = of_the_sample(now, pack), of_the_sample(job, pack)
    shown = found.ranked[:CALLEES_SHOWN]
    index = program_map(pack)
    own, run = functions_listed(index, now), functions_listed(index, [*now, *job])
    bases: Sequence[int] = ()
    if found.source == FROM_CALLS:
        # A callee may be listed under its other address where the index states no base.
        bases = _reading(now, pack).bases

    def listed_in(held: Mapping[int, Any]) -> list[str]:
        spelled = {one_spelling(at, bases) for at in held}
        return [hex(c.address) for c in shown if c.address in held or c.address in spelled]

    read = listed_in(own.whole)
    by_others = [at for at in listed_in(run.whole) if at not in read]
    in_part = [at for at in listed_in(run.in_part) if at not in (*read, *by_others)]
    record: dict[str, Any] = {
        "listed": len(found.ranked),
        "shown": [hex(c.address) for c in shown],
        "shown_at_most": CALLEES_SHOWN,
        "read_after": read,
    }
    if in_part:
        record["in_part_after"] = in_part
    if by_others:
        record["read_by_another_after"] = by_others
    around = "around the routines it read"
    ran = ""
    if found.source != FROM_CALLS:
        record["source"] = found.source
        around = "the function index lists"
    listed_heads = [hex(c.address) for c in shown if c.head]
    if found.heads:
        record["heads"] = {"known": found.heads, "shown": listed_heads}
    if listed_heads:
        around += " or that no known call reaches"
    if found.source == FROM_OWN_CODE:
        code = own_code(index, [*now, *job])
        after, parts = len(code.read()), len(code.read_in_part())
        record["own_functions"] = {
            "stated": found.own_stated,
            "read_before": found.own_read,
            "read_after": after,
            **({"in_part_after": parts} if parts else {}),
        }
        record["not_the_programs_own"] = found.library
        around = "of the program's own code or around the routines it read"
        ran = (
            f" Of the {found.own_stated} functions of the program's own code, the run had "
            f"read {found.own_read} before the question and {after} after it"
            f"{f', and {parts} more not listed whole' if parts else ''}."
        )
    if found.put_before:
        record["put_to_another_before"] = found.put_before
    left_unread = len(shown) - len(read) - len(by_others) - len(in_part)
    partly = any(c.in_part for c in found.ranked)
    unread = "function(s) not listed or not listed whole" if partly else "unread function(s)"
    besides = "".join(
        f", {said} ({', '.join(safe_finding_value(a) for a in addresses)})"
        for said, addresses in (
            (f"{len(by_others)} another analyst read since", by_others),
            (f"{len(in_part)} are not listed whole", in_part),
        )
        if addresses
    )
    answered = Violation(
        code=UNREAD_CALLEES_CODE,
        message=(
            f"Asked once about {len(found.ranked)} {unread} {around} "
            f"({len(shown)} listed), the analyst read {len(read)} of those listed "
            f"({', '.join(safe_finding_value(a) for a in read) or 'none'}){besides} and left "
            f"{left_unread} unread by its own choice.{ran}"
        ),
        answered=True,
    )
    return record, answered
