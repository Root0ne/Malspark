"""What the run's function index states of the program's code, read once for every reader.

The pack's function index (``tools.artefact_index``) is one ledger entry of
the kind ``function_index``. Several readers want the same few facts of it:
the question about code nobody read, the note beside a code listing, the
bundle's table of the program's functions and the run's statement of what was
read. This module is the one place that knows how the answer writes them, so
a reader asks for a function, a text or a name by its address and never for a
key of the answer.

What a whole index answer may state, each part absent where the file does not
give it:

* ``rows`` — the functions holding artefacts, as before. A row may also have
  ``name`` (the function's name in the file's own function table) and
  ``size`` (how many bytes of its code were decoded); a text of its
  ``plain_strings`` may have ``at`` (the virtual address it starts at) and
  ``length`` (its bytes, where the code or a header counts them and no
  terminator ends the text), and ``header`` (the address of the pointer and
  length the code refers to instead of the text); ``also_at`` lists the
  other places the function names the same text by, each with the same three;
  and ``text_tables`` lists the tables of texts the function refers to, each
  with ``at``, ``entries`` and ``texts``, and with ``entries_read`` where
  the number is a reading: it says what ended it (the first entry that is no
  text, or the next address the code refers to), and ``number_beside`` is
  another number the code has beside the address, if any. ``text_lists`` has
  the lists of texts the function builds and hands to a call, each with ``at``
  (the call), ``callee`` (the address or the name of what is called, absent
  where the code does not say) and ``slot`` (the address of the slot a call
  goes through), ``before`` (the texts among the call's arguments before the
  list), ``entries`` (how many it holds) and ``items``, in order: a text, or
  ``{"text": ..., "section_writable": true}`` for one the program may write,
  as the file holds it, or
  an object for one the file does not fix, by where the code shows that it
  comes from, or ``null`` for one that was not read. The object has
  ``made_from``, what the call whose result it is was given, and ``made_by``,
  the address or the name of what that call names; or ``handed_in``, which
  argument of the function it is; or ``read_from``, the value whose memory it
  was loaded from, as such an object; or ``one_of``, the values it may be.
  ``value`` is its number in the function: the same number is the same value,
  and where it comes from stands where that number comes first. In ``before`` and ``made_from`` a
  ``null`` is one or more arguments in a row that were not read; numbers are
  not listed there. ``ends_at_null`` marks a list a null ends, where an item
  that is no text may be null too: the list then ends there.
  ``items_left_out``, ``before_left_out``
  and a ``left_out`` beside ``made_from`` count what is not written, and
  ``texts_shortened`` the texts written in part.
* ``own_functions`` — ``{address: size}`` of every function the file's own
  function table places in the program's own code, whether or not it is a row;
  a row of one also says ``own_code``. How many functions of that table have an
  owner the file does not state is under ``functions_without_owner``, and their
  packages under ``packages_without_owner`` (``ProgramMap.without_owner``). How many
  stand without the name it gives them is under ``functions_with_unread_names``,
  and how many starts another source states inside one of its functions under
  ``starts_inside_functions``; no reader here needs these two counts.
* ``function_names`` — ``{address: name}`` of the functions that table names
  and no row lists; ``named_by`` says what named them.
* The calls between functions: each row's ``callees`` and ``callers``, and
  ``other_callees`` — ``{address: [callee, ...]}`` of the functions no row
  lists. ``stated_calls`` reads them for every reader, and ``calls`` holds them
  by caller; ``heads`` are the functions no call reaches.
* ``addresses_taken`` — ``{address: [function, ...]}``: the functions whose
  address the code at ``address`` takes without calling them, beside each
  row's ``takes_address_of``.

Addresses are virtual addresses; a lookup also takes an offset from the image
base. An answer that lists no rows (an answer for one address, a table of
text lines, one the evidence budget dropped) is no map, and ``absent`` says
why there is none. Nothing here is guessed: what the answer does not state is
not there. Linear in the answer, its texts sorted once; a lookup is a dict, or a
bisection for the text an address lies in. A search for a text
(:meth:`ProgramMap.holding`) reads every text and name once.
"""

from __future__ import annotations

import json
import re
from bisect import bisect_right
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from functools import cached_property
from typing import Any

from malspark.core.declared_reading import kind_of
from malspark.utils.answer_fields import cells, listed

__all__ = [
    "INDEX_KIND",
    "NO_INDEX",
    "ROW_TEXT_KEYS",
    "CodeHead",
    "FileText",
    "HandedList",
    "MadeFrom",
    "ProgramFunction",
    "ProgramMap",
    "ProgramText",
    "Sighting",
    "TextTable",
    "answer_map",
    "index_rows",
    "name_family",
    "program_map",
    "reached_only_through",
    "row_texts",
    "stated_calls",
]

INDEX_KIND = "function_index"

# Why there is no map.
NO_INDEX = "the run holds no function index of the file"
INDEX_FAILED = "[{entry}] the function index failed"
INDEX_NOT_KEPT = "[{entry}] the function index's answer is not kept"

_TABLES = "text_tables"
_LISTS = "text_lists"
# How deep the values of a list made from others are read; the index writes no deeper ones.
_MADE_DEEP = 8
# The keys a row lists the texts it refers to under.
ROW_TEXT_KEYS = ("decoded_strings", "plain_strings", _TABLES)
# What a row lists of the calls its function makes.
_CALLED = ("callees", "imports", "slot_calls")

_ADDRESS = re.compile(r"\s*0x([0-9a-fA-F]{1,16})\s*")


@dataclass(frozen=True)
class ProgramText:
    """One text the code refers to.

    ``length`` is its size in bytes where the code or a header counts it, and
    ``None`` where a terminator ends it. ``header`` is the address of the
    header the code reaches it through, where it does.
    """

    address: int
    text: str
    length: int | None = None
    header: int | None = None

    @property
    def size(self) -> int:
        """Its bytes: as counted, or as the text itself takes in UTF-8."""
        return self.length or len(self.text.encode("utf-8", "surrogatepass"))


# How many texts of a table are named before the others, and what sets them apart.
TEXTS_APART = "{n} with a punctuation mark that no other one has"


@dataclass(frozen=True)
class TextTable:
    """A table of texts the code refers to: where it is, how many it holds, the ones read.

    ``ended`` says, where its number of entries is a reading and not stated in the
    file, what ended it (``artefact_index.reading_ended``).
    """

    address: int
    texts: tuple[str, ...]
    entries: int
    ended: str = ""

    def counted(self) -> str:
        """How many texts it holds, in the words every reader of the map says it in."""
        held = f"{self.entries:,} {'text' if self.entries == 1 else 'texts'}"
        return f"{held}, read {self.ended}" if self.ended else held

    @cached_property
    def apart(self) -> tuple[str, ...]:
        """The few texts that each hold a punctuation mark no other text of it holds; the marks
        that join the words of a name are none."""
        marks = [{c for c in text if not c.isalnum() and c not in " ._-"} for text in self.texts]
        held = Counter(mark for of_one in marks for mark in of_one)
        found = [
            text
            for text, of_one in zip(self.texts, marks, strict=True)
            if any(held[mark] == 1 for mark in of_one)
        ]
        return tuple(found) if 4 * len(found) < len(self.texts) and len(found) <= 3 else ()


class FileText(str):
    """A text as the file holds it, in a section the program may write."""

    __slots__ = ()


@dataclass(frozen=True)
class MadeFrom:
    """A value the file does not fix, by where the code shows that it comes from.

    The result of a call has the texts and values that call was ``given`` and the name or the
    address of what it calls (``by``). What the call does with them is not said. ``None``
    stands for arguments that were not read, and ``left_out`` is how many the answer does not
    write. Any other is an argument of the function (``handed_in``), was loaded from memory
    that the value ``read_from`` leads to, or is one of the ``given`` (``chosen``). ``number``
    is the same wherever a function hands on the same value; 0 where it has none.
    """

    given: tuple[str | MadeFrom | None, ...]
    left_out: int = 0
    by: str = ""
    handed_in: str = ""
    read_from: MadeFrom | None = None
    chosen: bool = False
    number: int = 0


@dataclass(frozen=True)
class HandedList:
    """A list of texts one call is handed, in order; an item that is ``None`` was not read.

    ``callee`` is the address of the function called or, with ``through``, of
    the slot the call goes through, and ``name`` the import or resolved name;
    both are empty where the code does not say what is called. ``entries`` is
    how many the list holds, ``shortened`` how many texts are written in part.
    ``to_null``: it ends at an item that is no text where that one is null.
    """

    call: int
    function: int
    items: tuple[str | MadeFrom | None, ...]
    entries: int
    before: tuple[str | MadeFrom | None, ...] = ()
    callee: int | None = None
    name: str = ""
    through: bool = False
    shortened: int = 0
    before_left_out: int = 0
    to_null: bool = False

    @cached_property
    def texts(self) -> frozenset[str]:
        """Every text of its items, those a result was made from too."""
        found: set[str] = set()
        stack: list[str | MadeFrom | None] = list(self.items)
        while stack:
            item = stack.pop()
            if isinstance(item, MadeFrom):
                stack.extend(item.given)
            elif item:
                found.add(item)
        return frozenset(found)


@dataclass(frozen=True)
class ProgramFunction:
    """One function the index states: a row, or a function of the program's own code.

    ``calls`` is how many different functions and imported or resolved names
    its row lists as called; ``None`` for a function that is no row.
    ``unplaced`` is how many texts its row lists without saying where they
    start, which are none of ``texts``.
    """

    address: int
    name: str = ""
    own: bool = False
    size: int = 0
    artefacts: int = 0
    texts: tuple[ProgramText, ...] = ()
    tables: tuple[TextTable, ...] = ()
    calls: int | None = None
    unplaced: int = 0


@dataclass(frozen=True)
class CodeHead:
    """One function that calls others and that no call the index states reaches.

    It may be called through a register, a table or a pointer, start the code,
    or not run at all. ``calls`` is how many functions it calls, ``alone`` how
    many its calls lead to and nothing else in the index does, and
    ``taken_in`` the functions whose code takes its address.
    """

    address: int
    calls: int
    alone: int
    taken_in: tuple[int, ...] = ()


@dataclass(frozen=True)
class Sighting:
    """One name or text of the index that holds a text searched for.

    ``part`` is ``import``, ``function``, ``text`` or ``table``; ``address`` is
    where the function, the text or the table of it starts, ``None`` for an
    import; ``at`` is where in ``value`` the text searched for begins.
    """

    part: str
    value: str
    address: int | None
    at: int


class _Searched:
    """Names and texts joined into one, so one text is found in all of them in one pass."""

    def __init__(self, held: list[tuple[str, str, int | None]], any_case: bool) -> None:
        self._held = held
        self._any_case = any_case
        values = [value.lower() if any_case else value for _part, value, _address in held]
        self._joined = "\0".join(values)
        self._starts: list[int] = []
        start = 0
        for value in values:
            self._starts.append(start)
            start += len(value) + 1

    def holding(self, term: str) -> list[Sighting]:
        term = term.lower() if self._any_case else term
        found: list[Sighting] = []
        place = self._joined.find(term) if term and "\0" not in term else -1
        while place >= 0:
            index = bisect_right(self._starts, place) - 1
            part, value, address = self._held[index]
            found.append(Sighting(part, value, address, place - self._starts[index]))
            if index + 1 == len(self._starts):
                break
            place = self._joined.find(term, self._starts[index + 1])
        return found


@dataclass(frozen=True)
class ProgramMap:
    """The functions, names and texts of one index answer, by virtual address.

    ``entry`` is the ledger entry to cite for all of it. An empty map has
    ``absent``, the reason in words, and nothing else.
    """

    entry: str = ""
    image_base: int = 0
    named_by: str = ""
    functions: Mapping[int, ProgramFunction] = field(default_factory=dict)
    names: Mapping[int, str] = field(default_factory=dict)
    texts: Mapping[int, ProgramText] = field(default_factory=dict)
    tables: Mapping[int, TextTable] = field(default_factory=dict)
    # Each function that calls others, with the functions it calls; and each
    # function whose address code takes, with the functions that take it.
    calls: Mapping[int, tuple[int, ...]] = field(default_factory=dict)
    address_takers: Mapping[int, tuple[int, ...]] = field(default_factory=dict)
    # Each import a row lists, with the functions that call it.
    imports: Mapping[str, tuple[int, ...]] = field(default_factory=dict)
    # How many functions have an owner the file does not state, and their packages; ``None``
    # where the answer does not name them all.
    ownerless: int = 0
    ownerless_packages: frozenset[str] | None = None
    # The lists of texts calls are handed, by the rows' order and then the calls'.
    lists: tuple[HandedList, ...] = ()
    # The functions and the imports no call comes back from (``tools.no_return``).
    never_return: frozenset[int] = frozenset()
    # The callers of such a function that may go on behind the call, in a handler.
    callers_that_handle: frozenset[int] = frozenset()
    imports_never_return: frozenset[str] = frozenset()
    # How many rows the entry had no room for (``tools.index_answer``).
    rows_left_out: int = 0
    absent: str = ""

    def __bool__(self) -> bool:
        return not self.absent

    def own(self) -> tuple[int, ...]:
        """The functions of the program's own code, by address; none where nothing states them."""
        return tuple(sorted(a for a, function in self.functions.items() if function.own))

    @cached_property
    def without_owner(self) -> frozenset[int]:
        """The named functions whose owner the file does not state.

        By the packages the answer names; of an answer that only counts such functions,
        every one whose name alone does not say whose it is.
        """
        from malspark.tools.artefact_index import NAME_KEPT
        from malspark.tools.function_table import NOT_STATED, owner_of, package_of

        if not self.ownerless:
            return frozenset()
        named = self.ownerless_packages
        unowned: dict[str, bool] = {}
        for name in self.names.values():
            if name in unowned:
                continue
            # A name kept in part may be cut inside its package.
            cut = len(name) > NAME_KEPT and not package_of(name)
            unowned[name] = cut or (
                owner_of(name, None) == NOT_STATED if named is None else package_of(name) in named
            )
        return frozenset(at for at, name in self.names.items() if unowned[name]).difference(
            self.own()
        )

    @cached_property
    def heads(self) -> tuple[CodeHead, ...]:
        """The functions that call others and that no other function of the index calls.

        First the ones the most functions are reached through alone, then the
        ones that call more, then the larger, then the lower address. A stated
        start of the program (its entry point, an export, a thread's routine)
        is among them, and so is one a run has listed: the caller knows which
        those are. A group of functions that only call each other has no head.
        """
        callers: dict[int, set[int]] = {}
        graph: dict[int, tuple[int, ...]] = {}
        for caller, callees in self.calls.items():
            graph[caller] = tuple(callee for callee in callees if callee != caller)
            for callee in graph[caller]:
                callers.setdefault(callee, set()).add(caller)
        calling = [at for at, callees in graph.items() if callees and at not in callers]
        if not calling:
            return ()
        alone = reached_only_through(graph, callers, {}, dict.fromkeys({*graph, *callers}, 1))

        def order(head: CodeHead) -> tuple[int, int, int, int]:
            function = self.functions.get(head.address)
            size = function.size if function is not None else 0
            return (-head.alone, -head.calls, -size, head.address)

        found = (
            CodeHead(at, len(graph[at]), alone.get(at, 0), self.address_takers.get(at, ()))
            for at in calling
        )
        return tuple(sorted(found, key=order))

    @cached_property
    def callers(self) -> dict[int, tuple[int, ...]]:
        """Each function the index states a call to, with the functions that call it."""
        return _grouped((callee, at) for at, callees in self.calls.items() for callee in callees)

    @cached_property
    def imports_of(self) -> dict[int, tuple[str, ...]]:
        """Each function that calls imports, with their names."""
        found: dict[int, list[str]] = {}
        for name, functions in self.imports.items():
            for at in functions:
                found.setdefault(at, []).append(name)
        return {at: tuple(names) for at, names in found.items()}

    @cached_property
    def lists_of(self) -> dict[int, tuple[HandedList, ...]]:
        """The lists of texts each function hands to calls, in the order of the calls."""
        found: dict[int, list[HandedList]] = {}
        for one in self.lists:
            found.setdefault(one.function, []).append(one)
        return {at: tuple(sorted(held, key=lambda o: o.call)) for at, held in found.items()}

    @cached_property
    def _starts(self) -> list[int]:
        """Every function start the index states, by address."""
        return sorted({*self.functions, *self.names, *self.callers, *self.calls})

    def lies_in(self, address: int, callers: Iterable[int]) -> int | None:
        """The start of the function one of ``callers`` enters at ``address``, behind its start.

        Read from the file's own function table alone, and only where the index states that one
        of them calls that function: a call to a place inside one is stated as a call of it.
        ``None`` for a start, past the last one, and where no table states the functions.
        """
        at = bisect_right(self._starts, address) if self.named_by else 0
        if not 0 < at < len(self._starts) or self._starts[at - 1] == address:
            return None
        start = self._starts[at - 1]
        return start if any(start in self.calls.get(c, ()) for c in callers) else None

    def _spelled[T](self, held: Mapping[int, T], address: int) -> T | None:
        """What ``held`` has at a virtual address, or at an offset from the image base."""
        found = held.get(address)
        if found is None and 0 <= address < self.image_base:
            found = held.get(address + self.image_base)
        return found

    def function_at(self, address: int) -> ProgramFunction | None:
        """The function that starts at ``address``, where the index states one."""
        return self._spelled(self.functions, address)

    def name_at(self, address: int) -> str:
        """The name the file's own function table gives the function at ``address``, or ``""``."""
        return self._spelled(self.names, address) or ""

    def text_at(self, address: int) -> ProgramText | None:
        """The text the code refers to that starts at ``address``, or whose header does."""
        return self._spelled(self.texts, address)

    def table_at(self, address: int) -> TextTable | None:
        """The table of texts the code refers to at ``address``."""
        return self._spelled(self.tables, address)

    @cached_property
    def families(self) -> dict[str, int]:
        """How many names each first part of a name has (:func:`name_family`)."""
        return dict(Counter(map(name_family, self.names.values())))

    @cached_property
    def placed_texts(self) -> frozenset[str]:
        """Every text the index places at an address."""
        return frozenset(text.text for text in self.texts.values())

    @cached_property
    def _by_start(self) -> dict[int, ProgramText]:
        """Each text once, under the address it starts at.

        ``texts`` may also hold a text under the address of its header, the
        pointer and length the code refers to, where no byte of the text stands.
        """
        found = {at: text for at, text in self.texts.items() if text.address == at}
        for text in self.texts.values():
            found.setdefault(text.address, text)
        return found

    @cached_property
    def _spans(self) -> tuple[list[int], list[int | None]]:
        """Where the text an address lies in changes, and the start of that text from there on.

        Texts may overlap: of those over an address the one that starts last
        counts. One that ends no later than a text starting after it is never
        that one again, so the open ones end in the reverse of their order.
        """
        places: list[int] = []
        starts: list[int | None] = []
        opened: list[tuple[int, int]] = []

        def close(until: int | None) -> None:
            while opened and (until is None or opened[-1][1] <= until):
                places.append(opened.pop()[1])
                starts.append(opened[-1][0] if opened else None)

        for start in sorted(self._by_start):
            end = start + self._by_start[start].size
            close(start)
            while opened and opened[-1][1] <= end:
                opened.pop()
            opened.append((start, end))
            places.append(start)
            starts.append(start)
        close(None)
        return places, starts

    def text_over(self, address: int) -> ProgramText | None:
        """The text whose bytes hold ``address``, its first or a later one."""
        places, starts = self._spans
        for spelled in (address, address + self.image_base):
            at = bisect_right(places, spelled) - 1
            start = starts[at] if at >= 0 else None
            if start is not None:
                return self._by_start[start]
            if not 0 <= address < self.image_base:
                break
        return None

    @cached_property
    def _referring(self) -> dict[int, list[int]]:
        found: dict[int, dict[int, None]] = {}
        for function in self.functions.values():
            starts = [text.address for text in function.texts]
            starts += [table.address for table in function.tables]
            for start in starts:
                found.setdefault(start, {})[function.address] = None
        return {address: list(functions) for address, functions in found.items()}

    def referring_to(self, address: int) -> tuple[int, ...]:
        """The functions that refer to the text or the table that starts at ``address``."""
        return tuple(self._spelled(self._referring, address) or ())

    @cached_property
    def _values(self) -> list[tuple[str, str, int | None]]:
        held: list[tuple[str, str, int | None]] = [("import", n, None) for n in self.imports]
        held += [("function", name, address) for address, name in self.names.items()]
        held += [("text", text.text, address) for address, text in self._by_start.items()]
        known = {text.text for text in self._by_start.values()}
        for address, table in self.tables.items():
            # Tables may overlap: a text is said once, of the first that lists it.
            fresh = [text for text in dict.fromkeys(table.texts) if text not in known]
            known.update(fresh)
            held += [("table", text, address) for text in fresh]
        return held

    @cached_property
    def _as_written(self) -> _Searched:
        return _Searched(self._values, any_case=False)

    @cached_property
    def _in_any_case(self) -> _Searched:
        return _Searched(self._values, any_case=True)

    def holding(self, term: str, *, any_case: bool = False) -> list[Sighting]:
        """Every import, function name and text that holds ``term``, each once.

        What is not found is not absent from the file: the index holds what
        its functions refer to.
        """
        return (self._in_any_case if any_case else self._as_written).holding(term)


def name_family(name: str) -> str:
    """The first part of a function's name: its package, its namespace or its class."""
    return re.split(r"[^0-9A-Za-z_]", name, maxsplit=1)[0]


def _sccs(nodes: Sequence[int], graph: Mapping[int, Iterable[int]]) -> list[list[int]]:
    """The strongly connected components, callees' before callers' (Tarjan, without recursion)."""
    index: dict[int, int] = {}
    low: dict[int, int] = {}
    on_stack: set[int] = set()
    stack: list[int] = []
    out: list[list[int]] = []
    for root in nodes:
        if root in index:
            continue
        index[root] = low[root] = len(index)
        stack.append(root)
        on_stack.add(root)
        work = [(root, iter(sorted(graph.get(root, ()))))]
        while work:
            at, callees = work[-1]
            pushed = False
            for callee in callees:
                if callee not in index:
                    index[callee] = low[callee] = len(index)
                    stack.append(callee)
                    on_stack.add(callee)
                    work.append((callee, iter(sorted(graph.get(callee, ())))))
                    pushed = True
                    break
                if callee in on_stack:
                    low[at] = min(low[at], index[callee])
            if pushed:
                continue
            work.pop()
            if work:
                low[work[-1][0]] = min(low[work[-1][0]], low[at])
            if low[at] == index[at]:
                component: list[int] = []
                while True:
                    member = stack.pop()
                    on_stack.discard(member)
                    component.append(member)
                    if member == at:
                        break
                out.append(component)
    return out


def reached_only_through(
    graph: Mapping[int, Iterable[int]],
    callers_of: Mapping[int, Iterable[int]],
    read: Mapping[int, Any],
    held: Mapping[int, int],
    starts: Iterable[int] = (),
) -> dict[int, int]:
    """Per function, the artefacts of the functions reached only through it.

    A function is reached only through ``f`` when every chain of calls into
    it, from where code can start, passes through ``f``: ``f`` dominates it.
    Code can start at a stated start, at each routine read (what a routine
    read reaches is the reader's own, so a read cuts what only it reaches),
    and in each group of functions no other calls (a component of the call
    graph with no caller outside it) at its stated start, else at its lowest
    address. A virtual root calls each of those. The dominator tree is built
    once (Lengauer and Tarjan, with path compression, no recursion: the calls
    times the bits of the function count) and the counts are summed once up
    the tree, deepest first, so a loop through ``f`` and a loop under ``f``
    both count for ``f``.
    """
    nodes = sorted(
        {
            *graph,
            *callers_of,
            *(c for cs in graph.values() for c in cs),
            *(c for cs in callers_of.values() for c in cs),
        }
    )
    if not nodes:
        return {}
    known = set(nodes)
    begun = set(starts) | set(read)
    entries = sorted(n for n in begun if n in known)
    component_of: dict[int, int] = {}
    components = _sccs(nodes, graph)
    for number, component in enumerate(components):
        for member in component:
            component_of[member] = number
    called_from_outside = {
        component_of[callee]
        for caller in nodes
        for callee in graph.get(caller, ())
        if component_of[callee] != component_of[caller]
    }
    for number, component in enumerate(components):
        if number in called_from_outside or any(m in begun for m in component):
            continue
        entries.append(min(component))
    # Index 0 is the virtual root; function ``nodes[k]`` is index ``k + 1``.
    at = {node: k + 1 for k, node in enumerate(nodes)}
    successors: list[list[int]] = [sorted(at[e] for e in set(entries))]
    successors += [sorted(at[c] for c in graph.get(node, ())) for node in nodes]
    predecessors: list[list[int]] = [[] for _ in range(len(nodes) + 1)]
    for v, outs in enumerate(successors):
        for w in outs:
            predecessors[w].append(v)
    idom = _dominators(successors, predecessors)
    below = [0] * (len(nodes) + 1)
    for v in idom.order[::-1]:
        parent = idom.of[v]
        if parent > 0:
            below[parent] += held.get(nodes[v - 1], 0) + below[v]
    return {nodes[v - 1]: below[v] for v in idom.order if below[v]}


@dataclass
class _Dominated:
    """The immediate dominator of each vertex reached from the root, and the walk's order."""

    of: dict[int, int]
    order: list[int]


def _dominators(
    successors: Sequence[Sequence[int]], predecessors: Sequence[Sequence[int]]
) -> _Dominated:
    """Lengauer and Tarjan's dominators from vertex 0, without recursion.

    Each vertex is numbered in a depth-first walk; its semidominator is found
    from its predecessors through a forest whose paths are compressed, so the
    whole is bounded by the edges times the bits of the vertex count.
    """
    count = len(successors)
    number = [-1] * count
    vertex: list[int] = []
    parent = [0] * count
    stack: list[tuple[int, int]] = [(0, 0)]
    while stack:
        v, from_ = stack.pop()
        if number[v] != -1:
            continue
        number[v] = len(vertex)
        vertex.append(v)
        parent[v] = from_
        for w in reversed(successors[v]):
            if number[w] == -1:
                stack.append((w, v))
    semi = list(range(count))
    for v in vertex:
        semi[v] = number[v]
    ancestor = [-1] * count
    label = list(range(count))
    idom = [0] * count
    bucket: list[list[int]] = [[] for _ in range(count)]

    def evaluate(v: int) -> int:
        if ancestor[v] == -1:
            return v
        path = []
        x = v
        while ancestor[ancestor[x]] != -1:
            path.append(x)
            x = ancestor[x]
        for y in reversed(path):
            a = ancestor[y]
            if semi[label[a]] < semi[label[y]]:
                label[y] = label[a]
            ancestor[y] = ancestor[a]
        return label[v]

    for k in range(len(vertex) - 1, 0, -1):
        w = vertex[k]
        for v in predecessors[w]:
            if number[v] == -1:
                continue
            u = evaluate(v)
            if semi[u] < semi[w]:
                semi[w] = semi[u]
        bucket[vertex[semi[w]]].append(w)
        p = parent[w]
        ancestor[w] = p
        for v in bucket[p]:
            u = evaluate(v)
            idom[v] = u if semi[u] < semi[v] else p
        bucket[p] = []
    for k in range(1, len(vertex)):
        w = vertex[k]
        if idom[w] != vertex[semi[w]]:
            idom[w] = idom[idom[w]]
    return _Dominated({v: idom[v] for v in vertex[1:]}, vertex[1:])


def _hex(value: Any) -> int | None:
    match = _ADDRESS.fullmatch(value) if isinstance(value, str) else None
    return int(match.group(1), 16) if match else None


def _count(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def _answer(entry: Any) -> Any:
    structured = getattr(entry, "structured", None)
    if isinstance(structured, Mapping):
        return structured
    try:
        return json.loads(str(getattr(entry, "output", "") or ""))
    except (ValueError, TypeError, RecursionError):
        return None


def _texts(row: Mapping[str, Any]) -> tuple[ProgramText, ...]:
    """The texts of a row that say where they start, in the row's order."""
    return tuple(
        text
        for cell in cells(row, "plain_strings")
        if (text := _text(cell, cell.get("text"))) is not None
    )


def _text(place: Mapping[str, Any], text: Any) -> ProgramText | None:
    at = _hex(place.get("at"))
    if at is None or not isinstance(text, str):
        return None
    return ProgramText(at, text, _count(place.get("length")) or None, _hex(place.get("header")))


def _elsewhere(row: Mapping[str, Any]) -> Iterator[ProgramText]:
    """The row's texts at the other places the function names them by."""
    for cell in cells(row, "plain_strings"):
        for place in cells(cell, "also_at"):
            text = _text(place, cell.get("text"))
            if text is not None:
                yield text


def row_texts(row: Mapping[str, Any]) -> Iterator[tuple[str, str, Mapping[str, Any]]]:
    """Every text a row refers to, those of its tables too: ``(key, text, cell)``.

    ``key`` is the row's key that lists it (:data:`ROW_TEXT_KEYS`), ``cell``
    what the row says of it: the text's own cell, or its table's.
    """
    for key in ROW_TEXT_KEYS:
        for cell in cells(row, key):
            for text in listed(cell, "texts") if key == _TABLES else [cell.get("text")]:
                if isinstance(text, str) and text:
                    yield key, text, cell


def _unplaced(row: Mapping[str, Any]) -> int:
    """How many texts of a row do not say where they start."""
    return sum(
        1
        for cell in cells(row, "plain_strings")
        if isinstance(cell.get("text"), str) and _hex(cell.get("at")) is None
    )


def _tables(row: Mapping[str, Any]) -> tuple[TextTable, ...]:
    from malspark.tools.artefact_index import reading_ended

    found = []
    for cell in cells(row, _TABLES):
        at = _hex(cell.get("at"))
        if at is None:
            continue
        texts = tuple(text for text in listed(cell, "texts") if isinstance(text, str))
        entries = max(_count(cell.get("entries")), len(texts))
        found.append(TextTable(at, texts, entries, reading_ended(cell)))
    return tuple(found)


def _given(values: Any, deep: int = 0) -> tuple[str | MadeFrom | None, ...]:
    """The items of a list as the answer writes them; what is in no known form was not read."""
    out: list[str | MadeFrom | None] = []
    for value in values if isinstance(values, list) else ():
        if isinstance(value, Mapping) and isinstance(value.get("text"), str):
            out.append(FileText(value["text"]))
        elif isinstance(value, Mapping) and deep < _MADE_DEEP:
            chosen = "one_of" in value
            given = _given(value.get("one_of" if chosen else "made_from"), deep + 1)
            (base,) = _given([value.get("read_from")], deep + 1)
            made = MadeFrom(
                given if any(v is not None for v in given) else (),
                _count(value.get("left_out")),
                str(value.get("made_by") or ""),
                str(value.get("handed_in") or ""),
                base if isinstance(base, MadeFrom) else None,
                chosen,
                _count(value.get("value")),
            )
            known = made.given or made.by or made.handed_in or made.read_from or made.number
            out.append(made if known else None)
        else:
            out.append(value if isinstance(value, str) else None)
    return tuple(out)


def _lists(row: Mapping[str, Any], function: int) -> Iterator[HandedList]:
    """The lists a row says its function hands to calls."""
    for cell in cells(row, _LISTS):
        at = _hex(cell.get("at"))
        if at is None:
            continue
        callee, slot = cell.get("callee"), _hex(cell.get("slot"))
        address = slot if slot is not None else _hex(callee)
        name = callee if isinstance(callee, str) and _hex(callee) is None else ""
        items = _given(cell.get("items"))
        yield HandedList(
            at,
            function,
            items,
            max(_count(cell.get("entries")), len(items)),
            _given(cell.get("before")),
            address,
            name,
            slot is not None,
            _count(cell.get("texts_shortened")),
            _count(cell.get("before_left_out")),
            cell.get("ends_at_null") is True,
        )


def _addresses(values: Any) -> list[int]:
    found = [_hex(value) for value in values] if isinstance(values, list) else []
    return [address for address in found if address is not None]


def stated_calls(data: Mapping[str, Any]) -> Iterator[tuple[int, int]]:
    """Each call an index answer states, as ``(caller, callee)``: the rows', then the rest."""
    rows = data.get("rows")
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, Mapping):
            continue
        function = _hex(row.get("function"))
        if function is None:
            function = _hex(row.get("offset"))
        if function is None:
            continue
        for callee in _addresses(row.get("callees")):
            yield function, callee
        for caller in _addresses(row.get("callers")):
            yield caller, function
    others = data.get("other_callees")
    for key, callees in others.items() if isinstance(others, Mapping) else ():
        calling = _hex(key)
        if calling is not None:
            for callee in _addresses(callees):
                yield calling, callee


def _taken(data: Mapping[str, Any]) -> Iterator[tuple[int, int]]:
    """Each address of a function the answer says code takes, as ``(taker, function)``."""
    for row in data["rows"]:
        taker = _hex(row.get("function")) if isinstance(row, Mapping) else None
        if taker is not None:
            for function in _addresses(row.get("takes_address_of")):
                yield taker, function
    stated = data.get("addresses_taken")
    for key, functions in stated.items() if isinstance(stated, Mapping) else ():
        taker = _hex(key)
        if taker is not None:
            for function in _addresses(functions):
                yield taker, function


def _grouped(pairs: Iterable[tuple[int, int]]) -> dict[int, tuple[int, ...]]:
    """The second of each pair by the first, each once, in the order given."""
    out: dict[int, dict[int, None]] = {}
    for key, value in pairs:
        out.setdefault(key, {})[value] = None
    return {key: tuple(values) for key, values in out.items()}


def _ownerless_packages(data: Mapping[str, Any]) -> frozenset[str] | None:
    """The packages without a stated owner, ``None`` where the answer does not name them all."""
    from malspark.tools.index_answer import left_out_of

    named = data.get("packages_without_owner")
    if not isinstance(named, list) or "packages_without_owner" in left_out_of(data):
        return None
    return frozenset(name for name in named if isinstance(name, str))


def _read(entry_id: str, data: Mapping[str, Any]) -> ProgramMap:
    from malspark.tools.artefact_index import (
        CALLERS_THAT_HANDLE,
        IMPORTS_NEVER_RETURN,
        NEVER_RETURN,
    )
    from malspark.tools.index_answer import left_out_of

    own: dict[int, int] = {}
    stated = data.get("own_functions")
    for key, size in stated.items() if isinstance(stated, Mapping) else ():
        address = _hex(key)
        if address is not None:
            own[address] = _count(size)
    names: dict[int, str] = {}
    stated = data.get("function_names")
    for key, name in stated.items() if isinstance(stated, Mapping) else ():
        address = _hex(key)
        if address is not None and isinstance(name, str) and name:
            names[address] = name
    functions: dict[int, ProgramFunction] = {}
    texts: dict[int, ProgramText] = {}
    tables: dict[int, TextTable] = {}
    imports: dict[str, dict[int, None]] = {}
    lists: list[HandedList] = []
    for row in data["rows"]:
        address = _hex(row.get("function")) if isinstance(row, Mapping) else None
        if address is None:
            continue
        name = row.get("name")
        if isinstance(name, str) and name:
            names[address] = name
        held, held_tables = _texts(row), _tables(row)
        lists.extend(_lists(row, address))
        functions[address] = ProgramFunction(
            address,
            names.get(address, ""),
            address in own,
            _count(row.get("size")) or own.get(address, 0),
            _count(row.get("direct")),
            held,
            held_tables,
            sum(len(listed(row, key)) for key in _CALLED),
            _unplaced(row),
        )
        for cell in cells(row, "imports"):
            called = cell.get("name")
            if isinstance(called, str) and called:
                imports.setdefault(called, {})[address] = None
        for text in (*held, *_elsewhere(row)):
            texts.setdefault(text.address, text)
            if text.header is not None:
                texts.setdefault(text.header, text)
        for table in held_tables:
            tables.setdefault(table.address, table)
    for address, size in own.items():
        if address not in functions:
            functions[address] = ProgramFunction(address, names.get(address, ""), True, size)
    return ProgramMap(
        entry=entry_id,
        image_base=_hex(data.get("image_base")) or 0,
        named_by=str(data.get("named_by") or ""),
        functions=functions,
        names=names,
        texts=texts,
        tables=tables,
        calls=_grouped(stated_calls(data)),
        address_takers=_grouped((function, taker) for taker, function in _taken(data)),
        imports={name: tuple(functions) for name, functions in imports.items()},
        ownerless=_count(data.get("functions_without_owner")),
        ownerless_packages=_ownerless_packages(data),
        lists=tuple(lists),
        never_return=frozenset(_addresses(data.get(NEVER_RETURN))),
        callers_that_handle=frozenset(_addresses(data.get(CALLERS_THAT_HANDLE))),
        imports_never_return=frozenset(
            name for name in listed(data, IMPORTS_NEVER_RETURN) if isinstance(name, str)
        ),
        rows_left_out=left_out_of(data).get("rows", 0),
    )


def answer_map(entry_id: str, data: Any) -> ProgramMap:
    """The map of one index answer a caller already holds; empty where it lists no rows."""
    if isinstance(data, Mapping) and isinstance(data.get("rows"), list):
        return _read(entry_id, data)
    return ProgramMap(absent=INDEX_NOT_KEPT.format(entry=entry_id))


def index_rows(entries: Iterable[Any], entry_id: str) -> Iterator[tuple[int, Mapping[str, Any]]]:
    """The rows of the index entry ``entry_id`` as it states them, each with its function."""
    for entry in entries:
        if str(getattr(entry, "id", "") or "") != entry_id or kind_of(entry) != INDEX_KIND:
            continue
        data = _answer(entry)
        for row in listed(data, "rows") if isinstance(data, Mapping) else ():
            address = _hex(row.get("function")) if isinstance(row, Mapping) else None
            if address is not None:
                yield address, row


def program_map(entries: Iterable[Any]) -> ProgramMap:
    """The map of the last whole function index among ``entries``, or an empty one with why.

    ``entries`` are the pack's: an index an agent asked for by an address is
    an answer about one function and no map.
    """
    absent = NO_INDEX
    found: ProgramMap | None = None
    for entry in entries:
        if kind_of(entry) != INDEX_KIND:
            continue
        entry_id = str(getattr(entry, "id", "") or "")
        if getattr(entry, "ok", True) is False:
            absent = INDEX_FAILED.format(entry=entry_id)
            continue
        data = _answer(entry)
        if isinstance(data, Mapping) and isinstance(data.get("rows"), list):
            found = _read(entry_id, data)
        elif getattr(entry, "truncated", False) or data is None:
            absent = INDEX_NOT_KEPT.format(entry=entry_id)
    return found if found is not None else ProgramMap(absent=absent)
