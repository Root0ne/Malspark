"""The lists of texts a function builds in its frame and hands to a call.

A program that starts another one, or formats a line, puts the parts side by
side in its own stack frame and passes the address of the first and their
number. This module reads such lists from the code, for ``tools.artefact_index``:
which call is handed which texts, in what order.

* **The list.** An argument that is the address of a frame slot, in the
  argument order in force (``tools.data_texts``; on x64 the words above the
  register arguments' room too, on x86 the words at the stack pointer, up to
  :data:`ARGUMENTS_READ` in all). In a function that counts its texts, with the
  number and a capacity in the next two arguments: a pointer and a length an
  entry. In any other, with the number in the next argument, such pairs or
  pointers to terminated texts, or such pointers up to a stored null. Every
  entry is stored in the straight run that ends at the call. No other call
  stands in between, except in code that counts its texts: there the compiler
  lets no address of a slot outlive the call it is handed to, so a call that is
  handed no address at or below a slot, in a function that keeps none in
  memory, its own frame's or another's, does not write that slot. What no store
  of the run placed is no list; nor is one whose entries have another shape, or
  one with an address of the image at which no text starts. One beside which the
  code hands on a larger number than it has entries is counted, and so is one that
  something may stand behind, as in a structure (:meth:`FunctionLists._goes_on`). Three
  stores do not count there: of a register saved for the caller, of the compiler's guard
  of the stack and, on x86, of the saved chain of handlers. Not seen is, where a number
  stands beside it that equals the number of its texts, a member set by a call that was
  handed the structure itself, or by the function through an address it counts from the
  structure's start or adds to the stack or the frame pointer. Nor is a buffer behind
  the texts, with a number or a null, that is filled from its end downwards.
  An entry before the null that was not read may be a null itself (``TextList.to_null``).
* **Its shape.** Rows of structures begin as lists of texts do. A list is one for
  certain only where the frame has no room for as many rows of a wider kind
  (:meth:`FunctionLists._is_sure`); :func:`certain` says which others are stated,
  and the rest are counted. A structure that is whole with its texts and a null reads
  as a list of them: nothing in the code tells the two apart.
* **The call.** An argument on the stack is read as the call's only where the
  code shows that it is (:meth:`FunctionLists._passed`).
* **An entry** is a text (an address and its length, or an address a terminated
  text starts at), a value the code does not fix, by where it comes from
  (:class:`Made`), or ``None``: a value of which nothing is known, a text of
  which it is not certain how many bytes a character takes, or one in a writable
  section that a store of this function lies on. Any other text of a writable
  section is given as the file holds it (:class:`FileText`): code this reading
  does not see may write there.

What a value is holds on every path to the call:

* A register holds what an instruction put there up to the next write of it,
  the next call, and the next place any branch of the program leads to. The
  other side of a conditional branch not taken still has it.
* A frame slot is named by its distance from the stack pointer the function
  began with, followed through every push, pop and move of it. A path that
  arrives with another distance, and on x86 every call, since it may take its
  arguments off, begins a new count whose slots are compared with no others.
  A path that only the return of a call leads along says nothing where it
  disagrees with another: such a call does not come back, since a compiler has
  one stack height at a place.
* A value loaded from a slot that no store of the run placed is the slot's
  where exactly one store of the function touches it, or two of one value do,
  that store runs before the load on every path, and no address the function takes
  reaches it. One in its own frame reaches every slot above it up to the return address,
  and below it the next one the function puts a value of its own in
  (:meth:`FunctionLists._reaches_down`): an array is filled from its end too. Code that
  counts its texts hands an array on by its start and its length, and its addresses reach
  nothing below. One computed from another, as by an index, reaches every slot, and so does
  that of an argument on the stack. The words a call's arguments stand in are the callee's,
  and on x86 in code that counts its texts, where results come back on the stack, nothing is
  said of a slot no store of the run placed. An address below the stack pointer is of no
  slot yet: code compares it with the end of the stack. A store through a
  register that holds something unknown ends what is known of every slot of the
  run. In a function with a handler (``Image.has_handler``, on x86 one that stores in the
  chain of them) nothing is said of a slot no store of the run placed: the handler may
  have written it. Nor does a store run before what a branch of other code leads to.
* A call's results are told from what was left in a register: a text counts as
  handed to the call that made a value only where the same block put it in its
  register and used it for nothing else; what it was handed besides stands as not
  read, in its place. On x86 what a call was handed is not said, since the words
  above the stack pointer may be another call's.
* What a call left in a register is its result only where the code of the function
  it calls leaves a value of its own there on every way out
  (:meth:`ArgumentLists.callee_read`): one that saves the registers and puts them
  back made nothing. What it computed is its own, and what a call in it left where that
  function's code shows the same; what it loaded, exchanged or moved out of a vector
  register may be what it saved. One that is a straight run and calls nothing, as a
  helper that clears memory, leaves the registers it does not write as they were.
* Where paths meet, a register holds what every path brings, if it is one value, or
  one of at most :data:`CHOICES` known ones. Every path is known only where the
  branches this reading found to the place are all the program has, and where
  a call that leads there comes back, as the use of its result elsewhere shows.
* An argument of the function is a register, or a word above the return address,
  that nothing wrote since the function began. What is loaded through a register is
  told by the value the register holds, if it is a result or an argument.

A function that jumps to a computed address (a table of a switch) has places
this reading does not know, where another path may come in: nothing is said of
it. Nor of one whose bytes decode in two ways. Where a handler resumes after an
exception is not known either, and is not read as a place a branch leads to.
A word of a data section is read only where the section is not writable and the
loader puts no import's address there.

A block is read again only where a path arrives with another stack or frame
pointer, each of which can become unknown once, and once more where a value of a list
is asked for across the place it begins at. A called function is read once, and all of
them up to a bound. A store is one entry of at most :data:`ARGUMENTS_READ` lists.
"""

from __future__ import annotations

from array import array
from bisect import bisect_left, bisect_right
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace

from malspark.tools.call_sites import _LEGACY_PREFIXES, Instruction, _store_operand, decode
from malspark.tools.data_texts import _GO_ORDER, _X64_ORDER, TABLE_TEXT_CHARS, DataTexts
from malspark.tools.pe_image import Code, Image

__all__ = [
    "ARGUMENTS_READ",
    "MADE_DEEP",
    "ArgumentLists",
    "FileText",
    "FunctionLists",
    "Made",
    "TextList",
    "certain",
    "written_size",
]

# How many arguments of one call are read.
ARGUMENTS_READ = 12
# How many calls deep a value made from texts is followed.
MADE_DEEP = 3
# How many values a place may hold and still be given as one of them.
CHOICES = 3

# How many slots and places where paths meet one value is followed through, and how many
# paths may meet at one of them.
_FOLLOWED = 32
_WAYS = 16

# How much code of a called function is read for what it gives back, and of all of them.
_CALLEE_READ = 1 << 14
_CALLEES_READ = 1 << 21
# The most instructions of a callee that may leave registers alone, as one that clears memory,
# and how many are read for that in all.
_STRAIGHT = 512
_STRAIGHT_READ = 1 << 16
# No member of a structure lies further from its start: a larger displacement is an address.
_MEMBER = 1 << 16

# With more slots than this, a call that is handed an address in the frame ends them all.
_SLOTS_KEPT = 1024

# The opcodes that make a value and bring none from elsewhere: arithmetic, an address computed,
# a byte set, a part of a register widened; and those of two bytes.
_COMPUTING = frozenset(
    {0x63, 0x69, 0x6B, 0x80, 0x81, 0x82, 0x83, 0x88, 0x8A, 0x8D, 0x98, 0x99}
    | {0xC0, 0xC1, 0xD0, 0xD1, 0xD2, 0xD3, 0xF6, 0xF7, 0xFE, 0xFF}
    | set(range(0xB0, 0xC0))
)
_COMPUTING_TWO_BYTE = frozenset(
    {0x2C, 0x2D, 0x31, 0x50, 0xA2, 0xA4, 0xA5, 0xAB, 0xAC, 0xAD, 0xAF, 0xB3, 0xD7}
    | {0xB6, 0xB7, 0xB8, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF}
    | set(range(0x90, 0xA0))
    | set(range(0xC8, 0xD0))
)

# The registers code that counts its texts hands arguments in, by name, in their order.
_GO_NAMES = ("rax", "rbx", "rcx", "rdi", "rsi", "r8", "r9", "r10", "r11")

_SP, _BP = 4, 5
# The registers a called function gives back as it found them, on x86 and on x64 Windows.
_KEPT_X86 = frozenset({3, _BP, 6, 7})
_KEPT_X64 = _KEPT_X86 | {12, 13, 14, 15}
_ALL_BUT_FRAME = frozenset(range(16)) - {_SP, _BP}
_WRITABLE = 0x80000000
# Where the numbers of the vector registers begin among the registers followed.
_VECTOR = 16
# The most bytes one store of a stated width writes.
_WIDEST = 64
# Interrupts that end a program: of a failed check and of code never reached.
_STOPS = (b"\xcd\x29", b"\x0f\x0b")
# A distance below every slot.
_LOWEST = -(1 << 62)


@dataclass(frozen=True, slots=True)
class _Frame:
    """An address in the frame: ``off`` from a stack pointer named by ``base`` (0: the entry's)."""

    base: int
    off: int


@dataclass(frozen=True, slots=True)
class _Result:
    """What the call at ``call`` left in the ``place``-th register of the argument order."""

    call: int
    place: int


@dataclass(frozen=True, slots=True)
class _Loaded:
    """What the slot at ``off`` from the entry's stack pointer held for the load at ``at``."""

    off: int
    at: int


@dataclass(frozen=True, slots=True)
class _Came:
    """What a register held when the function began or, ``on_stack``, a word of its arguments."""

    place: int
    on_stack: bool = False


@dataclass(frozen=True, slots=True)
class _Met:
    """What ``register`` held at ``at``, where a block begins that one path or more leads to."""

    at: int
    register: int


@dataclass(frozen=True, slots=True)
class _Put:
    """What the instruction at ``at`` left in ``register``: one value, and not known which.

    For a load from a slot this reading does not follow, ``register`` is the slot.
    """

    at: int
    register: int


@dataclass(frozen=True, slots=True)
class _Moved:
    """An address a number was added to, which leads into what ``base`` leads to."""

    base: _Result | _Loaded | _Came | _Met


@dataclass(frozen=True, slots=True)
class _Read:
    """What the load at ``at`` read, ``off`` from the address ``base`` or one inside it."""

    base: _Result | _Loaded | _Came | _Met
    off: int
    at: int


# A value no text is read from: told apart from any other, and by where it comes from.
_Origin = _Came | _Met | _Put | _Moved | _Read
# What may be the address of something in memory that no slot and no section is.
_Base = _Result | _Loaded | _Came | _Met

# A number (an address of the image is one), or one of the others; ``None`` is unknown.
_Value = int | _Frame | _Result | _Loaded | _Origin | None


class FileText(str):
    """A text of a writable section, as the file holds it: the program may write it before."""

    __slots__ = ()


@dataclass(frozen=True, slots=True)
class Made:
    """A value the code does not fix, by where the instructions show that it comes from.

    One a call left is given as what that call was handed: texts, and other such values.
    ``None`` among the ``given`` stands for one or more arguments in a row that were not read.
    ``by`` is that call's callee, as :class:`TextList` names one, where it is certain that the
    callee left the value. Others have ``handed_in``, the argument of this function they are,
    or ``read_from``, the value whose memory they were loaded from, or are one of the
    ``given`` (``chosen``). ``key`` is the same for two places that hold the same value.

    True where a text went into it: only such a value makes a list one of texts. ``size`` is
    how much writing it out takes, each text counted by at most ``TABLE_TEXT_CHARS``
    characters: values may share the ones they are made from.
    """

    given: tuple[str | Made | None, ...]
    size: int
    by: tuple[str, int | str] | None = None
    handed_in: str = ""
    read_from: Made | None = None
    chosen: bool = False
    key: object = None
    of_text: bool = False

    def __bool__(self) -> bool:
        return self.of_text


def written_size(entries: Iterable[str | Made | None]) -> int:
    """How much writing ``entries`` out takes, by the characters of their texts and a few beside."""
    size = 0
    for entry in entries:
        if isinstance(entry, Made):
            size += entry.size
        elif entry is not None:
            size += min(len(entry), TABLE_TEXT_CHARS)
        size += 8
    return size


@dataclass(frozen=True, slots=True)
class TextList:
    """One list handed to the call at ``call`` whose target is ``callee``, both offsets.

    ``callee`` is ``(kind, value)`` as the reader of the calls names it, or
    ``None``; ``before`` are the texts among the arguments before the list, given
    as :class:`Made` gives them. ``place`` is the list's own among the arguments,
    and ``pairs`` whether its entries are a pointer and a length. ``to_null``: a
    stored null ends it, and one of its entries that is no text may be a null too
    and end it there. ``sure`` and ``counted``, whether the function counts its
    texts, are for :func:`certain`.
    """

    call: int
    callee: tuple[str, int | str] | None
    before: tuple[str | Made | None, ...]
    entries: tuple[str | Made | None, ...]
    place: int = 0
    pairs: bool = False
    to_null: bool = False
    sure: bool = False
    counted: bool = False


def certain(lists: Mapping[int, Sequence[TextList]]) -> dict[int, list[TextList]]:
    """Of the lists of every function, by its start, those that are lists of texts for certain.

    A row of structures begins as a list of texts does: ``{name, value}`` twice
    is a list of four pointers, of which a count of two covers half. So a list is
    kept where its frame has no room for such rows (``TextList.sure``). In code
    that counts its texts an argument has one type, so there one such list, handed
    to the same argument of the same callee, keeps the others too. In any other
    code a callee may take rows of any kind, as one that sorts does.
    """

    def key(one: TextList) -> tuple[object, int, bool]:
        return one.callee, one.place, one.pairs

    every = [one for found in lists.values() for one in found if one.counted and one.callee]
    kept = {key(one) for one in every if one.sure}
    return {
        start: [one for one in found if one.sure or (one.counted and key(one) in kept)]
        for start, found in lists.items()
    }


@dataclass(frozen=True, slots=True)
class _Held:
    """The entries of a list, each a value and its length, or a pointer alone where not ``pairs``.

    ``across``: its last slot, where a call lies between the store of one of them and the
    call that gets the list. ``early``: that call may have found in a register what a path
    left there before this block. ``start`` and ``behind``: its first slot and the one
    behind it, or behind the null that ends it (``to_null``); ``None`` where they are not
    counted from the entry's stack pointer but from the one ``base`` names. ``short``: the
    code hands on a larger number beside it than it has entries, or it may be the beginning
    of a structure (:meth:`FunctionLists._goes_on`).
    """

    pairs: bool
    entries: Sequence[tuple[_Value, _Value]]
    start: int | None
    behind: int
    across: int | None = None
    early: bool = False
    to_null: bool = False
    short: bool = False
    base: int = 0


@dataclass(slots=True)
class _Call:
    """What a call was handed: its arguments, which of them its block set, and its lists.

    ``loose`` are those its block set to a value this reading does not follow, and
    ``top`` the slot of the first one on the stack, where it is known.
    """

    arguments: tuple[_Value, ...]
    fresh: frozenset[int]
    loose: frozenset[int] = frozenset()
    top: int | None = None
    # By argument.
    lists: dict[int, _Held] = field(default_factory=dict)


@dataclass(slots=True)
class _Block:
    """What a run of code from one place a path comes in at does, read with the frame it has."""

    stores: list[tuple[int, int, int | None, _Value]] = field(default_factory=list)
    calls: dict[int, _Call] = field(default_factory=dict)
    # The lowest slot whose address the code takes, of its own frame and of its caller's above
    # the return address, and whether a store may lie anywhere.
    taken: int | None = None
    above: int | None = None
    # The lowest slot an address is computed from, or a store of no stated extent begins at.
    indexed: int | None = None
    unread: bool = False
    # The words of the frame that are a callee's to write at a call.
    called: set[int] = field(default_factory=set)
    # The lowest slot whose address memory may hold, and the lowest a register may still hold
    # where a path leaves.
    saved: int | None = None
    left: int | None = None
    # The slots loaded from.
    loads: set[int] = field(default_factory=set)
    # The words of the frame something is stored in, by the stack pointer they are counted from,
    # and whether that is ever anything but null; not those that only save a register of the
    # caller's or hold the compiler's guard of the stack.
    touched: dict[tuple[int, int], bool] = field(default_factory=dict)
    # By instruction, the lowest slot whose address goes where other code may write from it on,
    # and whether that is as a list: where the call or the store is, and for what a path takes
    # along, where it leaves. ``named`` are the words such an address is the very one of.
    handed: dict[int, tuple[int, bool]] = field(default_factory=dict)
    along: dict[int, tuple[int, bool]] = field(default_factory=dict)
    named: set[tuple[int, int]] = field(default_factory=set)
    # The slots a store of no stated extent begins at, by the stack pointer they are counted from,
    # and whether one ever places anything but null.
    begun: dict[tuple[int, int], bool] = field(default_factory=dict)
    # The stores at addresses of the image: the place and the width, where it is stated.
    written: list[tuple[int, int | None]] = field(default_factory=list)
    # Where each part between two transfers of control starts, and where paths leave to: from,
    # to, the frame there, and whether it is only what stands behind a call.
    parts: list[int] = field(default_factory=list)
    edges: list[tuple[int, int, _State, bool]] = field(default_factory=list)
    # By place, how many branches of this block lead there.
    branches: dict[int, int] = field(default_factory=dict)
    # Whether it returns, and whether a path leaves the function's own code.
    returns: bool = False
    outside: bool = False
    # What the registers hold on each way out of it, where that is asked for.
    ways: list[_Way] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class _Way:
    """What the registers hold where a path leaves the block at ``start`` for ``target``.

    ``target`` is ``None`` where the function returns. ``branch``: an instruction leads there,
    not the end of the block. ``behind``: only the return of the call to ``after`` does.
    """

    start: int
    target: int | None
    registers: Mapping[int, _Value]
    lost: Mapping[int, int]
    carried: frozenset[int]
    branch: bool = False
    behind: bool = False
    after: tuple[str, int] | None = None

    def get(self, register: int) -> _Value:
        found = self.registers.get(register)
        if found is not None or register in (_SP, _BP):
            return found
        if register in self.lost:
            return _Put(self.lost[register], register)
        return _Met(self.start, register) if register in self.carried else None


# The stack pointer, and the frame pointer where it holds a frame address: ``None`` where it
# may hold one that is not known, ``False`` where it holds something else.
_State = tuple[_Frame, "_Frame | bool | None"]


# A register a function gives a value back in: its start, the register, whether it counts texts.
_Given = tuple[int, int, bool]
# What a function gives back: the registers, each with those of other functions that must be
# given for it to be a value of its own; and the registers it takes an argument in.
_Summary = tuple[dict[int, frozenset[_Given]], frozenset[int]]


class ArgumentLists:
    """Reads the lists of an image's functions, one function at a time.

    ``led_to`` says whether any branch of the program leads to an offset,
    ``section`` gives the start and the bytes of the code section around one,
    ``callee`` what a call names, ``pops`` how many bytes of arguments the
    function at a start takes off the stack where it returns, and ``branches``
    how many branches of the program lead to an offset.
    """

    def __init__(
        self,
        image: Image,
        led_to: Callable[[int], bool],
        section: Callable[[int], tuple[int, Code] | None],
        callee: Callable[[int, Instruction], tuple[str, int | str] | None],
        pops: Callable[[int], int] = lambda _start: 0,
        branches: Callable[[int], int] = lambda _at: 0,
    ) -> None:
        self.image = image
        self.led_to = led_to
        self.section = section
        self.callee = callee
        self.pops = pops
        self.branches = branches
        self.imports = image.imports_by_slot()
        # The targets of calls whose result the code right behind one of them uses.
        self.returning: set[tuple[str, int]] = set()
        self.room = _CALLEES_READ
        self.straight_room = _STRAIGHT_READ
        self._alone: dict[int, frozenset[int] | None] = {}
        self._callees: dict[tuple[int, bool], _Summary] = {}
        self._gives: dict[_Given, bool] = {}

    def of(
        self, start: int, ranges: Iterable[tuple[int, int]], counted: bool
    ) -> FunctionLists | None:
        """The function at ``start`` with its code's ``ranges``; ``None`` where it has no list."""
        function = FunctionLists(self, start, ranges, counted)
        return function if function.read() and function.listing else None

    def left_alone(self, target: int) -> frozenset[int] | None:
        """The registers the function at ``target`` leaves as they are, where its code is one
        straight run that calls nothing, as a helper's that clears or copies memory; ``None``
        where it is not, or was not read."""
        if target not in self._alone:
            self._alone[target] = self._left_alone(target)
        return self._alone[target]

    def _left_alone(self, target: int) -> frozenset[int] | None:
        section = self.section(target)
        if section is None:
            return None
        at, code = target - section[0], section[1]
        written: set[int] = set()
        for _ in range(min(_STRAIGHT, self.straight_room)):
            self.straight_room -= 1
            ins = decode(code, at, self.image.is64)
            if ins is None or ins.kind != "other":
                returns = ins is not None and code[at] in (0xC2, 0xC3)
                return frozenset(range(16)) - written if returns else None
            written |= ins.writes
            at += ins.length
        return None

    def called_at(self, at: int) -> tuple[tuple[str, int | str] | None, int | None]:
        """What the call at ``at`` names, and the place it leads to where that is a function's."""
        found = self.section(at)
        ins = decode(found[1], at - found[0], self.image.is64) if found is not None else None
        callee = self.callee(at, ins) if ins is not None else None
        if ins is None or callee is None or callee[0] != "function":
            return callee, None
        return callee, at + ins.length + ins.target[1]

    def callee_read(self, target: int, counted: bool) -> tuple[frozenset[int], frozenset[int]]:
        """The registers the function at ``target`` leaves a value of its own in wherever it
        returns, and those it takes an argument in; none where its code does not show it.

        A helper that saves every register and puts them back leaves none, and what a caller
        finds in a register behind it is no result of it. In code that counts its texts a
        function puts an argument it came with into the room its caller keeps for that one: it
        takes that register, and what it gives back in it is its result, be it the same.
        """
        gives, takes = self._summary(target, counted)
        return frozenset(r for r in gives if self._is_given((target, r, counted))), takes

    def _summary(self, target: int, counted: bool) -> _Summary:
        key = target, counted
        found = self._callees.get(key)
        if found is None:
            found = self._callees[key] = {}, frozenset()
            section = self.section(target)
            if section is not None and self.room > 0:
                end = min(target + _CALLEE_READ, section[0] + len(section[1]))
                callee = FunctionLists(self, target, [(target, end)], counted)
                found = self._callees[key] = callee.summary()
                self.room -= callee.bytes_read()
        return found

    def _is_given(self, first: _Given) -> bool:
        """Whether a function leaves a value of its own in a register, where that may be what a
        call in it left there: then the function called must, and so on. Each is asked once."""
        if first in self._gives:
            return self._gives[first]
        asked = {first}
        queue = [first]
        # By value, the ones that hang on it; and those that are not given.
        hang: dict[_Given, list[_Given]] = {}
        failed: list[_Given] = []
        while queue:
            one = queue.pop()
            needs = self._summary(one[0], one[2])[0].get(one[1])
            if needs is None or any(self._gives.get(need) is False for need in needs):
                failed.append(one)
                continue
            for need in needs:
                hang.setdefault(need, []).append(one)
                if need not in asked and need not in self._gives:
                    asked.add(need)
                    queue.append(need)
        self._gives.update(dict.fromkeys(asked, True))
        while failed:
            one = failed.pop()
            if self._gives[one]:
                self._gives[one] = False
                failed += hang.get(one, ())
        return self._gives[first]

    def word(self, at: int) -> int | None:
        """The word at ``at`` of the data, where neither the program nor the loader writes it."""
        image = self.image
        section = image.section_at_rva(at)
        if section is None or section.executable or section.characteristics & _WRITABLE:
            return None
        size = 8 if image.is64 else 4
        if any(slot in self.imports for slot in range(at - size + 1, at + size)):
            return None
        offset = image.offset_of_rva(at)
        if offset is None or offset + size > section.raw_offset + section.mapped_size:
            return None
        return int.from_bytes(image.data[offset : offset + size], "little")


class FunctionLists:
    """One function: its blocks, each read with the frame every path to it agrees on."""

    def __init__(
        self,
        program: ArgumentLists,
        start: int,
        ranges: Iterable[tuple[int, int]],
        counted: bool,
    ) -> None:
        self.program = program
        self.image = program.image
        self.is64 = program.image.is64
        self.word = 8 if self.is64 else 4
        self.start = start
        self.go = counted and self.is64
        self.counted = counted
        self.order = _GO_ORDER if self.go else _X64_ORDER if self.is64 else ()
        self.begins: list[int] = []
        self.ends: list[int] = []
        for begin, end in sorted(ranges):
            if self.ends and begin <= self.ends[-1]:
                self.ends[-1] = max(end, self.ends[-1])
            else:
                self.begins.append(begin)
                self.ends.append(end)
        # By range, the block that decoded each byte: its number from 1 on, negative where the
        # byte is not the first of its instruction.
        self.read_by: dict[int, array[int]] = {}
        self.numbers: dict[int, int] = {}
        self.blocks: dict[int, _Block] = {}
        self.states: dict[int, _State] = {}
        # The blocks only a path behind a call was seen to lead to.
        self.behind: set[int] = set()
        self.fits = True
        # Whether an exception may lead to a handler: it can write a slot before the code goes on.
        self.handled = any(map(self.image.has_handler, self.begins, self.ends))
        self.calls: dict[int, _Call] = {}
        # The calls handed a list, in the order of their addresses.
        self.listing: list[int] = []
        self._stores: dict[int, list[tuple[int, int, int | None, _Value]]] = {}
        self._taken: int | None = None
        self._above: int | None = None
        self._unread = False
        self._called: set[int] = set()
        self._saved: int | None = None
        self._left: int | None = None
        self._loads: set[int] = set()
        self._touched: dict[tuple[int, int], bool] = {}
        self._named: set[tuple[int, int]] = set()
        self._named_from: set[int] = set()
        # Where the stores of no stated extent begin that place more than null, and all of them.
        self._begun: tuple[list[tuple[int, int]], list[tuple[int, int]]] = [], []
        self._written: list[tuple[int, int]] = []
        # By data section, the lowest place a store of no stated extent begins at.
        self._written_from: dict[int, int] = {}
        # The lists left out since it is not certain that the call is handed them, or them alone.
        self.unpassed = 0
        self._before: Callable[[int, int], bool] | None = None
        self._from_outside: set[int] | None = None
        self._made: dict[tuple[_Result, int], Made | None] = {}
        # Whether the blocks read note what the registers hold where a path leaves, the blocks
        # with an edge to each place, and what was found of both and of the values followed.
        self.noted = False
        self._into: dict[int, list[int]] | None = None
        self._ways_from: dict[int, list[_Way]] = {}
        self._ways_to: dict[int, list[_Way] | None] = {}
        self._behind: dict[_Value, _Value] = {}

    # Reading the blocks.

    def read(self) -> bool:
        """Read every block; whether what they say of the frame can be told."""
        self._follow([(self.start, (_Frame(0, 0), False), False)])
        if self.fits:
            self._unvisited()
        if not self.fits:
            return False
        indexed: int | None = None
        for block in self.blocks.values():
            self.calls.update(block.calls)
            self._unread |= block.unread
            self._called |= block.called
            self._saved = _lower(self._saved, block.saved)
            self._left = _lower(self._left, block.left)
            self._loads |= block.loads
            self._named |= block.named
            indexed = _lower(indexed, block.indexed)
            for word, other in block.touched.items():
                self._touched[word] = other or self._touched.get(word, False)
            for taken in (block.taken, block.above):
                if taken is not None:
                    self._exposed(taken)
            for store in block.stores:
                at, off, width, _value = store
                last = off + (width or self.word) - 1
                for place in range(off // self.word, last // self.word + 1):
                    held = self._stores.setdefault(place, [])
                    if len(held) < 3:
                        held.append(store)
                if width is None:
                    self._exposed(off)
        if indexed is not None and indexed < 0:
            self._taken = _LOWEST
        elif not self.counted:
            self._reaches_down()
        self.listing = sorted(at for at, call in self.calls.items() if call.lists)
        if self.listing:
            self._note_written()
            if not self.counted:
                self._note_structures()
        return True

    def _note_structures(self) -> None:
        """Mark the lists that may be the beginning of a structure as ``short``."""
        into = self._handed_into()
        self._named_from = {base for base, _word in self._named}
        begun = sorted({one for block in self.blocks.values() for one in block.begun.items()})
        self._begun = [at for at, other in begun if other], [at for at, _other in begun]
        for start, block in self.blocks.items():
            lowest = into.get(start)
            for at in sorted(block.calls.keys() | block.handed.keys()):
                lists = block.calls[at].lists if at in block.calls else {}
                for place, held in lists.items():
                    if self._goes_on(held, lowest):
                        lists[place] = replace(held, short=True)
                handed = block.handed.get(at)
                if handed is not None:
                    lowest = handed if lowest is None else min(lowest, handed)

    def _goes_on(self, held: _Held, handed: tuple[int, bool] | None) -> bool:
        """Whether something may stand behind a list, as the next member of a structure does.

        That is what any block stores right behind it: behind a null anything, behind the
        last of a stated number of entries anything but null. The word there is stored in
        too where its own address is ever handed on (:meth:`_Run._hands`), or one counted from
        another stack pointer, which may be its own. A store of no stated extent that begins
        inside the list may reach it as well. Behind a null it is also what an earlier call
        may have written, one that was ``handed`` an address at or below the list's
        start, unless as this list and in no register the call gives back besides.
        """
        behind = held.base, held.behind // self.word
        if behind in self._named or len(self._named_from) > (held.base in self._named_from):
            return True
        words = len(held.entries) * (1 + held.pairs) + held.to_null
        begun = self._begun[held.to_null]
        first = bisect_left(begun, (held.base, held.behind - words * self.word))
        if first < bisect_left(begun, (held.base, held.behind + self.word)):
            return True
        stored = self._touched.get(behind)
        if not held.to_null:
            return bool(stored)
        if stored is not None:
            return True
        return handed is not None and (held.start is None or handed < (held.start, True))

    def _handed_into(self) -> dict[int, tuple[int, bool]]:
        """By block, the lowest address in the frame that was handed on on a path to it.

        They are taken from the lowest on, so each edge is followed once.
        """
        edges = {start: list(block.edges) for start, block in self.blocks.items()}
        handed = [
            (lowest, start, at)
            for start, block in self.blocks.items()
            for places in (block.handed, block.along)
            for at, lowest in places.items()
        ]
        into: dict[int, tuple[int, bool]] = {}
        for lowest, start, at in sorted(handed):
            queue = [(start, at)]
            while queue:
                block, behind = queue.pop()
                while edges[block] and edges[block][-1][0] >= behind:
                    target = edges[block].pop()[1]
                    if target in edges and target not in into:
                        into[target] = lowest
                        queue.append((target, target))
        return into

    def _note_written(self) -> None:
        """Gather what the function's own stores write in the data sections."""
        for place, width in {one for block in self.blocks.values() for one in block.written}:
            if width is not None:
                self._written.append((place, width))
                continue
            section = self.image.section_at_rva(place)
            if section is not None:
                lowest = self._written_from.get(section.rva, place)
                self._written_from[section.rva] = min(lowest, place)
        self._written.sort()

    def _writes(self, place: int, size: int) -> bool:
        """Whether a store of this function lies on the ``size`` bytes at ``place``."""
        if not self._written and not self._written_from:
            return False
        section = self.image.section_at_rva(place)
        lowest = self._written_from.get(section.rva) if section is not None else None
        if lowest is not None and lowest < place + size:
            return True
        first = bisect_right(self._written, (place - _WIDEST, 0))
        for at, width in self._written[first:]:
            if at >= place + size:
                return False
            if at + width > place:
                return True
        return False

    def _exposed(self, off: int) -> None:
        """Code may write the slots from ``off`` on at places this reading does not see."""
        if off < 0:
            self._taken = _lower(self._taken, off)
        else:
            self._above = _lower(self._above, off)

    def _reaches_down(self) -> None:
        """Code that has an address may count down from it, as from the end of an array: so the
        slots below the lowest one are exposed too, down to the next that the function puts a
        value of its own in, neither null nor for a call, and that one with them."""
        if self._taken is None or self._taken == _LOWEST:
            return
        below = [
            place * self.word
            for place, stores in self._stores.items()
            if place * self.word < self._taken
            and place not in self._called
            and any(store[3] != 0 for store in stores)
        ]
        self._taken = max(below, default=self._taken)

    def _is_exposed(self, off: int) -> bool:
        """Whether such code may write the slot at ``off``.

        Nothing of the function's own reaches past its return address, which stands at 0: an
        address in its frame leads to no slot of its caller's, where its arguments are.
        """
        if off >= 0 and self._taken != _LOWEST:
            return self._above is not None
        return self._taken is not None and self._taken <= off

    def _unvisited(self) -> None:
        """Read what stands behind a return or a jump and no path leads to."""
        for begin, end in zip(self.begins, self.ends, strict=True):
            found = self.program.section(begin)
            held = self.read_by.setdefault(begin, array("i", bytes(4 * (end - begin))))
            for at in range(begin, end):
                if held[at - begin] or found is None or found[1][at - found[0]] == 0xCC:
                    continue
                if _is_padding(found[1], at - found[0]):
                    ins = decode(found[1], at - found[0], self.is64)
                    last = min(at + (ins.length if ins is not None else 1), end)
                    if not any(held[at - begin : last - begin]):
                        held[at - begin : last - begin] = array("i", [-1]) * (last - at)
                    continue
                self._follow([(at, (_Frame(at * 4 + 1, 0), None), True)])
                if not self.fits:
                    return

    def _follow(self, queue: list[tuple[int, _State, bool]]) -> None:
        """Read the blocks from each place on; one whose paths disagree is read again.

        Where the only path that disagrees is the one behind a call, the call does not come
        back: a compiler has one stack height at a place, and writes nothing between such a
        call and what another path leads to. The same holds of code no path was seen to
        reach (``behind``), whose own frame is not known.
        """
        while queue and self.fits:
            at, state, behind = queue.pop()
            known = self.states.get(at)
            if known is None or (at in self.behind and not behind):
                merged = state
            elif behind and at not in self.behind:
                continue
            else:
                merged = self._merged(at, known, state)
            if behind:
                self.behind.add(at)
            else:
                self.behind.discard(at)
            if merged == known:
                continue
            self.states[at] = merged
            block = self.blocks[at] = _Run(self, at, merged).read()
            queue.extend(
                (to, held, weak or merged[0].base == at * 4 + 1)
                for _from, to, held, weak in reversed(block.edges)
            )

    @staticmethod
    def _merged(at: int, one: _State, other: _State) -> _State:
        pointer = one[0] if one[0] == other[0] else _Frame(at * 4 + 1, 0)
        if one[1] == other[1]:
            return pointer, one[1]
        return pointer, None

    # What the blocks together say.

    def _ordered(self, first: int, second: int) -> bool:
        """Whether the instruction at ``first`` runs before the one at ``second`` on every path."""
        if self._before is None:
            self._before = self._paths()
        return self._before(first, second)

    def _paths(self) -> Callable[[int, int], bool]:
        from malspark.analysis.program_map import _dominators

        parts = sorted({p for block in self.blocks.values() for p in block.parts})
        number = {part: n + 1 for n, part in enumerate(parts)}
        after: list[list[int]] = [[] for _ in range(len(parts) + 1)]
        before: list[list[int]] = [[] for _ in range(len(parts) + 1)]

        def lead(source: int, target: int) -> None:
            after[source].append(target)
            before[target].append(source)

        entered = {self.start, *self._entered()}
        for start, block in self.blocks.items():
            for one, other in zip(block.parts, block.parts[1:], strict=False):
                lead(number[one], number[other])
            for source, target, _state, _behind in block.edges:
                if target in number:
                    lead(number[parts[bisect_right(parts, source) - 1]], number[target])
            if self.states[start][0].base == start * 4 + 1:
                entered.add(start)
        for start in sorted(entered):
            if start in number:
                lead(0, number[start])
        tree = _dominators(after, before)
        children: dict[int, list[int]] = {}
        for vertex, parent in tree.of.items():
            children.setdefault(parent, []).append(vertex)
        opened, closed = [0] * len(after), [0] * len(after)
        clock = 0
        stack = [(0, False)]
        while stack:
            vertex, done = stack.pop()
            clock += 1
            if done:
                closed[vertex] = clock
                continue
            opened[vertex] = clock
            stack.append((vertex, True))
            stack.extend((child, False) for child in children.get(vertex, ()))

        def ordered(first: int, second: int) -> bool:
            one, other = (bisect_right(parts, at) for at in (first, second))
            if one == other:
                return first < second
            return bool(opened[one]) and opened[one] < opened[other] <= closed[one]

        return ordered

    def _entered(self) -> set[int]:
        """The blocks a path of other code may come in at: a branch leads there that is not the
        function's own, or nothing that was read does."""
        if self._from_outside is None:
            own = {edge[1] for block in self.blocks.values() for edge in block.edges}
            branches: Counter[int] = Counter()
            for block in self.blocks.values():
                branches.update(block.branches)
            self._from_outside = {
                start
                for start in self.blocks
                if start != self.start
                and (start not in own or branches[start] != self.program.branches(start))
            }
        return self._from_outside

    def _settled(self, value: _Value) -> _Value:
        """The value behind one loaded from a slot or held where paths meet, where it is one.

        Where paths bring different ones, the place they meet at stands for what came of it.
        """
        if not isinstance(value, _Loaded | _Met):
            return value
        if value not in self._behind:
            self._behind[value] = self._followed(value)
        return self._behind[value]

    def _followed(self, value: _Loaded | _Met, into: bool = False) -> _Value:
        """The one value behind ``value`` on every path; with ``into`` the one address that it
        is or leads into, as where a loop goes through a list entry by entry."""
        seen: set[_Value] = set()
        ends: set[_Value] = set()
        queue: list[_Value] = [value]
        # Whether a slot two stores set is among them: it holds one value only if both are one.
        stored_twice = False
        while queue:
            one = queue.pop()
            if one in seen:
                continue
            seen.add(one)
            if len(seen) > _FOLLOWED:
                return None
            if isinstance(one, _Loaded):
                held = self._stored(one)
                stored_twice |= len(held) > 1
                queue += held
            elif isinstance(one, _Met):
                ways = self._ways(one.at)
                queue += [way.get(one.register) for way in ways or ()]
                if ways is None:
                    ends.add(one)
            elif into and isinstance(one, _Moved):
                queue.append(one.base)
            else:
                ends.add(one)
        if len(ends) == 1:
            return ends.pop()
        if stored_twice or into:
            return None
        # Back to where the paths met that brought different ones.
        last: _Value = value
        for _ in range(len(seen)):
            if isinstance(last, _Loaded):
                (last,) = self._stored(last)
            elif isinstance(last, _Met):
                before = {way.get(last.register) for way in self._ways(last.at) or ()} - {last}
                if len(before) != 1:
                    return last
                (last,) = before
        return None

    def _stored(self, value: _Loaded) -> list[_Value]:
        """What the one store of a slot put there, or each of two; an argument of the function
        where none did, and where that is not certain only which load read it."""
        unknown: list[_Value] = [_Put(value.at, value.off)]
        if value.off // self.word in self._called:
            return unknown
        if self.counted and not self.is64 and value.off < 0:
            return unknown  # a call may have given a result back in it
        if self.handled or self._unread or self._is_exposed(value.off):
            return unknown
        places = {value.off // self.word, (value.off + self.word - 1) // self.word}
        stores = {store for place in places for store in self._stores.get(place, ())}
        if not stores:
            came = self._on_stack(value.off)
            return unknown if came is None else [came]
        if len(stores) > 2 or any((s[1], s[2]) != (value.off, self.word) for s in stores):
            return unknown
        if not any(self._ordered(store[0], value.at) for store in stores):
            return unknown
        return [store[3] for store in sorted(stores, key=lambda store: store[0])]

    def _on_stack(self, off: int) -> _Value:
        """The argument a slot above the return address holds as the caller left it there."""
        number, rest = divmod(off, self.word)
        # On x64 the first four have a register each, and room here the callee may use.
        if rest or number < (5 if self.is64 else 1) or self.go or self._ways(self.start) is None:
            return None
        if self._entered():
            return None  # other code may have written it on the way
        return _Came(number, True)

    def _ways(self, at: int) -> list[_Way] | None:
        """Every path into the block at ``at``, with what the registers hold on it.

        ``None`` where one may not be seen: a branch of other code leads there, or the path
        behind a call of which the code does not show that it comes back.
        """
        if at not in self._ways_to:
            self._ways_to[at] = self._ways_seen(at)
        return self._ways_to[at]

    def _ways_seen(self, at: int) -> list[_Way] | None:
        found = []
        if at == self.start:
            came = {register: _Came(register) for register in range(16)}
            found.append(_Way(at, at, came, {}, frozenset()))
        starts = self._starts_to(at)
        if len(starts) > _WAYS:
            return None
        for start in starts:
            found += [way for way in self._ways_out(start) if way.target == at]
        if sum(way.branch for way in found) != self.program.branches(at):
            return None
        returning = self.program.returning
        if any(way.behind and way.after not in returning for way in found):
            return None
        return found if 0 < len(found) <= _WAYS else None

    def _starts_to(self, at: int) -> list[int]:
        """The blocks a path leaves for the one at ``at``."""
        if self._into is None:
            self._into = {}
            for start, block in self.blocks.items():
                for target in {edge[1] for edge in block.edges}:
                    self._into.setdefault(target, []).append(start)
        return self._into.get(at, [])

    def _ways_out(self, start: int) -> list[_Way]:
        """The ways out of the block at ``start``, which is read again to note them."""
        if start not in self._ways_from:
            self.noted = True
            self._ways_from[start] = _Run(self, start, self.states[start]).read().ways
        return self._ways_from[start]

    # What a called function gives back.

    def summary(self) -> _Summary:
        """What the function gives back and takes, for :meth:`ArgumentLists.callee_read`."""
        self._follow([(self.start, (_Frame(0, 0), False), False)])
        ending = [start for start, block in self.blocks.items() if block.returns]
        if not self.fits or not ending or any(b.outside for b in self.blocks.values()):
            return {}, frozenset()
        for block in self.blocks.values():
            for store in block.stores:
                last = store[1] + (store[2] or self.word) - 1
                for place in range(store[1] // self.word, last // self.word + 1):
                    self._stores.setdefault(place, []).append(store)
        ways = [way for start in ending for way in self._ways_out(start) if way.target is None]
        takes = self._taken_in() if self.go else set()
        gives: dict[int, frozenset[_Given]] = {}
        for register in self.order if self.go else (0,):
            needs = self._needs(ways, register) if register not in takes else frozenset()
            if needs is not None:
                gives[register] = needs
        return gives, frozenset(takes)

    def bytes_read(self) -> int:
        return sum(len(held) - held.count(0) for held in self.read_by.values())

    def _taken_in(self) -> set[int]:
        """The registers whose value at the start the function puts into its caller's frame."""
        return {
            value.register
            for block in self.blocks.values()
            for _at, off, _width, value in block.stores
            if off > 0
            and isinstance(value, _Met)
            and _Met(self.start, value.register) in (self._ends_of(value) or ())
        }

    def _needs(self, ways: list[_Way], register: int) -> frozenset[_Given] | None:
        """What must be given for the function to leave a value of its own in ``register`` on
        each of ``ways``; ``None`` where one may bring what it held when the function began."""
        needs: set[_Given] = set()
        for way in ways:
            for end in self._ends_of(way.get(register)) or [None]:
                if isinstance(end, _Result):
                    callee, target = self.program.called_at(end.call)
                    if callee is None:
                        return None
                    if target is not None:
                        needs.add((target, self.order[end.place] if self.go else 0, self.counted))
                elif end is None or isinstance(end, _Loaded | _Read):
                    return None
                elif end == _Met(self.start, register):
                    return None
                elif isinstance(end, _Put) and not self._is_computed(end.at):
                    return None
        return frozenset(needs)

    def _ends_of(self, value: _Value) -> set[_Value] | None:
        """Every value that may stand behind ``value`` in a called function, each as far as it
        can be followed; ``None`` where they are too many."""
        seen: set[_Value] = set()
        ends: set[_Value] = set()
        queue = [value]
        while queue:
            one = queue.pop()
            if one in seen:
                continue
            seen.add(one)
            if len(seen) > _FOLLOWED:
                return None
            if isinstance(one, _Loaded):
                places = {one.off // self.word, (one.off + self.word - 1) // self.word}
                stores = {store for place in places for store in self._stores.get(place, ())}
                whole = [s[3] for s in stores if (s[1], s[2]) == (one.off, self.word)]
                queue += whole
                if len(whole) < len(stores) or not stores:
                    ends.add(one)
            elif isinstance(one, _Met):
                if one.at == self.start:
                    ends.add(one)
                queue += [
                    way.get(one.register)
                    for start in self._starts_to(one.at)
                    for way in self._ways_out(start)
                    if way.target == one.at
                ]
            else:
                ends.add(one)
        return ends

    def _is_computed(self, at: int) -> bool:
        """Whether the instruction at ``at`` makes a value of its own: an arithmetic one, one
        that sets or widens a part of a register. A move, a load of a whole word, an exchange or
        a choice may bring back what was saved, and so does one that changes nothing: a null
        added, a register joined with itself."""
        found = self.program.section(at)
        ins = decode(found[1], at - found[0], self.is64) if found is not None else None
        if found is None or ins is None or not ins.writes:
            return False
        code, i = found[1], at - found[0]
        end = i + ins.length
        while code[i] in _LEGACY_PREFIXES or (self.is64 and 0x40 <= code[i] <= 0x4F):
            i += 1
        op = code[i]
        if op == 0x0F:
            return code[i + 1] in _COMPUTING_TWO_BYTE
        modrm = code[i + 1]
        kind = (op if op < 0x40 else modrm) >> 3 & 7
        if op in (0x80, 0x81, 0x82, 0x83) or (op < 0x40 and op & 7 in (4, 5)):
            size = 1 if op in (0x80, 0x82, 0x83) or not op & 1 else min(4, end - i - 1)
            number = int.from_bytes(code[end - size : end], "little", signed=True)
            return number != (-1 if kind == 4 else 0)
        if op < 0x40 and kind in (1, 4) and modrm >> 6 == 3:
            return modrm >> 3 & 7 != modrm & 7
        if op == 0x8D and modrm >> 6 < 2 and (modrm >> 6 or modrm & 7 != 5):
            # An address in a register alone: a move.
            direct = modrm & 7 != 4 or code[i + 2] >> 3 & 7 == 4
            return not direct or (modrm >> 6 == 1 and code[end - 1] != 0)
        return op < 0x50 or op in _COMPUTING

    def lists(self, texts: DataTexts) -> list[TextList]:
        """The lists that hold a text, or a value made from one, in the order of their calls."""
        found = []
        for at in self.listing:
            call = self.calls[at]
            for place in sorted(call.lists):
                held = call.lists[place]
                entries = self._entries(texts, held, 0)
                if entries is None:
                    continue
                known = [entry for entry in entries if entry]
                if not known or not any(isinstance(e, Made) or e.strip() for e in known):
                    continue
                callee, passed = self._passed(at, call)
                if place >= passed or held.short:
                    self.unpassed += 1
                    continue
                # On x64 a number with a fraction before the list leaves its register unset.
                set_here = call.fresh if self.is64 and not self.go else None
                width = self._width_of(texts, held)
                before = self._handed(texts, call, range(place), set_here, width=width, sure=True)
                if len(entries) == 1 and not any(before):
                    behind = range(place + 1 + self.counted, passed)
                    if not any(self._handed(texts, call, behind, call.fresh)):
                        continue
                found.append(
                    TextList(
                        at,
                        callee,
                        tuple(before),
                        tuple(entries),
                        place,
                        held.pairs,
                        held.to_null and not all(isinstance(e, str) for e in entries),
                        self._is_sure(held, entries),
                        self.counted,
                    )
                )
        return found

    def _is_sure(self, held: _Held, entries: Sequence[str | Made | None]) -> bool:
        """Whether the frame has no room for a row of something wider in each entry's place.

        A row that begins as an entry does and holds more is a word wider at least. Of a
        pointer and a length that is three words, and twice the entry where the second entry
        was read: in rows of three words a pointer stands where its length does. An array of
        the function's own ends below its return address; one in its caller's frame, an
        argument handed by value, has no such bound.
        """
        if held.start is None or held.start >= 0:
            return False
        size = held.behind - held.start
        wider = size // 2 if held.pairs and not any(entries[1:2]) else size
        return held.behind + wider > 0

    def _passed(self, at: int, call: _Call) -> tuple[tuple[str, int | str] | None, int]:
        """What the call at ``at`` names, and how many of the arguments read it is handed.

        A word on the stack may be the function's own, or stand there for a later call.
        It is this call's in code that counts its texts, where the words at the stack
        pointer are only ever arguments; on x64 where the block set every register that
        comes before it and the function loads it nowhere; on x86 as far as the callee
        or the code right behind the call takes it off again.
        """
        found = self.program.section(at)
        ins = decode(found[1], at - found[0], self.is64) if found is not None else None
        callee = self.program.callee(at, ins) if ins is not None else None
        registers, number = len(self.order), len(call.arguments)
        if self.counted or number <= registers:
            return callee, number
        if self.is64:
            slots = range(call.top or 0, (call.top or 0) + 8 * (number - registers), 8)
            own = call.top is None or len(call.fresh | call.loose) < registers
            return callee, registers if own or not self._loads.isdisjoint(slots) else number
        off = 0
        if callee is not None and callee[0] == "function":
            off = self.program.pops(int(callee[1]))
        if not off and found is not None and ins is not None:
            off = _taken_off(found[1], at - found[0] + ins.length)
        return callee, min(number, off // self.word)

    def _place(self, value: _Value) -> int | None:
        """The offset from the image base of a number that is an address of the image."""
        if not isinstance(value, int):
            return None
        place = value - self.image.image_base
        return place if 0 < place < self.image.size_of_image else None

    def _entries(self, texts: DataTexts, held: _Held, deep: int) -> list[str | Made | None] | None:
        """The entries of a list; ``None`` where one has another shape than an entry has, or
        where a call before the one that gets it may have written one."""
        reached = _lower(self._saved, self._left if held.early else None)
        if held.across is not None:
            if reached is not None and reached <= held.across:
                return None
            if held.start is not None and held.start // self.word in self._called:
                return None
        pairs = held.pairs
        width = self._width_of(texts, held)
        out: list[str | Made | None] = []
        for first, second in held.entries:
            value, length = self._settled(first), self._settled(second)
            place = self._place(value)
            if isinstance(value, int) and value and place is None:
                return None
            if pairs:
                if isinstance(length, _Frame):
                    return None
                if isinstance(length, int) and length > len(self.image.data):
                    return None
            elif place is not None and not texts.starts(place):
                # An address of something else: these are the members of an object.
                return None
            entry = self._entry(texts, value, length, pairs, deep, width)
            unread = entry is None or isinstance(entry, Made)
            if unread and pairs and not self.counted and place is not None:
                if isinstance(length, int) and texts.cut(place, length, False) is None:
                    # A number beside it that is not its length: a name and something else.
                    return None
            out.append(entry)
        return out

    def _width_of(self, texts: DataTexts, held: _Held) -> int | None:
        """How many bytes a character of a list's terminated texts takes, where one shows it."""
        if held.pairs:
            return None
        widths = set()
        for value, _length in held.entries:
            place = self._place(self._settled(value))
            if place is not None:
                widths.add(texts.width(place))
        widths.discard(None)
        return widths.pop() if len(widths) == 1 else None

    def _entry(
        self,
        texts: DataTexts,
        value: _Value,
        length: _Value,
        pairs: bool,
        deep: int,
        width: int | None = None,
    ) -> str | Made | None:
        if isinstance(value, _Result):
            if pairs and length != _Result(value.call, value.place + 1):
                return None
            return self._made_by(texts, value, deep) if pairs or not value.place else None
        if pairs and length == 0 and isinstance(value, int):
            return ""
        place = self._place(value)
        if place is None:
            return self._origin(texts, value, length, pairs, deep, width)
        if pairs and self.counted and isinstance(length, _Result | _Origin):
            # A value of any type: the address of what says its type, and that of the value.
            typed = b"\0" in self._bytes_at(place, self.word)
            return self._entry(texts, length, None, False, deep) if typed else None
        if pairs:
            found = texts.cut(place, length, self.counted) if isinstance(length, int) else None
        else:
            found = texts.ended(place, width)
        if found:
            size = length if pairs and isinstance(length, int) else 2 * len(found) + 2
            if self._writes(place, size):
                return None
            section = self.image.section_at_rva(place)
            if section is not None and section.characteristics & _WRITABLE:
                return FileText(found)
        return found

    def _bytes_at(self, place: int, size: int) -> bytes:
        offset = self.image.offset_of_rva(place)
        return b"" if offset is None else bytes(self.image.data[offset : offset + size])

    def _made_by(self, texts: DataTexts, value: _Result, deep: int) -> Made | None:
        """What the call that left ``value`` was handed and what was called; ``None`` where
        neither is known, or where a function of the file may not have left it."""
        key = value, deep
        if key in self._made:
            return self._made[key]
        self._made[key] = None
        call = self.calls.get(value.call)
        callee, target = self.program.called_at(value.call)
        taken: frozenset[int] = frozenset()
        if target is not None:
            gives, taken = self.program.callee_read(target, self.counted)
            if (self.order[value.place] if self.go else 0) not in gives:
                return None
        given: list[str | Made | None] = []
        if call is not None and deep < MADE_DEEP and self.is64:
            # A result the call before left in a register goes on to a callee that takes it.
            results = {
                n
                for n, held in enumerate(call.arguments[: len(self.order)])
                if isinstance(held, _Result) and self.order[n] in taken
            }
            places = range(len(call.arguments))
            given = self._handed(texts, call, places, call.fresh | results, deep + 1)
        if any(given) or callee is not None:
            if all(map(_is_gap, given)):
                given = []
            self._made[key] = Made(
                tuple(given), written_size(given) + 8, callee, key=value, of_text=any(given)
            )
        return self._made[key]

    def _origin(
        self,
        texts: DataTexts,
        value: _Value,
        length: _Value,
        pairs: bool,
        deep: int,
        width: int | None = None,
    ) -> Made | None:
        """Where a value that is no text comes from, with its ``length`` in ``pairs``, as far
        as the code shows it; else only what tells it from another."""
        if not isinstance(value, _Origin) or (pairs and not isinstance(length, int | _Origin)):
            return None
        if isinstance(value, _Moved) or isinstance(length, _Moved):
            return None  # by any number: two of them need not be the same
        key = (value, length) if pairs else value
        nothing = Made((), 8, key=key)
        if isinstance(value, _Came):
            beside = not pairs or length == _Came(value.place + 1, value.on_stack)
            if self.go:
                # The registers of its arguments have no order of their own numbers.
                at = self.order.index(value.place) if value.place in self.order else -1
                after = self.order[at + 1 : at + 2]
                beside = at >= 0 and (not pairs or (bool(after) and length == _Came(after[0])))
            return replace(nothing, handed_in=self._argument(value)) if beside else nothing
        if isinstance(value, _Read):
            if pairs and not (
                isinstance(length, _Read)
                and (length.base, length.off) == (value.base, value.off + self.word)
            ):
                return nothing
            base: _Value = value.base
            if isinstance(base, _Loaded | _Met):
                base = self._followed(base, into=True)
            held = None
            if isinstance(base, _Result | _Came):
                held = self._entry(texts, base, None, False, deep)
            if not isinstance(held, Made) or not (held.by or held.handed_in):
                return nothing
            held = replace(held, given=(), of_text=False, size=8)
            return replace(nothing, read_from=held, size=16)
        if isinstance(value, _Met):
            chosen = self._one_of(texts, value, length, pairs, deep, width)
            if chosen:
                size = written_size(chosen) + 8
                return Made(tuple(chosen), size, chosen=True, key=key, of_text=any(chosen))
        return nothing

    def _argument(self, value: _Came) -> str:
        """Which argument of the function ``value`` is."""
        if value.on_stack:
            return f"argument {value.place}" + ("" if self.is64 else " on the stack")
        if self.go:
            return _GO_NAMES[self.order.index(value.place)]
        if self.is64 and value.place in self.order:
            return f"argument {self.order.index(value.place) + 1}"
        return ""

    def _one_of(
        self,
        texts: DataTexts,
        value: _Met,
        length: _Value,
        pairs: bool,
        deep: int,
        width: int | None,
    ) -> list[str | Made | None]:
        """The values that paths bring to where they meet, each of them known; none where one
        is not, or where there are more than ``CHOICES``."""
        found: list[str | Made | None] = []
        seen: set[tuple[_Value, _Value]] = set()
        queue: list[tuple[_Value, _Value]] = [(value, length)]
        while queue:
            one, beside = (self._settled(held) for held in queue.pop())
            if (one, beside) in seen:
                continue
            seen.add((one, beside))
            if len(seen) > _FOLLOWED:
                return []
            if isinstance(one, _Met):
                ways = self._ways(one.at)
                met = beside if isinstance(beside, _Met) and beside.at == one.at else None
                if ways is None or (pairs and met is None and not isinstance(beside, int)):
                    return []
                queue += [
                    (way.get(one.register), way.get(met.register) if met is not None else beside)
                    for way in reversed(ways)
                ]
                continue
            entry = self._entry(texts, one, beside, pairs, deep, width)
            if _is_gap(entry):
                return []
            if entry not in found:
                found.append(entry)
            if len(found) > CHOICES:
                return []
        return found if len(found) > 1 else []

    def _handed(
        self,
        texts: DataTexts,
        call: _Call,
        places: range,
        fresh: frozenset[int] | None,
        deep: int = MADE_DEEP,
        width: int | None = None,
        sure: bool = False,
    ) -> list[str | Made | None]:
        """The texts among the arguments at ``places``, with ``fresh`` only the ones it holds.

        Those of a list among them, and values made from texts, up to ``MADE_DEEP`` deep, and
        where another value comes from. Arguments in a row of which not even that is known are
        one ``None``: those before a text the
        call was handed, since a later argument never comes without the earlier ones, and
        those behind the last text that the block set for the call, or, with ``sure``, all
        of them. A number, and in code that counts its texts an address with no length
        beside it, is read and no text.
        """
        out: list[str | Made | None] = []
        # The arguments since the last text that gave none, each by where it comes from, and
        # how many of them there are up to the last one the block set.
        unread: list[Made | None] = []
        set_here = 0

        def put(number: int) -> None:
            for one in unread[:number]:
                if one is not None or not out or out[-1] is not None:
                    out.append(one)

        place = places.start
        while place < places.stop:
            here = place
            place += 1
            if fresh is not None and here not in fresh:
                unread.append(None)
                if here in call.loose:
                    set_here = len(unread)
                continue
            value = self._settled(call.arguments[here])
            found: list[str | Made | None] = []
            origin: Made | None = None
            if deep < MADE_DEEP and here in call.lists and not call.lists[here].short:
                found = self._entries(texts, call.lists[here], deep) or []
                if call.lists[here].to_null:
                    found = _to_the_first_null(found)
                place += self.counted
            elif not self.counted or here + 1 < places.stop:
                length = self._settled(call.arguments[here + 1]) if self.counted else None
                one = None
                if self.counted or not isinstance(value, _Result) or not value.place:
                    one = self._entry(texts, value, length, self.counted, deep, width)
                if isinstance(one, Made) and not one:
                    origin, one = one, None
                if one is None and not self.counted and here + 1 < places.stop:
                    # Code that does not count its texts may still hand on one with its length.
                    length = self._settled(call.arguments[here + 1])
                    if isinstance(length, int) and length:
                        one = self._entry(texts, value, length, True, deep)
                        one = one or None
                if one:
                    found = [one]
                    place += self.counted
            if any(found):
                if _is_gap(found[0]):
                    while unread and unread[-1] is None:
                        unread.pop()
                put(len(unread))
                out += found
                unread, set_here = [], 0
            elif not _is_gap(origin):
                unread.append(origin)
                set_here = len(unread)
                place += self.counted
                # The further words of what one call gave back, as a structure has them.
                while (
                    self.go
                    and isinstance(value, _Result)
                    and place < places.stop
                    and call.arguments[place] == _Result(value.call, value.place + place - here)
                ):
                    place += 1
            elif self._is_unread(call, here, value, places.stop):
                unread.append(None)
                set_here = len(unread)
        put(len(unread) if sure else set_here)
        return out

    def _is_unread(self, call: _Call, here: int, value: _Value, stop: int) -> bool:
        """Whether an argument that gave no text may have been one."""
        if value is None or isinstance(value, _Result | _Origin) or here in call.lists:
            return True
        leads = isinstance(value, _Frame) or self._place(value) is not None
        if not leads or not self.counted or here + 1 >= stop:
            return leads and not self.counted
        length = self._settled(call.arguments[here + 1])
        if not isinstance(length, int):
            return length is None or isinstance(length, _Origin)
        return 0 < length < len(self.image.data) and self._place(length) is None


def _is_gap(entry: str | Made | None) -> bool:
    """Whether an entry says nothing but that there is one."""
    if isinstance(entry, Made):
        return not (entry.given or entry.by or entry.handed_in) and entry.read_from is None
    return entry is None


def _to_the_first_null(entries: list[str | Made | None]) -> list[str | Made | None]:
    """What a null-ended list hands on for certain: its entries behind one that is no text,
    which may be a null, are not read."""
    for n, entry in enumerate(entries[:-1]):
        if not isinstance(entry, str):
            return [*entries[: n + 1], *([] if _is_gap(entry) else [None])]
    return entries


def _taken_off(code: Code, i: int) -> int:
    """How many bytes the x86 code at ``i``, right behind a call, takes off the stack."""
    behind = bytes(code[i : i + ARGUMENTS_READ])
    if behind[:2] in (b"\x81\xc4", b"\x83\xc4"):
        size = 1 if behind[0] == 0x83 else 4
        return max(0, int.from_bytes(behind[2 : 2 + size], "little", signed=True))
    # Pops into a register the call left nothing in.
    return 4 * (len(behind) - len(behind.lstrip(b"\x59")))


def _lower(one: int | None, other: int | None) -> int | None:
    """The lower of two slots, either of which there may not be."""
    return other if one is None else one if other is None else min(one, other)


def _is_padding(code: Code, i: int) -> bool:
    """Whether the instruction at ``i`` is a no-operation compilers fill with."""
    while i < len(code) and code[i] in (0x66, 0x2E):
        i += 1
    return bytes(code[i : i + 1]) == b"\x90" or bytes(code[i : i + 2]) == b"\x0f\x1f"


class _Run:
    """Reads one block: from a place paths come in at to the next, or to where it ends."""

    def __init__(self, function: FunctionLists, start: int, state: _State) -> None:
        self.function = function
        self.start = start
        self.is64 = function.is64
        self.word = function.word
        self.pointer, self.base = state
        self.registers: dict[int, _Value] = {}
        # The registers this part of the block set and has used for nothing since.
        self.fresh: set[int] = set()
        # Those it set to a value that is not followed.
        self.loose: set[int] = set()
        # Where each register was last set to such a value, and the registers that hold what
        # they held when the block began.
        self.lost: dict[int, int] = {}
        self.carried = _ALL_BUT_FRAME
        # The last call, and what its instruction names.
        self.last: tuple[int, tuple[str, int]] | None = None
        # By vector register, the two words it holds.
        self.vectors: dict[int, tuple[_Value, _Value]] = {}
        # What the run's stores placed, by the stack pointer the slots are counted from.
        self.slots: dict[int, dict[int, tuple[_Value, int]]] = {}
        # The registers that still hold what the caller left in them for certain, and those that
        # hold the compiler's guard of the stack.
        kept = _KEPT_X64 if self.is64 else _KEPT_X86
        self.untouched = set(kept) if start == function.start else set()
        self.guards: set[int] = set()
        # The addresses of the frame put in memory since the last call, by slot, and those that
        # went where this reading does not follow them.
        self.away: dict[_Frame, _Frame] = {}
        self.gone: set[_Frame] = set()
        # The calls read so far: a slot holds its value and how many there were when it got it.
        self.run = 0
        self.block = _Block(parts=[start])

    def read(self) -> _Block:
        function = self.function
        index = bisect_right(function.begins, self.start) - 1
        found = function.program.section(self.start)
        if index < 0 or self.start >= function.ends[index] or found is None:
            # A path that leaves the function's own code says nothing here.
            return self.block
        base, code = found
        begin, end = function.begins[index], function.ends[index]
        held = function.read_by.get(begin)
        if held is None:
            held = function.read_by[begin] = array("i", bytes(4 * (end - begin)))
        mine = function.numbers.setdefault(self.start, len(function.numbers) + 1)
        at = last = self.start
        # Whether nothing but padding stands between here and a call.
        behind = False
        while at < end:
            if at != self.start and function.program.led_to(at):
                self._leave(last, at, behind, branch=False)
                return self.block
            if at > self.start and self.block.edges and self.block.edges[-1][0] == last:
                self.block.parts.append(at)
            ins = decode(code, at - base, self.is64)
            if ins is None:
                function.fits = False
                return self.block
            after = at + ins.length
            for byte in range(at, min(after, end)):
                number = mine if byte == at else -mine
                if held[byte - begin] not in (0, number):
                    # Two paths meet here and no branch leads here: the bytes decode in two ways.
                    function.fits = False
                    return self.block
                held[byte - begin] = number
            behind = ins.kind == "call" or (behind and _is_padding(code, at - base))
            if ins.kind == "call":
                self._call(at, ins)
            elif ins.kind == "stop":
                self._here = at
                for register in ins.writes:
                    self._forget(register)
                kind, value = ins.target
                if kind in ("jump", "branch"):
                    self._leave(at, after + value)
                elif self._computed(code, at - base):
                    function.fits = False
                else:
                    self._ends(code, at - base)
                if kind != "branch":
                    return self.block
                self.fresh.clear()
                self.loose.clear()
            else:
                self._step(code, at - base, at, ins)
            last, at = at, after
        self.block.outside = True
        return self.block

    def _ends(self, code: Code, i: int) -> None:
        """The path ends: where the function returns, where it stops, or in other code."""
        while code[i] in _LEGACY_PREFIXES:
            i += 1
        if code[i] in (0xC2, 0xC3):
            self.block.returns = True
            self._notes(None)
        elif code[i] not in (0xCC, 0xF4) and bytes(code[i : i + 2]) not in _STOPS:
            self.block.outside = True

    def _notes(self, target: int | None, branch: bool = False, behind: bool = False) -> None:
        """Note what the registers hold on this way out, where that is asked for."""
        if self.function.noted:
            after = self.last[1] if self.last is not None else None
            held = dict(self.registers), dict(self.lost), self.carried
            self.block.ways.append(_Way(self.start, target, *held, branch, behind, after))

    def _leave(self, at: int, target: int, behind: bool = False, branch: bool = True) -> None:
        self.gone.update(self.away.values())
        self.away.clear()
        for value in (*self._held(), *self.gone):
            self._hands(self.block.along, at, value)
        self._keeps_lowest()
        lowest = self._lowest_held()
        if lowest is not None:
            self.block.left = _lower(self.block.left, lowest.off if lowest.base == 0 else _LOWEST)
        index = bisect_right(self.function.begins, target) - 1
        if index >= 0 and target < self.function.ends[index]:
            self.block.edges.append((at, target, (self.pointer, self.base), behind))
            if branch:
                self.block.branches[target] = self.block.branches.get(target, 0) + 1
            self._notes(target, branch, behind)
        else:
            self.block.outside = True

    def _computed(self, code: Code, i: int) -> bool:
        """Whether a jump goes to an address it computes, not through a slot of the image."""
        while code[i] in _LEGACY_PREFIXES or (self.is64 and 0x40 <= code[i] <= 0x4F):
            i += 1
        return code[i] == 0xFF and (code[i + 1] >> 3) & 7 in (4, 5) and code[i + 1] & 0xC7 != 5

    # Registers and slots.

    def _changes(self, register: int) -> None:
        self.untouched.discard(register)
        self.guards.discard(register)

    def _forget(self, register: int) -> None:
        self._changes(register)
        self.registers.pop(register, None)
        self.lost[register] = self._here
        self.fresh.discard(register)

    def _set(self, register: int, value: _Value) -> None:
        """A register gets a value."""
        self._changes(register)
        if register == _SP:
            if not isinstance(value, _Frame):
                return self._lost()
            before, self.pointer = self.pointer, value
            for other, held in list(self.registers.items()):
                if isinstance(held, _Frame) and held.base == value.base:
                    if held.off < before.off and held != value:
                        # Computed before there was a slot there: a bound of the stack.
                        self._forget(other)
                    else:
                        self._takes(held)
        elif register == _BP:
            self.base = value if isinstance(value, _Frame) else False
            self.registers[_BP] = None if isinstance(value, _Frame) else value
        elif value is None:
            self._forget(register)
            self.loose.add(register)
        else:
            if isinstance(value, _Frame):
                self._takes(value)
            self.registers[register] = value
            self.fresh.add(register)
            self.loose.discard(register)
        return None

    def _put_back(self, register: int, value: _Value) -> None:
        """A register gets what a slot holds; the frame pointer, a frame's address or not."""
        self._set(register, value)
        if register == _BP and not isinstance(value, _Frame):
            self.base = None

    def _forget_base(self) -> None:
        """The frame pointer gets a value that is not followed: an address of the frame still,
        for all that is known, where it held one."""
        framed = self.base is not False
        self._set(_BP, None)
        if framed:
            self.base = None

    def _get(self, register: int) -> _Value:
        if register == _SP:
            return self.pointer
        if register == _BP and self.base is not False:
            return self.base or None
        found = self.registers.get(register)
        if found is not None or register == _BP:
            return found
        if register in self.lost:
            return _Put(self.lost[register], register)
        return _Met(self.start, register) if register in self.carried else None

    def _uses(self, register: int, value: _Value) -> None:
        """The code puts what ``register`` holds elsewhere: it is no argument, and a call whose
        result it is comes back."""
        self.fresh.discard(register)
        if isinstance(value, _Result) and self.last is not None and self.last[0] == value.call:
            self.function.program.returning.add(self.last[1])

    def _lost(self) -> None:
        """The stack pointer moved by an amount the code does not state."""
        self.pointer = _Frame(self._here * 4 + 2, 0)

    def _held(self) -> list[_Frame]:
        """The addresses of the frame that registers hold."""
        return [value for value in self.registers.values() if isinstance(value, _Frame)]

    def _hands(
        self, into: dict[int, tuple[int, bool]], at: int, place: _Frame, listed: bool = False
    ) -> None:
        """The address of a slot goes at ``at`` where other code may write from it on.

        That is what a call is handed, on the stack or in any register it may be read from,
        and what a register the callee gives back, or memory, still holds there: a later
        call may be handed it out of sight. So it is with what registers and memory hold
        where a path leaves, and with a store from a slot on of no stated extent.
        """
        if place.base == -1:
            into[at] = _LOWEST, False
            return
        if place.base == self.pointer.base and place.off < self.pointer.off:
            return
        one = place.off if place.base == 0 else _LOWEST, listed
        into[at] = min(into.get(at, one), one)
        self.block.named.add((place.base, place.off // self.word))

    def _loses(self, value: _Value, register: int | None = None) -> None:
        """What is computed from an address of the frame is one too, and is not followed.

        From the stack or the frame pointer (``register``) it may be of any slot.
        """
        if isinstance(value, _Frame):
            value = _Frame(-1, 0) if register in (_SP, _BP) else value
            self.gone.add(value)
            self._counts_from(value)

    def _counts_from(self, place: _Frame) -> None:
        """An address computed from that of ``place`` may be of any slot, those below it too."""
        if place.base == 0:
            self.block.indexed = _lower(self.block.indexed, place.off)

    def _keeps_lowest(self) -> None:
        """Of the addresses that went out of sight and are noted, the lowest goes on."""
        if self.gone:
            self.gone = {min(self.gone, key=lambda one: one.off if one.base == 0 else _LOWEST)}

    def _fills(self, where: _Value, displacement: int = 0, other: bool = True) -> None:
        """A store of no stated extent, of ``other`` than null, begins at ``displacement`` from
        ``where``, or from there on."""
        if isinstance(where, _Frame):
            if where.base != -1:
                where = _Frame(where.base, where.off + displacement)
                begun, place = self.block.begun, (where.base, where.off)
                begun[place] = other or begun.get(place, False)
                self._counts_from(where)
            self._hands(self.block.handed, self._here, where)

    def _lowest_held(self) -> _Frame | None:
        """The lowest address of a slot there is that a register holds."""
        held = [
            value
            for value in self.registers.values()
            if isinstance(value, _Frame)
            and (value.base != self.pointer.base or value.off >= self.pointer.off)
        ]
        if len({value.base for value in held}) > 1:
            return _Frame(-1, 0)
        return min(held, key=lambda value: value.off) if held else None

    def _reached_by_call(self) -> None:
        """Forget the slots the call may write: all, or in code that counts its texts those
        from the lowest one on whose address a register holds."""
        lowest = self._lowest_held()
        if not self.function.go:
            return self.slots.clear()
        if lowest is None:
            return None
        held = self.slots.get(lowest.base, {})
        if lowest.base == -1 or len(self.slots) > 1 or len(held) > _SLOTS_KEPT:
            return self.slots.clear()
        for off in [off for off in held if off > lowest.off - self.word]:
            del held[off]
        return None

    def _saves(self, place: _Frame | None) -> None:
        """An address of the frame, or one computed from it, stays where a call may find it."""
        if place is not None:
            self.block.saved = _lower(self.block.saved, place.off if place.base == 0 else _LOWEST)

    def _takes(self, place: _Frame, onwards: bool = False) -> None:
        """The code has the address of a slot; one below the stack pointer is of none yet, but
        with ``onwards``, an index added, it may be of the ones above."""
        if place.base == self.pointer.base and place.off < self.pointer.off:
            if not onwards:
                return
            place = self.pointer
        off = place.off if place.base == 0 else _LOWEST
        if off < 0:
            self.block.taken = _lower(self.block.taken, off)
        else:
            self.block.above = _lower(self.block.above, off)

    def _shares_frame(self) -> None:
        """The frame pointer goes where a call may find it: every slot can be reached by it."""
        self.block.taken = self.block.saved = _LOWEST

    def _sweeps(self, where: _Value, displacement: int = 0) -> None:
        """A store of no stated extent in the data begins at ``where``, or from there on."""
        if where is None or isinstance(where, int | _Origin):
            # Beside a register that is not followed, the displacement may be a table's address.
            at = self.function._place((where if isinstance(where, int) else 0) + displacement)
            if at is not None:
                self.block.written.append((at, None))

    def _store(
        self,
        place: _Frame,
        width: int | None,
        value: _Value,
        pushed: bool = False,
        source: int | None = None,
    ) -> None:
        """A store in the frame, of the register ``source`` where it is one's whole word."""
        slots = self.slots
        if not pushed:
            for base in [base for base in slots if base != place.base]:
                del slots[base]
            if place.base:
                self.block.unread = True
        held = slots.setdefault(place.base, {})
        if width is None or width > _WIDEST:
            held.clear()
        elif held:
            for off in range(place.off - self.word + 1, place.off + width):
                held.pop(off, None)
        self.away.pop(place, None)
        if width == self.word:
            held[place.off] = value, self.run
            # The stack pointer put aside is for a handler, not for a call.
            if isinstance(value, _Frame) and (pushed or source != _SP):
                self.away[place] = value
            if isinstance(value, _Frame) and not (self.function.counted and value == self.base):
                self._saves(value)
        saves = source in self.guards or (pushed and source in self.untouched)
        if width is not None and width <= _WIDEST and not saves:
            last = place.off + width - 1
            touched = self.block.touched
            for word in range(place.off // self.word, last // self.word + 1):
                touched[place.base, word] = value != 0 or touched.get((place.base, word), False)
        if place.base == 0:
            self.block.stores.append((self._here, place.off, width, value))

    def _slot(self, place: _Frame) -> _Value:
        found = self.slots.get(place.base, {}).get(place.off)
        if found is not None and found[1] == self.run:
            return found[0]
        if place.base == 0 and not (self.pointer.base == 0 and place.off < self.pointer.off):
            return _Loaded(place.off, self._here)
        return None

    # One instruction.

    _here = 0

    def _operand(
        self, code: Code, i: int, rex: int, after: int
    ) -> tuple[_Value, int, bool, int | None]:
        """``(base's value, displacement, index, base register)`` of the memory operand at ``i``.

        One at an address the instruction states has that number and no base.
        """
        mod, rm = code[i] >> 6, code[i] & 7
        i += 1
        base = rm | ((rex & 1) << 3)
        index = False
        if rm == 4:
            sib = code[i]
            i += 1
            index = (sib >> 3) & 7 != 4 or bool(rex & 2)
            base = (sib & 7) | ((rex & 1) << 3)
            if mod == 0 and sib & 7 == 5:
                return int.from_bytes(code[i : i + 4], "little"), 0, index, None
        elif mod == 0 and rm == 5:
            stated = int.from_bytes(code[i : i + 4], "little", signed=self.is64)
            if self.is64:
                stated += after + self.function.image.image_base
            return stated, 0, index, None
        size = (0, 1, 4)[mod]
        displacement = int.from_bytes(code[i : i + size], "little", signed=True)
        return self._get(base), displacement, index, base

    def _written(
        self,
        code: Code,
        at: int,
        after: int,
        value: tuple[_Value, ...],
        exact: int,
        source: int | None = None,
    ) -> None:
        """What the store at ``at`` does to the frame; ``value`` are the words it places."""
        found = _store_operand(code, at)
        if found is None or found[0] >= len(code) or code[found[0]] >> 6 == 3:
            return
        i, rex, width = found
        where, displacement, index, base = self._operand(code, i, rex, after)
        if not isinstance(where, _Frame):
            if value == (None,):
                # An exchange, or a value this reading takes no part of.
                value = (self._get(((code[i] >> 3) & 7) | (((rex >> 2) & 1) << 3)),)
            for one in value:
                if isinstance(one, _Frame):
                    self._saves(one)
                    self._loses(one)
            if index and base is not None:
                # The address may be in the other register.
                for one in self._held():
                    self._hands(self.block.handed, self._here, one)
                self._fills(self._get(((code[i + 1] >> 3) & 7) | (rex & 2) << 2), displacement)
            if index or not isinstance(where, int):
                # Or be one that was computed from an address of the frame.
                for one in self.gone:
                    self._hands(self.block.handed, self._here, one)
                    self._fills(one, displacement)
                self._keeps_lowest()
            if index or width is None or not isinstance(where, int):
                self._sweeps(where, displacement)
            else:
                at_data = self.function._place(where + displacement)
                if at_data is not None:
                    self.block.written.append((at_data, max(width, exact)))
            if base is None:
                return
            if base == _BP and self.base is None:
                self.block.unread = True
            if not isinstance(where, int):
                self.slots.clear()
            return
        place = _Frame(where.base, where.off + displacement)
        if index:
            self._takes(place, onwards=True)
            self._fills(where, displacement)
            self.slots.clear()
            return
        words = exact // self.word
        if words > 1 and len(value) == words:
            for n, one in enumerate(value):
                self._store(_Frame(place.base, place.off + n * self.word), self.word, one)
        else:
            whole = exact == self.word and len(value) == 1
            width = self.word if whole else width
            self._store(place, width, value[0] if whole else None, source=source)

    def _load(self, code: Code, i: int, rex: int, after: int) -> _Value:
        """The word at the memory operand at ``i``."""
        where, displacement, index, base = self._operand(code, i, rex, after)
        if index:
            return None
        if isinstance(where, _Frame):
            if where.base == 0:
                self.block.loads.add(where.off + displacement)
            return self._slot(_Frame(where.base, where.off + displacement))
        if isinstance(where, int) and base is None:
            return self.function.program.word(where - self.function.image.image_base)
        return self._read(where, displacement)

    def _read(self, where: _Value, displacement: int) -> _Value:
        """The word ``displacement`` from an address that is of no slot and no section."""
        if isinstance(where, _Moved):
            where = where.base
        if not isinstance(where, _Base) or not -_MEMBER < displacement < _MEMBER:
            return None
        return _Read(where, displacement, self._here)

    def _step(self, code: Code, at: int, rva: int, ins: Instruction) -> None:
        """What one instruction that is no transfer of control puts where."""
        self._here = rva
        after = rva + ins.length
        i, prefixes = at, set()
        while code[i] in _LEGACY_PREFIXES:
            prefixes.add(code[i])
            i += 1
        rex = 0
        if self.is64 and 0x40 <= code[i] <= 0x4F:
            rex = code[i]
            i += 1
        op = code[i]
        end = at + ins.length
        if prefixes & {0x64, 0x65}:
            if 0x64 in prefixes and not self.is64 and self._enters_handler(code, at, i):
                self.function.handled = True
            # Another segment's memory is no slot of the frame.
            self._written_registers(ins)
            if self._is_kept_apart(code, i, end, rex, prefixes):
                self.guards |= ins.writes
            return None
        if 0x67 in prefixes:
            self.block.unread = True
            self.slots.clear()
            return self._written_registers(ins)
        if op == 0x0F:
            return self._two_byte(code, at, i + 1, rex, prefixes, after, ins)
        if op in (0xC4, 0xC5) and (self.is64 or code[i + 1] >> 6 == 3):
            if self._lowest_held() is not None:
                # It may move one into a vector register.
                self._saves(_Frame(-1, 0))
            for value in self._held():
                self._loses(value)
            self._written(code, at, after, (None,), 0)
            self.vectors.clear()
            for register in _ALL_BUT_FRAME:
                self._forget(register)
            if _BP in ins.writes:
                self._forget_base()
            return None
        if self._plain(code, i, op, rex, end, after, 0x66 in prefixes):
            return None
        moved = self._added_to(code, i, rex) if op in (0x81, 0x83) else None
        if op in (0xA4, 0xA5, 0xAA, 0xAB):
            self._sweeps(self._get(7))
            self._fills(self._get(7), other=op in (0xA4, 0xA5) or self._get(0) != 0)
            self.slots.clear()
        elif op in (0xA2, 0xA3):
            # A store at the address the instruction holds.
            self._sweeps(int.from_bytes(code[i + 1 : end], "little"))
        elif self.is64 or not 0x40 <= op <= 0x4F:
            self._written(code, at, after, (None,), 0)
        if op in (0x01, 0x03) and ins.writes:
            added = [((code[i + 1] >> 3) & 7) | (rex & 4) << 1]
            if code[i + 1] >> 6 == 3:
                added.append((code[i + 1] & 7) | (rex & 1) << 3)
            for register in added:
                self._loses(self._get(register), register)
        self._written_registers(ins)
        if op in (0x31, 0x33) and code[i + 1] >> 6 == 3 and (rex & 8 or not self.is64):
            # A guard of the stack is mixed with the stack or the frame pointer.
            mixed = {((code[i + 1] >> 3) & 7) | (rex & 4) << 1, (code[i + 1] & 7) | (rex & 1) << 3}
            if _SP in mixed or (_BP in mixed and isinstance(self.base, _Frame)):
                self.guards |= ins.writes
        if moved is not None:
            self.registers[moved[0]] = moved[1]
        return None

    def _added_to(self, code: Code, i: int, rex: int) -> tuple[int, _Value] | None:
        """The register an instruction adds a number to or takes one from, with what it leads
        into then, where it holds what may be an address."""
        register = (code[i + 1] & 7) | (rex & 1) << 3
        whole = not self.is64 or bool(rex & 8)
        if code[i + 1] >> 6 != 3 or not whole or (code[i + 1] >> 3) & 7 not in (0, 5):
            return None
        end = i + (3 if code[i] == 0x83 else 6)
        number = int.from_bytes(code[i + 2 : end], "little", signed=True)
        if not -_MEMBER < number < _MEMBER:
            return None  # the address of a table, and the register an index into it
        value = None if register in (_SP, _BP) else self._get(register)
        if isinstance(value, _Moved) or not number:
            return register, value
        return (register, _Moved(value)) if isinstance(value, _Base) else None

    def _enters_handler(self, code: Code, at: int, i: int) -> bool:
        """Whether an x86 instruction, its opcode at ``i``, may store in ``fs:0``, where the chain
        of handlers begins that a function enters its own in."""
        if code[i] in (0xA2, 0xA3):
            return not any(code[i + 1 : i + 5])
        found = _store_operand(code, at)
        if found is None:
            return False
        return code[found[0]] & 0xC7 != 5 or not any(code[found[0] + 1 : found[0] + 5])

    def _is_kept_apart(self, code: Code, i: int, end: int, rex: int, prefixes: set[int]) -> bool:
        """Whether a load through ``fs`` or ``gs`` is of the guard of the stack, or on x86 of the
        chain of handlers a function saves: nothing else that stands there."""
        if prefixes & {0x66, 0x67} or (self.is64 and not rex & 8):
            return False
        if code[i] == 0xA1:
            # The address is the whole operand.
            at = int.from_bytes(code[i + 1 : end], "little")
        elif code[i] == 0x8B and code[i + 1] & 0xC7 == (4 if self.is64 else 5):
            if self.is64 and code[i + 2] != 0x25:
                return False
            at = int.from_bytes(code[end - 4 : end], "little")
        else:
            return False
        return at == 0x28 if self.is64 else at in (0, 0x14)

    def _written_registers(self, ins: Instruction) -> None:
        """Forget what the registers written held."""
        if ins.writes and self._lowest_held() is not None:
            # What is computed may be an address in the frame too.
            self._saves(_Frame(-1, 0))
        for register in ins.writes:
            if register == _SP:
                self._lost()
                continue
            self._loses(self._get(register), register)
            if register == _BP:
                self._forget_base()
            else:
                self._forget(register)

    def _plain(
        self, code: Code, i: int, op: int, rex: int, end: int, after: int, short: bool
    ) -> bool:
        """The moves this reading follows; whether the instruction is one of them."""
        word = self.word
        if short and op != 0x90:
            return False
        extended = (rex & 1) << 3
        if 0x50 <= op <= 0x57 or op in (0x68, 0x6A):
            source = None
            if op >= 0x68:
                value: _Value = self._number(
                    int.from_bytes(code[i + 1 : end], "little", signed=True)
                )
            else:
                source = (op & 7) | extended
                value = self._get(source)
                self._uses(source, value)
                self._kept_pointer(source, value)
            self.pointer = _Frame(self.pointer.base, self.pointer.off - word)
            self._store(self.pointer, word, value, pushed=True, source=source)
            return True
        if op == 0xFF and (code[i + 1] >> 3) & 7 == 6:
            value = None
            if code[i + 1] >> 6 != 3:
                value = self._load(code, i + 1, rex, after)
            self.pointer = _Frame(self.pointer.base, self.pointer.off - word)
            self._store(self.pointer, word, value, pushed=True)
            return True
        if 0x58 <= op <= 0x5F:
            value = self._slot(self.pointer)
            self.pointer = _Frame(self.pointer.base, self.pointer.off + word)
            self._put_back((op & 7) | extended, value)
            return True
        if op == 0x8F and not code[i + 1] & 0x38:
            value = self._slot(self.pointer)
            self.pointer = _Frame(self.pointer.base, self.pointer.off + word)
            if code[i + 1] >> 6 == 3:
                self._put_back((code[i + 1] & 7) | extended, value)
            else:
                self._written(code, i - bool(rex), after, (value,), word)
            return True
        if op == 0xC9:
            if not isinstance(self.base, _Frame):
                return False
            self.pointer = _Frame(self.base.base, self.base.off + word)
            self._put_back(_BP, None)
            return True
        if 0xB8 <= op <= 0xBF:
            self._set((op & 7) | extended, int.from_bytes(code[i + 1 : end], "little"))
            return True
        if op not in (0x89, 0x8B, 0x8D, 0xC7, 0x31, 0x33, 0x29, 0x2B, 0x81, 0x83):
            return False
        modrm = code[i + 1]
        direct = modrm >> 6 == 3
        register = ((modrm >> 3) & 7) | (((rex >> 2) & 1) << 3)
        rm = (modrm & 7) | extended
        whole = not self.is64 or bool(rex & 8)
        if op in (0x31, 0x33, 0x29, 0x2B):
            if not direct or register != rm or rm == _SP:
                return False
            self._set(rm, 0)
            return True
        if op in (0x81, 0x83):
            kind = (modrm >> 3) & 7
            value = self._get(rm) if direct and whole and kind in (0, 5) else None
            if not isinstance(value, _Frame):
                return False
            by = int.from_bytes(code[end - (1 if op == 0x83 else 4) : end], "little", signed=True)
            self._set(rm, _Frame(value.base, value.off + (by if kind == 0 else -by)))
            return True
        if op == 0x8D:
            if direct:
                return False
            where, displacement, index, base = self._operand(code, i + 1, rex, after)
            if isinstance(where, _Frame):
                value = _Frame(where.base, where.off + displacement)
                if base == _BP and not displacement and not self.is64:
                    self._shares_frame()
                if index:
                    self._takes(value, onwards=True)
                    self._loses(value)
                    self._saves(_Frame(-1, 0))
                    value = None
            else:
                if index and base is not None:
                    for one in self._held():
                        self._loses(one)
                value = where if base is None and not index else None
            self._set(register, value if whole else None)
            return True
        if op == 0xC7:
            value = self._number(int.from_bytes(code[end - 4 : end], "little", signed=True))
            if direct:
                self._set(rm, value if whole else int.from_bytes(code[end - 4 : end], "little"))
            else:
                self._written(code, i - bool(rex), after, (value,), word if whole else 0)
            return True
        if direct:
            source, target = (register, rm) if op == 0x89 else (rm, register)
            value = self._get(source)
            self._uses(source, value)
            if target != _SP and source == _BP:
                self._kept_pointer(source, value)
            if not whole:
                value = value & 0xFFFFFFFF if isinstance(value, int) else None
            self._set(target, value)
        elif op == 0x8B:
            self._put_back(register, self._load(code, i + 1, rex, after) if whole else None)
        else:
            value = self._get(register) if whole else None
            self._uses(register, value)
            self._kept_pointer(register, value)
            exact, source = (word, register) if whole else (0, None)
            self._written(code, i - bool(rex), after, (value,), exact, source)
        return True

    def _kept_pointer(self, register: int, value: _Value) -> None:
        """The stack or the frame pointer goes to memory or another register.

        A function saves its caller's frame pointer, never its own: that one is for a
        function inside this one, which reaches every slot by it. Only code that counts its
        texts puts its own aside, around a copy that needs the register, and has no such
        functions.
        """
        if isinstance(value, _Frame) and register == _SP:
            self._takes(value)
        elif isinstance(value, _Frame) and register == _BP and not self.function.counted:
            self._shares_frame()

    def _number(self, value: int) -> int:
        """An immediate as the word it is stored as."""
        return value & ((1 << 8 * self.word) - 1)

    def _two_byte(
        self,
        code: Code,
        at: int,
        i: int,
        rex: int,
        prefixes: set[int],
        after: int,
        ins: Instruction,
    ) -> None:
        """A two-byte instruction: a move of sixteen bytes, a register cleared, or neither."""
        op = code[i]
        if op == 0x0D or 0x18 <= op <= 0x1F:
            return None  # a hint
        if op in (0xB0, 0xB1, 0xC7):
            self._forget(0)
            self._forget(2)
        if 0x40 <= op <= 0x4F and code[i + 1] >> 6 == 3:
            # One of two addresses, by a condition.
            self._loses(self._get((code[i + 1] & 7) | (rex & 1) << 3))
        if 0x40 <= op <= 0x4F or 0x80 <= op <= 0xBF or 0xC8 <= op <= 0xCF or op == 0xC7:
            self._written(code, at, after, (None,), 0)
            return self._written_registers(ins)
        modrm = code[i + 1] if i + 1 < at + ins.length else 0
        register = ((modrm >> 3) & 7) | (((rex >> 2) & 1) << 3)
        rm = (modrm & 7) | ((rex & 1) << 3)
        direct = modrm >> 6 == 3
        plain = not prefixes & {0xF2, 0xF3}
        load = (op in (0x10, 0x28) and plain) or (op == 0x6F and bool(prefixes & {0x66, 0xF3}))
        store = (op in (0x11, 0x29) and plain) or (op == 0x7F and bool(prefixes & {0x66, 0xF3}))
        store = store or (op == 0xE7 and 0x66 in prefixes)
        if load:
            words: tuple[_Value, _Value] | None = None
            if direct:
                words = self._vector(rm)
            elif self.is64:
                words = self._two_words(code, i + 1, rex, after)
            self.vectors.pop(register, None)
            if words is not None:
                self.vectors[register] = words
            return None
        if store and not direct:
            held = self._vector(register) if self.is64 else None
            self._written(code, at, after, held or (None,), 16 if held else 0)
            return None
        if op in (0x57, 0xEF) and direct and register == rm and plain:
            self.vectors[register] = (0, 0)
            return None
        if direct and op in (0x6E, 0x3A) and self._lowest_held() is not None:
            # An address of the frame may go into a vector register.
            self._saves(_Frame(-1, 0))
            for value in self._held():
                self._loses(value)
        if op == 0xF7:
            # Up to sixteen bytes at the address in a register no operand names.
            self._sweeps(self._get(7))
            self._fills(self._get(7))
            self.slots.clear()
        self._written(code, at, after, (None,), 0)
        self.vectors.clear()
        return self._written_registers(ins)

    def _vector(self, register: int) -> tuple[_Value, _Value] | None:
        # Go keeps its last vector register zero wherever it calls and is called.
        if register == 15 and self.function.go:
            return (0, 0)
        return self.vectors.get(register)

    def _two_words(self, code: Code, i: int, rex: int, after: int) -> tuple[_Value, _Value] | None:
        """The two words at a memory operand of sixteen bytes."""
        where, displacement, index, base = self._operand(code, i, rex, after)
        if index:
            return None
        if isinstance(where, _Frame):
            first = _Frame(where.base, where.off + displacement)
            if where.base == 0:
                self.block.loads |= {first.off, first.off + 8}
            return self._slot(first), self._slot(_Frame(first.base, first.off + 8))
        if isinstance(where, int) and base is None:
            place = where - self.function.image.image_base
            return self.function.program.word(place), self.function.program.word(place + 8)
        first_word = self._read(where, displacement)
        return None if first_word is None else (first_word, self._read(where, displacement + 8))

    # A call.

    def _call(self, at: int, ins: Instruction) -> None:
        self._here = at
        arguments, fresh = self._arguments()
        loose = {n for n, register in enumerate(self.function.order) if register in self.loose}
        top = self.pointer.off + 0x20 if self.is64 and self.pointer.base == 0 else None
        call = _Call(arguments, fresh, frozenset(loose), top)
        registers = len(self.function.order)
        for place, value in enumerate(arguments):
            if isinstance(value, _Frame) and (place in fresh or place >= registers):
                held = self._list_at(value, place, arguments, fresh)
                if held is not None:
                    call.lists[place] = held
        frames = any(isinstance(value, _Frame) for value in arguments)
        if call.lists or frames or (fresh and self.is64) or self.function.go:
            self.block.calls[at] = call
        self._hands_on(at, call)
        if self.pointer.base == 0:
            self.block.called.update(self._callees_own())
        self._reached_by_call()
        self.run += 1
        alone, kept = self._kept_by(at, ins)
        before, self.registers = self.registers, {}
        for register in kept & before.keys():
            value = before[register]
            if isinstance(value, _Frame) or (isinstance(value, int) and register not in alone):
                kept -= {register}
            else:
                self.registers[register] = value
        self.lost = {register: put for register, put in self.lost.items() if register in kept}
        self.carried &= kept
        self.fresh.clear()
        self.loose.clear()
        self.vectors.clear()
        # What is in them now may be the call's result.
        self.guards.clear()
        self.away.clear()
        self.gone.clear()
        results = _GO_ORDER if self.function.go else (0,)
        if self.is64 or not self.function.counted:
            self.registers.update(
                {r: _Result(at, n) for n, r in enumerate(results) if r not in alone}
            )
        if not self.is64 and not self.function.counted:
            self.pointer = _Frame(at * 4 + 2, 0)

    def _kept_by(self, at: int, ins: Instruction) -> tuple[frozenset[int], frozenset[int]]:
        """The registers a callee of one straight run does not write, and those a callee gives
        back as it found them: of such a run the same ones, of any other what every one does."""
        kind, place = ins.target
        place += at + ins.length if kind == "rel" or ins.rip_relative else 0
        self.last = at, (kind, place)
        if kind == "none":
            self.last = None
        straight = self.function.program.left_alone(place) if kind == "rel" else None
        alone = (straight or frozenset()) & _ALL_BUT_FRAME
        if self.function.counted or straight is not None:
            return alone, alone
        return alone, (_KEPT_X64 if self.is64 else _KEPT_X86) & _ALL_BUT_FRAME

    def _callees_own(self) -> range:
        """The words of the frame that are the callee's to write: the arguments stored for the
        call, where a result may come back too, and on x64 the room for the first four."""
        end = self.pointer.off + (0x20 if self.is64 and not self.function.go else 0)
        held = self.slots.get(self.pointer.base, {})
        while end in held and held[end][1] == self.run:
            end += self.word
        return range(self.pointer.off // self.word, end // self.word)

    def _hands_on(self, at: int, call: _Call) -> None:
        """Note every address of the frame the call may be handed, or leaves for a later one."""
        for place, value in enumerate(call.arguments):
            if isinstance(value, _Frame):
                self._hands(self.block.handed, at, value, place in call.lists)
        kept = _KEPT_X64 if self.is64 else _KEPT_X86
        for register, value in self.registers.items():
            # An x86 callee may read any register, as one whose arguments go in ecx and edx does.
            read = register in kept or (not self.is64 and value not in call.arguments)
            if isinstance(value, _Frame) and read:
                self._hands(self.block.handed, at, value)
        first = self.pointer.off + (0x20 if self.is64 else 0)
        last = first + self.word * (len(call.arguments) - len(self.function.order))
        for slot, value in self.away.items():
            if slot.base != self.pointer.base or not first <= slot.off < last:
                self._hands(self.block.handed, at, value)
        for value in self.gone:
            self._hands(self.block.handed, at, value)

    def _arguments(self) -> tuple[tuple[_Value, ...], frozenset[int]]:
        """The call's arguments in order, and which of them this part of the block set."""
        order = self.function.order
        found = [self.registers.get(register) for register in order]
        fresh = {n for n, register in enumerate(order) if register in self.fresh}
        if not self.function.go:
            held = self.slots.get(self.pointer.base, {})
            place = self.pointer.off + (0x20 if self.is64 else 0)
            while len(found) < ARGUMENTS_READ and place in held and held[place][1] == self.run:
                found.append(held[place][0])
                place += self.word
        elif len(fresh) == len(order):
            # With every register taken the rest stands at the stack pointer, where such code
            # keeps nothing else.
            held = self.slots.get(self.pointer.base, {})
            place = self.pointer.off
            while len(found) < ARGUMENTS_READ and place in held and held[place][1] == self.run:
                fresh.add(len(found))
                found.append(held[place][0])
                place += self.word
        return tuple(found), frozenset(fresh)

    def _list_at(
        self,
        place: _Frame,
        argument: int,
        arguments: Sequence[_Value],
        fresh: frozenset[int],
    ) -> _Held | None:
        """The entries stored from ``place`` on."""
        slots = self.slots.get(place.base)
        if not slots or place.off not in slots:
            return None

        beside = arguments[argument + 1 : argument + 3]
        number = beside[0] if beside and isinstance(beside[0], int) else 0
        stated = number if self.function._place(number) is None else 0
        word = self.word
        start = place.off if place.base == 0 else None
        # What another use left in the register of the next argument is no number of entries.
        left = argument + 1 < len(self.function.order) and argument + 1 not in fresh
        if not 1 <= number <= len(slots) or (left and not self.function.go):
            number = 0
        if self.function.counted and not (
            number and len(beside) == 2 and isinstance(beside[1], int) and beside[1] >= number
        ):
            return None
        if number:
            ends = place.off + 2 * number * word
            places = range(place.off, ends, word)
            if 2 * number <= len(slots) and all(off in slots for off in places):
                pairs = [(slots[off][0], slots[off + word][0]) for off in places[::2]]
                if self.function.counted or any(self._is_pair(*pair) for pair in pairs):
                    first = min(slots[off][1] for off in places)
                    if first == self.run:
                        return _Held(True, pairs, start, ends, base=place.base)
                    across = places[-1] if not place.base else -_LOWEST
                    return _Held(True, pairs, start, ends, across, not first, base=place.base)
            places = places[:number]
            if self.function.counted or not all(off in slots for off in places):
                return None
            ends = place.off + number * word
            if any(slots[off][0] == 0 for off in places):
                # The code counts more than stands before the null.
                number = 0
        if not number:
            end = place.off
            while end in slots and slots[end][0] != 0:
                end += word
            if end not in slots:
                return None
            places = range(place.off, end, word)
            ends = end + word
        held = [slots[off][0] for off in places]
        # A number that leads nowhere is no pointer.
        lead = self.function._place
        if not held or any(isinstance(value, int) and lead(value) is None for value in held):
            return None
        return _Held(
            False,
            [(value, None) for value in held],
            start,
            ends,
            to_null=not number,
            short=not number and stated > len(places),
            base=place.base,
        )

    def _is_pair(self, value: _Value, length: _Value) -> bool:
        """Whether an address of the image has a number beside it that could count a text."""
        if self.function._place(value) is None or not isinstance(length, int):
            return False
        return 1 <= length <= len(self.function.image.data)
