"""Which functions of a program never return, read from its code.

A decompiler that does not know it prints what stands behind such a call as the
next step. Two things are known from the start: an import, or a function the
file's own table names, whose documentation says it never returns (a closed
list). From them on, a function never returns where every path from its entry
ends in a call or a jump to such a function, in a fast fail, or in a loop
without an end; each one found may show it of its callers, until none is new.

A function is named only in a file that states where its functions end, by the
unwind data of an x64 program or by a function table of its own. An x86 program
states neither that nor its handlers: in one the imports alone are known.

Nothing is said where the code leaves a doubt: an instruction that is not
decoded, a jump through a register, a breakpoint, a system call, a code section
the program may write, an import slot it stores to or hands on, and every way
back that is no branch of the function:

* an exception handler its unwind data names;
* a function it calls that does not leave its return address alone, and so may
  return further up or elsewhere;
* its own return address read, changed or taken off the stack, or code of its own
  right behind a call to it, as where a call only reads its own address;
* a deferred call, behind which a program with its own function table goes on
  after a panic;
* a return in the function's stated range that no branch leads to;
* a stack pointer loaded from a register or from memory.

A caller with a handler may go on right behind a call that raises, so those
callers are stated beside the functions found. The code read is bounded by a
multiple of its size; what the bound cuts off is not named.

Only the bytes are read; nothing is run.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import cached_property

from malspark.tools.call_sites import (
    _ONE_BYTE_MODRM,
    _TWO_BYTE_PLAIN,
    Instruction,
    decode,
)
from malspark.tools.pe_image import Code, Image

__all__ = [
    "CODE_READ",
    "Routine",
    "import_never_returns",
    "is_a_return",
    "never_return",
    "only_reads",
]

# Imports that end the process or the thread, by how the modules that export them are called.
# None that only asks for the end (``TerminateProcess``), and none that raises
# (``RaiseException``, a C++ throw): a handler may go on right behind the call.
_SYSTEM = re.compile(r"(?:kernel32|kernelbase|ntdll|api-ms-win-core-[a-z0-9-]+)(?:\.dll)?", re.I)
_RUNTIME = re.compile(
    r"(?:msvcrt|msvcr\d+d?(?:_clr\d+)?|ucrtbased?|api-ms-win-crt-[a-z0-9-]+|vcruntime\d+(?:_\d)?d?)"
    r"(?:\.dll)?",
    re.I,
)
_NEVER_RETURN_IMPORTS = {
    "ExitProcess": _SYSTEM,
    "ExitThread": _SYSTEM,
    "FreeLibraryAndExitThread": _SYSTEM,
    "RtlExitUserProcess": _SYSTEM,
    "RtlExitUserThread": _SYSTEM,
    "__std_terminate": _RUNTIME,
    "_endthread": _RUNTIME,
    "_endthreadex": _RUNTIME,
    "_exit": _RUNTIME,
    "_Exit": _RUNTIME,
    "_invalid_parameter_noinfo_noreturn": _RUNTIME,
    "_invoke_watson": _RUNTIME,
    "abort": _RUNTIME,
    "exit": _RUNTIME,
    "quick_exit": _RUNTIME,
    "terminate": _RUNTIME,
}
# Functions a file's own table names that the language documents so.
_NEVER_RETURN_NAMES = frozenset(
    {
        "log.Fatal",
        "log.Fatalf",
        "log.Fatalln",
        "os.Exit",
        "runtime.Goexit",
        "runtime.fatal",
        "runtime.gopanic",
        "runtime.throw",
        "syscall.Exit",
    }
)
# What a deferred call is made and run with: a function that calls one may go on after a panic.
_DEFERS = "runtime.defer"

# The most bytes of code read for all functions together, also as a multiple of the code's
# size (a real program needs about one), how often one function is asked about, the most places
# of one function, and how often one place is read with the stack higher than before.
CODE_READ = 8 << 20
_TIMES_READ = 7
_TIMES_ASKED = 4
_PLACES = 20_000
_VISITS = 4

_STACK_POINTER = 4
_PREFIXES = frozenset({0xF0, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65, 0x66, 0x67})
_RETURNS = frozenset({0xC2, 0xC3, 0xCA, 0xCB, 0xCF})
# A load, a compare and a test, which only read an operand in memory.
_READS = frozenset({0x39, 0x3B, 0x63, 0x84, 0x85, 0x8B})


def import_never_returns(name: str) -> bool:
    """Whether an import, named ``module!function``, never returns to its caller."""
    module, _, function = name.rpartition("!")
    exported_by = _NEVER_RETURN_IMPORTS.get(function)
    return exported_by is not None and exported_by.fullmatch(module) is not None


@dataclass
class Routine:
    """One function as the index read it, its imports named ``module!function``."""

    start: int
    callees: Iterable[int] = ()
    imports: Iterable[str] = ()
    # Its stated ranges, end exclusive; none where the file states none.
    ranges: Sequence[tuple[int, int]] = ()
    # Whether the reading met a return in it.
    returns: bool = False
    # Whether its code was not read whole.
    doubt: bool = False
    # Whether the file states a handler for it.
    handled: bool = False
    # Whether it makes a call whose target is not told.
    open_calls: bool = False
    # The addresses it takes, of data and of code.
    takes: Iterable[int] = ()
    name: str = ""


@dataclass(frozen=True)
class _Places:
    """What the walk asks of the image, as the index answers it."""

    section: Callable[[int], tuple[int, Code] | None]
    # What a call at a place names: ``("import", module!name)``, ``("function", start)``, ``None``.
    callee: Callable[[int, Instruction], tuple[str, object] | None]
    # The import a jump through a slot goes to, or ``""``.
    jumps_to: Callable[[Code, int, int, Instruction], str]


@dataclass(slots=True)
class _Walk:
    """What one walk found: whether every path was followed to an end, the places it read,
    whether it met a call, and the other functions its branches lead to."""

    ends: bool = False
    calls: bool = False
    seen: set[int] = field(default_factory=set)
    leads_to: set[int] = field(default_factory=set)
    # How far above its return address it leaves the stack; whether it may return elsewhere than
    # behind the call to it; whether it reads its return address; and whether how high the stack
    # is where it is left is not known.
    drops: int = 0
    strays: bool = False
    reads: bool = False
    unknown: bool = False


def never_return(
    image: Image,
    routines: Mapping[int, Routine],
    section: Callable[[int], tuple[int, Code] | None],
    callee: Callable[[int, Instruction], tuple[str, object] | None],
    jumps_to: Callable[[Code, int, int, Instruction], str],
    *,
    own_table: bool = False,
    stored_to: Collection[str] = (),
) -> tuple[set[int], set[int]]:
    """The functions of ``routines`` that never return, and the callers of one that may hold a
    handler (module docstring). ``stored_to`` are the imports whose slot the program writes."""
    reading = _Reading(image, routines, _Places(section, callee, jumps_to), own_table, stored_to)
    found = reading.found()
    return found, {
        start
        for start, routine in routines.items()
        if not found.isdisjoint(routine.callees) and reading.may_handle(routine)
    }


class _Reading:
    def __init__(
        self,
        image: Image,
        routines: Mapping[int, Routine],
        places: _Places,
        own_table: bool,
        stored_to: Collection[str],
    ) -> None:
        self.image = image
        self.routines = routines
        self.places = places
        self.own_table = own_table
        self.stored_to = stored_to
        code = sum(section.mapped_size for section in image.code_sections())
        self.room = min(CODE_READ, _TIMES_READ * min(code, len(image.data)))
        self.ended = {s for s, r in routines.items() if r.name in _NEVER_RETURN_NAMES}
        self.named = any(r.name.startswith(_DEFERS) for r in routines.values())
        self.writable = {s.rva for s in image.sections if s.characteristics & 0x8000_0000}
        self.word = 8 if image.is64 else 4
        self.looks: dict[int, _Walk] = {}
        self.hidden: dict[int, bool] = {}

    def found(self) -> set[int]:
        stated = self.image.is64 and any(r.ranges for r in self.routines.values())
        if not (self.own_table or stated):
            return set()
        callers: dict[int, list[int]] = {}
        for start, routine in self.routines.items():
            for callee in routine.callees:
                callers.setdefault(callee, []).append(start)
        # A function without a return may be one from the start, any other behind such a call.
        bare = [s for s, r in self.routines.items() if not r.returns]
        ends_by_import = [
            s for s, r in self.routines.items() if any(map(self._import_ends, r.imports))
        ]
        asked = {*bare, *ends_by_import, *(c for s in self.ended for c in callers.get(s, ()))}
        times: Counter[int] = Counter()
        while asked and self.room > 0:
            times.update(asked)
            left = (s for s in sorted(asked - self.ended) if times[s] <= _TIMES_ASKED)
            new = [s for s in left if self._never_returns(s)]
            self.ended.update(new)
            asked = {c for s in new for c in callers.get(s, ())}
        return self.ended

    def _never_returns(self, start: int) -> bool:
        routine = self.routines[start]
        # Most walks stop at the first return, so they come before the longer look.
        walk = self._walk(start, cut=True)
        return (
            walk.ends
            and not self._goes_on_behind_its_call(start, walk.seen | walk.leads_to)
            and not self._may_come_back(routine, walk.calls)
        )

    def _import_ends(self, name: str) -> bool:
        return import_never_returns(name) and name not in self.stored_to

    def _goes_on_behind_its_call(self, start: int, places: Iterable[int]) -> bool:
        """Whether a call of the function stands right before one of its own ``places``."""
        for rva in places:
            base, code = self.places.section(rva - 5) or (0, b"")
            at = rva - 5 - base
            if 0 <= at < len(code) and code[at] == 0xE8:
                if rva + int.from_bytes(code[at + 1 : at + 5], "little", signed=True) == start:
                    return True
        return False

    def _may_come_back(self, routine: Routine, calls: bool = True) -> bool:
        """Whether the function may be left for its caller by no branch of its own.

        ``calls`` is whether a call stands on its paths.
        """
        if routine.doubt or routine.handled or self._is_strange(routine.start):
            return True
        if routine.open_calls and (
            self._one_strays or any(self._look(taken).strays for taken in routine.takes)
        ):
            return True
        callees = [callee for callee in routine.callees if callee not in self.ended]
        self.room -= len(callees)
        if any(map(self._drops, callees)):
            return True
        if self.own_table:
            if any(
                held.name.startswith(_DEFERS)
                for callee in routine.callees
                if (held := self.routines.get(callee)) is not None
            ):
                return True
            # Without the names a deferred call cannot be told from another.
            if not self.named and routine.returns:
                return True
        elif calls and not routine.ranges:
            # A function that calls states its range: one that does not is no whole function.
            return True
        return self._hides_a_return(routine) or self.room <= 0

    def may_handle(self, routine: Routine) -> bool:
        """Whether an exception handler of the function may go on behind a call in it."""
        # Code the file states no range for may lie in a function with one.
        return routine.handled or not (self.own_table or routine.ranges)

    def _look(self, start: int) -> _Walk:
        """What the function does on any path; read once."""
        held = self.looks.get(start)
        if held is None:
            held = self.looks[start] = self._walk(start, cut=False)
            held.seen.clear()
        return held

    def _is_strange(self, start: int) -> bool:
        """Whether what a function does leaves open that it returns behind the call to it."""
        look, routine = self._look(start), self.routines.get(start)
        if routine is None or not routine.ranges:
            return look.strays or look.reads or look.unknown or not look.ends
        return look.strays or (look.reads and routine.open_calls)

    def _drops(self, start: int) -> bool:
        """Whether a function may return elsewhere than behind the call to it: it, or one it goes
        on in, does not leave its return address alone, or one it calls returns further up."""
        if self._one_drops_many:
            return True
        pending, met = [start], {start}
        while pending and self.room > 0:
            at = pending.pop()
            look = self._look(at)
            routine = self.routines.get(at)
            callees = () if routine is None else tuple(routine.callees)
            if self._is_strange(at):
                return True
            if any(self._look(c).drops > self.word for c in callees):
                return True
            self.room -= 1 + len(callees)
            pending += look.leads_to - met
            met |= look.leads_to
        return bool(pending)

    @cached_property
    def _bare(self) -> list[_Walk]:
        """What the functions without a stated range do."""
        return [self._look(s) for s, routine in self.routines.items() if not routine.ranges]

    @cached_property
    def _one_drops_many(self) -> bool:
        """Whether one of them returns past more callers than are asked."""
        return any(look.drops > 2 * self.word for look in self._bare)

    @cached_property
    def _one_strays(self) -> bool:
        """Whether one of them returns elsewhere: a call whose target is not told may go to it."""
        return any(look.strays for look in self._bare)

    def _hides_a_return(self, routine: Routine) -> bool:
        """Whether its stated ranges hold a return, or code not decoded, no branch leads to."""
        held = self.hidden.get(routine.start)
        if held is None:
            held = self.hidden[routine.start] = self._reads_a_hidden_return(routine)
        return held

    def _reads_a_hidden_return(self, routine: Routine) -> bool:
        if not routine.ranges:
            return False
        seen = self._walk(routine.start, cut=False, past=True).seen
        for begin, end in routine.ranges:
            found = self.places.section(begin)
            if found is None:
                return True
            base, code = found
            at = begin - base
            while at < min(end - base, len(code)):
                ins = decode(code, at, self.image.is64)
                if ins is None or self.room <= 0:
                    return True
                self.room -= ins.length
                if base + at not in seen and is_a_return(code, at, self.image.is64):
                    return True
                at += ins.length
        return False

    def _walk(self, start: int, *, cut: bool, past: bool = False) -> _Walk:
        """Follow every branch from ``start``, a path ending at a call that never returns.

        With ``cut`` the walk stops at the first path that does not end so; without it what the
        function does on its way is noted. With ``past`` every call is walked past.
        """
        out = _Walk()
        heights: dict[int, int | None] = {}
        visits: Counter[int] = Counter()
        # Each place with how far the stack pointer is above its value at the entry, where known.
        pending: list[tuple[int, int | None]] = [(start, 0)]
        while pending:
            rva, height = pending.pop()
            while rva not in out.seen or _is_above(height, heights[rva]):
                if rva != start and rva in self.routines:
                    if cut and rva not in self.ended:
                        return out
                    out.leads_to.add(rva)
                    out.drops = max(out.drops, height or 0)
                    break
                # Where two paths meet with another stack each, the highest counts.
                visits[rva] += 1
                if visits[rva] > _VISITS:
                    out.strays = True
                    break
                out.seen.add(rva)
                heights[rva] = height
                found = self.places.section(rva)
                if found is None or found[0] in self.writable or len(out.seen) > _PLACES:
                    return out
                base, code = found
                at = rva - base
                ins = decode(code, at, self.image.is64) if 0 <= at < len(code) else None
                if ins is None or self.room <= 0:
                    return out
                self.room -= ins.length
                rva += ins.length
                if not cut:
                    height = self._noted(out, code, at, ins, height)
                if ins.kind == "call":
                    out.calls = True
                    if not past and self._call_ends(rva - ins.length, ins):
                        break
                elif ins.target[0] == "branch":
                    pending.append((rva + ins.target[1], height))
                elif ins.target[0] == "jump":
                    rva += ins.target[1]
                elif ins.kind == "stop":
                    if cut and not self._stop_ends(code, at, rva - ins.length, ins):
                        return out
                    break
                elif (abort := _abort_path(code, at, ins, self.image.is64)) is not None:
                    pending.append((rva + abort, height))
                elif (
                    cut
                    and _STACK_POINTER in ins.writes
                    and _loads_the_stack_pointer(code, at, self.image.is64)
                ):
                    return out
        out.ends = True
        return out

    def _noted(
        self, out: _Walk, code: Code, at: int, ins: Instruction, height: int | None
    ) -> int | None:
        """Note what one instruction does to the return address; how high it leaves the stack."""
        is64 = self.image.is64
        place = _place_on_the_stack(code, at, ins, is64)
        if place is not None and height is not None and -self.word < height + place < self.word:
            out.strays |= not only_reads(code, at, is64)
            # A program with a function table of its own reads it to grow its stack.
            out.reads |= not self.own_table
        out.unknown |= _copies_the_stack_pointer(code, at, is64)
        if ins.kind == "stop":
            back = is_a_return(code, at, is64)
            if back or only_reads(code, at, is64):
                out.unknown |= height is None
                # A jump through a register may be one over a table, the stack still in use.
                out.strays |= back and height is not None and height < 0
                out.drops = max(out.drops, height or 0)
            return height
        if ins.kind == "call" or _STACK_POINTER not in ins.writes:
            return height
        moved = None if height is None else _stack_moved(code, at, ins, is64)
        height = None if height is None or moved is None else height + moved
        # Its return address is off the stack.
        out.strays |= height is not None and height > 0
        return height

    def _call_ends(self, rva: int, ins: Instruction) -> bool:
        named = self.places.callee(rva, ins)
        if named is None:
            return False
        kind, value = named
        return self._import_ends(str(value)) if kind == "import" else value in self.ended

    def _stop_ends(self, code: Code, at: int, rva: int, ins: Instruction) -> bool:
        """Whether a stop that is no branch is a fast fail or a jump to an import that never
        returns."""
        if bytes(code[at : at + 2]) == b"\xcd\x29":
            return True
        return self._import_ends(self.places.jumps_to(code, at, rva, ins))


def _is_above(height: int | None, first: int | None) -> bool:
    """Whether the stack is known to be higher than at the ``first`` reading of a place."""
    return height is not None and first is not None and height > first


def _abort_path(code: Code, at: int, ins: Instruction, is64: bool) -> int | None:
    """Where a transaction's start goes on when it is aborted, from its end (``xbegin``)."""
    place = _opcode_at(code, at, is64)
    if bytes(code[place : place + 2]) != b"\xc7\xf8":
        return None
    return int.from_bytes(code[place + 2 : at + ins.length], "little", signed=True)


def _stack_moved(code: Code, at: int, ins: Instruction, is64: bool) -> int | None:
    """By how many bytes an instruction raises the stack pointer, or ``None`` where that is not
    stated in it."""
    place = _opcode_at(code, at, is64)
    op, word = code[place], 8 if is64 else 4
    operand = code[place + 1] if place + 1 < len(code) else 0
    if ins.kind == "push":
        return -word
    # pop of anything but the stack pointer itself: behind a REX.B the register is r12.
    if op == 0x8F or (0x58 <= op <= 0x5F and (op != 0x5C or _rex(code, place, at) & 1)):
        return word
    if op in (0x81, 0x83) and operand in (0xC4, 0xEC):
        by = int.from_bytes(code[place + 2 : at + ins.length], "little", signed=True)
        return by if operand == 0xC4 else -by
    # lea of the stack pointer and a number
    if op == 0x8D and operand in (0x64, 0xA4) and code[place + 2] == 0x24:
        return int.from_bytes(code[place + 3 : at + ins.length], "little", signed=True)
    return None


def _opcode_at(code: Code, at: int, is64: bool) -> int:
    """Where the opcode of the instruction at ``at`` is, behind its prefixes."""
    while at < len(code) and code[at] in _PREFIXES:
        at += 1
    return at + (is64 and at < len(code) and 0x40 <= code[at] <= 0x4F)


def _rex(code: Code, place: int, at: int) -> int:
    """The REX prefix in front of the opcode at ``place``, or 0."""
    held = code[place - 1] if place > at else 0
    return held if 0x40 <= held <= 0x4F else 0


def is_a_return(code: Code, at: int, is64: bool) -> bool:
    """Whether the instruction at ``at`` returns to the caller."""
    place = _opcode_at(code, at, is64)
    return place < len(code) and code[place] in _RETURNS


def only_reads(code: Code, at: int, is64: bool) -> bool:
    """Whether the instruction at ``at`` is one that reads its operand in memory, calls or jumps
    through it or pushes it: any other may store there or hand the place on."""
    place = _opcode_at(code, at, is64)
    if place + 1 >= len(code):
        return False
    if code[place] == 0xFF:
        return (code[place + 1] >> 3) & 7 >= 2
    return code[place] in _READS


def _copies_the_stack_pointer(code: Code, at: int, is64: bool) -> bool:
    """Whether an instruction is a ``mov`` of the stack pointer to another register."""
    place = _opcode_at(code, at, is64)
    if place + 1 >= len(code) or code[place + 1] >> 6 != 3:
        return False
    rex, registers = _rex(code, place, at), code[place + 1]
    if code[place] == 0x8B:
        return registers & 7 == _STACK_POINTER and not rex & 1
    return code[place] == 0x89 and (registers >> 3) & 7 == _STACK_POINTER and not rex & 4


def _place_on_the_stack(code: Code, at: int, ins: Instruction, is64: bool) -> int | None:
    """How far above the stack pointer the operand in memory of an instruction is, where the
    pointer alone and a number name it."""
    place = _opcode_at(code, at, is64)
    end = at + ins.length
    if place + 1 >= end:
        return None
    op, second = code[place], code[place + 1]
    if op == 0x0F:
        if 0x80 <= second <= 0x8F or second in _TWO_BYTE_PLAIN:
            return None
        modrm = place + (3 if second in (0x38, 0x3A) else 2)
    elif op in _ONE_BYTE_MODRM:
        modrm = place + 1
    else:
        return None
    if modrm + 1 >= end or code[modrm] >> 6 == 3 or code[modrm] & 7 != 4:
        return None
    if op == 0x8D and _STACK_POINTER in ins.writes:
        return None  # It moves the stack pointer, and takes no address.
    rex = _rex(code, place, at)
    if code[modrm + 1] & 0x3F != 0x24 or rex & 3:
        return None
    width = (0, 1, 4)[code[modrm] >> 6]
    return int.from_bytes(code[modrm + 2 : modrm + 2 + width], "little", signed=True)


def _loads_the_stack_pointer(code: Code, at: int, is64: bool) -> bool:
    """Whether an instruction that writes the stack pointer gives it a register's or a place's
    value: another stack may hold another way back."""
    place = _opcode_at(code, at, is64)
    if place + 1 >= len(code) or code[place] in (0x5C, 0x94, 0xC9):
        return True
    if code[place] == 0x89:
        return code[place + 1] & 7 == _STACK_POINTER
    if code[place] == 0x8B:
        return (code[place + 1] >> 3) & 7 == _STACK_POINTER
    return code[place] == 0x87
