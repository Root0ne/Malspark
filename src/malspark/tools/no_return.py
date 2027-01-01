"""Which functions of a program never return, read from its code.

A decompiler that does not know it prints what stands behind such a call as the
next step. Two things are known from the start: an import, or a function the
file's own table names, whose documentation says it never returns (a closed
list). From them on, a function never returns where every path from its entry
ends in a call or a jump to such a function, in a fast fail, or in a loop
without an end; each one found may show it of its callers, until none is new.

Nothing is said where the code leaves a doubt: an instruction that is not
decoded, a jump through a register, a breakpoint, a system call, a code section
the program may write, and every way back that is no branch of the function:

* an exception handler (the unwind data of an x64 function; an access through
  ``fs`` in an x86 function or one it calls, a run-time library's prolog that
  sets one, or a file that unwinds by tables);
* a function it calls that drops its return address, and so returns further up;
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
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field

from malspark.tools.call_sites import Instruction, decode
from malspark.tools.pe_image import Code, Image

__all__ = ["CODE_READ", "Routine", "import_never_returns", "is_a_return", "never_return"]

# Imports that end the process or the thread, by how the modules that export them are called.
# None that only asks for the end (``TerminateProcess``), and none that raises
# (``RaiseException``, a C++ throw): a handler may go on right behind the call.
_MODULE = re.compile(r"[A-Za-z0-9_.-]{1,64}")
_SYSTEM = ("kernel32", "kernelbase", "ntdll", "api-ms-win-core-")
_RUNTIME = ("msvcr", "ucrtbase", "api-ms-win-crt-", "vcruntime")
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

# An x86 library function that sets a handler for its caller, and what tells of unwinding by
# tables: an import of its run time, or a table entry that names a personality routine.
_PROLOG = re.compile(r"_+S?EH_prolog")
_UNWINDS = re.compile(r"_+(?:Unwind_|g[a-z]{2}_personality)")
_PERSONALITY = re.compile(rb"\0\0\0\0[\x01\x03]z[A-Z]{0,3}P")
# How many jumps to a jump are followed to what a call reaches.
_HOPS = 8

# The most bytes of code read for all functions together, also as a multiple of the code's
# size, how often one function is asked about, and the most places of one function.
CODE_READ = 16 << 20
_TIMES_READ = 12
_TIMES_ASKED = 6
_PLACES = 20_000

_STACK_POINTER = 4
_PREFIXES = frozenset({0xF0, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65, 0x66, 0x67})
_RETURNS = frozenset({0xC2, 0xC3, 0xCA, 0xCB, 0xCF})


def import_never_returns(name: str) -> bool:
    """Whether an import, named ``module!function``, never returns to its caller."""
    module, _, function = name.rpartition("!")
    return _MODULE.fullmatch(module) is not None and module.lower().startswith(
        _NEVER_RETURN_IMPORTS.get(function, ("!",))
    )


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
    # How many bytes of arguments it takes off the stack where it returns.
    pops: int = 0
    name: str = ""


@dataclass(frozen=True)
class _Places:
    """What the walk asks of the image, as the index answers it."""

    section: Callable[[int], tuple[int, Code] | None]
    # What a call at a place names: ``("import", module!name)``, ``("function", start)``, ``None``.
    callee: Callable[[int, Instruction], tuple[str, object] | None]
    # The import a jump through a slot goes to, or ``""``.
    jumps_to: Callable[[Code, int, int, Instruction], str]


@dataclass
class _Walk:
    """What one walk found: whether every path was followed to an end, the places it read,
    whether it met a call, and the other functions its branches lead to."""

    ends: bool = False
    calls: bool = False
    seen: set[int] = field(default_factory=set)
    leads_to: set[int] = field(default_factory=set)
    # Whether it sets a handler, whether it is one jump and no more, and how far above its
    # return address it leaves the stack.
    handles: bool = False
    only_jumps: bool = False
    drops: int = 0


def never_return(
    image: Image,
    routines: Mapping[int, Routine],
    section: Callable[[int], tuple[int, Code] | None],
    callee: Callable[[int, Instruction], tuple[str, object] | None],
    jumps_to: Callable[[Code, int, int, Instruction], str],
    *,
    own_table: bool = False,
) -> tuple[set[int], set[int]]:
    """The functions of ``routines`` that never return, and the callers of one that may hold a
    handler (module docstring)."""
    reading = _Reading(image, routines, _Places(section, callee, jumps_to), own_table)
    found = reading.found()
    return found, {
        start
        for start, routine in routines.items()
        if not found.isdisjoint(routine.callees) and reading.may_handle(routine)
    }


class _Reading:
    def __init__(
        self, image: Image, routines: Mapping[int, Routine], places: _Places, own_table: bool
    ) -> None:
        self.image = image
        self.routines = routines
        self.places = places
        self.own_table = own_table
        code = sum(section.mapped_size for section in image.code_sections())
        self.room = min(CODE_READ, _TIMES_READ * min(code, len(image.data)))
        self.ended = {s for s, r in routines.items() if r.name in _NEVER_RETURN_NAMES}
        self.named = any(r.name.startswith(_DEFERS) for r in routines.values())
        self.writable = {s.rva for s in image.sections if s.characteristics & 0x8000_0000}
        self.word = 8 if image.is64 else 4
        self.looks: dict[int, _Walk] = {}
        self.hidden: dict[int, bool] = {}
        # Whether an x86 file finds its handlers by tables, which no instruction shows.
        self.by_tables = not image.is64 and (
            any(_UNWINDS.match(_function_of(name)) for name in image.imports_by_slot().values())
            or _PERSONALITY.search(image.data) is not None
        )

    def found(self) -> set[int]:
        callers: dict[int, list[int]] = {}
        for start, routine in self.routines.items():
            for callee in routine.callees:
                callers.setdefault(callee, []).append(start)
        # A function without a return may be one from the start, any other behind such a call.
        bare = [s for s, r in self.routines.items() if not r.returns]
        ends_by_import = [
            s for s, r in self.routines.items() if any(map(import_never_returns, r.imports))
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
        return walk.ends and not self._may_come_back(routine, walk.calls)

    def _may_come_back(self, routine: Routine, calls: bool = True) -> bool:
        """Whether the function may be left for its caller by no branch of its own.

        ``calls`` is whether a call stands on its paths.
        """
        if routine.doubt or routine.handled:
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
        elif self.image.is64:
            # A function that calls states its range; one that does not is no whole function.
            if self.image.function_starts and not routine.ranges and calls:
                return True
        elif self.may_handle(routine):
            return True
        return self._hides_a_return(routine) or self.room <= 0

    def may_handle(self, routine: Routine) -> bool:
        """Whether an exception handler of the function may go on behind a call in it."""
        if routine.handled or self.own_table:
            return routine.handled
        if self.image.is64:
            # Code the file states no range for may lie in a function with one.
            return bool(self.image.function_starts) and not routine.ranges
        return (
            self.by_tables
            or any(_PROLOG.match(_function_of(name)) for name in routine.imports)
            or any(map(self._sets_a_handler, (routine.start, *routine.callees)))
        )

    def _look(self, start: int) -> _Walk:
        """What the function does on any path, calls walked past; read once."""
        held = self.looks.get(start)
        if held is None:
            held = self.looks[start] = self._walk(start, cut=False)
            held.only_jumps = len(held.seen) == 1
            held.seen.clear()
        return held

    def _sets_a_handler(self, start: int) -> bool:
        """Whether an x86 function reads or writes through ``fs``, as one with a handler does,
        or jumps to one that does, or was not read."""
        for _hop in range(_HOPS):
            look = self._look(start)
            if look.handles or not look.ends:
                return True
            if not (look.only_jumps and look.leads_to):
                return False
            (start,) = look.leads_to
        return True

    def _drops(self, start: int) -> bool:
        """Whether a function returns past its caller: it, or one it goes on in, leaves the
        stack above its return address, or one it calls does by more than that one."""
        pending, met = [start], {start}
        while pending and self.room > 0:
            at = pending.pop()
            look = self._look(at)
            routine = self.routines.get(at)
            callees = () if routine is None else tuple(routine.callees)
            if look.drops or any(self._look(c).drops > self.word for c in callees):
                return True
            self.room -= 1 + len(callees)
            pending += look.leads_to - met
            met |= look.leads_to
        return bool(pending)

    def _hides_a_return(self, routine: Routine) -> bool:
        """Whether its stated ranges hold a return, or code not decoded, no branch leads to."""
        held = self.hidden.get(routine.start)
        if held is None:
            held = self.hidden[routine.start] = self._reads_a_hidden_return(routine)
        return held

    def _reads_a_hidden_return(self, routine: Routine) -> bool:
        if not routine.ranges:
            return False
        seen = self._walk(routine.start, cut=False).seen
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

    def _walk(self, start: int, *, cut: bool) -> _Walk:
        """Follow every branch from ``start``.

        With ``cut`` a path ends at a call that never returns, and the walk stops at the first
        path that does not end so; without it every call is walked past, and what the function
        does on its way is noted.
        """
        out = _Walk()
        # Each place with how far the stack pointer is above its value at the entry, where known.
        pending: list[tuple[int, int | None]] = [(start, 0)]
        while pending:
            rva, height = pending.pop()
            while rva not in out.seen:
                if rva != start and rva in self.routines:
                    if cut and rva not in self.ended:
                        return out
                    out.leads_to.add(rva)
                    out.drops = max(out.drops, height or 0)
                    break
                out.seen.add(rva)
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
                    height = self._noted(out, code, at, rva - ins.length, ins, height)
                if ins.kind == "call":
                    out.calls = True
                    if cut and self._call_ends(rva - ins.length, ins):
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
        self, out: _Walk, code: Code, at: int, rva: int, ins: Instruction, height: int | None
    ) -> int | None:
        """Note what one instruction does; how high it leaves the stack pointer."""
        if not self.image.is64:
            out.handles |= 0x64 in code[at : _opcode_at(code, at, False)]
        if ins.kind == "call":
            if self.image.is64 or height is None:
                return height
            _kind, value = self.places.callee(rva, ins) or ("", None)
            callee = self.routines.get(value) if isinstance(value, int) else None
            return height + (callee.pops if callee is not None else 0)
        if ins.kind == "stop":
            if ins.target[0] not in ("jump", "branch") and height is not None:
                # A jump through a register may hold the one return address taken off.
                kept = 0 if is_a_return(code, at, self.image.is64) else self.word
                out.drops = max(out.drops, height if height > kept else 0)
                jumps_to = self.places.jumps_to(code, at, rva, ins)
                out.handles |= _PROLOG.match(_function_of(jumps_to)) is not None
            return height
        if _STACK_POINTER not in ins.writes or height is None:
            return height
        moved = _stack_moved(code, at, ins, self.image.is64)
        return None if moved is None else height + moved

    def _call_ends(self, rva: int, ins: Instruction) -> bool:
        named = self.places.callee(rva, ins)
        if named is None:
            return False
        kind, value = named
        return import_never_returns(str(value)) if kind == "import" else value in self.ended

    def _stop_ends(self, code: Code, at: int, rva: int, ins: Instruction) -> bool:
        """Whether a stop that is no branch is a fast fail or a jump to an import that never
        returns."""
        if bytes(code[at : at + 2]) == b"\xcd\x29":
            return True
        return import_never_returns(self.places.jumps_to(code, at, rva, ins))


def _function_of(name: str) -> str:
    """The function of an import named ``module!function``."""
    return name.rpartition("!")[2]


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
    if op == 0x8F or (0x58 <= op <= 0x5F and op != 0x5C):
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


def is_a_return(code: Code, at: int, is64: bool) -> bool:
    """Whether the instruction at ``at`` returns to the caller."""
    place = _opcode_at(code, at, is64)
    return place < len(code) and code[place] in _RETURNS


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
