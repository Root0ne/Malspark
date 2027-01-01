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

* an exception handler (the unwind data of an x64 function, an access through
  ``fs`` in an x86 function or one it calls);
* a deferred call, behind which a program with its own function table goes on
  after a panic;
* a return in the function's stated range that no branch leads to;
* a stack pointer loaded from a register or from memory.

Only the bytes are read; nothing is run.
"""

from __future__ import annotations

import re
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

# The most bytes of code read for all functions together, and the most places of one function.
CODE_READ = 16 << 20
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
    # Whether the file states a handler for it, or its code was not read whole.
    doubt: bool = False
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
    """What one walk found: whether every path was followed to an end, the places it read, and
    whether it met a call."""

    ends: bool = False
    calls: bool = False
    seen: set[int] = field(default_factory=set)


def never_return(
    image: Image,
    routines: Mapping[int, Routine],
    section: Callable[[int], tuple[int, Code] | None],
    callee: Callable[[int, Instruction], tuple[str, object] | None],
    jumps_to: Callable[[Code, int, int, Instruction], str],
    *,
    own_table: bool = False,
) -> set[int]:
    """The functions of ``routines`` that never return (module docstring)."""
    return _Reading(image, routines, _Places(section, callee, jumps_to), own_table).found()


class _Reading:
    def __init__(
        self, image: Image, routines: Mapping[int, Routine], places: _Places, own_table: bool
    ) -> None:
        self.image = image
        self.routines = routines
        self.places = places
        self.own_table = own_table
        self.room = CODE_READ
        self.ended = {s for s, r in routines.items() if r.name in _NEVER_RETURN_NAMES}
        self.named = any(r.name.startswith(_DEFERS) for r in routines.values())
        self.writable = {s.rva for s in image.sections if s.characteristics & 0x8000_0000}
        self.through_fs: dict[int, bool] = {}
        self.hidden: dict[int, bool] = {}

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
        while asked and self.room > 0:
            new = [s for s in sorted(asked - self.ended) if self._never_returns(s)]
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
        if routine.doubt:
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
        elif any(map(self._uses_fs, (routine.start, *routine.callees))):
            return True
        return self._hides_a_return(routine)

    def _uses_fs(self, start: int) -> bool:
        """Whether an x86 function reads or writes through ``fs``, as one with a handler does."""
        held = self.through_fs.get(start)
        if held is None:
            walk = self._walk(start, cut=False)
            held = not walk.ends or any(map(self._through_fs, walk.seen))
            self.through_fs[start] = held
        return held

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

    def _through_fs(self, rva: int) -> bool:
        found = self.places.section(rva)
        if found is None:
            return True
        at = rva - found[0]
        return 0x64 in found[1][at : _opcode_at(found[1], at, self.image.is64)]

    def _walk(self, start: int, *, cut: bool) -> _Walk:
        """Follow every branch from ``start``.

        With ``cut`` a path ends at a call that never returns, and the walk stops at the first
        path that does not end so; without it every call is walked past, and only the places
        are of use.
        """
        out = _Walk()
        pending = [start]
        while pending:
            rva = pending.pop()
            while rva not in out.seen:
                if rva != start and rva in self.routines:
                    if cut and rva not in self.ended:
                        return out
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
                if ins.kind == "call":
                    out.calls = True
                    if cut and self._call_ends(rva - ins.length, ins):
                        break
                elif ins.target[0] == "branch":
                    pending.append(rva + ins.target[1])
                elif ins.target[0] == "jump":
                    rva += ins.target[1]
                elif ins.kind == "stop":
                    if cut and not self._stop_ends(code, at, rva - ins.length, ins):
                        return out
                    break
                elif (
                    cut
                    and _STACK_POINTER in ins.writes
                    and _loads_the_stack_pointer(code, at, self.image.is64)
                ):
                    return out
        out.ends = True
        return out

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
