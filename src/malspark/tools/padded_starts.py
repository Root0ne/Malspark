"""Function starts read from the padding between functions, in code nothing states a start for.

A compiler starts a function at an aligned address and fills the bytes before
it with one-byte interrupts or no-operations. In a program without a function
table whose calls go through registers, that is all that shows where its
functions are. A place is taken as a start when all of this holds:

* **What stands before it.** It is aligned to sixteen bytes. The bytes before
  it are padding, and what stands before the padding ends a path: a return, a
  jump or a trap, or, before interrupts only, a call that does not come back.
  Four interrupts in a row need nothing before them.
* **What stands at it.** Every path from it, both sides of each branch, decodes
  to a return, a jump out or a call that does not come back, with no byte the
  decoder does not read, and every direct call and jump on the way lands in
  executable code. Two numbers in a row that name places in the code, by an
  address, an offset from the image base or a distance from the place itself,
  are a jump table and no function.
* **That it is no part of another function.** No instruction already read
  covers it. No conditional branch leaves it backwards, no jump lands inside
  code already read as another function's, and no path takes more off the stack
  than it put on.

Other data in a code section fails these: its bytes would have to follow
padding at an aligned place and read to a return along every path, with calls
that land in code. A loop head or a case of a switch, which compilers align
and pad too, fails the last: it branches back, joins its function, or undoes a
frame it did not set up. A block reached only through a computed jump that does
none of that reads as a function of its own, which is why these starts are
named as a source apart. Where a real function fails a check it is left out;
nothing is stated of it.

All checks together decode at most four times the code's bytes
(``PaddedStarts.cut`` says when that ran out), so data built to be read again
and again costs no more than that.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator

import numpy as np

from malspark.tools.call_sites import _LEGACY_PREFIXES, Instruction, decode
from malspark.tools.pe_image import Code

__all__ = ["ALIGNMENT", "NOT_ALL_READ", "PaddedStarts"]

ALIGNMENT = 16

# Said when the checks reached their bound before the last place.
NOT_ALL_READ = (
    "no: more code follows padding than is checked for function starts; the places past "
    "the bound were not looked at"
)

_INTERRUPT = 0xCC
# The no-operations compilers fill with, by their bytes, longest first where one opens another.
_NO_OPERATION = (
    rb"\x90|\x66\x90"
    rb"|[\x66\x2e]*\x0f\x1f(?:\x00|\x40\x00|\x44\x00\x00|\x80\x00{4}|\x84\x00\x00{4})"
    # x86: a register moved to itself, or its own address taken.
    rb"|\x8b\xff|\x89\xf6|\x8d\x76\x00|\x8d\x49\x00|\x8d\x74\x26\x00|\x8d\x64\x24\x00"
    rb"|\x8d[\xb6\x9b\xbf]\x00{4}|\x8d(?:\xb4\x26|\xbc\x27|\xa4\x24)\x00{4}"
)
_NO_OPERATIONS = re.compile(rb"(?:" + _NO_OPERATION + rb")+", re.DOTALL)
# The last bytes a padding can have.
_LAST_BYTES = np.array([0x00, 0x90, 0xCC, 0xF6, 0xFF], dtype=np.uint8)
# Interrupts that are padding whatever stands before them.
_INTERRUPTS_ALONE = 4
# The longest instruction.
_LONGEST = 15
# A stack whose height the bytes do not state.
_UNKNOWN_HEIGHT = 1 << 40


class PaddedStarts:
    """The starts after padding, over all the code sections of one image."""

    def __init__(
        self, is64: bool, image_base: int, code_bytes: int, executable: Callable[[int], bool]
    ) -> None:
        self.is64 = is64
        self.image_base = image_base
        self.word = 8 if is64 else 4
        self.executable = executable
        self.left = 4 * code_bytes + (1 << 12)
        self.cut = False

    def of_section(
        self, code: Code, base: int, covered: Callable[[int], bool], known: set[int]
    ) -> Iterator[int]:
        """The starts in the section at ``base``, by address.

        ``covered`` says whether an instruction was read at a place of the
        section. It and ``known`` are asked again for each place, so a start
        whose code was read before the next is asked for is seen.
        """
        held = np.frombuffer(code, np.uint8)
        first = -base % ALIGNMENT or ALIGNMENT
        places = np.arange(first, len(held), ALIGNMENT)
        for at in places[np.isin(held[places - 1], _LAST_BYTES)].tolist():
            if base + at in known or not self._after_padding(code, at):
                continue
            if self._inside_read(code, at, covered) or self._jump_table(code, base, at):
                continue
            if self.left <= 0:
                self.cut = True
                return
            if self._reads_whole(code, base, at, covered, known):
                yield base + at

    # -- what stands before a place ------------------------------------------------

    def _after_padding(self, code: Code, at: int) -> bool:
        if at < 1 or at >= len(code) or code[at] in (0x00, _INTERRUPT):
            return False
        alone = bytes(code[max(0, at - _INTERRUPTS_ALONE) : at])
        if alone == bytes([_INTERRUPT]) * _INTERRUPTS_ALONE:
            return True
        for length in range(1, min(ALIGNMENT, at + 1)):
            padding = bytes(code[at - length : at])
            interrupts = padding.count(_INTERRUPT) == length
            if not interrupts and _NO_OPERATIONS.fullmatch(padding) is None:
                continue
            if self._path_ends(code, at - length, calls=interrupts):
                return True
        return False

    def _path_ends(self, code: Code, end: int, *, calls: bool) -> bool:
        """Whether an instruction that ends a path ends at ``end``, read from its last bytes."""
        tail = bytes(code[max(0, end - 6) : end]).rjust(6, b"\0")
        if tail[-1] in (0xC3, 0xCB) or tail[-3] == 0xC2 or tail[-2:] == b"\x0f\x0b":
            return True
        if tail[-2] == 0xEB or tail[-5] == 0xE9 or tail[-6:-4] == b"\xff\x25":
            return True
        if tail[-2] == 0xFF and 0xE0 <= tail[-1] <= 0xE7:
            return True
        if not calls:
            return False
        through = tail[-2] == 0xFF and 0xD0 <= tail[-1] <= 0xD7
        return through or tail[-5] == 0xE8 or tail[-6:-4] == b"\xff\x15"

    def _inside_read(self, code: Code, at: int, covered: Callable[[int], bool]) -> bool:
        """Whether an instruction already read starts at the place or runs over it."""
        for back in range(min(_LONGEST, at + 1)):
            if covered(at - back):
                read = decode(code, at - back, self.is64)
                return read is not None and read.length > back
        return False

    def _jump_table(self, code: Code, base: int, at: int) -> bool:
        """Whether the first two numbers at the place each name a place in this section."""
        end = base + len(code)
        for width in (4, 8) if self.is64 else (4,):
            if at + 2 * width > len(code):
                continue
            numbers = [
                int.from_bytes(code[at + skip : at + skip + width], "little", signed=True)
                for skip in (0, width)
            ]
            # An address, an offset from the image base, a distance from the table.
            for origin in (-self.image_base, 0, base + at):
                if all(base <= origin + number < end for number in numbers):
                    return True
        return False

    # -- what stands at it ------------------------------------------------------------

    def _reads_whole(
        self,
        code: Code,
        base: int,
        start: int,
        covered: Callable[[int], bool],
        known: set[int],
    ) -> bool:
        """Whether every path from ``start`` reads to its end and stays the function's own."""
        seen: set[int] = set()
        pending = [(start, 0)]
        while pending:
            at, height = pending.pop()
            before: Instruction | None = None
            sized = False
            while at not in seen:
                called = before is not None and before.kind == "call"
                if at != start and base + at in known:
                    # Only a call that does not come back stands right before a function.
                    if before is None or called:
                        break
                    return False
                if self.left <= 0:
                    self.cut = True
                    return False
                if covered(at):
                    return False
                read = decode(code, at, self.is64)
                if read is None:
                    return False
                seen.add(at)
                self.left -= read.length
                after = at + read.length
                if read.kind == "stop":
                    how, distance = read.target
                    if how == "none":
                        if not _leaves(code, at, called):
                            return False
                        break
                    target = after + distance
                    if how == "branch":
                        if base + target not in known:
                            if target < start or not self._own(code, target, covered):
                                return False
                            pending.append((target, height))
                    else:
                        if self._leaves_to(code, base, start, target, covered, known):
                            break
                        if target < start or not self._own(code, target, covered):
                            return False
                        after = target
                elif read.kind == "call":
                    how, distance = read.target
                    if how == "rel" and not self.executable(base + after + distance):
                        return False
                    if how == "rel" and distance == 0:
                        height += self.word  # its own address, left on the stack
                    if sized and not self.is64:
                        height = _UNKNOWN_HEIGHT  # a helper given a size may move the stack
                else:
                    height = self._height(code, at, read, height)
                    if height < 0:
                        return False
                sized = read.length == 5 and code[at] == 0xB8
                before = read
                at = after
        return True

    @staticmethod
    def _own(code: Code, target: int, covered: Callable[[int], bool]) -> bool:
        return 0 <= target < len(code) and not covered(target)

    def _leaves_to(
        self,
        code: Code,
        base: int,
        start: int,
        target: int,
        covered: Callable[[int], bool],
        known: set[int],
    ) -> bool:
        """Whether an unconditional jump to ``target`` is the last thing the function does.

        To another function's start, to a jump through a slot, or backwards or
        into another section to a place that looks like a start itself.
        """
        if base + target in known and target != start:
            return True
        if not 0 <= target < len(code):
            return self.executable(base + target)
        if covered(target):
            return False
        if bytes(code[target : target + 2]) == b"\xff\x25":
            return True
        aligned = (base + target) % ALIGNMENT == 0
        return target < start and aligned and self._after_padding(code, target)

    def _height(self, code: Code, at: int, read: Instruction, height: int) -> int:
        """How many bytes the path has on the stack after ``read``; negative: more off than on."""
        if not read.moves_stack and 4 not in read.writes:
            return height
        while code[at] in _LEGACY_PREFIXES or (self.is64 and 0x40 <= code[at] <= 0x4F):
            at += 1
        op = code[at]
        word = self.word
        if read.kind == "push" or op == 0xC8:
            return height + word
        if 0x58 <= op <= 0x5F or op in (0x8F, 0x9D):
            return height - word
        if op in (0x60, 0x61):
            return height + (8 if op == 0x60 else -8) * word
        operand = code[at + 1] if op != 0xC9 else 0
        if op in (0x81, 0x83) and operand in (0xC4, 0xE4, 0xEC):
            width = 1 if op == 0x83 else 4
            moved = int.from_bytes(code[at + 2 : at + 2 + width], "little", signed=True)
            return height + (moved if operand == 0xEC else -moved if operand == 0xC4 else 0)
        if op == 0x8D and operand in (0x64, 0xA4) and code[at + 2] == 0x24:
            width = 1 if operand == 0x64 else 4
            return height - int.from_bytes(code[at + 3 : at + 3 + width], "little", signed=True)
        # The stack pointer from a register: a frame given back, or one of a size
        # not read. Either needs something on the stack before it.
        if op in (0x29, 0x2B):
            return _UNKNOWN_HEIGHT
        return _UNKNOWN_HEIGHT if height >= word else -1


def _leaves(code: Code, at: int, called: bool) -> bool:
    """Whether a transfer without a stated target ends a function: a return, a jump
    through a register or a slot, a trap; an interrupt only after a call."""
    while code[at] in _LEGACY_PREFIXES or 0x40 <= code[at] <= 0x4F:
        at += 1
    op = code[at]
    if op in (0xCC, 0xF4):
        return called
    return op in (0x0F, 0xC2, 0xC3, 0xCA, 0xCB, 0xCD, 0xFF)
