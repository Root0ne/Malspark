"""The function index names the functions and imports that never return to their caller.

A listing that runs on behind such a call is read as if the code went on. The index says so
only where every path of a function ends in a call or a jump to one that never returns, a
fast fail or a loop without an end, and says nothing where the code leaves a doubt. Each
image is synthetic (``synthetic_pe``): the test writes the code.
"""

from __future__ import annotations

import struct
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from malspark.tools import artefact_index
from malspark.tools.no_return import import_never_returns

from .synthetic_pe import RDATA_RVA, TEXT_RVA, SyntheticPE

BASE = 0x140000000
X86_BASE = 0x400000
MAIN, MIDDLE, ENDER = TEXT_RVA, TEXT_RVA + 0x80, TEXT_RVA + 0x100
SIZE = 0x40
# Unwind records in ``.rdata``: version 1 without a handler, and with one.
PLAIN, HANDLED = RDATA_RVA + 0x380, RDATA_RVA + 0x390
RET = b"\xc3"

Write = Callable[["_Program"], None]


class _Program:
    """An image of three functions, its code written at their starts one piece at a time."""

    def __init__(self, is64: bool = True, library: str = "KERNEL32.dll") -> None:
        ranges = [(s, s + SIZE, PLAIN) for s in (MAIN, MIDDLE, ENDER)]
        self.image = SyntheticPE(
            is64=is64,
            image_base=BASE if is64 else X86_BASE,
            text=bytearray(b"\x90" * 0x400),
            functions=ranges if is64 else [],
        )
        self.image.put("rdata", PLAIN - RDATA_RVA, b"\x01\0\0\0")
        self.image.put("rdata", HANDLED - RDATA_RVA, b"\x09\0\0\0")
        names = ["ExitProcess", "GetLastError", "TerminateProcess"]
        self.slots = self.image.imports_at(0x100, {library: names})
        self.at = 0

    def go(self, rva: int) -> _Program:
        self.at = rva - TEXT_RVA
        return self

    def raw(self, blob: bytes) -> _Program:
        self.image.put("text", self.at, blob)
        self.at += len(blob)
        return self

    def call(self, target: int, opcode: bytes = b"\xe8") -> _Program:
        end = TEXT_RVA + self.at + len(opcode) + 4
        return self.raw(opcode + struct.pack("<i", target - end))

    def call_import(self, name: str) -> _Program:
        self.image.call_slot(self.at, self.slots[name])
        self.at += 6
        return self

    def read(self, tmp_path: Path, **given: Any) -> dict[str, Any]:
        target = tmp_path / "s.exe"
        target.write_bytes(self.image.build())
        return artefact_index.function_index(str(target), **given)


def _named(answer: dict[str, Any], base: int = BASE) -> set[int]:
    return {int(a, 16) - base for a in answer.get(artefact_index.NEVER_RETURN, [])}


def _starts(*starts: int) -> list[artefact_index.StartSource]:
    return [("the decompiler's list", "ev_0002", [hex(start) for start in starts])]


def _chain(program: _Program) -> _Program:
    """MAIN calls MIDDLE and returns; MIDDLE calls ENDER; ENDER ends the process."""
    program.go(ENDER).call_import("ExitProcess").raw(b"\x90" * 2 + RET)
    program.go(MIDDLE).call_import("GetLastError").call(ENDER).raw(RET)
    return program.go(MAIN).raw(b"\x85\xc0\x74\x05").call(MIDDLE).raw(RET)


class TestWhatIsNamed:
    def test_a_function_that_ends_the_process_and_the_one_that_only_calls_it(
        self, tmp_path: Path
    ) -> None:
        program = _chain(_Program())
        answer = program.read(tmp_path)
        assert _named(answer) == {MIDDLE, ENDER}, "MAIN has a path to its return"
        assert answer[artefact_index.IMPORTS_NEVER_RETURN] == ["ExitProcess"]

    def test_a_loop_without_an_end_and_a_fast_fail(self, tmp_path: Path) -> None:
        program = _Program()
        program.go(ENDER).call_import("GetLastError").raw(b"\xeb\xf8")
        program.go(MIDDLE).call_import("GetLastError").raw(b"\xcd\x29")
        program.go(MAIN).call(ENDER).call(MIDDLE).raw(b"\x90")
        assert {MIDDLE, ENDER} <= _named(program.read(tmp_path))

    def test_an_x86_program_is_read_too(self, tmp_path: Path) -> None:
        answer = _chain(_Program(is64=False)).read(
            tmp_path, function_starts=_starts(MAIN, MIDDLE, ENDER)
        )
        assert _named(answer, X86_BASE) == {MIDDLE, ENDER}


def _handler(program: _Program) -> None:
    program.image.functions[2] = (ENDER, ENDER + SIZE, HANDLED)


def _hidden_return(program: _Program) -> None:
    # Behind a jump to itself, where no branch leads.
    program.go(ENDER + 6).raw(b"\xeb\xfe\x31\xc0" + RET)


def _branch_to_a_return(program: _Program) -> None:
    program.go(ENDER).raw(b"\x74\x06").call_import("ExitProcess").raw(RET)


def _register_jump(program: _Program) -> None:
    program.go(ENDER).raw(b"\x74\x06").call_import("ExitProcess").raw(b"\xff\xe0")


def _breakpoint(program: _Program) -> None:
    program.go(ENDER).raw(b"\x74\x06").call_import("ExitProcess").raw(b"\xcc")


def _other_stack(program: _Program) -> None:
    program.go(ENDER).raw(b"\x48\x89\xcc").call_import("ExitProcess")


class TestWhatIsNotSaid:
    @pytest.mark.parametrize(
        "doubt",
        [_handler, _hidden_return, _branch_to_a_return, _register_jump, _breakpoint, _other_stack],
    )
    def test_a_doubt_leaves_the_function_and_its_callers_out(
        self, tmp_path: Path, doubt: Write
    ) -> None:
        program = _Program()
        program.go(ENDER).call_import("ExitProcess")
        program.go(MIDDLE).call(ENDER)
        program.go(MAIN).call(MIDDLE).raw(RET)
        (tmp_path / "sure").mkdir()
        assert {MIDDLE, ENDER} <= _named(program.read(tmp_path / "sure"))
        doubt(program)
        assert not {MIDDLE, ENDER} & _named(program.read(tmp_path))

    def test_an_x86_function_that_sets_a_handler(self, tmp_path: Path) -> None:
        program = _Program(is64=False)
        # mov eax, fs:[0]
        program.go(ENDER).raw(b"\x64\xa1\0\0\0\0").call_import("ExitProcess").raw(b"\x90" + RET)
        program.go(MAIN).call(ENDER).raw(RET)
        answer = program.read(tmp_path, function_starts=_starts(MAIN, ENDER))
        assert not _named(answer, X86_BASE)

    def test_a_library_of_another_maker_may_export_the_name(self, tmp_path: Path) -> None:
        program = _Program(library="tools.dll")
        program.go(ENDER).call_import("ExitProcess")
        program.go(MAIN).call(ENDER).raw(RET)
        answer = program.read(tmp_path)
        assert ENDER not in _named(answer)
        assert artefact_index.IMPORTS_NEVER_RETURN not in answer

    def test_a_call_that_only_asks_for_the_end(self, tmp_path: Path) -> None:
        program = _Program()
        program.go(ENDER).call_import("TerminateProcess").raw(RET)
        program.go(MAIN).call(ENDER).raw(RET)
        assert not _named(program.read(tmp_path))


@pytest.mark.parametrize(
    ("name", "known"),
    [
        ("KERNEL32.dll!ExitProcess", True),
        ("api-ms-win-crt-runtime-l1-1-0.dll!exit", True),
        ("ucrtbase.dll!abort", True),
        ("tools.dll!exit", False),
        ("kernel32 says\nthis.dll!ExitProcess", False),
        ("VCRUNTIME140.dll!_CxxThrowException", False),
        ("KERNEL32.dll!RaiseException", False),
        ("ExitProcess", False),
    ],
)
def test_the_imports_that_never_return_are_known_by_their_library(name: str, known: bool) -> None:
    assert import_never_returns(name) is known
