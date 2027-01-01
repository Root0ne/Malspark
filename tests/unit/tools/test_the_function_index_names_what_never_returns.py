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

from .synthetic_pe import PDATA_RVA, RDATA_RVA, SECTION_ALIGNMENT, TEXT_RVA, SyntheticPE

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

    def __init__(
        self, is64: bool = True, library: str = "KERNEL32.dll", more: str = "TerminateProcess"
    ) -> None:
        ranges = [(s, s + SIZE, PLAIN) for s in (MAIN, MIDDLE, ENDER)]
        self.image = SyntheticPE(
            is64=is64,
            image_base=BASE if is64 else X86_BASE,
            text=bytearray(b"\x90" * 0x400),
            functions=ranges if is64 else [],
        )
        self.image.put("rdata", PLAIN - RDATA_RVA, b"\x01\0\0\0")
        self.image.put("rdata", HANDLED - RDATA_RVA, b"\x09\0\0\0")
        names = ["ExitProcess", "GetLastError", more]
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


def _aborted_transaction(program: _Program) -> None:
    # xbegin, whose abort goes on at the return behind the call.
    program.go(ENDER).raw(b"\xc7\xf8\x06\0\0\0").call_import("ExitProcess").raw(RET)


LEAF, LAST = TEXT_RVA + 0x180, TEXT_RVA + 0x200


def _x86(program: _Program, tmp_path: Path, *starts: int) -> set[int]:
    starts = starts or (MAIN, MIDDLE, ENDER)
    return _named(program.read(tmp_path, function_starts=_starts(*starts)), X86_BASE)


class TestWhatIsNotSaid:
    @pytest.mark.parametrize(
        "doubt",
        [
            _handler,
            _hidden_return,
            _branch_to_a_return,
            _register_jump,
            _breakpoint,
            _other_stack,
            _aborted_transaction,
        ],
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

    @pytest.mark.parametrize("name", ["_EH_prolog", "_SEH_prolog4", "__EH_prolog3_catch"])
    def test_an_x86_function_that_calls_an_imported_prolog(self, tmp_path: Path, name: str) -> None:
        program = _Program(is64=False, more=name)
        program.go(ENDER).call_import(name).call_import("ExitProcess").raw(RET)
        program.go(MIDDLE).call_import("ExitProcess").raw(RET)
        program.go(MAIN).raw(b"\x74\x0a").call(ENDER).call(MIDDLE).raw(RET)
        assert _x86(program, tmp_path) == {MIDDLE}

    @pytest.mark.parametrize("imported", [True, False])
    def test_an_x86_prolog_behind_a_jump(self, tmp_path: Path, imported: bool) -> None:
        program = _Program(is64=False, more="_EH_prolog")
        if imported:
            slot = X86_BASE + program.slots["_EH_prolog"]
            program.go(LEAF).raw(b"\xff\x25" + struct.pack("<I", slot))
        else:
            program.go(LEAF).raw(b"\x64\xa1\0\0\0\0\x64\x89\x25\0\0\0\0" + RET)
        program.go(MIDDLE).call(LEAF, b"\xe9")
        program.go(ENDER).call(MIDDLE).call_import("ExitProcess").raw(RET)
        program.go(LAST).call_import("ExitProcess").raw(RET)
        program.go(MAIN).raw(b"\x74\x0a").call(ENDER).call(LAST).raw(RET)
        assert _x86(program, tmp_path, MAIN, MIDDLE, ENDER, LEAF, LAST) == {LAST}

    @pytest.mark.parametrize(
        ("more", "table"),
        [
            ("_Unwind_Resume", b""),
            ("__gxx_personality_v0", b""),
            # An entry of the table that names a personality, no import.
            ("TerminateProcess", b"\x14\0\0\0\0\0\0\0\x01zPLR\0\x01\x7c\x08"),
        ],
    )
    def test_an_x86_program_that_unwinds_by_tables(
        self, tmp_path: Path, more: str, table: bytes
    ) -> None:
        def read(more: str, table: bytes) -> set[int]:
            program = _chain(_Program(is64=False, more=more))
            program.image.extra_sections.append((b".eh_fram", table + b"\0" * 64, 0x40000040))
            return _x86(program, tmp_path)

        assert read("TerminateProcess", b"") == {MIDDLE, ENDER}
        assert not read(more, table)

    @pytest.mark.parametrize(
        ("is64", "code"),
        [
            (False, b"\x58" + RET),
            (False, b"\x83\xc4\x04" + RET),
            (False, b"\x8d\x64\x24\x04" + RET),
            (True, b"\x48\x83\xc4\x08" + RET),
            # Two return addresses and a jump over the one it kept.
            (False, b"\x58\x59\xff\xe1"),
        ],
    )
    def test_a_call_to_a_function_that_drops_its_return_address(
        self, tmp_path: Path, is64: bool, code: bytes
    ) -> None:
        program = _Program(is64)
        program.image.functions = program.image.functions[:2]
        program.go(ENDER).raw(b"\x90" + RET)
        program.go(MIDDLE).call(ENDER).call_import("ExitProcess").raw(RET)
        program.go(MAIN).raw(b"\x74\x05").call(MIDDLE).raw(RET)
        base = BASE if is64 else X86_BASE

        def read() -> set[int]:
            given = {} if is64 else {"function_starts": _starts(MAIN, MIDDLE, ENDER)}
            return _named(program.read(tmp_path, **given), base)

        assert read() == {MIDDLE}
        program.go(ENDER).raw(code)
        assert not read()
        # The same behind a jump to it.
        program.go(ENDER).raw(b"\x90").call(LEAF, b"\xe9").go(LEAF).raw(code)
        assert not read()

    def test_a_function_that_keeps_its_stack_even(self, tmp_path: Path) -> None:
        program = _Program(is64=False)
        # push, pop, a push the caller takes off again, and a return address moved and put back.
        program.go(ENDER).raw(b"\x53\x6a\x01\x83\xc4\x04\x5b\x59\xff\xe1")
        program.go(MIDDLE).call(ENDER).call_import("ExitProcess").raw(RET)
        program.go(MAIN).raw(b"\x74\x05").call(MIDDLE).raw(RET)
        assert _x86(program, tmp_path) == {MIDDLE}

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


class TestACallerWithAHandler:
    def test_an_x64_caller_is_stated(self, tmp_path: Path) -> None:
        program = _chain(_Program())
        assert artefact_index.CALLERS_THAT_HANDLE not in program.read(tmp_path)
        program.image.functions[0] = (MAIN, MAIN + SIZE, HANDLED)
        answer = program.read(tmp_path)
        assert answer[artefact_index.CALLERS_THAT_HANDLE] == [hex(BASE + MAIN)]
        assert _named(answer) == {MIDDLE, ENDER}

    def test_an_x86_caller_is_stated(self, tmp_path: Path) -> None:
        program = _chain(_Program(is64=False))
        program.go(MAIN).raw(b"\x64\xa1\0\0\0\0").call(MIDDLE).raw(RET)
        answer = program.read(tmp_path, function_starts=_starts(MAIN, MIDDLE, ENDER))
        assert answer[artefact_index.CALLERS_THAT_HANDLE] == [hex(X86_BASE + MAIN)]


def _ladder(links: int) -> bytes:
    """A chain of ``links`` functions, each ending in the one before it, and four long functions
    that call every link behind a branch of its own: each new link asks the four again."""
    program = SyntheticPE(text=bytearray(0x200))
    slots = program.imports_at(0x100, {"KERNEL32.dll": ["ExitProcess"]})
    program.put("rdata", 0x380, b"\x01\0\0\0")
    # The code stands in a section of its own, behind the function table.
    first = PDATA_RVA + (12 * (links + 4) // SECTION_ALIGNMENT + 1) * SECTION_ALIGNMENT
    code = bytearray()
    functions = []
    for link in range(links):
        at = len(code)
        target = slots["ExitProcess"] if link == 0 else first + at - 16
        opcode = b"\xff\x15" if link == 0 else b"\xe8"
        end = first + at + len(opcode) + 4
        code += (opcode + struct.pack("<i", target - end)).ljust(16, b"\xcc")
        functions.append((first + at, end, PLAIN))
    for _long in range(4):
        at = len(code)
        code += b"\x90" * (15 * links)
        for link in range(links):
            code += b"\x74\x05\xe8" + struct.pack("<i", link * 16 - len(code) - 7)
        code += RET
        functions.append((first + at, first + len(code), PLAIN))
        code += b"\xcc" * (-len(code) % 16)
    program.functions = functions
    program.extra_sections = [(b".code", bytes(code), 0x60000020)]
    return program.build()


def test_the_cost_stays_linear(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """What is read is counted in instructions, so the load of the machine has no say."""
    from malspark.tools import no_return

    read = [0]
    plain = no_return.decode

    def counted(*args: Any) -> Any:
        read[0] += 1
        return plain(*args)

    monkeypatch.setattr(no_return, "decode", counted)
    for links in (100, 800):
        target = tmp_path / f"{links}.exe"
        target.write_bytes(_ladder(links))
        read[0] = 0
        answer = artefact_index.function_index(str(target))
        assert read[0] < 12 * target.stat().st_size
        # The long functions are given up, and take nothing from the chain.
        assert len(_named(answer)) == links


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
