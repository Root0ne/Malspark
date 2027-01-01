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

from malspark.tools import artefact_index, pe_image
from malspark.tools.no_return import import_never_returns

from .synthetic_function_table import STRIDE, Program
from .synthetic_pe import PDATA_RVA, RDATA_RVA, SECTION_ALIGNMENT, TEXT_RVA, SyntheticPE

BASE = 0x140000000
X86_BASE = 0x400000
MAIN, MIDDLE, ENDER = TEXT_RVA, TEXT_RVA + 0x80, TEXT_RVA + 0x100
LEAF, DEEP, LAST = TEXT_RVA + 0x180, TEXT_RVA + 0x200, TEXT_RVA + 0x280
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

    def test_a_program_that_states_no_ranges_names_its_imports_alone(self, tmp_path: Path) -> None:
        program = _chain(_Program(is64=False))
        # Not even a loop without an end: a handler may lead out of it, and none is stated.
        program.go(LEAF).raw(b"\xeb\xfe")
        answer = program.read(tmp_path, function_starts=_starts(MAIN, MIDDLE, ENDER, LEAF))
        assert artefact_index.NEVER_RETURN not in answer
        assert artefact_index.CALLERS_THAT_HANDLE not in answer
        assert answer[artefact_index.IMPORTS_NEVER_RETURN] == ["ExitProcess"]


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


def _reads_its_own_address(program: _Program) -> None:
    # call to the next instruction, and the address it pushed taken off again.
    program.go(ENDER).call(ENDER + 5).raw(b"\x58").call_import("ExitProcess")


def _called_from_within(program: _Program) -> None:
    # A call of the function whose return address is a place of its own.
    program.go(ENDER).raw(b"\xeb\x05").call(ENDER).call_import("ExitProcess")


def _takes_its_return_address(program: _Program) -> None:
    # pop rax; call rax
    program.go(ENDER).raw(b"\x58\xff\xd0").call_import("ExitProcess")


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
            _reads_its_own_address,
            _called_from_within,
            _takes_its_return_address,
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

    @staticmethod
    def _behind(tmp_path: Path, write: Write) -> set[int]:
        """What is named where MIDDLE ends the process behind a call to ENDER, and ENDER and
        what ``write`` adds state no range, as a leaf of an x64 program does not."""
        program = _Program()
        program.image.functions = program.image.functions[:2]
        program.go(ENDER).raw(b"\x90" + RET)
        program.go(MIDDLE).call(ENDER).call_import("ExitProcess").raw(RET)
        program.go(MAIN).raw(b"\x74\x05").call(MIDDLE).raw(RET)
        write(program)
        return _named(program.read(tmp_path))

    @pytest.mark.parametrize(
        "code",
        [
            b"\x58" + RET,
            b"\x41\x5c" + RET,
            b"\x48\x83\xc4\x08" + RET,
            b"\x48\x8d\x64\x24\x08" + RET,
            # Two return addresses and a jump over the one it kept.
            b"\x58\x59\xff\xe1",
            # How high the stack is at the return is not stated.
            b"\x48\x89\xcc" + RET,
            b"\x48\x01\xc4" + RET,
            # Nor where it goes on: no instruction of x64.
            b"\x06",
            # Another address pushed in front of it.
            b"\x51" + RET,
            # Written over by a copy of the stack pointer.
            b"\x48\x89\xe0\x48\x89\x08" + RET,
            # Read and called, by a register and where it stands.
            b"\x48\x8b\x04\x24\xff\xd0\xeb\xfe",
            b"\xff\x14\x24\xeb\xfe",
        ],
    )
    def test_a_call_to_a_function_that_may_drop_its_return_address(
        self, tmp_path: Path, code: bytes
    ) -> None:
        assert self._behind(tmp_path, lambda program: None) == {MIDDLE}
        assert not self._behind(tmp_path, lambda program: program.go(ENDER).raw(code) and None)

        def behind_a_jump(program: _Program) -> None:
            program.go(ENDER).raw(b"\x90").call(LEAF, b"\xe9").go(LEAF).raw(code)

        assert not self._behind(tmp_path, behind_a_jump)

        def into_a_function(program: _Program) -> None:
            behind_a_jump(program)
            program.go(MAIN).raw(b"\x74\x0e").go(MAIN + 0x10).call(LEAF).raw(RET)

        assert not self._behind(tmp_path, into_a_function)

    @pytest.mark.parametrize("links", [0, 1, 2])
    def test_return_addresses_dropped_from_a_call_further_down(
        self, tmp_path: Path, links: int
    ) -> None:
        def write(program: _Program) -> None:
            chain = [ENDER, LEAF, DEEP, LAST][: links + 1]
            for caller, called in zip(chain, chain[1:], strict=False):
                program.go(caller).call(called).raw(RET)
            program.go(chain[-1]).raw(b"\x48\x83\xc4" + bytes([8 * (links + 1)]) + RET)

        assert not self._behind(tmp_path, write)

    @pytest.mark.parametrize(
        "code",
        [
            # Taken off on one of two ways to the same return.
            b"\x74\x01" + RET + b"\x58\xeb\xfc",
            b"\x74\x01\x50\x58" + RET,
            # Changed where it stands: added to, written over, exchanged.
            b"\x48\x83\x04\x24\x06" + RET,
            b"\x48\x89\x0c\x24" + RET,
            b"\x48\x87\x0c\x24" + RET,
            # Read and called.
            b"\x48\x8b\x04\x24\xff\xd0\xeb\xfe",
        ],
    )
    def test_a_range_does_not_answer_for_the_return_address(
        self, tmp_path: Path, code: bytes
    ) -> None:
        program = _Program()
        program.go(ENDER).raw(b"\x90" + RET)
        program.go(MIDDLE).call(ENDER).call_import("ExitProcess").raw(RET)
        program.go(MAIN).raw(b"\x74\x05").call(MIDDLE).raw(RET)
        assert _named(program.read(tmp_path)) == {MIDDLE}
        program.go(ENDER).raw(code)
        assert MIDDLE not in _named(program.read(tmp_path))

    def test_a_loop_that_takes_the_stack_down_costs_the_others_nothing(
        self, tmp_path: Path
    ) -> None:
        # DEEP is read before MIDDLE, and calls LEAF: pop rax; jne to it.
        program = _chain(_Program())
        program.image.functions += [(s, s + SIZE, PLAIN) for s in (LEAF, DEEP)]
        program.go(LEAF).raw(b"\x58\x75\xfd" + RET)
        program.go(DEEP).call(LEAF).call_import("ExitProcess")
        assert _named(program.read(tmp_path)) == {MIDDLE, ENDER}

    def test_a_call_through_a_register_may_go_to_what_drops_its_return_address(
        self, tmp_path: Path
    ) -> None:
        def write(program: _Program) -> None:
            # call rax; MAIN calls ENDER, so that the index knows it.
            program.go(MIDDLE).raw(b"\xff\xd0\x90\x90\x90").call_import("ExitProcess")
            program.go(MAIN + 0x10).call(ENDER).raw(RET)
            program.go(MAIN).raw(b"\x74\x0e")

        def dropped(program: _Program) -> None:
            write(program)
            program.go(ENDER).raw(b"\x58" + RET)

        assert self._behind(tmp_path, write) == {MIDDLE}
        assert not self._behind(tmp_path, dropped)

    def test_a_call_through_a_register_to_code_it_takes_the_address_of(
        self, tmp_path: Path
    ) -> None:
        def write(program: _Program) -> None:
            # lea rax, [LEAF]; call rax; LEAF is called by no one.
            program.go(MIDDLE).call(LEAF, b"\x48\x8d\x05").raw(b"\xff\xd0")
            program.call_import("ExitProcess").go(LEAF).raw(RET)

        def dropped(program: _Program) -> None:
            write(program)
            program.go(LEAF).raw(b"\x58" + RET)

        assert self._behind(tmp_path, write) == {MIDDLE}
        assert not self._behind(tmp_path, dropped)

    @pytest.mark.parametrize(
        "even",
        [
            # Two registers kept, a push taken off again, and a place of its own written.
            b"\x41\x54\x53\x6a\x01\x48\x89\x0c\x24\x48\x83\xc4\x08\x5b\x41\x5c" + RET,
            # A register kept, and a jump as over a table.
            b"\x53\xff\xe0",
        ],
    )
    def test_a_function_that_keeps_its_stack_even(self, tmp_path: Path, even: bytes) -> None:
        write: Write = lambda program: program.go(ENDER).raw(even) and None  # noqa: E731
        assert self._behind(tmp_path, write) == {MIDDLE}

    def test_what_stands_behind_the_end_is_no_way_of_the_function(self, tmp_path: Path) -> None:
        def write(program: _Program) -> None:
            # Room taken; given back before the return, still taken where the process ends.
            program.go(ENDER).raw(b"\x48\x83\xec\x18\x74\x05\x48\x83\xc4\x18" + RET)
            # Behind it mov [rsp+18h], rcx, as the code of another way would do at its height.
            program.call_import("ExitProcess").raw(b"\x48\x89\x4c\x24\x18\xeb\xfe")

        assert self._behind(tmp_path, write) == {MIDDLE}

    def test_a_function_that_calls_and_states_no_range(self, tmp_path: Path) -> None:
        def write(program: _Program) -> None:
            program.go(ENDER).call_import("ExitProcess").raw(RET)

        assert self._behind(tmp_path, write) == {MIDDLE}, "ENDER states no range"

    def test_code_the_program_may_write(self, tmp_path: Path) -> None:
        program = SyntheticPE(text=bytearray(0x200))
        slots = program.imports_at(0x100, {"KERNEL32.dll": ["ExitProcess"]})
        program.put("rdata", 0x380, b"\x01\0\0\0")
        at = PDATA_RVA + SECTION_ALIGNMENT
        code = b"\xff\x15" + struct.pack("<i", slots["ExitProcess"] - at - 6) + RET
        program.functions = [(at, at + len(code), PLAIN)]
        for flags, named in ((0x60000020, {at}), (0xE0000020, set())):
            program.extra_sections = [(b".code", code, flags)]
            target = tmp_path / "s.exe"
            target.write_bytes(program.build())
            assert _named(artefact_index.function_index(str(target))) == named

    def test_code_behind_the_end_that_is_not_decoded(self, tmp_path: Path) -> None:
        program = _chain(_Program())
        assert _named(program.read(tmp_path)) == {MIDDLE, ENDER}
        program.go(ENDER + 6).raw(b"\x0f\x0b\x06\x06")
        assert not _named(program.read(tmp_path))

    def test_code_at_bytes_another_section_names_too(self) -> None:
        """The index reads such bytes once more and not again, so it does not know all calls."""
        size = 0x1000
        starts = [TEXT_RVA + size * at for at in range(3)]
        image = pe_image.Image(
            data=b"\xeb\xfe" + b"\x90" * (size - 2),
            image_base=BASE,
            is64=True,
            size_of_image=TEXT_RVA + size * 3,
            sections=[pe_image.Section(".t", s, size, 0, size, 0x60000020) for s in starts],
            function_starts=starts,
            function_ends=[start + size for start in starts],
            function_owners=starts,
        )
        answer = artefact_index.index_image(image)
        assert answer[artefact_index.SHARED_BYTES] == 1
        assert _named(answer) == set(starts[:2])

    @pytest.mark.parametrize(
        "store",
        [
            b"\x48\x89\x05",  # mov [slot], rax
            b"\x48\x87\x05",  # xchg [slot], rax
            b"\x4c\x89\x05",  # mov [slot], r8
            b"\x48\x01\x05",  # add [slot], rax
            b"\xf0\x48\x0f\xb1\x0d",  # lock cmpxchg [slot], rcx
            b"\x0f\x11\x05",  # movups [slot], xmm0
            b"\x48\x8d\x05",  # lea rax, [slot]
        ],
    )
    def test_an_import_slot_the_program_stores_to(self, tmp_path: Path, store: bytes) -> None:
        program = _chain(_Program())
        # An instruction that only reads the slot takes nothing away.
        program.go(MAIN + 0x20).call(program.slots["ExitProcess"], b"\x48\x8b\x05")
        assert _named(program.read(tmp_path)) == {MIDDLE, ENDER}
        program.go(MAIN).raw(b"\x90" * 2).call(program.slots["ExitProcess"], store).raw(RET)
        answer = program.read(tmp_path)
        assert not _named(answer)
        assert artefact_index.IMPORTS_NEVER_RETURN not in answer

    @pytest.mark.parametrize("is64", [True, False])
    def test_an_import_slot_stored_to_by_its_address(self, tmp_path: Path, is64: bool) -> None:
        program = _chain(_Program(is64=is64))
        address = program.image.image_base + program.slots["ExitProcess"]
        load, store = (b"\x48\xa1", b"\x48\xa3") if is64 else (b"\xa1", b"\xa3")
        slot = struct.pack("<Q" if is64 else "<I", address)
        for opcode, named in ((load, True), (store, False)):
            program.go(MAIN).raw(opcode + slot + RET)
            answer = program.read(tmp_path, function_starts=_starts(BASE * is64 + MAIN))
            assert (artefact_index.IMPORTS_NEVER_RETURN in answer) is named

    def test_a_number_stored_to_an_import_slot(self, tmp_path: Path) -> None:
        program = _chain(_Program())
        at = program.slots["ExitProcess"] - MAIN - 11
        program.go(MAIN).raw(b"\x48\xc7\x05" + struct.pack("<ii", at, 0) + RET)
        assert artefact_index.IMPORTS_NEVER_RETURN not in program.read(tmp_path)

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

    def test_a_caller_without_a_range_is_stated(self, tmp_path: Path) -> None:
        program = _chain(_Program())
        program.image.functions = program.image.functions[1:]
        answer = program.read(tmp_path, pe_info=("ev_0001", {"entry_point": MAIN}))
        assert answer[artefact_index.CALLERS_THAT_HANDLE] == [hex(BASE + MAIN)]


class TestAProgramWithItsOwnFunctionTable:
    """A panic in one goes on behind a deferred call, which its names tell from another."""

    @staticmethod
    def _named(
        extra: str, behind: bytes = b"", more: str = "runtime.deferreturn", body: bytes = RET
    ) -> set[str]:
        def call(at: int, name: str) -> bytes:
            return b"\xe8" + struct.pack("<i", names.index(name) * STRIDE - at - 5)

        names = ["main.main", "main.stop", extra, "os.Exit", more]
        stop = call(STRIDE, extra) + call(STRIDE + 5, "os.Exit") + behind
        bodies = [call(0, "main.stop") + RET, stop, body, RET, RET]
        program = Program(list(zip(names, bodies, strict=True)))
        answer = artefact_index.index_image(
            pe_image.parse(program.bytes()), pe_info=("ev_0001", {"entry_point": TEXT_RVA})
        )
        return {name for name in names if program.start(name) in _named(answer)}

    def test_a_call_that_defers_nothing(self) -> None:
        assert self._named("main.note") == {"main.main", "main.stop", "os.Exit"}

    def test_a_call_to_one_that_reads_where_it_is_called_from(self) -> None:
        # mov rax, [rsp]; call rcx; ret, as the code that grows a stack does.
        read = b"\x48\x8b\x04\x24\xff\xd1" + RET
        assert self._named("main.note", body=read) == {"main.main", "main.stop", "os.Exit"}

    def test_a_deferred_call(self) -> None:
        assert self._named("runtime.deferproc") == {"os.Exit"}

    def test_a_return_behind_the_end_where_no_name_tells_a_deferred_call(self) -> None:
        assert self._named("main.note", RET) == {"main.main", "main.stop", "os.Exit"}
        assert self._named("main.note", RET, more="main.more") == {"os.Exit"}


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
        ("api-ms-win-core-processthreads-l1-1-0!ExitProcess", True),
        ("ucrtbase.dll!abort", True),
        ("MSVCR120D.dll!exit", True),
        ("msvcrt!_exit", True),
        ("kernel32hook.dll!ExitProcess", False),
        ("msvcrtx.dll!exit", False),
        ("msvcrt.dll.dll!exit", False),
        ("tools.dll!exit", False),
        ("kernel32 says\nthis.dll!ExitProcess", False),
        ("VCRUNTIME140.dll!_CxxThrowException", False),
        ("KERNEL32.dll!RaiseException", False),
        ("ExitProcess", False),
    ],
)
def test_the_imports_that_never_return_are_known_by_their_library(name: str, known: bool) -> None:
    assert import_never_returns(name) is known
