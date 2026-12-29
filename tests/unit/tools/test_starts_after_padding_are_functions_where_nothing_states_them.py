"""Where a file states no functions, the places after padding that read as one are its functions.

Each code section is written by the test, one instruction at a time. What
looks like a start and is none (a jump table, a text, a loop head, a case of a
switch, bytes that do not read to an end) is left out, and a file that states
its functions is never searched.
"""

from __future__ import annotations

import struct
from collections.abc import Callable
from typing import Any

import pytest

from malspark.tools import artefact_index, pe_image
from malspark.tools.padded_starts import NOT_ALL_READ, PaddedStarts
from tests.linear_cost import assert_scales

from .synthetic_function_table import RETURN, Program
from .synthetic_pe import DATA_RVA, TEXT_RVA, SyntheticPE

SOURCE = "starts after padding, in code no other source covers"
# An entry stub that calls through a register: nothing it calls is stated.
STUB = b"\xff\xd0\xc3"
NOP3, NOP9 = b"\x0f\x1f\x00", b"\x66\x0f\x1f\x84" + bytes(5)


def _image(pieces: dict[int, bytes], *, is64: bool = True, fill: bytes = b"\xcc") -> SyntheticPE:
    """``.text`` filled with ``fill``, the stub at its start and each piece at its offset."""
    base = 0x140000000 if is64 else 0x400000
    image = SyntheticPE(is64=is64, image_base=base, text=bytearray(fill * 0x400))
    for at, blob in {0: STUB, **pieces}.items():
        image.put("text", at, blob)
    return image


def _index(image: SyntheticPE) -> dict[str, Any]:
    return artefact_index.index_image(
        pe_image.parse(image.build()), pe_info=("ev_0001", {"entry_point": TEXT_RVA})
    )


def _padded(image: SyntheticPE) -> int:
    return int(_index(image)["function_sources"].get(SOURCE, 0))


class TestAFunctionAfterPaddingIsOne:
    def test_it_is_a_source_of_its_own_and_is_walked_on_from(self) -> None:
        body = b"\x48\x8d\x0d" + struct.pack("<i", DATA_RVA + 0x40 - (TEXT_RVA + 0x47))
        body += b"\xe8" + struct.pack("<i", 0x105 - 0x4C) + b"\xc3"
        # What it calls stands at no aligned place, so only the call shows it.
        image = _image({0x40: body, 0x105: RETURN})
        image.put("data", 0x40, b"a plain setting\0")
        answer = _index(image)
        base = image.image_base
        assert answer["function_sources"] == {
            "entry point": 1,
            "call targets the decoder reached": 1,
            SOURCE: 1,
        }
        (row,) = answer["rows"]
        assert row["function"] == hex(base + TEXT_RVA + 0x40)
        assert [text["text"] for text in row["plain_strings"]] == ["a plain setting"]
        assert row["callees"] == [hex(base + TEXT_RVA + 0x105)]
        assert row["size"] == len(body)
        assert f"{SOURCE} 1" in artefact_index.head_text(answer, 1)

    @pytest.mark.parametrize(
        "padding",
        [b"\xcc", b"\x90", b"\x66\x90", NOP3, NOP9, b"\x66\x66" + NOP9[1:] + b"\x90", b"\x90" * 15],
        ids=lambda blob: blob.hex(),
    )
    def test_after_each_padding(self, padding: bytes) -> None:
        # The bytes before end in a return right where the padding starts.
        body = b"\x31\xc0" * 0x20 + b"\xc3" + padding
        image = _image({0x110 - len(body): body, 0x110: RETURN}, fill=b"\x06")
        assert _padded(image) == 1

    def test_a_32_bit_program(self) -> None:
        body = b"\x55\x8b\xec\x85\xc0\x74\x02\x33\xc0\x8b\xe5\x5d\xc2\x04\x00"
        assert _padded(_image({0x40: body, 0x80: body}, is64=False)) == 2

    def test_both_sides_of_a_branch_are_read(self) -> None:
        # test eax, eax; je +8; call 0x200; pad; ret
        body = b"\x85\xc0\x74\x08\xe8" + struct.pack("<i", 0x1F8 - 0x49 + 8) + b"\x90\x90\x90\xc3"
        answer = _index(_image({0x40: body, 0x200: RETURN}))
        base = 0x140000000 + TEXT_RVA
        assert answer["other_callees"][hex(base + 0x40)] == [hex(base + 0x200)]

    def test_a_call_that_does_not_come_back_ends_a_path(self) -> None:
        body = b"\xe8" + struct.pack("<i", 0x80 - 0x45)
        assert _padded(_image({0x40: body, 0x80: RETURN})) == 1  # 0x80 is a call target


def _taking(at: int, text: int) -> bytes:
    """``push`` the address of the text at ``text`` of the data, then return (32-bit)."""
    return b"\x68" + struct.pack("<I", 0x400000 + DATA_RVA + text) + b"\xc3"


def _calling(at: int, target: int) -> bytes:
    return b"\xe8" + struct.pack("<i", target - at - 5)


class TestPaddingEndsNoOtherFunctionSReading:
    """A start only padding suggests is weaker than a branch: no code goes to nobody for it."""

    def _rows(self, pieces: dict[int, bytes]) -> dict[int, list[str]]:
        image = _image(pieces, is64=False)
        image.put("data", 0x40, b"a plain setting\0")
        image.put("data", 0x80, b"another setting\0")
        rows = _index(image)["rows"]
        return {
            int(row["offset"], 16) - TEXT_RVA: [text["text"] for text in row["plain_strings"]]
            for row in rows
        }

    def test_a_block_past_a_padded_start_stays_the_function_s_that_branches_to_it(self) -> None:
        # test eax, eax; je 0x40; jmp eax | padding | xor eax, eax; ret | padding | push; ret
        stub = b"\x85\xc0\x74\x3c\xff\xe0"
        rows = self._rows({0: stub, 0x20: RETURN, 0x40: _taking(0x40, 0x40)})
        assert rows == {0: ["a plain setting"]}

    def test_a_padded_start_another_function_branches_to_is_its_code(self) -> None:
        # 0x80 is found by its padding and calls 0x185, which branches to 0x1C0.
        caller = _calling(0x80, 0x185) + b"\xc3"
        called = b"\x85\xc0\x74" + struct.pack("<b", 0x1C0 - 0x189) + b"\xc3"
        pieces = {0x80: caller, 0x185: called, 0x1C0: _taking(0x1C0, 0x40)}
        assert self._rows(pieces) == {0x185: ["a plain setting"]}
        # Found first, the same block is taken for a start until the branch is read.
        pieces = {
            0x40: _taking(0x40, 0x40),
            0x80: _calling(0x80, 0x25) + b"\xc3",
            0x25: b"\x85\xc0\x74" + struct.pack("<b", 0x40 - 0x29) + b"\xc3",
        }
        assert self._rows(pieces) == {0x25: ["a plain setting"]}

    def test_one_no_function_reads_in_the_end_is_a_start_again(self) -> None:
        # 0x25 jumps to 0xA5, which branches back to 0x40. Once 0xE5 shows 0xA5 to be a
        # function, 0x25 ends at it, and a function is not read before its own start.
        pieces = {
            0x40: _taking(0x40, 0x40),
            0x80: _calling(0x80, 0x25) + _calling(0x85, 0xE5) + b"\xc3",
            0x25: b"\xe9" + struct.pack("<i", 0xA5 - 0x2A),
            0xA5: b"\x85\xc0\x74" + struct.pack("<b", 0x40 - 0xA9) + b"\xc3",
            0xE5: _calling(0xE5, 0xA5) + b"\xc3",
        }
        assert self._rows(pieces) == {0x40: ["a plain setting"]}

    @pytest.mark.parametrize("is64", [False, True], ids=["x86", "x64"])
    def test_a_call_target_found_from_a_padded_start_bounds_no_other_function(
        self, is64: bool
    ) -> None:
        # The entry function branches past 0x25, which only the padded 0x60 calls, to 0x40.
        take = _taking(0x40, 0x40)
        if is64:
            take = (
                b"\x48\x8d\x0d" + struct.pack("<i", DATA_RVA + 0x40 - (TEXT_RVA + 0x47)) + b"\xc3"
            )
        pieces = {
            0: b"\x85\xc0\x74\x3c\xff\xe0",
            0x25: RETURN,
            0x40: take,
            0x60: _calling(0x60, 0x25) + b"\xc3",
        }
        image = _image(pieces, is64=is64)
        image.put("data", 0x40, b"a plain setting\0")
        answer = _index(image)
        assert answer["function_sources"][SOURCE] == 1 and answer["functions_known"] == 3
        (row,) = answer["rows"]
        assert row["offset"] == hex(TEXT_RVA)
        assert [text["text"] for text in row["plain_strings"]] == ["a plain setting"]


class TestABlockAStartCutsOffIsNotLost:
    """What the first walk read, some function has: the first that branches to it."""

    _rows = TestPaddingEndsNoOtherFunctionSReading._rows

    def test_a_block_past_a_called_function(self) -> None:
        # The entry function branches past 0x25, which it calls itself, to 0x40.
        stub = b"\x85\xc0\x74\x3c" + _calling(4, 0x25) + b"\xc3"
        rows = self._rows({0: stub, 0x25: RETURN, 0x40: _taking(0x40, 0x40)})
        assert rows == {0: ["a plain setting"]}

    def test_a_block_before_a_called_function_only_that_one_branches_back_to(self) -> None:
        # test eax, eax; je 0x45; call 0x45; ret, and 0x45 branches back to 0x25.
        stub = b"\x85\xc0\x74\x41" + _calling(4, 0x45) + b"\xc3"
        back = b"\x85\xc0\x74" + struct.pack("<b", 0x25 - 0x49) + b"\xc3"
        rows = self._rows({0: stub, 0x25: _taking(0x25, 0x40), 0x45: back})
        assert rows == {0x45: ["a plain setting"]}

    def test_a_block_led_to_by_a_block_that_was_cut_off(self) -> None:
        # The entry function branches past 0x25 to 0x40, which branches back to 0x33.
        stub = b"\x85\xc0\x74\x3c" + _calling(4, 0x25) + b"\xc3"
        back = b"\x85\xc0\x74" + struct.pack("<b", 0x33 - 0x44) + _taking(0x44, 0x80)
        pieces = {0: stub, 0x25: RETURN, 0x33: _taking(0x33, 0x40), 0x40: back}
        assert self._rows(pieces) == {0: ["a plain setting", "another setting"]}

    def test_a_place_outside_every_reading_is_still_left_out(self) -> None:
        # A jump past the next stated function: another function's code, which none names.
        image = _image({0: b"\xe9" + struct.pack("<i", 0x60 - 5), 0x60: _taking(0x60, 0x40)})
        image.functions = [(TEXT_RVA + 0x20, TEXT_RVA + 0x23)]
        image.put("data", 0x40, b"a plain setting\0")
        assert _index(image)["rows"] == []

    def test_many_blocks_cut_off_cost_no_more_than_their_code(self) -> None:
        def index(count: int) -> Callable[[], Any]:
            # A chain: each piece calls the function after it and branches past it.
            text = bytearray()
            for _ in range(count):
                at = len(text)
                text += b"\x85\xc0\x74\x0a" + _calling(at + 4, at + 9) + RETURN + b"\xcc\xcc"
            image = SyntheticPE(is64=False, image_base=0x400000, text=text + STUB)
            parsed = pe_image.parse(image.build())
            return lambda: artefact_index.index_image(
                parsed, pe_info=("ev_0001", {"entry_point": TEXT_RVA})
            )

        assert_scales(index, 4_000)


JUMP_TABLES = {
    "distances from the table": struct.pack("<4i", -0x20, -0x1C, -0x20, -0x10),
    "offsets from the image base": struct.pack("<4I", *[TEXT_RVA + 0x20 + i for i in range(4)]),
    "addresses": struct.pack("<2Q", *[0x140000000 + TEXT_RVA + 0x20] * 2),
}


class TestWhatIsNoFunction:
    @pytest.mark.parametrize("table", JUMP_TABLES.values(), ids=JUMP_TABLES.keys())
    def test_a_jump_table(self, table: bytes) -> None:
        assert _padded(_image({0x40: table + RETURN})) == 0

    def test_a_32_bit_jump_table(self) -> None:
        table = struct.pack("<4I", *[0x400000 + TEXT_RVA + 0x20 + i for i in range(4)])
        assert _padded(_image({0x40: table + RETURN}, is64=False)) == 0

    @pytest.mark.parametrize(
        "body",
        [
            bytes(16) + b"\xc3",
            b"\x06" + RETURN,
            b"\x85\xc0\x74\x01\xc3\x06",
            b"\xe8\x00\x00\x00\x70\xc3",
            b"\xe9\x00\x00\x00\x70",
            b"\x33\xc0\xcc",
        ],
        ids=[
            "zeros",
            "a byte that is no instruction",
            "one side of a branch that does not read",
            "a call into nothing",
            "a jump into nothing",
            "an interrupt no call stands before",
        ],
    )
    def test_bytes_that_do_not_read_to_an_end(self, body: bytes) -> None:
        assert _padded(_image({0x40: body})) == 0

    def test_a_place_no_path_ends_before(self) -> None:
        # The padding follows an instruction that goes on: a loop head's.
        body = b"\x31\xc0" * 6 + NOP3 + b"\x90" + b"\x31\xc0\xc3"
        image = _image({0x80: body})
        assert _padded(image) == 1  # the piece itself, and not its aligned middle

    def test_a_part_of_a_function_already_read(self) -> None:
        # jmp over a padded, aligned case; the case jumps back into the function.
        head = b"\xff\xe0" + b"\xcc" * 14
        case = b"\x31\xc0\xeb" + struct.pack("<b", 0x44 - 0x64)
        image = _image({0x40: b"\x85\xc0\x74\x10" + head[:12], 0x54: b"\xc3", 0x60: case})
        answer = _index(image)
        assert answer["function_sources"][SOURCE] == 1

    def test_a_loop_head_that_branches_back(self) -> None:
        assert _padded(_image({0x40: b"\x31\xc0\x75\xec\xc3"})) == 0

    @pytest.mark.parametrize(
        "epilogue",
        [
            b"\x5b\xc3",
            b"\x48\x83\xc4\x28\xc3",
            b"\xc9\xc3",
            b"\x48\x8b\xe5\x5d\xc3",
            b"\x53\x5b\x5b\xc3",
        ],
        ids=["pop", "add rsp", "leave", "mov rsp, rbp", "push and two pops"],
    )
    def test_a_block_that_undoes_a_frame_it_did_not_set_up(self, epilogue: bytes) -> None:
        assert _padded(_image({0x40: epilogue})) == 0
        assert _padded(_image({0x40: b"\x55\x48\x83\xec\x28" + epilogue})) == 1

    def test_a_large_frame_a_helper_sets_up_is_the_function_s(self) -> None:
        # mov eax, 0x2000; call the helper; sub rsp, rax; add rsp, 0x2000; ret
        body = b"\xb8\x00\x20\x00\x00\xe8" + struct.pack("<i", 0x100 - 0x4A)
        body += b"\x48\x2b\xe0\x48\x81\xc4\x00\x20\x00\x00\xc3"
        assert _padded(_image({0x40: body, 0x100: RETURN})) >= 1


class TestOnlyWhereNothingStatesTheFunctions:
    def test_a_file_with_an_exception_directory_is_not_searched(self) -> None:
        image = _image({0x40: RETURN, 0x80: RETURN})
        image.functions = [(TEXT_RVA, TEXT_RVA + 3)]
        answer = _index(image)
        assert answer["function_sources"] == {"exception directory": 1, "entry point": 1}
        assert SOURCE not in str(answer)

    def test_a_file_with_a_function_table_of_its_own_is_not_searched(self) -> None:
        program = Program([("runtime.a", RETURN), ("main.main", RETURN)], stride=0x40)
        program.image.text += b"\xcc" * 16 + RETURN
        answer = _index(program.image)
        assert answer["functions_known"] == 2
        assert SOURCE not in answer["function_sources"]

    def test_a_function_it_does_not_state_is_read_on_both_sides_of_a_branch(self) -> None:
        # test eax, eax; je to the return; take the text; ret
        body = b"\x85\xc0\x74\x07\x48\x8d\x0d"
        body += struct.pack("<i", DATA_RVA + 0x40 - (TEXT_RVA + 0x4B)) + b"\xc3"
        image = _image({0x40: body, 0: b"\xe8" + struct.pack("<i", 0x40 - 5) + b"\xc3"})
        image.functions = [(TEXT_RVA, TEXT_RVA + 6)]
        image.put("data", 0x40, b"a plain setting\0")
        (row,) = _index(image)["rows"]
        assert row["offset"] == hex(TEXT_RVA + 0x40)
        assert [text["text"] for text in row["plain_strings"]] == ["a plain setting"]


# A function whose branch goes to the next one: each reads on to the section's end,
# where the last one's branch leaves the code.
READS_ON = b"\x31\xc0" * 3 + b"\x74\x08" + b"\x31\xc0\x90\xc3" + b"\xcc" * 4


class TestTheCostStaysLinear:
    @staticmethod
    def _search(code: bytes) -> Callable[[], tuple[int, bool]]:
        def run() -> tuple[int, bool]:
            search = PaddedStarts(True, 0x140000000, len(code), lambda rva: True)
            found = sum(1 for _ in search.of_section(code, TEXT_RVA, lambda at: False, set()))
            return found, search.cut

        return run

    @pytest.mark.parametrize(
        "unit",
        [b"\xcc" * 16, b"\x90" * 16, RETURN.ljust(16, b"\xcc"), b"\x06".ljust(16, b"\xcc")],
        ids=["interrupts", "no-operations", "functions", "bytes that do not read"],
    )
    def test_a_section_full_of_padding(self, unit: bytes) -> None:
        assert_scales(lambda count: self._search(unit * count), 10_000)

    def test_places_that_all_read_the_same_long_way_stop_at_the_bound_and_say_so(self) -> None:
        assert_scales(lambda count: self._search(READS_ON * count), 4_000)
        assert self._search(READS_ON * 4_000)()[1]

    def test_the_answer_says_when_not_every_place_was_looked_at(self) -> None:
        image = _image({}, fill=b"\xcc")
        image.text = bytearray(STUB.ljust(16, b"\xcc") + READS_ON * 255 + b"\x06" * 16)
        answer = _index(image)
        assert answer["absent"][SOURCE] == NOT_ALL_READ
        assert f"; {SOURCE}: {NOT_ALL_READ}" in artefact_index.head_text(answer, 0)
