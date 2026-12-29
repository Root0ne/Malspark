"""A program's own function table gives the index its functions, their names and whose they are.

The table is found by its structure in each layout the toolchain has written,
whatever its magic, and is taken only when it holds up as a whole and is shown
to be this program's. Every table here is built by the test.
"""

from __future__ import annotations

import struct
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest

from malspark.analysis.function_index_reads import table_row
from malspark.analysis.program_map import program_map
from malspark.tools import artefact_index, function_table, pe_image
from tests.linear_cost import assert_scales

from .synthetic_function_table import (
    LAYOUTS,
    MIDDLE,
    MODULE_AT,
    NEW,
    OLD,
    RETURN,
    TABLE_AT,
    Program,
    table_bytes,
)
from .synthetic_pe import DATA_RVA, RDATA_RVA, TEXT_RVA, SyntheticPE

MODULES = (
    "path\texample.test/tool/cmd\nmod\texample.test/tool\t(devel)\t\n"
    "dep\texample.test/tool/vendored\tv1.0.0\th1:x=\ndep\tother.test/lib.v2\tv2.0.0\th1:x=\n"
)
NAMES = [
    "internal/cpu.Initialize",
    "runtime.main",
    "type:.eq.example.test/tool/store.Key",
    "other.test/lib%2ev2.Open",
    "example.test/tool/store.(*Box[go.shape.struct { a/b.C }]).Put",
    "example.test/tool/vendored.Run",
    "main.main",
    "main.main.func1",
    "main.(*job).run-fm",
]


def _functions(names: list[str] = NAMES) -> list[tuple[str, bytes]]:
    return [(name, RETURN) for name in names]


def _read(program: Program) -> function_table.FunctionTable | None:
    return function_table.table_of(pe_image.parse(program.bytes()))[0]


def _index(program: Program) -> dict[str, Any]:
    return artefact_index.index_image(
        pe_image.parse(program.bytes()), pe_info=("ev_0001", {"entry_point": TEXT_RVA})
    )


class TestTheTableIsFoundByItsStructure:
    @pytest.mark.parametrize("is64", [True, False], ids=["x64", "x86"])
    @pytest.mark.parametrize("layout", LAYOUTS)
    @pytest.mark.parametrize("magic", [None, 0x12345678], ids=["its magic", "another magic"])
    def test_in_every_layout_and_pointer_size(
        self, layout: str, is64: bool, magic: int | None
    ) -> None:
        program = Program(_functions(), layout=layout, is64=is64, magic=magic)
        read = _read(program)
        assert read is not None
        assert list(read.names) == NAMES
        assert list(read.starts) == [program.start(name) for name in NAMES]
        assert read.ends == (*read.starts[1:], read.starts[-1] + program.stride)

    @pytest.mark.parametrize("header_text", [0, 0x7777])
    def test_a_header_without_the_text_start_takes_it_from_the_module_s_record(
        self, header_text: int
    ) -> None:
        read = _read(Program(_functions(), header_text=header_text))
        assert read is not None and read.starts[0] == TEXT_RVA

    def test_without_the_record_the_section_s_start_is_proven_by_the_entry_point_and_the_padding(
        self,
    ) -> None:
        read = _read(Program(_functions(), header_text=0, module=False))
        assert read is not None and read.starts[0] == TEXT_RVA

    def test_without_the_record_the_exception_directory_proves_it(self) -> None:
        program = Program(_functions(), header_text=0, module=False)
        program.image.functions = [(TEXT_RVA + 0x20 * i, TEXT_RVA + 0x20 * i + 3) for i in range(9)]
        assert _read(program) is not None
        # Functions that start elsewhere say the entries are not this program's.
        program.image.functions = [
            (TEXT_RVA + 0x20 * i + 8, TEXT_RVA + 0x20 * i + 16) for i in range(9)
        ]
        assert _read(program) is None

    @pytest.mark.parametrize("layout", LAYOUTS)
    def test_another_program_s_table_among_the_data_is_not_this_one_s(self, layout: str) -> None:
        program = Program(_functions(), layout=layout, module=False)
        # No entry stands after padding: the code is another program's.
        program.image.text = bytearray(b"\x90" * len(program.image.text))
        assert _read(program) is None

    def test_a_name_may_be_empty(self) -> None:
        read = _read(Program(_functions(["", "main.main", ""])))
        assert read is not None and read.names == ("", "main.main", "")


def _break(at: int, blob: bytes) -> Callable[[Program], None]:
    """Overwrite the table at ``at``, counted from its header."""

    def change(program: Program) -> None:
        program.image.put("rdata", TABLE_AT + at, blob)

    return change


def _pairs(program: Program) -> int:
    (offset,) = struct.unpack_from("<Q", program.table, 8 + 7 * 8)
    return int(offset)


def _in_pairs(index: int, value: int) -> Callable[[Program], None]:
    def change(program: Program) -> None:
        _break(_pairs(program) + 4 * index, struct.pack("<I", value))(program)

    return change


def _name(blob: bytes) -> Callable[[Program], None]:
    return _break(8 + 8 * 8, blob)


def _name_place(value: int) -> Callable[[Program], None]:
    def change(program: Program) -> None:
        (record,) = struct.unpack_from("<I", program.table, _pairs(program) + 4)
        _break(_pairs(program) + record + 4, struct.pack("<i", value))(program)

    return change


BROKEN = {
    "a count of none": _break(8, struct.pack("<Q", 0)),
    "a count past the file": _break(8, struct.pack("<Q", 1 << 40)),
    "a count that wraps": _break(8, struct.pack("<Q", (1 << 64) - 1)),
    "a count one too large": _break(8, struct.pack("<Q", len(NAMES) + 1)),
    "offsets out of order": _break(8 + 4 * 8, struct.pack("<Q", 8)),
    "pairs past the file": _break(8 + 7 * 8, struct.pack("<Q", 1 << 50)),
    "another quantum": _break(6, b"\x04"),
    "another pointer size": _break(7, b"\x04"),
    "entries out of order": _in_pairs(4, 0x10),
    "one entry twice": _in_pairs(4, 0x20),
    "entries past the section": _in_pairs(2 * len(NAMES), 0x7FFFFFFF),
    "a record past the file": _in_pairs(2 * len(NAMES) - 1, 0x7FFFFFFF),
    "records that overlap": _in_pairs(3, 0xA9),
    "a name place below the names": _name_place(-4),
    "a name place past the names": _name_place(0x10000),
    "a name that is no text": _name(b"\xff\xfe"),
    "a name with a control byte": _name(b"a\x07"),
}


class TestATableThatDoesNotHoldUpIsNone:
    @pytest.mark.parametrize("change", BROKEN.values(), ids=BROKEN.keys())
    def test_broken(self, change: Callable[[Program], None]) -> None:
        program = Program(_functions())
        assert _read(program) is not None
        change(program)
        assert _read(program) is None
        answer = _index(program)
        assert "named_by" not in answer
        assert "the file's own function table" not in answer["function_sources"]

    def test_a_pointer_layout_s_record_must_repeat_the_address(self) -> None:
        program = Program(_functions(), layout=OLD)
        pairs = 8 + 8
        (record,) = struct.unpack_from("<Q", program.table, pairs + 8)
        _break(record, struct.pack("<Q", 0x140001008))(program)
        assert _read(program) is None

    def test_names_that_overlap(self) -> None:
        # Every record names a place inside one long name: read one by one they
        # would cost the name once per function.
        program = Program([("a" * 400, RETURN), *_functions(["b"] * 8)])
        for index in range(1, 9):
            (record,) = struct.unpack_from("<I", program.table, _pairs(program) + 8 * index + 4)
            _break(_pairs(program) + record + 4, struct.pack("<i", index))(program)
        assert _read(program) is None

    @pytest.mark.parametrize("cut", [1, 9, 40, 72, 200, 600])
    def test_a_file_that_ends_inside_it(self, cut: int) -> None:
        program = Program(_functions())
        data = program.bytes()
        at = data.index(struct.pack("<I", 0xFFFFFFF1))
        assert function_table.table_of(pe_image.parse(data[: at + cut]))[0] is None


class TestWhoseTheFunctionsAre:
    def test_the_main_package_and_the_main_module_s_packages_are_the_program_s_own(self) -> None:
        program = Program(_functions(), build=MODULES)
        answer = _index(program)
        base = program.image.image_base
        own = [name for name in NAMES if name.startswith(("main.", "example.test/tool/store"))]
        assert list(answer["own_functions"]) == [hex(base + program.start(n)) for n in own]
        assert set(answer["own_functions"].values()) == {len(RETURN)}
        assert "functions_without_owner" not in answer
        assert answer["named_by"] == ("the file's own function table and its build information")

    def test_without_build_information_only_main_is_known(self) -> None:
        program = Program(_functions())
        answer = _index(program)
        assert len(answer["own_functions"]) == 3
        # Neither the runtime's function nor the one the compiler made for a type.
        assert answer["functions_without_owner"] == 4
        head = artefact_index.head_text(answer, len(answer["rows"]))
        assert "the file's own function table 9" in head
        assert (
            "the program's own code has 3 functions, named by the file's own function table; "
            "4 more are in packages whose owner the file does not state, or have no name, and "
            "are not counted as its own" in head
        )

    @pytest.mark.parametrize(
        ("name", "package"),
        [
            ("main.main", "main"),
            ("main.(*T).m-fm", "main"),
            ("main.init.0", "main"),
            ("gopkg.test/yaml%2ev3.(*parser).peek", "gopkg.test/yaml.v3"),
            ("a.test/b/c.F[go.shape.struct { x.test/y.Z }]", "a.test/b/c"),
            ("go.uber.test/zap.New", "go.uber.test/zap"),
            ("go/ast.Walk", "go/ast"),
            ("go.(*struct { sync.Mutex }).Lock", ""),
            ("go:(*struct { sync.Mutex }).Lock", ""),
            ("type:.eq.main.key", ""),
            ("type..hash.a.test/b.K", ""),
            ("_rt0_amd64", ""),
        ],
    )
    def test_the_package_a_name_states(self, name: str, package: str) -> None:
        assert function_table.package_of(name) == package

    def test_a_package_no_module_has_is_not_placed(self) -> None:
        modules = function_table.Modules("a.test/m", frozenset({"b.test/n"}))
        assert modules.owner("a.test/m/x") == function_table.OWN
        assert modules.owner("a.test/mm") == function_table.NOT_STATED
        assert modules.owner("b.test/n/x") == function_table.OTHER
        assert modules.owner("net/http") == function_table.OTHER

    def test_the_build_information_of_an_older_program_is_read_through_its_pointers(self) -> None:
        program = Program(_functions(), layout=MIDDLE)
        base = program.image.image_base
        text = b"\x01" * 16 + MODULES.encode() + b"\x01" * 16
        at = program.image.put("data", 0x500, text)
        said = program.image.put("data", 0x4F0, struct.pack("<QQ", base + at, len(text)))
        header = b"\xff Go buildinf:" + bytes([8, 0]) + struct.pack("<QQ", 0, base + said)
        program.image.put("data", 0x100, header)
        modules = function_table.build_modules(pe_image.parse(program.bytes()))
        assert modules is not None and modules.main == "example.test/tool"

    @pytest.mark.parametrize(
        "record",
        [
            b"",
            bytes([8, 2]) + bytes(16) + b"\xff" * 12,
            bytes([8, 2]) + bytes(16) + b"\x03abc\xff\xff\xff\x7f",
            bytes([8, 0]) + b"\xff" * 16,
            bytes([4, 0]) + b"\xff" * 16,
        ],
    )
    def test_build_information_that_does_not_hold_up_states_nothing(self, record: bytes) -> None:
        program = Program(_functions())
        program.image.put("data", 0x100, b"\xff Go buildinf:" + record)
        assert function_table.build_modules(pe_image.parse(program.bytes())) is None


class TestWhatTheAnswerSays:
    def _program(self) -> Program:
        """``main.run`` refers to a text and calls ``main.leaf``, whose code is a return."""
        body_at = TEXT_RVA + 0x20 * 2
        body = b"\x48\x8d\x0d" + struct.pack("<i", DATA_RVA + 0x20 - (body_at + 7))
        body += b"\xe8" + struct.pack("<i", 0x20 - 12) + b"\xc3"
        program = Program(
            [
                ("runtime.a", RETURN),
                ("runtime.b", RETURN),
                ("main.run", body),
                ("main.leaf", RETURN),
            ]
        )
        program.image.put("data", 0x20, b"a plain setting\0")
        return program

    def test_the_one_reading_of_the_answer_finds_names_sizes_and_own_code(self) -> None:
        program = self._program()
        answer = _index(program)
        entry = SimpleNamespace(id="ev_0009", tool="function_index", ok=True, structured=answer)
        base = program.image.image_base
        read = program_map([entry])
        run, leaf = base + program.start("main.run"), base + program.start("main.leaf")
        assert read.own() == (run, leaf)
        found = read.function_at(run)
        assert found is not None
        assert (found.name, found.own, found.size, found.artefacts) == ("main.run", True, 13, 1)
        assert read.name_at(leaf) == "main.leaf"
        assert read.name_at(base + TEXT_RVA) == "runtime.a"
        assert read.named_by == "the file's own function table"

    def test_the_row_s_line_names_the_function_and_reads_back(self) -> None:
        program = self._program()
        (row,) = _index(program)["rows"]
        line = artefact_index.row_line(row, "ev_0009")
        address = hex(program.image.image_base + program.start("main.run"))
        assert line.startswith(f'- {address} (named "main.run", own code): refers to 1 plain')
        read = table_row(line)
        assert read is not None and read[0] == int(address, 16)

    def test_a_long_name_is_cut_with_its_length_and_quoted(self) -> None:
        row = {"function": "0x401000", "name": 'main."x' + "y" * 500}
        line = artefact_index.row_line(row, "ev_0009")
        assert "(507 characters)" in line and len(line) < 260
        assert table_row(line) is not None

    def test_the_table_s_functions_are_read_over_their_whole_range(self) -> None:
        """Code after a return the decoder cannot get past is the function's too."""
        body = b"\xff\xe0" + RETURN  # jmp rax, then a block only that jump reaches
        program = Program([("runtime.a", RETURN), ("main.far", body)])
        answer = _index(program)
        assert list(answer["own_functions"].values()) == [len(body)]

    def test_a_start_inside_a_function_of_the_table_is_that_function_s(self) -> None:
        call = b"\xe8" + struct.pack("<i", 0x20 + 1 - 5) + b"\xc3"
        program = Program([("main.a", call), ("runtime.b", b"\x90" + RETURN)])
        answer = artefact_index.index_image(
            pe_image.parse(program.bytes()),
            function_starts=[("lister", "ev_0002", [hex(TEXT_RVA + 0x22), hex(TEXT_RVA)])],
        )
        base = program.image.image_base
        assert answer["functions_known"] == 2
        assert answer["other_callees"] == {hex(base + TEXT_RVA): [hex(base + TEXT_RVA + 0x20)]}
        assert answer["function_sources"]["lister function starts"] == 1
        assert answer["starts_inside_functions"] == 1
        assert "1 start another source states lies inside one of the table's functions" in (
            artefact_index.head_text(answer, 0)
        )

    def test_a_second_range_of_the_exception_directory_is_part_of_its_function(self) -> None:
        program = Program(_functions())
        at = program.start("main.main")
        program.image.functions = [(at, at + 1), (at + 1, at + 3)]
        answer = _index(program)
        assert answer["functions_known"] == len(NAMES)
        assert answer["function_sources"]["exception directory"] == 1

    def test_the_served_answer_carries_it(self, tmp_path: Any) -> None:
        program = self._program()
        path = tmp_path / "s.exe"
        path.write_bytes(program.bytes())
        whole = artefact_index.served_index(path)
        assert whole["named_by"] == "the file's own function table"
        assert '(named "main.run", own code)' in whole["table"]
        run, leaf = (
            hex(program.image.image_base + program.start(name))
            for name in ("main.run", "main.leaf")
        )
        assert whole["own_functions"] == {run: 13, leaf: 3}
        assert whole["function_names"] == {run: "main.run", leaf: "main.leaf"}
        one = artefact_index.served_index(path, hex(program.start("main.leaf")))
        assert '(named "main.leaf", own code)' in one["row"]
        assert "own_functions" not in one

    def test_a_file_without_a_table_says_nothing_of_one(self) -> None:
        image = SyntheticPE(functions=[(TEXT_RVA, TEXT_RVA + 0x10)])
        image.put("text", 0, RETURN)
        answer = artefact_index.index_image(pe_image.parse(image.build()))
        for key in ("named_by", "own_functions", "function_names", "functions_without_owner"):
            assert key not in answer
        assert answer["function_sources"] == {"exception directory": 1}


class TestTheCostStaysLinear:
    def test_many_places_that_look_like_a_header(self) -> None:
        def scan(count: int) -> Callable[[], Any]:
            # Each header fits the scan and names one list that breaks at its end.
            size = count * 72
            head = struct.pack("<IHBB8Q", 1, 0, 1, 8, count // 4, 1, 0, 72, 80, 88, 96, 104)
            image = SyntheticPE()
            image.extra_sections = [(b".x", (head * count)[:size], 0x40000040)]
            parsed = pe_image.parse(image.build())
            return lambda: function_table._find(parsed)

        assert scan(3000)()[0] is None
        assert_scales(scan, 20_000)

    def test_many_tables_that_share_one_endless_name(self) -> None:
        def scan(count: int) -> Callable[[], Any]:
            base = 0x140000000
            image = SyntheticPE()
            size = 128
            tables = bytearray()
            for index in range(count):
                # Both names lie past every table and never end in a printable way.
                name = size * (count - index)
                pairs = [base + TEXT_RVA, 56, base + TEXT_RVA + 1, 88, base + TEXT_RVA + 2]
                blob = struct.pack("<IHBBQ5Q", 1, 0, 1, 8, 2, *pairs)
                blob = blob.ljust(56, b"\0") + struct.pack("<Qi", pairs[0], name)
                blob = blob.ljust(88, b"\0") + struct.pack("<Qi", pairs[2], name + 1)
                tables += blob.ljust(size, b"\0")
            image.extra_sections = [(b".x", bytes(tables) + b"a" * size * count, 0x40000040)]
            parsed = pe_image.parse(image.build())
            return lambda: function_table._find(parsed)

        assert scan(100)() == (None, function_table.TABLE_NOT_SETTLED)
        assert_scales(scan, 60_000, factor=4)

    def test_whole_tables_that_are_not_this_program_s_are_counted_and_said(self) -> None:
        program = Program(_functions(), module=False)
        program.image.text = bytearray(b"\x90" * len(program.image.text))
        table = program.table + b"\0" * (-len(program.table) % 16)
        program.image.extra_sections = [(b".x", table * 40, 0x40000040)]
        read, said = function_table.table_of(pe_image.parse(program.bytes()))
        assert read is None and said == function_table.TABLE_NOT_SETTLED
        answer = _index(program)
        assert answer["absent"]["the file's own function table"] == said

    def test_a_table_of_many_entries(self) -> None:
        def read(count: int) -> Callable[[], Any]:
            stride = 16
            image = SyntheticPE(functions=[(TEXT_RVA, TEXT_RVA + 1)] * 100)
            code = RETURN.ljust(stride, b"\xcc") * count
            image.extra_sections = [(b".code", code, 0x60000020)]
            text = pe_image.parse(image.build()).sections[-1].rva
            table, _ = table_bytes(
                NEW,
                8,
                [stride * i for i in range(count + 1)],
                [b"main.f%d" % i for i in range(count)],
                text=image.image_base + text,
            )
            image.extra_sections.append((b".tab", table, 0x40000040))
            image.functions = [(text + stride * i, text + stride * i + 3) for i in range(100)]
            parsed = pe_image.parse(image.build())
            return lambda: function_table._find(parsed)[0]

        assert len(read(200_000)().starts) == 200_000
        assert_scales(read, 25_000)


def test_the_module_record_is_read_where_it_points_at_this_table_only() -> None:
    program = Program(_functions(), header_text=0)
    program.image.text = bytearray(b"\x90" * len(program.image.text))
    assert _read(program) is not None  # the record alone shows it
    base = program.image.image_base
    program.image.put("data", MODULE_AT + 16 * 8, struct.pack("<Q", base + RDATA_RVA))
    assert _read(program) is None
