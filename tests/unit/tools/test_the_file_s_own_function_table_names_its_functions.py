"""A program's own function table gives the index its functions, their names and whose they are.

The table is found by its structure in each layout the toolchain has written,
whatever its magic, and is taken only when it holds up as a whole and is shown
to be this program's. Every table here is built by the test.
"""

from __future__ import annotations

import logging
import struct
from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from malspark.analysis.function_index_reads import table_row
from malspark.analysis.program_map import program_map
from malspark.tools import artefact_index, function_table, pe_image
from tests.linear_cost import assert_scales

from .synthetic_function_table import (
    BUILD_AT,
    LAYOUTS,
    MIDDLE,
    MODULE_AT,
    NEW,
    OLD,
    RETURN,
    TABLE_AT,
    Program,
    build_information,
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


@pytest.fixture(autouse=True)
def _the_reader_never_fails(caplog: pytest.LogCaptureFixture) -> Iterator[None]:
    """The guard around the reader hides no error of its own code from a test here."""
    yield
    failed = [r.getMessage() for r in caplog.get_records("call") if "could not be read" in r.msg]
    assert not failed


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
}
UNREAD = {
    "a name place below the names": _name_place(-4),
    "a name place past the names": _name_place(0x10000),
    "a name that is no text": _name(b"\xff\xfe"),
    "a name with a control byte": _name(b"a\x07"),
    "a name with a line break": _name("a\u2028".encode()),
    "a name that turns the text around": _name("\u202e".encode()),
    "a name inside another": _name_place(len(NAMES[0]) + 3),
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
        # would cost the name once per function. No record of the module points here.
        program = Program([("a" * 400, RETURN), *_functions(["b"] * 8)], module=False)
        assert _read(program) is not None
        for index in range(1, 9):
            (record,) = struct.unpack_from("<I", program.table, _pairs(program) + 8 * index + 4)
            _break(_pairs(program) + record + 4, struct.pack("<i", index))(program)
        read = function_table.table_of(pe_image.parse(program.bytes()))
        assert read == (None, function_table.TABLE_WITHOUT_NAMES)

    @pytest.mark.parametrize("cut", [1, 9, 40, 72, 200, 600])
    def test_a_file_that_ends_inside_it(self, cut: int) -> None:
        program = Program(_functions())
        data = program.bytes()
        at = data.index(struct.pack("<I", 0xFFFFFFF1))
        assert function_table.table_of(pe_image.parse(data[: at + cut]))[0] is None


class TestNoHeaderTakesTheIndexWithIt:
    @staticmethod
    def _reads_as_none(data: bytes) -> dict[str, Any]:
        image = pe_image.parse(data)
        assert function_table.table_of(image) == (None, "")
        answer = artefact_index.index_image(image, pe_info=("ev_0001", {"entry_point": TEXT_RVA}))
        assert answer["functions_known"] >= 1 and "named_by" not in answer
        return answer

    @pytest.mark.parametrize("module", [True, False], ids=["the record", "the code"])
    @pytest.mark.parametrize("layout", [OLD, MIDDLE])
    @pytest.mark.parametrize("stated", [1 << 63, (1 << 64) - 0x10000, 0])
    def test_an_image_base_no_entry_can_be_measured_from(
        self, stated: int, layout: str, module: bool
    ) -> None:
        data = bytearray(Program(_functions(), layout=layout, module=module).bytes())
        struct.pack_into("<Q", data, 0x80 + 24 + 24, stated)
        self._reads_as_none(bytes(data))

    @pytest.mark.parametrize("text", [(1 << 64) - 8, 1 << 63, 0, 0x140000000 - 0x20])
    def test_a_record_whose_text_start_lies_outside_the_image(self, text: int) -> None:
        program = Program(_functions())
        program.image.put("data", MODULE_AT + 20 * 8, struct.pack("<3Q", text, 0, text))
        self._reads_as_none(program.bytes())

    @pytest.mark.parametrize("error", [OverflowError, struct.error, IndexError, MemoryError])
    def test_an_error_of_the_reader_is_said_and_costs_the_table_only(
        self,
        error: type[Exception],
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        def fail(*_: Any) -> None:
            raise error("bytes of the file")

        monkeypatch.setattr(function_table, "_placed", fail)
        with caplog.at_level(logging.WARNING, logger=function_table.logger.name):
            answer = _index(Program(_functions(), build=MODULES))
        assert answer["functions_known"] >= 1 and "named_by" not in answer
        said = answer["absent"]["the file's own function table"]
        assert said == function_table.TABLE_NOT_READ
        assert said in artefact_index.head_text(answer, 0)
        assert error.__name__ in caplog.text and "bytes of the file" not in caplog.text
        caplog.clear()


class TestANameThatCannotBeReadCostsThatNameOnly:
    @pytest.mark.parametrize("module", [True, False], ids=["the record", "the code"])
    @pytest.mark.parametrize("change", UNREAD.values(), ids=UNREAD.keys())
    def test_the_function_stays_without_a_name(
        self, change: Callable[[Program], None], module: bool
    ) -> None:
        program = Program(_functions(), module=module)
        change(program)
        read = _read(program)
        assert read is not None and read.unread == 1
        assert read.names == ("", *NAMES[1:])
        answer = _index(program)
        assert answer["functions_with_unread_names"] == 1
        assert answer["functions_without_owner"] == 4
        assert len(answer["own_functions"]) == 3
        assert (
            "; 1 function stands without the name the table gives, which cannot be read or is "
            "past the room for names" in artefact_index.head_text(answer, 0)
        )

    def test_a_table_the_record_points_at_is_kept_without_any_name(self) -> None:
        names = [f"main.f{i}\x07" for i in range(9)]
        read = _read(Program(_functions(names)))
        assert read is not None and read.unread == 9 and len(read.starts) == 9
        # Agreement with the code alone does not carry it, and the answer says so.
        answer = _index(Program(_functions(names), module=False))
        said = answer["absent"]["the file's own function table"]
        assert said == function_table.TABLE_WITHOUT_NAMES


def _with_a_payload(
    program: Program, theirs: list[int], *, record: bool = True
) -> tuple[bytes, int]:
    """``program`` with another program's table, whose entries are ``theirs``, before its own.

    The payload's table takes the place in ``.rdata``; the program's own moves to a later
    section, where the module's record (unless ``record`` is false) points at it.
    """
    base = program.image.image_base
    names = [b"main.theirs%d" % i for i in range(len(theirs) - 1)]
    table, _ = table_bytes(NEW, 8, theirs, names, text=base + TEXT_RVA)
    program.image.rdata = bytearray(0x400)
    program.image.put("rdata", TABLE_AT, table)
    program.image.extra_sections = [(b".own", program.table, 0x40000040)]
    at = pe_image.parse(program.bytes()).sections[-1].rva
    if record:
        program.image.put("data", MODULE_AT, struct.pack("<Q", base + at))
        pairs = base + at + _pairs(program)
        program.image.put("data", MODULE_AT + 16 * 8, struct.pack("<Q", pairs))
    return program.bytes(), at


class TestTheTableIsTheOneTheProgramUses:
    SAME = tuple(0x20 * i for i in range(10))

    def test_the_one_the_record_points_at_wins_over_one_that_agrees(self) -> None:
        program = Program(_functions())
        program.image.functions = [(TEXT_RVA + at, TEXT_RVA + at + 3) for at in self.SAME[:-1]]
        data, own = _with_a_payload(program, list(self.SAME))
        image = pe_image.parse(data)
        read, said = function_table.table_of(image)
        assert read is not None and not said
        assert image.rva_of_offset(read.offset) == own
        assert list(read.names) == NAMES

    def test_two_that_agree_and_differ_are_none_and_said(self) -> None:
        program = Program(_functions(), module=False)
        data, _ = _with_a_payload(program, list(self.SAME), record=False)
        read = function_table.table_of(pe_image.parse(data))
        assert read == (None, function_table.TABLES_DISAGREE)

    def test_two_copies_of_one_table_are_that_table(self) -> None:
        program = Program(_functions(), module=False)
        program.image.extra_sections = [(b".x", program.table, 0x40000040)]
        read = _read(program)
        assert read is not None and list(read.names) == NAMES

    def test_a_table_that_shares_most_starts_but_cuts_a_stated_range_is_another_program_s(
        self,
    ) -> None:
        program = Program(_functions(), module=False)
        starts = self.SAME[:-1]
        program.image.functions = [(TEXT_RVA + at, TEXT_RVA + at + 0x18) for at in starts]
        assert _read(program) is not None
        # The last function starts elsewhere: a stated range runs over an entry.
        program.image.functions[-1] = (TEXT_RVA + 0xF8, TEXT_RVA + 0x118)
        assert _read(program) is None

    def test_a_table_whose_entries_mostly_follow_padding_is_not_enough(self) -> None:
        program = Program(_functions() * 3, module=False, is64=False)
        assert _read(program) is not None
        # One in four of the entries stands in the middle of the code.
        for index in range(4, 27, 4):
            program.image.put("text", 0x20 * index - 8, b"\x90" * 8)
        assert _read(program) is None


def _table_with_record(base: int, at: int, names: list[bytes]) -> bytes:
    """A table of ``names`` to stand at ``base + at``, and a record that points at it there."""
    header, count = base + at, len(names)
    entries = [0x20 * i for i in range(count + 1)]
    table, pairs = table_bytes(NEW, 8, entries, names, text=base + TEXT_RVA)
    words = [0] * 28
    words[0], words[16], words[17] = header, header + pairs, count + 1
    words[20] = words[22] = base + TEXT_RVA
    return table + b"\0" * (-len(table) % 8) + struct.pack("<28Q", *words)


class TestWhatStandsBeforeTheProgramsTableDoesNotHideIt:
    """Small tables, about 5 kB in all, that use up the tables compared with the code."""

    @staticmethod
    def _small(count: int) -> bytes:
        tables = bytearray()
        for index in range(count):
            names = [b"main.s%d" % index, b"main.t%d" % index]
            table, _ = table_bytes(NEW, 8, [1, 2, 3], names)
            tables += table + b"\0" * (-len(table) % 16)
        return bytes(tables)

    @staticmethod
    def _read(program: Program, before: bytes) -> tuple[function_table.FunctionTable | None, str]:
        """What is read of ``program`` with ``before`` in front of its own table and record."""
        program.image.rdata = bytearray(before.ljust(TABLE_AT, b"\0"))
        program.image.extra_sections = [(b".own", program.table, 0x40000040)]
        at = pe_image.parse(program.bytes()).sections[-1].rva
        assert len(before) < 0x1000
        if program.module:
            header = program.image.image_base + at
            program.image.put("data", MODULE_AT, struct.pack("<Q", header))
            pairs = struct.pack("<Q", header + _pairs(program))
            program.image.put("data", MODULE_AT + 16 * 8, pairs)
        return function_table.table_of(pe_image.parse(program.bytes()))

    @pytest.mark.parametrize("count", [1, 8, 12])
    def test_the_one_the_record_points_at_is_found(self, count: int) -> None:
        read, said = self._read(Program(_functions()), self._small(count))
        assert read is not None and list(read.names) == NAMES and not said

    def test_tables_the_file_points_at_without_a_record_do_not_hide_it_either(self) -> None:
        program = Program(_functions())
        before = bytearray()
        for _ in range(9):
            at = RDATA_RVA + len(before)
            before += _table_with_record(program.image.image_base, at, [b"main.a", b"main.b"])
            struct.pack_into("<Q", before, len(before) - 8 * 8, 1)  # no lowest address
        read, said = self._read(program, bytes(before))
        assert read is not None and list(read.names) == NAMES and not said

    def test_a_forged_table_with_a_record_does_not_win_by_being_first(self) -> None:
        program = Program(_functions())
        names = [b"main.fake%d" % i for i in range(9)]
        forged = _table_with_record(program.image.image_base, RDATA_RVA, names)
        assert self._read(program, forged + self._small(8)) == (
            None,
            function_table.TABLES_DISAGREE,
        )

    def test_a_table_the_code_agrees_with_is_not_given_when_the_search_was_cut(self) -> None:
        program = Program(_functions(), module=False)
        read, said = self._read(program, self._small(3))
        assert read is not None and list(read.names) == NAMES and not said
        read, said = self._read(Program(_functions(), module=False), self._small(12))
        assert read is None and said == function_table.TABLE_NOT_SETTLED

    def test_no_table_a_record_points_at_is_given_when_places_were_left_out(self) -> None:
        head = struct.pack("<IHBB8Q", 1, 0, 1, 8, 2, 1, 0, 72, 80, 88, 96, 104)
        program = Program(_functions())
        program.image.extra_sections = [(b".x", head * 3000, 0x40000040)]
        read = function_table.table_of(pe_image.parse(program.bytes()))
        assert read == (None, function_table.TABLE_NOT_SETTLED)


class TestTheBuildInformationIsTheProgramsOwn:
    THEIRS = "path\ttheirs.test/x\nmod\ttheirs.test/x\t(devel)\t\n"

    @staticmethod
    def _main(program: Program) -> str | None:
        modules = function_table.build_modules(pe_image.parse(program.bytes()))
        return None if modules is None else modules.main

    def test_another_program_s_record_before_it_is_passed_over(self) -> None:
        program = Program(_functions(), build=MODULES)
        theirs = build_information(self.THEIRS)
        # Aligned and unaligned in constants, and unaligned in the section it is read from.
        program.image.put("rdata", 0x600, theirs)
        program.image.put("rdata", 0x804, theirs)
        program.image.put("data", 0x8, theirs)
        assert self._main(program) == "example.test/tool"
        own = _index(program)["own_functions"]
        store = "example.test/tool/store.(*Box[go.shape.struct { a/b.C }]).Put"
        assert hex(program.image.image_base + program.start(store)) in own

    def test_one_among_the_program_s_variables_is_a_value_it_holds(self) -> None:
        program = Program(_functions())
        base = program.image.image_base + DATA_RVA
        program.image.put("data", BUILD_AT, build_information(self.THEIRS))
        assert self._main(program) == "theirs.test/x"
        ends = [base + BUILD_AT - 0x10, base + 0x180, base + 0x180, base + 0x1C0]
        program.image.put("data", MODULE_AT + 24 * 8, struct.pack("<4Q", *ends))
        assert self._main(program) is None
        program.image.put("data", 0x700, build_information(MODULES))
        assert self._main(program) == "example.test/tool"

    @pytest.mark.parametrize(
        ("text", "main", "unsettled"),
        [
            ("dep\ta.test/m\t(devel)\t\ndep\tb.test/n\tv1.0.0\th1:x=\n", "a.test/m", set()),
            ("dep\tm\t(devel)\t\n", "m", set()),
            ("dep\ta.test/m\t(devel)\n=>\t../m\t(devel)\t\n", "", set()),
            ("dep\ta.test/m\t(devel)\ndep\ta.test/n\t(devel)\n", "", {"a.test/m", "a.test/n"}),
            ("mod\ta.test/m\tv1\th1:x=\ndep\ta.test/n\t(devel)\n", "a.test/m", set()),
        ],
        ids=["built from files", "no dot", "replaced", "two at no version", "a main module"],
    )
    def test_the_main_module(self, text: str, main: str, unsettled: set[str]) -> None:
        modules = function_table._modules(f"path\tcommand-line-arguments\n{text}".encode())
        assert modules is not None
        assert (modules.main, modules.unsettled) == (main, unsettled)
        for package in ("a.test/n/x", "m/x", "net/http"):
            if not main:
                assert modules.owner(package) == function_table.NOT_STATED

    def test_a_program_built_from_files_has_its_own_packages(self) -> None:
        build = "path\tcommand-line-arguments\ndep\texample.test/tool\t(devel)\t\n"
        program = Program(_functions(["example.test/tool/util.Run", "main.main"]), build=build)
        answer = _index(program)
        assert len(answer["own_functions"]) == 2
        assert "functions_without_owner" not in answer


def unowned_name(name: str) -> bool:
    return function_table.owner_of(name, None) == function_table.NOT_STATED


class TestWhoseTheFunctionsAre:
    def test_the_main_package_and_the_main_module_s_packages_are_the_program_s_own(self) -> None:
        program = Program(_functions(), build=MODULES)
        answer = _index(program)
        base = program.image.image_base
        own = [name for name in NAMES if name.startswith(("main.", "example.test/tool/store"))]
        assert list(answer["own_functions"]) == [hex(base + program.start(n)) for n in own]
        assert set(answer["own_functions"].values()) == {len(RETURN)}
        assert "functions_without_owner" not in answer
        assert "packages_without_owner" not in answer
        assert answer["named_by"] == ("the file's own function table and its build information")

    def test_without_build_information_only_main_is_known(self) -> None:
        program = Program(_functions())
        answer = _index(program)
        assert len(answer["own_functions"]) == 3
        # Neither the runtime's function nor the one the compiler made for a type.
        assert answer["functions_without_owner"] == 4
        # A function's package says whose it is, so naming these says it of every function.
        unowned = answer["packages_without_owner"]
        assert unowned == sorted(set(unowned))
        assert {function_table.package_of(n) for n in NAMES if unowned_name(n)} == set(unowned)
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

    def test_a_name_past_what_is_kept_states_its_whole_length(self) -> None:
        body = b"\x48\x8d\x0d" + struct.pack("<i", DATA_RVA + 0x20 - (TEXT_RVA + 7)) + b"\xc3"
        # The package lies past what is kept: it is read from the whole name.
        long = "main." + "y" * 2000 + "/b.f"
        program = Program([(long, body), ("main.g", RETURN)])
        program.image.put("data", 0x20, b"a plain setting\0")
        answer = _index(program)
        (row,) = answer["rows"]
        assert row["name"] == f"{long[:1000]}… ({len(long)} characters)"
        assert "own_code" not in row and len(answer["own_functions"]) == 1
        line = artefact_index.row_line(row, "ev_0009")
        assert f"… ({len(long)} characters)" in line and len(line) < 260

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

    def test_a_name_many_functions_share_is_written_in_a_bounded_answer(self) -> None:
        def answer(count: int) -> tuple[int, dict[str, Any]]:
            table = Program([("runtime.a", RETURN)] * count, stride=4)
            name = b"n" * 200 * count
            blob, pairs = table_bytes(
                NEW,
                8,
                [4 * i for i in range(count + 1)],
                [name] * count,
                text=table.image.image_base + TEXT_RVA,
            )
            # Every record names the first function's name.
            (header,) = struct.unpack_from("<Q", blob, 8 + 3 * 8)
            (after,) = struct.unpack_from("<Q", blob, 8 + 4 * 8)
            assert after - header > len(name) * count
            kept = header + len(name) + 1
            moved = after - kept
            heads = [struct.unpack_from("<Q", blob, 8 + 8 * k)[0] for k in range(3, 8)]
            blob = blob[:kept] + blob[after:]
            heads = [heads[0], *(place - moved for place in heads[1:])]
            blob = blob[:32] + struct.pack("<5Q", *heads) + blob[72:]
            pairs -= moved
            for index in range(count):
                (record,) = struct.unpack_from("<I", blob, pairs + 8 * index + 4)
                at = pairs + record + 4
                blob = blob[:at] + struct.pack("<i", 0) + blob[at + 4 :]
            image = SyntheticPE(text=table.image.text)
            image.extra_sections = [(b".tab", blob, 0x40000040)]
            image.functions = [(TEXT_RVA + 4 * i, TEXT_RVA + 4 * i + 3) for i in range(count)]
            data = image.build()
            return len(data), artefact_index.index_image(pe_image.parse(data))

        size, held = answer(500)
        assert held["functions_with_unread_names"] == 500 - len(held["function_names"]) > 0
        assert sum(map(len, held["function_names"].values())) <= 2 * size
        assert all(n.endswith("(100000 characters)") for n in held["function_names"].values())

    def test_names_are_charged_by_the_bytes_the_answer_writes(self) -> None:
        name = "\U00010348" * 900
        starts = tuple(range(0, 400, 4))
        table = function_table.FunctionTable(0, starts, starts[1:] + (400,), (name,) * 100)
        kept, past = artefact_index._kept_names(table, 10 * 3600 + 3599)
        assert len(kept) == 10 and past == 90

    def test_many_small_tables_the_file_points_at(self) -> None:
        def scan(count: int) -> Callable[[], Any]:
            base, at = 0x140000000, 0x3000
            size = len(_table_with_record(base, 0, [b"main.a", b"main.b"]))
            # Every record names a lowest address that is none, so no table is stated.
            image = SyntheticPE(functions=[(TEXT_RVA, TEXT_RVA + 1)] * count)
            image.extra_sections = [(b".x", bytes(size * count), 0x40000040)]
            at = pe_image.parse(image.build()).sections[-1].rva
            blob = bytearray()
            for index in range(count):
                blob += _table_with_record(base, at + size * index, [b"main.a", b"main.b"])
                struct.pack_into("<Q", blob, len(blob) - 8 * 8, 1)
            image.extra_sections = [(b".x", bytes(blob), 0x40000040)]
            parsed = pe_image.parse(image.build())
            return lambda: function_table._find(parsed)

        assert scan(100)() == (None, function_table.TABLE_NOT_SETTLED)
        assert_scales(scan, 2_000)

    def test_a_file_full_of_one_header_s_address(self) -> None:
        def scan(count: int) -> Callable[[], Any]:
            program = Program(_functions(), module=False)
            address = struct.pack("<Q", program.image.image_base + RDATA_RVA + TABLE_AT)
            program.image.extra_sections = [(b".x", address * count, 0x40000040)]
            parsed = pe_image.parse(program.bytes())
            return lambda: function_table._find(parsed)

        assert_scales(scan, 100_000)

    def test_no_more_places_in_code_are_kept_than_can_be_read(self) -> None:
        head = struct.pack("<IHBB8Q", 1, 0, 1, 8, 2, 1, 0, 72, 80, 88, 96, 104)
        image = SyntheticPE()
        image.extra_sections = [(b".x", head * 3000, 0x60000020)]
        parsed = pe_image.parse(image.build())
        assert len(list(function_table._places(parsed, 10**9))) > 2000
        assert len(list(function_table._places(parsed, 40))) == 41
        assert function_table._find(parsed) == (None, function_table.TABLE_NOT_SETTLED)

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
