"""A line of code the judge copies is found with the judge's own words around it.

The words are the judge's and prove nothing: a line that is not in the code is
not found for them, and neither is a row that is words alone. A row that is not
in the entry named is looked for in the others the question showed and in those
that list the same routine.

Every value is synthetic.
"""

from __future__ import annotations

import pytest

from malspark.extractors.act_rows import ActRows, ReadCode, RowCheck
from malspark.schemas.evidence import LedgerEntry
from malspark.schemas.isr_models import ROW_NOT_FOUND
from tests.linear_cost import assert_scales_grown

BODY = (
    '  *(char **)(iVar3 + 8) = "ListServersCloseBuffer";\n'
    "  iVar2 = FUN_00402000(iVar3,iVar2,9,9);\n"
    "  local_40 = &DAT_00405000;\n"
    "  iVar4 = 0;\n"
    "  local_30 = &DAT_00405010;\n"
    "  if (iVar2 != 0) {\n"
    "    FUN_00403000(&DAT_00404000,2,local_40,3);\n"
    "  }\n"
    "  CopyShadows();\n"
    "  XOR AL, BL\n"
)


def _code(eid: str = "ev_0001", start: int = 0x401000, body: str = BODY) -> LedgerEntry:
    return LedgerEntry(
        id=eid,
        agent="reverser",
        tool="decompile_function",
        args={"address": hex(start)},
        output=f"void FUN_{start:08x}(void)\n{{\n{body}}}\n",
    )


def _check(row: str) -> RowCheck:
    return ActRows([_code()]).check("ev_0001", row)


@pytest.mark.parametrize(
    "row",
    [
        'iVar2 = FUN_00402000(iVar3,iVar2,9,9);  (with *(char **)(iVar3 + 8) = "X" before it)',
        "iVar2 = FUN_00402000(iVar3,iVar2,9,9);  (ListServers, level 100; see the pool",
        "FUN_00401000: iVar2 = FUN_00402000(iVar3,iVar2,9,9); local_30 = &DAT_00405010",
        "local_40 = &DAT_00405000; ... local_30 = &DAT_00405010; FUN_00403000(&DAT_00404000,2,"
        "local_40,3);",
        "FUN_00401000 host loop: local_40 = &DAT_00405000 (the verb); local_30 = &DAT_00405010 "
        "(the name); FUN_00403000(&DAT_00404000,2,local_40,3)",
        "FUN_00403000(&DAT_00404000,2,local_40,3) inside the branch, read in ev_0007",
        'FUN_00401000: *(char **)(iVar3 + 8) = "ListServersClose..."',
        "iVar2 = FUN_00402000(iVar3,iVar2,9,9) called from FUN_00401000() with local_40 = "
        "&DAT_00405000 before it",
        "FUN_00403000(&DAT_00404000,2,local_40,3) with local_40 = &DAT_00405000.",
        "local_40 = &DAT_00405000; (the verb)",
        "CopyShadows(); (takes the copies)",
    ],
)
def test_a_line_stands_with_words_around_it(row: str) -> None:
    assert _check(row) == RowCheck()


@pytest.mark.parametrize(
    "row",
    [
        "iVar2 = FUN_00402000(iVar3,iVar2,9,8);  (lists the servers)",
        "FUN_00403000(&DAT_00404000,2,local_40,3); EraseDisk(local_40); (after it)",
        "0x40000000, FUN_00403000(&DAT_00404000,2,local_40,3)",
        'lpName = "wipe /all"; FUN_00403000(&DAT_00404000,2,local_40,3);',
        "IsWatched(); FUN_00403000(&DAT_00404000,2,local_40,3);",
        "CreateIt(...); FUN_00403000(&DAT_00404000,2,local_40,3);",
        "uVar9 = FUN_00403000(&DAT_00404000,2,local_40,3) in the loop",
        "FUN_00403000 (&DAT_00404000,3)",
        "iVar4 = 0; (then CreateIt(a,b) installs it)",
        "EraseCopies via the shell: iVar4 = 0;",
        "if (iVar2 != 0) { (only then)",
        "FUN_00401000 (lists the servers)",
        "FUN_00401000() lists the servers of the network",
        "the routine lists the servers of the network",
    ],
    ids=[
        *("other arguments", "a second call", "a value", "a string given", "a bare call"),
        *("a cut call", "given to another", "spaced", "says nothing", "says nothing in a place"),
        *("a condition", "a name", "no argument", "words"),
    ],
)
def test_what_is_not_in_the_code_is_not_found_for_the_words(row: str) -> None:
    assert _check(row) == RowCheck("", False, ROW_NOT_FOUND)


@pytest.mark.parametrize(
    ("row", "held"),
    [
        ("XOR AL, BL (the loop)", True),
        ("iVar4 = 0; (the start)", True),
        ("XOR AL, CL (the loop)", False),
        ("iVar4 = 0; EraseDisk(local_40); (after it)", False),
        ("lists the servers of the network", False),
    ],
)
def test_lines_that_stand_and_say_nothing_are_told_from_lines_that_do_not(
    row: str, held: bool
) -> None:
    assert _check(row) == RowCheck("", False, ROW_NOT_FOUND)
    assert ActRows([_code()]).holds_every_line("ev_0001", row) is held


class TestInAnotherEntry:
    ROW = "FUN_00403000(&DAT_00404000,2,local_40,3); (starts it)"

    def _elsewhere(self, ledger: list[LedgerEntry], others: list[str]) -> str:
        return ActRows(ledger).elsewhere("ev_0001", self.ROW, others, ReadCode(ledger))

    def test_shown_for_the_technique(self) -> None:
        ledger = [_code(body="  Other(1);\n"), _code("ev_0002", 0x409000)]

        assert self._elsewhere(ledger, ["ev_0002"]) == "ev_0002"
        assert self._elsewhere(ledger, []) == ""

    def test_listing_the_same_routine(self) -> None:
        ledger = [_code(body="  Other(1);\n"), _code("ev_0002")]

        assert self._elsewhere(ledger, []) == "ev_0002"

    def test_a_line_of_several_routines_says_of_none_that_it_is_meant(self) -> None:
        ledger = [
            _code(body="  Other(1);\n"),
            _code("ev_0002", 0x409000),
            _code("ev_0003", 0x40A000),
        ]

        assert self._elsewhere(ledger, ["ev_0002", "ev_0003"]) == ""

    def test_a_line_that_says_nothing_is_looked_for_nowhere_else(self) -> None:
        ledger = [_code(body="  Other(1);\n"), _code("ev_0002")]

        for row in ("iVar4 = 0;", "iVar4 = 0; (the start)"):
            assert ActRows(ledger).elsewhere("ev_0001", row, ["ev_0002"], ReadCode(ledger)) == ""

    def test_two_reads_of_one_routine_are_no_doubt(self) -> None:
        ledger = [
            _code(body="  Other(1);\n"),
            _code("ev_0002", 0x409000),
            _code("ev_0003", 0x409000, BODY + "  Other(2);\n"),
        ]

        assert self._elsewhere(ledger, ["ev_0003", "ev_0002"]) == "ev_0003"


def test_reading_the_words_stays_linear() -> None:
    def build(size: int) -> str:
        return "Do(1) (a " * (size * 5) + "x"

    entry = _code()
    assert_scales_grown(build, 20, lambda row: ActRows([entry]).check("ev_0001", row))
