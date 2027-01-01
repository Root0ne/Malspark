"""Which row of which entry shows an act, and which entries a technique is offered.

A row stands where the run's ledger holds its entry, the call answered, the
row is found in the answer and its kind can show an act: a line of code, or a
record of the run in which a process, a flow or a query stands beside an
event. The kind is read from what the entry declares or holds, never from a
tool's name.

Every value is synthetic.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.core.declared_reading import facts_record
from malspark.extractors.act_rows import MAX_OFFERED, ActRows, ReadCode, RowCheck, row_stands
from malspark.schemas.evidence import LedgerEntry
from malspark.schemas.isr_models import ROW_NOT_FOUND
from tests.linear_cost import assert_scales_grown

CODE = (
    "void FUN_00401000(void)\n{\n"
    '  hFile = CreateFileW(L"C:\\\\note.txt", 0x40000000, 0, 0, 2, 0x80, 0);\n'
    "  FUN_00402000(hFile);\n}\n"
)
EVENT = "cmd.exe /c vssadmin delete shadows /all"


def _entry(tool: str, held: Any, eid: str = "ev_0001", **more: Any) -> LedgerEntry:
    if isinstance(held, str):
        return LedgerEntry(id=eid, tool=tool, output=held, **{"agent": "reverser", **more})
    said = json.dumps(held)
    return LedgerEntry(
        id=eid, tool=tool, output=said, structured=held, **{"agent": "reverser", **more}
    )


def _declared(source: str, tool: str, held: Any, eid: str = "ev_0001") -> LedgerEntry:
    entry = _entry(tool, held, eid, source=source)
    return entry.model_copy(update={"facts": facts_record(source, tool)})


def _signatures() -> LedgerEntry:
    return _entry(
        "sandbox_signatures",
        {
            "signatures": [{"name": "Deletes copies", "description": "a rule's own words"}],
            "indicators": [
                {
                    "signature": "Deletes copies",
                    "description": f"command {EVENT}",
                    "process": {"id": "12", "name": "a.exe"},
                },
                {"signature": "Lists processes", "process": {"id": "12"}, "time": 3},
            ],
        },
    )


PROCESSES = _entry(
    "sandbox_processes",
    {"processes": [{"pid": 12, "ppid": 4, "name": "a.exe", "command_line": EVENT}]},
)


class TestARowThatStands:
    def test_a_line_of_code(self) -> None:
        line = 'hFile = CreateFileW(L"C:\\\\note.txt", 0x40000000, 0, 0, 2, 0x80, 0);'

        assert row_stands(_entry("decompile_function", CODE), line) == ""

    def test_a_process_with_its_command_line(self) -> None:
        assert row_stands(PROCESSES, EVENT) == ""

    def test_a_signature_s_indicator_with_its_event(self) -> None:
        assert row_stands(_signatures(), f'"description": "command {EVENT}"') == ""

    def test_an_indicator_copied_with_its_fields_in_another_order_or_some_left_out(self) -> None:
        copied = {"process": {"name": "a.exe", "id": "12"}, "description": f"command {EVENT}"}

        assert row_stands(_signatures(), json.dumps(copied)) == ""
        copied["process"]["id"] = "13"
        other = ActRows([_signatures()]).check("ev_0001", json.dumps(copied))
        assert other == RowCheck("", False, ROW_NOT_FOUND)

    def test_code_of_a_tool_nobody_declared(self) -> None:
        assert row_stands(_entry("lift_routine", CODE), "FUN_00402000(hFile);") == ""
        assert row_stands(_entry("lift_routine", {"pseudo": CODE}), "FUN_00402000(hFile);") == ""

    @pytest.mark.parametrize(
        ("held", "row"),
        [
            ({"procs": [{"pid": 7, "cmdline": EVENT}]}, EVENT),
            ({"events": [{"process": "a.exe", "api": "DeleteFileW"}]}, '"api": "DeleteFileW"'),
            ({"flows": [{"src": "10.0.0.5", "dst": "192.0.2.7", "dport": 443}]}, "192.0.2.7"),
            ({"dns": [{"query": "a.example", "rcode": "NXDOMAIN"}]}, '"rcode": "NXDOMAIN"'),
            (f"pid: 7 a.exe C:\\a.exe {EVENT}", f"pid: 7 a.exe C:\\a.exe {EVENT}"),
            ("10.0.0.5:49200 -> 192.0.2.7:443 tcp", "10.0.0.5:49200 -> 192.0.2.7:443 tcp"),
        ],
        ids=["process", "call", "flow", "query", "process line", "flow line"],
    )
    def test_a_record_of_the_run_of_a_tool_nobody_declared(self, held: Any, row: str) -> None:
        assert row_stands(_entry("watch_guest", held), row) == ""

    @pytest.mark.parametrize(
        "row",
        [
            "hFile=CreateFileW(L'C:\\note.txt',\n   0x40000000, 0, 0, 2, 0x80, 0);",
            'hFile = CreateFileW(L\\"C:\\\\\\\\note.txt\\", 0x40000000, 0, 0, 2, 0x80, 0);',
            "3: hFile = CreateFileW(L\u201cC:\\note.txt\u201d, 0x40000000, 0, 0, 2, 0x80, 0);",
            'hFile = CreateFileW(L"C:\\note.txt", ... 0x80, 0);',
        ],
        ids=["white space", "escapes", "a line number", "a cut"],
    )
    def test_a_row_copied_in_another_form_is_found(self, row: str) -> None:
        checked = ActRows([_entry("decompile_function", CODE)]).check("ev_0001", row)

        assert checked == RowCheck()

    def test_a_row_the_answer_numbers_or_cuts_is_found(self) -> None:
        numbered = "\n".join(f"{n}: {line}" for n, line in enumerate(CODE.splitlines(), 1))
        copied = "0x40000000, 0, 0, 2, 0x80, 0);\n FUN_00402000(hFile);"

        assert ActRows([_entry("decompile_function", numbered)]).check("ev_0001", copied).found

    def test_a_repeat_is_read_as_the_entry_that_holds_its_answer(self) -> None:
        first = _entry("decompile_function", CODE)
        again = LedgerEntry(
            id="ev_0002", agent="b", tool="decompile_function", output="", repeated_of="ev_0001"
        )

        assert ActRows([first, again]).check("EV_0002", "FUN_00402000(hFile);") == RowCheck()


class TestARowThatDoesNot:
    @pytest.mark.parametrize(
        ("entry", "said"),
        [
            (
                _entry("capa", {"capabilities": [{"rule": "encrypt data", "addresses": ["0x1"]}]}),
                "a rule match",
            ),
            (
                _entry("yara_scan", {"matches": [{"rule": "encrypt data"}]}),
                "a rule match",
            ),
            (_entry("extract_strings", {"strings": ["encrypt data"]}), "strings"),
            (
                _entry("get_xrefs_to", "encrypt data: from 00401010 in FUN_00401000 [CALL]"),
                "cross-references",
            ),
        ],
        ids=["capability rule", "signature rule", "string", "cross-reference"],
    )
    def test_one_of_an_entry_that_shows_no_act_by_itself(
        self, entry: LedgerEntry, said: str
    ) -> None:
        refused = row_stands(entry, "encrypt data")

        assert refused.startswith("ev_0001 is ") and said in refused

    @pytest.mark.parametrize(
        "row", ['"name": "Deletes copies"', '"signature": "Lists processes", "time": 3']
    )
    def test_a_signature_s_name_or_an_indicator_with_no_event(self, row: str) -> None:
        entry = _signatures()
        if "time" in row:
            row = json.dumps(entry.structured["indicators"][1])

        assert row_stands(entry, row) == "the row it quoted of ev_0001 states no event of the run"

    def test_a_signature_list_with_no_event_at_all(self) -> None:
        entry = _entry("sandbox_signatures", {"signatures": [{"name": "Lists processes"}]})

        assert row_stands(entry, "Lists processes") == "ev_0001 is a list with no event in it"

    def test_an_entry_the_ledger_does_not_hold_and_no_entry(self) -> None:
        rows = ActRows([_entry("decompile_function", CODE)])

        assert rows.check("ev_0009", "x").refused == "ev_0009 is not in this run's ledger"
        assert rows.check("", "x").refused == "it named no entry"
        assert rows.check("the code", "x").refused == "the entry it named is no ledger entry"
        assert rows.check("ev_0001", " ").refused == "it copied no row of ev_0001"

    def test_a_call_that_failed(self) -> None:
        entry = _entry("decompile_function", CODE, ok=False)

        assert row_stands(entry, "FUN_00402000(hFile);") == "the call ev_0001 failed"

    def test_a_lookup_of_the_catalogue(self) -> None:
        entry = _entry(
            "any_lookup", {"about": "pid 7 C:\\a.exe deletes copies"}, args={"id": "T1490"}
        )

        assert row_stands(entry, "deletes copies") == "ev_0001 is a lookup of the catalogue"


class TestARowNotFoundAsQuoted:
    @pytest.mark.parametrize(
        "entry", [_entry("decompile_function", CODE), PROCESSES], ids=["code", "process list"]
    )
    def test_stands_in_code_and_in_a_process_list_and_says_so(self, entry: LedgerEntry) -> None:
        checked = ActRows([entry]).check("ev_0001", "DeleteFileW(everything);")

        assert checked == RowCheck("", False, ROW_NOT_FOUND)

    def test_stands_beside_signatures_and_says_so(self) -> None:
        rows = ActRows([_signatures()])

        checked = rows.check("ev_0001", "command wmic shadowcopy delete")
        assert checked == RowCheck("", False, ROW_NOT_FOUND)
        assert rows.refuses_a_map("ev_0001", checked)

    def test_a_piece_too_short_to_place_is_not_found(self) -> None:
        assert not ActRows([_entry("decompile_function", CODE)]).check("ev_0001", "0);").found


def _routine(eid: str, start: int, body: str = "", **more: Any) -> LedgerEntry:
    text = f"void FUN_{start:08x}(void)\n{{\n  DoWork(1);\n  {body}\n}}\n"
    return _entry("decompile_function", text, eid, args={"address": hex(start)}, **more)


class TestTheEntriesOffered:
    def test_code_on_a_routine_the_claim_names_and_code_that_refers_to_it(self) -> None:
        ledger = [
            _routine("ev_0001", 0x402000, "FUN_00401000();"),
            _routine("ev_0002", 0x401000),
            _routine("ev_0003", 0x403000),
        ]

        offered = ReadCode(ledger).offered(["it hides at 0x401000"], [], agents={"reverser"})

        assert [(o.entry_id, o.same) for o in offered] == [("ev_0002", True), ("ev_0001", False)]

    def test_code_on_the_routine_of_a_cited_entry_s_own_call(self) -> None:
        ledger = [_routine("ev_0001", 0x401000), _routine("ev_0002", 0x401000, "More();")]

        offered = ReadCode(ledger).offered([], ["ev_0001"], agents=None)

        # The cited entry itself is offered nowhere.
        assert [(o.entry_id, o.same) for o in offered] == [("ev_0002", True)]

    def test_code_on_a_routine_a_cited_cross_reference_names(self) -> None:
        ledger = [
            _entry("get_xrefs_to", "from 00401010 in FUN_00401000 [CALL]", args={"a": "x"}),
            _routine("ev_0002", 0x401000),
        ]

        offered = ReadCode(ledger).offered([], ["ev_0001"], agents={"reverser"})

        assert [o.entry_id for o in offered] == ["ev_0002"]

    def test_another_analyst_s_entry_only_where_nobody_claims_the_technique(self) -> None:
        read = ReadCode([_routine("ev_0001", 0x401000, agent="other")])

        assert read.offered(["at 0x401000"], [], agents={"reverser"}) == []
        assert [o.agent for o in read.offered(["at 0x401000"], [], agents=None)] == ["other"]

    def test_the_routine_of_a_cited_rule_s_match(self) -> None:
        rules = {
            "capabilities": [
                {
                    "rule": "hide data",
                    "attck": ["Obfuscation [T1027]"],
                    "addresses": ["0x401010"],
                    "routines": [{"address": "0x401010", "routine": "0x401000"}],
                },
                {"rule": "other", "attck": ["X [T1129]"], "addresses": ["0x403000"]},
            ]
        }
        ledger = [
            _entry("capa", rules),
            _routine("ev_0002", 0x401000),
            _routine("ev_0003", 0x403000),
        ]

        offered = ReadCode(ledger).offered([], ["ev_0001"], agents=None, rules_naming="T1027")

        assert [o.entry_id for o in offered] == ["ev_0002"]

    def test_at_most_six_and_nothing_where_no_routine_is_named(self) -> None:
        read = ReadCode([_routine(f"ev_{n:04d}", 0x401000, f"F{n}();") for n in range(1, 12)])

        assert len(read.offered(["at 0x401000"], [], agents=None)) == MAX_OFFERED == 6
        assert read.offered(["it hides something"], [], agents=None) == []


class TestTheCost:
    def test_finding_a_row_is_linear_in_the_answer(self) -> None:
        def build(size: int) -> LedgerEntry:
            return _entry("decompile_function", CODE + "  DoWork(1);\n" * (size * 50))

        assert_scales_grown(build, 20, lambda entry: row_stands(entry, "Other(1); ... Work(2);"))

    def test_reading_the_events_is_linear_in_the_indicators(self) -> None:
        def build(size: int) -> LedgerEntry:
            rows = [
                {"signature": "S", "description": f"writes {n}", "process": {"id": "1"}}
                for n in range(size * 10)
            ]
            return _entry("sandbox_signatures", {"indicators": rows})

        absent = json.dumps({"description": "writes nothing", "process": {"id": "1"}})
        assert_scales_grown(build, 20, lambda entry: row_stands(entry, absent))

    def test_offering_is_linear_in_the_ledger(self) -> None:
        def build(size: int) -> list[LedgerEntry]:
            return [_routine(f"ev_{n:04d}", 0x401000 + n * 0x100) for n in range(1, size)]

        assert_scales_grown(
            build, 20, lambda held: ReadCode(held).offered(["at 0x401100"], [], agents=None)
        )
