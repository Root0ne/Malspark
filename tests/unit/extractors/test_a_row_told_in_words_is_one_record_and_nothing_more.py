"""A row told in words stands where one record of the entry accounts for all of it.

A judge copies a record as a person tells it. Such a row is found where every
word and number of it is the record's; a word more, another record's value or
number, or a value cut short, and it is told as not found, as before.

Every value is synthetic.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.core.declared_reading import facts_record
from malspark.extractors.act_rows import ActRows, ReadCode, RowCheck, row_stands
from malspark.extractors.told_rows import _Record, tells_a_line, tells_a_record
from malspark.schemas.evidence import LedgerEntry
from malspark.schemas.isr_models import ROW_KIND_UNREAD, ROW_NOT_FOUND
from tests.linear_cost import assert_scales, assert_scales_grown

EVENT = "cmd.exe /c vssadmin delete shadows /all"
OLD, NEW = "C:\\data\\old.txt", "C:\\data\\new.txt"
QUOTED = 'cmd /C "del /f /q C:\\Windows\\Prefetch\\*.*"'


def _entry(tool: str, held: Any) -> LedgerEntry:
    return LedgerEntry(
        id="ev_0001", tool=tool, output=json.dumps(held), structured=held, agent="reverser"
    )


def _process(pid: int, ppid: int, image: str, command: str, **more: Any) -> dict[str, Any]:
    name = f"C:\\Windows\\{image}"
    return {"pid": pid, "ppid": ppid, "name": name, "command_line": command, **more}


PROCESSES = _entry(
    "sandbox_processes",
    {
        "processes": [
            _process(
                12, 4, "a.exe", EVENT, first_seen="735", call_count=0, blocked=False, tid=77, id=5
            ),
            _process(93, 12, "b.exe", "b.exe /list all", first_seen="829"),
            _process(98, 12, "cmd.exe", QUOTED, guest_pid="400", sample_process_tree=True),
        ]
    },
)


def _checked(entry: LedgerEntry, row: str) -> RowCheck:
    return ActRows([entry]).check("ev_0001", row)


class TestAProcess:
    @pytest.mark.parametrize(
        "row",
        [
            f"pid 12, ppid 4, a.exe, command_line: {EVENT}",
            f"pid: 12, name: C:\\Windows\\a.exe, command_line = {EVENT}",
            f"{EVENT} (pid 12, parent pid 4)",
            "pid 93, ppid 12, b.exe, command_line: b.exe /list all",
            f"pid 98, ppid 12, cmd.exe, command_line: {QUOTED}",
            f"{QUOTED} (pid 98, parent pid 12, sample_process_tree true)",
            f"{QUOTED} (process 98, in the sample's process tree)",
            'cmd.exe: cmd /C \\"del /f /q C:\\\\Windows\\\\Prefetch\\\\*.*\\" (guest 400)',
        ],
    )
    def test_told_by_its_own_values_is_found(self, row: str) -> None:
        assert _checked(PROCESSES, row) == RowCheck()

    @pytest.mark.parametrize(
        "row",
        [
            f"pid 93, a.exe, command_line: {EVENT}",
            f"{EVENT} (process 93, b.exe)",
            f"{EVENT} (pid 93, parent pid 12)",
            f"{EVENT} (pid 12, parent pid 999)",
            f"{EVENT} (ppid 12, pid 4)",
            f"parent pid 4 (a.exe): {EVENT}",
            f"parent pid 4: {EVENT}",
            f"{EVENT} (pid 12, parent pid 4 a.exe)",
            f"{EVENT} (parent pid 4, pid 12)",
            f"{EVENT} (PID is 9999)",
            f"{EVENT}, first_seen: 829",
            f"{EVENT}, call_count 735",
            f"{QUOTED} (pid 98, sample_process_tree false)",
            f"{QUOTED} (pid 98, outside the sample's process tree)",
            f"{EVENT} (in the sample's process tree)",
            f"blocked: {EVENT}",
            f"blocked {EVENT}",
            f"{EVENT} (blocked pid 12)",
            f"{EVENT} (blocked a.exe)",
            f"{EVENT}, call_count: pid 12",
            f"{EVENT} 735",
            f"{EVENT} by 4",
            f"{EVENT} (pid 5)",
            f"{EVENT} (pid 77)",
        ],
    )
    def test_with_a_value_that_is_not_its_own_is_not(self, row: str) -> None:
        assert _checked(PROCESSES, row).note == ROW_NOT_FOUND

    @pytest.mark.parametrize(
        "row",
        [
            f"pid 12, ppid 4, command_line: {EVENT}, deletes the copies",
            f"{EVENT} (never run, blocked)",
            f"{EVENT} (pid 12, also run by hand)",
            f"{EVENT} (blocked)",
            f"pid 12, command_line: {EVENT}, rm x ...",
            f"no {EVENT} (pid 12)",
            f"{EVENT} /quiet (pid 12)",
            "pid 12, command_line: cmd.exe /c vssadmin ... /no",
            "pid 12, a.exe",
            f"{EVENT} != pid 12",
            f"{EVENT} (pid 12) \u2717",
            pytest.param(f"{EVENT} (pid 12)" + " " * 2_000 + "never run", id="far-behind"),
        ],
    )
    def test_with_a_word_more_or_less_is_not(self, row: str) -> None:
        assert _checked(PROCESSES, row).note == ROW_NOT_FOUND

    def test_a_flow_told_in_words_is_not_read_so(self) -> None:
        held = {"network": [{"src": "192.168.100.50", "dst": "93.184.216.134", "dst_port": 443}]}

        for row in (
            "93.184.216.134 -> 192.168.100.50",
            "src: 93.184.216.134, dst: 192.168.100.50",
            "src: 93.184.216.134",
        ):
            assert _checked(_entry("sandbox_network", held), row).note == ROW_NOT_FOUND

    @pytest.mark.parametrize(
        "held",
        [
            {"api": "MoveFileW", "arguments": {"from": OLD, "to": NEW}},
            {"api": "MoveFileW", "args": [OLD, NEW]},
            {"event": "MoveFileW", "values": {"from": OLD, "to": NEW}},
        ],
    )
    def test_of_two_things_an_act_was_done_on_each_is_told_by_name(self, held: Any) -> None:
        entry = _entry("watch_guest", {"calls_seen": [{"pid": 12, **held}]})

        for row in (f"MoveFileW({NEW}, {OLD}) pid 12", f"pid 12: MoveFileW {NEW} -> {OLD}"):
            assert _checked(entry, row).note == ROW_NOT_FOUND, row
        if "args" not in held:
            named = f"MoveFileW, from: {OLD}, to: {NEW} (pid 12)"
            swapped = f"MoveFileW, from: {NEW}, to: {OLD}, pid 12"
            assert _checked(entry, swapped).note == ROW_NOT_FOUND
            assert _checked(entry, f"pid 12, {named[:-9]}") == RowCheck()
            # Straight behind a path the number would seem to be that path's.
            assert _checked(entry, named).note == ROW_NOT_FOUND

    def test_an_event_that_is_a_record_itself_is_not_read_so(self) -> None:
        held = {"rows": [{"pid": 12, "event": {"src": "192.168.100.50", "dst": "93.184.216.134"}}]}

        row = "pid 12: 93.184.216.134, 192.168.100.50"
        assert _checked(_entry("watch_guest", held), row).note == ROW_NOT_FOUND

    def test_a_word_among_the_arguments_is_no_claim(self) -> None:
        held = {"api": "CreateFileW", "arguments": {"path": OLD, "onerror": "failed"}}
        entry = _entry("watch_guest", {"calls_seen": [{"pid": 12, **held}]})

        row = f"failed CreateFileW {OLD}, pid 12"
        assert _checked(entry, row).note == ROW_NOT_FOUND
        row = f"pid 12: CreateFileW, path: {OLD}, onerror: failed"
        assert _checked(entry, row) == RowCheck()

    def test_a_parent_s_own_fields_are_the_parent_s(self) -> None:
        held = {
            "processes": [
                {
                    **_process(12, 4, "a.exe", EVENT),
                    "parent_name": "p.exe",
                    "parent_command_line": "p.exe /started",
                    "children": {"93": {"image": "b.exe", "command_line": "b.exe /list all"}},
                }
            ]
        }
        entry = _entry("sandbox_processes", held)

        assert _checked(entry, f"{EVENT} (pid 12, parent_name: p.exe)") == RowCheck()
        for row in (
            f"p.exe (pid 12): {EVENT}",
            f"parent_command_line: {EVENT}",
            f"command_line: p.exe /started, parent_command_line: {EVENT}",
            f"{EVENT} (pid 93, b.exe)",
        ):
            assert _checked(entry, row).note == ROW_NOT_FOUND, row

    def test_a_name_beside_the_program_is_not_who_acted(self) -> None:
        held = {"pid": 12, "process_name": "a.exe", "event": "file created", "name": "C:\\d\\c.exe"}
        entry = _entry("watch_guest", {"rows": [held]})

        assert _checked(entry, "a.exe (pid 12): file created") == RowCheck()
        assert _checked(entry, "c.exe (pid 12): file created").note == ROW_NOT_FOUND

    @pytest.mark.parametrize(
        ("held", "row"),
        [
            (
                {"process_name": "a.exe", "image": "c.dll", "event": "image loaded into process"},
                "c.dll (pid 12): image loaded into process",
            ),
            (
                {"process": "a.exe", "image": "b.exe", "operation": "process was created"},
                "b.exe (pid 12): process was created",
            ),
            (
                {"process_name": "a.exe", "target_process": "b.exe", "event": "wrote to memory"},
                "target_process: b.exe (pid 12): wrote to memory",
            ),
            ({"image": "a.exe", "child_pid": 77, "cmd": EVENT}, f"child_pid 77 (a.exe): {EVENT}"),
            (
                {"image": "a.exe", "parent_image": "p.exe", "cmd": EVENT},
                f"parent_image: p.exe (pid 12): {EVENT}",
            ),
            ({"pid": [12, 93], "cmd": [EVENT, "b.exe /list"]}, f"pid 12, b.exe /list; 93, {EVENT}"),
        ],
    )
    def test_a_second_process_of_a_flat_record_is_not_who_acted(self, held: Any, row: str) -> None:
        entry = _entry("watch_guest", {"rows": [{"pid": 12, **held}]})

        assert _checked(entry, row).note == ROW_NOT_FOUND

    def test_a_field_in_a_list_owns_nothing_behind_its_comma(self) -> None:
        held = {"pid": 12, "image": "a.exe", "child_pid": 77, "cmd": EVENT}

        row = f"child_pid 77, a.exe, pid 12: {EVENT}"
        assert _checked(_entry("watch_guest", {"rows": [held]}), row) == RowCheck()

    def test_a_sandbox_s_own_number_is_no_pid(self) -> None:
        held = {"process": {"id": 86, "image": "b.exe", "parent": 4}, "event": "file was created"}
        entry = _entry("watch_guest", {"rows": [held | {"pid": None}]})

        assert _checked(entry, "b.exe (pid 86): file was created").note == ROW_NOT_FOUND

    def test_a_nested_parent_is_no_process_of_its_own(self) -> None:
        held = {"rows": [{"pid": 12, "command_line": EVENT, "parent": {"pid": 4}}]}

        assert _checked(_entry("sandbox_processes", held), f"{EVENT} (pid 12)") == RowCheck()
        assert _checked(_entry("sandbox_processes", held), f"{EVENT} (pid 4)").note

    def test_texts_in_a_list_are_no_record(self) -> None:
        held = {"processes": ["pid 4520 a.exe started", "pid 3500 cmd.exe /c evil.bat"]}

        row = "pid 4520, cmd.exe /c evil.bat"
        assert _checked(_entry("sandbox_processes", held), row).note == ROW_NOT_FOUND

    def test_a_tool_nobody_declared_is_read_the_same(self) -> None:
        held = {"procs": [{"proc_id": 7, "pid": 7, "image": "a.exe", "cmdline": EVENT}]}
        entry = _entry("watch_guest", held)

        assert _checked(entry, f"pid 7, a.exe, cmdline: {EVENT}") == RowCheck()
        assert _checked(entry, f"pid 8, a.exe, cmdline: {EVENT}").note

    def test_code_is_compared_as_text(self) -> None:
        code = "void FUN_00401000(void)\n{\n  FUN_00402000(hFile);\n  return;\n}\n"

        for row in ("0x40000000, 0x80, FUN_00402000(hFile)", "FUN_00402000 (hFile, 0)"):
            assert _checked(_entry("lift_routine", {"pseudo": code}), row).note == ROW_NOT_FOUND


OPENED, NOTE = "File opened (read-only)", "C:\\data\\readme_note.txt"
ACTOR = {"id": "84", "guest_pid": "4520", "image": "a.exe", "sample_process_tree": True}
OTHER = {"id": "86", "guest_pid": "3500", "image": "b.exe", "sample_process_tree": True}
WROTE = "PID 4520 wrote to memory of 3500"
SIGNATURES = _entry(
    "sandbox_signatures",
    {
        "signatures": [
            {"name": "Lists drives", "description": "looks for every drive of the machine"},
            {"name": "Writes files", "indicators": [{"description": "File created", "ioc": NOTE}]},
        ],
        "indicators": [
            {
                "signature": "Lists drives",
                "task": "t1",
                "description": OPENED,
                "values": {"ioc": "\\??\\E:"},
                "process": OTHER,
            },
            {
                "signature": "Writes into a process",
                "description": WROTE,
                "process": ACTOR,
                "target": OTHER,
                "times": 7,
            },
            {"signature": "Deletes itself", "process": ACTOR},
        ],
    },
)


class TestASignaturesEvent:
    @pytest.mark.parametrize(
        "row",
        [
            "Lists drives: b.exe (process 86, pid 3500, in the sample's process tree): "
            f"{OPENED}; ioc=\\??\\E: [t1]",
            f"Lists drives: {OPENED}, ioc \\??\\E: (b.exe, procid 86, pid 3500)",
            f'"File created", {NOTE}',
        ],
    )
    def test_told_by_its_own_values_is_found(self, row: str) -> None:
        assert _checked(SIGNATURES, row) == RowCheck()

    @pytest.mark.parametrize(
        "row",
        [
            f"Lists drives: b.exe (process 87, pid 3500): {OPENED}; ioc=\\??\\E:",
            f"Lists drives: b.exe (pid 7): {OPENED}; ioc=\\??\\E:",
            f"Lists drives: b.exe: {OPENED}; ioc=\\??\\F:",
            f"Lists drives: b.exe: {OPENED}; ioc=\\??\\E:\\secret\\keys.txt",
            f"Deletes copies: {OPENED}; ioc=\\??\\E:",
            f"Lists drives: evil.exe (pid 3500): {OPENED}; ioc=\\??\\E:",
            f'"No File created", {NOTE}',
            f"Writes files: File deleted, {NOTE}",
            f"Writes files: File created, {NOTE}; then deleted all shadow copies with vssadmin",
            f"File created, {NOTE} (pid 4520)",
            f"Writes into a process: {WROTE} (pid 7)",
            f"b.exe (process 86, pid 3500) -> a.exe (process 84, pid 4520): {WROTE}",
            f"a.exe (process 84) -> a.exe (process 86): {WROTE}",
            f"a.exe -> image: a.exe: {WROTE}",
            f"a.exe (pid 3500): {WROTE}",
            f"{WROTE} by b.exe",
            f"a.exe (pid 4520, outside the sample's process tree): {WROTE}",
            f"Lists drives: {OPENED}; ioc=\\??\\E:; {WROTE}",
            "Lists drives (it looks for every drive of the machine), seen 25 times",
            "Writes into a process: a.exe wrote to memory of b.exe",
            "signature: Lists drives, image: b.exe",
            "Deletes itself: a.exe (process 84, pid 4520, in the sample's process tree)",
        ],
    )
    def test_any_other_is_not_found(self, row: str) -> None:
        assert not _checked(SIGNATURES, row).found

    @pytest.mark.parametrize(
        ("row", "stands"),
        [
            (f"Lists drives: b.exe (process 87): {OPENED}; ioc=\\??\\E:", True),
            (f"Writes into a process: a.exe -> b.exe: {WROTE}", True),
            (f"b.exe (pid 7): {OPENED}", True),
            ("Lists drives (it looks for every drive of the machine), seen 25 times", False),
            ("r1/sig:2 indicator: process 86 b.exe (Lists drives), times 2", False),
            ("Deletes itself: a.exe (process 84, pid 4520)", False),
            # What another signature was seen on is not this one's event.
            (f"Deletes itself: a.exe (process 84), {OPENED}", False),
            ('{"signature": "Lists drives", "severity": 9}', False),
            # A short word a command and a name share is no name cut short.
            ("b.exe (process 7) command b.exe /x write...", True),
            # A name cut short is the name alone, and a word that says nothing is no row.
            ("Writes into a...: process 84 a.exe, times 7", False),
            ("r1/sig:4 Writes into a proc... process 84 a.exe", False),
            ("Writes into a pro\u2026 (process 84, a.exe)", False),
            ("n/a", False),
            ("none", False),
            ("...", False),
        ],
    )
    def test_a_name_told_with_other_words_shows_no_act(self, row: str, stands: bool) -> None:
        why = "" if stands else "the row it copied was not found in ev_0001"
        checked = _checked(SIGNATURES, row)
        assert checked == RowCheck(why, False, ROW_NOT_FOUND if stands else "")

    @pytest.mark.parametrize(
        "more",
        [
            {"process": {"id": 86, "name": "defrag.exe"}},
            {"target": {"id": 86, "name": "defrag.exe"}},
            {"values": {"name": "defrag.exe"}},
        ],
    )
    def test_the_name_of_what_it_was_seen_on_is_not_its_own(self, more: Any) -> None:
        held = {"signature": "Opens", "description": OPENED, **more}
        entry = _entry("sandbox_signatures", {"indicators": [held]})

        checked = _checked(entry, "defrag.exe (process 86) read the file C:\\Data\\one.txt")
        assert checked == RowCheck("", False, ROW_NOT_FOUND)

    @pytest.mark.parametrize(
        ("row", "found"),
        [
            (f'r1/sig:2 indicator: process 86 b.exe, "{OPENED}", ioc \\??\\E:', True),
            (f"Lists drives (r1/sig:2): b.exe, {OPENED}, ioc=\\??\\E:", True),
            (f'r1/sig:3 indicator: process 86 b.exe, "{OPENED}", ioc \\??\\E:', False),
            (f"Writes files (r1/sig:2): b.exe, {OPENED}, ioc=\\??\\E:", False),
        ],
    )
    def test_of_a_listed_indicator_its_signature_s_id_and_name_are_known(
        self, row: str, found: bool
    ) -> None:
        seen = {"description": OPENED, "values": {"ioc": "\\??\\E:"}, "process": OTHER}
        wrote = {"description": "File created", "values": {"ioc": NOTE}, "process": OTHER}
        items = [
            {"id": "r1/sig:2", "fields": {"name": "Lists drives"}, "indicators": [seen]},
            {"id": "r1/sig:3", "fields": {"name": "Writes files"}, "indicators": [wrote]},
        ]
        checked = _checked(_entry("sandbox_signatures", {"items": items}), row)

        assert (checked == RowCheck()) is found and checked.found is found

    @pytest.mark.parametrize("name", ["Lists drives", "Lists dri..."])
    def test_a_name_with_an_event_listed_beside_it_is_more_than_the_name(self, name: str) -> None:
        seen = {"description": OPENED, "values": {"ioc": "\\??\\E:"}, "process": OTHER}
        item = {"id": "r1/sig:2", "fields": {"name": "Lists drives"}, "indicators": [seen]}
        entry = _entry("sandbox_signatures", {"items": [item]})

        shown = _checked(entry, f"{name}: b.exe (process 7): {OPENED}")
        assert shown == RowCheck("", False, ROW_NOT_FOUND)
        bare = _checked(entry, f"{name}: b.exe (process 7), times 2")
        assert bare == RowCheck("the row it copied was not found in ev_0001", False)

    @pytest.mark.parametrize(
        ("more", "row"),
        [
            (
                {"values": {"src": "10.0.0.1:80", "dst": "10.0.0.2:443"}, "target": OTHER},
                f"a.exe (process 84): {OPENED}: 10.0.0.2:443 -> 10.0.0.1:80",
            ),
            (
                {"values": {"ioc": NOTE, "overwritten": "no"}},
                f"a.exe (process 84): no {OPENED}, {NOTE}",
            ),
            ({"values": {"signed": "false"}}, f"a.exe (process 84): false: {OPENED}"),
            ({"values": {"injected": "c.exe"}}, f"c.exe (process 84, pid 4520): {OPENED}"),
            ({"values": {"process_name": "c.exe"}}, f"c.exe (process 84): {OPENED}"),
            ({"values": {"ioc": "C:\\c.exe"}}, f"C:\\c.exe (process 84): {OPENED}"),
            ({"values": {"ioc": "C:\\c.exe"}}, f"ioc=C:\\c.exe, pid 4520: {OPENED}"),
            ({"values": {"ioc": "C:\\c.exe"}, "target": OTHER}, f"C:\\c.exe -> b.exe: {OPENED}"),
            ({"name": "c.dll"}, f"c.dll (process 84, pid 4520): {OPENED}"),
            ({"values": {"process_name": "c.exe"}}, f"process_name: c.exe, pid 4520: {OPENED}"),
            ({"values": {"image": "c.exe"}}, f"image c.exe (process 84): {OPENED}"),
            ({}, f"a.exe (pid 84): {OPENED}"),
            ({}, f"a.exe (process 4520): {OPENED}"),
            (
                {"process": {**ACTOR, "ppid": 7}, "target": {**OTHER, "ppid": 9}},
                f"a.exe (process 84, ppid 9) -> b.exe (ppid 7): {OPENED}",
            ),
        ],
    )
    def test_what_it_was_done_on_is_never_who_did_it(self, more: Any, row: str) -> None:
        held = {"signature": "S", "description": OPENED, "process": ACTOR, **more}

        assert not _checked(_entry("sandbox_signatures", {"indicators": [held]}), row).found

    def test_a_record_of_two_processes_is_not_told_so(self) -> None:
        held = {"signature": "S", "description": WROTE, "process": {**ACTOR, "ppid": 7}}
        two = _entry("sandbox_signatures", {"indicators": [{**held, "target": OTHER}]})
        one = _entry("sandbox_signatures", {"indicators": [held]})
        row = f"S: a.exe (process 84, pid 4520, parent pid 7): {WROTE}"

        for said in (
            row,
            f"S: a.exe (process 84) -> b.exe (process 86): {WROTE}",
            f"S: b.exe (process 86) -> a.exe (process 84): {WROTE}",
            f"S: target pid 3500 (a.exe): {WROTE}",
            f"S: C:\\c.exe target b.exe: {WROTE}",
        ):
            assert not _checked(two, said).found, said
        assert _checked(one, f"S: {WROTE}: a.exe (process 84, pid 4520, ppid 7)") == RowCheck()
        # What stands behind the parent's number would be the parent's.
        for said in (row, f"S: parent pid 7: {WROTE}", f"S: {WROTE} (parent pid 7 a.exe)"):
            assert not _checked(one, said).found, said

    def test_a_rule_s_match_is_not_read_so(self) -> None:
        held = {"matches": [{"rule": "Starts a tool", "matched_fields": {"command_line": EVENT}}]}
        entry = _entry("scan_events", held).model_copy(
            update={"facts": facts_record("sandbox", "sandbox_event_rules")}
        )

        assert _checked(entry, f"Starts a tool, on {EVENT}, blocked") != RowCheck()
        # Its value is what the rule was seen on, its name alone shows nothing.
        entry = _entry("sigma_match_sandbox", held)
        assert _checked(entry, f"Starts a tool, on {EVENT}, blocked").note == ROW_NOT_FOUND
        assert _checked(entry, "Starts a tool, twice").refused


SHARES = "\\REGISTRY\\MACHINE\\SYSTEM\\Services\\Server\\Parameters\\NullShares = 73796e63"
PICTURE = '\\REGISTRY\\USER\\S-1-5-21-7\\Control Panel\\Desktop\\Wallpaper = "C:\\\\d\\\\new.bmp"'
ENDS = "\\Server\\Parameters\\NullShares = 73796e63"


def _set(number: int, image: str, value: str, said: str = "Set value (data)") -> dict[str, Any]:
    actor = {"id": str(number), "guest_pid": f"5{number}", "image": image}
    actor["sample_process_tree"] = True  # type: ignore[assignment]
    return {"signature": "Opens", "description": said, "values": {"ioc": value}, "process": actor}


WRITES = _entry(
    "sandbox_signatures",
    {
        "indicators": [
            _set(43, "reg.exe", SHARES),
            _set(44, "a.exe", PICTURE, "Set value (str)"),
            _set(45, "b.exe", "\\REGISTRY\\MACHINE\\SOFTWARE\\Run\\Updater_one = 1"),
            _set(45, "b.exe", "\\REGISTRY\\USER\\SOFTWARE\\Run\\Updater_one = 1"),
        ]
    },
)


class TestAMarkOfSomethingLeftOut:
    @pytest.mark.parametrize(
        "row",
        [
            f"Opens: reg.exe (process 43, pid 543): Set value (data) ... {SHARES}",
            f"Opens: reg.exe (process 43) [...] Set value (data) (\u2026) {SHARES}",
            f"reg.exe (process 43): Set value (data) ...{ENDS}",
            f"reg.exe (process 43): Set value (data) ... {ENDS[1:]}",
            f"reg.exe (process 43): Set value (data), ioc: ...{ENDS}",
            f"reg.exe (process 43): Set value (data), \\REGISTRY\\MACHINE\\...{ENDS}",
            "reg.exe (process 43): Set value (data), \\REGISTRY\\MACHINE\\SYSTEM\\...",
            "a.exe (process 44, sample_process_tree true): Set value (str) ... "
            'Wallpaper = "C:\\d\\new.bmp"',
        ],
    )
    def test_is_read_as_that(self, row: str) -> None:
        assert _checked(WRITES, row) == RowCheck()

    @pytest.mark.parametrize(
        "row",
        [
            f"b.exe (process 43): Set value (data) ...{ENDS}",
            f"reg.exe (process 44): Set value (data) ...{ENDS}",
            f"reg.exe (process 43): Set value (str) ...{ENDS}",
            "reg.exe (process 43): Set value (data) ... \\Parameters\\OtherShares = 73796e63",
            "reg.exe (process 43): Set value (data) ... \\Parameters\\NullShares = 7379",
            "reg.exe (process 43): Set value (data) ... Shares = 73796e63",
            "reg.exe (process 43): Set value (data) ... \\Parameters\\NullSha",
            f"reg.exe (process 43): Set value (data), \\REGISTRY\\USER\\...{ENDS}",
            "reg.exe (process 43): Set value (data), \\REGISTRY\\MACHINE\\SYST ...",
            f"reg.exe (process 43): Set value (data) ... never written ... {ENDS}",
            "reg.exe (process 43): Set value (data) ...",
            "reg.exe (process 43) ... \\Server\\Parameters\\NullShares = 73796e63",
            "Opens ... reg.exe (process 43)",
            # Too short to say which value is meant.
            "b.exe (process 45): Set value (data), \\REGISTRY\\...",
            # Two values end so.
            "b.exe (process 45): Set value (data) ... \\Run\\Updater_one = 1",
            # A number cut short is not the number.
            f"reg.exe (process 43\u2026): Set value (data) ...{ENDS}",
            f"reg.exe (pid 543\u2026): Set value (data) ...{ENDS}",
        ],
    )
    def test_leaves_what_is_written_to_be_one_record_s(self, row: str) -> None:
        assert _checked(WRITES, row) == RowCheck("", False, ROW_NOT_FOUND)

    def test_of_two_values_told_as_far_the_event_is_the_one_told(self) -> None:
        event = "deletes shadow copies with vssadmin.exe"
        names = ["deletes shadow copies, as others do", "deletes shadow copies at once"]
        for row, at in (("deletes shadow copies ...", 0), ("... shadow\\copies\\all", 4)):
            values = [event, *names] if at == 0 else [f"{v}\\shadow\\copies\\all" for v in "abc"]
            record = _Record({}, [values[0]], row)
            told = {record.in_part(at, order)[0] for order in (values, values[::-1])}
            assert told == {values[0]}, row
            # Of two that are no event, the same one in every order.
            told = {record.in_part(at, order)[0] for order in (values[1:], values[:0:-1])}
            assert len(told) == 1, row

    def test_in_a_command_is_read_by_its_beginning(self) -> None:
        for row in (
            "pid 12, ppid 4, command_line: cmd.exe /c vssadmin ...",
            "cmd.exe /c vssadmin delete... (pid 12, parent pid 4)",
        ):
            assert _checked(PROCESSES, row) == RowCheck()
        for row in (
            "pid 93, command_line: cmd.exe /c vssadmin ...",
            "pid 12, command_line: cmd.exe /c vssadm...",
            "pid 12, command_line: cmd.exe ...",
            "pid 12, command_line: ... shadows /all",
            "pid 12, command_line: cmd.exe /c vssadmin ... /quiet",
        ):
            assert _checked(PROCESSES, row).note == ROW_NOT_FOUND, row


class TestACallOfTheIndex:
    TEXTS = ("firewall", "set", "group=Found Things", "enable=Yes")

    def _index(self) -> LedgerEntry:
        calls = [
            {"at": at, "callee": "0x402000", "before": [name], "entries": len(items)}
            | {"items": list(items)}
            for at, name, items in (
                ("0x401080", "netsh", self.TEXTS),
                ("0x4010c0", "sc", ("start", "helper")),
            )
        ]
        row = {"function": "0x401000", "name": "main.run", "text_lists": calls}
        held = {"image_base": "0x400000", "rows": [row]}
        return _entry("function_index", held).model_copy(
            update={"facts": facts_record("static", "function_index")}
        )

    def test_is_found_as_the_analysts_are_told_it(self) -> None:
        for row in (
            '0x401080 `netsh firewall set "group=Found Things" enable=Yes`',
            '0x401080 netsh firewall set "group=Found Things" enable=Yes',
            '0x401080 `netsh ... "group=Found Things" enable=Yes`',
            "0x401080 ... netsh \u2026 enable=Yes",
            '0x402000: 0x401080 `netsh firewall set "group=Found Things" enable=Yes`',
        ):
            assert _checked(self._index(), row) == RowCheck(), row

    @pytest.mark.parametrize(
        "row",
        [
            "0x4010c0 `netsh ... enable=Yes`",
            "0x401080 `net ... enable=Yes`",
            "0x401080 `netsh ... start helper`",
            "0x401080 `netsh ... enable=Yes ... firewall`",
            "0x401080 `netsh ... enable=Yes` on every host",
            "To 0x403000: 0x401080 `netsh ... enable=Yes`",
        ],
    )
    def test_with_a_part_of_another_is_not(self, row: str) -> None:
        assert _checked(self._index(), row).note == ROW_NOT_FOUND

    def test_without_what_the_call_is_given_says_nothing_of_it(self) -> None:
        for row in ("0x401080", "To 0x402000: 0x401080", "0x401080 ...", "0x401080 `...`"):
            assert _checked(self._index(), row).note, row

    MADE = ({"value": 1, "handed_in": "rax"}, {"value": 2, "made_by": "0x403000"})

    def _with_values(self) -> LedgerEntry:
        host = {"made_by": "0x404000", "made_from": ["/node:", self.MADE[0]]}
        share = {"made_by": "0x404000", "made_from": ["run of ", self.MADE[1]]}
        cell = {"at": "0x401080", "entries": 4, "items": ["wmic", host, "call", share]}
        cell["callee"] = "0x402000"
        row = {"function": "0x401000", "text_lists": [cell]}
        text = {"text": "a helper's own text", "at": "0x405000"}
        helper = {"function": "0x403000", "plain_strings": [text]}
        names = {"0x404000": "runtime.concatstring2"}
        held = {"image_base": "0x400000", "rows": [row, helper], "function_names": names}
        return _entry("function_index", held).model_copy(
            update={"facts": facts_record("static", "function_index")}
        )

    @pytest.mark.parametrize(
        "row",
        [
            '0x401080 `wmic /node:{1} call "run of {2}"`',
            "0x401080 wmic /node:<this machine> call run of <the share>",
            "0x401080 `wmic /node:<this machine> call ... {2}`",
            '0x401080 `wmic ... call "run of {2}"`',
            "0x401080 `wmic /node:... call`",
            "0x401080 `wmic /node:{1} ...` ... {1}: an argument of this function",
            # The call and some of its values, in either order and in our own words for them.
            '0x401080 `wmic /node:{1} call "run of {2}"`; {2}: what 0x403000 gives back',
            '0x401080 `wmic /node:{1} call "run of {2}"`\n{1}: an argument of this function, as it '
            "came in (rax)",
            "{1}: an argument of this function, as it came in (rax); {2}: what 0x403000 gives "
            'back; 1 call to 0x402000 handed texts: 0x401080 `wmic /node:{1} call "run of {2}"`',
            'values set at run time: {2}: what 0x403000 (holds the text "a helper\'s own text") '
            'gives back; 1 call to 0x402000 handed texts: 0x401080 `wmic /node:{1} call "run '
            'of {2}"`',
            "Values set at run time in 0x401000; each number is a value of its own, the same "
            "wherever it stands. In your own text say what it is, never its number:\n"
            "{2}: what 0x403000 gives back\nThe calls of 0x401000:\n"
            'To 0x402000:\n0x401080 `wmic /node:{1} call "run of {2}"`',
        ],
    )
    def test_is_found_with_its_values_or_words_for_them(self, row: str) -> None:
        assert _checked(self._with_values(), row) == RowCheck()

    @pytest.mark.parametrize(
        "row",
        [
            '0x401080 `wmic /node:{2} call "run of {2}"`',
            '0x401080 `wmic /node:{1} call "run of {1}"`',
            "0x401080 `wmic <this machine> call ...`",
            "0x401080 `wmic /node:<this machine> start ...`",
            "0x401080 `wmic /node:<this machine><another> call`",
            "0x401080 `{1} ... {2}`",
            "0x401080 `<this machine> ... <the share>`",
            # What a helper holds is none of the call's, and a value has its own origin alone.
            '0x401080 `wmic ... "a helper\'s own text"`',
            "0x401080 `... a helper's own text`",
            "0x401080 `{1} ... {2}` ... {2}: what 0x403000 gives back",
            '0x401080 `wmic /node:{1} call "run of {2}"`; {1}: what 0x403000 gives back',
            '0x401080 `wmic /node:{1} call "run of {2}"`; {3}: what 0x403000 gives back',
            "Values set at run time in 0x409000; each number is a value of its own, the same "
            "wherever it stands: {2}: what 0x403000 gives back 0x401080 `wmic /node:{1} call`",
            '{2}: what 0x403000 gives back; 0x401080 `wmic /node:{1} start "run of {2}"`',
        ],
    )
    def test_with_another_value_or_none_of_its_texts_is_not(self, row: str) -> None:
        assert _checked(self._with_values(), row).note

    def _of_two_calls(self) -> LedgerEntry:
        cells = [
            {"at": "0x401080", "callee": "0x402000", "items": ["first part", self.MADE[0]]},
            {"at": "0x401090", "callee": "0x402000", "items": ["second part", self.MADE[1]]},
        ]
        row = {"function": "0x401000", "text_lists": [{"entries": 2, **cell} for cell in cells]}
        held = {"image_base": "0x400000", "rows": [row]}
        return _entry("function_index", held).model_copy(
            update={"facts": facts_record("static", "function_index")}
        )

    @pytest.mark.parametrize(
        ("values", "right"),
        [
            # Those of the function's other call, as a note and the pack's line have them together.
            ("{1}: an argument of this function, as it came in (rax)", True),
            (
                "{1}: an argument of this function, as it came in (rax); {2}: what 0x403000 gives "
                "back and 3 more not said here",
                True,
            ),
            # What the lines say where the origin stands elsewhere.
            ("{1}: said above for 0x401000", True),
            ("{1}, {2}: said above for 0x401000", True),
            ("{2}: what 0x403000 gives back; {1}: where it comes from is not said here", True),
            ("values set at run time: where they come from is not said here", True),
            ("{1}: said above for 0x403000", False),
            ("{3}: said above for 0x401000", False),
            ("{1}: what 0x403000 gives back", False),
            ("values set at run time: where they come from is known", False),
        ],
    )
    def test_with_any_value_line_of_its_function(self, values: str, right: bool) -> None:
        for row in (
            f'{values}; 2 calls to 0x402000 handed texts: 0x401080 `"first part" {{1}}`',
            f'{values}\nThe calls of 0x401000:\nTo 0x402000:\n0x401090 `"second part" {{2}}`',
        ):
            assert (_checked(self._of_two_calls(), row) == RowCheck()) is right, row

    def test_words_of_its_own_stay_linear(self) -> None:
        def build(size: int) -> tuple[str, list[str]]:
            line = "0x401080 `" + "ab{1}" * size + "`"
            return "0x401080 `... " + "ab<it>" * 16 + "x`", [f"to 0x1: {line}"] * 2

        assert_scales(build, 2_000, lambda held: tells_a_line(held[0], held[1]))
        row, lines = build(200)
        assert not tells_a_line(row, lines)
        assert not tells_a_line(row.replace("ab<it>", "ab<it>" * 2), lines)

    def test_its_texts_alone_name_no_call(self) -> None:
        for row in ('"netsh" ... "enable=Yes"', "group=Found Things"):
            assert _checked(self._index(), row).note == ROW_KIND_UNREAD

    def test_is_cited_where_the_row_was_given_as_another_entry_s(self) -> None:
        code = LedgerEntry(
            id="ev_0002",
            tool="decompile_function",
            output="void FUN_00401000(void)\n{\n  FUN_00402000(&DAT_00409000,5);\n}\n",
            agent="reverser",
        )
        ledger = [self._index(), code]
        row = "0x401080 `netsh ... enable=Yes`"

        found = ActRows(ledger).elsewhere("ev_0002", row, ["ev_0001"], ReadCode(ledger))
        assert found == "ev_0001"


class TestTheCost:
    def test_a_command_of_backslashes_stays_linear(self) -> None:
        def build(size: int) -> tuple[str, list[tuple[dict[str, Any], list[str]]]]:
            command = EVENT + " " + "\\" * (size * 1_000)
            return f"pid 12, {EVENT}", [({"pid": 12, "command_line": command}, [command])]

        assert_scales_grown(build, 20, lambda held: tells_a_record(*held))

    def test_a_process_is_found_in_linear_time(self) -> None:
        def build(size: int) -> LedgerEntry:
            rows = [_process(n, 1, "a.exe", EVENT) for n in range(size * 10)]
            return _entry("sandbox_processes", {"processes": rows})

        row = f"pid 999999, command_line: {EVENT}"
        assert_scales_grown(build, 20, lambda entry: row_stands(entry, row))

    def test_an_indicator_is_found_in_linear_time(self) -> None:
        def build(size: int) -> LedgerEntry:
            rows = [
                {"signature": "S", "description": "writes into a file", "process": {"id": str(n)}}
                for n in range(size * 10)
            ]
            return _entry("sandbox_signatures", {"indicators": rows})

        row = "S: a.exe (process 999999): writes into a file"
        assert_scales_grown(build, 20, lambda entry: row_stands(entry, row))

    def test_a_shortened_row_is_found_in_linear_time(self) -> None:
        def build(size: int) -> LedgerEntry:
            value = "\\a/" * 400
            return _entry(
                "sandbox_signatures",
                {"indicators": [_set(n, "a.exe", f"{value}{n}") for n in range(size * 2)]},
            )

        row = "Opens: a.exe: Set value (data) ..." + "\\a/" * 300 + "x"
        assert_scales_grown(build, 20, lambda entry: row_stands(entry, row))

    def test_a_row_of_many_marks_is_read_in_linear_time(self) -> None:
        def build(size: int) -> tuple[_Record, int]:
            row = "... a " * (size * 100)
            return _Record({}, [], row), len(row)

        assert_scales_grown(build, 20, lambda held: held[0].in_part(held[1], ["a value told"]))
