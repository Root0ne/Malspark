"""A registry value has a key and a name, however the command that wrote it was quoted.

``reg add <key> /v <name>`` states a value's key and its name apart. A stated
value that is a piece of such a command is the value the recorded write names,
``<key>\\<name>``, on every surface; one no recorded write settles is not
published. A text that runs over several arguments of a recorded command line
is no file, folder or task either, and is not published as one. A value a
record holds as itself stays as it is written, whatever a command line does
with it, and a write of a process outside the sample's tree settles nothing.
"""

from __future__ import annotations

import json
import tracemalloc
from collections import Counter
from types import SimpleNamespace
from typing import Any

import pytest
import yaml

from malspark.pipeline.validation import EntryTexts
from malspark.reporting import stated_host_values
from malspark.reporting.builder import (
    MalwareReportBuilder,
    build_consolidated_iocs,
    full_ioc_list,
)
from malspark.reporting.dedupe import registry_command_write
from malspark.reporting.misp import build_misp_attributes
from malspark.reporting.models import (
    DynamicBehavior,
    EvidenceSection,
    FileHashes,
    HostIdentifier,
    MalwareReport,
    ProcessNode,
    RegistryMod,
    SampleIdentity,
    TechnicalAnalysis,
)
from malspark.reporting.renderers import MarkdownRenderer
from malspark.reporting.renderers.markdown import _typed_values_shown
from malspark.reporting.renderers.stix_renderer import publishes, row_pattern
from malspark.reporting.stated_host_values import (
    MAX_COMMAND_LINE,
    NOT_WHOLE,
    UNHELD_WORDS,
    identifier_answers,
    identifier_value,
    read_command_line,
    with_held_in,
)
from malspark.schemas.sandbox_document import sandbox_document
from malspark.schemas.sandbox_report import SandboxProcess, SandboxReport
from tests.linear_cost import assert_scales_grown

KEY = "HKLM\\Software\\Vendor7731"
NAME = "Mode7731"
PATH = f"{KEY}\\{NAME}"
STATED = f"{KEY} /v {NAME}"
WRITE = f"reg add {STATED} /t REG_SZ /d x /f"
REFUSED = f"no: {UNHELD_WORDS[NOT_WHOLE]}"


def _entry(*lines: str, image: str = "cmd.exe", mark: bool | None = None) -> str:
    """A sandbox entry's text recording ``lines``, as the ledger keeps it, each row stating
    ``mark`` of the sample's tree where it is given."""
    report = SandboxReport(
        provider="example",
        source_format="example",
        processes=[
            SandboxProcess(pid=400 + at, ppid=88, name=image, command_line=line)
            for at, line in enumerate(lines)
        ],
    )
    document = sandbox_document(report)
    for row in document["behavior"]["processes"] if mark is not None else ():
        row["sample_process_tree"] = mark
    return json.dumps(document).lower()


def _report(
    kind: str,
    value: str,
    *lines: str,
    in_report: bool = True,
    checked: bool = True,
    mods: list[RegistryMod] | None = None,
    image: str = "cmd.exe",
    text: str = "",
    mark: bool | None = True,
    uncited: str = "",
) -> MalwareReport:
    """A report stating ``value``, its cited entry and its process tree recording ``lines``.

    ``checked`` false is a report stored before the check recorded what a piece is;
    ``mark`` is what the report's processes state of the sample's tree, and
    ``uncited`` the text of an entry of the run the row does not cite.
    """
    dynamic = DynamicBehavior(
        process_tree=[
            ProcessNode(pid=400 + at, name=image, command_line=line, sample_process_tree=mark)
            for at, line in enumerate(lines)
            if in_report
        ],
        registry_mods=mods or [],
    )
    row = HostIdentifier(
        kind=kind, value=value, use="creates/writes", evidence_refs=["ev_0001"], purpose="set"
    )
    report = MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="7" * 64), platform="windows"),
        verdict="Malware",
        overall_confidence=0.9,
        malware_category="loader",
        dynamic=dynamic,
        technical_analysis=TechnicalAnalysis(host_identifiers=[row]),
    )
    if checked:
        texts = {"ev_0001": text or _entry(*lines, image=image)}
        entries = EntryTexts(texts={**texts, "ev_0002": uncited} if uncited else texts)
        with_held_in([row], entries, report)
    else:
        row.held_in = ["ev_0001"]
    report.consolidated_iocs = build_consolidated_iocs(report)
    return MalwareReportBuilder.attach_detection_signatures(report)


def _answer(report: MalwareReport) -> tuple[str, str]:
    ((stated, answer),) = identifier_answers(report)
    return stated.value, answer


# A value of each kind, the part of an entry that lists it whole, and a command
# line that holds it over several arguments.
HELD_WHOLE = [
    ("file path", "C:\\d\\a7731 -x.exe", "files", "cmd /c del C:\\d\\a7731 -x.exe"),
    ("file path", "C:\\d\\a7731 -x.exe", "strings", "cmd /c C:\\d\\a7731 -x.exe"),
    ("file path", "C:\\d\\my7731 -run.ps1", "files_written", "x.exe -File C:\\d\\my7731 -run.ps1"),
    ("file path", "C:\\d\\a7731 & b.exe", "files", "cmd /c del C:\\d\\a7731 & b.exe"),
    ("folder", "C:\\Dir7731 -A", "directories", "cmd /c md C:\\Dir7731 -A"),
    ("mutex", "Global\\a7731 -b", "mutexes", "x.exe Global\\a7731 -b"),
    ("mutex", "run once7731", "mutexes", "run once7731"),
]


class TestACommandSWrite:
    @pytest.mark.parametrize(
        "line",
        [
            WRITE,
            f"REG.EXE ADD {KEY} /f /V {NAME}",
            f'"C:\\Windows\\System32\\reg.exe" add "{KEY}" /v "{NAME}" /d "a b" /reg:64',
            f"reg add {KEY}\\ /v {NAME} /reg:32",
            f"cmd /C {WRITE}",
            f'cmd.exe /s /c "reg add "{KEY}" /v "{NAME}" /f"',
            f'C:\\Windows\\System32\\cmd.exe /d /c "cmd /c {WRITE}"',
            f"cmd /c echo a & {WRITE} >nul 2>&1",
            f"cmd /c (reg a^dd {STATED} /f) && exit",
            f"cmd/c {WRITE}",
            f"C:/Windows/System32/cmd.exe/d /c {WRITE}",
        ],
    )
    def test_is_read_as_its_key_and_its_name(self, line: str) -> None:
        assert read_command_line(line).writes == ((KEY, NAME, PATH),)

    def test_a_name_with_a_space_and_a_key_with_one(self) -> None:
        line = 'reg add "HKCU\\Software\\My App" /v "My Mode" /f'

        assert read_command_line(line).writes == (
            ("HKCU\\Software\\My App", "My Mode", "HKCU\\Software\\My App\\My Mode"),
        )

    def test_a_bracket_inside_a_key_is_the_key_s(self) -> None:
        assert read_command_line(f"cmd /c reg add {KEY}(x86) /v {NAME}").writes == (
            (f"{KEY}(x86)", NAME, f"{KEY}(x86)\\{NAME}"),
        )

    def test_a_value_named_like_its_key_is_under_that_key(self) -> None:
        assert registry_command_write(["reg", "add", PATH, "/v", NAME]) == (
            PATH,
            NAME,
            f"{PATH}\\{NAME}",
        )

    @pytest.mark.parametrize("tail", ["/ve /d x", "/f", ""])
    def test_a_write_that_names_no_value_is_its_key(self, tail: str) -> None:
        assert read_command_line(f"reg add {KEY} {tail}").writes == ((KEY, "", KEY),)

    @pytest.mark.parametrize(
        "line",
        [
            f"reg delete {STATED} /f",
            f"reg query {STATED}",
            f"other add {STATED}",
            # What the command itself refuses.
            f"reg add {KEY} /v",
            f"reg add {STATED} /v Other",
            f"reg add {STATED} /ve",
            f"reg add {STATED} /nosuch",
            f"reg add {STATED} stray",
            "reg add /v x",
            # A key of another machine, and one under no hive.
            f"reg add \\\\PEER7731\\{STATED}",
            f"reg add Software\\Vendor7731 /v {NAME}",
            # The shell writes another text there.
            f"cmd /c reg add {KEY} /v %NAME7731%",
            # Printed, not run.
            f"cmd /c echo {WRITE}",
            # A folder named like the shell.
            f"C:/cmd/x.exe /c {WRITE}",
            "x" * (MAX_COMMAND_LINE + 1),
        ],
    )
    def test_any_other_command_writes_none(self, line: str) -> None:
        assert read_command_line(line).writes == ()

    @pytest.mark.parametrize("unit", ['"', "\\", "^", ">", "a ", "& ", "(", "/c ", 'cmd /c "'])
    def test_is_read_in_linear_time(self, unit: str, monkeypatch: pytest.MonkeyPatch) -> None:
        # Past the longest line Windows starts, which bounds the reading itself.
        monkeypatch.setattr(stated_host_values, "MAX_COMMAND_LINE", 1 << 40)

        assert_scales_grown(
            lambda size: "cmd /c reg add " + unit * (size // len(unit)),
            2048,
            read_command_line,
        )

    def test_keeps_no_line_it_read(self) -> None:
        def _read_each(start: int) -> None:
            for at in range(start, start + 8):
                read_command_line(f"cmd /c reg add {KEY} /v N{at} & echo " + "a " * 16000)

        _read_each(0)
        tracemalloc.start()
        try:
            _read_each(100)
            kept, _peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

        assert kept < 100_000


class TestAStatedPieceOfARegistryWrite:
    @pytest.mark.parametrize("checked", [True, False])
    @pytest.mark.parametrize(
        "stated",
        [STATED, f"reg add {STATED}", WRITE, f"{STATED} /t REG_SZ", f"/v {NAME}"],
    )
    def test_is_the_value_the_write_names(self, stated: str, checked: bool) -> None:
        value, answer = _answer(_report("registry value", stated, WRITE, checked=checked))

        assert value == PATH
        assert publishes(answer)

    def test_is_settled_by_the_cited_entry_where_the_report_lists_no_process(self) -> None:
        report = _report("registry value", STATED, f"cmd /c {WRITE}", in_report=False)

        assert _answer(report)[0] == PATH
        assert publishes(_answer(report)[1])

    @pytest.mark.parametrize(
        "mod",
        [
            RegistryMod(key=f"HKEY_LOCAL_MACHINE\\Software\\Vendor7731\\{NAME}", value_name=NAME),
            RegistryMod(hive="HKLM", key="Software\\Vendor7731", value_name=NAME),
        ],
    )
    def test_is_settled_by_the_registry_channel(self, mod: RegistryMod) -> None:
        report = _report("registry value", STATED, mods=[mod], text=json.dumps(STATED).lower())

        assert _answer(report)[0] == PATH

    def test_a_key_stated_with_an_option_is_the_key(self) -> None:
        assert _answer(_report("registry key", STATED, WRITE))[0] == KEY

    @pytest.mark.parametrize(
        ("stated", "lines"),
        [
            # Written by no recorded command.
            (STATED, (f"reg delete {STATED} /f",)),
            (STATED, (f"cmd /c echo {STATED}",)),
            # A part of the name the command writes.
            (f"{KEY} /v My", (f'reg add {KEY} /v "My Mode"', f"echo {KEY} /v My x")),
            # A default value has no name.
            (f"{KEY} /ve", (f"reg add {KEY} /ve /d x",)),
            # Two values of one name.
            (f"/v {NAME}", (WRITE, f"reg add HKCU\\Software\\Vendor7731 /v {NAME}")),
        ],
    )
    @pytest.mark.parametrize("checked", [True, False])
    def test_what_no_record_settles_is_not_published(
        self, stated: str, lines: tuple[str, ...], checked: bool
    ) -> None:
        report = _report("registry value", stated, *lines, checked=checked)

        assert _answer(report) == (stated, REFUSED)
        assert not [r for r in report.consolidated_iocs if r.source == "analysis"]
        assert REFUSED in {row.published for row in full_ioc_list(report)}

    def test_every_surface_writes_the_one_value(self) -> None:
        report = _report("registry value", STATED, WRITE)
        (row,) = [r for r in report.consolidated_iocs if r.source == "analysis"]
        (item,) = report.technical_analysis.host_identifiers  # type: ignore[union-attr]

        assert (row.kind, row.value) == ("registry_value", PATH)
        assert item.value == STATED
        assert identifier_value(item, report) == item.recorded_as == PATH
        assert row_pattern(row, report) == (
            "[windows-registry-key:key = 'HKEY_LOCAL_MACHINE\\\\Software\\\\Vendor7731' "
            f"AND windows-registry-key:values[*].name = '{NAME}']"
        )
        misp = [
            str(attribute["value"])
            for attribute in build_misp_attributes(report, report.consolidated_iocs, owner="o")
        ]
        assert f"HKEY_LOCAL_MACHINE\\Software\\Vendor7731\\{NAME}" in misp
        (sigma,) = [
            yaml.safe_load(r.body) for r in report.detection_signatures if r.kind == "sigma"
        ]
        assert sigma["detection"]["selection_registry"] == {
            "TargetObject|contains": [f"\\Software\\Vendor7731\\{NAME}"]
        }
        written = [*misp, *(rule.body for rule in report.detection_signatures)]
        assert not [text for text in written if "/v" in text or "\\v" in text]
        # The report prints the command line itself, and never the piece as a value.
        page = MarkdownRenderer().render(report)
        assert f"`{PATH}` (published in the" in page
        assert f"`{STATED}`" not in page

    def test_a_name_with_a_separator_is_split_where_the_command_says(self) -> None:
        line = f"reg add {KEY} /v C:\\x7731.exe /d 1"
        report = _report("registry value", f"{KEY} /v C:\\x7731.exe", line)
        (row,) = [r for r in report.consolidated_iocs if r.source == "analysis"]

        assert row.value == f"{KEY}\\C:\\x7731.exe"
        assert row_pattern(row, report) == (
            "[windows-registry-key:key = 'HKEY_LOCAL_MACHINE\\\\Software\\\\Vendor7731' "
            "AND windows-registry-key:values[*].name = 'C:\\\\x7731.exe']"
        )


class TestAWriteOfAProcessOutsideTheSampleSTree:
    @pytest.mark.parametrize("stated", [STATED, PATH])
    @pytest.mark.parametrize(("mark", "settles"), [(True, True), (None, True), (False, False)])
    def test_settles_nothing_in_the_report_s_tree(
        self, stated: str, mark: bool | None, settles: bool
    ) -> None:
        # The cited row says nothing of its process, which the report marks.
        value, answer = _answer(_report("registry value", stated, WRITE, mark=mark))

        assert publishes(answer) is settles
        assert value == (PATH if settles else stated)

    @pytest.mark.parametrize("stated", [STATED, PATH])
    @pytest.mark.parametrize(("mark", "settles"), [(True, True), (None, True), (False, False)])
    def test_settles_nothing_in_a_cited_row(
        self, stated: str, mark: bool | None, settles: bool
    ) -> None:
        text = _entry(WRITE, mark=mark)
        value, answer = _answer(_report("registry value", stated, text=text))

        assert publishes(answer) is settles
        assert value == (PATH if settles else stated)

    def test_the_same_write_of_the_sample_s_settles_it(self) -> None:
        report = _report("registry value", STATED, f"{WRITE} ", WRITE, mark=False)
        report.dynamic.process_tree[1].sample_process_tree = True  # type: ignore[union-attr]
        (item,) = report.technical_analysis.host_identifiers  # type: ignore[union-attr]
        item.held_in = ["ev_0001"]

        assert _answer(report)[0] == PATH

    def test_the_registry_channel_s_own_record_settles_it(self) -> None:
        mod = RegistryMod(hive="HKLM", key="Software\\Vendor7731", value_name=NAME)
        report = _report("registry value", STATED, WRITE, mark=False, mods=[mod])

        assert _answer(report)[0] == PATH
        assert publishes(_answer(report)[1])


class TestAValueStatedAsItsKeyAndName:
    @pytest.mark.parametrize(
        ("stated", "line"),
        [
            (PATH, WRITE),
            (PATH.replace("HKLM", "HKEY_LOCAL_MACHINE"), f"cmd /c {WRITE}"),
            (f"{KEY}\\My -x Mode", f'reg add {KEY} /v "My -x Mode" /f'),
        ],
    )
    def test_is_held_by_the_cited_entry_that_records_the_write(
        self, stated: str, line: str
    ) -> None:
        report = _report("registry value", stated, line)
        (item,) = report.technical_analysis.host_identifiers  # type: ignore[union-attr]

        assert (item.held_in, item.unheld_as, item.recorded_as) == (["ev_0001"], None, None)
        assert _answer(report)[0] == stated
        assert publishes(_answer(report)[1])

    @pytest.mark.parametrize(
        ("kind", "stated", "line"),
        [
            ("registry value", PATH, f"reg delete {STATED} /f"),
            ("registry value", PATH, f"cmd /c echo {STATED}"),
            ("registry value", f"{KEY}\\Other7731", WRITE),
            # No name to hold it by, and no key to hold a name under.
            ("registry value", f"{KEY}\\(Default)", f"reg add {KEY} /ve /d x"),
            ("registry value", f"Vendor7731\\{NAME}", WRITE),
            ("registry key", PATH, WRITE),
        ],
    )
    def test_is_held_by_no_other_record(self, kind: str, stated: str, line: str) -> None:
        assert not publishes(_answer(_report(kind, stated, line))[1])

    def test_a_write_an_entry_the_row_does_not_cite_holds_is_none(self) -> None:
        text = json.dumps({"files": ["x"]})

        assert not publishes(
            _answer(_report("registry value", PATH, WRITE, text=text, uncited=_entry(WRITE)))[1]
        )

    def test_a_detonation_s_own_launch_text_is_no_record(self) -> None:
        report = _report("registry value", PATH)
        (item,) = report.technical_analysis.host_identifiers  # type: ignore[union-attr]
        entries = EntryTexts(
            texts={"ev_0001": _entry(f"cmd /c {WRITE}")}, launches={"ev_0001": ("d2", WRITE)}
        )
        with_held_in([item], entries, report)

        assert item.held_in == []


class TestTheRecordsAreReadOnce:
    def test_a_report_s_command_lines_are_read_once_for_all_its_rows(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        report = _report("registry value", STATED, WRITE)
        ta = report.technical_analysis
        assert ta is not None
        ta.host_identifiers = [
            HostIdentifier(
                kind="registry value",
                value=f"{STATED}{at}",
                use="creates/writes",
                evidence_refs=["ev_0001"],
            )
            for at in range(12)
        ]
        read: Counter[str] = Counter()
        for name in ("_report_lines", "_command_lines_in"):

            def _counted(*args: Any, _name: str = name, _of: Any = None, **kwargs: Any) -> Any:
                read[_name] += 1
                return _of(*args, **kwargs)

            of = getattr(stated_host_values, name)
            monkeypatch.setattr(
                stated_host_values,
                name,
                lambda *a, _c=_counted, _o=of, **k: _c(*a, _of=_o, **k),
            )
        lines = [f"reg add {STATED}{at}" for at in range(12)]
        with_held_in(ta.host_identifiers, EntryTexts(texts={"ev_0001": _entry(*lines)}), report)

        assert [item.recorded_as for item in ta.host_identifiers] == [
            f"{PATH}{at}" for at in range(12)
        ]
        assert read == {"_report_lines": 1, "_command_lines_in": 1}
        for item in ta.host_identifiers:
            item.recorded_as = None
        read.clear()
        build_consolidated_iocs(report)
        assert read["_report_lines"] == 1


class TestAPieceOfAnyCommand:
    @pytest.mark.parametrize(
        ("kind", "stated", "line"),
        [
            ("scheduled task", "schtasks /create /tn Task7731", "schtasks /create /tn Task7731"),
            ("file path", "C:\\a7731.exe C:\\b7731.exe", "cmd /c copy C:\\a7731.exe C:\\b7731.exe"),
            ("file path", "C:\\a7731.exe /y", "cmd /c move C:\\a7731.exe /y"),
            ("file path", "del C:\\a7731.exe", "cmd /c del C:\\a7731.exe"),
            ("file path", "> C:\\a7731.txt", "cmd /c echo hello > C:\\a7731.txt"),
            ("file name", "del a7731.exe", 'cmd /c "del a7731.exe"'),
            ("folder", "rd /s /q C:\\Dir7731", "rd /s /q C:\\Dir7731"),
            ("mutex", "start Mx7731", "start Mx7731"),
            # A program with its arguments is no path of a program.
            ("file path", "C:\\a7731.exe /y", "C:\\a7731.exe /y"),
            ("file path", "C:\\a7731.exe -x b.exe", "C:\\a7731.exe -x b.exe"),
            ("file path", "C:\\a7731.exe /o\\b.exe", "C:\\a7731.exe /o\\b.exe"),
            ("file path", "C:\\a7731 C:\\b.exe", "C:\\a7731 C:\\b.exe"),
        ],
    )
    def test_is_no_value_of_its_kind(self, kind: str, stated: str, line: str) -> None:
        report = _report(kind, stated, line)

        assert _answer(report) == (stated, REFUSED)
        # The row's own record says so, whatever the report still holds.
        report.dynamic = None
        assert _answer(report) == (stated, REFUSED)

    @pytest.mark.parametrize(
        ("kind", "stated", "line"),
        [
            ("scheduled task", "My -x Task7731", "x.exe -TaskName 'My -x Task7731' -Force"),
            ("file path", "C:\\My -d\\a7731.exe", "C:\\My -d\\a7731.exe"),
            ("file path", "C:\\My -d\\a7731.exe", 'cmd /c "C:\\My -d\\a7731.exe"'),
        ],
    )
    def test_a_value_a_command_writes_whole_stays(self, kind: str, stated: str, line: str) -> None:
        value, answer = _answer(_report(kind, stated, line))

        assert value == stated
        assert publishes(answer)

    @pytest.mark.parametrize(
        ("kind", "stated", "line", "image"),
        [
            ("scheduled task", "Task7731", "schtasks /create /tn Task7731 /f", "cmd.exe"),
            ("file path", "C:\\a7731.txt", "cmd /c echo hello >C:\\a7731.txt", "cmd.exe"),
            # A path with a space, quoted, and as a line writes one without quotes.
            ("file path", "C:\\My Dir\\a7731.exe", '"C:\\My Dir\\a7731.exe" /s', "a7731.exe"),
            ("file path", "C:\\My Dir\\a7731.exe", "C:\\My Dir\\a7731.exe /s", "a7731.exe"),
            ("file path", "C:\\My -d\\a7731.exe", "C:\\My -d\\a7731.exe /s", "a7731.exe"),
            ("file name", "My a7731.exe", "My a7731.exe", "My a7731.exe"),
            ("registry key", KEY, f"reg add {KEY} /f", "reg.exe"),
        ],
    )
    def test_a_value_a_line_holds_as_itself_stays(
        self, kind: str, stated: str, line: str, image: str
    ) -> None:
        value, answer = _answer(_report(kind, stated, line, image=image))

        assert value == stated
        assert publishes(answer)

    @pytest.mark.parametrize(("kind", "stated", "part", "line"), HELD_WHOLE)
    def test_a_value_a_cited_entry_holds_whole_too_stays(
        self, kind: str, stated: str, part: str, line: str
    ) -> None:
        other = json.dumps({part: ["other", stated]}).lower()
        report = _report(kind, stated, line, text=f'{{"a": {_entry(line)}, "b": {other}}}')

        value, answer = _answer(report)
        assert value == stated
        assert publishes(answer)
        assert [r.value for r in report.consolidated_iocs if r.source == "analysis"] == [stated]

    @pytest.mark.parametrize(
        ("kind", "stated", "held", "line"),
        [
            # As the last part of a path, under a namespace, and as the key of a value.
            ("file name", "a7731 -x.exe", "C:\\d\\a7731 -x.exe", "del a7731 -x.exe"),
            ("mutex", "a7731 -b", "Global\\a7731 -b", "a7731 -b"),
            ("registry key", f"{KEY} -x", f"{KEY} -x\\Mode", f"x.exe {KEY} -x"),
        ],
    )
    def test_it_is_read_there_as_its_kind_is_written(
        self, kind: str, stated: str, held: str, line: str
    ) -> None:
        text = f'{{"a": {_entry(line)}, "b": {json.dumps([held]).lower()}}}'

        assert publishes(_answer(_report(kind, stated, line, text=text))[1])

    @pytest.mark.parametrize("part", ["files", "strings"])
    def test_a_value_an_entry_the_row_does_not_cite_holds_whole_stays(self, part: str) -> None:
        stated = "C:\\d\\a7731 -x.exe"
        other = json.dumps({part: ["other", stated]}).lower()

        value, answer = _answer(_report("file path", stated, f"cmd /c del {stated}", uncited=other))
        assert value == stated
        assert publishes(answer)

    @pytest.mark.parametrize(("kind", "stated", "part", "line"), HELD_WHOLE)
    def test_a_row_stored_without_the_reading_reads_as_it_did(
        self, kind: str, stated: str, part: str, line: str
    ) -> None:
        report = _report(kind, stated, line, checked=False)
        (item,) = report.technical_analysis.host_identifiers  # type: ignore[union-attr]

        assert publishes(_answer(report)[1])
        item.held_in = None
        assert _answer(report) == (
            stated,
            "no: no whole-value check against its cited entries is recorded for this row",
        )

    def test_a_list_of_the_commands_run_is_no_record_of_the_value(self) -> None:
        stated = "schtasks /create /tn Task7731"
        listed = json.dumps({"summary": {"executed_commands": [stated]}}).lower()

        assert _answer(_report("scheduled task", stated, stated, uncited=listed)) == (
            stated,
            REFUSED,
        )

    def test_a_question_s_echo_is_no_record_of_the_value(self) -> None:
        stated = "del C:\\a7731.exe"
        report = _report("file path", stated)
        (item,) = report.technical_analysis.host_identifiers  # type: ignore[union-attr]
        item.evidence_refs = ["ev_0001", "ev_0002"]
        asked = {"pattern": stated}
        entries = EntryTexts(
            texts={
                "ev_0001": _entry(f"cmd /c {stated}"),
                "ev_0002": json.dumps({**asked, "found": 0}).lower(),
            },
            entries={"ev_0002": SimpleNamespace(id="ev_0002", args=asked, arguments=asked)},
        )
        with_held_in([item], entries, report)

        assert _answer(report) == (stated, REFUSED)

    def test_a_key_recorded_with_such_a_name_stays(self) -> None:
        mod = RegistryMod(key=STATED, operation="create")
        report = _report("registry key", STATED, mods=[mod], text=json.dumps(STATED).lower())

        assert _answer(report)[0] == STATED

    def test_a_row_that_is_no_piece_is_dumped_as_before(self) -> None:
        report = _report("registry value", PATH, text=json.dumps(PATH).lower())
        (item,) = report.technical_analysis.host_identifiers  # type: ignore[union-attr]
        dumped: dict[str, Any] = item.model_dump()

        assert "recorded_as" not in dumped
        assert identifier_value(item, report) == PATH

    def test_an_analyst_s_row_finds_the_value_the_table_writes(self) -> None:
        report = _report("registry value", STATED, WRITE)
        section = EvidenceSection(
            key="artifact_iocs",
            title="IOCs",
            kind="table",
            columns=["Listed by", "Evidence", "Kind", "Value"],
            rows=[["static", "ev_0001", "registry", PATH], ["static", "ev_0001", "registry", KEY]],
            source="artifact:static",
        )
        ctx: Any = SimpleNamespace(iocs=[], report=report)

        assert _typed_values_shown(section, "iocs", ctx) == [{"other"}, {"absent"}]
