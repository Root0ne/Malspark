"""What a further detonation ran is printed: every line in the bundle, every kind in the report.

The bundle prints each further detonation's processes by image, the sample's
process tree first, with every different command line; many lines that differ
only in numbers or paths are one line with a count, and lines that differ in a
switch, a name or a word never are. The analyst report prints one line per kind
of command, bounded. A report of one detonation prints neither. Every value
here is synthetic.
"""

from __future__ import annotations

import json
import re
from typing import Any

import pytest

from malspark.reporting.composer_pro import held_text
from malspark.reporting.further_detonations import (
    ImageRun,
    PrintedLine,
    detonation_runs,
    kind_lines,
    launches_by_task,
    whole_lines,
)
from malspark.reporting.models import (
    CapabilityBullet,
    DynamicBehavior,
    EvidenceIndexRow,
    EvidenceSection,
    FileHashes,
    IndicatorRecord,
    KeyFinding,
    MalwareReport,
    ObservedIn,
    ProcessNode,
    SampleIdentity,
    SandboxSignature,
    TechnicalAnalysis,
)
from malspark.reporting.renderers import detonation_parts
from malspark.reporting.renderers.markdown import MarkdownRenderer
from malspark.schemas.evidence import LedgerEntry
from tests.linear_cost import assert_scales, calls

LAUNCH = "--mode full"
SAMPLE = "C:\\t\\sample.exe"
TOOL = "C:\\Windows\\System32\\tool.exe"
SHELL = "C:\\Windows\\System32\\shell.exe"


def _node(pid: int, line: str, image: str = TOOL, side: bool | None = True, **more: Any) -> Any:
    return ProcessNode(pid=pid, name=image, command_line=line, sample_process_tree=side, **more)


def _tree(lines: list[str]) -> list[ProcessNode]:
    children = [_node(100 + n, line, ppid=10) for n, line in enumerate(lines)]
    return [_node(10, f"{SAMPLE} {LAUNCH}", SAMPLE, children=children)]


def _record(name: str, **more: Any) -> dict[str, Any]:
    """The run's record of a further detonation whose arguments the sandbox honoured."""
    return {"detonation": name, "arguments_honoured": True} | more


def _report(
    trees: dict[str, list[ProcessNode]], record: list[dict[str, Any]] | None = None, **more: Any
) -> MalwareReport:
    record = [_record(name) for name in trees] if record is None else record
    marks = [ObservedIn(detonation=name, launched_with=f"{LAUNCH} {name}") for name in trees]
    return MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="7" * 64), file_name="sample.exe"),
        verdict="Malware",
        overall_confidence=0.9,
        run_summary={"environment": {"detonations": record}},
        dynamic=DynamicBehavior(
            process_tree=[_node(1, SAMPLE, SAMPLE)],
            detonation_trees=trees,
            sandbox_signatures=[SandboxSignature(name="hit", observed_in=marks)],
            **more,
        ),
        sections=[
            EvidenceSection(
                key=f"sandbox_{kind}@{name}",
                title=kind,
                kind="table",
                columns=["PID"],
                rows=[["1"]],
                evidence_ids=[entry],
            )
            for name in trees
            for kind, entry in (("processes", "ev_0040"), ("signatures", "ev_0041"))
        ],
    )


def _bundle(report: MalwareReport) -> str:
    return MarkdownRenderer(layout="bundle").render(report)


def _analyst(report: MalwareReport) -> str:
    return MarkdownRenderer(layout="analyst").render(report)


def _part(text: str, title: str) -> str:
    """The part of a report under the heading holding ``title``, up to the next heading."""
    found = re.search(rf"^###? [^\n]*{re.escape(title)}[^\n]*\n(.*?)(?=^##)", text, re.M | re.S)
    assert found is not None, title
    return found.group(1)


def _run(lines: list[str]) -> ImageRun:
    (run,) = detonation_runs(_report({"d2": _tree(lines)}))
    return next(image for image in run.images if image.image == TOOL)


def test_the_bundle_prints_every_different_line_by_image_the_sample_s_tree_first() -> None:
    tree = [
        _node(5, "tool -outside", side=False),
        _node(6, "", side=None),
        *_tree(["tool -a", "tool -b", "tool -a"]),
    ]
    printed = _part(_bundle(_report({"d2": tree})), "Detonation 2: processes")

    assert (
        f"Launched with `{LAUNCH} d2`: 6 processes (4 in the sample's process tree, 1 " in printed
    )
    assert "ev_0040" in printed
    fence = printed.split("```")[1]
    order = [
        "In the sample's process tree",
        "tool -a ×2",
        "tool -b ×1",
        "Outside the sample's process tree",
        "tool -outside ×1",
        "Not placed by the report",
        "no command line recorded ×1",
    ]
    assert [fence.index(text) for text in order] == sorted(fence.index(text) for text in order)


@pytest.mark.parametrize(
    ("form", "count"),
    [
        ("tool -k /d {n}", 30),
        ("tool view \\\\host{n}", 30),
        ("tool -f C:\\data\\part{n}", 30),
        ("tool ping 192.0.2.{n}", 30),
    ],
)
def test_many_lines_that_only_count_through_places_are_one_line(form: str, count: int) -> None:
    lines = [form.format(n=n) for n in range(count)]

    assert whole_lines(_run(lines)) == [PrintedLine(lines[0], count, count - 1, lines[1])]


@pytest.mark.parametrize(
    "lines",
    [
        [f"tool stop service-{chr(97 + n)}x" for n in range(20)],
        [f"tool -{chr(97 + n)} C:\\data" for n in range(20)],
        ["tool -k name /d 0", "tool -k name /d 1"],
        ["tool -path C:\\a", "tool -path C:\\b"],
    ],
    ids=["names", "switches", "two values", "two paths"],
)
def test_lines_that_differ_in_a_name_a_switch_or_a_few_values_all_print(lines: list[str]) -> None:
    assert [line.text for line in whole_lines(_run(lines))] == lines
    printed = _part(_bundle(_report({"d2": _tree(lines)})), "Detonation 2: processes")
    assert all(line in printed for line in lines)


def test_the_report_prints_one_line_per_kind_and_a_shell_s_command_once() -> None:
    shell = _node(20, 'shell /c "tool wipe /all"', SHELL)
    shell.children = [_node(21, "tool wipe /all", ppid=20)]
    names = [f"tool stop service{chr(97 + n)}" for n in range(20)]
    report = _report({"d2": [*_tree([*names, "tool"]), shell]})
    (run,) = detonation_runs(report)

    listed, inside = kind_lines(run.images)
    kinds = [(line.text, line.times, line.more) for _image, line in listed]
    assert inside == 1
    assert kinds == [
        (f"{SAMPLE} {LAUNCH}", 1, 0),
        (names[0], 20, 19),
        ("tool", 1, 0),
        ('shell /c "tool wipe /all"', 1, 0),
    ]
    printed = _part(_analyst(report), "Observed in further detonations")
    assert f"launched with `{LAUNCH} d2`: the sandbox recorded 24 processes" in printed
    assert f"`{names[0]}` and 19 more of its kind, such as `{names[1]}` | 20 |" in printed
    assert "evidence-bundle.html#sec-observed-behaviour" in printed
    assert (
        "Not in the table: 1 kind of command that stands only inside the line of the command that "
        "started it. All processes" in printed
    )


def _started(parent: str, child: str) -> list[str]:
    """The lines the page prints of a process ``parent`` that started ``child``."""
    node = _node(20, parent, SHELL)
    node.children = [_node(21, child, ppid=20)]
    (run,) = detonation_runs(_report({"d2": [node]}))
    return [line.text for _image, line in kind_lines(run.images)[0]]


@pytest.mark.parametrize(
    ("parent", "child"),
    [
        (f"{SAMPLE} {LAUNCH} --n 10", f"C:\\Temp\\drop2.exe {LAUNCH}"),
        (f"{SAMPLE} {LAUNCH}", f"C:\\Temp\\sample.exe {LAUNCH}"),
        ("C:\\t\\host_x.exe --lvl 10", "C:\\Temp\\other.exe 1"),
        (f'shell /c "echo {"z" * 300} & tool wipe /all"', "tool wipe /all"),
        (f'shell /c "echo {"z" * 172} & tool wipe /all"', "tool wipe /al"),
        ('shell /c "tool wipe /all /quiet"', "tool wipe /all"),
        ('shell /c "tool wipe /all"', "tool wipe"),
        ('shell /c "mytool wipe /all"', "tool wipe /all"),
        ('shell /c "C:\\a\\tool.exe wipe"', "C:\\b\\tool.exe wipe"),
        ('shell /c "tool wipe /A"', "tool wipe /a"),
        ('shell /c "tool x"', "tool"),
    ],
    ids=[
        "a copy with the sample's arguments",
        "the sample from another folder",
        "arguments inside a number",
        "past what the page prints",
        "part of a word",
        "more arguments in the parent",
        "fewer arguments in the child",
        "another program's name",
        "another folder",
        "another switch",
        "a bare program",
    ],
)
def test_a_command_its_parent_s_line_does_not_name_whole_is_listed(parent: str, child: str) -> None:
    assert _started(parent, child) == [parent, child]


@pytest.mark.parametrize(
    ("parent", "child"),
    [
        ('shell /c "tool wipe /all"', "C:\\Windows\\System32\\TOOL.exe wipe /all"),
        ("shell /c tool.exe wipe /all", "tool wipe /all"),
        ('shell /c ""C:\\a b\\tool.exe" wipe /all"', '"C:\\a b\\tool.exe" wipe /all'),
        ("shell /c tool wipe /all > nul 2>&1", "tool wipe /all"),
        ('shell /c "tool wipe & tool stop"', "tool wipe"),
        ('shell /c "C:\\a\\Tool.exe"', "C:\\a\\tool.exe"),
    ],
)
def test_a_command_its_parent_s_line_names_whole_stands_there_alone(
    parent: str, child: str
) -> None:
    assert _started(parent, child) == [parent]


def test_a_command_handed_on_twice_stands_in_the_first() -> None:
    outer = _node(20, 'shell /c "shell /c tool wipe /all"', SHELL)
    inner = _node(21, "shell /c tool wipe /all", SHELL)
    inner.children = [_node(22, "tool wipe /all", ppid=21)]
    outer.children = [inner]
    (run,) = detonation_runs(_report({"d2": [outer]}))

    listed, inside = kind_lines(run.images)
    assert [line.text for _image, line in listed] == [outer.command_line]
    assert inside == 2


def test_a_command_whose_parent_is_folded_away_or_not_in_the_table_is_listed() -> None:
    # Ten tools behind one shell form: the page prints two of the shell's lines.
    shells = []
    for n in range(10):
        shell = _node(20 + n, f"shell /c tool{chr(97 + n)}", SHELL)
        shell.children = [_node(50 + n, f"tool{chr(97 + n)}", f"C:\\tool{chr(97 + n)}.exe")]
        shells.append(shell)
    (run,) = detonation_runs(_report({"d2": shells}))
    listed, inside = kind_lines(run.images)
    said = " ".join(f"{line.text} {line.second}" for _image, line in listed)
    assert all(f"tool{chr(97 + n)}" in said for n in range(10))
    assert inside == 2

    outside = _node(20, "shell /c tool wipe", SHELL, side=False)
    outside.children = [_node(21, "tool wipe")]
    (run,) = detonation_runs(_report({"d2": [outside]}))
    assert [line.text for _image, line in kind_lines(run.groups[0].on(True))[0]] == ["tool wipe"]


FOLDER = "C:\\Windows\\System32\\"
VERBS = ("net", "sc", "reg", "wmic", "cipher", "format", "bcdedit", "diskpart", "fsutil", "arp")


@pytest.mark.parametrize(
    "lines",
    [
        [f'shell /c "{FOLDER}{verb}.exe stop"' for verb in VERBS],
        [f'shell /c "{FOLDER}net.exe stop svc{chr(97 + n)}x"' for n in range(20)],
        [f'shell /c "{FOLDER}net stop svc{chr(97 + n)}x"' for n in range(20)],
        [f'shell -f "C:\\s\\run.ps1 stop svc{chr(97 + n)}x"' for n in range(20)],
        [f'shell /c "\\\\host\\share\\{verb}.exe stop"' for verb in VERBS],
        [f'shell /c "{FOLDER}{verb} stop C:\\data\\x.txt"' for verb in VERBS],
        [f'shell --run="{FOLDER}{verb}.exe stop"' for verb in VERBS],
    ],
    ids=["programs", "names", "no extension", "script", "host", "words then a path", "option"],
)
def test_a_quoted_program_followed_by_words_is_no_path(lines: list[str]) -> None:
    run = _run(["tool", *lines])
    assert [line.text for line in whole_lines(run)] == ["tool", *lines]


@pytest.mark.parametrize(
    "form",
    [
        '"C:\\Program Files\\x y\\z{n}.exe"',
        '"C:\\Program Files\\x y{n}\\z.exe"',
        '"\\\\host{n}\\my share\\z.exe"',
    ],
)
def test_a_quoted_path_with_spaces_in_its_folders_counts_as_a_path(form: str) -> None:
    lines = [f"tool -f {form.format(n=n)}" for n in range(20)]
    assert whole_lines(_run(lines)) == [PrintedLine(lines[0], 20, 19, lines[1])]


def _in_tasks(tasks: dict[str, list[str]]) -> list[ProcessNode]:
    """One root per task and its commands, each marked with the task."""
    out = []
    for at, (task, lines) in enumerate(tasks.items()):
        root = _node(10 * at + 1, SAMPLE, SAMPLE, task=task)
        root.children = [_node(10 * at + 2 + n, x, task=task) for n, x in enumerate(lines)]
        out.append(root)
    return out


WAYS = {"with_arguments": ["t1", "t2"], "without_arguments": ["t3"]}
FOUR = {"t1": ["tool -full"], "t2": ["tool -full"], "t3": ["tool -bare", "tool -other"]}


def _both(report: MalwareReport) -> tuple[str, str]:
    return (
        _part(_analyst(report), "Observed in further detonations"),
        _part(_bundle(report), "Detonation 2: processes"),
    )


@pytest.mark.parametrize("kept", ["report", "record"])
def test_the_tasks_without_the_arguments_are_counted_apart(kept: str) -> None:
    more = {"launch_by_task": WAYS} if kept == "record" else {}
    report = _report({"d2": _in_tasks(FOUR)}, [_record("d2", **more)])
    if kept == "report":
        report.launch_by_task = {"d2": WAYS}
    page, bundle = _both(report)

    assert (
        f"Detonation 2, launched with `{LAUNCH} d2`: the sandbox recorded 4 processes in "
        "2 tasks (4 in the sample's process tree). A task is one run of the file in the sandbox; "
        "the counts here are sums over these 2." in page
    )
    assert "| `tool.exe` | `tool -full` | 2 |" in page
    assert "tool -bare" not in page
    assert (
        "The sandbox also ran the file without these arguments in 1 task (`t3`): 3 processes, "
        "not counted here and listed in the evidence bundle's section" in page
    )
    launched, bare = bundle.split("Started without these arguments in 1 task (`t3`): 3 processes")
    assert f"Launched with `{LAUNCH} d2` in 2 tasks (`t1`, `t2`): 4 processes" in launched
    assert "tool -full ×2" in launched
    assert "tool -bare" not in launched
    assert "tool -bare ×1" in bare


def test_every_task_without_the_arguments_has_no_table_on_the_page() -> None:
    record = _record("d2", launch_by_task={"without_arguments": ["t1", "t2", "t3"]})
    page, bundle = _both(_report({"d2": _in_tasks(FOUR)}, [record]))

    assert (
        f"Detonation 2, requested with `{LAUNCH} d2`: the sandbox ran the file without these "
        "arguments in 3 tasks (`t1`, `t2`, `t3`), and recorded 7 processes" in page
    )
    assert "| `" not in page
    assert "aunched with" not in page + bundle
    assert f"Requested with `{LAUNCH} d2`, started without these arguments in 3 tasks" in bundle


@pytest.mark.parametrize(
    ("record", "tasks", "said"),
    [
        ([_record("d2")], FOUR, "Which of these tasks ran the file with these arguments is not"),
        ([], {"t1": ["tool -full"]}, "Whether the file ran with these arguments is not told here."),
        ([], {"": ["tool -full"]}, "Whether the file ran with these arguments is not told here."),
        (
            [_record("d2", arguments_honoured=False)],
            {"t1": ["tool -full"]},
            "The run's record says the sandbox did not use these arguments.",
        ),
        (
            [
                _record(
                    "d2", arguments_honoured=False, launch_by_task={"with_arguments": ["t1", "t2"]}
                )
            ],
            FOUR,
            "The run's record says the sandbox did not use these arguments.",
        ),
    ],
    ids=["several tasks", "no record", "no task named", "not honoured", "not honoured, with tasks"],
)
def test_a_launch_the_record_does_not_settle_was_requested(
    record: list[dict[str, Any]], tasks: dict[str, list[str]], said: str
) -> None:
    for text in _both(_report({"d2": _in_tasks(tasks)}, record)):
        assert f"equested with `{LAUNCH} d2`" in text
        assert "aunched with" not in text
        assert said in text
        assert "tool -full" in text


@pytest.mark.parametrize(
    ("tasks", "more"),
    [
        ({"": ["tool -full"]}, {}),
        ({"t1": ["tool -full"]}, {}),
        ({"": ["tool -full"]}, {"launch_by_task": {"with_arguments": ["t1"]}}),
    ],
    ids=["a sandbox that knows no tasks", "one task", "one task the processes do not name"],
)
def test_an_honoured_launch_of_one_task_is_a_launch(
    tasks: dict[str, list[str]], more: dict[str, Any]
) -> None:
    page, bundle = _both(_report({"d2": _in_tasks(tasks)}, [_record("d2", **more)]))

    assert f"Detonation 2, launched with `{LAUNCH} d2`: the sandbox recorded 2 processes" in page
    assert f"Launched with `{LAUNCH} d2`" in bundle
    assert "sums over" not in page + bundle


def test_a_task_the_record_does_not_settle_is_counted_beside_the_others() -> None:
    record = _record("d2", launch_by_task={**WAYS, "not_settled": ["t4"]})
    tree = _in_tasks({**FOUR, "t4": ["tool -open"], "": ["tool -nowhere"]})
    page, bundle = _both(_report({"d2": tree}, [record]))

    assert "The record does not say how the file was started in 1 task (`t4`): 4 processes" in page
    assert "tool -open" not in page
    order = ["Launched with", "Requested with", "Started without these arguments"]
    assert [bundle.index(text) for text in order] == sorted(bundle.index(text) for text in order)


def test_the_launch_is_read_from_the_index_of_a_detonation_that_showed_nothing() -> None:
    report = _report({"d2": _tree(["tool -a"])})
    assert report.dynamic is not None
    report.dynamic.sandbox_signatures = []
    mark = ObservedIn(detonation="d2", launched_with="--quiet")
    report.evidence_index = [EvidenceIndexRow(id="ev_0040", observed_in=[mark])]

    for text in _both(report):
        assert "aunched with `--quiet`" in text


def test_the_report_keeps_how_each_task_ran_as_the_platform_s_reads_state_it() -> None:
    def entry(source: str, tasks: Any) -> LedgerEntry:
        data = {"detonation": "d2", "launched_with": LAUNCH, "launch_by_task": tasks}
        return LedgerEntry.model_validate(
            {
                "id": "ev_0040",
                "agent": "pipeline",
                "stage": "debate",
                "tool": "sandbox_processes",
                "source": source,
                "ok": True,
                "structured": data,
                "output": json.dumps(data),
            }
        )

    assert launches_by_task([entry("pack", WAYS)]) == {"d2": WAYS}
    assert launches_by_task([entry("a server", WAYS)]) == {}
    assert launches_by_task([entry("pack", "t1"), entry("pack", {"with_arguments": "t"})]) == {}
    assert "launch_by_task" not in _report({}).model_dump()
    report = _report({"d2": _tree([])})
    held = held_text(report)
    report.launch_by_task = {"d2": WAYS}
    assert held_text(report) == held


def test_three_further_detonations_are_each_printed_and_share_the_report_s_room() -> None:
    switches = [f"tool -{chr(97 + a)}{chr(97 + b)} x" for a in range(6) for b in range(10)]
    report = _report({name: _tree(switches) for name in ("d2", "d3", "d4")})
    bundle, analyst = _bundle(report), _analyst(report)

    for number in (2, 3, 4):
        assert all(s in _part(bundle, f"Detonation {number}: processes") for s in switches)
    printed = _part(analyst, "Observed in further detonations")
    rows = [line for line in printed.splitlines() if line.startswith("| `")]
    assert len(rows) == 3 * (detonation_parts.ACTIONS_SHOWN // 3)
    said = "Not in the table: 41 more kinds of command (`tool.exe` 41). All processes with their "
    assert printed.count(said) == 3


def test_the_programs_of_the_kinds_the_table_has_no_room_for_are_named(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(detonation_parts, "ACTIONS_SHOWN", 3)
    monkeypatch.setattr(detonation_parts, "IMAGES_NAMED", 2)
    tree = _tree(["tool -a x", "tool -b x", "tool -c x"])
    shells = [_node(200 + n, f"shell /{c} x", SHELL) for n, c in enumerate("pq")]
    others = [_node(300 + n, f"p{c} -z", f"C:\\t\\p{c}.exe") for n, c in enumerate("abc")]
    tree[0].children += [*shells, *others]
    printed = _part(_analyst(_report({"d2": tree})), "Observed in further detonations")

    assert len([line for line in printed.splitlines() if line.startswith("| `")]) == 3
    named = "(`tool.exe` 2, `shell.exe` 1 and those of 3 more programs)"
    assert f"Not in the table: 6 more kinds of command {named}. All" in printed


def test_what_the_bundle_has_no_room_for_is_counted_with_its_entry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(detonation_parts, "LINES_SHOWN", 3)
    lines = [f"tool -{chr(97 + n)} x" for n in range(10)]
    printed = _part(_bundle(_report({"d2": _tree(lines)})), "Detonation 2: processes")

    assert "tool -b x" in printed
    assert "tool -c x" not in printed
    assert "_8 more command lines not shown here; they stand in ev_0040._" in printed


def test_a_hostile_command_line_opens_nothing_and_is_bounded() -> None:
    hostile = [
        "tool ``` \n# heading\n| a | b |",
        "tool <script>x</script> [a](http://evil.example/x) \x1b[2J\u202e",
        "tool " + "A" * 50_000,
    ]
    report = _report({"d2": _tree(hostile)})
    for text in (_bundle(report), _analyst(report)):
        assert "\n# heading" not in text
        assert "\x1b" not in text
        assert "\u202e" not in text
        assert "http://evil.example" not in text
        assert "A" * 8_001 not in text
    assert "is cut to them; it stands whole in ev_0040" in _bundle(report)
    assert "A" * 201 not in _part(_analyst(report), "Observed in further detonations")


def test_the_host_values_its_signatures_name_are_printed_once_with_their_processes() -> None:
    def record(value: str, process: str, name: str = "d2") -> IndicatorRecord:
        return IndicatorRecord(
            kind="registry_value",
            value=value,
            process_id=process,
            observed_in=[ObservedIn(detonation=name)],
        )

    records = [record("HKLM\\Run\\One", "7"), record("HKLM\\Run\\One", "8")]
    records.append(record("HKLM\\Run\\Other", "9", "d1"))
    report = _report({"d2": _tree(["tool -a"])}, indicator_records=records)
    printed = _part(_bundle(report), "Detonation 2: host values its signatures name")

    assert "| registry value | `HKLM\\Run\\One` | 7, 8 |" in printed
    assert "ev_0041" in printed
    assert "Other" not in printed


def test_a_process_without_a_command_line_is_named_by_its_image() -> None:
    printed = _part(
        _analyst(_report({"d2": [_node(1, ""), _node(2, "")]})), "Observed in further detonations"
    )

    assert "No command line was recorded for: `tool.exe` ×2." in printed


def test_a_detonation_with_no_listed_process_says_so() -> None:
    printed = _part(_bundle(_report({"d2": []})), "Detonation 2: processes")

    assert "The sandbox's process list names no process." in printed


def test_a_finding_on_a_value_only_a_command_line_names_stays_in_the_summary() -> None:
    finding = "The program tried 192.0.2.44 once and got no answer."
    report = _report({"d2": _tree(["tool -ping 192.0.2.44"])})
    report.technical_analysis = TechnicalAnalysis(
        capability_summary=[CapabilityBullet(text="The program lists its services.")]
    )
    report.key_findings = [KeyFinding(text=finding)]

    printed = _analyst(report)

    assert "-ping 192" in _part(printed, "Observed in further detonations")
    assert "once and got no answer" in _part(printed, "Executive summary")


def test_a_report_of_one_detonation_prints_nothing_of_a_further_one() -> None:
    report = _report({})

    assert detonation_runs(report) == []
    for text in (_bundle(report), _analyst(report)):
        assert "Detonation 2" not in text
        assert "further detonations" not in text


def test_a_long_process_list_costs_its_length_and_takes_a_page_of_the_report() -> None:
    def printed(size: int) -> Any:
        lines = [f"tool -{n % 7}x stop svc{chr(97 + n % 26)}{n:x}q /t {n}" for n in range(size)]
        report = _report({"d2": _tree(lines)})
        ctx = _Plain()
        return lambda: (
            detonation_parts.further_detonation_lines(report, ctx),
            detonation_parts.actions_lines(report, ctx, "there"),
        )

    assert_scales(printed, 250)
    # A list longer than ``re`` keeps patterns for costs a command no more than a short one.
    assert calls(printed(2_000)) < 10 * calls(printed(250))
    lines = [f"tool stop svc{n:x}q" for n in range(5_000)]
    report = _report({"d2": _tree(lines)})
    assert len(_part(_analyst(report), "Observed in further detonations")) < 12_000
    block = _part(_bundle(report), "Detonation 2: processes")
    assert len(block) < 2 * detonation_parts.CHARS_SHOWN
    assert "more command lines not shown here" in block


def test_different_programs_cost_their_number() -> None:
    def tree(size: int) -> Any:
        report = _report({"d2": [_node(n + 1, "", f"C:\\t\\p{n:x}.exe") for n in range(size)]})
        return lambda: detonation_runs(report)

    assert_scales(tree, 2_000)


@pytest.mark.parametrize("parent", ['"' + "A" * 5, 'shell /c "', "shell " + "'" * 5])
def test_commands_below_a_long_line_cost_their_length(parent: str) -> None:
    def tree(size: int) -> Any:
        node = _node(1, parent + '"tool a" & ' * size, SHELL)
        node.children = [_node(2 + n, f"tool {n:x} a") for n in range(size)]
        report = _report({"d2": [node]})
        return lambda: [kind_lines(run.images) for run in detonation_runs(report)]

    assert_scales(tree, 250)


class _Plain:
    """The two writers a part asks its context for, with nothing to defang."""

    def plain(self, text: str) -> str:
        return text

    def value(self, text: Any) -> str:
        return str(text)
