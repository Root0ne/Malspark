"""What a further detonation ran is printed: every line in the bundle, every kind in the report.

The bundle prints each further detonation's processes by image, the sample's
process tree first, with every different command line; many lines that differ
only in numbers or paths are one line with a count, and lines that differ in a
switch, a name or a word never are. The analyst report prints one line per kind
of command, bounded. A report of one detonation prints neither. Every value
here is synthetic.
"""

from __future__ import annotations

import re
from typing import Any

import pytest

from malspark.reporting.further_detonations import (
    ImageRun,
    PrintedLine,
    detonation_runs,
    kind_lines,
    whole_lines,
)
from malspark.reporting.models import (
    CapabilityBullet,
    DynamicBehavior,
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
from tests.linear_cost import assert_scales

LAUNCH = "--mode full"
SAMPLE = "C:\\t\\sample.exe"
TOOL = "C:\\Windows\\System32\\tool.exe"
SHELL = "C:\\Windows\\System32\\shell.exe"


def _node(pid: int, line: str, image: str = TOOL, side: bool | None = True, **more: Any) -> Any:
    return ProcessNode(pid=pid, name=image, command_line=line, sample_process_tree=side, **more)


def _tree(lines: list[str]) -> list[ProcessNode]:
    children = [_node(100 + n, line, ppid=10) for n, line in enumerate(lines)]
    return [_node(10, f"{SAMPLE} {LAUNCH}", SAMPLE, children=children)]


def _report(trees: dict[str, list[ProcessNode]], **more: Any) -> MalwareReport:
    marks = [ObservedIn(detonation=name, launched_with=f"{LAUNCH} {name}") for name in trees]
    return MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="7" * 64), file_name="sample.exe"),
        verdict="Malware",
        overall_confidence=0.9,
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
        f"Launched with `{LAUNCH} d2`. 6 processes (4 in the sample's process tree, 1 " in printed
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

    kinds = [(line.text, line.times, line.more) for _image, line in kind_lines(run.images)]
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


def test_three_further_detonations_are_each_printed_and_share_the_report_s_room() -> None:
    switches = [f"tool -{chr(97 + a)}{chr(97 + b)} x" for a in range(6) for b in range(10)]
    report = _report({name: _tree(switches) for name in ("d2", "d3", "d4")})
    bundle, analyst = _bundle(report), _analyst(report)

    for number in (2, 3, 4):
        assert all(s in _part(bundle, f"Detonation {number}: processes") for s in switches)
    printed = _part(analyst, "Observed in further detonations")
    rows = [line for line in printed.splitlines() if line.startswith("| `")]
    assert len(rows) == 3 * (detonation_parts.ACTIONS_SHOWN // 3)
    assert printed.count("48 more kinds of command and all processes with their command lines") == 3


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
    lines = [f"tool stop svc{n:x}q" for n in range(5_000)]
    report = _report({"d2": _tree(lines)})
    assert len(_part(_analyst(report), "Observed in further detonations")) < 12_000
    block = _part(_bundle(report), "Detonation 2: processes")
    assert len(block) < 2 * detonation_parts.CHARS_SHOWN
    assert "more command lines not shown here" in block


class _Plain:
    """The two writers a part asks its context for, with nothing to defang."""

    def plain(self, text: str) -> str:
        return text

    def value(self, text: Any) -> str:
        return str(text)
