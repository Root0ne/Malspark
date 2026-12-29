"""How a report prints its further detonations: whole in the bundle, on a page in the report.

The single-file report and the evidence bundle print, in the observed
behaviour, each further detonation's processes by image with every different
command line, and the host values its signatures name
(:func:`further_detonation_lines`). The analyst report prints what the sample
was launched with, how many processes there were and one line per kind of
command (:func:`actions_lines`). Both read ``reporting.further_detonations``;
a report of one detonation prints nothing of either.

"Launched with" is said only of the tasks the record says ran the sample with
the arguments; where it does not say, they were requested. The bundle prints
each group of tasks under its own launch; the analyst report lists the commands
of one group and counts the others in a sentence.

Every bound says how much it left out and which entries hold it.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING

from malspark.analysis.launch_facts import TASKS_NAMED, WITH, WITHOUT
from malspark.providers.command_kinds import FEW_VALUES, arguments_of
from malspark.reporting.further_detonations import (
    PAGE_CHARS,
    SIDES,
    DetonationRun,
    ImageRun,
    LaunchGroup,
    PrintedLine,
    detonation_runs,
    entries_of,
    kind_lines,
    whole_lines,
)
from malspark.reporting.renderers.markdown import (
    _LINE_ENDING,
    _code_span,
    _divider,
    _fenced,
    _ids,
    _plain_heading,
    _row,
)
from malspark.utils.marked_cut import marked_cut

if TYPE_CHECKING:
    from malspark.reporting.models import IndicatorRecord, MalwareReport
    from malspark.reporting.renderers.markdown import _Context

# What the bundle prints of one detonation: command lines, their characters in
# all, the characters of one, and the host values its signatures name.
LINES_SHOWN = 2_000
CHARS_SHOWN = 300_000
LINE_CHARS = 8_000
VALUES_SHOWN = 500
# How many processes that named one value are listed beside it.
PROCESSES_NAMED = 8
# What the analyst report prints of all further detonations together, and of one line.
ACTIONS_SHOWN = 60
ACTION_CHARS = PAGE_CHARS
# How many images without a command line, and how many programs whose kinds of
# command the table has no room for, that report names per detonation.
IMAGES_NAMED = 20

_A_TASK = "A task is one run of the file in the sandbox"
_FOLDED = "and {more:,} more that differ only in numbers or paths"
_KINDS = {
    "path": "file",
    "registry": "registry key or value",
    "registry_value": "registry value",
    "mutex": "mutex",
    "hash": "digest",
}


def _n(count: int, one: str, many: str) -> str:
    return f"{count:,} {one if count == 1 else many}"


def _number(run: DetonationRun) -> str:
    return run.name.removeprefix("d")


def _launch(run: DetonationRun, group: LaunchGroup, ctx: _Context) -> str:
    """``launched with `<arguments>```, or ``requested with``; ``""`` where unstated.

    The arguments as every surface writes them. Launched only where the record
    says the group's tasks ran with them.
    """
    from malspark.reporting.detonation_marks import launch_text

    if not run.launched_with:
        return ""
    said = "launched" if group.how == WITH else "requested"
    return f"{said} with {_code_span(ctx.plain(launch_text(run.launched_with)))}"


def _tasks_named(group: LaunchGroup, ctx: _Context) -> str:
    """`` in 2 tasks (`a`, `b`)``, the names past a bound counted; ``""`` where none is named."""
    from malspark.reporting.detonation_marks import launch_text

    if not group.tasks:
        return ""
    names = [_code_span(ctx.plain(launch_text(task))) for task in group.tasks[:TASKS_NAMED]]
    left = len(group.tasks) - len(names)
    more = f" and {left:,} more" if left else ""
    return f" in {_n(len(group.tasks), 'task', 'tasks')} ({', '.join(names)}{more})"


def _not_settled(run: DetonationRun, group: LaunchGroup) -> str:
    """What is said of a launch that is not known here to have reached the file.

    A report stored before it kept the tasks has a record that may say more than
    this reading of it does.
    """
    if not run.launched_with or group.how in (WITH, WITHOUT):
        return ""
    if run.honoured is False:
        return " The run's record says the sandbox did not use these arguments."
    if len(group.tasks) > 1:
        return " Which of these tasks ran the file with these arguments is not told apart here."
    return " Whether the file ran with these arguments is not told here."


def _placed_words(group: LaunchGroup, over: str = "") -> str:
    """The processes of a group, ``over`` its tasks, and how many stand on each side the report
    states."""
    said = f"{_n(group.processes, 'process', 'processes')}{over}"
    sides = [
        f"{sum(image.processes for image in group.on(side)):,} {words}"
        for side, words in SIDES
        if group.on(side)
    ]
    # A report that places no process says nothing of the tree.
    unplaced = not sides or (len(sides) == 1 and group.on(None))
    return said if unplaced else f"{said} ({', '.join(sides)})"


def _held_in(ids: Iterable[str]) -> str:
    return _ids(ids) or "this run's ledger"


# ---------------------------------------------------------------------------
# The bundle
# ---------------------------------------------------------------------------


def _one_text(text: str, ctx: _Context) -> str:
    """A command line on one line of a fence, a line ending in it written ``\\n``."""
    return _LINE_ENDING.sub(r"\\n", ctx.plain(marked_cut(text, LINE_CHARS)))


@dataclass
class _Room:
    """What is left of a detonation's room, and what found none in it."""

    lines: int = 0
    chars: int = 0
    left: int = 0
    cut: bool = False


def _process_block(group: LaunchGroup, room: _Room, ctx: _Context) -> list[str]:
    """The processes of a group by side and image, as far as ``room`` goes."""
    out: list[str] = []
    for side, words in SIDES:
        images = group.on(side)
        if images:
            out.append(f"{words[0].upper()}{words[1:]}")
        for image in images:
            lines = whole_lines(image)
            name = _one_text(image.image, ctx) or "no image recorded"
            staged = f" [{image.staged}]" if image.staged else ""
            out.append(f"  {name} ×{image.processes:,}{staged}")
            if image.unstated:
                out.append(f"      no command line recorded ×{image.unstated:,}")
            for line in lines:
                if room.lines <= 0 or room.chars <= 0:
                    room.left += 1 + line.more
                    continue
                room.cut = room.cut or len(line.text) > LINE_CHARS
                text = _one_text(line.text, ctx)
                out.append(f"      {text} ×{line.times:,}")
                if line.more:
                    second = _one_text(line.second, ctx)
                    out.append(f"        {_FOLDED.format(more=line.more)}: {second}")
                room.lines -= 1
                room.chars -= len(text)
    return out


def _group_lines(run: DetonationRun, group: LaunchGroup, room: _Room, ctx: _Context) -> list[str]:
    """One group of tasks under its own launch."""
    launch = _launch(run, group, ctx)
    if group.how == WITHOUT:
        # Its own launch had no arguments; the ones asked for are named where nothing before does.
        launch = "started without these arguments" if group is not run.groups[0] else ""
        launch = launch or f"{_launch(run, group, ctx)}, started without these arguments"
    tasks = _tasks_named(group, ctx)
    opened = f"{launch}{tasks}".strip()
    said = f"{opened}: {_placed_words(group)}." if opened else f"{_placed_words(group)}."
    said = f"{said[0].upper()}{said[1:]}{_not_settled(run, group)}"
    block = _process_block(group, room, ctx)
    return [said, "", *([*_fenced("\n".join(block)), ""] if block else [])]


def _named_values(run: DetonationRun, ids: list[str], ctx: _Context) -> list[str]:
    """The host values the detonation's signatures name, each once with the processes."""
    held: dict[tuple[str, str], list[IndicatorRecord]] = {}
    for record in run.records:
        held.setdefault((record.kind, record.value), []).append(record)
    if not held:
        return []
    lines = [
        _plain_heading(f"Detonation {_number(run)}: host values its signatures name"),
        "",
        "_A signature names the value beside a process that acted on it: opened, asked for or "
        "written, which the value alone does not say. "
        f"Read from {_held_in(ids)}._",
        "",
        _row("Kind", "Value", "Process ids"),
        _divider(3),
    ]
    for (kind, value), records in list(held.items())[:VALUES_SHOWN]:
        by = list(dict.fromkeys(record.process_id for record in records if record.process_id))
        rest = len(by) - PROCESSES_NAMED
        named = ", ".join(ctx.value(pid) for pid in by[:PROCESSES_NAMED])
        lines.append(
            _row(
                _KINDS.get(kind, kind),
                _code_span(ctx.plain(marked_cut(value, LINE_CHARS))),
                (named or "-") + (f" and {rest:,} more" if rest > 0 else ""),
            )
        )
    left = len(held) - VALUES_SHOWN
    if left > 0:
        lines.extend(["", f"_{left:,} more values not shown here; they stand in {_held_in(ids)}._"])
    return [*lines, ""]


def further_detonation_lines(report: MalwareReport, ctx: _Context) -> list[str]:
    """Each further detonation's processes and the host values its signatures name."""
    lines: list[str] = []
    for run in detonation_runs(report):
        ids = entries_of(report, "sandbox_processes", run.name)
        lines.extend([_plain_heading(f"Detonation {_number(run)}: processes"), ""])
        if not run.images:
            launch = next((_launch(run, group, ctx) for group in run.groups), "")
            opened = f"{launch[0].upper()}{launch[1:]}. " if launch else ""
            lines.extend([f"{opened}The sandbox's process list names no process.", ""])
        else:
            several = any(len(group.tasks) > 1 for group in run.groups)
            lines.extend(
                [
                    "Each image stands with how many processes "
                    "ran it and with every different command line and how often it was "
                    f"recorded; more than {FEW_VALUES} lines that differ only in "
                    "numbers or paths are one line with two of them."
                    + (
                        f" {_A_TASK}; the counts are sums over the tasks named above them."
                        * several
                    )
                    + f" Every process is in {_held_in(ids)}.",
                    "",
                ]
            )
            room = _Room(LINES_SHOWN, CHARS_SHOWN)
            for group in run.groups:
                lines.extend(_group_lines(run, group, room, ctx))
            left, cut = room.left, room.cut
            if left:
                lines.extend(
                    [
                        f"_{_n(left, 'more command line', 'more command lines')} not shown here; "
                        f"{'it stands' if left == 1 else 'they stand'} in {_held_in(ids)}._",
                        "",
                    ]
                )
            if cut:
                lines.extend(
                    [
                        f"_A command line of more than {LINE_CHARS:,} characters is cut to them; "
                        f"it stands whole in {_held_in(ids)}._",
                        "",
                    ]
                )
        lines.extend(_named_values(run, entries_of(report, "sandbox_signatures", run.name), ctx))
    return lines


# ---------------------------------------------------------------------------
# The analyst report
# ---------------------------------------------------------------------------


def _program(image: str) -> str:
    return image[max(image.rfind("\\"), image.rfind("/")) + 1 :]


def _picked(
    kinds: list[tuple[ImageRun, PrintedLine]], most: int
) -> list[tuple[ImageRun, PrintedLine]]:
    """The first ``most`` lines: one of each image, then the others, then those with no argument."""
    seen: set[int] = set()
    first: list[int] = []
    rest: list[int] = []
    bare: list[int] = []
    for at, (image, line) in enumerate(kinds):
        if not arguments_of(line.text):
            bare.append(at)
            continue
        (rest if id(image) in seen else first).append(at)
        seen.add(id(image))
    return [kinds[at] for at in sorted([*first, *rest, *bare][:most])]


def _left_out(left: list[ImageRun], ctx: _Context) -> str:
    """The kinds of command the table has no room for, counted by their program."""
    programs = Counter(_program(image.image) for image in left)
    named = ", ".join(
        f"{_code_span(ctx.plain(marked_cut(program, ACTION_CHARS)) or '-')} {kinds:,}"
        for program, kinds in programs.most_common(IMAGES_NAMED)
    )
    others = len(programs) - IMAGES_NAMED
    more = f" and those of {_n(others, 'more program', 'more programs')}" if others > 0 else ""
    return f"{_n(len(left), 'more kind', 'more kinds')} of command ({named}{more})"


def _unstated_line(images: list[ImageRun], ctx: _Context) -> list[str]:
    """The images with a process the sandbox recorded no command line of."""
    held = [image for image in images if image.unstated]
    if not held:
        return []
    said = ", ".join(
        f"{_code_span(ctx.plain(marked_cut(_program(image.image), ACTION_CHARS)) or '-')} "
        f"×{image.unstated:,}"
        for image in held[:IMAGES_NAMED]
    )
    left = len(held) - IMAGES_NAMED
    more = f" and {left:,} more images" if left > 0 else ""
    return ["", f"No command line was recorded for: {said}{more}."]


def _action_cell(line: PrintedLine, ctx: _Context) -> str:
    said = _code_span(ctx.plain(marked_cut(line.text, ACTION_CHARS)))
    if line.more:
        second = _code_span(ctx.plain(marked_cut(line.second, ACTION_CHARS)))
        said += f" and {line.more:,} more of its kind, such as {second}"
    return said


def _others_lines(run: DetonationRun, listed: LaunchGroup, ctx: _Context, where: str) -> list[str]:
    """The tasks whose commands the table does not list, each group counted in one sentence."""
    out: list[str] = []
    for group in run.groups:
        if group is listed:
            continue
        ran = _n(group.processes, "process", "processes")
        tasks = _tasks_named(group, ctx)
        if group.how == WITHOUT:
            said = f"The sandbox also ran the file without these arguments{tasks}"
        elif group.tasks:
            said = f"The record does not say how the file was started{tasks}"
        else:
            said = "The record does not say which task some processes are of"
        out.extend([f"{said}: {ran}, not counted here and listed in {where}.", ""])
    return out


def actions_lines(report: MalwareReport, ctx: _Context, where: str) -> list[str]:
    """What the sample did in each further detonation, one line per kind of command.

    Listed are the tasks the record says ran it with the launch arguments, else
    those of which it does not say. ``where`` names, as a link, the bundle's
    section that prints every line.
    """
    runs = [run for run in detonation_runs(report) if run.images]
    lines: list[str] = []
    for run in runs:
        # The groups stand in this order; the tasks without the arguments are the last.
        group = run.groups[0]
        opened = f"Detonation {_number(run)}"
        launch = _launch(run, group, ctx)
        opened += f", {launch}" if launch else ""
        if group.how == WITHOUT:
            lines.extend(
                [
                    f"{opened}: the sandbox ran the file without these arguments"
                    f"{_tasks_named(group, ctx)}, and recorded {_placed_words(group)}, listed in "
                    f"{where}.",
                    "",
                ]
            )
            continue
        images = group.on(True) or group.on(None)
        kinds, inside = kind_lines(images)
        picked = _picked(kinds, max(1, ACTIONS_SHOWN // len(runs)))
        tasks = len(group.tasks)
        over = f" in {_n(tasks, 'task', 'tasks')}" if tasks else ""
        added = f" {_A_TASK}; the counts here are sums over these {tasks:,}." if tasks > 1 else ""
        lines.append(
            f"{opened}: the sandbox recorded {_placed_words(group, over)}.{added}"
            f"{_not_settled(run, group)}"
        )
        if picked:
            whose = " in the sample's process tree" if group.on(True) else ""
            lines.extend(
                [
                    "",
                    f"The kinds of command recorded{whose}, each with how many processes ran it:",
                    "",
                    _row("Program", "Command line", "Processes"),
                    _divider(3),
                ]
            )
            lines.extend(
                _row(
                    _code_span(ctx.plain(_program(image.image)) or "-"),
                    _action_cell(line, ctx),
                    f"{line.times:,}",
                )
                for image, line in picked
            )
        lines.extend(_unstated_line(images, ctx))
        shown = {id(line) for _image, line in picked}
        left = [image for image, line in kinds if id(line) not in shown]
        out = [_left_out(left, ctx)] if left else []
        if inside:
            stand = "stands" if inside == 1 else "stand"
            out.append(
                f"{_n(inside, 'kind', 'kinds')} of command that {stand} only inside the line of "
                "the command that started it"
            )
        absent = f"Not in the table: {' and '.join(out)}. " if out else ""
        lines.extend(["", f"{absent}All processes with their command lines: {where}.", ""])
        lines.extend(_others_lines(run, group, ctx, where))
    return lines
