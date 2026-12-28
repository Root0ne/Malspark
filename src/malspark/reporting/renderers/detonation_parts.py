"""How a report prints its further detonations: whole in the bundle, on a page in the report.

The single-file report and the evidence bundle print, in the observed
behaviour, each further detonation's processes by image with every different
command line, and the host values its signatures name
(:func:`further_detonation_lines`). The analyst report prints what the sample
was launched with, how many processes there were and one line per kind of
command (:func:`actions_lines`). Both read ``reporting.further_detonations``;
a report of one detonation prints nothing of either.

Every bound says how much it left out and which entries hold it.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import TYPE_CHECKING

from malspark.providers.command_kinds import FEW_VALUES, arguments_of
from malspark.reporting.further_detonations import (
    SIDES,
    DetonationRun,
    ImageRun,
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
ACTIONS_SHOWN = 40
ACTION_CHARS = 200
# How many images without a command line that report names per detonation.
IMAGES_NAMED = 20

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


def _launch(run: DetonationRun, ctx: _Context) -> str:
    """``launched with `<arguments>```, as every surface writes them; ``""`` where unstated."""
    from malspark.reporting.detonation_marks import launch_text

    if run.launched_with is None:
        return ""
    return f"launched with {_code_span(ctx.plain(launch_text(run.launched_with)))}"


def _placed_words(run: DetonationRun) -> str:
    """The processes of a detonation, and how many stand on each side the report states."""
    said = _n(run.processes, "process", "processes")
    sides = [
        f"{sum(image.processes for image in run.on(side)):,} {words}"
        for side, words in SIDES
        if run.on(side)
    ]
    # A report that places no process says nothing of the tree.
    return said if len(sides) == 1 and run.on(None) else f"{said} ({', '.join(sides)})"


def _held_in(ids: Iterable[str]) -> str:
    return _ids(ids) or "this run's ledger"


# ---------------------------------------------------------------------------
# The bundle
# ---------------------------------------------------------------------------


def _one_text(text: str, ctx: _Context) -> str:
    """A command line on one line of a fence, a line ending in it written ``\\n``."""
    return _LINE_ENDING.sub(r"\\n", ctx.plain(marked_cut(text, LINE_CHARS)))


def _process_block(run: DetonationRun, ctx: _Context) -> tuple[list[str], int, bool]:
    """The processes by side and image, the lines left out for room, and whether one is cut."""
    out: list[str] = []
    room, left, cut = CHARS_SHOWN, 0, False
    shown = 0
    for side, words in SIDES:
        images = run.on(side)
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
                if shown >= LINES_SHOWN or room <= 0:
                    left += 1 + line.more
                    continue
                cut = cut or len(line.text) > LINE_CHARS
                text = _one_text(line.text, ctx)
                out.append(f"      {text} ×{line.times:,}")
                if line.more:
                    second = _one_text(line.second, ctx)
                    out.append(f"        {_FOLDED.format(more=line.more)}: {second}")
                shown += 1
                room -= len(text)
    return out, left, cut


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
        launch = _launch(run, ctx)
        lines.extend([_plain_heading(f"Detonation {_number(run)}: processes"), ""])
        opened = f"{launch[0].upper()}{launch[1:]}. " if launch else ""
        if not run.images:
            lines.extend([f"{opened}The sandbox's process list names no process.", ""])
        else:
            lines.extend(
                [
                    f"{opened}{_placed_words(run)}. Each image stands with how many processes "
                    "ran it and with every different command line and how often it was "
                    f"recorded; more than {FEW_VALUES} lines that differ only in "
                    "numbers or paths are one line with two of them. Every process is in "
                    f"{_held_in(ids)}.",
                    "",
                ]
            )
            block, left, cut = _process_block(run, ctx)
            lines.extend([*_fenced("\n".join(block)), ""])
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


def actions_lines(report: MalwareReport, ctx: _Context, where: str) -> list[str]:
    """What the sample did in each further detonation, one line per kind of command.

    ``where`` names, as a link, the bundle's section that prints every line.
    """
    runs = [run for run in detonation_runs(report) if run.images]
    lines: list[str] = []
    for run in runs:
        images = run.on(True) or run.on(None)
        kinds = kind_lines(images)
        picked = _picked(kinds, max(1, ACTIONS_SHOWN // len(runs)))
        launch = _launch(run, ctx)
        lines.append(
            f"Detonation {_number(run)}{', ' + launch if launch else ''}: the sandbox recorded "
            f"{_placed_words(run)}."
        )
        if picked:
            whose = " in the sample's process tree" if run.on(True) else ""
            lines.extend(
                [
                    "",
                    f"The kinds of command recorded{whose}, each with how many processes ran it; "
                    "a command its parent's line names whole stands there alone:",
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
        left = len(kinds) - len(picked)
        rest = f"{_n(left, 'more kind', 'more kinds')} of command and all" if left else "All"
        lines.extend(["", f"{rest} processes with their command lines: {where}.", ""])
    return lines
