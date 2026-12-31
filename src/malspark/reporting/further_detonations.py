"""What each further detonation of a report ran, grouped as a person reads it.

A further detonation can list thousands of processes, most of them one command
repeated over many names. ``detonation_runs`` reads each of the report's
``detonation_trees`` once: the processes by the side they stand on (the
sample's process tree, outside it, not placed by the report), then by image,
each image with its different command lines in the order the tree lists them.

Two readings of an image's lines, both by ``providers.command_kinds``:

* :func:`whole_lines` — every different line, but for a kind of more than
  :data:`command_kinds.FEW_VALUES` lines that differ only in numbers or paths,
  which is its first two lines and a count. Two lines that differ in a switch,
  a name or a word are never one.
* :func:`kind_lines` — one line per kind, for a page: names count as numbers
  and paths do where there are many of them.

A sandbox can answer one submission with several tasks, each a run of the file,
and start it with the launch arguments in some of them only. The processes are
kept apart by how the record says their task ran the sample
(:class:`LaunchGroup`).

Printing only: nothing here decides anything about the sample. Every line is
the sample's text. Linear in the processes and in the length of their lines.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any

from malspark.analysis.launch_facts import LAUNCH_TASKS_KEY, UNSETTLED, WITH, WITHOUT
from malspark.providers.command_kinds import FEW_VALUES, CommandKind, command_kinds, hands_on
from malspark.reporting.models import DynamicBehavior, IndicatorRecord, MalwareReport, ProcessNode
from malspark.utils.marked_cut import CUT_MARK, marked_cut

__all__ = [
    "DetonationRun",
    "ImageRun",
    "LaunchGroup",
    "PrintedLine",
    "command_groups",
    "detonation_runs",
    "entries_of",
    "kind_lines",
    "launches_by_task",
    "whole_lines",
]

# The sides a process stands on, in the order they are printed.
SIDES: tuple[tuple[bool | None, str], ...] = (
    (True, "in the sample's process tree"),
    (False, "outside the sample's process tree"),
    (None, "not placed by the report"),
)
# How a task ran the sample, in the order the groups are printed.
LAUNCHES = (WITH, UNSETTLED, WITHOUT)
# The characters of one command line a page prints. A process's own is looked
# for in these of the command that started it.
PAGE_CHARS = 200


@dataclass(frozen=True)
class PrintedLine:
    """A command line to print: how often it was recorded and the lines it stands for too."""

    text: str
    times: int
    # The further different lines folded into this one, and the first of them.
    more: int = 0
    second: str = ""
    # How many tasks named ran one of these lines.
    tasks: int = 0


@dataclass
class ImageRun:
    """One image on one side of the tree: its processes and their different command lines."""

    image: str
    side: bool | None
    staged: str = ""
    processes: int = 0
    # Every different line with how often it was recorded, in the tree's order.
    lines: Counter[str] = field(default_factory=Counter)
    # Where each line first stands among the detonation's processes.
    first: dict[str, int] = field(default_factory=dict)
    # Of a line whose every process was started by a command that names it whole
    # where a page prints it: those commands, and the ones that name them so.
    handed_by: dict[str, set[str]] = field(default_factory=dict)
    # Of each line, the tasks named that ran it.
    tasks: dict[str, set[str]] = field(default_factory=dict)

    @property
    def unstated(self) -> int:
        """The processes the report states no command line of."""
        return self.processes - sum(self.lines.values())


@dataclass(frozen=True)
class LaunchGroup:
    """The processes of the tasks that ran the sample in one way.

    ``how`` is ``launch_facts.WITH`` where the record says they ran it with the
    launch arguments, ``WITHOUT`` where it says without, ``UNSETTLED`` where it
    does not say. ``tasks`` is empty where the report names none.
    """

    how: str
    tasks: tuple[str, ...]
    images: tuple[ImageRun, ...]

    @property
    def processes(self) -> int:
        return sum(run.processes for run in self.images)

    def on(self, side: bool | None) -> list[ImageRun]:
        return [run for run in self.images if run.side is side]


@dataclass(frozen=True)
class DetonationRun:
    """One further detonation: its launch, its processes and what its signatures name.

    ``honoured`` is what the launch record says of the arguments, ``None``
    where it does not say.
    """

    name: str
    launched_with: str | None
    honoured: bool | None
    groups: tuple[LaunchGroup, ...]
    records: tuple[IndicatorRecord, ...]

    @property
    def images(self) -> tuple[ImageRun, ...]:
        return tuple(run for group in self.groups for run in group.images)

    @property
    def processes(self) -> int:
        return sum(group.processes for group in self.groups)


def _walk(tree: list[ProcessNode]) -> Iterator[tuple[ProcessNode, ProcessNode | None]]:
    """Every process with its parent, each parent before its children."""
    pending: list[tuple[ProcessNode, ProcessNode | None]] = [(node, None) for node in tree[::-1]]
    while pending:
        node, parent = pending.pop()
        yield node, parent
        pending.extend((child, node) for child in reversed(node.children))


def _shown_chars(line: str) -> int:
    """How many characters of a command line a page prints."""
    cut = marked_cut(line, PAGE_CHARS)
    return len(line) if cut == line else len(cut) - len(CUT_MARK)


def _images(
    tree: list[ProcessNode], how_of: Callable[[ProcessNode], str]
) -> dict[str, tuple[ImageRun, ...]]:
    """The images of a tree by how the task of each process ran the sample."""
    from malspark.schemas.sandbox_report import staged_words

    held: dict[tuple[str, bool | None, str, str], ImageRun] = {}
    on_their_own: dict[int, set[str]] = {}
    # The commands each process handed on by another stands in, by the process.
    stands_in: dict[int, set[str]] = {}
    line_of: dict[int, str] = {}
    for at, (node, parent) in enumerate(_walk(tree)):
        key = (how_of(node), node.sample_process_tree, node.name, staged_words(node))
        run = held.get(key)
        if run is None:
            run = held[key] = ImageRun(node.name, node.sample_process_tree, key[3])
        run.processes += 1
        line = line_of[id(node)] = node.command_line.strip()
        if not line:
            continue
        run.lines[line] += 1
        run.first.setdefault(line, at)
        if node.task:
            run.tasks.setdefault(line, set()).add(node.task)
        started = line_of[id(parent)] if parent is not None else ""
        if parent is None or not hands_on(started, line, _shown_chars(started)):
            on_their_own.setdefault(id(run), set()).add(line)
            continue
        # The command first in a chain of such holds every one after it.
        first = stands_in.get(id(parent), set())
        stands_in[id(node)] = first or {started}
        run.handed_by.setdefault(line, set()).update({started}, first)
    for run in held.values():
        for line in on_their_own.get(id(run), ()):
            run.handed_by.pop(line, None)
    order = [side for side, _words in SIDES]
    out: dict[str, list[ImageRun]] = {}
    for (how, *_), run in sorted(held.items(), key=lambda pair: order.index(pair[1].side)):
        out.setdefault(how, []).append(run)
    return {how: tuple(images) for how, images in out.items()}


def _marked_rows(report: MalwareReport, dynamic: DynamicBehavior) -> Iterator[Any]:
    yield from dynamic.sandbox_signatures
    yield from dynamic.file_operations
    yield from dynamic.indicator_records
    network = report.network
    if network is not None:
        yield from (*network.domains, *network.ips, *network.urls)
    # A detonation that showed nothing has the platform's reads of it all the same.
    yield from report.evidence_index


def _tasks_stated(value: Any) -> dict[str, list[str]]:
    """The tasks by how each ran the sample, of a value in the form the reads state them."""
    held = value if isinstance(value, Mapping) else {}
    return {
        how: list(dict.fromkeys(str(task) for task in held[how] if task))
        for how in LAUNCHES
        if isinstance(held.get(how), list) and any(held[how])
    }


def launches_by_task(entries: Iterable[Any]) -> dict[str, dict[str, list[str]]]:
    """How each task of a further detonation ran the sample, as the platform's reads of it state
    it (``launch_facts.launch_by_task``), by the detonation's name."""
    from malspark.analysis.detonation_reads import later_detonation_name

    out: dict[str, dict[str, list[str]]] = {}
    for entry in entries:
        data = getattr(entry, "structured", None)
        if not isinstance(data, Mapping):
            continue
        name = later_detonation_name(entry)
        if name and name not in out:
            tasks = _tasks_stated(data.get(LAUNCH_TASKS_KEY))
            if tasks:
                out[name] = tasks
    return out


def _launch_rows(report: MalwareReport) -> dict[str, Mapping[str, Any]]:
    """The run's record of each detonation (``run_environment.detonations_record``), by name."""
    environment = report.run_summary.get("environment")
    rows = environment.get("detonations") if isinstance(environment, Mapping) else None
    return {
        str(row.get("detonation") or ""): row
        for row in (rows if isinstance(rows, list) else ())
        if isinstance(row, Mapping)
    }


def _groups(
    tree: list[ProcessNode], stated: dict[str, list[str]], launched: bool, honoured: bool | None
) -> tuple[LaunchGroup, ...]:
    """A detonation's processes by how their task ran the sample.

    ``stated`` are the tasks the record settles. A process that names no task
    is of a task all the same: where every task ran the sample in one way, so
    did its own. Where the record settles no task, a launch it calls honoured
    is that of a report of one task; of several it does not say which had the
    arguments. No launch it calls not honoured is one with the arguments.
    """
    named = list(dict.fromkeys(node.task for node, _parent in _walk(tree) if node.task))
    how_of = {task: how for how, tasks in stated.items() for task in tasks}
    if not launched:
        how_of = {}
    elif not how_of and honoured and len(named) <= 1:
        how_of = dict.fromkeys(named or [""], WITH)
    if honoured is False:
        how_of = {task: UNSETTLED if how == WITH else how for task, how in how_of.items()}
    ways = set(how_of.values())
    unnamed = ways.pop() if len(ways) == 1 else UNSETTLED
    images = _images(tree, lambda node: how_of.get(node.task, UNSETTLED if node.task else unnamed))
    tasks: dict[str, list[str]] = {}
    for task in dict.fromkeys([*how_of, *named]):
        if task:
            tasks.setdefault(how_of.get(task, UNSETTLED), []).append(task)
    return tuple(
        LaunchGroup(how, tuple(tasks.get(how, ())), images.get(how, ()))
        for how in LAUNCHES
        if how in images or how in tasks
    )


def detonation_runs(report: MalwareReport) -> list[DetonationRun]:
    """Each further detonation the report holds a tree of, in their order; none for one detonation.

    The launch arguments are those the detonation's rows are marked with
    (``ObservedIn``), ``None`` where no row is.
    """
    from malspark.reporting.ledger_projection import marks_of

    dynamic = report.dynamic
    if dynamic is None or not dynamic.detonation_trees:
        return []
    launched: dict[str, str] = {}
    for row in _marked_rows(report, dynamic):
        for mark in marks_of(row):
            if mark.launched_with:
                launched.setdefault(mark.detonation, mark.launched_with)
    records: dict[str, list[IndicatorRecord]] = {}
    for record in dynamic.indicator_records:
        for mark in record.observed_in:
            records.setdefault(mark.detonation, []).append(record)
    recorded = _launch_rows(report)
    out = []
    for name, tree in dynamic.detonation_trees.items():
        row = recorded.get(name, {})
        flag = row.get("arguments_honoured")
        honoured = flag if isinstance(flag, bool) else None
        stated = report.launch_by_task.get(name) or _tasks_stated(row.get(LAUNCH_TASKS_KEY))
        groups = _groups(tree, stated, name in launched, honoured)
        out.append(
            DetonationRun(name, launched.get(name), honoured, groups, tuple(records.get(name, ())))
        )
    return out


def entries_of(report: MalwareReport, kind: str, name: str) -> list[str]:
    """The entries the report's table of ``kind`` was read from, of one further detonation."""
    from malspark.reporting.ledger_report import DETONATION_SECTION_MARK

    key = f"{kind}{DETONATION_SECTION_MARK}{name}"
    return [i for section in report.sections if section.key == key for i in section.evidence_ids]


def _folded(kind: CommandKind, lines: list[str], run: ImageRun) -> PrintedLine:
    alike = [lines[row] for row in kind.rows]
    return PrintedLine(
        alike[0],
        sum(run.lines[line] for line in alike),
        len(alike) - 1,
        (*alike[1:2], "")[0],
        len(set().union(*(run.tasks.get(line, ()) for line in alike))),
    )


def whole_lines(run: ImageRun) -> list[PrintedLine]:
    """Every different command line of an image; many that only count through places, as one."""
    lines = list(run.lines)
    out: list[tuple[int, PrintedLine]] = []
    for kind in command_kinds(enumerate(lines)):
        if kind.lines > FEW_VALUES and all(place.counted_through for place in kind.differs_in):
            out.append((kind.rows[0], _folded(kind, lines, run)))
        else:
            out.extend((row, PrintedLine(lines[row], run.lines[lines[row]])) for row in kind.rows)
    return [line for _row, line in sorted(out, key=lambda pair: pair[0])]


def command_groups(run: DetonationRun, side: bool | None) -> list[tuple[ImageRun, PrintedLine]]:
    """The kinds of command with more than one different line, over every task of the detonation.

    Those with the most lines first, each with its image as a whole; only the
    processes on ``side`` of the tree are counted.
    """
    merged: dict[str, ImageRun] = {}
    for image in run.images:
        if image.side is side:
            held = merged.setdefault(image.image, ImageRun(image.image, side))
            held.processes += image.processes
            held.lines.update(image.lines)
            for line, tasks in image.tasks.items():
                held.tasks.setdefault(line, set()).update(tasks)
    out = [
        (image, _folded(kind, lines, image))
        for image in merged.values()
        for lines in [list(image.lines)]
        for kind in command_kinds(enumerate(lines))
        if kind.lines > 1
    ]
    return sorted(out, key=lambda one: -one[1].more)


def kind_lines(runs: Iterable[ImageRun]) -> tuple[list[tuple[ImageRun, PrintedLine]], int]:
    """One line per kind of command, for a page, and how many kinds are left out of them.

    A shell's line and the program it hands it to are one action, printed as
    the shell's: a kind is left out where the commands that started all of its
    processes name them whole (:func:`command_kinds.hands_on`), each of these
    commands is of a kind that stands here, and one is printed itself.
    """
    found = [
        (run, kind, lines)
        for run in runs
        for lines in [list(run.lines)]
        for kind in command_kinds(enumerate(lines))
    ]
    printed: set[str] = set()
    covered: set[str] = set()
    out: list[tuple[int, tuple[ImageRun, PrintedLine]]] = []
    # A command stands before what it starts, so what holds a line is decided first.
    in_time = sorted(enumerate(found), key=lambda one: one[1][0].first[one[1][1].example])
    for at, (run, kind, lines) in in_time:
        alike = [lines[row] for row in kind.rows]
        by = [run.handed_by.get(line, set()) for line in alike]
        if all(one & covered for one in by) and any(one & printed for one in by):
            continue
        line = _folded(kind, lines, run)
        printed.update((line.text, line.second) if line.more else (line.text,))
        covered.update(alike)
        out.append((at, (run, line)))
    return [one for _at, one in sorted(out, key=lambda pair: pair[0])], len(found) - len(out)
