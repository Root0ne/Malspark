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

Printing only: nothing here decides anything about the sample. Every line is
the sample's text. Linear in the processes and in the length of their lines.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any

from malspark.providers.command_kinds import (
    FEW_VALUES,
    CommandKind,
    arguments_of,
    command_kinds,
)
from malspark.reporting.models import DynamicBehavior, IndicatorRecord, MalwareReport, ProcessNode

__all__ = [
    "DetonationRun",
    "ImageRun",
    "PrintedLine",
    "detonation_runs",
    "entries_of",
    "kind_lines",
    "whole_lines",
]

# The sides a process stands on, in the order they are printed.
SIDES: tuple[tuple[bool | None, str], ...] = (
    (True, "in the sample's process tree"),
    (False, "outside the sample's process tree"),
    (None, "not placed by the report"),
)
# How much of its parent's command line a process's own is looked for in: a
# shell handed one command names it near its start.
_PARENT_CHARS = 4_000


@dataclass(frozen=True)
class PrintedLine:
    """A command line to print: how often it was recorded and the lines it stands for too."""

    text: str
    times: int
    # The further different lines folded into this one, and the first of them.
    more: int = 0
    second: str = ""


@dataclass
class ImageRun:
    """One image on one side of the tree: its processes and their different command lines."""

    image: str
    side: bool | None
    staged: str = ""
    processes: int = 0
    # Every different line with how often it was recorded, in the tree's order.
    lines: Counter[str] = field(default_factory=Counter)
    # The lines whose every process was started by a command that names it whole.
    named_by_the_parent: set[str] = field(default_factory=set)

    @property
    def unstated(self) -> int:
        """The processes the report states no command line of."""
        return self.processes - sum(self.lines.values())


@dataclass(frozen=True)
class DetonationRun:
    """One further detonation: its launch, its processes and what its signatures name."""

    name: str
    launched_with: str | None
    images: tuple[ImageRun, ...]
    records: tuple[IndicatorRecord, ...]

    @property
    def processes(self) -> int:
        return sum(run.processes for run in self.images)

    def on(self, side: bool | None) -> list[ImageRun]:
        return [run for run in self.images if run.side is side]


def _walk(tree: list[ProcessNode]) -> Iterator[tuple[ProcessNode, ProcessNode | None]]:
    """Every process with its parent, each parent before its children."""
    pending: list[tuple[ProcessNode, ProcessNode | None]] = [(node, None) for node in tree[::-1]]
    while pending:
        node, parent = pending.pop()
        yield node, parent
        pending.extend((child, node) for child in reversed(node.children))


def _images(tree: list[ProcessNode]) -> tuple[ImageRun, ...]:
    from malspark.schemas.sandbox_report import staged_words

    held: dict[tuple[bool | None, str, str], ImageRun] = {}
    on_their_own: dict[int, set[str]] = {}
    for node, parent in _walk(tree):
        key = (node.sample_process_tree, node.name, staged_words(node))
        run = held.get(key)
        if run is None:
            run = held[key] = ImageRun(node.name, node.sample_process_tree, key[2])
        run.processes += 1
        line = node.command_line.strip()
        if not line:
            continue
        run.lines[line] += 1
        handed = arguments_of(line) or line.strip('"')
        if parent is None or handed not in parent.command_line[:_PARENT_CHARS]:
            on_their_own.setdefault(id(run), set()).add(line)
    for run in held.values():
        run.named_by_the_parent = set(run.lines) - on_their_own.get(id(run), set())
    order = [side for side, _words in SIDES]
    return tuple(sorted(held.values(), key=lambda run: order.index(run.side)))


def _marked_rows(report: MalwareReport, dynamic: DynamicBehavior) -> Iterator[Any]:
    yield from dynamic.sandbox_signatures
    yield from dynamic.file_operations
    yield from dynamic.indicator_records
    network = report.network
    if network is not None:
        yield from (*network.domains, *network.ips, *network.urls)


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
            if mark.launched_with is not None:
                launched.setdefault(mark.detonation, mark.launched_with)
    records: dict[str, list[IndicatorRecord]] = {}
    for record in dynamic.indicator_records:
        for mark in record.observed_in:
            records.setdefault(mark.detonation, []).append(record)
    return [
        DetonationRun(name, launched.get(name), _images(tree), tuple(records.get(name, ())))
        for name, tree in dynamic.detonation_trees.items()
    ]


def entries_of(report: MalwareReport, kind: str, name: str) -> list[str]:
    """The entries the report's table of ``kind`` was read from, of one further detonation."""
    from malspark.reporting.ledger_report import DETONATION_SECTION_MARK

    key = f"{kind}{DETONATION_SECTION_MARK}{name}"
    return [i for section in report.sections if section.key == key for i in section.evidence_ids]


def _folded(kind: CommandKind, lines: list[str], counted: Counter[str]) -> PrintedLine:
    alike = [lines[row] for row in kind.rows]
    return PrintedLine(
        alike[0], sum(counted[line] for line in alike), len(alike) - 1, (*alike[1:2], "")[0]
    )


def whole_lines(run: ImageRun) -> list[PrintedLine]:
    """Every different command line of an image; many that only count through places, as one."""
    lines = list(run.lines)
    out: list[tuple[int, PrintedLine]] = []
    for kind in command_kinds(enumerate(lines)):
        if kind.lines > FEW_VALUES and all(place.counted_through for place in kind.differs_in):
            out.append((kind.rows[0], _folded(kind, lines, run.lines)))
        else:
            out.extend((row, PrintedLine(lines[row], run.lines[lines[row]])) for row in kind.rows)
    return [line for _row, line in sorted(out, key=lambda pair: pair[0])]


def kind_lines(runs: Iterable[ImageRun]) -> list[tuple[ImageRun, PrintedLine]]:
    """One line per kind of command, for a page.

    A line the command that started its process names whole is left out: a
    shell's line and the program it hands it to are one action, printed as the
    shell's.
    """
    out: list[tuple[ImageRun, PrintedLine]] = []
    for run in runs:
        lines = [line for line in run.lines if line not in run.named_by_the_parent]
        out.extend((run, _folded(k, lines, run.lines)) for k in command_kinds(enumerate(lines)))
    return out
