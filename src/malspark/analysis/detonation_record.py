"""What each detonation of a run recorded: one count for each kind of record, with its entry.

A sandbox states a run in lists of its own choice. One that gives no list of
file operations may well list the files the run left, so "no list of file
operations" and "no file was written" are two things, and a list that is not
there says nothing of what happened. This reads the platform's reads of a
detonation once (:func:`recorded_runs`): how many processes, dropped files,
memory regions, flows, DNS queries and signatures it lists and in which entry,
how many registry writes the signatures' listed rows state, and the parts the
report has no list of. The pack says it on the detonation's sections line
(:meth:`RecordedRun.said`), and the report's sentences are held to the same
counts (``reporting.recorded_kinds``).

Only a list an entry holds whole is counted: a page of one is not the list.
Linear in the rows of the entries.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from functools import cached_property
from typing import Any

from malspark.analysis.detonation_reads import later_detonation_name, own_detonation_read
from malspark.providers.command_kinds import command_kinds

__all__ = ["OWN", "Commands", "Recorded", "RecordedRun", "not_listed_words", "recorded_runs"]

# The name of the job's own detonation, beside ``d2``, ``d3``… of the further ones.
OWN = "d1"

_SECTIONS = "sandbox_sections"
# The list each kind of view holds whole where the answer pages nothing out of it.
_LISTS = {
    "sandbox_processes": "processes",
    "sandbox_dropped_files": "dropped",
    "sandbox_signatures": "signatures",
}
_NETWORK = "sandbox_network"
_VIEWS = frozenset({*_LISTS, _NETWORK, _SECTIONS})
_WRITES = frozenset({"set", "created", "deleted"})
_WORD = re.compile(r"[^\s\"']+")


@dataclass(frozen=True)
class Recorded:
    """One kind of record: how many rows, how many of the sample's own processes, its entry."""

    count: int
    of_the_sample: int
    entry: str


@dataclass(frozen=True)
class Commands:
    """How often one command ran and with how many different command lines.

    ``counts`` holds every other number the record bears out for it: of one
    task, of the sample's own process tree, of the shells that handed it on, of the
    kind of command a whole line stands for as its example.
    """

    runs: int
    lines: int
    counts: frozenset[int]


@dataclass
class RecordedRun:
    """One detonation's counts by kind, its command lines and the parts it has no list of."""

    name: str
    kinds: dict[str, Recorded] = field(default_factory=dict)
    # Each part the report has no list of, with the reason its index gives.
    not_listed: dict[str, str] = field(default_factory=dict)
    sections_entry: str = ""
    # The command line, its task and whether it is the sample's, of each process.
    processes: list[tuple[str, str, bool]] = field(default_factory=list)
    _asked: dict[tuple[str, ...], Commands | None] = field(default_factory=dict)

    @property
    def number(self) -> str:
        return self.name.removeprefix("d")

    def said(self) -> str:
        """The counts on one line, each with its entry, and the kinds no entry holds the
        whole list of; ``""`` where no list was read whole."""
        out: list[str] = []
        unread: list[str] = []
        for kinds in (("processes",), ("files", "regions"), ("dns", "flows"), ("signatures",)):
            held = [(kind, self.kinds[kind]) for kind in kinds if kind in self.kinds]
            if held:
                words = " and ".join(counted(kind, one.count) for kind, one in held)
                out.append(f"{words} [{held[0][1].entry}]")
            else:
                unread.extend(_COUNTED[kind][1] for kind in kinds)
        if (writes := self.kinds.get("registry")) is not None and writes.count:
            out.append(f"{counted('registry', writes.count)} [{writes.entry}]")
        if out and unread:
            out.append(f"no entry holds the whole list of {' or '.join(unread)}, so not counted")
        return f"recorded: {', '.join(out)}" if out else ""

    @cached_property
    def lines(self) -> dict[str, list[tuple[tuple[str, ...], str, str, bool]]]:
        """Every process's words by the program it starts, a shell's also by what it hands on."""
        out: dict[str, list[tuple[tuple[str, ...], str, str, bool]]] = {}
        for line, task, own in self.processes:
            words = words_of(line)
            if not words:
                continue
            out.setdefault(words[0], []).append((words, line, task, own))
        for line, task, own in self.processes:
            handed = _handed_on(words_of(line))
            if handed and handed[0] not in out:
                out.setdefault(f"\0{handed[0]}", []).append((handed, line, task, own))
        for key in [key for key in out if key[0] == "\0"]:
            out[key[1:]] = out.pop(key)
        return out

    @cached_property
    def _kinds(self) -> dict[str, tuple[int, int]]:
        """How many processes and different lines each command line's kind has."""
        every = [line for line, _task, _own in self.processes]
        return {
            every[row]: (len(kind.rows), kind.lines)
            for kind in command_kinds(enumerate(every))
            for row in kind.rows
        }

    def ran(self, command: tuple[str, ...]) -> Commands | None:
        """What the record holds of ``command``: its program, then words each of its command
        lines holds in this order; ``None`` where no process ran it."""
        if command not in self._asked:
            self._asked[command] = self._count(command)
        return self._asked[command]

    def _count(self, command: tuple[str, ...]) -> Commands | None:
        rows = [row for row in self.lines.get(command[0], ()) if _holds(row[0], command)]
        if not rows:
            return None
        lines = {line for _words, line, _task, _own in rows}
        folded = {words for words, _line, _task, _own in rows}
        of_task: dict[str, int] = {}
        for _words, _line, task, _own in rows:
            of_task[task] = of_task.get(task, 0) + 1
        handed = sum(
            1
            for line, _task, _own in self.processes
            if (inner := _handed_on(words_of(line)))
            and inner[0] == command[0]
            and _holds(inner, command)
        )
        own = sum(1 for row in rows if row[3])
        # A line written whole may stand for its kind ("`stop a`-form runs").
        kinds = (
            {self._kinds[line] for line in lines if line in self._kinds} if len(lines) == 1 else ()
        )
        return Commands(
            runs=len(rows),
            lines=len(lines),
            counts=(
                frozenset({len(rows), own, len(lines), len(folded), handed, len(rows) + handed})
                | frozenset(of_task.values())
                | frozenset(count for kind in kinds for count in kind)
            )
            - {0},
        )


_COUNTED = {
    "processes": ("process", "processes"),
    "files": ("dropped file", "dropped files"),
    "regions": ("memory region", "memory regions"),
    "dns": ("DNS query", "DNS queries"),
    "flows": ("network flow", "network flows"),
    "signatures": ("signature", "signatures"),
    "registry": (
        "registry write in the signatures' listed rows",
        "registry writes in the signatures' listed rows",
    ),
}


def counted(kind: str, count: int) -> str:
    """``29 dropped files``: the count of a kind in words."""
    return f"{count:,} {_COUNTED[kind][count != 1]}"


def not_listed_words(reasons: Mapping[str, str]) -> str:
    """The parts a sandbox's report has no list of, those of one reason together, and what
    that does not mean; ``""`` for none."""
    alike: dict[str, list[str]] = {}
    for part, why in reasons.items():
        said = why.removeprefix("no: ").replace(f"no `{part}`", "none")
        said = said.replace(f"`{part}`", "each").strip()
        alike.setdefault(said, []).append(f"`{part}`")
    if not alike:
        return ""
    groups = "; ".join(f"{', '.join(parts)} ({why})" for why, parts in alike.items())
    return f'no list, so not known, which is not "did not happen": {groups}'


def words_of(line: str) -> tuple[str, ...]:
    """A command line's words in lower case, its program by name alone; quotes aside."""
    line = line.strip()
    if line.startswith('"') and (end := line.find('"', 1)) > 0:
        program, rest = line[1:end], line[end + 1 :]
    else:
        program, _, rest = line.partition(" ")
    name = re.split(r"[\\/]", program.strip("\"'"))[-1].lower().removesuffix(".exe")
    return (name, *(word.lower() for word in _WORD.findall(rest))) if name else ()


def _handed_on(words: tuple[str, ...]) -> tuple[str, ...]:
    """The command a shell's line hands on (``cmd /c <command>``), or none."""
    for at, word in enumerate(words[1:3], 1):
        if word in ("/c", "-c", "/k") and len(words) > at + 1:
            return words_of(" ".join(words[at + 1 :]))
    return ()


def _holds(words: tuple[str, ...], command: tuple[str, ...]) -> bool:
    """Whether ``words`` hold every word of ``command`` in its order, the program first."""
    rest = iter(words)
    return words[0] == command[0] and all(any(word == one for one in rest) for word in command)


def recorded_runs(entries: Iterable[Any]) -> list[RecordedRun]:
    """Each detonation of a run the platform read, the job's own first, in their order."""
    from malspark.core.declared_reading import kind_of

    runs: dict[str, RecordedRun] = {}
    for entry in entries:
        data = _get(entry, "structured")
        if not isinstance(data, Mapping) or (kind := kind_of(entry)) not in _VIEWS:
            continue
        name = later_detonation_name(entry) or (OWN if own_detonation_read(entry) else "")
        if not name:
            continue
        run = runs.setdefault(name, RecordedRun(name))
        _read(run, kind, data, str(_get(entry, "id") or ""))
    return sorted(runs.values(), key=lambda run: (len(run.name), run.name))


def _read(run: RecordedRun, kind: str, data: Mapping[str, Any], entry: str) -> None:
    if kind == _SECTIONS:
        sections = data.get("sections")
        if isinstance(sections, Mapping) and not run.sections_entry:
            run.sections_entry = entry
            run.not_listed = {
                str(part): str(row["no"])
                for part, row in sections.items()
                if isinstance(row, Mapping) and row.get("no")
            }
        return
    if kind == _NETWORK:
        if "flows" in run.kinds or data.get("next_offset") is not None:
            return
        if any(f"{key}_total" in data for key in ("dns", "tcp", "udp")):
            return
        if not any(isinstance(data.get(key), list) for key in ("tcp", "udp")):
            return
        run.kinds["dns"] = _recorded(_rows(data, "dns"), entry)
        run.kinds["flows"] = _recorded([*_rows(data, "tcp"), *_rows(data, "udp")], entry)
        return
    rows = _rows(data, _LISTS[kind])
    if data.get("next_offset") is not None or data.get("total", len(rows)) != len(rows):
        return
    if kind == "sandbox_processes" and "processes" not in run.kinds:
        run.kinds["processes"] = _recorded(rows, entry)
        run.processes = [
            (
                str(row.get("command_line") or ""),
                str(row.get("task") or ""),
                _of_the_sample(row),
            )
            for row in rows
        ]
    elif kind == "sandbox_dropped_files" and "files" not in run.kinds:
        from malspark.schemas.sandbox_report import MEMORY_REGIONS_KEY, dumped_from_memory

        regions = [row for row in rows if dumped_from_memory(row, data)]
        if data.get(MEMORY_REGIONS_KEY, len(regions)) != len(regions):
            return
        kept = {id(row) for row in regions}
        run.kinds["files"] = _recorded([row for row in rows if id(row) not in kept], entry)
        run.kinds["regions"] = _recorded(regions, entry)
    elif kind == "sandbox_signatures" and "signatures" not in run.kinds:
        run.kinds["signatures"] = _recorded(rows, entry)
        writes = [row for row in _rows(data, "indicators") if _writes_the_registry(row)]
        run.kinds["registry"] = _recorded(writes, entry)


def _get(entry: Any, name: str) -> Any:
    return entry.get(name) if isinstance(entry, Mapping) else getattr(entry, name, None)


def _rows(data: Mapping[str, Any], key: str) -> list[Mapping[str, Any]]:
    held = data.get(key)
    return [row for row in held if isinstance(row, Mapping)] if isinstance(held, list) else []


def _recorded(rows: list[Mapping[str, Any]], entry: str) -> Recorded:
    return Recorded(len(rows), sum(map(_of_the_sample, rows)), entry)


def _of_the_sample(row: Mapping[str, Any]) -> bool:
    from malspark.schemas.sandbox_report import SAMPLE_TREE_KEY

    made_by = row.get("process")
    return row.get(SAMPLE_TREE_KEY) is True or (
        isinstance(made_by, Mapping) and made_by.get(SAMPLE_TREE_KEY) is True
    )


def _writes_the_registry(row: Mapping[str, Any]) -> bool:
    from malspark.reporting.recorded_events import registry_act

    return registry_act(row.get("event"), row.get("description")) in _WRITES
