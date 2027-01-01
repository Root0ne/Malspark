"""What each detonation of a run recorded: one count for each kind of record, with its entry.

A sandbox states a run in lists of its own choice. One that gives no list of
file operations may well list the files the run left, so "no list of file
operations" and "no file was written" are two things, and a list that is not
there says nothing of what happened. This reads the platform's reads of a
detonation once (:func:`recorded_runs`): how many processes, dropped files,
memory regions, flows, DNS queries and signatures it lists and in which entry,
and how many registry writes the signatures' listed rows state. The pack says
it on the detonation's sections line (:meth:`RecordedRun.said`), and the
report's sentences are held to the same counts (``reporting.recorded_kinds``).

Only a list an entry holds whole is counted: no list, a page of one or one read
in part is no number, and no zero. Linear in the rows of the entries.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from functools import cached_property
from typing import Any

from malspark.analysis.detonation_reads import later_detonation_name, own_detonation_read

__all__ = ["OWN", "Recorded", "RecordedRun", "not_listed_words", "recorded_runs"]

# The name of the job's own detonation, beside ``d2``, ``d3``… of the further ones.
OWN = "d1"

_SECTIONS = "sandbox_sections"
# The list each kind of view holds whole where the answer pages nothing out of it.
_LISTS = {
    "sandbox_processes": "processes",
    "sandbox_dropped_files": "dropped",
    "sandbox_signatures": "signatures",
}
# The part of the report a list is read from, where its answer names it otherwise.
_PARTS = {"dropped": "dropped_files", **{kind: f"network.{kind}" for kind in ("dns", "tcp", "udp")}}
_NETWORK = "sandbox_network"
_VIEWS = frozenset({*_LISTS, _NETWORK, _SECTIONS})
_WRITES = frozenset({"set", "created", "deleted"})
_WORD = re.compile(r"[^\s\"']+")


@dataclass(frozen=True)
class Recorded:
    """One kind of record: how many rows it has, and its entry."""

    count: int
    entry: str


@dataclass
class RecordedRun:
    """One detonation's counts by kind, and the command line of each process."""

    name: str
    kinds: dict[str, Recorded] = field(default_factory=dict)
    sections_entry: str = ""
    processes: list[str] = field(default_factory=list)
    _asked: dict[tuple[str, ...], tuple[int, int]] = field(default_factory=dict)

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
            unread.extend(_COUNTED[kind][1] for kind in kinds if kind not in self.kinds)
        if (writes := self.kinds.get("registry")) is not None and writes.count:
            out.append(f"{counted('registry', writes.count)} [{writes.entry}]")
        if out and unread:
            out.append(f"no entry holds the whole list of {' or '.join(unread)}, so not counted")
        return f"recorded: {', '.join(out)}" if out else ""

    @cached_property
    def _lines(self) -> list[tuple[tuple[str, ...], int]]:
        """The words of each different command line, and how often it ran."""
        every = ((words_of(line), times) for line, times in Counter(self.processes).items())
        return [(words, times) for words, times in every if words]

    @cached_property
    def programs(self) -> Counter[str]:
        """How often each program ran."""
        out: Counter[str] = Counter()
        for words, times in self._lines:
            out[words[0]] += times
        return out

    @cached_property
    def _with_word(self) -> dict[tuple[str, str], list[int]]:
        """The lines of a program that hold a word, by program and word."""
        out: dict[tuple[str, str], list[int]] = {}
        for at, (words, _times) in enumerate(self._lines):
            for word in dict.fromkeys(words):
                out.setdefault((words[0], word), []).append(at)
        return out

    def ran(self, command: tuple[str, ...]) -> tuple[int, int]:
        """How often ``command`` ran and with how many different command lines: its program,
        then words each of its command lines holds in this order."""
        if command not in self._asked:
            fewest = min((self._with_word.get((command[0], word), []) for word in command), key=len)
            held = [self._lines[at] for at in fewest if _holds(self._lines[at][0], command)]
            self._asked[command] = (sum(times for _words, times in held), len(held))
        return self._asked[command]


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
        run.sections_entry = run.sections_entry or entry
        return
    if kind == _NETWORK:
        for name, lists in (("dns", ("dns",)), ("flows", ("tcp", "udp"))):
            if name not in run.kinds and all(_held_whole(data, key) for key in lists):
                run.kinds[name] = Recorded(sum(len(data[key]) for key in lists), entry)
        return
    if not _held_whole(data, _LISTS[kind]):
        return
    rows = data[_LISTS[kind]]
    if kind == "sandbox_processes" and "processes" not in run.kinds:
        run.kinds["processes"] = Recorded(len(rows), entry)
        run.processes = [str(_get(row, "command_line") or "") for row in rows]
    elif kind == "sandbox_dropped_files" and "files" not in run.kinds:
        from malspark.schemas.sandbox_report import MEMORY_REGIONS_KEY, dumped_from_memory

        regions = sum(dumped_from_memory(row, data) for row in rows)
        if data.get(MEMORY_REGIONS_KEY, regions) == regions:
            run.kinds["files"] = Recorded(len(rows) - regions, entry)
            run.kinds["regions"] = Recorded(regions, entry)
    elif kind == "sandbox_signatures" and "signatures" not in run.kinds:
        run.kinds["signatures"] = Recorded(len(rows), entry)
        listed = data.get("indicators")
        if isinstance(listed, list):
            run.kinds["registry"] = Recorded(sum(map(_writes_the_registry, listed)), entry)


def _held_whole(data: Mapping[str, Any], key: str) -> bool:
    """Whether the answer gives the list itself, every row of it, and says none was left unread.

    No list, a page or a selection of one, and rows that could not be read are no count.
    """
    rows = data.get(key)
    if not isinstance(rows, list) or not all(isinstance(row, Mapping) for row in rows):
        return False
    part = _PARTS.get(key, key)
    for said in ("absent", "read_in_part"):
        named = data.get(said)
        if named is True or (isinstance(named, list) and {part, "network"} & set(named)):
            return False
    of_network = part.startswith("network.")
    if not of_network and {"error", "matched", "next_offset"} & data.keys():
        return False
    return bool(data.get(f"{key}_total" if of_network else "total", len(rows)) == len(rows))


def _get(entry: Any, name: str) -> Any:
    return entry.get(name) if isinstance(entry, Mapping) else getattr(entry, name, None)


def _writes_the_registry(row: Any) -> bool:
    from malspark.reporting.recorded_events import registry_act

    return registry_act(_get(row, "event"), _get(row, "description")) in _WRITES
