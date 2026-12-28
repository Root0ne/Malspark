"""The sandbox signatures a further detonation's own launch text asked for.

An agent may order a further detonation with launch arguments. A process those
arguments start is what the agent asked for, not what the sample does by
itself: a signature every named process of which the launch text supplies is
told as that, and asserts no technique (:func:`launch_ordered`). What a launch
text supplies is ``reporting.launch_echo``'s reading, the one the published
values are read with. The job's own detonation has no launch text, and none of
its signatures is ever one of these.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from functools import lru_cache
from typing import Any

from malspark.analysis.launch_facts import bare_tasks

# What a surface says of such a signature's techniques, and its row of the
# signatures view under ``sandbox_report.WHOSE_ACT_KEY``.
ASKED_BY_THE_LAUNCH = "asked for by the launch arguments"

# A process as an indicator and a listing both name it: its task and its id.
_Process = tuple[str, str]


def launch_ordered(ledger: Iterable[Any] | None) -> dict[str, frozenset[str]]:
    """Per entry of a further detonation, the signatures its launch text asked for, by root.

    A signature (``evidence_roots.signature_root`` of its name) is one whose
    row says so, as the view reads it from the whole report
    (:func:`asked_by_the_launch`), or, for an answer recorded without that, one
    where an answer lists every indicator the report states for it and the rule
    of that function holds for them and the processes the entries list.
    ``{}`` for a run without a further detonation. Linear in the answers.
    """
    from malspark.analysis.detonation_reads import later_detonation_name

    reads: dict[str, list[Any]] = {}
    for entry in ledger or ():
        if getattr(entry, "ok", True) is False:
            continue
        name = later_detonation_name(entry)
        if name and str(entry.structured.get("launched_with") or "").strip():
            reads.setdefault(name, []).append(entry)
    out: dict[str, frozenset[str]] = {}
    for entries in reads.values():
        ordered = _ordered(entries)
        if ordered:
            out.update({str(getattr(e, "id", "") or "").strip().lower(): ordered for e in entries})
    return out


def asked_by_the_launch(
    launched: Mapping[str, Any], processes: Any, signatures: Mapping[str, list[dict[str, Any]]]
) -> frozenset[str]:
    """The names of ``signatures`` the launch text of a detonation asked for.

    One is where each of its indicators names a process, and the launch text
    holds the whole command line of every process they name, acting or acted
    on. A process ``processes`` gives no command line, one that names a program
    alone, or one of a task that ran the sample without the arguments
    (``launch_facts.bare_tasks``) is not supplied. Neither is anything where no
    listed process was started with the launch text: the listing does not show
    that it reached the sample.
    ``launched`` is what a read of the detonation states of its launch,
    ``processes`` the rows of its processes view and ``signatures`` every
    indicator the report states for each name. Linear in all three.
    """
    launch = str(launched.get("launched_with") or "")
    if not launch.strip():
        return frozenset()
    return _asked(launch, [(processes, bare_tasks(launched))], signatures)


def _ordered(entries: list[Any]) -> frozenset[str]:
    """The signatures of one detonation's reads that its launch text asked for, by root."""
    from malspark.analysis.evidence_roots import signature_root
    from malspark.core.declared_reading import kind_of
    from malspark.schemas.sandbox_report import WHOSE_ACT_KEY

    listings: list[tuple[Any, frozenset[str]]] = []
    answers: list[Mapping[str, Any]] = []
    for entry in entries:
        kind = kind_of(entry)
        if kind == "sandbox_processes":
            # No launch text reached a task that ran the sample without it.
            listings.append((entry.structured.get("processes"), bare_tasks(entry.structured)))
        elif kind == "sandbox_signatures":
            answers.append(entry.structured)
    launch = str(entries[0].structured["launched_with"])
    found = {
        row.get("name")
        for answer in answers
        for row in _mappings(answer.get("signatures"))
        if row.get(WHOSE_ACT_KEY) == ASKED_BY_THE_LAUNCH
    }
    for answer in answers:
        found |= _asked(launch, listings, _whole_signatures(answer))
    return frozenset(signature_root(name) for name in found if name)


def _asked(
    launch: str,
    listings: list[tuple[Any, frozenset[str]]],
    signatures: Mapping[str, list[Any]],
) -> frozenset[str]:
    """The rule of :func:`asked_by_the_launch`, over listings each with its bare tasks."""
    from malspark.reporting.launch_echo import launch_form

    commands: dict[_Process, set[str]] = {}
    every: set[str] = set()
    for rows, bare in listings:
        for row in _mappings(rows):
            process = (str(row.get("task") or ""), str(row.get("pid")))
            command, image = launch_form(row.get("command_line")), launch_form(row.get("name"))
            every.add(command)
            commands.setdefault(process, set()).add(
                "" if process[0] in bare or _names_only_a_program(command, image) else command
            )
    started_with = f" {launch_form(launch)}"
    if not any(command.endswith(started_with) for command in every):
        return frozenset()
    supplied = _supplied(launch, frozenset(every))
    found: set[str] = set()
    for name, held in signatures.items():
        named = [_processes(row) for row in held]
        if (
            named
            and all(named)
            and all(
                commands.get(process) and commands[process] <= supplied
                for processes in named
                for process in processes
            )
        ):
            found.add(name)
    return frozenset(found)


@lru_cache(maxsize=32)
def _supplied(launch: str, commands: frozenset[str]) -> frozenset[str]:
    """What the launch text supplies, read once: each reader of a run's techniques asks."""
    from malspark.reporting.launch_echo import launch_values

    return frozenset(launch_values(launch, commands.__contains__))


def _names_only_a_program(command: str, image: str) -> bool:
    """Whether a folded command line is a program's name or path alone, its arguments none.

    A launch text holds such a name as a part of a longer command or as a value
    it gives, and orders no command by it. ``image`` tells an unquoted path with
    a space from a program with an argument.
    """
    from malspark.reporting.stated_host_values import _arguments

    if len(_arguments(command)) < 2:
        return True
    return bool(image) and f"\\{command}".endswith(f"\\{image}")


def _whole_signatures(data: Mapping[str, Any]) -> dict[str, list[Mapping[str, Any]]]:
    """Each signature whose every indicator the answer lists, with them."""
    stated = data.get("indicators_stated")
    if not isinstance(stated, Mapping):
        return {}
    held: dict[str, list[Mapping[str, Any]]] = {}
    for row in _mappings(data.get("indicators")):
        held.setdefault(str(row.get("signature") or ""), []).append(row)
    return {
        name: rows
        for name, rows in held.items()
        if stated.get(name) == sum(_times(row) for row in rows)
    }


def _times(row: Mapping[str, Any]) -> float:
    """How many indicators a row stands for; no number equal to any count where it does not say."""
    times = row.get("times", 1)
    return times if type(times) is int and times > 0 else float("nan")


def _processes(row: Mapping[str, Any]) -> list[_Process]:
    """The processes one indicator names, acting and acted on; none where no acting one is."""
    from malspark.schemas.signature_indicators import PROCESS, TARGET

    task = str(row.get("task") or "")
    out: list[_Process] = []
    for side in (PROCESS, TARGET):
        held = row.get(side)
        if isinstance(held, Mapping) and held.get("id") not in (None, ""):
            out.append((task, str(held["id"])))
        elif side == PROCESS or held:
            return []
    return out


def _mappings(rows: Any) -> list[Mapping[str, Any]]:
    return [row for row in rows if isinstance(row, Mapping)] if isinstance(rows, list) else []
