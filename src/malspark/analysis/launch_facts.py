"""What a detonation through a generated launcher did with the sample, task by task.

A sandbox may open several tasks for one submission: some run the launcher
the platform generated (``providers.launcher``), which starts the sample with
the arguments asked for, and some may run the archive's sample on its own. So
"launched with" is not true of every task. The launch record names the
archive's members, and the report's processes, placed by the launcher's
lineage (``schemas.sandbox_report.attribute_the_launcher``), say how the
sample was started in each task (:func:`launch_by_task`).

The members' names are the platform's: neither says anything of the sample,
and nor does the folder it was started from (:func:`launch_facts`).

The facts are recorded on the platform's reads of a further detonation
(``pipeline.detonations.platform_reads``) and worded once, by
:func:`launch_note`. A detonation without a launcher record has none.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

# The keys the facts stand under in a read of the detonation.
LAUNCH_TASKS_KEY = "launch_by_task"
GIVEN_NAMES_KEY = "names_the_platform_gave"
SUBMITTED_DIGEST_KEY = "submitted_file_sha256"
_SHA256 = re.compile(r"[0-9a-f]{64}")
# How each task ran the sample, as the report's processes settle it.
WITH, WITHOUT, UNSETTLED = "with_arguments", "without_arguments", "not_settled"
# The launch record's members, and whom each name was given.
_GIVEN = (("sample_member", "submitted file"), ("launcher_member", "launch script"))
# How many tasks a sentence names; the read's own field lists every one.
TASKS_NAMED = 8


def _tail(command_line: str, member: str) -> str | None:
    """What a command line holds after the program ``member``, ``None`` where it does not name it.

    The first place the member's name ends a path or a quoted path is the
    program's. Linear in the text.
    """
    folded = command_line.lower()
    at = folded.find(member)
    while at >= 0:
        end = at + len(member)
        starts = at == 0 or folded[at - 1] in "\\/\"' \t"
        if starts and (end == len(folded) or folded[end] in "\"' \t"):
            rest = command_line[end:]
            return " ".join((rest[1:] if rest[:1] in ("'", '"') else rest).split())
        at = folded.find(member, end)
    return None


def _ran(roots: list[dict[str, Any]], member: str, arguments: str, hosts: set[str]) -> str:
    """How a task ran the sample: with the arguments, without, or not settled.

    ``roots`` are the processes running the sample that nothing of its tree
    started, ``hosts`` the task's script hosts naming the launcher. With them
    where such a host is the parent of one, whatever started the sample again
    later, or where every one's command line holds exactly them; without where
    every one's command line names the program alone and the task lists no
    such host.
    """
    if any(root["ppid"] in hosts for root in roots):
        return WITH
    tails = {_tail(str(root["command_line"]), member) for root in roots}
    if tails == {arguments}:
        return WITH
    return WITHOUT if tails == {""} and not hosts else UNSETTLED


def launch_by_task(report: Any, launcher: Any, arguments: str) -> dict[str, list[str]]:
    """The report's tasks by how each ran the sample: with ``arguments``, without, not settled.

    ``launcher`` is the launch record's launcher block. A task is one the
    reader listed processes in (``PROCESS_TASK_KEY``); the processes read are
    those running the sample's member that no process of the sample's tree
    started. A task whose processes run no such member, or disagree, is not
    settled. ``{}`` where the report names no task, or the record no launcher.
    """
    from malspark.schemas.sandbox_document import LINEAGE_KEY, place
    from malspark.schemas.sandbox_report import (
        LINEAGE_LAUNCHER,
        LINEAGE_LAUNCHER_UNSETTLED,
        LINEAGE_SAMPLE,
        flow_image,
        process_lineage,
    )

    member = str(launcher.get("sample_member") or "") if isinstance(launcher, Mapping) else ""
    member = flow_image(member).strip().lower()
    asked = " ".join(str(arguments or "").split())
    processes = place(report, "processes") if isinstance(report, Mapping) else None
    if not member or not asked or not isinstance(processes, list):
        return {}
    tasks: dict[str, list[tuple[dict[str, Any], str]]] = {}
    for proc, node in zip(processes, process_lineage(processes), strict=True):
        if not node or not node["task"]:
            continue
        extra = proc.get("extra")
        lineage = str(extra.get(LINEAGE_KEY) or "") if isinstance(extra, Mapping) else ""
        tasks.setdefault(node["task"], []).append((node, lineage))
    out: dict[str, list[str]] = {}
    for task, rows in tasks.items():
        hosts = {
            node["pid"]
            for node, lineage in rows
            if lineage in (LINEAGE_LAUNCHER, LINEAGE_LAUNCHER_UNSETTLED) and node["pid"]
        }
        tree = {node["pid"] for node, lineage in rows if lineage == LINEAGE_SAMPLE}
        roots = [
            node
            for node, lineage in rows
            if lineage == LINEAGE_SAMPLE
            and flow_image(node["name"]).strip().lower() == member
            and (not node["ppid"] or node["ppid"] not in tree)
        ]
        out.setdefault(_ran(roots, member, asked, hosts), []).append(task)
    return out


def launch_facts(record: Any) -> dict[str, Any]:
    """What the launch record and the report of a detonation settle of its launch, by key.

    :data:`GIVEN_NAMES_KEY`, the names the platform gave the archive's
    members, by whom each was given; :data:`SUBMITTED_DIGEST_KEY`, the digest
    the launch record holds of the file it put in under the sample's name;
    :data:`LAUNCH_TASKS_KEY`, the tasks by how each ran the sample
    (:func:`launch_by_task`). ``{}`` for a detonation made without a launcher.
    """
    launch = getattr(record, "launch", None)
    launcher = launch.get("launcher") if isinstance(launch, Mapping) else None
    if not isinstance(launcher, Mapping):
        return {}
    out: dict[str, Any] = {}
    names = {whom: str(launcher[key]) for key, whom in _GIVEN if launcher.get(key)}
    if names:
        out[GIVEN_NAMES_KEY] = names
    digest = str(launcher.get("sample_sha256") or "").strip().lower()
    if launcher.get("sample_member") and _SHA256.fullmatch(digest):
        out[SUBMITTED_DIGEST_KEY] = digest
    tasks = launch_by_task(
        getattr(record, "report", None), launcher, str(getattr(record, "arguments", "") or "")
    )
    if tasks:
        out[LAUNCH_TASKS_KEY] = tasks
    return out


def bare_tasks(facts: Any) -> frozenset[str]:
    """The tasks that ran the sample without the arguments, by a read's facts or the record's row.

    What such a task observed owes nothing to the launch text.
    """
    held = facts.get(LAUNCH_TASKS_KEY) if isinstance(facts, Mapping) else None
    names = held.get(WITHOUT) if isinstance(held, Mapping) else None
    return frozenset(str(name) for name in names) if isinstance(names, list) else frozenset()


def ran_bare(facts: Any) -> bool:
    """Whether every task the facts list ran the sample without the arguments."""
    held = facts.get(LAUNCH_TASKS_KEY) if isinstance(facts, Mapping) else None
    others = (
        [tasks for how, tasks in held.items() if how != WITHOUT]
        if isinstance(held, Mapping)
        else []
    )
    return bool(bare_tasks(facts)) and not any(others)


def _joined(items: list[str]) -> str:
    return items[0] if len(items) == 1 else f"{', '.join(items[:-1])} and {items[-1]}"


def _tasks_named(tasks: Any) -> str:
    """The tasks as a sentence names them, the ones past :data:`TASKS_NAMED` counted."""
    from malspark.reporting.detonation_marks import launch_text

    named = [f"`{launch_text(task)}`" for task in tasks] if isinstance(tasks, list) else []
    if len(named) > TASKS_NAMED:
        named = [*named[:TASKS_NAMED], f"{len(named) - TASKS_NAMED} more"]
    return _joined(named) if named else ""


def tasks_sentence(tasks: Any) -> str:
    """Which tasks ran the sample with the arguments and which without; ``""`` where none is
    settled.
    """
    held = tasks if isinstance(tasks, Mapping) else {}
    ran, bare, open_ = (_tasks_named(held.get(key)) for key in (WITH, WITHOUT, UNSETTLED))
    said = []
    if ran:
        said.append(f"{ran} ran the sample with the arguments")
    if bare:
        said.append(f"{bare} ran it without them" if ran else f"{bare} ran the sample without them")
    if not said:
        return ""
    if open_:
        said.append(f"the report does not settle it for {open_}")
    return f"of its tasks, {', '.join(said)}"


def names_sentence(names: Any, digest: Any = "") -> str:
    """That the platform gave the archive's members their names; ``""`` where none is held.

    ``digest``, where given, is said as the one of the file started under the
    submitted file's name, so a reader can hold it against the sample's own.
    """
    from malspark.reporting.detonation_marks import launch_text

    held = names if isinstance(names, Mapping) else {}
    given = [f"the {whom} `{launch_text(held[whom])}`" for _, whom in _GIVEN if held.get(whom)]
    if not given:
        return ""
    sample = held.get(_GIVEN[0][1])
    same = (
        f"; the bytes of `{launch_text(sample)}` are the submitted file's, SHA-256 `{digest}`"
        if sample and digest
        else ""
    )
    neither = "neither of the names nor" if len(given) > 1 else "neither the name nor"
    return (
        f"the platform named {_joined(given)}: {neither} the folder the file was started from "
        f"is the sample's choice; a file the sample itself writes is still its own{same}"
    )


def launch_note(facts: Any) -> str:
    """The facts of :func:`launch_facts` as they follow a launch text, each in brackets.

    ``" (of its tasks, …) (the platform named …)"``; ``""`` where there are
    none. ``facts`` is a read of the detonation or the facts themselves.
    """
    if not isinstance(facts, Mapping):
        return ""
    said = (
        tasks_sentence(facts.get(LAUNCH_TASKS_KEY)),
        names_sentence(facts.get(GIVEN_NAMES_KEY), facts.get(SUBMITTED_DIGEST_KEY)),
    )
    return "".join(f" ({one})" for one in said if one)


def given_names_facts(rows: Iterable[Any]) -> list[str]:
    """One sentence per detonation of the report's record of the names the platform gave.

    ``rows`` are ``MalwareReport.platform_given_names``: what a section of the
    report is told, wherever it reads a detonation's rows or a claim on them.
    """
    whom = {"sample": "submitted file", "launch script": "launch script"}
    held: dict[str, dict[str, str]] = {}
    for row in rows:
        given = whom.get(str(row.given_to))
        if given:
            held.setdefault(str(row.detonation), {}).setdefault(given, str(row.name))
    return [
        f"in detonation {name.removeprefix('d')}, {names_sentence(names)}"
        for name, names in held.items()
    ]
